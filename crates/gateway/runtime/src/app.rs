use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::thread;

use platform_core::prelude::*;
use platform_core::{drain, metrics, readiness, signal};
use prometheus_client::registry::Registry;
use tokio::task::JoinSet;

use crate::control::caclient;
#[cfg(feature = "telemetry-otlp")]
use crate::telemetry::trc;
use crate::{Config, RuntimeContext, client, proxy, runtime};

pub async fn run(config: Arc<Config>) -> anyhow::Result<Bound> {
	// Embedders may supply Config directly, bypassing YAML validation.
	if let Some(database) = &config.database {
		database.validate_compiled()?;
	}
	if config.tracing.is_some() {
		crate::telemetry::trc::validate_compiled()?;
	}

	crate::transport::tls::warn_if_key_log_enabled();
	crate::execution_journal::initialize()?;
	// Keep a bounded, redacted projection of security decisions for the administrative API.
	if let Some(audit) = &config.security_audit {
		crate::security_events::initialize_managed(10_000, audit.clone())?;
	} else {
		crate::security_events::initialize_persistent(10_000, config.security_audit_path.as_deref())?;
	}
	let (data_plane_handle, data_plane_pool) = new_data_plane_pool(config.num_worker_threads);

	// Initialize OpenTelemetry resource defaults from gateway + proxy metadata
	#[cfg(feature = "telemetry-otlp")]
	trc::set_resource_defaults_from_config(config.as_ref());

	let shutdown = signal::Shutdown::new();
	// Setup a drain channel. drain_tx is used to trigger a drain, which will complete
	// once all drain_rx handlers are dropped.
	// Any component which wants time to gracefully exit should take in a drain_rx clone,
	// await drain_rx.signaled(), then cleanup.
	// Note: there is still a hard timeout if the draining takes too long
	let (drain_tx, drain_rx) = drain::new();

	let ready = readiness::Ready::new();
	let state_mgr_task = ready.register_task("state manager");
	let proxy_task = ready.register_task("agentgateway");

	let readiness_server = crate::management::readiness_server::Server::new(
		config.readiness_addr.clone(),
		drain_rx.clone(),
		ready.clone(),
	)
	.await
	.context("readiness server starts")?;
	// Run the readiness server in the data plane worker pool.
	data_plane_pool.send(DataPlaneTask {
		block_shutdown: false,
		fut: Box::pin(async move {
			readiness_server.spawn();
			Ok(())
		}),
	})?;

	let mut registry = Registry::default();
	let sub_registry = metrics::sub_registry(&mut registry);
	platform_core::metrics::TokioCollector::register(sub_registry, &data_plane_handle);
	pprof_alloc::stats::cgroups::PrometheusCollector::register(sub_registry);
	pprof_alloc::stats::smaps::PrometheusCollector::register(sub_registry);

	let control_client = client::Client::new(&config.dns, None, config.backend.clone(), None);
	let ca = if let Some(cfg) = &config.ca {
		Some(Arc::new(caclient::CaClient::new(
			control_client.clone(),
			cfg.clone(),
		)?))
	} else {
		None
	};
	let pool = ca
		.clone()
		.map(|ca| platform_hbone::pool::WorkloadHBONEPool::new(config.hbone.clone(), ca));
	// Build metrics and then the upstream client with metrics wired in
	let sub_registry = metrics::sub_registry(&mut registry);
	let metrics_handle = Arc::new(crate::metrics::Metrics::new(
		sub_registry,
		config.metrics.excluded_metrics.clone(),
	));
	let client = client::Client::new(
		&config.dns,
		pool,
		config.backend.clone(),
		Some(metrics_handle.clone()),
	);

	let state_mgr = runtime::state_manager::StateManager::new(
		config.clone(),
		control_client.clone(),
		metrics_handle.clone(),
	)
	.await?;
	let stores = state_mgr.stores();
	let resource_manager = state_mgr.resource_manager();
	#[cfg(feature = "gateway-rag")]
	{
		let rag_listener_count = state_mgr.rag().start(drain_rx.clone()).await?;
		if rag_listener_count > 0 {
			info!(
				rag_listener_count,
				"configured secure RAG gateway listeners"
			);
		}
	}

	runtime::state_manager::start_self_workload_resolution(&config, stores.clone(), &ready);

	let services = crate::runtime::services::ProtocolServices::new(
		#[cfg(feature = "gateway-mcp")]
		crate::mcp::Service::new(stores.clone(), config.session_encoder.clone()),
		#[cfg(feature = "gateway-llm")]
		crate::llm::cost::CatalogService::new(config.model_catalog.sources.clone())?,
	);

	// The initial local configuration has been loaded synchronously.
	drop(state_mgr_task);

	let admin_server = crate::management::admin::Service::new(
		config.clone(),
		#[cfg(feature = "gateway-llm")]
		services.catalog_admin(),
		stores.clone(),
		resource_manager,
		shutdown.trigger(),
		drain_rx.clone(),
		data_plane_handle.clone(),
	)
	.await
	.context("admin server starts")?;

	let pi = RuntimeContext {
		cfg: config.clone(),
		stores: stores.clone(),
		metrics: metrics_handle.clone(),
		admin: Some(admin_server.service()),
		upstream: client.clone(),
		ca,

		guardrails: None,
		vehicle_state: Default::default(),
		circuit_breakers: None,
	};

	let gw = proxy::Gateway::with_services(Arc::new(pi), services, drain_rx.clone());

	let gateway_ready = ready.clone();
	// Run the agentgateway in the data plane worker pool.
	data_plane_pool.send(DataPlaneTask {
		block_shutdown: true,
		fut: Box::pin(async move {
			gw.run_with_readiness(gateway_ready, proxy_task)
				.in_current_span()
				.await;
			Ok(())
		}),
	})?;

	// Run the admin server in the current tokio worker pool.
	admin_server.spawn();

	// Create and start the metrics server.
	let metrics_server = crate::management::metrics_server::Server::new(
		config.stats_addr.clone(),
		drain_rx.clone(),
		registry,
	)
	.await
	.context("stats server starts")?;
	// Run the metrics sever in the current tokio worker pool.
	metrics_server.spawn();
	Ok(Bound {
		_state_manager: state_mgr,
		drain_tx,
		shutdown,
		stores,
		ready,
	})
}

pub struct Bound {
	_state_manager: runtime::state_manager::StateManager,
	pub shutdown: signal::Shutdown,
	drain_tx: drain::DrainTrigger,
	ready: readiness::Ready,
	stores: crate::store::Stores,
}

impl Bound {
	pub fn readiness(&self) -> readiness::Ready {
		self.ready.clone()
	}

	pub fn bind_addresses(&self) -> Vec<std::net::SocketAddr> {
		self.stores.binds.read().bind_addresses()
	}

	pub async fn wait_termination(mut self) -> anyhow::Result<()> {
		// Wait for a signal to shutdown from explicit admin shutdown or signal
		self.shutdown.wait().await;
		// Stop configuration publication before draining listeners.
		self._state_manager.stop().await;

		let sdp = {
			let b = self.stores.binds.read();
			b.all_shutdown_policies()
		};
		for p in sdp {
			p();
		}

		// Start a drain; this will attempt to end all connections
		// or itself be interrupted by a stronger TERM signal, whichever comes first.
		self
			.drain_tx
			.start_drain_and_wait(drain::DrainMode::Graceful)
			.await;
		crate::security_events::store()
			.drain()
			.map_err(anyhow::Error::msg)?;

		Ok(())
	}
}

struct DataPlaneTask {
	block_shutdown: bool,
	fut: Pin<Box<dyn Future<Output = anyhow::Result<()>> + Send + Sync + 'static>>,
}

fn new_data_plane_pool(
	num_worker_threads: usize,
) -> (tokio::runtime::Handle, mpsc::Sender<DataPlaneTask>) {
	let (tx, rx) = mpsc::channel();
	let (tx_handle, rx_handle) = mpsc::channel();

	let span = tracing::span::Span::current();
	thread::spawn(move || {
		let _span = span.enter();
		let mut builder = tokio::runtime::Builder::new_multi_thread();
		// Managed Sampling polls a second HTTP proxy inside the MCP response
		// stream. Unoptimized frames can exhaust the default worker stack.
		// Keep the nested future cancellation-bound to its parent.
		#[cfg(all(debug_assertions, feature = "gateway-mcp", feature = "gateway-llm"))]
		{
			let minimum = std::env::var("RUST_MIN_STACK")
				.ok()
				.and_then(|value| value.parse::<usize>().ok())
				.unwrap_or_default();
			builder.thread_stack_size(minimum.max(4 * 1024 * 1024));
		}
		let runtime = builder
			.worker_threads(num_worker_threads)
			.thread_name_fn(|| {
				static ATOMIC_ID: AtomicUsize = AtomicUsize::new(0);
				let id = ATOMIC_ID.fetch_add(1, Ordering::SeqCst);
				format!("agentgateway-{id}")
			})
			.enable_all()
			.build()
			.unwrap();
		tx_handle.send(runtime.handle().clone()).unwrap();
		runtime.block_on(
			async move {
				let mut join_set = JoinSet::new();

				// Spawn tasks as they're received, until all tasks are spawned.
				let task_iter: mpsc::Iter<DataPlaneTask> = rx.iter();
				for task in task_iter {
					if task.block_shutdown {
						// We'll block shutdown on this task.
						join_set.spawn(task.fut);
					} else {
						// We won't block shutdown of this task. Just spawn and forget.
						tokio::spawn(task.fut);
					}
				}

				while let Some(join_result) = join_set.join_next().await {
					match join_result {
						Ok(result) => {
							if let Err(e) = result {
								warn!("data plane task failed: {e}");
							}
						},
						Err(e) => warn!("failed joining data plane task: {e}"),
					}
				}
			}
			.in_current_span(),
		);
	});

	let handle = rx_handle.recv().unwrap();
	(handle, tx)
}
