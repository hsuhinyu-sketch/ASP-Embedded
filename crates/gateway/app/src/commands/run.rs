use std::path::PathBuf;
use std::sync::Arc;

use ai_security_platform_runtime::app::Bound;
use ai_security_platform_runtime::types::agent::ListenerTarget;
use ai_security_platform_runtime::{BackendConfig, Config, LoggingFormat, client, serdes};
use platform_core::{strng, telemetry, version};
use tracing::info;

use crate::{RunArgs, read_config_contents};

pub(crate) fn execute(args: RunArgs) -> anyhow::Result<()> {
	let RunArgs {
		config,
		validate_only,
		security_report,
		security_baseline,
		version_short,
		version_long,
		copy_self,
	} = args;

	if version_short {
		println!("{}", version::BuildInfo::new().version);
		return Ok(());
	}
	if version_long {
		println!("{}", version::BuildInfo::new());
		return Ok(());
	}
	if let Some(copy_self) = copy_self {
		return copy_binary(copy_self);
	}
	tokio::runtime::Builder::new_current_thread()
		.enable_all()
		.build()
		.unwrap()
		.block_on(async move {
			if security_report || security_baseline.is_some() {
				return report(&config, security_baseline).await;
			}
			let (contents, local_config_source) = read_config_contents(&config)?;
			if validate_only {
				return validate(contents, local_config_source).await;
			}
			let mut config =
				ai_security_platform_runtime::runtime::config::parse_config(contents, local_config_source)?;
			// Capture the admin/runtime handle to ensure some background tasks (e.g., OTLP exporters created from dataplane
			// policy initialization) run on the admin runtime rather than the dataplane runtime.
			config.admin_runtime_handle = Some(tokio::runtime::Handle::current());
			let _log_flush = telemetry::setup_logging(
				&config.logging.level,
				config.logging.format == LoggingFormat::Json,
			);
			#[cfg(feature = "database")]
			let request_log_store = match config.database.as_ref() {
				Some(cfg) => Some(ai_security_platform_runtime::telemetry::log_store::setup(cfg).await?),
				None => None,
			};
			let result = proxy(Arc::new(config)).await;
			#[cfg(feature = "database")]
			if let Some(request_log_store) = request_log_store {
				request_log_store.shutdown_and_wait().await;
			}
			result
		})
}

#[cfg(not(target_env = "musl"))]
fn copy_binary(_copy_self: PathBuf) -> anyhow::Result<()> {
	// This is a pretty sketchy command, only allow it in environments will use it
	anyhow::bail!("--copy-self is not supported in this build");
}

#[cfg(target_env = "musl")]
fn copy_binary(copy_self: PathBuf) -> anyhow::Result<()> {
	let Some(our_binary) = std::env::args().next() else {
		anyhow::bail!("no argv[0] set")
	};

	info!("copying our binary ({our_binary}) to {copy_self:?}");
	if let Some(parent) = copy_self.parent() {
		std::fs::create_dir_all(parent)?;
	}
	std::fs::copy(&our_binary, &copy_self)?;
	Ok(())
}

fn validation_target() -> ListenerTarget {
	ListenerTarget {
		gateway_name: strng::literal!("default"),
		gateway_namespace: strng::literal!("default"),
		listener_name: None,
		port: None,
	}
}

async fn report(args: &crate::ConfigArgs, baseline: Option<String>) -> anyhow::Result<()> {
	use ai_security_platform_runtime::types::local::assurance;
	use serde_json::json;
	let result: anyhow::Result<_> = async {
		let (contents, source) = read_config_contents(args)?;
		let config = ai_security_platform_runtime::runtime::config::parse_config(contents, source)?;
		let cfg = config
			.local_config
			.as_ref()
			.ok_or_else(|| anyhow::anyhow!("missing configuration"))?;
		let text = cfg.read_to_string().await?;
		let client = client::Client::new(&config.dns, None, BackendConfig::default(), None);
		let resources = ai_security_platform_runtime::resource_manager::ResourceFetcher::direct(client);
		assurance::inspect(&config, &resources, validation_target(), text.as_str()).await
	}
	.await;
	// Parser diagnostics may contain config fragments. Emit only stable error codes.
	let valid = result.is_ok();
	let (passed, mut output) = result.unwrap_or_else(|_| {
		(
			false,
			json!({
					"configurationValid":false, "baselineSatisfied":false, "systems":[],
					"checks":[{"id":"B01","required":true,"status":"unknown"}],
					"error":"configuration_unavailable_or_invalid"
			}),
		)
	});
	let digest = assurance::binary_digest();
	output["schemaVersion"] = json!(1);
	output["compiled"] = assurance::capabilities();
	output["baseline"] = json!(baseline);
	output["binarySha256"] = json!(digest.as_ref().ok());
	println!("{output}");
	anyhow::ensure!(digest.is_ok(), "could not identify executable");
	anyhow::ensure!(
		valid,
		"security report requires a valid local configuration"
	);
	anyhow::ensure!(
		baseline.is_none() || passed,
		"production security baseline not satisfied"
	);
	Ok(())
}

async fn validate(
	contents: String,
	local_config_source: Option<ai_security_platform_runtime::ConfigSource>,
) -> anyhow::Result<()> {
	let config =
		ai_security_platform_runtime::runtime::config::parse_config(contents, local_config_source)?;
	let client = client::Client::new(&config.dns, None, BackendConfig::default(), None);
	if let Some(cfg) = config.local_config.as_ref() {
		let cs = cfg.read_to_string().await?;
		let resources = ai_security_platform_runtime::resource_manager::ResourceFetcher::direct(client);
		ai_security_platform_runtime::types::local::NormalizedLocalConfig::from(
			&config,
			&resources,
			validation_target(),
			cs.as_str(),
		)
		.await?;
	} else {
		println!("No local configuration");
	}
	println!("Configuration is valid!");
	Ok(())
}

#[cfg(not(unix))]
fn spawn_readiness(_: &Bound) {}

#[cfg(unix)]
fn spawn_readiness(bound: &Bound) {
	use std::os::fd::{FromRawFd, OwnedFd};
	if let Some(ready_fd) = std::env::var("READY_FD")
		.ok()
		.and_then(|v| {
			let fd: i32 = v.parse().ok()?;
			Some(fd)
		})
		.map(|v| unsafe { OwnedFd::from_raw_fd(v) })
	{
		let ready = bound.readiness();
		tokio::spawn(async move {
			let mut ready_rx = ready.subscribe();
			if !*ready_rx.borrow() {
				loop {
					if ready_rx.changed().await.is_err() {
						return;
					}
					if *ready_rx.borrow() {
						break;
					}
				}
			}
			drop(ready_fd);
		});
	}
}

async fn proxy(cfg: Arc<Config>) -> anyhow::Result<()> {
	info!("version: {}", version::BuildInfo::new());
	info!(
		"running with config: {}",
		serdes::yamlviajson::to_string(&cfg)?
	);
	let bound = ai_security_platform_runtime::app::run(cfg).await?;
	spawn_readiness(&bound);
	bound.wait_termination().await
}
