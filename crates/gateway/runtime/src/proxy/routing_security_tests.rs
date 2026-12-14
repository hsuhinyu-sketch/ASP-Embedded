use super::*;
use crate::http::{Body, Response};
use http_body_util::BodyExt;
use std::sync::atomic::{AtomicBool, Ordering};

#[cfg(feature = "gateway-llm")]
struct PendingWindow {
	started: Arc<AtomicBool>,
	dropped: Arc<AtomicBool>,
}
#[cfg(feature = "gateway-llm")]
#[async_trait::async_trait]
impl gateway_llm::StreamingEvaluator for PendingWindow {
	async fn evaluate(
		&mut self,
		_: &str,
	) -> anyhow::Result<Option<gateway_llm::StreamingGuardrailOutcome>> {
		let lease = OnDrop(self.dropped.clone());
		self.started.store(true, Ordering::SeqCst);
		std::future::pending::<()>().await;
		drop(lease);
		Ok(None)
	}
}

#[cfg(feature = "gateway-llm")]
#[tokio::test]
async fn s6_config_revocation_discards_guard_window_and_cancels_pending_evaluation() {
	use futures_util::StreamExt;
	let (guards, revision, target) = guarded();
	let started = Arc::new(AtomicBool::new(false));
	let evaluation_dropped = Arc::new(AtomicBool::new(false));
	let source_dropped = Arc::new(AtomicBool::new(false));
	let lease = OnDrop(source_dropped.clone());
	let stream = futures_util::stream::iter([Ok::<_, std::io::Error>(bytes::Bytes::from_static(
		b"data: {\"choices\":[{\"delta\":{\"content\":\"withheld-secret\"}}]}\n\n",
	))])
	.chain(futures_util::stream::pending())
	.map(move |item| {
		let _keep = &lease;
		item
	});
	let guarded = gateway_llm::GuardedSseBody::with_threshold(
		Body::from_stream(stream),
		vec![Box::new(PendingWindow {
			started: started.clone(),
			dropped: evaluation_dropped.clone(),
		})],
		4096,
		None::<()>,
		1,
	);
	let mut body = guards
		.protect_response(Response::new(Body::new(guarded)), &target)
		.await
		.unwrap()
		.into_body();
	assert!(futures_util::poll!(body.frame()).is_pending());
	assert!(started.load(Ordering::SeqCst));
	revision.invalidate();
	assert!(body.frame().await.unwrap().is_err());
	assert!(body.frame().await.is_none());
	assert!(source_dropped.load(Ordering::SeqCst));
	assert!(evaluation_dropped.load(Ordering::SeqCst));
}

#[cfg(feature = "gateway-llm")]
#[tokio::test]
async fn s6_config_revocation_blocks_already_approved_guard_flush_queue() {
	let (guards, revision, target) = guarded();
	let data=bytes::Bytes::from_static(b"data: {\"choices\":[{\"delta\":{\"content\":\"first\"}}]}\n\ndata: {\"choices\":[{\"delta\":{\"content\":\"withheld-second\"}}]}\n\n");
	let guarded =
		gateway_llm::GuardedSseBody::with_threshold(Body::from(data), vec![], 4096, None::<()>, 1);
	let mut body = guards
		.protect_response(Response::new(Body::new(guarded)), &target)
		.await
		.unwrap()
		.into_body();
	let first = body.frame().await.unwrap().unwrap().into_data().unwrap();
	assert!(String::from_utf8_lossy(&first).contains("first"));
	assert!(!String::from_utf8_lossy(&first).contains("withheld-second"));
	revision.invalidate();
	assert!(body.frame().await.unwrap().is_err());
	assert!(body.frame().await.is_none());
}

pub(super) fn guarded() -> (Guards, gateway_contracts::ConfigRevision, Target) {
	let config = serde_json::from_value(serde_json::json!({"mode":"enforce",
		"policies":[{"id":"allow","enabled":true,"effect":"allow"}]}))
	.unwrap();
	let revision = gateway_contracts::ConfigRevision::default();
	let guards = Guards(vec![Arc::new(Guard {
		operation: None,
		config: Arc::new(config),
		flow: None,
		identity: Default::default(),
		request_id: "internal".into(),
		model: Some("local".into()),
		inference: false,
		agent: false,
		expires: Some(chrono::Utc::now().timestamp() + 300),
		revision: Some(revision.lease()),
		attempt: 0,
	})]);
	(guards, revision, Target::from(("127.0.0.1", 8080)))
}

#[tokio::test]
async fn pending_reauthorization_withholds_frames_and_rechecks_revocation_before_release() {
	use futures_util::StreamExt;
	for revoke in [false, true] {
		let (guards, revision, target) = guarded();
		let polls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
		let observed = polls.clone();
		let source = futures_util::stream::iter([Ok::<_, std::io::Error>(bytes::Bytes::from_static(
			b"protected",
		))])
		.inspect(move |_| {
			observed.fetch_add(1, Ordering::SeqCst);
		});
		let (release, wait) = tokio::sync::oneshot::channel();
		let mut body = Box::pin(ResponseBody {
			revocation: guards.revocation(),
			frame: None,
			checked: false,
			reauthorizing: true,
			authorize_idle: true,
			body: Some(Body::from_stream(source)),
			guards,
			target,
			reauthorize: tokio::time::sleep(REAUTHORIZE_INTERVAL),
			pending: Some(Box::pin(async move {
				wait.await.unwrap();
				Ok(())
			})),
		});
		assert!(futures_util::poll!(body.frame()).is_pending());
		assert_eq!(polls.load(Ordering::SeqCst), 0);
		if revoke {
			revision.invalidate();
		}
		release.send(()).unwrap();
		let result = body.frame().await.unwrap();
		if revoke {
			assert!(result.is_err());
			assert_eq!(polls.load(Ordering::SeqCst), 0);
		} else {
			assert_eq!(result.unwrap().into_data().unwrap(), "protected");
			assert_eq!(polls.load(Ordering::SeqCst), 1);
		}
		assert!(body.frame().await.is_none());
	}
}

#[tokio::test]
async fn denied_or_dropped_pending_reauthorization_releases_upstream_without_polling() {
	use futures_util::StreamExt;
	for deny in [false, true] {
		let (guards, _revision, target) = guarded();
		let dropped = Arc::new(AtomicBool::new(false));
		let lease = OnDrop(dropped.clone());
		let source = futures_util::stream::iter([Ok::<_, std::io::Error>(bytes::Bytes::from_static(
			b"must not escape",
		))])
		.map(move |_| -> Result<bytes::Bytes, std::io::Error> {
			let _keep = &lease;
			panic!("pending authorization must withhold inner polling");
		});
		let (release, wait) = tokio::sync::oneshot::channel();
		let mut body = Box::pin(ResponseBody {
			revocation: guards.revocation(),
			frame: None,
			checked: false,
			reauthorizing: true,
			authorize_idle: true,
			body: Some(Body::from_stream(source)),
			guards,
			target,
			reauthorize: tokio::time::sleep(REAUTHORIZE_INTERVAL),
			pending: Some(Box::pin(async move {
				wait.await.unwrap();
				Err(ProxyError::AuthorizationFailed)
			})),
		});
		assert!(futures_util::poll!(body.frame()).is_pending());
		if deny {
			release.send(()).unwrap();
			assert!(body.frame().await.unwrap().is_err());
			assert!(body.frame().await.is_none());
		} else {
			drop(body);
			assert!(release.send(()).is_err());
		}
		assert!(dropped.load(Ordering::Acquire));
	}
}

#[tokio::test]
async fn bound_dependency_rechecks_final_target_and_preserves_revocation_context() {
	use crate::proxy::httpproxy::{
		PolicyClient,
		execution_tests::{Server, inputs},
	};
	use crate::telemetry::metrics::{OutboundCallKind, OutboundCallSubtype};
	use gateway_protocol_core::execution::BoundHttpExecution;
	use std::sync::atomic::Ordering;
	let allowed = Server::new("{}").await;
	let foreign = Server::new("{}").await;
	let (mut guards, revision, _) = guarded();
	let config = Arc::make_mut(&mut Arc::get_mut(&mut guards.0[0]).unwrap().config);
	config.data_egress = Some(
		serde_json::from_value(serde_json::json!({
			"classification":"internal", "modelDestinations":[allowed.address.to_string()]
		}))
		.unwrap(),
	);
	let allowed_target = Target::Address(allowed.address);
	guards.0[0].prefilter(Some(&allowed_target)).unwrap();
	let client = PolicyClient::new(inputs(&[allowed.address, foreign.address]))
		.with_outbound(OutboundCallKind::Policy, OutboundCallSubtype::Guardrail);
	for (target, expected) in [(&allowed, true), (&foreign, false), (&allowed, false)] {
		if target.address == allowed.address && !expected {
			revision.invalidate();
		}
		let mut request = ::http::Request::builder()
			.uri("/")
			.body(Body::empty())
			.unwrap();
		request.extensions_mut().insert(guards.clone());
		let result = client
			.bind_reference(&target.target(), &[])
			.execute(request)
			.await;
		assert_eq!(result.is_ok(), expected);
	}
	assert_eq!(allowed.calls.load(Ordering::SeqCst), 1);
	assert_eq!(foreign.calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn bound_dependency_candidate_allow_cannot_bypass_required_audit_failure() {
	use crate::proxy::httpproxy::{
		PolicyClient,
		execution_tests::{Server, inputs},
	};
	use crate::telemetry::metrics::{OutboundCallKind, OutboundCallSubtype};
	use gateway_protocol_core::execution::BoundHttpExecution;
	let server = Server::new("{}").await;
	let (mut guards, _revision, _) = guarded();
	Arc::make_mut(&mut Arc::get_mut(&mut guards.0[0]).unwrap().config).required_audit = Some(
		security_integration_runtime::required_audit::RequiredAuditConfig {
			action_types: vec![security_types::ActionType::ModelInvoke],
		},
	);
	guards.0[0]
		.prefilter(Some(&Target::Address(server.address)))
		.unwrap();
	let client = PolicyClient::new(inputs(&[server.address]))
		.with_outbound(OutboundCallKind::Policy, OutboundCallSubtype::Guardrail);
	let mut request = ::http::Request::builder()
		.uri("/")
		.body(Body::empty())
		.unwrap();
	request.extensions_mut().insert(guards);
	assert!(matches!(
		client
			.bind_reference(&server.target(), &[])
			.execute(request)
			.await,
		Err(ProxyError::AuthorizationFailed)
	));
	assert_eq!(server.calls.load(Ordering::SeqCst), 0);
}
struct OnDrop(Arc<AtomicBool>);
impl Drop for OnDrop {
	fn drop(&mut self) {
		self.0.store(true, Ordering::Release);
	}
}

#[cfg(feature = "gateway-rag")]
#[tokio::test]
async fn revoked_rag_context_blocks_already_buffered_model_output() {
	use gateway_rag::http::ContextConstraintIssuer;
	let (mut guards, _revision, target) = guarded();
	let config: SecurityConfig = serde_json::from_value(serde_json::json!({
		"mode":"enforce", "policies":[{"id":"allow","enabled":true,"effect":"allow"}],
		"crossComponent":{"namespace":uuid::Uuid::new_v4().to_string(), "destinations":[
			{"classification":"public","modelDestinations":[target.to_string()]},
			{"classification":"internal","modelDestinations":[target.to_string()]},
			{"classification":"restricted","modelDestinations":[target.to_string()]}
		]}
	}))
	.unwrap();
	let config = Arc::new(config);
	let claims = crate::http::jwt::Claims {
		inner: serde_json::from_value(serde_json::json!({"iss":"https://issuer.example","sub":"alice","tenantId":"tenant-a","exp":chrono::Utc::now().timestamp()+300})).unwrap(),
		jwt: "not-an-authentication-fixture".into(),
	};
	let issuer = crate::security_flow::rag_issuer(config.clone(), &claims, "query".into()).unwrap();
	let context = security_rag::GuardedContext {
		corpus_id: "docs".into(),
		query_hash: "hash".into(),
		chunks: vec![],
		context_tokens: 0,
		classification: Some(security_types::DataClassification::Restricted),
		removed_chunk_ids: vec![],
		redacted_chunk_ids: vec![],
		findings: vec![],
	};
	let id = issuer.issue(&context, None).unwrap();
	let mut request = ::http::Request::new(());
	request
		.headers_mut()
		.insert(crate::security_flow::HEADER, id.parse().unwrap());
	request.extensions_mut().insert(claims);
	let guard = Arc::get_mut(&mut guards.0[0]).unwrap();
	guard.config = config.clone();
	guard.flow =
		crate::security_flow::prepare(&config, request.headers(), request.extensions()).unwrap();
	let mut body = guards
		.protect_response(Response::new(Body::from("buffered knowledge")), &target)
		.await
		.unwrap()
		.into_body();
	issuer.revoke(&id).unwrap();
	assert!(body.frame().await.unwrap().is_err());
	assert!(body.frame().await.is_none());
}

#[tokio::test]
async fn adapted_buffer_cannot_disclose_after_configuration_invalidation() {
	let (guards, revision, target) = guarded();
	let mut body = guards
		.protect_response(Response::new(Body::from("buffered secret")), &target)
		.await
		.unwrap()
		.into_body();
	revision.invalidate();
	assert!(body.frame().await.unwrap().is_err());
	assert!(body.frame().await.is_none());
}

#[tokio::test(start_paused = true)]
async fn idle_model_stream_rechecks_and_drops_upstream_on_invalidation() {
	use futures_util::StreamExt;
	let (guards, revision, target) = guarded();
	let dropped = Arc::new(AtomicBool::new(false));
	let lease = OnDrop(dropped.clone());
	let stream =
		futures_util::stream::pending::<Result<bytes::Bytes, std::io::Error>>().map(move |item| {
			let _keep = &lease;
			item
		});
	let mut body = guards
		.protect_response(Response::new(Body::from_stream(stream)), &target)
		.await
		.unwrap()
		.into_body();
	let invalidate = async {
		tokio::task::yield_now().await;
		revision.invalidate();
	};
	let (frame, ()) = tokio::join!(body.frame(), invalidate);
	assert!(frame.unwrap().is_err());
	assert!(dropped.load(Ordering::Acquire));
}

#[tokio::test]
async fn response_guard_preserves_trailers_and_consumer_drop_releases_source() {
	let (guards, _revision, target) = guarded();
	let frames = futures_util::stream::iter(vec![
		Ok::<_, std::io::Error>(http_body::Frame::data(bytes::Bytes::from_static(b"ok"))),
		Ok(http_body::Frame::trailers(::http::HeaderMap::from_iter([
			("grpc-status".parse().unwrap(), "0".parse().unwrap()),
		]))),
	]);
	let source = Body::new(http_body_util::StreamBody::new(frames));
	let mut body = guards
		.protect_response(Response::new(source), &target)
		.await
		.unwrap()
		.into_body();
	assert_eq!(
		body.frame().await.unwrap().unwrap().into_data().unwrap(),
		"ok"
	);
	assert_eq!(
		body
			.frame()
			.await
			.unwrap()
			.unwrap()
			.into_trailers()
			.unwrap()["grpc-status"],
		"0"
	);
	assert!(body.frame().await.is_none());
	let dropped = Arc::new(AtomicBool::new(false));
	let lease = OnDrop(dropped.clone());
	use futures_util::StreamExt;
	let stream =
		futures_util::stream::pending::<Result<bytes::Bytes, std::io::Error>>().map(move |item| {
			let _keep = &lease;
			item
		});
	let response = guards
		.protect_response(Response::new(Body::from_stream(stream)), &target)
		.await
		.unwrap();
	drop(response);
	assert!(dropped.load(Ordering::Acquire));
}

#[tokio::test]
async fn invalidation_while_polling_source_cannot_disclose_the_returned_frame() {
	let (guards, revision, target) = guarded();
	let source = futures_util::stream::once(async move {
		revision.invalidate();
		Ok::<_, std::io::Error>(bytes::Bytes::from_static(b"must not escape"))
	});
	let mut body = guards
		.protect_response(Response::new(Body::from_stream(source)), &target)
		.await
		.unwrap()
		.into_body();
	assert!(body.frame().await.unwrap().is_err());
	assert!(body.frame().await.is_none());
}

#[tokio::test]
async fn candidate_filtering_is_silent_and_final_denial_names_the_evaluated_action() {
	let (mut guards, _revision, target) = guarded();
	let guard = Arc::get_mut(&mut guards.0[0]).unwrap();
	guard.request_id = uuid::Uuid::new_v4().to_string();
	guard.attempt = 2;
	guard.inference = true;
	guard.config = Arc::new(
		serde_json::from_value(serde_json::json!({"mode":"enforce", "policies":[
			{"id":"allow","enabled":true,"effect":"allow"},
			{"id":"deny-model","enabled":true,"effect":"deny","actionType":"modelInvoke"}
		]}))
		.unwrap(),
	);
	let store = crate::security_events::store();
	for _ in 0..500 {
		assert!(guard.prefilter(Some(&target)).is_err());
	}
	assert!(store.events(Some(&guard.request_id), 1000).is_empty());
	let denial = guard.prefilter(Some(&target)).unwrap_err();
	guard.reject_candidate(denial);
	let events = store.events(Some(&guard.request_id), 1000);
	assert_eq!(events.len(), 1);
	assert!(events[0].action.starts_with("ModelInvoke:"));
	assert_eq!(events[0].policy_id.as_deref(), Some("deny-model"));
	assert_eq!(events[0].details["routing"]["stage"], "candidate");
	assert_eq!(events[0].details["routing"]["attempt"], 2);
	assert!(guard.dispatch(&target).await.is_err());
	let events = store.events(Some(&guard.request_id), 1000);
	let dispatch = events
		.iter()
		.find(|e| e.policy_id.as_deref() == Some("routing:dispatch:attempt:2"))
		.unwrap();
	assert!(dispatch.action.starts_with("ModelInvoke:"));
}

struct AsyncContext {
	transaction: tokio::sync::Mutex<()>,
	delay: bool,
	produced: AtomicBool,
	entered: AtomicBool,
	denied: AtomicBool,
	release: tokio::sync::Notify,
	wait_dropped: Arc<AtomicBool>,
}
impl security_integration_runtime::context_store::SecurityContextStore for AsyncContext {
	fn issue(
		&self,
		_: security_integration_runtime::context_store::ContextBinding,
		_: u64,
		_: usize,
		_: security_types::DataClassification,
	) -> Result<String, security_integration_runtime::context_store::ContextError> {
		unreachable!("only async classification is used by this fixture")
	}
	fn classification(
		&self,
		_: &str,
		_: &security_integration_runtime::context_store::ContextBinding,
	) -> Result<
		security_types::DataClassification,
		security_integration_runtime::context_store::ContextError,
	> {
		panic!("async response checking must not call the synchronous store")
	}
	fn elevate(
		&self,
		_: &str,
		_: &security_integration_runtime::context_store::ContextBinding,
		_: security_types::DataClassification,
	) -> Result<(), security_integration_runtime::context_store::ContextError> {
		unreachable!()
	}
	fn revoke(
		&self,
		_: &str,
		_: &security_integration_runtime::context_store::ContextBinding,
	) -> Result<(), security_integration_runtime::context_store::ContextError> {
		unreachable!()
	}
	fn classification_async(
		self: Arc<Self>,
		_: String,
		_: security_integration_runtime::context_store::ContextBinding,
	) -> security_integration_runtime::context_store::ContextFuture<security_types::DataClassification>
	{
		Box::pin(async move {
			let _transaction = self.transaction.lock().await;
			if self.delay {
				tokio::task::yield_now().await;
			}
			if self.produced.load(Ordering::SeqCst) {
				let _drop = OnDrop(self.wait_dropped.clone());
				self.entered.store(true, Ordering::SeqCst);
				self.release.notified().await;
			}
			if self.denied.load(Ordering::SeqCst) {
				Err(security_integration_runtime::context_store::ContextError::Denied)
			} else {
				Ok(security_types::DataClassification::Restricted)
			}
		})
	}
}

#[tokio::test]
async fn post_frame_async_commit_withholds_data_and_handles_denial_invalidation_and_drop() {
	use futures_util::StreamExt;
	use security_integration_runtime::context_store::ContextStoreSlot;
	for mode in ["allow", "deny", "invalidate", "drop", "nested"] {
		let store = Arc::new(AsyncContext {
			transaction: Default::default(),
			delay: mode == "nested",
			produced: AtomicBool::new(false),
			entered: AtomicBool::new(false),
			denied: AtomicBool::new(false),
			release: Default::default(),
			wait_dropped: Arc::new(AtomicBool::new(false)),
		});
		let (mut guards, revision, target) = guarded();
		let mut config: SecurityConfig = serde_json::from_value(serde_json::json!({"mode":"enforce",
			"policies":[{"id":"allow","enabled":true,"effect":"allow"}],
			"crossComponent":{"namespace":"async-frame-test", "destinations":[{"classification":"public"},{"classification":"internal"},{"classification":"restricted"}]}})).unwrap();
		config.cross_component.as_mut().unwrap().store = ContextStoreSlot::new(store.clone());
		let claims = crate::http::jwt::Claims {
			inner: serde_json::from_value(serde_json::json!({"iss":"https://issuer.example", "sub":"alice", "tenantId":"tenant-a", "exp":chrono::Utc::now().timestamp()+300})).unwrap(), jwt: "verified-extension".into() };
		let mut headers = ::http::HeaderMap::new();
		headers.insert(
			crate::security_flow::HEADER,
			uuid::Uuid::new_v4().to_string().parse().unwrap(),
		);
		let mut extensions = ::http::Extensions::new();
		extensions.insert(claims);
		let guard = Arc::get_mut(&mut guards.0[0]).unwrap();
		guard.flow = crate::security_flow::prepare_async(&config, &headers, &extensions)
			.await
			.unwrap();
		guard.config = Arc::new(config);
		let source_dropped = Arc::new(AtomicBool::new(false));
		let source_lease = OnDrop(source_dropped.clone());
		let observed = store.clone();
		let source = futures_util::stream::iter([Ok::<_, std::io::Error>(bytes::Bytes::from_static(
			b"protected-frame",
		))])
		.map(move |frame| {
			let _lease = &source_lease;
			observed.produced.store(mode != "nested", Ordering::SeqCst);
			frame
		});
		let mut body = guards
			.protect_response(Response::new(Body::from_stream(source)), &target)
			.await
			.unwrap()
			.into_body();
		if mode == "nested" {
			let mut body = guards
				.protect_response(Response::new(body), &target)
				.await
				.unwrap()
				.into_body();
			let frame = tokio::time::timeout(std::time::Duration::from_secs(2), body.frame())
				.await
				.expect("nested guards must make progress")
				.unwrap()
				.unwrap();
			assert_eq!(frame.into_data().unwrap(), "protected-frame");
			assert!(
				tokio::time::timeout(std::time::Duration::from_secs(2), body.frame())
					.await
					.unwrap()
					.is_none()
			);
			assert!(source_dropped.load(Ordering::SeqCst));
			continue;
		}
		assert!(
			futures_util::poll!(body.frame()).is_pending(),
			"{mode}: no frame before durable confirmation"
		);
		assert!(store.entered.load(Ordering::SeqCst));
		match mode {
			"drop" => {
				drop(body);
			},
			"invalidate" => {
				revision.invalidate();
				assert!(body.frame().await.unwrap().is_err());
				assert!(body.frame().await.is_none());
			},
			_ => {
				store.denied.store(mode == "deny", Ordering::SeqCst);
				store.produced.store(false, Ordering::SeqCst);
				store.release.notify_one();
				let result = body.frame().await.unwrap();
				if mode == "allow" {
					assert_eq!(result.unwrap().into_data().unwrap(), "protected-frame");
				} else {
					assert!(result.is_err());
				}
				assert!(body.frame().await.is_none());
			},
		}
		assert!(store.wait_dropped.load(Ordering::SeqCst));
		assert!(source_dropped.load(Ordering::SeqCst));
	}
}

#[tokio::test]
async fn inherited_revocation_wakes_idle_raw_and_adapted_streams() {
	use futures_util::StreamExt;
	for adapted in [false, true] {
		let (mut guards, _parent, target) = guarded();
		let (child, revision, _) = guarded();
		guards.0.extend(child.0);
		let dropped = Arc::new(AtomicBool::new(false));
		let lease = OnDrop(dropped.clone());
		let (ready, waiting) = tokio::sync::oneshot::channel();
		let mut ready = Some(ready);
		let source = futures_util::stream::poll_fn(move |_| {
			if let Some(signal) = ready.take() {
				signal.send(()).unwrap();
			}
			std::task::Poll::Pending::<Option<Result<bytes::Bytes, std::io::Error>>>
		})
		.map(move |item| {
			let _keep = &lease;
			item
		});
		let response = Response::new(Body::from_stream(source));
		let mut body = if adapted {
			guards.protect_output(response, &target).await
		} else {
			guards.protect_response(response, &target).await
		}
		.unwrap()
		.into_body();
		let reader = tokio::spawn(async move {
			assert!(body.frame().await.unwrap().is_err());
			assert!(body.frame().await.is_none());
		});
		waiting.await.unwrap();
		revision.invalidate();
		tokio::time::timeout(std::time::Duration::from_secs(1), reader)
			.await
			.expect("idle reader must wake without a frame or periodic recheck")
			.unwrap();
		assert!(dropped.load(Ordering::Acquire));
	}
}
