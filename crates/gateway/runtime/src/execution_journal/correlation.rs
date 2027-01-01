//! Trusted ingress IDs join synchronous policy callbacks to one HTTP delivery.
//! Keep only bounded references. A decision observed here grants no authority.
use super::*;
use crate::http::Body;
use http_body::Body as _;
use std::collections::HashMap;
use std::sync::LazyLock;

static REQUESTS: LazyLock<Mutex<HashMap<String, Trace>>> = LazyLock::new(Default::default);
#[derive(Default)]
struct Trace {
	decisions: Vec<(String, DecisionRef)>,
	session: Option<(String, DecisionRef)>,
	overflowed: bool,
	sent: bool,
	blocked: BlockSignal,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct DecisionRef {
	policy_id: Option<String>,
	policy_version: Option<String>,
	effect: security_types::DecisionEffect,
	approval_digest: Option<String>,
	expires: Option<i64>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Binding {
	#[serde(skip)]
	pub(super) parent: Option<String>,
	config: Option<ConfigRef>,
	budget_digest: Option<String>,
	credential_digest: Option<String>,
	subject_digest: String,
	action: security_types::ActionType,
	resource_digest: String,
	context_digest: String,
	decision: Option<DecisionRef>,
	// A session grant never substitutes for an action decision.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	session_decision: Option<Box<DecisionRef>>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct ConfigRef {
	config_digest: String,
	policy_digest: Option<String>,
	mode: String,
}
impl ConfigRef {
	pub(crate) fn new(c: &security_integration_runtime::SecurityConfig) -> Option<Self> {
		Some(Self {
			config_digest: crate::security::configuration_fingerprint(c).ok()?,
			policy_digest: c.policy_version().map(str::to_owned),
			mode: format!("{:?}", c.mode),
		})
	}
}
fn digest(value: impl Serialize) -> String {
	crate::security::digest(&serde_json::to_string(&value).expect("typed security metadata"))
}

pub(crate) fn observe(e: &security_types::SecurityEvent) {
	if !enabled()
		|| !extended()
			&& !matches!(
				e.action.action_type,
				security_types::ActionType::ModelInvoke
					| security_types::ActionType::ToolInvoke
					| security_types::ActionType::ToolList
			)
	{
		return;
	}

	let key = digest((&e.subject, &e.action, &e.resource));
	let limited = |s: &String| {
		if s.len() <= 128 {
			s.clone()
		} else {
			format!("digest:{}", crate::security::digest(s))
		}
	};
	let row = DecisionRef {
		policy_id: e.policy_id.as_ref().map(limited),
		policy_version: e.policy_version.as_ref().map(limited),
		effect: e.decision,
		approval_digest: e.authorization_context.approval.as_ref().map(digest),
		expires: e.decision_expires_at.map(|t| t.timestamp()),
	};
	let mut map = REQUESTS.lock().unwrap_or_else(|e| e.into_inner());
	let Some(trace) = map.get_mut(&e.request_id) else {
		return;
	};
	if e.action.action_type == security_types::ActionType::McpSessionOperation {
		trace.session = Some((digest(&e.subject), row));
	} else {
		trace.remember(key, row);
	}
}

impl Trace {
	fn remember(&mut self, key: String, row: DecisionRef) {
		if let Some(item) = self.decisions.iter_mut().find(|v| v.0 == key) {
			item.1 = row;
		} else if self.decisions.len() < 32 {
			self.decisions.push((key, row));
		} else {
			// Do not evict evidence for an earlier action or silently emit
			// further attempts with an incomplete set of authorization refs.
			self.overflowed = true;
		}
	}

	fn bind(&self, key: &str, b: &mut Binding) -> io::Result<()> {
		if self.overflowed {
			return Err(io::Error::other(
				"execution authorization references exhausted",
			));
		}
		b.session_decision = self
			.session
			.as_ref()
			.filter(|(subject, _)| subject == &b.subject_digest)
			.map(|(_, session)| Box::new(session.clone()));
		b.decision = self
			.decisions
			.iter()
			.find(|r| r.0 == key)
			.map(|r| r.1.clone());
		Ok(())
	}
}

pub(crate) fn blocked(id: &str) {
	if enabled()
		&& let Some(t) = REQUESTS
			.lock()
			.unwrap_or_else(|e| e.into_inner())
			.get_mut(id)
	{
		t.blocked.0.store(true, Ordering::Release);
	}
}

pub(super) fn capture(
	a: &security_types::ActionRequest,
	config: Option<ConfigRef>,
	budget: Option<crate::execution_budget::Operation>,
	credential_digest: Option<String>,
) -> io::Result<(Binding, bool)> {
	let key = digest((&a.subject, &a.action, &a.resource));
	let mut b = Binding {
		parent: None,
		config,
		budget_digest: budget.map(|op| digest(op.details())),
		credential_digest,
		subject_digest: digest(&a.subject),
		action: a.action.action_type,
		resource_digest: digest(&a.resource),
		context_digest: digest((&a.action, &a.authorization_context)),
		decision: None,
		session_decision: None,
	};
	let map = REQUESTS.lock().unwrap_or_else(|e| e.into_inner());
	let Some(trace) = map.get(&a.request_id) else {
		return Ok((b, false));
	};
	let result = trace.bind(&key, &mut b);
	drop(map);
	result.inspect_err(|_| failures::CORRELATION.report())?;
	Ok((b, true))
}

pub(super) fn started(id: &str) {
	if let Some(trace) = REQUESTS
		.lock()
		.unwrap_or_else(|e| e.into_inner())
		.get_mut(id)
	{
		trace.sent = true;
	}
}

use platform_core::drain::ForceReason;
use std::sync::{
	Arc,
	atomic::{AtomicBool, Ordering},
};

#[derive(Clone, Default)]
pub(crate) struct Force(Arc<OnceLock<ForceReason>>);
impl Force {
	pub(crate) fn signal(&self, reason: ForceReason) {
		let _ = self.0.set(reason);
	}
}

#[derive(Clone, Default)]
pub(crate) struct BlockSignal(pub(crate) Arc<AtomicBool>);
#[cfg(feature = "gateway-llm")]
impl BlockSignal {
	pub(crate) fn attach<B>(resp: &mut ::http::Response<B>) -> Option<Self> {
		enabled().then(|| {
			let flag = Self::default();
			resp.extensions_mut().insert(flag.clone());
			flag
		})
	}
}
#[cfg(feature = "gateway-llm")]
pub(crate) fn rejection(mut resp: crate::http::Response) -> crate::http::Response {
	if let Some(flag) = BlockSignal::attach(&mut resp) {
		flag.0.store(true, Ordering::Release);
	}
	resp
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) enum Termination {
	Normal,
	Blocked,
	Timeout,
	Cancelled,
	TransportError,
	ErrorResponse,
}

#[derive(Default)]
pub(crate) struct ResponseTrace {
	id: String,
	status: Option<u16>,
	response: u64,
	business: u64,
	control: Option<BlockSignal>,
	block: Option<BlockSignal>,
	pub(crate) force: Option<Force>,
	failure: Option<Termination>,
	terminal: Option<Termination>,
}

impl ResponseTrace {
	pub(crate) fn start(req: &mut crate::http::Request) -> Result<Option<Self>, ()> {
		if !enabled() {
			return Ok(None);
		}
		let id = crate::security::request_id(req.extensions_mut());
		let mut map = REQUESTS.lock().map_err(|_| ())?;
		if map.contains_key(&id) {
			return Ok(None);
		}
		if map.len() >= 4096 {
			return Err(());
		}
		let context = Trace::default();
		let control = context.blocked.clone();
		map.insert(id.clone(), context);
		let mut trace = Self::default();
		trace.id = id;
		trace.control = Some(control);
		Ok(Some(trace))
	}

	pub(crate) fn failure(&mut self, response: &crate::proxy::ProxyResponse) {
		use crate::proxy::{ProxyError as E, ProxyResponse::Error};
		use security_integration_runtime::execution_budget::BudgetError;
		self.failure = Some(match response {
			Error(E::ExecutionBudget(BudgetError::Cancelled)) => Termination::Cancelled,
			Error(
				E::RequestTimeout | E::UpstreamCallTimeout | E::ExecutionBudget(BudgetError::Deadline),
			) => Termination::Timeout,
			Error(E::UpstreamCallFailed(_) | E::UpstreamTCPCallFailed(_) | E::UpstreamTCPProxy(_)) => {
				Termination::TransportError
			},
			#[cfg(feature = "gateway-mcp")]
			Error(E::MCP(crate::mcp::Error::McpGuardrails(..))) => Termination::Blocked,
			_ => Termination::ErrorResponse,
		});
	}

	fn blocked(&self) -> bool {
		self
			.block
			.as_ref()
			.into_iter()
			.chain(self.control.as_ref())
			.any(|s| s.0.load(Ordering::Acquire))
	}
	fn forced(&self) -> Option<Termination> {
		self.force.as_ref()?.0.get().map(|r| match r {
			ForceReason::Deadline => Termination::Timeout,
			ForceReason::Cancelled => Termination::Cancelled,
		})
	}
	fn headers(&mut self, resp: &crate::http::Response) {
		self.status = Some(resp.status().as_u16());
		self.block = resp.extensions().get::<BlockSignal>().cloned();
		if resp.status().is_client_error() || resp.status().is_server_error() {
			self.failure.get_or_insert(Termination::ErrorResponse);
		}
		if resp.body().is_end_stream() {
			self.end(Termination::Normal);
		}
	}
	pub(crate) fn wrap(mut self, resp: crate::http::Response) -> crate::http::Response {
		self.headers(&resp);
		resp.map(|body| Body::new(Counted { body, trace: self }))
	}
	// EOS is a local observation. A force signal after EOS cannot revoke it.
	fn end(&mut self, outcome: Termination) {
		if self.terminal.is_none() {
			self.terminal = Some(self.forced().unwrap_or_else(|| {
				if outcome == Termination::Normal {
					self.failure.unwrap_or(outcome)
				} else {
					outcome
				}
			}));
		}
	}
	fn delivery(&self) -> Delivery {
		let blocked = self.blocked() || self.failure == Some(Termination::Blocked);
		let mut reason = self
			.terminal
			.or_else(|| self.forced())
			.or(self.failure.filter(|r| *r != Termination::ErrorResponse))
			.unwrap_or(Termination::Cancelled);
		if blocked && matches!(reason, Termination::Normal | Termination::ErrorResponse) {
			reason = Termination::Blocked;
		}
		let state = match reason {
			Termination::Normal => Disposition::Complete,
			_ if self.business > 0 => Disposition::Partial,
			_ if blocked => Disposition::Filtered,
			_ => Disposition::NotObserved,
		};
		Delivery {
			state,
			status: self.status,
			business: Some(self.business),
			response: Some(self.response),
			reason: Some(reason),
		}
	}
}

impl Drop for ResponseTrace {
	fn drop(&mut self) {
		let Some(trace) = REQUESTS
			.lock()
			.unwrap_or_else(|e| e.into_inner())
			.remove(&self.id)
		else {
			return;
		};
		if trace.sent
			&& let Err(error) = submit(Job::Deliver(self.id.clone(), self.delivery()))
		{
			tracing::error!(%error,"execution delivery unconfirmed");
		}
	}
}
struct Counted {
	body: Body,
	trace: ResponseTrace,
}
impl http_body::Body for Counted {
	type Data = bytes::Bytes;
	type Error = axum_core::Error;
	fn poll_frame(
		mut self: std::pin::Pin<&mut Self>,
		cx: &mut std::task::Context<'_>,
	) -> std::task::Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
		use std::task::Poll;
		let frame = std::pin::Pin::new(&mut self.body).poll_frame(cx);
		match &frame {
			Poll::Ready(Some(Ok(frame))) => {
				if let Some(data) = frame.data_ref() {
					let n = data.len() as u64;
					self.trace.response = self.trace.response.saturating_add(n);
					if self.trace.failure.is_none() && !self.trace.blocked() {
						self.trace.business = self.trace.business.saturating_add(n);
					}
				}
				if self.body.is_end_stream() {
					self.trace.end(Termination::Normal);
				}
			},
			Poll::Ready(Some(Err(_))) => self.trace.end(Termination::TransportError),
			Poll::Ready(None) => self.trace.end(Termination::Normal),
			Poll::Pending => {},
		}
		frame
	}
	fn is_end_stream(&self) -> bool {
		self.body.is_end_stream()
	}
	fn size_hint(&self) -> http_body::SizeHint {
		self.body.size_hint()
	}
}

#[cfg(test)]
mod tests {
	#[test]
	fn session_scope_is_distinct_and_action_references_have_a_hard_limit() {
		let row = |rule: &str| DecisionRef {
			policy_id: Some(rule.into()),
			policy_version: None,
			effect: security_types::DecisionEffect::Allow,
			approval_digest: None,
			expires: None,
		};
		let mut trace = Trace {
			session: Some(("alice".into(), row("session"))),
			..Default::default()
		};
		let mut b: Binding = serde_json::from_value(serde_json::json!({
			"action":"toolInvoke","subjectDigest":"alice","resourceDigest":"r","contextDigest":"c"
		}))
		.unwrap();
		trace.bind("0", &mut b).unwrap();
		assert!(b.decision.is_none());
		assert_eq!(
			b.session_decision.as_ref().unwrap().policy_id.as_deref(),
			Some("session")
		);
		b.subject_digest = "other".into();
		trace.bind("unrelated", &mut b).unwrap();
		assert!(b.session_decision.is_none() && b.decision.is_none());
		b.subject_digest = "alice".into();
		for i in 0..32 {
			trace.remember(i.to_string(), row("one"));
		}
		trace.remember("0".into(), row("updated"));
		trace.bind("0", &mut b).unwrap();
		assert_eq!(
			b.decision.as_ref().unwrap().policy_id.as_deref(),
			Some("updated")
		);
		assert!(b.session_decision.is_some());
		trace.remember("32".into(), row("extra"));
		assert_eq!(trace.decisions.len(), 32);
		assert!(trace.bind("32", &mut b).is_err());
		assert!(trace.bind("0", &mut b).is_err());
	}

	use super::*;
	use Disposition as D;
	use Termination as T;
	use bytes::Bytes;
	use http_body_util::BodyExt;

	fn counted(status: u16, body: Body) -> Counted {
		let resp = ::http::Response::builder()
			.status(status)
			.body(body)
			.unwrap();
		let mut trace = ResponseTrace::default();
		trace.headers(&resp);
		Counted {
			body: resp.into_body(),
			trace,
		}
	}
	async fn read(b: &mut Counted) -> Vec<u8> {
		let mut bytes = vec![];
		while let Some(frame) = b.frame().await {
			bytes.extend_from_slice(frame.unwrap().data_ref().unwrap());
		}
		bytes
	}
	fn assert_delivery(b: &Counted, state: D, reason: T, business: usize, total: usize) {
		let d = b.trace.delivery();
		assert_eq!(d.state, state);
		assert_eq!(d.reason, Some(reason));
		assert_eq!(d.business, Some(business as u64));
		assert_eq!(d.response, Some(total as u64));
	}
	#[tokio::test]
	async fn normal_body() {
		let mut b = counted(200, Body::from("abc"));
		assert_eq!(read(&mut b).await, b"abc");
		assert_delivery(&b, D::Complete, T::Normal, 3, 3);
	}
	#[tokio::test]
	async fn filtered_rpc_with_http_success() {
		let mut b = counted(200, Body::from("denied"));
		let control = BlockSignal::default();
		b.trace.control = Some(control.clone());
		control.0.store(true, Ordering::Release);
		read(&mut b).await;
		assert_delivery(&b, D::Filtered, T::Blocked, 0, 6);
	}
	#[tokio::test]
	async fn upstream_error_is_not_business() {
		let mut b = counted(503, Body::from("error"));
		assert_delivery(&b, D::NotObserved, T::Cancelled, 0, 0);
		read(&mut b).await;
		assert_delivery(&b, D::NotObserved, T::ErrorResponse, 0, 5);
	}
	#[tokio::test]
	async fn disconnected_before_eos() {
		let stream = futures_util::stream::iter([Ok::<_, std::io::Error>("abc"), Ok("def")]);
		let mut b = counted(200, Body::from_stream(stream));
		b.frame().await.unwrap().unwrap();
		assert_delivery(&b, D::Partial, T::Cancelled, 3, 3);
	}
	#[tokio::test]
	async fn transport_error_survives_later_eof() {
		let stream = futures_util::stream::iter([Ok("abc"), Err(std::io::Error::other("closed"))]);
		let mut b = counted(200, Body::from_stream(stream));
		b.frame().await.unwrap().unwrap();
		assert!(b.frame().await.unwrap().is_err());
		assert!(b.frame().await.is_none());
		assert_delivery(&b, D::Partial, T::TransportError, 3, 3);
	}
	#[tokio::test]
	async fn deadline_wins_over_synthetic_response() {
		let force = Force::default();
		let mut b = counted(503, Body::from("timeout"));
		b.trace.force = Some(force.clone());
		force.signal(ForceReason::Deadline);
		read(&mut b).await;
		assert_delivery(&b, D::NotObserved, T::Timeout, 0, 7);
	}
	#[tokio::test]
	async fn graceful_eos_precedes_late_signal() {
		let force = Force::default();
		let mut b = counted(200, Body::from("abc"));
		b.trace.force = Some(force.clone());
		read(&mut b).await;
		force.signal(ForceReason::Deadline);
		assert_delivery(&b, D::Complete, T::Normal, 3, 3);
	}
	#[test]
	fn explicit_cancel_and_deadline_without_headers() {
		use crate::proxy::{ProxyError, ProxyResponse};
		use security_integration_runtime::execution_budget::BudgetError;
		let mut trace = ResponseTrace::default();
		trace.failure(&ProxyResponse::Error(ProxyError::ExecutionBudget(
			BudgetError::Cancelled,
		)));
		assert_eq!(trace.delivery().reason, Some(T::Cancelled));
		let mut other = ResponseTrace::default();
		other.failure(&ProxyResponse::Error(ProxyError::RequestTimeout));
		assert_eq!(other.delivery().reason, Some(T::Timeout));
	}

	#[cfg(feature = "gateway-llm")]
	async fn sse(parts: &[&str]) -> (Counted, String) {
		use gateway_llm::{FailureMode, GuardedSseBody, StreamingEvaluator, StreamingGuardrailOutcome};
		struct Guard;
		#[async_trait::async_trait]
		impl StreamingEvaluator for Guard {
			fn failure_mode(&self) -> FailureMode {
				FailureMode::FailClosed
			}
			async fn evaluate(
				&mut self,
				text: &str,
			) -> anyhow::Result<Option<StreamingGuardrailOutcome>> {
				Ok(
					text
						.contains("deny")
						.then(|| StreamingGuardrailOutcome::Blocked(Bytes::from_static(b"rejected"))),
				)
			}
		}
		let input = parts
			.iter()
			.map(|s| {
				Ok::<_, std::io::Error>(format!(
					"data: {}\n\n",
					serde_json::json!({"choices":[{"delta":{"content":s}}]})
				))
			})
			.collect::<Vec<_>>();
		let signal = BlockSignal::default();
		let guard = GuardedSseBody::with_threshold(
			Body::from_stream(futures_util::stream::iter(input)),
			vec![Box::new(Guard)],
			4096,
			None::<()>,
			1,
		)
		.observe_block(signal.0.clone());
		let mut b = counted(200, Body::new(guard));
		b.trace.block = Some(signal);
		let bytes = read(&mut b).await;
		(b, String::from_utf8(bytes).unwrap())
	}
	#[cfg(feature = "gateway-llm")]
	#[tokio::test]
	async fn normal_sse() {
		let (b, text) = sse(&["safe", "more"]).await;
		assert!(text.contains("safe") && text.contains("more"));
		assert_delivery(&b, D::Complete, T::Normal, text.len(), text.len());
	}
	#[cfg(feature = "gateway-llm")]
	#[tokio::test]
	async fn sse_filters_only_unreleased_window() {
		let (_, prefix) = sse(&["safe"]).await;
		let (b, text) = sse(&["safe", "deny"]).await;
		assert!(text.starts_with(&prefix) && text.contains("rejected") && !text.contains("deny"));
		assert_delivery(&b, D::Partial, T::Blocked, prefix.len(), text.len());
		let (b, text) = sse(&["deny"]).await;
		assert!(text.contains("rejected"));
		assert_delivery(&b, D::Filtered, T::Blocked, 0, text.len());
	}
	#[test]
	fn legacy_record_does_not_invent_evidence() {
		let old = serde_json::json!({"kind":"delivery","requestId":"r","millis":1,"state":"filtered","bodyBytes":98,"status":200});
		let entry: Entry = serde_json::from_value(old.clone()).unwrap();
		assert_eq!(serde_json::to_value(entry).unwrap(), old);
	}
}
