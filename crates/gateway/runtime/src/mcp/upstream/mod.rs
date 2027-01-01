mod client;
mod openapi;
mod sse;
mod stdio;
mod streamablehttp;

use std::io;

pub(crate) use client::McpHttpClient;
pub use openapi::ParseError as OpenAPIParseError;
use platform_core::prelude::AssertSize;
use rmcp::model::{ClientNotification, ClientRequest};
use rmcp::transport::TokioChildProcess;
use rmcp::transport::common::http_header::HEADER_SESSION_ID;
use security_capability_broker::{CAPABILITY_CONTEXT_HEADER, CAPABILITY_HEADER};
use thiserror::Error;
use tokio::process::Command;

use crate::execution_journal::{Evidence, Protocol};
use crate::mcp::ClientError;
use crate::mcp::mergestream::Messages;
use crate::mcp::router::{McpBackendGroup, McpTarget};
use crate::mcp::streamablehttp::StreamableHttpPostResponse;
use crate::mcp::{FailureMode, mergestream, upstream};
use crate::proxy::ProxyError;
use crate::proxy::httpproxy::PolicyClient;
use crate::types::agent::McpTargetSpec;
use crate::*;

/// Internal-only capability propagated after the gateway has obtained it from the trusted broker.
/// `IncomingRequestContext::apply` strips any caller-supplied capability header and installs this
/// extension value only when forwarding to an HTTP Tool/API backend.
#[derive(Debug, Clone)]
pub(crate) struct IssuedCapability {
	pub expires_at: chrono::DateTime<chrono::Utc>,
	pub capability: ::http::HeaderValue,
	pub context: ::http::HeaderValue,
}

#[derive(Debug, Clone)]
pub struct IncomingRequestContext {
	method: ::http::Method,
	uri: ::http::Uri,
	headers: http::HeaderMap,
	ext: ::http::Extensions,
	authority: Option<::http::uri::Authority>,
}

impl IncomingRequestContext {
	pub fn new(parts: &::http::request::Parts) -> Self {
		let mut ext = parts.extensions.clone();
		crate::security::request_id(&mut ext);
		Self {
			method: parts.method.clone(),
			uri: parts.uri.clone(),
			headers: parts.headers.clone(),
			ext,
			authority: parts.uri.authority().cloned(),
		}
	}
	pub fn headers_mut(&mut self) -> &mut http::HeaderMap {
		&mut self.headers
	}
	pub(crate) fn security_request_id(&self) -> &str {
		self
			.ext
			.get::<security_types::RequestContext>()
			.expect("initialized at MCP ingress")
			.request_id()
	}
	pub(super) fn bound_server(&self, selected: &str) -> Result<&str, UpstreamError> {
		self
			.ext
			.get::<super::McpEgressContext>()
			.filter(|e| e.server == selected && e.action.request_id == self.security_request_id())
			.map(|e| e.server.as_str())
			.ok_or_else(|| UpstreamError::Proxy(ProxyError::AuthorizationFailed))
	}
	pub fn extensions_mut(&mut self) -> &mut ::http::Extensions {
		&mut self.ext
	}
	pub fn apply(&self, req: &mut http::Request) -> anyhow::Result<()> {
		req.extensions_mut().extend(self.ext.clone());
		let restricted = self
			.ext
			.get::<crate::security_flow::FlowAccess>()
			.is_some_and(crate::security_flow::FlowAccess::restricts_untrusted_payloads);
		let explicit_auto_hostname = req
			.extensions()
			.get::<crate::http::filters::AutoHostname>()
			.is_some_and(|auto| auto.explicit);
		if explicit_auto_hostname {
			let authority = req.uri().authority().map(|a| strng::new(a.as_str()));
			if let Some(authority) = authority
				&& let Some(auto) = req
					.extensions_mut()
					.get_mut::<crate::http::filters::AutoHostname>()
				&& auto.target.is_none()
			{
				auto.target = Some(authority);
			}
		}
		for (k, v) in &self.headers {
			if restricted && k.as_str() != gateway_mcp::protocol::HEADER_MCP_PROTOCOL_VERSION {
				continue;
			}
			// Remove headers we do not want to propagate to the backend
			if k == http::header::CONTENT_ENCODING
				|| k.as_str() == crate::execution_budget::INVOCATION_HEADER
				|| k.as_str() == crate::execution_budget::OPERATION_HEADER
				|| k.as_str() == crate::execution_budget::cleanup::HEADER
				|| k.as_str() == crate::execution_budget::mcp_task_cleanup::HEADER
				|| k.as_str() == crate::execution_budget::HEADER
				|| k == http::header::CONTENT_LENGTH
				|| k.as_str().eq_ignore_ascii_case(CAPABILITY_HEADER)
				|| k.as_str().eq_ignore_ascii_case(CAPABILITY_CONTEXT_HEADER)
				|| k.as_str().eq_ignore_ascii_case(HEADER_SESSION_ID)
			{
				continue;
			}
			if !req.headers().contains_key(k) {
				req.headers_mut().insert(k.clone(), v.clone());
			}
		}
		if let Some(capability) = self.ext.get::<IssuedCapability>() {
			req
				.headers_mut()
				.insert(CAPABILITY_HEADER, capability.capability.clone());
			req
				.headers_mut()
				.insert(CAPABILITY_CONTEXT_HEADER, capability.context.clone());
		}
		let Some(authority) = self.authority.clone().filter(|_| !restricted) else {
			return Ok(());
		};
		http::modify_req_uri(req, |uri| {
			uri.authority = Some(authority);
			Ok(())
		})
	}
	// Empty-bodied Request mirroring the incoming headers/extensions, for CEL input.
	pub fn as_request(&self) -> crate::http::Request {
		let mut req = ::http::Request::new(crate::http::Body::empty());
		*req.method_mut() = self.method.clone();
		*req.uri_mut() = self.uri.clone();
		*req.headers_mut() = self.headers.clone();
		*req.extensions_mut() = self.ext.clone();
		req
	}
}

impl From<gateway_mcp::merge::MergeError> for UpstreamError {
	fn from(error: gateway_mcp::merge::MergeError) -> Self {
		Self::Http(ClientError::from(error))
	}
}

#[derive(Debug, Error)]
pub enum UpstreamError {
	#[error("security check failed: {}", .0.kind().as_str())]
	Security(security_pipeline::GatewayError),
	#[error("unknown {resource_type}: {resource_name}")]
	Authorization {
		resource_type: String,
		resource_name: String,
	},
	#[error("mcpGuardrails rejected: {}", .0.message)]
	McpGuardrails(rmcp::ErrorData),
	#[error("invalid request: {0}")]
	InvalidRequest(String),
	#[error("unsupported method: {0}")]
	InvalidMethod(String),
	#[error("stdio upstream error: {0}")]
	ServiceError(#[from] rmcp::ServiceError),
	#[error("http upstream error: {0}")]
	Http(#[from] mcp::ClientError),
	#[error("openapi upstream error: {0}")]
	OpenAPIError(#[from] anyhow::Error),
	#[error("{0}")]
	Proxy(#[from] ProxyError),
	#[error("stdio upstream error: {0}")]
	Stdio(#[from] io::Error),
	#[error("stdio server exited")]
	StdioShutdown,
	#[error("upstream closed on send")]
	Send,
	#[error("upstream closed on receive")]
	Recv,
}

// UpstreamTarget defines a source for MCP information.
#[derive(Debug)]
pub(crate) enum Upstream {
	McpStreamable(streamablehttp::Client),
	McpSSE(sse::Client),
	McpStdio(stdio::Process),
	OpenAPI(Box<openapi::Handler>),
}

impl Upstream {
	pub fn get_session_state(&self) -> Option<http::sessionpersistence::MCPSession> {
		match self {
			Upstream::McpStreamable(c) => Some(c.get_session_state()),
			Upstream::McpSSE(c) => Some(c.get_session_state()),
			Upstream::OpenAPI(c) => Some(c.get_session_state()),
			_ => None,
		}
	}

	pub fn set_session_id(&self, id: Option<&str>, pinned: Option<SocketAddr>) {
		match self {
			Upstream::McpStreamable(c) => c.set_session_id(id, pinned),
			Upstream::McpSSE(c) => c.set_session_id(id, pinned),
			Upstream::McpStdio(_) => {},
			Upstream::OpenAPI(c) => c.set_session_id(id, pinned),
		}
	}

	// Observe only adapter handoffs. Local no-ops and session cleanup do not create attempts.
	async fn auxiliary<T, E: Into<UpstreamError>>(
		ctx: &IncomingRequestContext,
		protocol: Protocol,
		input: Option<String>,
		work: impl Future<Output = Result<T, E>>,
	) -> Result<T, UpstreamError> {
		if !crate::execution_journal::extended() {
			return work.await.map_err(Into::into);
		}
		let head = ctx.as_request();
		let egress = head
			.extensions()
			.get::<super::McpEgressContext>()
			.ok_or(ProxyError::AuthorizationFailed)?;
		let mut action = egress.action.clone();
		action.request_id = ctx.security_request_id().to_owned();
		let refs = crate::execution_journal::References {
			config: head
				.extensions()
				.get::<crate::execution_journal::ConfigRef>()
				.cloned(),
			budget: head
				.extensions()
				.get::<crate::execution_budget::ExecutionScope>()
				.map(|s| s.operation),
			..Default::default()
		};
		let mut ticket =
			crate::execution_journal::begin(refs, &action, protocol, &egress.server, 0, input)?
				.ok_or(ProxyError::AuthorizationFailed)?;
		super::dispatch::current(&head)?;
		ticket.start()?;
		super::dispatch::current(&head)?;
		ticket.evidence = Evidence::Unknown;
		let result = work.await.map_err(Into::into);
		ticket.evidence = match &result {
			Ok(_) if matches!(protocol, Protocol::McpGet) => Evidence::StreamOpened,
			Ok(_) => Evidence::AdapterReturned,
			Err(_) => Evidence::TransportError,
		};
		result
	}
	pub(crate) async fn delete(&self, ctx: &IncomingRequestContext) -> Result<(), UpstreamError> {
		match &self {
			Upstream::McpStdio(c) => {
				c.stop().await?;
			},
			Upstream::McpStreamable(c) => {
				if c.has_session_id() {
					Self::auxiliary(ctx, Protocol::McpDelete, None, c.send_delete(ctx)).await?;
				}
			},
			Upstream::McpSSE(c) => {
				c.stop().await?;
			},
			Upstream::OpenAPI(_) => {
				// No need to do anything here
			},
		}
		Ok(())
	}
	pub(crate) async fn get_event_stream(
		&self,
		ctx: &IncomingRequestContext,
	) -> Result<mergestream::Messages, UpstreamError> {
		match &self {
			Upstream::McpStdio(c) => Ok(c.get_event_stream().await?),
			Upstream::McpSSE(c) => {
				Self::auxiliary(ctx, Protocol::McpGet, None, c.connect_to_event_stream(ctx)).await
			},
			Upstream::McpStreamable(c) => mergestream::from_post_response(
				Self::auxiliary(ctx, Protocol::McpGet, None, c.get_event_stream(ctx)).await?,
			)
			.map_err(Into::into),
			Upstream::OpenAPI(_m) => Ok(Messages::pending()),
		}
	}
	pub(super) async fn generic_stream(
		dispatch: super::handler::StreamDispatch<'_>,
	) -> Result<mergestream::Messages, UpstreamError> {
		let (upstream, request, ctx) = dispatch.into_parts();
		let head = ctx.as_request();
		super::dispatch::current(&head)?;
		if head
			.extensions()
			.get::<crate::execution_budget::ExecutionScope>()
			.is_some()
			&& matches!(upstream, Upstream::McpStdio(_))
		{
			return Err(UpstreamError::InvalidRequest(
				"executionBudget currently requires HTTP MCP transport".into(),
			));
		}
		use crate::execution_journal::{self, Evidence, Protocol};
		use rmcp::model::{ServerJsonRpcMessage as Rpc, ServerResult};
		let mut pending = if execution_journal::enabled() {
			let egress = head
				.extensions()
				.get::<super::McpEgressContext>()
				.ok_or(ProxyError::AuthorizationFailed)?;
			let input =
				serde_json::to_string(&request.request).map_err(|_| ProxyError::AuthorizationFailed)?;
			let mut ticket = execution_journal::begin(
				execution_journal::References {
					sampling_parent: None,
					config: head
						.extensions()
						.get::<execution_journal::ConfigRef>()
						.cloned(),
					budget: head
						.extensions()
						.get::<crate::execution_budget::ExecutionScope>()
						.map(|s| s.operation),
					credential: head
						.extensions()
						.get::<IssuedCapability>()
						.and_then(|g| g.capability.to_str().ok())
						.map(crate::security::digest),
				},
				&egress.action,
				if execution_journal::extended()
					&& head
						.extensions()
						.get::<super::session_security::tasks::Ticket>()
						.is_some()
				{
					Protocol::McpTask
				} else {
					Protocol::Mcp
				},
				&egress.server,
				0,
				Some(crate::security::digest(&input)),
			)?;
			super::dispatch::current(&head)?;
			if let Some(t) = &mut ticket {
				t.start()?;
				super::dispatch::current(&head)?;
			}
			ticket.map(|mut t| {
				t.evidence = Evidence::Unknown;
				// A status lookup can deserialize to the same wire shape as a creation.
				let can_accept = !execution_journal::extended()
					|| matches!(&request.request, ClientRequest::CallToolRequest(_));
				(t, request.id.clone(), can_accept)
			})
		} else {
			None
		};
		let result: Result<Messages, UpstreamError> = async {
			match upstream {
				Upstream::McpStdio(c) => Ok(mergestream::Messages::from(
					Box::pin(c.send_message(request, ctx).assert_size::<{ 6 * 1024 }>()).await?,
				)),
				Upstream::McpSSE(c) => Ok(mergestream::Messages::from(
					Box::pin(c.send_message(request, ctx).assert_size::<{ 6 * 1024 }>()).await?,
				)),
				Upstream::McpStreamable(c) => {
					let is_init = matches!(&request.request, &ClientRequest::InitializeRequest(_));
					let res = Box::pin(c.send_request(request, ctx).assert_size::<{ 6 * 1024 }>()).await?;
					if is_init {
						let sid = match &res {
							StreamableHttpPostResponse::Accepted => None,
							StreamableHttpPostResponse::Json(_, sid) => sid.as_ref(),
							StreamableHttpPostResponse::Sse(_, sid) => sid.as_ref(),
						};
						c.set_session_id(sid.map(|s| s.as_str()), None);
					}
					mergestream::from_post_response(res).map_err(Into::into)
				},
				Upstream::OpenAPI(c) => {
					Ok(Box::pin(c.send_message(request, ctx).assert_size::<{ 6 * 1024 }>()).await?)
				},
			}
		}
		.await;
		let Some((mut ticket, id, can_accept)) = pending.take() else {
			return result;
		};
		let stream = result.inspect_err(|_| ticket.evidence = Evidence::TransportError)?;
		let task_link = if can_accept && execution_journal::extended() {
			head
				.extensions()
				.get::<super::session_security::tasks::Ticket>()
				.map(|t| t.journal_link())
		} else {
			None
		};
		let mut active = Some(ticket);
		Ok(stream.map_server_messages(move |message| {
			let evidence = match &message {
				Rpc::Response(resp) if resp.id == id => Some(match &resp.result {
					ServerResult::CreateTaskResult(_) if can_accept => Evidence::TaskAccepted,
					ServerResult::CallToolResult(r) if r.is_error == Some(true) => Evidence::ToolError,
					_ => Evidence::RpcResult,
				}),
				Rpc::Error(err) if err.id.as_ref() == Some(&id) => Some(Evidence::RpcError),
				_ => None,
			};
			if let Some(e) = evidence
				&& let Some(mut t) = active.take()
			{
				if matches!(e, Evidence::TaskAccepted)
					&& let Some(link) = &task_link
				{
					t.bind_task(link);
				}
				t.evidence = e;
			}
			message
		}))
	}

	fn aux_digest(input: &impl serde::Serialize) -> Result<Option<String>, ProxyError> {
		if !crate::execution_journal::extended() {
			return Ok(None);
		}
		let encoded = serde_json::to_string(input).map_err(|_| ProxyError::AuthorizationFailed)?;
		Ok(Some(crate::security::digest(&encoded)))
	}
	pub(crate) async fn generic_notification(
		&self,
		request: ClientNotification,
		ctx: &IncomingRequestContext,
	) -> Result<(), UpstreamError> {
		match &self {
			Upstream::McpStdio(c) => {
				Self::auxiliary(
					ctx,
					Protocol::McpNotification,
					Self::aux_digest(&request)?,
					c.send_notification(request, ctx),
				)
				.await?;
			},
			Upstream::McpSSE(c) => {
				Self::auxiliary(
					ctx,
					Protocol::McpNotification,
					Self::aux_digest(&request)?,
					c.send_notification(request, ctx),
				)
				.await?;
			},
			Upstream::McpStreamable(c) => {
				Self::auxiliary(
					ctx,
					Protocol::McpNotification,
					Self::aux_digest(&request)?,
					c.send_notification(request, ctx),
				)
				.await?;
			},
			Upstream::OpenAPI(_) => {},
		}
		Ok(())
	}

	pub(crate) async fn generic_response(
		&self,
		message: rmcp::model::ClientJsonRpcMessage,
		ctx: &IncomingRequestContext,
	) -> Result<(), UpstreamError> {
		let Self::McpStreamable(client) = self else {
			return Err(UpstreamError::InvalidRequest(
				"reverse response requires Streamable HTTP".into(),
			));
		};
		if !matches!(
			message,
			rmcp::model::ClientJsonRpcMessage::Response(_) | rmcp::model::ClientJsonRpcMessage::Error(_)
		) {
			return Err(UpstreamError::InvalidRequest(
				"not a reverse response".into(),
			));
		}
		match Self::auxiliary(
			ctx,
			Protocol::McpReverse,
			Self::aux_digest(&message)?,
			Box::pin(client.send_message(message, ctx)),
		)
		.await?
		{
			StreamableHttpPostResponse::Accepted => Ok(()),
			_ => Err(UpstreamError::InvalidRequest(
				"unexpected reverse response acknowledgement".into(),
			)),
		}
	}
}

#[derive(Debug)]
pub(crate) struct UpstreamGroup {
	backend: McpBackendGroup,
	client: PolicyClient,
	by_name: IndexMap<Strng, Arc<upstream::Upstream>>,

	// If we have 1 target only, we don't prefix everything with 'target_'.
	// Else this is empty
	pub default_target_name: Option<String>,
	pub is_multiplexing: bool,
	pub failure_mode: FailureMode,
}

impl UpstreamGroup {
	pub fn size(&self) -> usize {
		self.by_name.len()
	}

	pub(crate) fn new(client: PolicyClient, backend: McpBackendGroup) -> Result<Self, mcp::Error> {
		let mut is_multiplexing = false;
		let default_target_name = if backend.targets.len() != 1 {
			is_multiplexing = true;
			None
		} else if backend.targets[0].always_use_prefix {
			None
		} else {
			Some(backend.targets[0].name.to_string())
		};
		let mut s = Self {
			failure_mode: backend.failure_mode,
			backend,
			client,
			by_name: IndexMap::new(),
			default_target_name,
			is_multiplexing,
		};
		s.setup_connections()?;
		if s.by_name.is_empty() {
			if s.backend.targets.is_empty() && s.failure_mode == FailureMode::FailOpen {
				warn!(
					"MCP backend configured with zero targets and failure_mode=failOpen; allowing startup to avoid downstream retry loops"
				);
				return Ok(s);
			}
			return Err(mcp::Error::NoBackends);
		}
		Ok(s)
	}

	pub(crate) fn setup_connections(&mut self) -> Result<(), mcp::Error> {
		for tgt in &self.backend.targets {
			debug!("initializing target: {}", tgt.name);
			match self.setup_upstream(tgt.as_ref()) {
				Ok(transport) => {
					self.by_name.insert(tgt.name.clone(), Arc::new(transport));
				},
				Err(e) => {
					if self.failure_mode == FailureMode::FailOpen {
						warn!(
							"failed to initialize target '{}', skipping (failure_mode=FailOpen): {}",
							tgt.name, e
						);
					} else {
						return Err(e);
					}
				},
			}
		}
		Ok(())
	}

	pub(super) fn names(&self) -> impl Iterator<Item = &Strng> {
		self.by_name.keys()
	}
	pub(crate) fn iter_named(&self) -> impl Iterator<Item = (Strng, Arc<upstream::Upstream>)> {
		self.by_name.iter().map(|(k, v)| (k.clone(), v.clone()))
	}
	pub(crate) fn get(&self, name: &str) -> anyhow::Result<&upstream::Upstream> {
		self
			.by_name
			.get(name)
			.map(|v| v.as_ref())
			.ok_or_else(|| anyhow::anyhow!("requested target {name} is not initialized",))
	}
	/// Returns the stored name key if it exists in the upstream map.
	/// Used by `parse_resource_uri` to get a stable `&str` reference.
	pub(crate) fn get_name(&self, name: &str) -> Option<&str> {
		self.by_name.get_key_value(name).map(|(k, _)| k.as_str())
	}

	pub(crate) fn stateful(&self) -> bool {
		self.backend.stateful
	}

	fn setup_upstream(&self, target: &McpTarget) -> Result<upstream::Upstream, mcp::Error> {
		trace!("connecting to target: {}", target.name);
		let target = match &target.spec {
			McpTargetSpec::Sse(sse) => {
				debug!("starting sse transport for target: {}", target.name);
				let path = match sse.path.as_str() {
					"" => "/sse",
					_ => sse.path.as_str(),
				};

				let upstream_client = McpHttpClient::new(
					self.client.clone(),
					target
						.backend
						.clone()
						.expect("there must be a backend for SSE"),
					target.backend_policies.clone(),
					self.backend.stateful,
					target.name.to_string(),
				);
				let client = sse::Client::new(upstream_client, path.into());

				upstream::Upstream::McpSSE(client)
			},
			McpTargetSpec::Mcp(mcp) => {
				debug!(
					"starting streamable http transport for target: {}",
					target.name
				);
				let path = match mcp.path.as_str() {
					"" => "/mcp",
					_ => mcp.path.as_str(),
				};

				let http_client = McpHttpClient::new(
					self.client.clone(),
					target
						.backend
						.clone()
						.expect("there must be a backend for MCP"),
					target.backend_policies.clone(),
					self.backend.stateful,
					target.name.to_string(),
				);
				let client = streamablehttp::Client::new(http_client, path.into())
					.map_err(|_| mcp::Error::InvalidSessionIdHeader)?;

				upstream::Upstream::McpStreamable(client)
			},
			McpTargetSpec::Stdio {
				cmd,
				args,
				env,
				clear_env,
			} => {
				debug!("starting stdio transport for target: {}", target.name);
				#[cfg(target_os = "windows")]
				// Command has some weird behavior on Windows where it expects the executable extension to be
				// .exe. The which create will resolve the actual command for us.
				// See https://github.com/rust-lang/rust/issues/37519#issuecomment-1694507663
				// for more context.
				let cmd = which::which(cmd).map_err(|e| mcp::Error::Stdio(io::Error::other(e)))?;
				#[cfg(target_family = "unix")]
				let mut c = Command::new(cmd);
				#[cfg(target_os = "windows")]
				let mut c = Command::new(&cmd);
				c.args(args);
				if *clear_env {
					c.env_clear();
				}
				for (k, v) in env {
					c.env(k, v);
				}
				let proc = TokioChildProcess::new(c).map_err(mcp::Error::Stdio)?;
				upstream::Upstream::McpStdio(upstream::stdio::Process::new(proc))
			},
			McpTargetSpec::OpenAPI(open) => {
				// Renamed for clarity
				debug!("starting OpenAPI transport for target: {}", target.name);

				let tools = openapi::parse_openapi_schema(&open.schema).map_err(mcp::Error::OpenAPI)?;
				let prefix = openapi::get_server_prefix(&open.schema).map_err(mcp::Error::OpenAPI)?;

				let http_client = McpHttpClient::new(
					self.client.clone(),
					target
						.backend
						.clone()
						.expect("there must be a backend for OpenAPI"),
					target.backend_policies.clone(),
					self.backend.stateful,
					target.name.to_string(),
				);
				upstream::Upstream::OpenAPI(Box::new(openapi::Handler::new(
					http_client,
					tools,  // From parse_openapi_schema
					prefix, // From get_server_prefix
				)))
			},
		};

		Ok(target)
	}
}
