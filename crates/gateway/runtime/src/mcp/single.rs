//! Single-target MCP lifecycle. A permit owns exactly the request and context
//! that were checked. No public constructor, cloning or retargeting.
use super::*;
#[cfg(feature = "security-pii")]
use crate::content_inspection::Surface;
use crate::mcp::session_security;
struct Admitted<'a> {
	relay: &'a Relay,
	service_name: &'a str,
	request: JsonRpcRequest<ClientRequest>,
	ctx: IncomingRequestContext,
	task_admission: Option<session_security::tasks::Admission>,
	#[cfg(feature = "security-pii")]
	content: Option<Arc<security_integration_runtime::SecurityConfig>>,
}

impl Relay {
	pub(crate) async fn prepare_single(
		&self,
		r: JsonRpcRequest<ClientRequest>,
		ctx: IncomingRequestContext,
		service_name: &str,
	) -> Result<Messages, UpstreamError> {
		self
			.admit_single(r, ctx, service_name)
			.await?
			.dispatch()
			.await
	}

	async fn admit_single<'a>(
		&'a self,
		r: JsonRpcRequest<ClientRequest>,
		mut ctx: IncomingRequestContext,
		service_name: &'a str,
	) -> Result<Admitted<'a>, UpstreamError> {
		#[cfg(feature = "security-pii")]
		let content = self
			.security_audit
			.clone()
			.filter(|c| security_integration_runtime::pii::tools(c.pii.as_ref()));
		#[cfg(feature = "security-pii")]
		let mut r = r;
		#[cfg(feature = "security-pii")]
		if let Some(cfg) = &content
			&& let ClientRequest::CallToolRequest(call) = &mut r.request
			&& let Some(args) = &mut call.params.arguments
		{
			let mut value = serde_json::Value::Object(std::mem::take(args));
			let rid = crate::security::request_id(ctx.extensions_mut());
			Box::pin(tool_content::inspect(
				cfg,
				&mut value,
				Surface::Arguments,
				&rid,
			))
			.await
			.map_err(|_| UpstreamError::InvalidRequest("Tool content denied".into()))?;
			if let serde_json::Value::Object(map) = value {
				*args = map
			}
		}
		// The opt-in security contract must not change a transparent gateway's
		// request handling when no platform security has been installed.
		let task_admission = if self.security_audit.is_some() {
			session_security::tasks::prepare(&r, &mut ctx, service_name, self.mcp_guardrails.is_some())
				.await?
		} else {
			None
		};
		self
			.security()
			.authorize_request(&r, &mut ctx, service_name)
			.await?;
		// Stateless single-target bootstrap must obey the same server filter as fanout,
		// including transports that never enter the HTTP egress hook (e.g. stdio).
		if !self.permits_transport(service_name) {
			return Err(UpstreamError::InvalidRequest(
				"security policy denied MCP transport".into(),
			));
		}
		self.enforce_vehicle_tool_guardrails(&r).await?;
		crate::mcp::security::mark_egress(Some(&r), service_name, "", &mut ctx);
		crate::execution_budget::bind_mcp_invocation(&r, &mut ctx, service_name)?;
		session_security::tasks::bind_budget(&ctx)?;

		Ok(Admitted {
			relay: self,
			service_name,
			request: r,
			ctx,
			task_admission,
			#[cfg(feature = "security-pii")]
			content,
		})
	}
}

impl Admitted<'_> {
	async fn dispatch(self) -> Result<Messages, UpstreamError> {
		let Self {
			relay,
			service_name,
			request: r,
			mut ctx,
			task_admission,
			#[cfg(feature = "security-pii")]
			content,
		} = self;
		let id = r.id.clone();
		let guardrails = relay.build_guardrails_ctx(&r, &ctx, vec![service_name.to_string()]);
		let protected_request = r.clone();
		session_security::prepare_subscription(&r, &mut ctx, service_name).await?;
		let call = StreamDispatch::bind(relay, service_name, r, &ctx)?;
		let stream = relay.rewrite_outbound_server_messages(
			service_name,
			Box::pin(upstream::Upstream::generic_stream(call).assert_size::<{ 3 * 1024 }>()).await?,
		);
		let stream = session_security::tasks::hold_admission(stream, task_admission);
		let stream = relay.apply_vehicle_response_guardrails(stream);
		let stream = session_security::protect_messages_with_sampling(
			stream,
			&ctx,
			Some(&protected_request),
			service_name,
			#[cfg(feature = "gateway-llm")]
			Some(session_security::reverse::sampling::Transport {
				upstreams: relay.upstreams.clone(),
				context: ctx.clone(),
			}),
		);
		let stream = crate::execution_budget::record_mcp_result(stream.await, &ctx, id.clone());

		let stream = match guardrails {
			Some(guardrails) => Messages::from_stream(wrap_with_guardrails(stream, guardrails)),
			None => stream,
		};

		#[cfg(feature = "security-pii")]
		let stream = match content {
			Some(cfg) => tool_content::protect(
				stream,
				cfg,
				crate::security::request_id(ctx.extensions_mut()),
			),
			None => stream,
		};
		use crate::output_control::{Inspection, Scope};
		if let Some(config) = &relay.security_audit
			&& config
				.output_control
				.as_ref()
				.is_some_and(|o| o.tool_result.is_some())
			&& matches!(
				protected_request.request.method().to_string().as_str(),
				"tools/call" | "tasks/result"
			) && let Some(control) = Inspection::bind(
			Scope::Tool,
			config,
			&crate::security::request_id(ctx.extensions_mut()),
		) {
			return Ok(Messages::from_stream(stream.map(move |msg| {
				let rpc = msg?;
				if let ServerJsonRpcMessage::Response(resp) = &rpc
					&& !control.json(serde_json::to_value(&resp.result).ok().as_ref())
				{
					return Ok(ServerJsonRpcMessage::error(
						ErrorData::internal_error("Output policy denied delivery", None),
						Some(resp.id.clone()),
					));
				}
				Ok(rpc)
			})));
		}
		Ok(stream)
	}
}
