//! Complete selection and the shared request hook before dispatching any branch.
use super::*;
impl Relay {
	pub(crate) async fn prepare_fanout(
		&self,
		r: JsonRpcRequest<ClientRequest>,
		mut ctx: IncomingRequestContext,
		merge: MergePlan,
		target_names: Option<Vec<String>>,
	) -> Result<(FanoutPlan<ClientError>, FanoutFinish), UpstreamError> {
		if gateway_mcp::execution::FanoutMethod::from_request(&r.request).is_none() {
			return Err(UpstreamError::InvalidRequest(
				"single-target operation cannot fan out".into(),
			));
		}
		let object_list = crate::mcp::security::is_discovery_list(&r.request);
		let cross_component = self
			.security_audit
			.as_ref()
			.is_some_and(|c| c.cross_component.is_some());
		if !object_list && !cross_component {
			self
				.security()
				.authorize_request(&r, &mut ctx, "mcp-gateway")
				.await?;
		}
		self.enforce_vehicle_tool_guardrails(&r).await?;
		let id = r.id.clone();
		let subscription_id = if matches!(&r.request, ClientRequest::SubscriptionsListenRequest(_)) {
			Some(id.clone())
		} else {
			None
		};
		let mut streams = Vec::new();
		let method = r.request.method().to_string();
		let method = method.as_str();
		let mut selected_upstreams = self
			.upstreams
			.names()
			.filter(|name| {
				self.permits_transport(name.as_str())
					&& target_names
						.as_ref()
						.is_none_or(|targets| targets.iter().any(|target| target == name.as_str()))
			})
			.cloned()
			.collect::<Vec<_>>();
		if selected_upstreams.is_empty() {
			return Err(UpstreamError::InvalidRequest(
				"no upstreams available".to_string(),
			));
		}
		if object_list || cross_component {
			let mut last_denial = None;
			let mut approved = None;
			let mut accepted = Vec::with_capacity(selected_upstreams.len());
			for name in selected_upstreams {
				// A rejected target must not publish partial egress metadata to the shared hook.
				let mut candidate = ctx.clone();
				match self
					.security()
					.authorize_request(&r, &mut candidate, name.as_str())
					.await
				{
					Ok(()) => {
						approved = Some(candidate);
						accepted.push(name);
					},
					Err(error) => last_denial = Some(error),
				}
			}
			selected_upstreams = accepted;
			ctx = approved
				.ok_or_else(|| last_denial.expect("nonempty selection rejected before dispatch"))?;
		}

		// service_names for the single fanout-wide mcpGuardrails hook: every backend this call
		// fans out to (just the one name when there is a single backend).
		let service_names = self.mcp_guardrails.as_ref().map(|_| {
			selected_upstreams
				.iter()
				.map(|n| n.to_string())
				.collect::<Vec<_>>()
		});

		// Request-phase hook runs once for the whole client call. params is None for
		// fanout (no body to rewrite); header/metadata side effects apply to the single
		// shared ctx forwarded to every upstream. A reject fails the whole call.
		if let Some(ext) = self.mcp_guardrails.as_ref() {
			// params is None, so mutations are discarded unparsed and the params
			// type is never used.
			let outcome = Box::pin(
				crate::mcp::guardrails::run_call_request::<serde_json::Value>(
					ext,
					&mut crate::mcp::guardrails::CallRequestCtx {
						backends: service_names.as_deref().unwrap_or_default(),
						method,
						params: None,
					},
					&mut ctx,
					&self.policy_client,
				)
				.assert_size::<{ 4 * 1024 }>(),
			)
			.await;
			if let crate::mcp::guardrails::Outcome::Reject(rej) = outcome {
				return Err(UpstreamError::McpGuardrails(rej));
			}
		}

		// Bind all branches before polling any transport. A binding failure is
		// never subject to the upstream transport's FailOpen mode.
		let branches: Vec<_> = selected_upstreams
			.into_iter()
			.map(|name| {
				let mut branch = ctx.clone();
				crate::mcp::security::mark_egress(Some(&r), name.as_str(), "", &mut branch);
				(name, branch)
			})
			.collect();
		let calls = branches
			.iter()
			.map(|(name, branch)| StreamDispatch::bind(self, name.as_str(), r.clone(), branch))
			.collect::<Result<Vec<_>, _>>()?;
		let results =
			futures::future::join_all(calls.into_iter().map(upstream::Upstream::generic_stream)).await;

		let cel = CelExecWrapper::new(ctx.as_request().map(|_| ()));
		for ((name, branch), result) in branches.into_iter().zip(results) {
			match result {
				Ok(s) => {
					let s =
						crate::mcp::session_security::protect_messages(s, &branch, Some(&r), name.as_str());
					let mut s = self.rewrite_outbound_server_messages(name.as_str(), s.await);
					if let Some(subscription_id) = subscription_id.clone() {
						s = s.map_server_messages(move |message| {
							set_subscription_ack_id(message, &subscription_id)
						});
					}
					streams.push((name.to_string(), s));
				},
				Err(e) => {
					if self.upstreams.failure_mode == FailureMode::FailOpen {
						warn!("upstream '{}' failed during fanout, skipping: {}", name, e);
					} else {
						return Err(e);
					}
				},
			}
		}

		if streams.is_empty() {
			// Unlike GET fanout, ordinary request fanout does not have a transport-level
			// "stay connected" fallback, and most MCP methods do not have a safe generic
			// synthetic success response. By the time we get here, every initialized
			// upstream has failed this request, so we surface that as an error even in
			// FailOpen rather than inventing a method-specific response.
			return Err(UpstreamError::InvalidRequest(
				"no upstreams available".to_string(),
			));
		}

		let failure_mode = if ctx
			.as_request()
			.extensions()
			.get::<crate::mcp::session_security::SessionAccess>()
			.is_some()
		{
			FailureMode::FailClosed
		} else {
			self.upstreams.failure_mode
		};
		let merge = merge(&cel);
		let protected_ctx = ctx.clone();
		let protected = protected_ctx
			.as_request()
			.extensions()
			.get::<crate::mcp::session_security::SessionAccess>()
			.is_some();
		let guardrails = service_names.and_then(|sn| self.build_guardrails_ctx(&r, &ctx, sn));
		Ok((
			FanoutPlan {
				streams,
				merge,
				failure_mode: failure_mode.into(),
			},
			FanoutFinish {
				protected,
				ctx: protected_ctx,
				guardrails,
			},
		))
	}
}
