//! Composition and endpoint checks. Never open stores or dispatch requests here.
use super::*;

impl SecurityConfig {
	/// A deployment may apply this additional transport restriction to nested provider policies
	/// without replacing their business authorizer or creating any remote client.
	pub fn check_dependency_endpoints(
		&self,
		egress: &dependency_egress::DependencyEgressConfig,
	) -> Result<(), String> {
		use dependency_egress::DependencyKind as D;
		#[cfg(feature = "pii")]
		if let Some(pii) = &self.pii
			&& pii.active()
			&& pii.backend == security_pii::DetectorBackend::Presidio
		{
			egress.check_url(
				D::Guardrail,
				pii
					.presidio_endpoint
					.as_deref()
					.ok_or("PII endpoint is required")?,
			)?;
		}
		for (kind, endpoint) in [
			(
				D::Pdp,
				self.remote_pdp.as_ref().map(|c| c.endpoint.as_str()),
			),
			(
				D::AgentDirectory,
				self
					.remote_agent_identity
					.as_ref()
					.map(|c| c.endpoint.as_str()),
			),
			(
				D::Approval,
				self.approval.as_ref().map(|c| c.endpoint.as_str()),
			),
			(
				D::Revocation,
				self
					.delegation_revocation
					.as_ref()
					.map(|c| c.endpoint.as_str()),
			),
			(
				D::CapabilityBroker,
				self
					.capability_broker
					.as_ref()
					.map(|c| c.issue_endpoint.as_str()),
			),
		] {
			if let Some(endpoint) = endpoint {
				egress.check_url(kind, endpoint)?;
			}
		}
		Ok(())
	}
	/// Reject combinations that cannot enforce the declared security controls.
	/// An approval gate without a provider remains valid: it intentionally denies by default.
	pub fn validate_composition(&self) -> Result<(), String> {
		if self.validated.get().is_some() {
			return Ok(());
		}
		if let Some(output) = &self.output_control {
			if self.mode != SecurityMode::Enforce {
				return Err("outputControl requires enforce mode".into());
			}
			if output.agent_artifact.is_some() && self.a2a_objects.is_none() {
				return Err("agentArtifact requires a2aObjects".into());
			}
			output.validate()?;
		}
		#[cfg(feature = "pii")]
		self.pii_runtime.validate(self.pii.as_ref())?;
		#[cfg(not(feature = "pii"))]
		pii::validate(self.pii.as_ref())?;
		if self
			.mcp_sessions
			.as_ref()
			.and_then(|s| s.tasks.as_ref())
			.is_some_and(|t| t.sampling.is_some())
			&& self.execution_budget.is_none()
		{
			return Err("Gateway-managed Task sampling requires an executionBudget".into());
		}
		if self
			.mcp_sessions
			.as_ref()
			.and_then(|s| s.tasks.as_ref())
			.is_some_and(|t| t.interactive())
			&& self
				.execution_budget
				.as_ref()
				.is_some_and(|b| b.max_concurrent < 2)
		{
			return Err("MCP Task interactions require executionBudget.maxConcurrent >= 2 for the result stream and response".into());
		}

		if let Some(audit) = &self.required_audit {
			if self.mode != SecurityMode::Enforce {
				return Err("requiredAudit requires enforce mode".into());
			}
			audit.validate()?;
		}
		if let Some(egress) = &self.dependency_egress {
			if self.mode != SecurityMode::Enforce {
				return Err("dependencyEgress requires enforce mode".into());
			}
			egress.validate()?;
			self.check_dependency_endpoints(egress)?;
		}
		if let Some(budget) = &self.execution_budget {
			if self.mode != SecurityMode::Enforce {
				return Err("executionBudget requires security.mode: enforce".into());
			}
			budget.validate()?;
			if budget.task_cleanup.is_some()
				&& self.a2a_objects.is_none()
				&& !self
					.mcp_sessions
					.as_ref()
					.is_some_and(|s| s.tasks.is_some())
			{
				return Err("executionBudget.taskCleanup requires a2aObjects or mcpSessions.tasks".into());
			}
			if self
				.pipeline
				.dynamic_authorization
				.as_ref()
				.is_some_and(|p| p.failure_mode != security_pipeline::DynamicPdpFailureMode::FailClosed)
			{
				return Err("executionBudget requires dynamicAuthorization.failureMode: failClosed".into());
			}
		}
		if let Some(flow) = &self.cross_component {
			if self.mode != SecurityMode::Enforce {
				return Err("crossComponent requires security.mode: enforce".into());
			}
			flow.validate()?;
			if self
				.pipeline
				.dynamic_authorization
				.as_ref()
				.is_some_and(|p| p.failure_mode != security_pipeline::DynamicPdpFailureMode::FailClosed)
			{
				return Err("crossComponent requires dynamicAuthorization.failureMode: failClosed".into());
			}
		}
		if let Some(sessions) = &self.mcp_sessions {
			if self.mode != SecurityMode::Enforce {
				return Err("mcpSessions requires security.mode: enforce".into());
			}
			sessions.validate()?;
			if self
				.pipeline
				.dynamic_authorization
				.as_ref()
				.is_some_and(|p| p.failure_mode != security_pipeline::DynamicPdpFailureMode::FailClosed)
			{
				return Err("mcpSessions requires dynamicAuthorization.failureMode: failClosed".into());
			}
		}
		if let Some(objects) = &self.a2a_objects {
			if self.mode != SecurityMode::Enforce {
				return Err("a2aObjects requires security.mode: enforce".into());
			}
			objects.validate()?;
			if self
				.pipeline
				.dynamic_authorization
				.as_ref()
				.is_some_and(|p| p.failure_mode != security_pipeline::DynamicPdpFailureMode::FailClosed)
			{
				return Err("a2aObjects requires dynamicAuthorization.failureMode: failClosed".into());
			}
		}
		if let Some(egress) = &self.data_egress {
			if self.mode != SecurityMode::Enforce {
				return Err("dataEgress requires security.mode: enforce".into());
			}
			egress.validate()?;
		}
		if self.agent_identity.is_some() && self.remote_agent_identity.is_some() {
			return Err("configure either agentIdentity or remoteAgentIdentity, not both".into());
		}
		if self.remote_pdp.is_some() && self.pipeline.dynamic_authorization.is_none() {
			return Err("remotePdp requires dynamicAuthorization".into());
		}
		if self.approval.is_some() && self.pipeline.required_tool_approvals.is_empty() {
			return Err("approval requires at least one requiredToolApprovals entry".into());
		}
		if self.capability_broker.is_some() {
			if self.mode != SecurityMode::Enforce {
				return Err("capabilityBroker requires security.mode: enforce".into());
			}
			if self.pipeline.required_tool_approvals.is_empty() {
				return Err("capabilityBroker requires requiredToolApprovals".into());
			}
			if self.approval.is_none() {
				return Err("capabilityBroker requires a trusted approval provider".into());
			}
		}
		let _ = self.validated.set(());
		Ok(())
	}
}
