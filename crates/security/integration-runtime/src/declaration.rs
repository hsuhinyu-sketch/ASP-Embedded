//! Serialized security settings and serde-skipped compatibility handles.
use super::*;

/// System-level common security declaration. Protocol-specific controls remain separate.
#[derive(Debug, Clone, Default, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SecurityConfigData {
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub output_control: Option<output::OutputControl>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub pii: Option<pii::PiiConfiguration>,
	#[cfg(feature = "pii")]
	#[serde(skip)]
	pub pii_runtime: pii::PreparedPii,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub required_audit: Option<required_audit::RequiredAuditConfig>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub dependency_egress: Option<dependency_egress::DependencyEgressConfig>,
	/// Opt-in, identity-bound workflow budgets shared by actual gateway executions.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub execution_budget: Option<execution_budget::ExecutionBudgetConfig>,
	/// Opt-in, fail-closed RAG-issued contexts required on downstream gateway requests.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub cross_component: Option<cross_component::CrossComponentConfig>,
	/// Opt-in, current-identity MCP session ownership and response-stream protection.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub mcp_sessions: Option<mcp_sessions::McpSessionConfig>,
	/// Opt-in, fail-closed A2A JSON-RPC Task/Artifact ownership and lifecycle contract.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub a2a_objects: Option<a2a_objects::A2aObjectConfig>,
	/// Runtime store handle shared by cloned policies; durable metadata is optional.
	/// The handle/internal state is never accepted from configuration.
	#[serde(skip)]
	pub a2a_task_store: a2a_objects::TaskStoreHandle,
	#[serde(default)]
	pub mode: SecurityMode,
	/// Optional trusted HTTPS PDP used instead of the in-process dynamic PDP.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub remote_pdp: Option<RemotePdpConfig>,
	/// Optional shared source for immediate, cross-instance delegation revocation.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub delegation_revocation: Option<RemoteDelegationRevocationConfig>,
	/// Optional trusted authority for configured high-risk Tool approval gates.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub approval: Option<RemoteApprovalConfig>,
	/// Optional shared broker issuing one-time capabilities for approved high-risk Tool calls.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub capability_broker: Option<RemoteCapabilityBrokerConfig>,
	/// Optional registered Agent identity source. It binds a verified JWT Agent claim to an enabled
	/// tenant-scoped Agent principal and an allowed OAuth client/workload identity.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub agent_identity: Option<AgentIdentityRegistryConfig>,
	/// Optional authoritative HTTPS/mTLS Agent Directory. This cannot be combined with the local
	/// static `agentIdentity` registry because two sources could disagree about a principal.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub remote_agent_identity: Option<RemoteAgentIdentityConfig>,
	/// Administrator-assigned data classification and exact outbound allowlists.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub data_egress: Option<DataEgressConfig>,
	#[serde(flatten)]
	pub pipeline: SecurityPipelineConfig,
}
