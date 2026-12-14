use std::collections::{BTreeSet, HashMap};
use std::sync::Mutex;

use chrono::{DateTime, Duration, Utc};
use security_types::{
	Action, ActionRequest, ActionType, AuthorizationContext, Resource, ResourceType, Subject,
};
use sha2::{Digest, Sha256};
use uuid::Uuid;

pub mod pipeline;

pub use pipeline::{
	AgentDelegation, AgentDelegationConfig, AgentIdentityError, AgentIdentityProvider,
	AgentIdentityRegistry, AgentIdentityRegistryConfig, ApprovalError, ApprovalProvider, Authorizer,
	CachedDynamicPdp, ControlDenial, DecisionCache, DelegationRevocationCheck,
	DelegationRevocationError, DelegationRevocationProvider, DelegationRevocationRegistry,
	DelegationScope, DynamicAuthorizationConfig, DynamicPdp, DynamicPdpError, DynamicPdpFailureMode,
	DynamicPolicy, ExternalAgentIdentityCheck, GatewayError, LocalDynamicPdp, PolicyAuthorizer,
	PreparedSecurityPipeline, RegisteredAgentConfig, RemoteDynamicPdp, RemotePdpRequest,
	RemotePdpResponse, RemotePdpTransport, RequiredIdentity, RequiredToolApproval,
	RequiredToolApprovalConfig, RequiredToolArguments, RequiredToolArgumentsConfig,
	RuntimeSecurityControls, SecurityControl, SecurityPipeline, SecurityPipelineConfig,
	StaticAndDynamicAuthorizer, StaticApproval, ToolApproval,
};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GatewayIdentity {
	pub user_id: Option<String>,
	pub agent_id: Option<String>,
	pub tenant_id: Option<String>,
	/// Correlates this request to a delegation grant carried by verified authentication.
	pub delegation_id: Option<String>,
	/// Session identifier carried by verified authentication, when available.
	pub session_id: Option<String>,
	/// OAuth client/application identifier carried by verified authentication, when available.
	pub client_id: Option<String>,
}

impl GatewayIdentity {
	fn authorization_context(&self) -> AuthorizationContext {
		AuthorizationContext {
			approval: None,
			session_id: self.session_id.clone(),
			client_id: self.client_id.clone(),
		}
	}
}

impl From<GatewayIdentity> for Subject {
	fn from(value: GatewayIdentity) -> Self {
		Self {
			user_id: value.user_id,
			agent_id: value.agent_id,
			tenant_id: value.tenant_id,
			delegation_id: value.delegation_id,
		}
	}
}

pub fn model_invoke(
	request_id: impl Into<String>,
	user_id: Option<String>,
	agent_id: Option<String>,
	model_id: impl Into<String>,
) -> ActionRequest {
	model_invoke_for_identity(
		request_id,
		GatewayIdentity {
			user_id,
			agent_id,
			tenant_id: None,
			delegation_id: None,
			session_id: None,
			client_id: None,
		},
		model_id,
	)
}

pub fn model_invoke_for_identity(
	request_id: impl Into<String>,
	identity: GatewayIdentity,
	model_id: impl Into<String>,
) -> ActionRequest {
	let authorization_context = identity.authorization_context();
	ActionRequest {
		request_id: request_id.into(),
		subject: identity.into(),
		action: Action {
			action_type: ActionType::ModelInvoke,
			name: "invoke".into(),
		},
		resource: Resource {
			id: model_id.into(),
			resource_type: ResourceType::Model,
		},
		authorization_context,
	}
}

pub fn agent_invoke_for_identity(
	request_id: impl Into<String>,
	identity: GatewayIdentity,
	agent_id: impl Into<String>,
) -> ActionRequest {
	agent_action_for_identity(request_id, identity, agent_id, "invoke")
}

/// Unambiguous, server-scoped MCP object ID used by exact resource policies.
pub fn mcp_object_id(server: &str, object: &str) -> String {
	serde_json::to_string(&(server, object)).expect("strings serialize without failure")
}

/// Protocol-neutral normalization for MCP operations outside Tool discovery/execution.
pub fn mcp_operation_for_identity(
	request_id: impl Into<String>,
	identity: GatewayIdentity,
	method: impl Into<String>,
	resource_type: ResourceType,
	resource_id: impl Into<String>,
) -> ActionRequest {
	let authorization_context = identity.authorization_context();
	ActionRequest {
		request_id: request_id.into(),
		subject: identity.into(),
		action: Action {
			action_type: ActionType::McpOperation,
			name: method.into(),
		},
		resource: Resource {
			resource_type,
			id: resource_id.into(),
		},
		authorization_context,
	}
}

/// Normalizes an A2A JSON-RPC method into an authorization action.
pub fn agent_action_for_identity(
	request_id: impl Into<String>,
	identity: GatewayIdentity,
	agent_id: impl Into<String>,
	method: impl Into<String>,
) -> ActionRequest {
	let authorization_context = identity.authorization_context();
	ActionRequest {
		request_id: request_id.into(),
		subject: identity.into(),
		action: Action {
			action_type: ActionType::AgentInvoke,
			name: method.into(),
		},
		resource: Resource {
			id: agent_id.into(),
			resource_type: ResourceType::Agent,
		},
		authorization_context,
	}
}

/// Object permissions are separate from the Agent/method permission.
pub fn agent_object_for_identity(
	request_id: impl Into<String>,
	identity: GatewayIdentity,
	operation: impl Into<String>,
	resource_type: ResourceType,
	resource_id: impl Into<String>,
) -> ActionRequest {
	let authorization_context = identity.authorization_context();
	ActionRequest {
		request_id: request_id.into(),
		subject: identity.into(),
		action: Action {
			action_type: if resource_type == ResourceType::AgentArtifact {
				ActionType::AgentArtifactRead
			} else {
				ActionType::AgentTaskOperation
			},
			name: operation.into(),
		},
		resource: Resource {
			id: resource_id.into(),
			resource_type,
		},
		authorization_context,
	}
}

pub fn mcp_session_for_identity(
	request_id: impl Into<String>,
	identity: GatewayIdentity,
	operation: impl Into<String>,
	resource_id: impl Into<String>,
) -> ActionRequest {
	let mut action = mcp_operation_for_identity(
		request_id,
		identity,
		operation,
		ResourceType::McpSession,
		resource_id,
	);
	action.action.action_type = ActionType::McpSessionOperation;
	action
}

pub fn inference_route_for_identity(
	request_id: impl Into<String>,
	identity: GatewayIdentity,
	endpoint_picker: impl Into<String>,
) -> ActionRequest {
	let authorization_context = identity.authorization_context();
	ActionRequest {
		request_id: request_id.into(),
		subject: identity.into(),
		action: Action {
			action_type: ActionType::InferenceRoute,
			name: "select-destination".into(),
		},
		resource: Resource {
			id: endpoint_picker.into(),
			resource_type: ResourceType::InferenceEndpoint,
		},
		authorization_context,
	}
}

/// Normalizes a RAG corpus search into an authorization action. The query itself is deliberately
/// not part of the action: callers pass only its hash as action arguments so security audit events
/// cannot become another store of potentially sensitive prompt text.
pub fn knowledge_retrieve_for_identity(
	request_id: impl Into<String>,
	identity: GatewayIdentity,
	corpus_id: impl Into<String>,
) -> ActionRequest {
	let authorization_context = identity.authorization_context();
	ActionRequest {
		request_id: request_id.into(),
		subject: identity.into(),
		action: Action {
			action_type: ActionType::KnowledgeRetrieve,
			name: "retrieve".into(),
		},
		resource: Resource {
			id: corpus_id.into(),
			resource_type: ResourceType::KnowledgeBase,
		},
		authorization_context,
	}
}

/// Normalizes an ingestion request before a document is chunked or indexed. This action can be
/// protected separately from retrieval because write access to a corpus is a distinct risk.
pub fn knowledge_ingest_for_identity(
	request_id: impl Into<String>,
	identity: GatewayIdentity,
	document_id: impl Into<String>,
) -> ActionRequest {
	let authorization_context = identity.authorization_context();
	ActionRequest {
		request_id: request_id.into(),
		subject: identity.into(),
		action: Action {
			action_type: ActionType::KnowledgeIngest,
			name: "ingest".into(),
		},
		resource: Resource {
			id: document_id.into(),
			resource_type: ResourceType::Document,
		},
		authorization_context,
	}
}

/// Normalizes the final step that turns authorized chunks into LLM context. A later ContextGuard
/// can use this action to apply prompt-injection and redaction controls without coupling those
/// controls to a particular vector store.
pub fn context_assemble_for_identity(
	request_id: impl Into<String>,
	identity: GatewayIdentity,
	corpus_id: impl Into<String>,
) -> ActionRequest {
	let authorization_context = identity.authorization_context();
	ActionRequest {
		request_id: request_id.into(),
		subject: identity.into(),
		action: Action {
			action_type: ActionType::ContextAssemble,
			name: "assemble".into(),
		},
		resource: Resource {
			id: corpus_id.into(),
			resource_type: ResourceType::KnowledgeBase,
		},
		authorization_context,
	}
}

pub fn tool_invoke(
	request_id: impl Into<String>,
	user_id: Option<String>,
	agent_id: Option<String>,
	tool_name: impl Into<String>,
) -> ActionRequest {
	tool_invoke_for_identity(
		request_id,
		GatewayIdentity {
			user_id,
			agent_id,
			tenant_id: None,
			delegation_id: None,
			session_id: None,
			client_id: None,
		},
		tool_name,
	)
}

pub fn tool_invoke_for_identity(
	request_id: impl Into<String>,
	identity: GatewayIdentity,
	tool_name: impl Into<String>,
) -> ActionRequest {
	let tool_name = tool_name.into();
	let authorization_context = identity.authorization_context();
	ActionRequest {
		request_id: request_id.into(),
		subject: identity.into(),
		action: Action {
			action_type: ActionType::ToolInvoke,
			name: tool_name.clone(),
		},
		resource: Resource {
			id: tool_name,
			resource_type: ResourceType::Tool,
		},
		authorization_context,
	}
}

pub fn tool_list(
	request_id: impl Into<String>,
	identity: GatewayIdentity,
	mcp_server_id: impl Into<String>,
) -> ActionRequest {
	let authorization_context = identity.authorization_context();
	ActionRequest {
		request_id: request_id.into(),
		subject: identity.into(),
		action: Action {
			action_type: ActionType::ToolList,
			name: "list".into(),
		},
		resource: Resource {
			id: mcp_server_id.into(),
			resource_type: ResourceType::McpServer,
		},
		authorization_context,
	}
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capability {
	pub token: String,
	pub request_id: String,
	pub subject: Subject,
	pub action: Action,
	pub resource: Resource,
	pub arguments_hash: String,
	pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CapabilityError {
	Capacity,
	Unavailable,
	NotFound,
	Expired,
	RequestMismatch,
	ArgumentsMismatch,
}

#[derive(Default)]
struct Outstanding {
	entries: HashMap<String, Capability>,
	deadlines: BTreeSet<(DateTime<Utc>, String)>,
	rejected: u64,
	reclaimed: u64,
}

impl Outstanding {
	fn sweep(&mut self, now: DateTime<Utc>) {
		while self
			.deadlines
			.first()
			.is_some_and(|(deadline, _)| *deadline <= now)
		{
			let (_, token) = self
				.deadlines
				.pop_first()
				.expect("first checked under lock");
			self.entries.remove(&token);
			self.reclaimed = self.reclaimed.saturating_add(1);
		}
	}
}

#[derive(Clone, Copy, Debug)]
pub struct CapabilityStats {
	pub live: usize,
	pub rejected: u64,
	pub reclaimed: u64,
}

/// Single-use grants. Both indexes are bounded, including after early consumption.
/// Reclaim lazily on access in deadline order; idle brokers have no background task.
pub struct CapabilityBroker {
	capacity: usize,
	capabilities: Mutex<Outstanding>,
}

impl Default for CapabilityBroker {
	fn default() -> Self {
		Self::with_capacity(4096)
	}
}

impl CapabilityBroker {
	pub fn with_capacity(capacity: usize) -> Self {
		Self {
			capacity,
			capabilities: Mutex::default(),
		}
	}
	pub fn stats(&self) -> Result<CapabilityStats, CapabilityError> {
		let mut state = self
			.capabilities
			.lock()
			.map_err(|_| CapabilityError::Unavailable)?;
		state.sweep(Utc::now());
		Ok(CapabilityStats {
			live: state.entries.len(),
			rejected: state.rejected,
			reclaimed: state.reclaimed,
		})
	}

	pub fn issue(
		&self,
		request: &ActionRequest,
		arguments: &serde_json::Value,
		ttl: Duration,
	) -> Result<Capability, CapabilityError> {
		self.issue_until(
			request,
			arguments,
			Utc::now()
				.checked_add_signed(ttl)
				.ok_or(CapabilityError::Expired)?,
		)
	}

	pub(crate) fn issue_until(
		&self,
		request: &ActionRequest,
		arguments: &serde_json::Value,
		expires_at: DateTime<Utc>,
	) -> Result<Capability, CapabilityError> {
		let capability = Capability {
			token: Uuid::new_v4().to_string(),
			request_id: request.request_id.clone(),
			subject: request.subject.clone(),
			action: request.action.clone(),
			resource: request.resource.clone(),
			arguments_hash: arguments_hash(arguments),
			expires_at,
		};
		let mut state = self
			.capabilities
			.lock()
			.map_err(|_| CapabilityError::Unavailable)?;
		let now = Utc::now();
		state.sweep(now);
		if expires_at <= now {
			return Err(CapabilityError::Expired);
		}
		if state.entries.len() >= self.capacity {
			state.rejected = state.rejected.saturating_add(1);
			return Err(CapabilityError::Capacity);
		}
		if state.entries.contains_key(&capability.token) {
			return Err(CapabilityError::Unavailable);
		}
		state
			.deadlines
			.insert((expires_at, capability.token.clone()));
		state
			.entries
			.insert(capability.token.clone(), capability.clone());
		Ok(capability)
	}

	pub fn consume(
		&self,
		token: &str,
		request: &ActionRequest,
		arguments: &serde_json::Value,
	) -> Result<Capability, CapabilityError> {
		// Remove before validation so a capability is single-use even after a failed replay.
		let capability = {
			let mut state = self
				.capabilities
				.lock()
				.map_err(|_| CapabilityError::Unavailable)?;
			let entry = state.entries.remove(token);
			if let Some(c) = &entry {
				state.deadlines.remove(&(c.expires_at, c.token.clone()));
			}
			state.sweep(Utc::now());
			entry.ok_or(CapabilityError::NotFound)?
		};
		if Utc::now() >= capability.expires_at {
			return Err(CapabilityError::Expired);
		}
		if capability.request_id != request.request_id
			|| capability.subject != request.subject
			|| capability.action != request.action
			|| capability.resource != request.resource
		{
			return Err(CapabilityError::RequestMismatch);
		}
		if capability.arguments_hash != arguments_hash(arguments) {
			return Err(CapabilityError::ArgumentsMismatch);
		}
		Ok(capability)
	}
}

/// Hashes the exact structured Tool arguments bound to an approval or capability.
pub fn arguments_hash(arguments: &serde_json::Value) -> String {
	let bytes = serde_json::to_vec(arguments).expect("JSON values serialize");
	Sha256::digest(bytes)
		.iter()
		.map(|byte| format!("{byte:02x}"))
		.collect()
}

#[cfg(test)]
mod broker_limits {
	use super::*;
	#[test]
	fn capacity_and_ordered_reclamation() {
		let broker = CapabilityBroker::with_capacity(2);
		let r = tool_invoke("r", None, None, "echo");
		let a = serde_json::json!({});
		let keep = broker.issue(&r, &a, Duration::seconds(60)).unwrap();
		let short = broker.issue(&r, &a, Duration::seconds(10)).unwrap();
		assert_eq!(
			broker.issue(&r, &a, Duration::seconds(60)),
			Err(CapabilityError::Capacity)
		);
		broker.capabilities.lock().unwrap().sweep(short.expires_at);
		let stats = broker.stats().unwrap();
		assert_eq!((stats.live, stats.rejected, stats.reclaimed), (1, 1, 1));
		broker.consume(&keep.token, &r, &a).unwrap();
		assert!(broker.capabilities.lock().unwrap().deadlines.is_empty());
	}
	#[test]
	fn concurrent_issuance_cannot_exceed_limit() {
		let broker = CapabilityBroker::with_capacity(4);
		std::thread::scope(|scope| {
			for _ in 0..16 {
				scope.spawn(|| {
					let r = tool_invoke("r", None, None, "echo");
					let _ = broker.issue(&r, &serde_json::json!({}), Duration::seconds(60));
				});
			}
		});
		let stats = broker.stats().unwrap();
		assert_eq!((stats.live, stats.rejected), (4, 12));
	}
}
