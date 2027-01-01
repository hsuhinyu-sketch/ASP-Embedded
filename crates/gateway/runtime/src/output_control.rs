//! Output controls run after authorization. Only classification and disposition enter audit.
use crate::security_events::{SecurityEventKind, SecurityTimelineEvent};
use security_integration_runtime::{SecurityConfig, output::Policy};
use security_types::{ActionType, DataClassification, DecisionEffect};
use serde_json::{Value, json};
use std::sync::Arc;

#[derive(Clone, Copy, Debug)]
pub(crate) enum Scope {
	Model,
	Tool,
	Artifact,
}
impl Scope {
	fn policy(self, config: &SecurityConfig) -> Option<&Policy> {
		let output = config.output_control.as_ref()?;
		match self {
			Self::Model => output.model_response.as_ref(),
			Self::Tool => output.tool_result.as_ref(),
			Self::Artifact => output.agent_artifact.as_ref(),
		}
	}
}
#[derive(Clone, Debug)]
pub(crate) struct Inspection {
	scope: Scope,
	config: Arc<SecurityConfig>,
	request_id: String,
}
impl Inspection {
	pub(crate) fn bind(scope: Scope, config: &Arc<SecurityConfig>, request_id: &str) -> Option<Self> {
		scope.policy(config)?;
		Some(Self {
			scope,
			config: config.clone(),
			request_id: request_id.into(),
		})
	}
	fn policy(&self) -> &Policy {
		self
			.scope
			.policy(&self.config)
			.expect("bound immutable output policy")
	}
	pub(crate) fn json(&self, value: Option<&Value>) -> bool {
		self.decide(value.and_then(|v| self.policy().json(v)), false)
	}
	fn decide(&self, class: Option<DataClassification>, streaming: bool) -> bool {
		let max = self.policy().max_classification;
		let allowed = class.is_some_and(|c| c <= max);
		let (action, resource, scope) = match self.scope {
			Scope::Model => (ActionType::ModelInvoke, "Model", "modelResponse"),
			Scope::Tool => (ActionType::ToolInvoke, "Tool", "toolResult"),
			Scope::Artifact => (
				ActionType::AgentArtifactRead,
				"AgentArtifact",
				"agentArtifact",
			),
		};
		let event = SecurityTimelineEvent {
			sequence: 0,
			kind: SecurityEventKind::OutputInspection,
			request_id: self.request_id.clone(),
			timestamp: chrono::Utc::now(),
			user_id: None,
			agent_id: None,
			tenant_id: None,
			delegation_id: None,
			action: format!("{action:?}:output"),
			resource_type: resource.into(),
			resource_id: scope.into(),
			policy_id: None,
			policy_version: None,
			decision: Some(if allowed {
				DecisionEffect::Allow
			} else {
				DecisionEffect::Deny
			}),
			details: std::collections::BTreeMap::from([
				("scope".into(), json!(scope)),
				("classification".into(), json!(class)),
				("maxClassification".into(), json!(max)),
				("streamingWindow".into(), json!(streaming)),
			]),
		};
		let store = crate::security_events::store();
		let accepted = if self
			.config
			.required_audit
			.as_ref()
			.is_some_and(|a| a.action_types.contains(&action))
		{
			store.record_content_required(event).is_ok() && allowed
		} else {
			store.record(event);
			allowed
		};
		if !accepted {
			crate::execution_journal::blocked(&self.request_id);
		}
		accepted
	}
}

#[cfg(feature = "gateway-llm")]
#[async_trait::async_trait]
impl crate::llm::policy::StreamingEvaluator for Inspection {
	fn failure_mode(&self) -> crate::llm::policy::FailureMode {
		crate::llm::policy::FailureMode::FailClosed
	}
	async fn evaluate(
		&mut self,
		window: &str,
	) -> anyhow::Result<Option<crate::llm::policy::StreamingGuardrailOutcome>> {
		Ok((!self.decide(self.policy().text(window), true)).then(|| {
			crate::llm::policy::StreamingGuardrailOutcome::Blocked(bytes::Bytes::from_static(
				b"Output policy denied delivery",
			))
		}))
	}
}

#[cfg(feature = "gateway-llm")]
pub(crate) fn model(
	req: &crate::http::Request,
	policies: &crate::store::BackendPolicies,
	id: &str,
) -> Vec<Inspection> {
	let mut output = Vec::<Inspection>::new();
	for config in req
		.extensions()
		.get::<crate::proxy::RoutingGuards>()
		.into_iter()
		.flat_map(|g| g.0.iter().map(|guard| guard.output_config()))
		.chain(policies.security_audit.iter())
	{
		if !output.iter().any(|i| Arc::ptr_eq(&i.config, config))
			&& let Some(control) = Inspection::bind(Scope::Model, config, id)
		{
			output.push(control);
		}
	}
	output
}
