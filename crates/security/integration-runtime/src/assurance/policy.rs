//! Structural inspection is intentionally independent of live PDPs and request identity.
use crate::SecurityConfig;
use security_types::{
	ActionType, CoreOperation, DecisionEffect, OperationSelector, ResourceType, ScopeMismatch,
};
use serde::Serialize;

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) enum Source {
	Static,
	Dynamic,
	Delegation,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Conflict {
	source: Source,
	index: usize,
	#[serde(skip_serializing_if = "Option::is_none")]
	scope_index: Option<usize>,
	action: ActionType,
	reason: ScopeMismatch,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Coverage {
	pub action: ActionType,
	resource_type: ResourceType,
	allow_rules: usize,
	deny_rules: usize,
	tenant_bound_rules: usize,
	user_bound_rules: usize,
	agent_bound_rules: usize,
	dynamic_rules: usize,
	client_bound_dynamic_rules: usize,
	session_bound_dynamic_rules: usize,
	time_bound_dynamic_rules: usize,
	delegation_scopes: usize,
}

impl Coverage {
	pub fn missing(&self) -> bool {
		self.allow_rules == 0 && self.deny_rules == 0
	}

	pub fn inspect(
		op: CoreOperation,
		config: &SecurityConfig,
		conflicts: &mut Vec<Conflict>,
	) -> Self {
		let pipeline = &config.pipeline;
		let (action, resource_type, _) = op.contract();
		let mut covered = Self {
			action,
			resource_type,
			allow_rules: 0,
			deny_rules: 0,
			tenant_bound_rules: 0,
			user_bound_rules: 0,
			agent_bound_rules: 0,
			dynamic_rules: 0,
			client_bound_dynamic_rules: 0,
			session_bound_dynamic_rules: 0,
			time_bound_dynamic_rules: 0,
			delegation_scopes: 0,
		};
		let mut compatible = |selector: OperationSelector<'_>, source, index, scope_index| {
			match selector.check(op) {
				Ok(()) => true,
				Err(reason) => {
					// A wildcard may intentionally describe a different operation.
					if selector.action_type == Some(action) {
						conflicts.push(Conflict {
							source,
							index,
							scope_index,
							action,
							reason,
						});
					}
					false
				},
			}
		};
		for (i, p) in pipeline.policies.iter().enumerate() {
			if p.enabled && compatible(p.selector(), Source::Static, i, None) {
				match p.effect {
					DecisionEffect::Allow => covered.allow_rules += 1,
					DecisionEffect::Deny => covered.deny_rules += 1,
				}
				covered.tenant_bound_rules += usize::from(p.tenant_id.is_some());
				covered.user_bound_rules += usize::from(p.user_id.is_some());
				covered.agent_bound_rules += usize::from(p.agent_id.is_some());
			}
		}
		if let Some(dynamic) = pipeline
			.dynamic_authorization
			.as_ref()
			.filter(|_| config.remote_pdp.is_none())
		{
			for (i, d) in dynamic.policies.iter().enumerate() {
				if d.policy.enabled && compatible(d.policy.selector(), Source::Dynamic, i, None) {
					covered.dynamic_rules += 1;
					covered.client_bound_dynamic_rules += usize::from(d.client_id.is_some());
					covered.session_bound_dynamic_rules += usize::from(d.session_id.is_some());
					covered.time_bound_dynamic_rules +=
						usize::from(d.not_before.is_some() || d.expires_at.is_some());
				}
			}
		}
		for (i, grant) in pipeline.delegations.iter().enumerate() {
			for (j, scope) in grant.scopes.iter().enumerate() {
				if compatible(scope.selector(), Source::Delegation, i, Some(j)) {
					covered.delegation_scopes += 1;
				}
			}
		}
		covered
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::{SecurityConfig, assurance::Deployment};
	use security_pipeline::*;
	use serde_json::{Value, json};

	#[test]
	fn contracts_follow_real_request_constructors() {
		use CoreOperation::*;
		let identity = GatewayIdentity::default();
		for (op, r) in [
			(
				Model,
				model_invoke_for_identity("r", identity.clone(), "model"),
			),
			(
				Inference,
				inference_route_for_identity("r", identity.clone(), "endpoint"),
			),
			(
				Agent,
				agent_action_for_identity("r", identity.clone(), "agent", "message/send"),
			),
			(
				Agent,
				agent_invoke_for_identity("r", identity.clone(), "agent"),
			),
			(
				Tool,
				tool_invoke_for_identity("r", identity.clone(), "local/echo"),
			),
			(
				Ingest,
				knowledge_ingest_for_identity("r", identity.clone(), "document"),
			),
			(
				Retrieve,
				knowledge_retrieve_for_identity("r", identity, "corpus"),
			),
		] {
			let selector = OperationSelector {
				action_type: Some(r.action.action_type),
				action_name: Some(&r.action.name),
				resource_id: Some(&r.resource.id),
				resource_type: Some(r.resource.resource_type),
			};
			assert!(selector.matches(&r));
			assert_eq!(selector.check(op), Ok(()));
			assert!(
				!OperationSelector {
					resource_id: Some("*"),
					..selector
				}
				.matches(&r)
			);
		}
	}

	fn evaluate(input: Value) -> (bool, Value) {
		let config: SecurityConfig = serde_json::from_value(input).unwrap();
		let (checks, data) = Deployment {
			llm: true,
			mcp: true,
			..Default::default()
		}
		.assess(Some(&config));
		(
			checks.iter().find(|c| c.id == "B05").unwrap().satisfied(),
			data,
		)
	}

	#[test]
	fn coverage_distinguishes_deny_and_ignores_disabled_or_unrelated_rules() {
		let (ok, data) = evaluate(json!({"policies":[
				{"id":"p","enabled":true,"effect":"deny","resourceType":"model","tenantId":"private-tenant"},
				{"id":"q","enabled":true,"effect":"allow","actionType":"toolInvoke","actionName":"echo","resourceId":"echo"},
				{"id":"x","enabled":false,"effect":"deny","actionType":"toolInvoke","resourceType":"model"}
		]}));
		assert!(ok);
		let model = &data["policyCoverage"][0];
		assert_eq!(model["allowRules"], 0);
		assert_eq!(model["denyRules"], 1);
		assert_eq!(model["tenantBoundRules"], 1);
		assert_eq!(data["policyCoverage"][1]["allowRules"], 1);
		assert!(!data.to_string().contains("private-tenant"));
		let (ok, data) = evaluate(json!({"policies":[
				{"id":"p","enabled":true,"effect":"allow","resourceType":"model"}
		]}));
		assert!(!ok);
		assert_eq!(data["missingPolicy"], json!(["toolInvoke"]));
		assert_eq!(data["policyConflicts"], json!([]));
	}

	#[test]
	fn explicit_mismatches_are_redacted_even_with_matching_static_coverage() {
		let (ok, data) = evaluate(json!({
				"policies":[{"id":"all","enabled":true,"effect":"allow"},
						{"id":"private-id","enabled":true,"effect":"deny","actionType":"modelInvoke","resourceType":"agent"}],
				"dynamicAuthorization":{"policyVersion":"v1","policies":[
						{"id":"d","enabled":true,"effect":"allow","actionType":"modelInvoke","actionName":"private-method"}]},
				"delegations":[{"id":"g","userId":"u","agentId":"a","scopes":[
						{"actionType":"toolInvoke","actionName":"echo","resourceId":"private-tool"}]}]
		}));
		assert!(!ok);
		assert_eq!(data["missingPolicy"], json!([]));
		assert!(!data.to_string().contains("private-"));
		assert_eq!(
			data["policyConflicts"],
			json!([
					{"source":"static","index":1,"action":"modelInvoke","reason":"resourceType"},
					{"source":"dynamic","index":0,"action":"modelInvoke","reason":"actionName"},
					{"source":"delegation","index":0,"scopeIndex":0,"action":"toolInvoke","reason":"toolIdentity"}
			])
		);
	}

	#[test]
	fn supplementary_controls_never_supply_static_coverage() {
		let (ok, data) = evaluate(json!({
				"dynamicAuthorization":{"policyVersion":"v1","policies":[
						{"id":"d","enabled":true,"effect":"allow","actionType":"modelInvoke"}]},
				"delegations":[{"id":"g","userId":"u","agentId":"a","scopes":[{"actionType":"toolInvoke"}]}]
		}));
		assert!(!ok);
		assert_eq!(data["missingPolicy"], json!(["modelInvoke", "toolInvoke"]));
		assert_eq!(data["policyCoverage"][0]["dynamicRules"], 1);
		assert_eq!(data["policyCoverage"][1]["delegationScopes"], 1);
	}
}
