//! Redacted, declaration-only view. Never emit caller-selected identifiers or match values.
use super::policy::Source;
use crate::{SecurityConfig, config_identity::fingerprint};
use security_types::{CoreOperation, OperationSelector};
use serde_json::{Value, json};

pub(super) fn inspect(config: &SecurityConfig, operations: &[CoreOperation]) -> Value {
	let matches = |selector: OperationSelector<'_>| {
		operations
			.iter()
			.copied()
			.filter(|op| selector.check(*op).is_ok())
			.map(|op| op.contract().0)
			.collect::<Vec<_>>()
	};
	let mut rules = Vec::new();
	for (index, rule) in config.pipeline.policies.iter().enumerate() {
		rules.push(json!({
			"source": Source::Static, "index": index, "sha256": fingerprint(rule),
			"actionType": rule.action_type, "resourceType": rule.resource_type,
			"enabled": rule.enabled, "effect": rule.effect, "priority": rule.priority,
			"compatibleActions": matches(rule.selector())
		}));
	}
	if let Some(dynamic) = &config.pipeline.dynamic_authorization {
		for (index, rule) in dynamic.policies.iter().enumerate() {
			rules.push(json!({
				"source": Source::Dynamic, "index": index, "sha256": fingerprint(rule),
				"actionType": rule.policy.action_type, "resourceType": rule.policy.resource_type,
				"local": config.remote_pdp.is_none(), "enabled": rule.policy.enabled,
				"effect": rule.policy.effect, "priority": rule.policy.priority,
				"compatibleActions": matches(rule.policy.selector())
			}));
		}
	}
	for (index, grant) in config.pipeline.delegations.iter().enumerate() {
		let actions = operations
			.iter()
			.copied()
			.filter(|op| {
				grant
					.scopes
					.iter()
					.any(|scope| scope.selector().check(*op).is_ok())
			})
			.map(|op| op.contract().0)
			.collect::<Vec<_>>();
		rules.push(json!({
			"source": Source::Delegation, "index": index, "sha256": fingerprint(grant),
			"scopes": grant.scopes.iter().map(|s| json!({
				"actionType": s.action_type, "resourceType": s.resource_type
			})).collect::<Vec<_>>(),
			"compatibleActions": actions
		}));
	}
	json!({"version":1,"sha256":config.policy_version(),"rules":rules})
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::assurance::Deployment;

	#[test]
	fn policy_hash_is_stable_across_keys_and_invalidated_on_mutation() {
		let input =
			r#"{"policies":[{"id":"private","enabled":true,"effect":"allow"}],"mode":"enforce"}"#;
		let original: SecurityConfig = serde_json::from_str(input).unwrap();
		let other: SecurityConfig = serde_json::from_str(
			r#"{"mode":"enforce", "policies":[{"effect":"allow","enabled":true,"id":"private"}]}"#,
		)
		.unwrap();
		let version = original.policy_version().unwrap();
		assert_eq!(version.len(), 64);
		assert_eq!(other.policy_version(), Some(version));
		let mut changed = original.clone();
		changed.pipeline.policies[0].priority = 7;
		assert_ne!(changed.policy_version(), Some(version));
		changed.pipeline.policies[0].priority = 0;
		assert_eq!(changed.policy_version(), Some(version));
		changed.mode = crate::SecurityMode::Shadow;
		assert_ne!(changed.policy_version(), Some(version));
		assert_eq!(original.policy_version(), Some(version));
	}

	#[test]
	fn all_protocols_share_contracts_without_exposing_values() {
		let config: SecurityConfig = serde_json::from_value(json!({
            "policies":[{"id":"private-id","effect":"allow","enabled":true,"tenantId":"private-tenant"},
                         {"id":"other","enabled":false,"effect":"deny","actionType":"agentInvoke"}],
            "dynamicAuthorization":{"policyVersion":"private-v","policies":[
                {"id":"d","enabled":true,"effect":"allow","actionType":"toolInvoke","clientId":"private-client"}]},
            "delegations":[{"id":"private-grant","userId":"u","agentId":"a","scopes":[{"actionType":"knowledgeRetrieve"}]}]
        })).unwrap();
		let (_, controls) = Deployment {
			llm: true,
			inference: true,
			mcp: true,
			a2a: true,
			rag: true,
			..Default::default()
		}
		.assess(Some(&config));
		let snapshot = &controls["policySnapshot"];
		assert!(!snapshot.to_string().contains("private"));
		let rules = &snapshot["rules"];
		assert_eq!(rules[0]["compatibleActions"], controls["actions"]);
		assert_eq!(rules[0]["compatibleActions"].as_array().unwrap().len(), 6);
		assert_eq!(rules[1]["enabled"], false);
		assert_eq!(rules[2]["compatibleActions"], json!(["toolInvoke"]));
		assert_eq!(rules[3]["compatibleActions"], json!(["knowledgeRetrieve"]));
		assert_eq!(snapshot["sha256"], config.policy_version().unwrap());
	}
}
