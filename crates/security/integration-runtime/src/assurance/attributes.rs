//! Inspect declarations without logging attribute values, evaluating a subject or contacting a PDP.
use super::policy::Source;
use crate::SecurityConfig;
use security_types::{AttributeSelector, DecisionEffect, OperationSelector, ValidityWindow};
use serde::Serialize;
use std::collections::HashMap;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
enum Issue {
	EmptyId,
	DuplicateId,
	EmptyAttribute,
	InvalidInterval,
	DenyOverridesAllow,
	DuplicateRule,
	CoveredByDeny,
	CoveredByPrecedence,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Finding {
	source: Source,
	index: usize,
	reason: Issue,
	#[serde(skip_serializing_if = "Option::is_none")]
	field: Option<&'static str>,
	#[serde(skip_serializing_if = "Option::is_none")]
	related_index: Option<usize>,
}

#[derive(Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub(super) struct Review {
	errors: Vec<Finding>,
	warnings: Vec<Finding>,
	dynamic_source: &'static str,
	unchecked_local_rules: usize,
	coverage_truncated: bool,
}

#[derive(Clone, Copy)]
struct Rule<'a> {
	index: usize,
	id: &'a str,
	attributes: AttributeSelector<'a>,
	validity: ValidityWindow,
	policy: Option<(OperationSelector<'a>, DecisionEffect, i32)>,
}

impl Rule<'_> {
	// Only prove containment when every constrained field is identical and the
	// covering interval contains the entire narrower interval.
	fn covers(&self, other: &Self) -> bool {
		let (Some((a, _, _)), Some((b, _, _))) = (self.policy, other.policy) else {
			return false;
		};
		let (x, y) = (self.attributes, other.attributes);
		let (v, w) = (self.validity, other.validity);
		fn includes<T: Eq>(wide: Option<T>, narrow: Option<T>) -> bool {
			wide.is_none() || wide == narrow
		}
		!v.is_empty()
			&& !w.is_empty()
			&& includes(a.action_type, b.action_type)
			&& includes(a.resource_type, b.resource_type)
			&& includes(a.action_name, b.action_name)
			&& includes(a.resource_id, b.resource_id)
			&& includes(x.tenant, y.tenant)
			&& includes(x.user, y.user)
			&& includes(x.agent, y.agent)
			&& includes(x.client, y.client)
			&& includes(x.session, y.session)
			&& includes(x.delegation, y.delegation)
			&& v
				.not_before
				.is_none_or(|start| w.not_before.is_some_and(|t| start <= t))
			&& v
				.expires_at
				.is_none_or(|end| w.expires_at.is_some_and(|t| end >= t))
	}
}

impl Review {
	pub fn valid(&self) -> bool {
		self.errors.is_empty()
	}

	pub fn inspect(config: &SecurityConfig) -> Self {
		let p = &config.pipeline;
		let mut review = Self {
			dynamic_source: "disabled",
			..Default::default()
		};
		review.layer(
			Source::Static,
			p.policies
				.iter()
				.enumerate()
				.filter(|(_, rule)| rule.enabled)
				.map(|(index, rule)| Rule {
					index,
					id: &rule.id,
					attributes: rule.attributes(),
					validity: ValidityWindow::default(),
					policy: Some((rule.selector(), rule.effect, rule.priority)),
				}),
		);
		if let Some(dynamic) = &p.dynamic_authorization {
			if config.remote_pdp.is_some() {
				review.dynamic_source = "remote";
				review.unchecked_local_rules = dynamic.policies.iter().filter(|d| d.policy.enabled).count();
			} else {
				review.dynamic_source = "local";
				review.layer(
					Source::Dynamic,
					dynamic
						.policies
						.iter()
						.enumerate()
						.filter(|(_, d)| d.policy.enabled)
						.map(|(index, d)| Rule {
							index,
							id: &d.policy.id,
							attributes: d.attributes(),
							validity: d.validity(),
							policy: Some((d.policy.selector(), d.policy.effect, d.policy.priority)),
						}),
				);
			}
		}
		review.layer(
			Source::Delegation,
			p.delegations.iter().enumerate().map(|(index, g)| Rule {
				index,
				id: &g.id,
				attributes: g.attributes(),
				validity: g.validity(),
				policy: None,
			}),
		);
		review
	}

	fn layer<'a>(&mut self, source: Source, rules: impl Iterator<Item = Rule<'a>>) {
		let mut ids = HashMap::new();
		// Exact duplicates remain linear even if the containment scan reaches its limit.
		let mut comparisons = Vec::new();
		let mut effects = HashMap::new();
		for rule in rules {
			let index = rule.index;
			let finding = |reason, field, related_index| Finding {
				source,
				index,
				reason,
				field,
				related_index,
			};
			if rule.id.trim().is_empty() {
				self.errors.push(finding(Issue::EmptyId, None, None));
			} else if let Some(previous) = ids.insert(rule.id, index) {
				self
					.errors
					.push(finding(Issue::DuplicateId, None, Some(previous)));
			}
			let a = rule.attributes;
			for (field, value) in [
				("tenantId", a.tenant),
				("userId", a.user),
				("agentId", a.agent),
				("clientId", a.client),
				("sessionId", a.session),
			] {
				if value.is_some_and(|v| v.trim().is_empty()) {
					self
						.errors
						.push(finding(Issue::EmptyAttribute, Some(field), None));
				}
			}
			if rule.validity.is_empty() {
				self
					.errors
					.push(finding(Issue::InvalidInterval, None, None));
			}
			if let Some((selector, effect, _)) = rule.policy {
				comparisons.push(rule);
				let (allow, deny) = effects
					.entry((a, selector, rule.validity))
					.or_insert((None, None));
				let (current, other) = match effect {
					DecisionEffect::Allow => (allow, deny),
					DecisionEffect::Deny => (deny, allow),
				};
				if let Some(previous) = *current {
					self
						.warnings
						.push(finding(Issue::DuplicateRule, None, Some(previous)));
				} else {
					if let Some(previous) = *other {
						self
							.warnings
							.push(finding(Issue::DenyOverridesAllow, None, Some(previous)));
					}
					*current = Some(index);
				}
			}
		}
		// Emit at most one strict containment witness per rule, within this layer.
		let mut remaining = 100_000usize;
		for narrow in &comparisons {
			let (_, effect, priority) = narrow.policy.unwrap();
			for wide in &comparisons {
				if wide.index == narrow.index {
					continue;
				}
				if remaining == 0 {
					self.coverage_truncated = true;
					return;
				}
				remaining -= 1;
				let (_, other, rank) = wide.policy.unwrap();
				let reason = if other == DecisionEffect::Deny && effect == DecisionEffect::Allow {
					Issue::CoveredByDeny
				} else if other == effect
					&& (rank > priority || rank == priority && wide.index < narrow.index)
				{
					Issue::CoveredByPrecedence
				} else {
					continue;
				};
				if wide.covers(narrow) && !narrow.covers(wide) {
					self.warnings.push(Finding {
						source,
						index: narrow.index,
						reason,
						field: None,
						related_index: Some(wide.index),
					});
					break;
				}
			}
		}
	}
}

#[cfg(test)]
mod tests {
	use crate::{SecurityConfig, assurance::Deployment};
	use serde_json::{Value, json};

	fn inspect(input: Value) -> (bool, Value) {
		let cfg: SecurityConfig = serde_json::from_value(input).unwrap();
		let (checks, data) = Deployment {
			llm: true,
			..Default::default()
		}
		.assess(Some(&cfg));
		(
			checks.iter().find(|c| c.id == "B05").unwrap().satisfied(),
			data,
		)
	}

	#[test]
	fn invalid_attributes_intervals_and_duplicate_ids_are_redacted() {
		let (passed, data) = inspect(json!({
				"policies":[{"id":"private-name","effect":"allow","enabled":true},
						{"id":"private-name","effect":"deny","tenantId":" ","enabled":true}],
				"dynamicAuthorization":{"policyVersion":"v1","policies":[
						{"id":"private-name","effect":"allow","enabled":true,"clientId":"private-client","sessionId":"",
						 "notBefore":"2026-01-01T00:00:00Z","expiresAt":"2026-01-01T00:00:00Z"}]},
				"delegations":[{"id":" ","userId":"private-user","agentId":"a","scopes":[],
						"notBefore":"2026-02-01T00:00:00Z","expiresAt":"2026-01-01T00:00:00Z"}]
		}));
		assert!(!passed);
		assert!(!data.to_string().contains("private-"));
		let errors = &data["attributeReview"]["errors"];
		assert_eq!(errors.as_array().unwrap().len(), 6);
		assert_eq!(
			errors[0],
			json!({"source":"static","index":1,"reason":"duplicateId","relatedIndex":0})
		);
		assert_eq!(errors[1]["field"], "tenantId");
		assert_eq!(errors[2]["field"], "sessionId");
		assert_eq!(errors[3]["reason"], "invalidInterval");
		assert_eq!(errors[4]["reason"], "emptyId");
		assert_eq!(errors[5]["source"], "delegation");
	}

	#[test]
	fn equal_and_strictly_contained_conditions_have_distinct_warnings() {
		let (passed, data) = inspect(json!({
				"policies":[{"id":"p","enabled":true,"effect":"allow"},
						{"id":"p","enabled":false,"effect":"deny"},
						{"id":"q","enabled":true,"effect":"deny","tenantId":"other"}],
				"dynamicAuthorization":{"policyVersion":"v1","policies":[
						{"id":"p","enabled":true,"effect":"deny","clientId":"c"},
						{"id":"q","enabled":true,"effect":"allow","sessionId":"s"},
						{"id":"r","enabled":true,"effect":"allow","clientId":"c","priority":99},
						{"id":"s","enabled":true,"effect":"allow","clientId":"c","notBefore":"2026-01-01T00:00:00Z"}]}
		}));
		assert!(passed);
		assert_eq!(
			data["attributeReview"]["warnings"],
			json!([
            {"source":"dynamic","index":2,"reason":"denyOverridesAllow","relatedIndex":0},
            {"source":"dynamic","index":3,"reason":"coveredByDeny","relatedIndex":0}])
		);
		let stats = &data["policyCoverage"][0];
		assert_eq!(stats["clientBoundDynamicRules"], 3);
		assert_eq!(stats["sessionBoundDynamicRules"], 1);
		assert_eq!(stats["timeBoundDynamicRules"], 1);
	}

	#[test]
	fn duplicates_and_strict_containment_are_advisory() {
		let (passed, data) = inspect(json!({"policies":[
				{"id":"a","enabled":true,"effect":"allow","priority":5},
				{"id":"b","enabled":true,"effect":"allow","priority":5},
				{"id":"c","enabled":true,"effect":"allow","actionType":"modelInvoke"},
				{"id":"d","enabled":true,"effect":"deny","tenantId":"t"},
				{"id":"e","enabled":true,"effect":"allow","priority":99,"tenantId":"t","userId":"u"},
				{"id":"f","enabled":true,"effect":"allow","priority":99,"tenantId":"other"}
		]}));
		assert!(passed);
		let review = &data["attributeReview"];
		assert_eq!(review["coverageTruncated"], false);
		assert_eq!(
			review["warnings"],
			json!([
					{"source":"static","index":1,"reason":"duplicateRule","relatedIndex":0},
					{"source":"static","index":2,"reason":"coveredByPrecedence","relatedIndex":0},
					{"source":"static","index":4,"reason":"coveredByDeny","relatedIndex":3}
			])
		);
	}

	#[test]
	fn dynamic_coverage_requires_full_interval_and_matching_client() {
		let (_, data) = inspect(
			json!({"dynamicAuthorization":{"policyVersion":"v1","policies":[
					{"id":"d","enabled":true,"effect":"deny","clientId":"c","expiresAt":"2030-01-01T00:00:00Z"},
					{"id":"a","enabled":true,"effect":"allow","clientId":"c","sessionId":"s"},
					{"id":"b","enabled":true,"effect":"allow","clientId":"x","expiresAt":"2029-01-01T00:00:00Z"},
					{"id":"e","enabled":true,"effect":"allow","clientId":"c","expiresAt":"2029-01-01T00:00:00Z"}
			]}}),
		);
		assert_eq!(
			data["attributeReview"]["warnings"],
			json!([
					{"source":"dynamic","index":3,"reason":"coveredByDeny","relatedIndex":0}
			])
		);
	}

	#[test]
	fn bounded_scan_reports_truncation_without_skipping_id_checks() {
		let mut rules: Vec<_> = (0..320)
			.map(|i| {
				json!({
						"id":i.to_string(),"tenantId":i.to_string(),"effect":"allow","enabled":true
				})
			})
			.collect();
		rules.push(rules[0].clone());
		let (passed, data) = inspect(json!({"policies":rules}));
		assert!(!passed);
		assert_eq!(data["attributeReview"]["coverageTruncated"], true);
		assert_eq!(
			data["attributeReview"]["errors"][0]["reason"],
			"duplicateId"
		);
	}

	#[test]
	fn remote_pdp_is_never_reported_as_local_coverage() {
		let (passed, data) = inspect(json!({
				"policies":[{"id":"p","enabled":true,"effect":"allow"}],
				"remotePdp":{"endpoint":"https://private-pdp.invalid"},
				"dynamicAuthorization":{"policyVersion":"v1","policies":[
						{"id":"local","actionType":"modelInvoke","resourceType":"agent","enabled":true,"effect":"deny"}]}
		}));
		assert!(passed);
		assert_eq!(data["attributeReview"]["dynamicSource"], "remote");
		assert_eq!(data["attributeReview"]["uncheckedLocalRules"], 1);
		assert_eq!(data["policyCoverage"][0]["dynamicRules"], 0);
		assert!(!data.to_string().contains("private-pdp"));
	}
}
