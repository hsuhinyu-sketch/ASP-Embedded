use security_types::{
	ActionRequest, ActionType, AttributeSelector, DecisionEffect, OperationSelector, ResourceType,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Policy {
	pub id: String,
	#[serde(default)]
	pub priority: i32,
	pub tenant_id: Option<String>,
	pub user_id: Option<String>,
	pub agent_id: Option<String>,
	pub action_type: Option<ActionType>,
	pub action_name: Option<String>,
	pub resource_id: Option<String>,
	pub resource_type: Option<ResourceType>,
	pub effect: DecisionEffect,
	pub enabled: bool,
}

impl Policy {
	pub fn matches(&self, request: &ActionRequest) -> bool {
		self.enabled && self.attributes().matches(request) && self.selector().matches(request)
	}

	pub fn attributes(&self) -> AttributeSelector<'_> {
		AttributeSelector {
			tenant: self.tenant_id.as_deref(),
			user: self.user_id.as_deref(),
			agent: self.agent_id.as_deref(),
			..Default::default()
		}
	}

	pub fn selector(&self) -> OperationSelector<'_> {
		OperationSelector {
			action_type: self.action_type,
			action_name: self.action_name.as_deref(),
			resource_type: self.resource_type,
			resource_id: self.resource_id.as_deref(),
		}
	}
}

/// Classification at one policy stage, before any later controls or audit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum RuleOutcome {
	Allow,
	ExplicitDeny,
	DefaultDeny,
}

impl RuleOutcome {
	pub fn effect(self) -> DecisionEffect {
		match self {
			Self::Allow => DecisionEffect::Allow,
			Self::ExplicitDeny | Self::DefaultDeny => DecisionEffect::Deny,
		}
	}
}

pub struct Selection<'a, T> {
	pub outcome: RuleOutcome,
	pub rule: Option<&'a T>,
}

/// Deny overrides allow. Within the same effect the first highest priority rule wins.
/// The caller supplies only matching rules and keeps the original rule metadata.
pub fn select<'a, T: 'a>(
	matching: impl Iterator<Item = &'a T>,
	policy: impl Fn(&T) -> &Policy,
) -> Selection<'a, T> {
	let mut selected = None;
	let mut rank = None;
	for rule in matching {
		let p = policy(rule);
		let candidate = (p.effect == DecisionEffect::Deny, p.priority);
		if rank.is_none_or(|best| candidate > best) {
			selected = Some(rule);
			rank = Some(candidate);
		}
	}
	let outcome = match rank {
		Some((true, _)) => RuleOutcome::ExplicitDeny,
		Some((false, _)) => RuleOutcome::Allow,
		None => RuleOutcome::DefaultDeny,
	};
	Selection {
		outcome,
		rule: selected,
	}
}

pub fn classify<'a>(policies: &'a [Policy], request: &ActionRequest) -> Selection<'a, Policy> {
	select(policies.iter().filter(|p| p.matches(request)), |p| p)
}

pub fn evaluate<'a>(policies: &'a [Policy], request: &ActionRequest) -> Option<&'a Policy> {
	classify(policies, request).rule
}
