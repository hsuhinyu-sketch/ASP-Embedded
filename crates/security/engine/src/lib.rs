use security_policy::{Policy, classify};
use security_types::{ActionRequest, Decision};

pub fn decide(policies: &[Policy], request: &ActionRequest) -> Decision {
	let selection = classify(policies, request);
	Decision {
		approval: None,
		request_id: request.request_id.clone(),
		effect: selection.outcome.effect(),
		policy_id: selection.rule.map(|p| p.id.clone()),
		policy_version: None,
		expires_at: None,
	}
}
