//! Static deployment facts only. Never evaluates policies or issues credentials.
use crate::{SecurityConfig, SecurityMode, a2a_objects::TaskStoreConfig};
mod attributes;
mod policy;
mod snapshot;
use security_types::CoreOperation;
use serde_json::{Value, json};

#[derive(Default)]
pub struct Deployment {
	pub llm: bool,
	pub inference: bool,
	pub mcp: bool,
	pub a2a: bool,
	pub rag: bool,
	pub rag_egress: bool,
	pub journal: bool,
	pub strict_auth: Option<bool>,
}

#[derive(serde::Serialize)]
pub struct Check {
	pub id: &'static str,
	pub status: &'static str,
	pub required: bool,
}

impl Check {
	pub fn new(id: &'static str, required: bool, applicable: bool, result: Option<bool>) -> Self {
		let status = match (applicable, result) {
			(false, _) => "not_applicable",
			(_, None) => "unknown",
			(_, Some(true)) => "pass",
			(_, Some(false)) if required => "fail",
			_ => "warning",
		};
		Self {
			id,
			status,
			required,
		}
	}
	pub fn satisfied(&self) -> bool {
		!self.required || matches!(self.status, "pass" | "not_applicable")
	}
}

impl Deployment {
	pub fn assess(&self, declaration: Option<&SecurityConfig>) -> (Vec<Check>, Value) {
		use CoreOperation::*;
		let empty = SecurityConfig::default();
		let s = declaration.unwrap_or(&empty);
		let identity = s.pipeline.required_identity.as_ref();
		let flow = s.cross_component.as_ref();
		let review = attributes::Review::inspect(s);
		let mut conflicts = Vec::new();
		let operations: Vec<_> = [
			(self.llm, Model),
			(self.inference, Inference),
			(self.mcp, Tool),
			(self.a2a, Agent),
			(self.rag, Ingest),
			(self.rag, Retrieve),
		]
		.into_iter()
		.filter(|(enabled, _)| *enabled)
		.map(|(_, op)| op)
		.collect();
		let coverage: Vec<_> = operations
			.iter()
			.copied()
			.map(|op| policy::Coverage::inspect(op, s, &mut conflicts))
			.collect();
		let actions: Vec<_> = coverage.iter().map(|c| c.action).collect();
		let missing_audit: Vec<_> = actions
			.iter()
			.filter(|action| {
				!s.required_audit
					.as_ref()
					.is_some_and(|a| a.action_types.contains(action))
			})
			.collect();
		let missing_policy: Vec<_> = coverage
			.iter()
			.filter(|c| c.missing())
			.map(|c| c.action)
			.collect();
		let destinations: Vec<_> = s
			.data_egress
			.iter()
			.chain(flow.into_iter().flat_map(|f| &f.destinations))
			.collect();
		let outbound = self.llm || self.mcp || self.a2a;
		let egress = (!self.rag || self.rag_egress)
			&& (!outbound || !destinations.is_empty())
			&& (!self.llm
				|| destinations
					.iter()
					.any(|d| !d.model_destinations.is_empty()))
			&& (!self.inference
				|| destinations
					.iter()
					.any(|d| !d.inference_destinations.is_empty()))
			&& (!self.mcp || destinations.iter().any(|d| !d.tool_destinations.is_empty()))
			&& (!self.a2a
				|| destinations
					.iter()
					.any(|d| !d.agent_destinations.is_empty()));
		let contexts = flow.map(|f| {
			if f.sqlite.is_some() {
				"sqlite"
			} else if f.storage.is_some() {
				"journal"
			} else {
				"memory"
			}
		});
		let tasks = s.a2a_objects.as_ref().map(|a| match &a.storage {
			TaskStoreConfig::Memory { .. } => "memory",
			TaskStoreConfig::Sqlite { .. } => "sqlite",
		});
		let approval = !s.pipeline.required_tool_approvals.is_empty() && s.approval.is_some();
		let pii_active = crate::pii::active(s.pii.as_ref());
		#[cfg(feature = "pii")]
		let pii_mode = s.pii.as_ref().filter(|_| pii_active).map(|p| &p.mode);
		#[cfg(not(feature = "pii"))]
		let pii_mode: Option<&str> = None;
		let pii_mode = json!(pii_mode);
		let checks = vec![
			Check::new("B02", true, true, Some(s.mode == SecurityMode::Enforce)),
			Check::new("B03", true, true, self.strict_auth),
			Check::new(
				"B04",
				true,
				true,
				Some(identity.is_some_and(|i| i.user && i.tenant)),
			),
			Check::new(
				"B05",
				true,
				true,
				Some(
					!actions.is_empty()
						&& missing_policy.is_empty()
						&& conflicts.is_empty()
						&& review.valid(),
				),
			),
			Check::new("B06", true, true, Some(egress)),
			Check::new(
				"B07",
				true,
				self.rag && outbound || flow.is_some(),
				Some(flow.is_some_and(|f| !f.destinations.is_empty())),
			),
			Check::new(
				"B08",
				true,
				true,
				Some(self.journal && missing_audit.is_empty()),
			),
			Check::new("B09", false, self.llm, Some(pii_mode == "enforce")),
			Check::new("B10", false, true, Some(s.execution_budget.is_some())),
			Check::new(
				"B11",
				false,
				self.mcp,
				Some(approval && s.capability_broker.is_some()),
			),
			Check::new(
				"B12",
				false,
				self.mcp || self.a2a || flow.is_some(),
				Some(
					(!self.mcp || s.mcp_sessions.is_some())
						&& (!self.a2a || tasks == Some("sqlite"))
						&& contexts != Some("memory"),
				),
			),
		];
		// Allowlist all output. Never serialize a policy, path, endpoint or credential.
		let controls = json!({
				"configured": declaration.is_some(), "mode": declaration.map(|c| c.mode),
				"identity": identity, "delegation": !s.pipeline.delegations.is_empty(),
				"agentRegistry": s.agent_identity.is_some() || s.remote_agent_identity.is_some(),
				"policySnapshot":snapshot::inspect(s, &operations),
								"attributeReview":review, "policyCoverage":coverage, "policyConflicts":conflicts,
								"actions": actions, "missingPolicy": missing_policy, "missingAudit": missing_audit,
				"auditJournal": self.journal, "dataEgress": s.data_egress.is_some(),
				"contextStorage": contexts, "restrictedPayloads": flow.is_some_and(|f| f.restrict_untrusted_payloads),
				"classificationLevels": destinations.iter().map(|d| d.classification).collect::<Vec<_>>(),
				"outputControl": s.output_control.as_ref().map(|o|json!({"modelResponse":o.model_response.is_some(),"toolResult":o.tool_result.is_some(),"agentArtifact":o.agent_artifact.is_some()})),
								"pii": {"configured":s.pii.is_some(), "active":pii_active, "mode":pii_mode, "scope":"controlledModelRequestText"},
				"executionBudget": s.execution_budget.is_some(),
				"toolArguments": !s.pipeline.required_tool_arguments.is_empty(), "toolApproval": approval,
				"capabilityBroker": s.capability_broker.is_some(), "mcpSessions": s.mcp_sessions.is_some(),
				"mcpTasks": s.mcp_sessions.as_ref().is_some_and(|m| m.tasks.is_some()),
				"a2aTaskStorage": tasks, "eventRecovery": s.a2a_objects.as_ref().is_some_and(|a| a.event_recovery.is_some())
		});
		(checks, controls)
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn rule_states_distinguish_unknown_and_inapplicable() {
		for n in 1..=12 {
			let id = [
				"B01", "B02", "B03", "B04", "B05", "B06", "B07", "B08", "B09", "B10", "B11", "B12",
			][n - 1];
			let required = n <= 8;
			for (applies, result, status) in [
				(false, None, "not_applicable"),
				(true, None, "unknown"),
				(true, Some(true), "pass"),
				(true, Some(false), if required { "fail" } else { "warning" }),
			] {
				let c = Check::new(id, required, applies, result);
				assert_eq!(c.status, status);
				assert_eq!(c.satisfied(), !required || !applies || result == Some(true));
			}
		}
	}

	#[test]
	fn declared_model_controls_and_disabled_policy_are_distinct() {
		let mut s: SecurityConfig = serde_json::from_value(json!({
            "mode":"enforce","requiredIdentity":{"user":true,"tenant":true,"agent":false},
            "requiredAudit":{"actionTypes":["modelInvoke"]},
            "policies":[{"id":"private-rule","actionType":"modelInvoke","effect":"allow","enabled":true}],
            "dataEgress":{"classification":"internal","modelDestinations":["private-host:443"]},
            "executionBudget":{"namespace":"test","maxModelCalls":2,"maxToolCalls":2,"maxAttempts":4,"maxConcurrent":1}
        })).unwrap();
		let mut d = Deployment {
			llm: true,
			strict_auth: Some(true),
			journal: true,
			..Default::default()
		};
		let (checks, output) = d.assess(Some(&s));
		assert!(checks.iter().all(Check::satisfied));
		assert!(!output.to_string().contains("private-"));
		assert_eq!(
			checks.iter().find(|c| c.id == "B10").unwrap().status,
			"pass"
		);
		s.pipeline.policies[0].enabled = false;
		d.strict_auth = Some(false);
		d.journal = false;
		let (checks, _) = d.assess(Some(&s));
		assert_eq!(
			checks
				.iter()
				.filter(|c| !c.satisfied())
				.map(|c| c.id)
				.collect::<Vec<_>>(),
			["B03", "B05", "B08"]
		);
	}

	#[test]
	fn multi_protocol_missing_controls_are_not_inferred() {
		let d = Deployment {
			llm: true,
			mcp: true,
			rag: true,
			a2a: true,
			inference: true,
			..Default::default()
		};
		let (checks, output) = d.assess(None);
		assert!(checks.iter().filter(|c| c.required).all(|c| !c.satisfied()));
		assert!(
			checks
				.iter()
				.filter(|c| !c.required)
				.all(|c| c.status == "warning")
		);
		assert_eq!(output["missingAudit"].as_array().unwrap().len(), 6);
		assert_eq!(output["missingPolicy"], output["missingAudit"]);
	}

	#[test]
	fn advisory_declarations_do_not_affect_required_checks() {
		let s: SecurityConfig = serde_json::from_value(json!({
				"requiredToolApprovals":[{"toolName":"review"}],
				"approval":{"endpoint":"https://approval.invalid"},
				"capabilityBroker":{"issueEndpoint":"https://broker.invalid"},
				"mcpSessions":{}
		}))
		.unwrap();
		let d = Deployment {
			mcp: true,
			..Default::default()
		};
		let (checks, output) = d.assess(Some(&s));
		assert!(!output.to_string().contains(".invalid"));
		for id in ["B11", "B12"] {
			assert_eq!(checks.iter().find(|c| c.id == id).unwrap().status, "pass");
		}
		assert!(!checks.iter().all(Check::satisfied));
	}
}
