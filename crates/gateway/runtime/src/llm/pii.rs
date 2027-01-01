//! One request inspection point after enrichment/guards, before provider encoding.
//! Sampling re-enters this path. Authorization and final-send checks remain Host-owned.
use super::{AIError, InputFormat, RouteType, types::RequestType};
use crate::content_inspection::{Inspection, Surface, Verdict};
use crate::{http::Request, proxy::ProxyError, store::BackendPolicies};
use security_integration_runtime::SecurityConfig;
use security_pii::{PiiError, PiiMode};
use serde_json::{Value, json};
use std::{collections::BTreeMap, sync::Arc, time::Duration};

#[cfg(test)]
#[path = "pii_tests.rs"]
mod tests;

#[derive(Clone)]
struct Bindings {
	request_id: String,
	configs: Vec<Arc<SecurityConfig>>,
	model: String,
}

/// Correlation only. Populated from a resolved flow, never from a wire header.
#[derive(Clone)]
struct ContextDigest(String);

pub(crate) fn install(
	req: &mut Request,
	policies: &BackendPolicies,
	route: RouteType,
	flow: Option<&crate::security_flow::FlowAccess>,
) -> Result<(), ProxyError> {
	let mut configs = Vec::new();
	if let Some(guards) = req.extensions().get::<crate::proxy::RoutingGuards>() {
		for guard in &guards.0 {
			let config = guard.output_config();
			if security_integration_runtime::pii::active(config.pii.as_ref())
				&& !configs.iter().any(|c| Arc::ptr_eq(c, config))
			{
				configs.push(config.clone());
			}
		}
	}
	if let Some(config) = &policies.security_audit
		&& security_integration_runtime::pii::active(config.pii.as_ref())
		&& !configs.iter().any(|c| Arc::ptr_eq(c, config))
	{
		configs.push(config.clone());
	}
	if configs.is_empty() {
		return Ok(());
	}
	let request_id = crate::security::request_id(req.extensions_mut());
	if let Some(flow) = flow {
		req
			.extensions_mut()
			.insert(ContextDigest(flow.audit_digest().to_owned()));
	}
	let model = policies
		.model_name()
		.ok_or(ProxyError::AuthorizationFailed)?
		.to_owned();
	if !route.supports_content_controls() {
		for config in &configs {
			record(
				config,
				req.extensions(),
				&request_id,
				&model,
				&BTreeMap::new(),
				false,
				Some("unsupported"),
			)
			.map_err(|_| ProxyError::AuthorizationFailed)?;
			if config
				.pii
				.as_ref()
				.is_some_and(|p| p.mode == PiiMode::Enforce)
			{
				return Err(ProxyError::AuthorizationFailed);
			}
		}
		return Ok(());
	}
	req.extensions_mut().insert(Bindings {
		configs,
		model,
		request_id,
	});
	Ok(())
}

/// Returns true for an Enforce content-policy block; this is never an execution grant.
pub(super) async fn inspect<R: RequestType>(
	req: &mut R,
	format: InputFormat,
	parts: &http::request::Parts,
) -> Result<bool, AIError> {
	let Some(binding) = parts.extensions.get::<Bindings>() else {
		return Ok(false);
	};
	for config in &binding.configs {
		let mut inspection = Inspection::bind(config, Surface::Prompt).ok_or(AIError::PiiInspection)?;
		let pii = inspection.config;
		// Never disclose a prompt to the detector on an unauthorized model operation.
		let action = security_pipeline::model_invoke_for_identity(
			binding.request_id.clone(),
			crate::security::identity_from_extensions(&parts.extensions),
			binding.model.clone(),
		);
		crate::security::evaluate(config, &action).map_err(|_| AIError::PiiInspection)?;
		let mut entities = BTreeMap::<String, usize>::new();
		let mut modified = false;
		let mut observed_error = None;
		let work = async {
			let mut body = req.pii_body().map_err(|_| PiiError::InvalidResponse)?;
			security_audit::StateJournal::encoded_len(&body, pii.max_text_bytes)
				.map_err(|_| PiiError::InputLimit)?;
			let projection = gateway_llm::content::project_request(&body, format)
				.map_err(|_| PiiError::InvalidResponse)?;
			let mut replacements = Vec::new();

			for text in projection.texts() {
				let outcome = match inspection.text(text).await? {
					Verdict::Denied(rule) => {
						entities.insert(rule.to_owned(), 1);
						return Ok(None);
					},
					Verdict::Inspected {
						outcome,
						observed_rule,
					} => {
						if let Some(rule) = observed_rule {
							entities.insert(rule.to_owned(), 1);
						}
						outcome
					},
				};
				for finding in outcome.findings {
					*entities.entry(finding.entity_type).or_default() += 1;
				}
				if let Some(error) = outcome.detector_error {
					observed_error = Some(format!("{error:?}"));
				}
				if outcome.blocked {
					return Ok(None);
				}
				modified |= outcome.modified;
				replacements.push(outcome.text);
			}
			projection
				.replace(&mut body, replacements)
				.map_err(|_| PiiError::InvalidResponse)?;
			security_audit::StateJournal::encoded_len(&body, pii.max_output_bytes)
				.map_err(|_| PiiError::OutputLimit)?;
			Ok(Some(body))
		};
		let deadline = tokio::time::Instant::now() + Duration::from_millis(pii.timeout_ms);
		let result = tokio::time::timeout_at(deadline, work)
			.await
			.unwrap_or(Err(PiiError::Timeout));
		let result = if tokio::time::Instant::now() >= deadline {
			Err(PiiError::Timeout)
		} else {
			result
		};
		let (body, failure, blocked) = match result {
			Ok(Some(body)) => (Some(body), observed_error, false),
			Ok(None) => (None, Some("blocked".into()), true),
			Err(error) => (None, Some(format!("{error:?}")), false),
		};
		record(
			config,
			&parts.extensions,
			&binding.request_id,
			&binding.model,
			&entities,
			modified && body.is_some(),
			failure.as_deref(),
		)
		.map_err(|_| AIError::PiiInspection)?;
		if pii.mode == PiiMode::Enforce {
			if blocked {
				return Ok(true);
			}
			let body = body.ok_or(AIError::PiiInspection)?;
			if modified {
				req.replace_pii_body(body)?;
			}
		}
	}
	Ok(false)
}

fn record(
	config: &SecurityConfig,
	extensions: &http::Extensions,
	request_id: &str,
	model: &str,
	entities: &BTreeMap<String, usize>,
	modified: bool,
	failure: Option<&str>,
) -> Result<(), String> {
	use crate::security_events::{SecurityEventKind, SecurityTimelineEvent};

	let pii = config.pii.as_ref().ok_or("PII configuration missing")?;
	let denied = pii.mode == PiiMode::Enforce && failure.is_some();
	let event = SecurityTimelineEvent {
		sequence: 0,
		kind: SecurityEventKind::PiiInspection,
		request_id: request_id.to_owned(),
		timestamp: chrono::Utc::now(),
		user_id: None,
		agent_id: None,
		tenant_id: None,
		delegation_id: None,
		action: "ModelInvoke:invoke".into(),
		resource_type: "Model".into(),
		resource_id: model.into(),
		policy_id: entities
			.keys()
			.find(|k| k.starts_with("instruction."))
			.cloned(),
		policy_version: None,
		decision: Some(if denied {
			security_types::DecisionEffect::Deny
		} else {
			security_types::DecisionEffect::Allow
		}),
		details: BTreeMap::from([
			("mode".into(), json!(pii.mode)),
			("backend".into(), json!(pii.backend)),
			(
				"contextDigest".into(),
				json!(extensions.get::<ContextDigest>().map(|d| &d.0)),
			),
			("entities".into(), json!(entities)),
			("modified".into(), Value::Bool(modified)),
			("failure".into(), json!(failure)),
		]),
	};
	if config.required_audit.as_ref().is_some_and(|a| {
		a.action_types
			.contains(&security_types::ActionType::ModelInvoke)
	}) {
		crate::security_events::store().record_content_required(event)
	} else {
		crate::security_events::store().record(event);
		Ok(())
	}
}
