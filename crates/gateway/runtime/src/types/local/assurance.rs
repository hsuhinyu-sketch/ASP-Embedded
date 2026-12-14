//! Optional CLI inspection. Only the validated snapshot is inspected, never a live store.
use super::*;
use crate::types::agent::TrafficPolicy;
use security_integration_runtime::assurance::{Check, Deployment};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

pub fn capabilities() -> Value {
	json!({
			"llm": cfg!(feature="gateway-llm"), "mcp": cfg!(feature="gateway-mcp"),
			"a2a": cfg!(feature="gateway-a2a"), "rag": cfg!(feature="gateway-rag"),
			"inferenceRouting": cfg!(feature="inference-routing"), "security": cfg!(feature="security-s1"),
			"pii": cfg!(feature="security-pii"), "presidio": cfg!(feature="security-pii-presidio"),
			"ragSqlite": cfg!(feature="security-rag-sqlite"), "a2aSqlite": cfg!(feature="security-a2a-sqlite")
	})
}

pub fn binary_digest() -> std::io::Result<String> {
	let mut input = std::fs::File::open(std::env::current_exe()?)?;
	let mut hash = Sha256::new();
	use std::io::Read;
	let mut buf = [0; 65536];
	loop {
		let n = input.read(&mut buf)?;
		if n == 0 {
			break;
		}
		hash.update(&buf[..n]);
	}
	Ok(hex::encode(hash.finalize()))
}

// Use actual generated listener and route identities, including externally attached policies.
// Ambiguous or conditional JWT declarations cannot establish unconditional authentication.
fn listener_auth(normalized: &NormalizedLocalConfig, key: &str) -> Option<bool> {
	let (bind, listener) = normalized.binds.iter().find_map(|b| {
		b.listeners
			.iter()
			.find(|l| l.name.listener_name.as_str() == key)
			.map(|l| (b, l))
	})?;
	let (_, routes) = normalized
		.listener_routes
		.iter()
		.find(|(id, _)| id == &listener.key)?;
	if routes.is_empty() {
		return None;
	}
	for route in routes {
		let attached = normalized.policies.iter().filter_map(|p| {
			let PolicyType::Traffic(t) = &p.policy else {
				return None;
			};
			let applies = match &p.target {
				PolicyTarget::Route(r) => r == &route.name && t.phase == PolicyPhase::Route,
				PolicyTarget::Gateway(g) => {
					g.gateway_name == listener.name.gateway_name
						&& g.gateway_namespace == listener.name.gateway_namespace
						&& g
							.listener_name
							.as_ref()
							.is_none_or(|name| name == &listener.name.listener_name)
						&& g.port.is_none_or(|port| port == bind.address.port())
				},
				_ => false,
			};
			applies.then_some(&t.policy)
		});
		let mut found = false;
		for policy in route.inline_policies.iter().chain(attached) {
			if let TrafficPolicy::JwtAuth(jwt) = policy {
				for p in jwt.iter() {
					if p.condition.is_some() || found {
						return None;
					}
					if !p.pol.jwt.is_strict() {
						return Some(false);
					}
					found = true;
				}
			}
		}
		if !found {
			return Some(false);
		}
	}
	Some(true)
}

fn system_report(
	system: &LocalAiSystemConfig,
	cfg: &crate::Config,
	normalized: &NormalizedLocalConfig,
) -> (bool, Value) {
	let mut deployment = Deployment {
		llm: system.llm.is_some(),
		mcp: system.mcp.is_some(),
		rag: system.rag.is_some(),
		a2a: system.a2a.is_some(),
		journal: cfg.security_audit.is_some(),
		..Default::default()
	};
	let mut auth = std::collections::BTreeMap::new();
	for (protocol, enabled) in [
		("llm", deployment.llm),
		("mcp", deployment.mcp),
		("a2a", deployment.a2a),
	] {
		if enabled {
			auth.insert(
				protocol,
				listener_auth(normalized, &format!("ai-system:{}:{protocol}", system.name)),
			);
		}
	}
	let mut content = json!({});
	if let Some(mcp) = &system.mcp {
		content["mcpInlineGuardrails"] = json!(
			mcp
				.policies
				.as_ref()
				.is_some_and(|p| p.mcp_guardrails.is_some())
		);
	}
	#[cfg(feature = "gateway-rag")]
	if let Some(rag) = &system.rag {
		use security_integration_runtime::dependency_egress::DependencyKind;
		auth.insert("rag", Some(rag.authentication.is_strict()));
		content["contextGuard"] = json!(rag.gateway.context_guard.mode);
		let local = system
			.security
			.as_ref()
			.and_then(|s| s.dependency_egress.as_ref());
		let policies: Vec<_> = cfg.dependency_egress.iter().chain(local).collect();
		deployment.rag_egress = !policies.is_empty()
			&& policies.iter().all(|e| {
				e.check_url(DependencyKind::Embedding, &rag.gateway.embedding.endpoint)
					.is_ok()
					&& e
						.check_url(DependencyKind::Qdrant, &rag.gateway.qdrant.endpoint)
						.is_ok()
			});
	}
	#[cfg(feature = "gateway-llm")]
	if let Some(llm) = &system.llm {
		let policy = llm.policies.as_ref();
		deployment.inference = system
			.inference
			.as_ref()
			.is_some_and(|i| i.routing.is_some())
			|| policy.is_some_and(|p| p.inference_routing.is_some());
		let guards = policy.and_then(|p| p.guardrails.as_ref());
		content["modelGuards"] = json!(
			llm
				.models
				.iter()
				.enumerate()
				.map(|(index, m)| {
					let merged = llm_config::merge_prompt_guards(guards.cloned(), m.guardrails.clone());
					let guard = merged.as_ref();
					json!({"index":index, "request":guard.is_some_and(|g| !g.request.is_empty()),
                "response":guard.is_some_and(|g| !g.response.is_empty()),
                "sse":guard.is_some_and(|g| !g.response.is_empty() && g.streaming.is_enabled())})
				})
				.collect::<Vec<_>>()
		);
		content["virtualModels"] = json!(llm.virtual_models.len());
	}
	deployment.strict_auth = if auth.is_empty() || auth.values().any(Option::is_none) {
		None
	} else {
		Some(auth.values().all(|v| *v == Some(true)))
	};
	let (checks, control) = deployment.assess(system.security.as_ref());
	(
		checks.iter().all(Check::satisfied),
		json!({
				"scope":system.name, "strictJwt":auth, "controls":control, "content":content,
				"checks":checks, "verification":"unverified"
		}),
	)
}

pub async fn inspect(
	config: &crate::Config,
	resources: &crate::resource_manager::ResourceFetcher,
	gateway: ListenerTarget,
	source: &str,
) -> anyhow::Result<(bool, Value)> {
	let local = NormalizedLocalConfig::parse_local(config, source)?;
	let systems = local.ai_systems.clone();
	let supported =
		!systems.is_empty() && local.binds.is_empty() && local.llm.is_none() && local.mcp.is_none();
	let scope = resources.scope_full_computation();
	let result = Box::pin(convert(resources, gateway, config, local)).await;
	scope.finish(result.is_ok());
	let normalized = result?;
	let coverage = Check::new("B01", true, true, supported.then_some(true));
	let mut passed = coverage.satisfied();
	let mut reports = Vec::new();
	for system in systems {
		let (ok, report) = system_report(&system, config, &normalized);
		passed &= ok;
		reports.push(report);
	}
	Ok((
		passed,
		json!({"configurationValid":true, "configSha256":hex::encode(Sha256::digest(source.as_bytes())),
        "checks":[coverage], "systems":reports, "baselineSatisfied":passed}),
	))
}
