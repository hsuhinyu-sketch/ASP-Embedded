use ai_security_platform_runtime::http::jwt::{Jwt, Mode, Provider};
use security_pipeline::*;
use serde_json::{Value, json};
use std::{hint::black_box, time::Instant};
include!("mapping.rs");

fn bench<T>(name: &str, n: usize, mut f: impl FnMut() -> T) {
	let mut samples = Vec::with_capacity(n);
	for i in 0..n + 100 {
		let t = Instant::now();
		black_box(f());
		let ns = t.elapsed().as_nanos();
		if i >= 100 {
			samples.push(ns)
		}
	}
	println!("{}", json!({"name":name,"ns":samples}));
}
fn main() {
	let input: Value = serde_json::from_reader(std::io::stdin()).unwrap();
	let build = || {
		Jwt::from_providers(
			vec![
				Provider::from_jwks(
					serde_json::from_str(input["keys"].as_str().unwrap()).unwrap(),
					"https://issuer.example".into(),
					Some(vec!["mcp".into()]),
					Default::default(),
				)
				.unwrap(),
			],
			Mode::Strict,
			Default::default(),
		)
	};
	let jwt = build();
	let verify = |j: &Jwt| {
		identity_from_claims(
			&j.validate_claims(black_box(input["token"].as_str().unwrap()))
				.unwrap()
				.inner,
		)
	};
	let id = verify(&jwt);
	assert_eq!(id.user_id.as_deref(), Some("alice"));
	bench("EdDSA + Subject", 3000, || verify(&jwt));
	bench("JWKS init + EdDSA + Subject", 3000, || verify(&build()));
	let policies = |n: usize| {
		PolicyAuthorizer::new((1..=n).map(|i|serde_json::from_value(json!({"id":i.to_string(),"enabled":true,"effect":"allow","tenantId":if i==n {"tenant-a"}else{"tenant-b"}})).unwrap()).collect())
	};
	for n in [10, 100, 1000] {
		let p = policies(n);
		for kind in ["LLM", "MCP", "A2A", "RAG"] {
			let call = || {
				p.decide(&match kind {
					"LLM" => model_invoke_for_identity("r", id.clone(), "local"),
					"MCP" => tool_invoke_for_identity("r", id.clone(), "echo"),
					"A2A" => agent_invoke_for_identity("r", id.clone(), "agent"),
					_ => knowledge_retrieve_for_identity("r", id.clone(), "docs"),
				})
			};
			assert_eq!(call().policy_id, Some(n.to_string()));
			bench(&format!("{kind} {n}"), 5000, call);
		}
	}
	let req = tool_invoke_for_identity("r", id, "echo");
	let broker = CapabilityBroker::default();
	let args = json!({"text":"hello"});
	bench("arguments_hash", 5000, || arguments_hash(&args));
	let (mut issue, mut consume) = (Vec::new(), Vec::new());
	for i in 0..5100 {
		let t = Instant::now();
		let cap = broker
			.issue(&req, &args, chrono::Duration::seconds(10))
			.unwrap();
		let a = t.elapsed().as_nanos();
		let t = Instant::now();
		black_box(broker.consume(&cap.token, &req, &args).unwrap());
		let b = t.elapsed().as_nanos();
		if i >= 100 {
			issue.push(a);
			consume.push(b)
		}
	}
	for (name, ns) in [("issue", issue), ("consume", consume)] {
		println!("{}", json!({"name":name,"ns":ns}))
	}
	let ev = security_audit::event_from_decision("event", &req, &policies(1).decide(&req));
	bench("Audit JSON", 5000, || serde_json::to_vec(&ev).unwrap());
	let mut journal = security_audit::RotatingAuditJournal::open(
		serde_json::from_value(json!({"directory":input["dir"]})).unwrap(),
		256,
	)
	.unwrap()
	.0;
	bench("Audit append", 1000, || journal.append(&ev).unwrap());
}
