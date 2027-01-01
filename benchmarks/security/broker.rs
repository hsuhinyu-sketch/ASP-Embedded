//! Release, process-local consistency check of the actual pipeline store, no network.
use chrono::Duration;
use security_pipeline::{CapabilityBroker, CapabilityError, tool_invoke};
use serde_json::json;
use std::sync::Arc;
use tokio::{sync::Barrier, task::JoinSet};
#[tokio::main(flavor = "multi_thread", worker_threads = 8)]
async fn main() {
	let broker = Arc::new(CapabilityBroker::default());
	let req = tool_invoke("qa", Some("local".into()), None, "echo");
	let args = json!({"value":1});
	let issue = |ms| {
		broker
			.issue(&req, &args, Duration::milliseconds(ms))
			.unwrap()
			.token
	};
	let different = tool_invoke("qa", Some("other".into()), None, "echo");
	let subject = broker.consume(&issue(5000), &different, &args).unwrap_err();
	assert_eq!(subject, CapabilityError::RequestMismatch);
	let parameters = broker
		.consume(&issue(5000), &req, &json!({"value":2}))
		.unwrap_err();
	assert_eq!(parameters, CapabilityError::ArgumentsMismatch);
	let expired = issue(30);
	tokio::time::sleep(std::time::Duration::from_millis(60)).await;
	let expiry = broker.consume(&expired, &req, &args).unwrap_err();
	assert_eq!(expiry, CapabilityError::Expired);
	println!(
		"{}",
		json!({"subject":format!("{subject:?}"),"arguments":format!("{parameters:?}"),"expiry":format!("{expiry:?}")})
	);
	for round in 1..=100 {
		let token = issue(5000);
		let gate = Arc::new(Barrier::new(32));
		let mut jobs = JoinSet::new();
		for _ in 0..32 {
			let (b, r, a, g, t) = (
				broker.clone(),
				req.clone(),
				args.clone(),
				gate.clone(),
				token.clone(),
			);
			jobs.spawn(async move {
				g.wait().await;
				b.consume(&t, &r, &a).map(|_| ())
			});
		}
		let (mut accepted, mut rejected) = (0, 0);
		while let Some(v) = jobs.join_next().await {
			match v.unwrap() {
				Ok(()) => accepted += 1,
				Err(CapabilityError::NotFound) => rejected += 1,
				e => panic!("{e:?}"),
			}
		}
		println!(
			"{}",
			json!({"round":round,"accepted":accepted,"rejected":rejected})
		);
		assert_eq!((accepted, rejected), (1, 31));
	}
}
