use chrono::Duration;
use security_capability_broker::{
	CAPABILITY_PROTOCOL_VERSION, CapabilityBroker, ConsumeCapabilityRequest, InMemoryCapabilityStore,
	IssueCapabilityRequest,
};
use security_pipeline::{arguments_hash, tool_invoke};
use serde_json::json;
use std::{sync::Arc, time::Instant};

fn rss_kib() -> usize {
	let status = std::fs::read_to_string("/proc/self/status").unwrap();
	status
		.lines()
		.find_map(|l| l.strip_prefix("VmRSS:"))
		.unwrap()
		.split_whitespace()
		.next()
		.unwrap()
		.parse()
		.unwrap()
}
fn main() {
	let mode = std::env::args().nth(1).unwrap();
	let tool = tool_invoke("fixture", Some("bench".into()), None, "echo");
	let args = json!({"text":"hello"});
	let broker = CapabilityBroker::new(
		Arc::new(InMemoryCapabilityStore::default()),
		Duration::seconds(60),
	)
	.unwrap();
	let local = security_pipeline::CapabilityBroker::default();
	let start = Instant::now();
	for batch in 0..40 {
		let mut ns = vec![];
		for i in 0..500 {
			let mut request = tool.clone();
			request.request_id = format!("{batch}-{i}");
			let t = Instant::now();
			if mode == "pipeline-unused" {
				std::hint::black_box(local.issue(&request, &args, Duration::seconds(2)).unwrap());
			} else {
				let grant = broker
					.issue(IssueCapabilityRequest {
						protocol_version: CAPABILITY_PROTOCOL_VERSION.into(),
						request: request.clone(),
						arguments_hash: arguments_hash(&args),
						ttl_seconds: 2,
					})
					.unwrap();
				if mode == "paired" {
					broker
						.consume(ConsumeCapabilityRequest {
							protocol_version: CAPABILITY_PROTOCOL_VERSION.into(),
							token: grant.token,
							request,
							arguments_hash: arguments_hash(&args),
						})
						.unwrap();
				}
			}
			ns.push(t.elapsed().as_nanos());
		}
		let stats = local.stats().unwrap();
		println!(
			"{}",
			json!({"mode":mode,"live":stats.live,"reclaimed":stats.reclaimed,"rejected":stats.rejected,"t":start.elapsed().as_secs_f64(),"rssKiB":rss_kib(),"ns":ns})
		);
		std::thread::sleep(std::time::Duration::from_secs(batch + 1).saturating_sub(start.elapsed()));
	}
}
