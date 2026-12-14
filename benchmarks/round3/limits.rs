// Local storage contract with synthetic values. No network or credential material.
use chrono::Duration;
use security_pipeline::{CapabilityBroker, CapabilityError, tool_invoke};
use serde_json::json;
fn main() {
	let request = tool_invoke("local", None, None, "echo");
	for capacity in [1, 16, 4096] {
		let broker = CapabilityBroker::with_capacity(capacity);
		let mut accepted = 0;
		for i in 0..capacity + 16 {
			let result = broker.issue(&request, &json!({}), Duration::seconds(60));
			if i < capacity {
				assert!(result.is_ok());
				accepted += 1;
			} else {
				assert_eq!(result.unwrap_err(), CapabilityError::Capacity);
			}
		}
		let stats = broker.stats().unwrap();
		assert_eq!((stats.live, stats.rejected), (capacity, 16));
		println!(
			"{}",
			json!({"capacity":capacity,"accepted":accepted,"live":stats.live,"rejected":stats.rejected})
		);
	}
}
