//! Inspect JSON string values only. Never rewrite object keys, routing metadata or binary frames.
use crate::content_inspection::{Inspection, Surface, Verdict};
use security_integration_runtime::SecurityConfig;
use serde_json::Value;

pub(super) async fn inspect(
	cfg: &SecurityConfig,
	value: &mut Value,
	surface: Surface,
	id: &str,
) -> Result<(), ()> {
	let mut inspection = Inspection::bind(cfg, surface).ok_or(())?;
	let pii = inspection.config;
	let enforce = pii.mode == security_pii::PiiMode::Enforce;
	let work = async {
		security_audit::StateJournal::encoded_len(value, pii.max_text_bytes).map_err(|_| ())?;
		let mut stack = vec![&mut *value];

		while let Some(item) = stack.pop() {
			match item {
				Value::Array(a) => stack.extend(a.iter_mut()),
				Value::Object(o) => stack.extend(o.values_mut()),
				Value::String(s) => {
					let result = match inspection.text(s).await.map_err(|_| ())? {
						Verdict::Denied(rule) => {
							crate::security_events::gate(id.to_owned(), rule, "ToolResult");
							return Err(());
						},
						Verdict::Inspected {
							outcome,
							observed_rule,
						} => {
							debug_assert!(observed_rule.is_none());
							outcome
						},
					};
					if enforce {
						if result.blocked || result.detector_error.is_some() {
							return Err(());
						}
						*s = result.text;
					}
				},
				_ => {},
			}
		}
		security_audit::StateJournal::encoded_len(value, pii.max_output_bytes).map_err(|_| ())?;
		Ok(())
	};
	let result = tokio::time::timeout(std::time::Duration::from_millis(pii.timeout_ms), work).await;
	if !enforce {
		return Ok(());
	}
	result.map_err(|_| ())?
}

use super::{Arc, ErrorData, Messages, ServerJsonRpcMessage, ServerResult, StreamExt};
pub(super) fn protect(stream: Messages, cfg: Arc<SecurityConfig>, rid: String) -> Messages {
	Messages::from_stream(stream.then(move |msg| {
		let cfg = cfg.clone();
		let rid = rid.clone();
		async move {
			let mut rpc = msg?;
			if let ServerJsonRpcMessage::Response(resp) = &mut rpc
				&& let ServerResult::CallToolResult(result) = &mut resp.result
			{
				let clean = async {
					let mut v = serde_json::to_value(&*result).map_err(|_| ())?;
					if let Some(items) = v["content"].as_array_mut() {
						for item in items {
							if item["type"] == "text" {
								inspect(&cfg, &mut item["text"], Surface::Result, &rid).await?;
							}
						}
					}
					if let Some(data) = v.get_mut("structuredContent") {
						inspect(&cfg, data, Surface::Result, &rid).await?;
					}
					serde_json::from_value(v).map_err(|_| ())
				}
				.await;
				match clean {
					Ok(v) => *result = v,
					Err(()) => {
						return Ok(ServerJsonRpcMessage::error(
							ErrorData::internal_error("Tool content denied", None),
							Some(resp.id.clone()),
						));
					},
				}
			}
			Ok(rpc)
		}
	}))
}
