//! Semantic projection of the translated SSE dialect, independent of transport framing.
use super::state::{End, Kind, Projection, Slot};
use serde_json::Value;
use std::collections::BTreeSet;

fn supported(context: &str, field: &str, kind: Option<&str>) -> bool {
	match context {
		"choices" => matches!(
			field,
			"index" | "delta" | "message" | "text" | "finish_reason" | "logprobs"
		),
		"message" if kind != Some("message") => matches!(
			field,
			"role" | "content" | "refusal" | "reasoning_content" | "tool_calls" | "function_call"
		),
		"message" => matches!(
			field,
			"id" | "type" | "model" | "role" | "content" | "usage" | "stop_reason" | "stop_sequence"
		),
		"delta" => matches!(
			field,
			"type"
				| "role"
				| "content"
				| "text"
				| "partial_json"
				| "thinking"
				| "signature"
				| "reasoning_content"
				| "reasoning_signature"
				| "refusal"
				| "tool_calls"
				| "function_call"
				| "stop_reason"
				| "stop_sequence"
				| "citations"
		),
		"tool_calls" => matches!(field, "index" | "id" | "type" | "function"),
		"function" | "function_call" => matches!(field, "name" | "arguments"),
		"content" | "content_block" | "part" | "item" | "output" => match kind {
			Some("text" | "output_text") => matches!(
				field,
				"type" | "text" | "citations" | "annotations" | "logprobs" | "cache_control"
			),
			Some("refusal") => matches!(field, "type" | "refusal"),
			Some("thinking") => matches!(field, "type" | "thinking" | "signature"),
			Some("tool_use" | "server_tool_use") => {
				matches!(field, "type" | "id" | "name" | "input" | "cache_control")
			},
			Some("function_call") => matches!(
				field,
				"type" | "id" | "call_id" | "name" | "arguments" | "status"
			),
			Some("custom_tool_call") => matches!(
				field,
				"type" | "id" | "call_id" | "name" | "input" | "status"
			),
			Some("message") => matches!(
				field,
				"type" | "id" | "role" | "content" | "status" | "phase"
			),
			_ => false,
		},
		_ => matches!(
			field,
			"choices"
				| "type"
				| "index"
				| "content_index"
				| "output_index"
				| "item_id"
				| "sequence_number"
				| "delta"
				| "text"
				| "refusal"
				| "logprobs"
				| "arguments"
				| "name"
				| "content_block"
				| "message"
				| "response"
				| "item"
				| "part"
				| "usage"
				| "id"
				| "object"
				| "created"
				| "model"
				| "system_fingerprint"
				| "service_tier"
				| "obfuscation"
		),
	}
}

fn uninspectable(value: &serde_json::Value) -> bool {
	match value {
		serde_json::Value::Array(a) => a.iter().any(uninspectable),
		serde_json::Value::Object(o) => o.iter().any(|(k, v)| {
			(k == "type"
				&& v
					.as_str()
					.is_some_and(|s| s.contains("audio") || s.contains("image")))
				|| (matches!(k.as_str(), "audio" | "image_url" | "b64_json") && !v.is_null())
				|| uninspectable(v)
		}),
		_ => false,
	}
}
fn index(obj: &Value, key: &str) -> Result<u64, ()> {
	match obj.get(key) {
		None => Ok(0),
		Some(n) => n.as_u64().ok_or(()),
	}
}

fn optional_str<'a>(obj: &'a Value, key: &str) -> Result<Option<&'a str>, ()> {
	match obj.get(key) {
		None | Some(Value::Null) => Ok(None),
		Some(v) => v.as_str().map(Some).ok_or(()),
	}
}

impl Projection {
	pub(super) fn event(&mut self, data: &[u8]) -> Result<(), ()> {
		if self.end == End::Done {
			return Err(());
		}
		if data == b"[DONE]" {
			self.end = End::Done;
			return Ok(());
		}
		let obj: Value = serde_json::from_slice(data).map_err(|_| ())?;
		if !obj.is_object() || uninspectable(&obj) {
			return Err(());
		}
		let ty = optional_str(&obj, "type")?.unwrap_or_default();
		match (&self.end, ty) {
			(End::Message, "message_start") | (End::Response, "response.created") => {
				self.restart(None)?
			},
			(End::Open, _) => {},
			_ => return Err(()),
		}
		let snapshot = ty.ends_with(".done")
			|| matches!(
				ty,
				"response.completed" | "response.failed" | "response.incomplete"
			);
		let slot = if ty.starts_with("content_block_") {
			let block = Slot::Block(index(&obj, "index")?);
			if ty == "content_block_start" {
				self.restart(Some(block))?;
			}
			self.bind(block, optional_str(&obj["content_block"], "id")?)?;
			block
		} else if ty.starts_with("response.")
			&& (obj.get("output_index").is_some()
				|| obj.get("item_id").is_some()
				|| obj.get("delta").is_some()
				|| obj.get("item").is_some()
				|| obj.get("part").is_some()
				|| obj.get("arguments").is_some()
				|| obj.get("text").is_some()
				|| obj.get("refusal").is_some())
		{
			let i = index(&obj, "output_index")?;
			let output = Slot::Output(i);
			self.bind(output, optional_str(&obj, "item_id")?)?;
			self.bind(output, optional_str(&obj["item"], "id")?)?;
			if obj.get("content_index").is_some()
				|| obj.get("part").is_some()
				|| ty.starts_with("response.output_text.")
				|| ty.starts_with("response.refusal.")
			{
				Slot::Part(i, index(&obj, "content_index")?)
			} else {
				output
			}
		} else {
			Slot::Root
		};
		self.object(&obj, "", slot, snapshot)?;
		match ty {
			"content_block_stop" | "response.output_item.done" | "response.content_part.done" => {
				self.finish(slot)?
			},
			"response.output_text.done" => self.finish_content(slot, Kind::Text)?,
			"response.refusal.done" => self.finish_content(slot, Kind::Refusal)?,
			"response.function_call_arguments.done" => self.finish_content(slot, Kind::Arguments)?,
			"message_stop" => self.end = End::Message,
			"response.completed" | "response.incomplete" | "response.failed" => self.end = End::Response,
			_ => {},
		}
		Ok(())
	}

	fn indexed(
		&mut self,
		value: &Value,
		context: &str,
		parent: Slot,
		snapshot: bool,
	) -> Result<(), ()> {
		let items = value.as_array().ok_or(())?;
		let mut indices = BTreeSet::new();
		for item in items {
			if items.len() > 1 && item.get("index").is_none() {
				return Err(());
			}
			let i = index(item, "index")?;
			if !indices.insert(i) {
				return Err(());
			}
			let slot = match (context, parent) {
				("choices", Slot::Root) => Slot::Choice(i),
				("tool_calls", Slot::Choice(choice)) => Slot::Tool(choice, i),
				_ => return Err(()),
			};
			self.bind(slot, optional_str(item, "id")?)?;
			self.object(item, context, slot, snapshot)?;
			if context == "choices" && optional_str(item, "finish_reason")?.is_some() {
				self.finish(slot)?;
			}
		}
		Ok(())
	}

	fn content(&mut self, value: &Value, slot: Slot, snapshot: bool) -> Result<(), ()> {
		if let Some(text) = value.as_str() {
			return self.text(slot, Kind::Text, text, snapshot);
		}
		let items = value.as_array().ok_or(())?;
		for (pos, part) in items.iter().enumerate() {
			let block = match slot {
				Slot::Output(i) => Slot::Part(i, pos as u64),
				Slot::Root => Slot::Block(pos as u64),
				_ => slot,
			};
			if let Some(s) = part.as_str() {
				self.text(block, Kind::Text, s, snapshot)?;
			} else {
				self.object(part, "content", block, snapshot)?;
			}
		}
		Ok(())
	}

	fn object(&mut self, obj: &Value, context: &str, slot: Slot, snapshot: bool) -> Result<(), ()> {
		let fields = obj.as_object().ok_or(())?;
		let ty = optional_str(obj, "type")?;
		for (key, value) in fields {
			if value.is_null() {
				continue;
			}
			let field = key.as_str();
			if !supported(context, field, ty) {
				return Err(());
			}
			let string = || value.as_str().ok_or(());
			match field {
				"choices" | "tool_calls" => self.indexed(value, field, slot, snapshot)?,
				"content" => self.content(value, slot, snapshot)?,
				"response" => {
					if !value.is_object() {
						return Err(());
					}
					if let Some(output) = value.get("output").filter(|v| !v.is_null()) {
						self.outputs(output)?;
					}
				},
				"output" => self.outputs(value)?,
				"message" | "content_block" | "item" | "part" | "function" => {
					self.object(value, field, slot, snapshot || field == "message")?
				},
				"function_call" => {
					let Slot::Choice(i) = slot else {
						return Err(());
					};
					self.object(value, field, Slot::Legacy(i), snapshot)?;
				},
				"delta" if value.is_object() => self.object(value, field, slot, snapshot)?,
				"delta" => {
					let kind = match ty {
						Some(
							"response.function_call_arguments.delta" | "response.custom_tool_call_input.delta",
						) => Kind::Arguments,
						Some("response.refusal.delta") => Kind::Refusal,
						Some("response.reasoning_text.delta" | "response.reasoning_summary_text.delta") => {
							Kind::Reasoning
						},
						Some("response.output_text.delta") => Kind::Text,
						_ => return Err(()),
					};
					self.text(slot, kind, string()?, snapshot)?;
				},
				"text" => self.text(slot, Kind::Text, string()?, snapshot)?,
				"refusal" => self.text(slot, Kind::Refusal, string()?, snapshot)?,
				"thinking" | "reasoning_content" => {
					self.text(slot, Kind::Reasoning, string()?, snapshot)?
				},
				"arguments" | "partial_json" => self.text(slot, Kind::Arguments, string()?, snapshot)?,
				"name" => self.text(slot, Kind::ToolName, string()?, snapshot)?,
				"input" => {
					let text = serde_json::to_string(value).map_err(|_| ())?;
					self.text(slot, Kind::Arguments, &text, true)?;
				},
				"annotations" | "citations" | "logprobs" => {
					if !value.as_array().is_some_and(Vec::is_empty)
						&& !value.as_object().is_some_and(serde_json::Map::is_empty)
					{
						self.ancillary(serde_json::to_string(value).map_err(|_| ())?);
					}
				},
				_ => {},
			}
		}
		Ok(())
	}

	fn outputs(&mut self, value: &Value) -> Result<(), ()> {
		for (i, item) in value.as_array().ok_or(())?.iter().enumerate() {
			let slot = Slot::Output(i as u64);
			self.identify(slot, optional_str(item, "id")?)?;
			self.object(item, "output", slot, true)?;
		}
		Ok(())
	}
}
