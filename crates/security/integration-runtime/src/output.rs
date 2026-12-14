//! Content classification is a delivery restriction, never an authorization grant.
use crate::DataClassification as Class;
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OutputControl {
	#[serde(skip_serializing_if = "Option::is_none")]
	pub model_response: Option<Policy>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub tool_result: Option<Policy>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub agent_artifact: Option<Policy>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Policy {
	pub default_classification: Class,
	pub max_classification: Class,
	rules: Vec<Rule>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Rule {
	classification: Class,
	pattern: String,
	#[serde(skip)]
	compiled: std::sync::OnceLock<regex::Regex>,
}

impl OutputControl {
	pub(super) fn validate(&self) -> Result<(), String> {
		let mut any = false;
		for policy in [
			&self.model_response,
			&self.tool_result,
			&self.agent_artifact,
		]
		.into_iter()
		.flatten()
		{
			any = true;
			if !(1..=16).contains(&policy.rules.len())
				|| policy.default_classification > policy.max_classification
			{
				return Err(
					"outputControl requires 1..16 rules and defaultClassification <= maxClassification"
						.into(),
				);
			}
			for rule in &policy.rules {
				if !(1..=512).contains(&rule.pattern.len()) {
					return Err("outputControl pattern must contain 1..512 bytes".into());
				}
				if rule.compiled.get().is_none() {
					let pattern = regex::RegexBuilder::new(&rule.pattern)
						.size_limit(512 * 1024)
						.dfa_size_limit(512 * 1024)
						.build()
						.map_err(|_| "invalid or excessive outputControl pattern")?;
					if pattern.is_match("") {
						return Err("outputControl pattern matches empty text".into());
					}
					let _ = rule.compiled.set(pattern);
				}
			}
		}
		if !any {
			return Err("outputControl requires at least one delivery scope".into());
		}
		Ok(())
	}
}

impl Policy {
	pub fn text(&self, text: &str) -> Option<Class> {
		if text.len() > 1024 * 1024 {
			return None;
		}
		let mut class = self.default_classification;
		for rule in &self.rules {
			if rule.compiled.get()?.is_match(text) {
				class = class.max(rule.classification);
			}
		}
		Some(class)
	}
	/// Bound the number of fields as well as the cumulative decoded text.
	pub fn json(&self, value: &Value) -> Option<Class> {
		let mut remaining = 1024 * 1024usize;
		let mut nodes = 8192usize;
		fn visit(policy: &Policy, v: &Value, bytes: &mut usize, nodes: &mut usize) -> Option<Class> {
			*nodes = nodes.checked_sub(1)?;
			let mut class = policy.default_classification;
			match v {
				Value::Object(map) => {
					for (key, item) in map {
						*bytes = bytes.checked_sub(key.len())?;
						class = class
							.max(policy.text(key)?)
							.max(visit(policy, item, bytes, nodes)?);
					}
				},
				Value::Array(items) => {
					for item in items {
						class = class.max(visit(policy, item, bytes, nodes)?);
					}
				},
				Value::String(s) => {
					*bytes = bytes.checked_sub(s.len())?;
					class = policy.text(s)?;
				},
				Value::Number(n) => {
					let text = n.to_string();
					*bytes = bytes.checked_sub(text.len())?;
					class = policy.text(&text)?;
				},
				_ => {},
			}
			Some(class)
		}
		visit(self, value, &mut remaining, &mut nodes)
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::SecurityConfig;
	use serde_json::json;
	fn declaration() -> Value {
		json!({"mode":"enforce","outputControl":{"toolResult":{
				"defaultClassification":"public","maxClassification":"internal",
				"rules":[{"pattern":"record","classification":"restricted"},{"pattern":"note","classification":"internal"}]
		}}})
	}
	#[test]
	fn reject_invalid_declarations_before_activation() {
		let mut value = declaration();
		for invalid in ["", "[", "a*", &"x".repeat(513)] {
			value["outputControl"]["toolResult"]["rules"][0]["pattern"] = json!(invalid);
			assert!(
				serde_json::from_value::<SecurityConfig>(value.clone())
					.unwrap()
					.validate_composition()
					.is_err()
			);
		}
		for overlay in [
			json!({}),
			json!({"agentArtifact":declaration()["outputControl"]["toolResult"]}),
		] {
			let config: SecurityConfig =
				serde_json::from_value(json!({"mode":"enforce","outputControl":overlay})).unwrap();
			assert!(config.validate_composition().is_err());
		}
		let mut value = declaration();
		value["mode"] = json!("audit");
		assert!(
			serde_json::from_value::<SecurityConfig>(value)
				.unwrap()
				.validate_composition()
				.is_err()
		);
		let mut value = declaration();
		value["outputControl"]["toolResult"]["unknown"] = json!(true);
		assert!(serde_json::from_value::<SecurityConfig>(value).is_err());
	}
	#[test]
	fn classification_is_monotone_and_bounded() {
		let config: SecurityConfig = serde_json::from_value(declaration()).unwrap();
		config.validate_composition().unwrap();
		let policy = config
			.output_control
			.as_ref()
			.unwrap()
			.tool_result
			.as_ref()
			.unwrap();
		assert_eq!(
			policy.json(&json!({"content":[{"text":"record note"},"note"]})),
			Some(Class::Restricted)
		);
		assert_eq!(policy.json(&json!({"note":123})), Some(Class::Internal));
		assert_eq!(policy.json(&json!("ordinary")), Some(Class::Public));
		assert_eq!(policy.json(&Value::Array(vec![Value::Null; 8192])), None);
		assert_eq!(
			policy.json(&json!(["a".repeat(524288), "b".repeat(524289)])),
			None
		);
		assert_eq!(
			serde_json::to_value(config.output_control.as_ref().unwrap()).unwrap(),
			declaration()["outputControl"]
		);
	}
}
