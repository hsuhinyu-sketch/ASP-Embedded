use crate::*;
use regex::Regex;
use security_pii_patterns::{native_match, native_pattern, prepare_phone};
pub struct NativeDetector {
	rules: Vec<(String, Regex)>,
	max_bytes: usize,
	max_findings: usize,
	timeout: std::time::Duration,
}
impl NativeDetector {
	pub fn new(config: &PiiConfig) -> Result<Self, PiiError> {
		config.validate()?;
		let mut rules = Vec::new();
		for entity in config.policy.entities.keys() {
			let pattern = native_pattern(entity)
				.or_else(|| config.custom_rules.get(entity).map(String::as_str))
				.ok_or(PiiError::InvalidConfig)?;
			let regex = regex::RegexBuilder::new(pattern)
				.size_limit(1_048_576)
				.dfa_size_limit(1_048_576)
				.build()
				.map_err(|_| PiiError::InvalidConfig)?;
			if regex.is_match("") {
				return Err(PiiError::InvalidConfig);
			}
			rules.push((entity.clone(), regex));
		}
		Ok(Self {
			rules,
			max_bytes: config.max_text_bytes,
			max_findings: config.max_findings,
			timeout: std::time::Duration::from_millis(config.timeout_ms),
		})
	}
}
#[async_trait::async_trait]
impl PiiDetector for NativeDetector {
	async fn prepare(&self) -> Result<(), PiiError> {
		if !self
			.rules
			.iter()
			.any(|(entity, _)| entity == "PHONE_NUMBER")
		{
			return Ok(());
		}
		tokio::task::spawn_blocking(prepare_phone)
			.await
			.map_err(|_| PiiError::Unavailable)
	}

	async fn detect(&self, text: &str, _language: &str) -> Result<Vec<PiiFinding>, PiiError> {
		if text.len() > self.max_bytes {
			return Err(PiiError::InputLimit);
		}
		let deadline = tokio::time::Instant::now() + self.timeout;
		let mut output = Vec::new();
		for (entity, regex) in &self.rules {
			for (index, item) in regex.find_iter(text).enumerate() {
				// Bound time spent on rejected candidates too. Individual regex searches and
				// phone parses are synchronous; cancellation resumes at these checkpoints.
				if index != 0 && index % 32 == 0 {
					tokio::task::yield_now().await;
				}
				if tokio::time::Instant::now() >= deadline {
					return Err(PiiError::Timeout);
				}
				let end = native_match(entity, text, item.range());
				if tokio::time::Instant::now() >= deadline {
					return Err(PiiError::Timeout);
				}
				let Some(end) = end else { continue };
				if output.len() == self.max_findings {
					return Err(PiiError::FindingLimit);
				}
				output.push(PiiFinding {
					entity_type: entity.clone(),
					start: item.start(),
					end,
					confidence: 0.8,
					source: "native".into(),
				});
			}
			if tokio::time::Instant::now() >= deadline {
				return Err(PiiError::Timeout);
			}
		}
		Ok(output)
	}
}
