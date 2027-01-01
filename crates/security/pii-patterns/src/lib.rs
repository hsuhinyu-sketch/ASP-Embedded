//! Synchronous PII rules shared by native inspection and legacy prompt/response guards.
//! No gateway, async runtime, policy enforcement or external service dependencies.

use once_cell::sync::Lazy;

use pattern_recognizer::PatternRecognizer;
use phone_recognizer::PhoneRecognizer;

mod pattern_recognizer;
mod phone_recognizer;

mod native;
mod sensitive;
pub use native::{native_match, native_pattern, prepare_phone};

pub trait Recognizer {
	fn recognize(&self, text: &str) -> Vec<RecognizerResult>;
}

#[derive(Debug, Clone, PartialEq)]
pub struct RecognizerResult {
	pub entity_type: String,
	pub matched: String,
	pub start: usize,
	pub end: usize,
	pub score: f32,
}

pub static EMAIL: Lazy<PatternRecognizer> =
	Lazy::new(|| PatternRecognizer::new("EMAIL_ADDRESS", &[(crate::sensitive::EMAIL, 0.85)]));
pub static CC: Lazy<PatternRecognizer> =
	Lazy::new(|| PatternRecognizer::new("CREDIT_CARD", &[(crate::sensitive::CARD, 0.85)]));
pub struct Structured;
impl Recognizer for Structured {
	fn recognize(&self, text: &str) -> Vec<RecognizerResult> {
		static EXTRA: Lazy<Vec<PatternRecognizer>> = Lazy::new(|| {
			crate::sensitive::EXTRA
				.iter()
				.copied()
				.chain([("IP_ADDRESS", crate::sensitive::IP)])
				.map(|(k, p)| PatternRecognizer::new(k, &[(p, 0.9)]))
				.collect()
		});
		let mut out: Vec<_> = EXTRA.iter().flat_map(|r| r.recognize(text)).collect();
		out.sort_by_key(|r| (r.start, std::cmp::Reverse(r.end)));
		let mut end = 0;
		out.retain(|r| {
			if r.start >= end {
				end = r.end;
				true
			} else {
				false
			}
		});
		out
	}
}
pub static SSN: Lazy<PatternRecognizer> = Lazy::new(|| {
	PatternRecognizer::new(
		"SSN",
		&[
			(r"\b([0-9]{5})-([0-9]{4})\b", 0.05),
			(r"\b([0-9]{3})-([0-9]{6})\b", 0.05),
			(r"\b(([0-9]{3})-([0-9]{2})-([0-9]{4}))\b", 0.05),
			(r"\b[0-9]{9}\b", 0.05),
			(r"\b([0-9]{3})[- .]([0-9]{2})[- .]([0-9]{4})\b", 0.5),
		],
	)
});

pub static CA_SIN: Lazy<PatternRecognizer> = Lazy::new(|| {
	PatternRecognizer::new(
		"CA_SIN",
		&[
			(r"\b([0-9]{3})[- ]([0-9]{3})[- ]([0-9]{3})\b", 0.7),
			(r"\b[0-9]{9}\b", 0.3),
		],
	)
});

pub static PHONE: PhoneRecognizer = PhoneRecognizer;
