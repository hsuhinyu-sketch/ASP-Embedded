//! Default `protocol` selects codecs, providers, routing and streaming.
//! With default features disabled, only shared config, observation and pricing values remain.
//! This data-only selection supplies no model execution or authorization.
//!
//! LLM protocol data, conversion, pricing, provider descriptors and streaming guards.
//!
//! `GuardedSseBody` implements **windowed guardrail evaluation**:
//!
//! 1. Decode complete events independently of HTTP chunk boundaries.
//! 2. Accumulate deltas by answer, content block, tool slot and field. Each
//!    logical stream has its own UTF-8 overlap. Check snapshots separately.
//! 3. Release the original event sequence only after the entire pending batch
//!    passes. A rejection discards the batch, but cannot retract earlier output.
//!
//! This is not 100% accurate: a guard that needs full-response context, or a
//! pattern spanning more than the overlap window, can be missed.

pub mod catalog;
#[cfg(feature = "protocol")]
pub mod content;
#[cfg(feature = "protocol")]
pub mod conversion;
pub mod error;
pub mod provider;
#[cfg(feature = "protocol")]
pub mod routing;
#[cfg(feature = "protocol")]
pub mod streaming;
pub mod types;

pub use error::WireError;
pub use types::{CacheTokenConvention, LLMResponse};

use bytes::Bytes;

#[cfg(feature = "protocol")]
mod guard;
#[cfg(feature = "protocol")]
pub use guard::{
	DEFAULT_EVAL_THRESHOLD, GuardedSseBody, OVERLAP_BYTES, StreamEventDecoder, evaluate_window,
	tail_chars,
};

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(rename = "WebhookFailureMode"))]
#[derive(Default, Copy, PartialEq, Eq)]
pub enum FailureMode {
	/// Reject the request when the webhook guardrail is unavailable (default).
	#[default]
	#[serde(rename = "failClosed")]
	FailClosed,
	/// Allow the request through when the webhook guardrail is unavailable.
	#[serde(rename = "failOpen")]
	FailOpen,
}

#[async_trait::async_trait]
pub trait StreamingEvaluator: Send {
	/// Evaluate a text window. Returns `Some(Blocked)` if the content should be blocked.
	async fn evaluate(&mut self, window: &str) -> anyhow::Result<Option<StreamingGuardrailOutcome>>;

	/// Returns the failure mode to apply when `evaluate` returns an error.
	/// Guard types without an explicit `failure_mode` field default to `FailOpen`.
	fn failure_mode(&self) -> FailureMode {
		FailureMode::FailOpen
	}
}

/// Outcome returned by a `StreamingEvaluator`.
pub enum StreamingGuardrailOutcome {
	/// Content was blocked; include the rejection body to encode for the stream.
	Blocked(Bytes),
}

#[cfg(all(test, feature = "protocol"))]
mod tests;
