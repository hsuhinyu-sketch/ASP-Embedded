//! SSE guard driver, compiled only with the LLM protocol implementation.
mod decoder;
pub use decoder::StreamEventDecoder;
mod projection;
mod state;

use std::collections::VecDeque;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

use super::{FailureMode, StreamingEvaluator, StreamingGuardrailOutcome};
use bytes::Bytes;
use http_body::Frame;
use pin_project_lite::pin_project;
use tokio_sse_codec::Frame as SseFrame;
use tokio_util::codec::Decoder;
use tracing::warn;

/// Text bytes accumulated before triggering a guardrail evaluation.
/// Larger values reduce guardrail API calls but increase time-to-first-byte
/// and the amount of content discarded on a mid-stream block.
pub const DEFAULT_EVAL_THRESHOLD: usize = 1024;

/// Tail bytes of previously evaluated text prepended to each new window so
/// patterns spanning a batch boundary are still seen contiguously.
pub const OVERLAP_BYTES: usize = 256;

/// Return the last `max_bytes` of `s`, respecting UTF-8 char boundaries.
pub fn tail_chars(s: &str, max_bytes: usize) -> &str {
	if s.len() <= max_bytes {
		return s;
	}
	let mut start = s.len() - max_bytes;
	while !s.is_char_boundary(start) {
		start += 1;
	}
	&s[start..]
}

/// Run all evaluators against a window. Returns the rejection body if any evaluator blocked.
pub async fn evaluate_window(
	evaluators: &mut [Box<dyn StreamingEvaluator>],
	window: &str,
) -> Option<Bytes> {
	for ev in evaluators.iter_mut() {
		match ev.evaluate(window).await {
			Ok(Some(StreamingGuardrailOutcome::Blocked(body))) => {
				tracing::debug!("streaming guardrail blocked response window");
				return Some(body);
			},
			Ok(None) => {},
			Err(e) => match ev.failure_mode() {
				FailureMode::FailClosed => {
					warn!("streaming guardrail error, failing closed: {e}");
					return Some(Bytes::from_static(b"Content blocked by guardrail policy"));
				},
				FailureMode::FailOpen => {
					warn!("streaming guardrail error, failing open: {e}");
				},
			},
		}
	}
	None
}

// ---------------------------------------------------------------------------
// GuardedSseBody
// ---------------------------------------------------------------------------

/// Synthetic SSE error event sent to the client when a guardrail blocks content.
///
/// Encoded as a single `data: {...}\n\n` SSE frame.
fn guardrail_blocked_sse_bytes(body: Bytes) -> Bytes {
	let message = String::from_utf8_lossy(&body);
	let event = serde_json::json!({
		"error": {
			"type": "guardrail_blocked",
			"code": "guardrail_intervention",
			"message": message,
		}
	});
	Bytes::from(format!("data: {event}\n\n"))
}

type EvalFuture =
	Pin<Box<dyn Future<Output = (Vec<Box<dyn StreamingEvaluator>>, Option<Bytes>)> + Send + 'static>>;

/// Internal state machine for `GuardedSseBody`.
enum GuardedBodyState {
	/// Reading from upstream, holding frames until the eval threshold is reached.
	Buffering,
	/// Evaluating the current window asynchronously. `eof` records whether the
	/// upstream is already exhausted (this is the final evaluation).
	Evaluating { fut: EvalFuture, eof: bool },
	/// Yield held frames in order, then return to `Buffering` (or `Done` if `eof`).
	Flushing { queue: VecDeque<Bytes>, eof: bool },
	/// Send the synthetic error event then close.
	Blocked(Bytes),
	/// Done – no more frames.
	Done,
}

pin_project! {
	// An `http_body::Body` wrapper that implements windowed guardrail evaluation.
	pub struct GuardedSseBody<B, L = ()> {
		#[pin]
		inner: Option<B>,
		block_signal: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
		evaluators: Vec<Box<dyn StreamingEvaluator>>,
		eval_threshold: usize,
		buffer_limit: usize,
		held_frames: Vec<Bytes>,
		held_bytes: usize,
		projection: state::Projection,
		chunk: Bytes,
		trailers: Option<Frame<Bytes>>,
		sse_decoder: StreamEventDecoder,
		decode_buffer: bytes::BytesMut,
		state: GuardedBodyState,
		// Owns the rate-limit logger; dropped only when this body is fully consumed,
		// so telemetry is recorded at the correct time.
		logger: Option<L>,
	}
}

impl<B, L> GuardedSseBody<B, L> {
	/// Mark the exact frame boundary before yielding the synthetic rejection.
	pub fn observe_block(mut self, signal: std::sync::Arc<std::sync::atomic::AtomicBool>) -> Self {
		self.block_signal = Some(signal);
		self
	}
	/// Create a new `GuardedSseBody` with the default evaluation threshold.
	///
	/// * `inner` – the upstream SSE body.
	/// * `evaluators` – one evaluator per configured response guard.
	/// * `buffer_limit` – max bytes of held frames; reaching it forces an evaluation.
	/// * `logger` – rate-limit logger that must outlive the streaming response.
	pub fn new(
		inner: B,
		evaluators: Vec<Box<dyn StreamingEvaluator>>,
		buffer_limit: usize,
		logger: Option<L>,
	) -> Self {
		Self::with_threshold(
			inner,
			evaluators,
			buffer_limit,
			logger,
			DEFAULT_EVAL_THRESHOLD,
		)
	}

	/// Like [`GuardedSseBody::new`] but with an explicit evaluation threshold.
	pub fn with_threshold(
		inner: B,
		evaluators: Vec<Box<dyn StreamingEvaluator>>,
		buffer_limit: usize,
		logger: Option<L>,
		eval_threshold: usize,
	) -> Self {
		let buffer_limit = buffer_limit.clamp(1024, 4 * 1024 * 1024);
		Self {
			inner: Some(inner),
			block_signal: None,
			evaluators,
			eval_threshold: eval_threshold.clamp(1, buffer_limit),
			buffer_limit,
			held_frames: Vec::new(),
			held_bytes: 0,
			projection: state::Projection::new(buffer_limit),
			chunk: Bytes::new(),
			trailers: None,
			sse_decoder: StreamEventDecoder::with_max_size(buffer_limit),
			decode_buffer: bytes::BytesMut::new(),
			state: GuardedBodyState::Buffering,
			logger,
		}
	}

	/// Bound the logical streams independently of the HTTP data frame count.
	pub fn with_tracked_blocks(mut self, limit: std::num::NonZeroUsize) -> Self {
		self.projection.limit = limit.get();
		self
	}

	fn encode_frame(frame: SseFrame<Bytes>) -> Option<Bytes> {
		let SseFrame::Event(event) = frame else {
			return None;
		};
		Some(gateway_protocol_core::sse::encode_sse_event(
			if event.name == "message" {
				""
			} else {
				&event.name
			},
			event.data,
		))
	}
}

impl<B: http_body::Body<Data = Bytes>, L> http_body::Body for GuardedSseBody<B, L> {
	type Data = Bytes;
	type Error = B::Error;

	fn poll_frame(
		self: Pin<&mut Self>,
		cx: &mut Context<'_>,
	) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
		let mut this = self.project();
		let mut steps = 0;

		loop {
			// An always-ready source of comments/empty chunks must not monopolize a
			// Tokio worker and prevent outer deadlines or cancellation from polling.
			if steps == 64 {
				cx.waker().wake_by_ref();
				return Poll::Pending;
			}
			steps += 1;
			match this.state {
				// -----------------------------------------------------------------
				// Flushing: yield held frames one at a time.
				// -----------------------------------------------------------------
				GuardedBodyState::Flushing { queue, eof } => {
					if let Some(frame) = queue.pop_front() {
						return Poll::Ready(Some(Ok(Frame::data(frame))));
					} else if *eof {
						*this.state = GuardedBodyState::Done;
						this.inner.as_mut().set(None);
						return Poll::Ready(this.trailers.take().map(Ok));
					} else {
						*this.state = GuardedBodyState::Buffering;
					}
				},
				// -----------------------------------------------------------------
				// Blocked: yield synthetic error event, then done.
				// -----------------------------------------------------------------
				GuardedBodyState::Blocked(body) => {
					this.inner.as_mut().set(None);
					this.decode_buffer.clear();
					*this.chunk = Bytes::new();
					this.held_frames.clear();
					*this.projection = state::Projection::new(*this.buffer_limit);
					let body = std::mem::take(body);
					*this.state = GuardedBodyState::Done;
					if let Some(signal) = this.block_signal {
						signal.store(true, std::sync::atomic::Ordering::Release);
					}
					return Poll::Ready(Some(Ok(Frame::data(guardrail_blocked_sse_bytes(body)))));
				},
				// -----------------------------------------------------------------
				// Done: stream exhausted.
				// -----------------------------------------------------------------
				GuardedBodyState::Done => {
					this.inner.as_mut().set(None);
					return Poll::Ready(None);
				},
				// -----------------------------------------------------------------
				// Evaluating: poll the guardrail future for the current window.
				// -----------------------------------------------------------------
				GuardedBodyState::Evaluating { fut, eof } => match fut.as_mut().poll(cx) {
					Poll::Pending => return Poll::Pending,
					Poll::Ready((evaluators, blocked_body)) => {
						*this.evaluators = evaluators;
						if let Some(body) = blocked_body {
							this.held_frames.clear();
							*this.held_bytes = 0;
							*this.state = GuardedBodyState::Blocked(body);
						} else {
							let queue: VecDeque<Bytes> = this.held_frames.drain(..).collect();
							*this.held_bytes = 0;
							*this.state = GuardedBodyState::Flushing { queue, eof: *eof };
						}
					},
				},
				// -----------------------------------------------------------------
				// Buffering: read from upstream, holding frames until threshold.
				// -----------------------------------------------------------------
				GuardedBodyState::Buffering => {
					// Drain complete events before polling the transport. In particular
					// evaluation boundaries must not depend on HTTP coalescing.
					let eof = match this.sse_decoder.decode(this.decode_buffer) {
						Ok(Some(frame)) => {
							let SseFrame::Event(event) = &frame else {
								continue;
							};
							if this.projection.event(&event.data).is_err() {
								*this.state =
									GuardedBodyState::Blocked(Bytes::from_static(b"Invalid structured stream"));
								continue;
							}
							let Some(raw) = Self::encode_frame(frame) else {
								continue;
							};
							if this.held_frames.len() >= 1024
								|| this.held_bytes.saturating_add(raw.len()) > *this.buffer_limit
							{
								*this.state = GuardedBodyState::Blocked(Bytes::from_static(
									b"Stream window exceeds security budget",
								));
								continue;
							}
							*this.held_bytes += raw.len();
							this.held_frames.push(raw);
							if this.projection.pending_bytes() < *this.eval_threshold
								&& *this.held_bytes < *this.buffer_limit
							{
								continue;
							}
							false
						},
						Err(_) => {
							*this.state =
								GuardedBodyState::Blocked(Bytes::from_static(b"Invalid stream framing"));
							continue;
						},
						Ok(None) if !this.chunk.is_empty() => {
							let n = this
								.chunk
								.len()
								.min(this.buffer_limit.saturating_sub(this.decode_buffer.len()));
							if n == 0 {
								*this.state = GuardedBodyState::Blocked(Bytes::from_static(
									b"Stream frame exceeds security budget",
								));
								continue;
							}
							this
								.decode_buffer
								.extend_from_slice(&this.chunk.split_to(n));
							continue;
						},
						Ok(None) => match this
							.inner
							.as_mut()
							.as_pin_mut()
							.expect("active upstream")
							.poll_frame(cx)
						{
							Poll::Pending => return Poll::Pending,
							Poll::Ready(Some(Err(e))) => {
								*this.state = GuardedBodyState::Done;
								this.inner.as_mut().set(None);
								return Poll::Ready(Some(Err(e)));
							},
							Poll::Ready(Some(Ok(frame))) => match frame.into_data() {
								Ok(data) => {
									*this.chunk = data;
									continue;
								},
								Err(frame) => {
									*this.trailers = Some(frame);
									true
								},
							},
							Poll::Ready(None) => true,
						},
					};

					if eof && !matches!(this.sse_decoder.decode_eof(this.decode_buffer), Ok(None)) {
						*this.state = GuardedBodyState::Blocked(Bytes::from_static(b"Truncated stream event"));
						continue;
					}
					let windows = this.projection.take_windows();
					if windows.is_empty() {
						*this.held_bytes = 0;
						*this.state = GuardedBodyState::Flushing {
							queue: this.held_frames.drain(..).collect(),
							eof,
						};
						continue;
					}
					let mut evaluators = std::mem::take(this.evaluators);
					let fut: EvalFuture = Box::pin(async move {
						for window in windows {
							if let Some(body) = evaluate_window(&mut evaluators, &window).await {
								return (evaluators, Some(body));
							}
						}
						(evaluators, None)
					});
					*this.state = GuardedBodyState::Evaluating { fut, eof };
				},
			}
		}
	}
}
