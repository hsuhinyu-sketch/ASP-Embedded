//! ARCH-4.1 executable specification. No writer, transport or authorization capability.
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Attempt {
	request_id: String,
	operation_id: String,
	parent_operation_id: Option<String>,
	attempt: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Record {
	version: u8,
	key: Attempt,
	sequence: u8,
	fact: Fact,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase", deny_unknown_fields)]
enum Fact {
	Authorized {
		binding: u64,
	},
	IntentCommitted {
		binding: u64,
	},
	SendStarted,
	Headers {
		status: u16,
	},
	Accepted,
	NotSent {
		reason: Stop,
	},
	OutcomeUnknown {
		reason: Loss,
	},
	Confirmed {
		result: ResultCode,
		receipt: u64,
	},
	Reconciled {
		terminal: u8,
		result: ResultCode,
		receipt: u64,
	},
	Delivery {
		state: Delivery,
		bytes: u64,
	},
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
enum Stop {
	Denied,
	Cancelled,
	PreparationFailed,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
enum Loss {
	Timeout,
	Disconnected,
	LocalCancel,
	Recovery,
	NoReceipt,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
enum ResultCode {
	Succeeded,
	Failed,
	Cancelled,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
enum Delivery {
	None,
	Partial,
	Complete,
	Withheld,
}

#[derive(Default, Debug)]
struct History {
	// One attempt only. At most five progress facts, one terminal, delivery and reconciliation.
	records: Vec<Record>,
}

impl History {
	fn apply(&mut self, record: Record) -> Result<bool, &'static str> {
		use Fact::*;
		let k = &record.key;
		if record.version != 1
			|| k.request_id.trim().is_empty()
			|| k.operation_id.trim().is_empty()
			|| k
				.parent_operation_id
				.as_ref()
				.is_some_and(|p| p.trim().is_empty() || p == &k.operation_id)
			|| self.records.first().is_some_and(|r| r.key != *k)
		{
			return Err("identity or version");
		}
		let index = usize::from(record.sequence);
		if let Some(old) = self.records.get(index) {
			return if old == &record {
				Ok(false)
			} else {
				Err("conflicting event")
			};
		}
		if index != self.records.len() {
			return Err("sequence gap");
		}
		let last = self.records.last().map(|r| r.fact);
		let terminal = self.records.iter().find(|r| {
			matches!(
				r.fact,
				NotSent { .. } | Confirmed { .. } | OutcomeUnknown { .. }
			)
		});
		let valid = match record.fact {
			Authorized { binding } => last.is_none() && binding != 0,
			IntentCommitted { binding } => last == Some(Authorized { binding }),
			SendStarted => matches!(last, Some(IntentCommitted { .. })),
			Headers { status } => last == Some(SendStarted) && (200..=599).contains(&status),
			Accepted => matches!(last, Some(SendStarted | Headers { .. })),
			NotSent { .. } => matches!(
				last,
				None | Some(Authorized { .. } | IntentCommitted { .. })
			),
			OutcomeUnknown { reason } => {
				matches!(last, Some(SendStarted | Headers { .. } | Accepted))
					|| (reason == Loss::Recovery && matches!(last, Some(IntentCommitted { .. })))
			},
			Confirmed { receipt, .. } => {
				receipt != 0 && matches!(last, Some(SendStarted | Headers { .. } | Accepted))
			},
			Reconciled {
				terminal: reference,
				receipt,
				..
			} => {
				receipt != 0
					&& terminal
						.is_some_and(|r| r.sequence == reference && matches!(r.fact, OutcomeUnknown { .. }))
					&& !self
						.records
						.iter()
						.any(|r| matches!(r.fact, Reconciled { .. }))
			},
			Delivery { state, bytes } => {
				terminal.is_some_and(|r| match state {
					self::Delivery::None | self::Delivery::Withheld => bytes == 0,
					self::Delivery::Partial => bytes > 0 && !matches!(r.fact, NotSent { .. }),
					self::Delivery::Complete => !matches!(r.fact, NotSent { .. }),
				}) && !self
					.records
					.iter()
					.any(|r| matches!(r.fact, Delivery { .. }))
			},
		};
		if !valid {
			return Err("invalid transition");
		}
		self.records.push(record);
		Ok(true)
	}
}

fn event(sequence: u8, fact: Fact) -> Record {
	Record {
		version: 1,
		key: Attempt {
			request_id: "req".into(),
			operation_id: "op".into(),
			parent_operation_id: None,
			attempt: 0,
		},
		sequence,
		fact,
	}
}

const START: [Fact; 3] = [
	Fact::Authorized { binding: 7 },
	Fact::IntentCommitted { binding: 7 },
	Fact::SendStarted,
];
const SUCCESS: Fact = Fact::Confirmed {
	result: ResultCode::Succeeded,
	receipt: 8,
};
const UNKNOWN: Fact = Fact::OutcomeUnknown {
	reason: Loss::Disconnected,
};

fn history(facts: &[Fact]) -> History {
	let mut h = History::default();
	for (i, f) in facts.iter().enumerate() {
		assert_eq!(h.apply(event(i as u8, *f)), Ok(true));
	}
	h
}

#[test]
fn frozen_trace_roundtrips_and_replays_once() {
	let mut h = History::default();
	let trace = include_str!("../../../../benchmarks/arch_round4/fixtures/unknown.jsonl");
	for added in [true, false] {
		for line in trace.lines() {
			let r: Record = serde_json::from_str(line).unwrap();
			assert_eq!(serde_json::to_string(&r).unwrap(), line);
			assert_eq!(h.apply(r), Ok(added));
		}
	}
	assert_eq!(h.records.len(), 8);
	assert_eq!(h.records[5].fact, UNKNOWN);
}

#[test]
fn no_dispatch_without_matching_committed_intent() {
	for i in 0..=2 {
		let mut h = history(&START[..i]);
		assert!(h.apply(event(i as u8, SUCCESS)).is_err());
		if i < 2 {
			assert!(h.apply(event(i as u8, Fact::SendStarted)).is_err());
		}
		assert!(
			h.apply(event(i as u8, Fact::IntentCommitted { binding: 9 }))
				.is_err()
		);
		h.apply(event(
			i as u8,
			Fact::NotSent {
				reason: Stop::Denied,
			},
		))
		.unwrap();
		assert!(h.apply(event(i as u8 + 1, Fact::SendStarted)).is_err());
	}
}

#[test]
fn recovery_preserves_uncertainty_even_without_send_marker() {
	let mut h = history(&START[..2]);
	h.apply(event(
		2,
		Fact::OutcomeUnknown {
			reason: Loss::Recovery,
		},
	))
	.unwrap();
	for f in [
		SUCCESS,
		Fact::SendStarted,
		Fact::NotSent {
			reason: Stop::Cancelled,
		},
		Fact::Reconciled {
			terminal: 1,
			result: ResultCode::Failed,
			receipt: 8,
		},
	] {
		assert!(h.apply(event(3, f)).is_err());
	}
	let correction = Fact::Reconciled {
		terminal: 2,
		result: ResultCode::Failed,
		receipt: 8,
	};
	h.apply(event(3, correction)).unwrap();
	assert!(h.apply(event(4, correction)).is_err());
}

#[test]
fn headers_and_acceptance_are_not_terminal() {
	let mut h = history(&START);
	for (i, f) in [(3, Fact::Headers { status: 202 }), (4, Fact::Accepted)] {
		h.apply(event(i, f)).unwrap();
		assert!(
			h.apply(event(
				i + 1,
				Fact::Delivery {
					state: Delivery::Complete,
					bytes: 1
				}
			))
			.is_err()
		);
		assert!(
			h.apply(event(
				i + 1,
				Fact::NotSent {
					reason: Stop::Cancelled
				}
			))
			.is_err()
		);
	}
	assert!(
		h.apply(event(
			5,
			Fact::Confirmed {
				result: ResultCode::Cancelled,
				receipt: 0
			}
		))
		.is_err()
	);
	h.apply(event(
		5,
		Fact::OutcomeUnknown {
			reason: Loss::LocalCancel,
		},
	))
	.unwrap();
}

#[test]
fn execution_and_output_filtering_are_independent() {
	let mut h = history(&START);
	h.apply(event(3, SUCCESS)).unwrap();
	for f in [
		UNKNOWN,
		SUCCESS,
		Fact::Delivery {
			state: Delivery::Partial,
			bytes: 0,
		},
		Fact::Delivery {
			state: Delivery::Withheld,
			bytes: 3,
		},
	] {
		assert!(h.apply(event(4, f)).is_err());
	}
	h.apply(event(
		4,
		Fact::Delivery {
			state: Delivery::Withheld,
			bytes: 0,
		},
	))
	.unwrap();
	assert!(
		h.apply(event(
			5,
			Fact::Delivery {
				state: Delivery::Complete,
				bytes: 42
			}
		))
		.is_err()
	);
	assert_eq!(h.records[3].fact, SUCCESS);
}

#[test]
fn isolate_attempts_children_and_versions() {
	let mut h = history(&START);
	let mut r = event(3, UNKNOWN);
	r.key.attempt = 1;
	assert!(h.apply(r).is_err());
	let mut r = event(3, UNKNOWN);
	r.key.operation_id = "sibling".into();
	assert!(h.apply(r).is_err());
	let mut r = event(3, UNKNOWN);
	r.version = 2;
	assert!(h.apply(r).is_err());
	assert!(h.apply(event(4, UNKNOWN)).is_err());
	assert!(h.apply(event(0, Fact::Authorized { binding: 9 })).is_err());
	assert_eq!(h.records.len(), 3);
	let mut r = event(0, START[0]);
	r.key.parent_operation_id = Some("op".into());
	assert!(History::default().apply(r).is_err());
}

#[test]
fn reject_legacy_events_and_unexpected_payload() {
	assert!(
		serde_json::from_str::<Record>(r#"{"requestId":"req","sequence":1,"details":{}}"#).is_err()
	);
	assert!(
		serde_json::from_str::<Fact>(r#"{"kind":"authorized","binding":7,"body":"unexpected"}"#)
			.is_err()
	);
}

#[test]
fn trusted_terminal_is_distinct_from_transport_status() {
	for result in [
		ResultCode::Succeeded,
		ResultCode::Failed,
		ResultCode::Cancelled,
	] {
		let mut h = history(&START);
		h.apply(event(3, Fact::Headers { status: 200 })).unwrap();
		h.apply(event(
			4,
			Fact::Confirmed {
				result,
				receipt: 11,
			},
		))
		.unwrap();
		h.apply(event(
			5,
			Fact::Delivery {
				state: Delivery::Complete,
				bytes: 16,
			},
		))
		.unwrap();
		assert!(
			h.apply(event(
				6,
				Fact::Reconciled {
					terminal: 4,
					result,
					receipt: 12
				}
			))
			.is_err()
		);
	}
}
