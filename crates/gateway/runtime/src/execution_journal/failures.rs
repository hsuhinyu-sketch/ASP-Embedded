//! Fixed-cardinality signals. Never put request or principal IDs in labels.
use prometheus_client::encoding::EncodeLabelSet;
use prometheus_client::metrics::{counter::Counter, family::Family};
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

#[derive(Clone, Debug, PartialEq, Eq, Hash, EncodeLabelSet)]
pub(crate) struct Labels {
	reason: &'static str,
}

pub(crate) static FAILURES: LazyLock<Family<Labels, Counter>> = LazyLock::new(Family::default);

pub(super) struct Signal {
	reason: &'static str,
	last: Mutex<Option<Instant>>,
}

impl Signal {
	const fn new(reason: &'static str) -> Self {
		Self {
			reason,
			last: Mutex::new(None),
		}
	}

	fn record(&self, counters: &Family<Labels, Counter>, now: Instant) -> Option<u64> {
		let total = counters
			.get_or_create(&Labels {
				reason: self.reason,
			})
			.inc()
			+ 1;
		let mut last = self.last.lock().unwrap_or_else(|e| e.into_inner());
		if last.is_some_and(|t| now.saturating_duration_since(t) < Duration::from_secs(60)) {
			return None;
		}
		*last = Some(now);
		Some(total)
	}

	pub(super) fn report(&self) {
		if let Some(total) = self.record(&FAILURES, Instant::now()) {
			tracing::warn!(
				code = "EXECUTION_JOURNAL_FAILURE",
				reason = self.reason,
				total,
				"execution journal failure"
			);
		}
	}
}

pub(super) static ADMISSION: Signal = Signal::new("admission_exhausted");
pub(super) static RECONCILIATION: Signal = Signal::new("reconciliation_exhausted");
pub(super) static CORRELATION: Signal = Signal::new("correlation_exhausted");
pub(super) static QUEUE: Signal = Signal::new("queue_full");
pub(super) static WRITER: Signal = Signal::new("writer_quarantined");
pub(super) static UNAVAILABLE: Signal = Signal::new("unavailable");

#[cfg(test)]
#[test]
fn throttling_is_per_reason_and_never_suppresses_counts() {
	let counters = Family::default();
	let a = Signal::new("a");
	let b = Signal::new("b");
	let t = Instant::now();
	assert_eq!(a.record(&counters, t), Some(1));
	assert_eq!(b.record(&counters, t), Some(1));
	for _ in 0..100 {
		assert_eq!(a.record(&counters, t + Duration::from_secs(59)), None);
	}
	assert_eq!(a.record(&counters, t + Duration::from_secs(60)), Some(102));
}
