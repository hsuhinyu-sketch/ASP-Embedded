//! Single writer. Callers never hold the journal mutex while waiting for durability.
use super::{EventJournal, SecurityEventStore, SecurityTimelineEvent};
use crossbeam::channel::{Receiver, Sender, bounded};
use std::{
	io,
	sync::{
		Mutex,
		atomic::{AtomicU64, Ordering},
	},
	thread,
	time::{Duration, Instant},
};

type Ack = Result<(), String>;
struct Job {
	event: SecurityTimelineEvent,
	ack: Option<Sender<Ack>>,
}
pub(super) struct Writer {
	tx: Mutex<Option<Sender<Job>>>,
	join: Mutex<Option<thread::JoinHandle<()>>>,
	wait: Duration,
	rejected: AtomicU64,
}
fn setting(name: &str, default: usize, max: usize) -> io::Result<usize> {
	match std::env::var(name) {
		Err(std::env::VarError::NotPresent) => Ok(default),
		Ok(value) if value.parse::<usize>().is_ok_and(|n| (1..=max).contains(&n)) => {
			Ok(value.parse().unwrap())
		},
		_ => Err(io::Error::other(format!("{name} must be in 1..={max}"))),
	}
}
pub(super) fn reserve_percent() -> io::Result<usize> {
	setting("ASP_AUDIT_RESERVE_PERCENT", 15, 40)
}

// Only trusted event metadata can unlock the reserve, never a configurable policy ID.
fn priority(event: &SecurityTimelineEvent) -> bool {
	use super::{DecisionEffect, SecurityEventKind};
	matches!(event.decision, Some(DecisionEffect::Deny))
		|| matches!(event.kind, SecurityEventKind::OutputInspection)
		|| (matches!(event.kind, SecurityEventKind::Authorization)
			&& matches!(
				event
					.details
					.get("routing")
					.and_then(|v| v.get("stage"))
					.and_then(|v| v.as_str()),
				Some("dispatch" | "continuation")
			))
}
impl Writer {
	pub(super) fn start(store: SecurityEventStore) -> io::Result<Self> {
		let limit = setting("ASP_AUDIT_BATCH", 64, 128)?;
		let delay = Duration::from_millis(setting("ASP_AUDIT_INTERVAL_MS", 1, 5)? as u64);
		let (tx, rx) = bounded(setting("ASP_AUDIT_QUEUE", 512, 4096)?);
		let wait = match std::env::var("ASP_AUDIT_BACKPRESSURE").as_deref() {
			Err(std::env::VarError::NotPresent) | Ok("failClosed") => Duration::ZERO,
			Ok("wait") => Duration::from_millis(100),
			_ => {
				return Err(io::Error::other(
					"expected ASP_AUDIT_BACKPRESSURE=failClosed or wait",
				));
			},
		};
		let join = thread::Builder::new()
			.name("audit-commit".into())
			.spawn(move || run(store, rx, limit, delay))?;
		Ok(Self {
			tx: Mutex::new(Some(tx)),
			join: Mutex::new(Some(join)),
			wait,
			rejected: AtomicU64::new(0),
		})
	}
	pub(super) fn submit(&self, event: SecurityTimelineEvent, required: bool) -> Ack {
		let tx = self
			.tx
			.lock()
			.map_err(|_| "audit writer poisoned")?
			.clone()
			.ok_or("audit writer closed")?;
		// The ordinary AuditSink callback returns no Result. Apply backpressure
		// rather than silently dropping evidence when the bounded queue fills.
		if !required {
			return match tx.try_send(Job { event, ack: None }) {
				Ok(()) => Ok(()),
				Err(crossbeam::channel::TrySendError::Full(job)) => {
					security_integration_runtime::with_blocking_io(|| tx.send(job))
						.map_err(|_| "audit writer stopped".into())
				},
				Err(_) => Err("audit writer stopped".into()),
			};
		}
		let (ack, done) = bounded(1);
		let started = Instant::now();
		let result = tx.send_timeout(
			Job {
				event,
				ack: Some(ack),
			},
			self.wait,
		);
		let enqueue_ns = started.elapsed().as_nanos() as u64;
		drop(tx);
		tracing::debug!(target: "asp_audit_timing", enqueue_ns, "mandatory enqueue");
		if let Err(error) = result {
			let reason = if error.is_disconnected() {
				"disconnected"
			} else if self.wait.is_zero() {
				"queue_full"
			} else {
				"enqueue_timeout"
			};
			tracing::warn!(target: "asp_audit_timing", reason, "mandatory enqueue failed");
			self.rejected.fetch_add(1, Ordering::Relaxed);
			return Err("audit queue full or disconnected".into());
		}
		// A timeout after enqueue could misreport the outcome of an in-progress fsync.
		done
			.recv()
			.map_err(|_| "audit writer stopped before acknowledgement")?
	}
	pub(super) fn rejected(&self) -> u64 {
		self.rejected.load(Ordering::Relaxed)
	}
	pub(super) fn drain(&self) -> Ack {
		self.tx.lock().map_err(|_| "audit sender poisoned")?.take();
		let mut handle = self.join.lock().map_err(|_| "audit join poisoned")?;
		if let Some(join) = handle.take() {
			join.join().map_err(|_| "audit writer panicked")?;
		}
		Ok(())
	}
}
impl Drop for Writer {
	fn drop(&mut self) {
		let _ = self.drain();
	}
}
fn run(store: SecurityEventStore, rx: Receiver<Job>, limit: usize, delay: Duration) {
	let mut events = Vec::with_capacity(limit);
	let mut acks = Vec::with_capacity(limit);
	let (mut committed, mut groups, mut failures) = (0u64, 0u64, 0u64);
	while let Ok(first) = rx.recv() {
		let until = Instant::now() + delay;
		events.push(first.event);
		acks.push(first.ack);
		while events.len() < limit {
			let Ok(job) = rx.recv_deadline(until) else {
				break;
			};
			events.push(job.event);
			acks.push(job.ack);
		}
		let mut offset = 0;
		while offset < events.len() {
			match commit(&store, &mut events[offset..]) {
				Ok(n) => {
					tracing::debug!(target: "asp_audit_timing", batch_records = n, "committed");
					groups += 1;
					committed += n as u64;
					for ack in acks[offset..offset + n].iter().flatten() {
						let _ = ack.send(Ok(()));
					}
					offset += n;
				},
				Err(error) => {
					// A capacity failure may be recoverable for the next (smaller) record.
					// A quarantined writer will reject all remaining records.
					failures += 1;
					store
						.inner
						.persistence_failures
						.fetch_add(1, Ordering::Relaxed);
					if let Some(ack) = &acks[offset] {
						let _ = ack.send(Err(error));
					}
					offset += 1;
				},
			}
		}
		events.clear();
		acks.clear();
	}
	if let Ok(Some(status)) = store.status().map(|s| s.capacity) {
		tracing::info!(
			committed,
			groups,
			failures,
			reserve_bytes = status.reserve_bytes,
			writable_bytes = status.writable_bytes,
			admission_blocks = status.admission_blocks,
			priority_overflows = status.priority_overflows,
			required_denial_overflows = store
				.inner
				.required_denial_overflows
				.load(Ordering::Relaxed),
			"managed audit drained"
		);
	}
}
fn commit(
	store: &SecurityEventStore,
	events: &mut [SecurityTimelineEvent],
) -> Result<usize, String> {
	let mut guard = store
		.inner
		.journal
		.lock()
		.map_err(|_| "audit journal poisoned")?;
	let Some(EventJournal::Managed(writer)) = guard.as_mut() else {
		return Err("managed journal unavailable".into());
	};
	let start = writer.next_sequence();
	for (i, event) in events.iter_mut().enumerate() {
		event.sequence = start
			.checked_add(i as u64)
			.ok_or("audit sequence exhausted")?;
	}
	let result = writer.append_classified(events, priority);
	let status = writer.status();
	// A failed dispatch produces two distinct denials: the required-audit
	// decision and a route outcome. Count the former separately per gate.
	if result.is_err()
		&& matches!(status.state, security_audit::AuditCapacityState::Exhausted)
		&& matches!(events[0].decision, Some(super::DecisionEffect::Deny))
		&& events[0].policy_id.as_deref() == Some("security:required-audit-unavailable")
		&& !events[0].details.contains_key("routing")
	{
		store
			.inner
			.required_denial_overflows
			.fetch_add(1, Ordering::Relaxed);
	}
	store.report_capacity(&status, result.as_ref().err());
	let n = result.map_err(|e| format!("audit commit failed: {e}"))?;
	for event in &events[..n] {
		store.publish(event);
	}
	Ok(n)
}
