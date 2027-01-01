//! Optional, private transport-attempt journal. An observation never grants permission
//! and never asserts a remote business commit or downstream delivery.
use security_audit::{StateJournal, StateJournalConfig};
use serde::{Deserialize, Serialize};
use std::{
	collections::BTreeSet,
	io,
	sync::{Mutex, OnceLock},
	time::{Duration, Instant},
};

mod correlation;
#[cfg(test)]
mod delivery_tests;
pub(crate) mod failures;
mod lifecycle;
#[cfg(feature = "gateway-llm")]
pub(crate) use correlation::{BlockSignal, rejection};
pub(crate) use correlation::{ConfigRef, Force, ResponseTrace, Termination, blocked, observe};
use crossbeam::channel::{Sender, bounded};
#[cfg(feature = "gateway-mcp")]
pub(crate) use lifecycle::TaskLink;
use lifecycle::{InputKind, Progress, TaskReceipt};
struct Store {
	tx: Sender<Command>,
	version: u8,
}
static STORE: OnceLock<Store> = OnceLock::new();
pub(crate) fn extended() -> bool {
	STORE.get().is_some_and(|s| s.version == 3)
}
#[derive(Clone)]
pub(crate) struct SamplingParent(pub String);
#[derive(Clone)]
pub(crate) struct ModelDigest(pub String);
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
enum Disposition {
	Complete,
	Partial,
	NotObserved,
	Filtered,
	Unknown,
}

const TAIL: u64 = 256;
const DELIVERY_TAIL: u64 = 384;

#[derive(Clone, Copy)]
struct Delivery {
	state: Disposition,
	status: Option<u16>,
	business: Option<u64>,
	response: Option<u64>,
	reason: Option<Termination>,
}

impl Delivery {
	// Legacy readers count a fully emitted error page as local EOS.
	fn legacy_state(&self) -> Disposition {
		if self.reason == Some(Termination::ErrorResponse) {
			Disposition::Complete
		} else {
			self.state
		}
	}

	fn validate(&self) -> io::Result<()> {
		use Disposition as D;
		use Termination as T;
		let valid = match (self.reason, self.business, self.response) {
			// Crash recovery has no observed byte counts or termination reason.
			(None, None, None) => self.state == D::Unknown && self.status.is_none(),
			(Some(reason), Some(business), Some(response)) if business <= response => {
				match reason {
					T::Normal => {
						self.state == D::Complete
							&& self.status.is_some_and(|s| !(400..600).contains(&s))
							&& business == response
					},
					T::ErrorResponse => self.state == D::NotObserved && business == 0,
					T::Blocked if business == 0 => self.state == D::Filtered,
					// A forced stop can coincide with a guardrail rejection.
					T::Timeout | T::Cancelled | T::TransportError if business == 0 => {
						matches!(self.state, D::Filtered | D::NotObserved)
					},
					_ => self.state == D::Partial,
				}
			},
			_ => false,
		};
		if !valid {
			return Err(Self::inconsistent());
		}
		Ok(())
	}

	fn inconsistent() -> io::Error {
		io::Error::new(io::ErrorKind::InvalidData, "inconsistent delivery evidence")
	}
}

const LIMIT: usize = 1024;

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) enum Evidence {
	NotSent,
	Unknown,
	RecoveredUnknown,
	TransportError,
	BodyComplete,
	BodyError,
	RpcResult,
	RpcError,
	ToolError,
	TaskAccepted,
	AdapterReturned,
	StreamOpened,
	Retrieved,
}

#[derive(Serialize, Deserialize)]
#[serde(
	tag = "kind",
	rename_all = "camelCase",
	rename_all_fields = "camelCase",
	deny_unknown_fields
)]
enum Entry {
	ExecutionJournal {
		version: u8,
	},
	Intent {
		id: u64,
		millis: i64,
		request_id: String,
		operation_id: String,
		parent_operation_id: Option<String>,
		attempt: usize,
		protocol: Protocol,
		target_digest: String,
		input_digest: Option<String>,
		#[serde(default, skip_serializing_if = "Option::is_none")]
		input_kind: Option<InputKind>,
		#[serde(default)]
		binding: Option<correlation::Binding>,
		#[serde(default)]
		track_delivery: bool,
	},
	SendStarted {
		id: u64,
		millis: i64,
	},
	Reconciled {
		id: u64,
		initial_end_id: u64,
		millis: i64,
		receipt_digest: String,
		outcome: TaskReceipt,
	},
	Delivery {
		request_id: String,
		millis: i64,
		state: Disposition,
		status: Option<u16>,
		body_bytes: Option<u64>,
		#[serde(default, skip_serializing_if = "Option::is_none")]
		business_body_bytes: Option<u64>,
		#[serde(default, skip_serializing_if = "Option::is_none")]
		response_body_bytes: Option<u64>,
		#[serde(default, skip_serializing_if = "Option::is_none")]
		delivery_state: Option<Disposition>,
		#[serde(default, skip_serializing_if = "Option::is_none")]
		termination_reason: Option<Termination>,
	},
	End {
		id: u64,
		millis: i64,
		evidence: Evidence,
		status: Option<u16>,
	},
}
#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) enum Protocol {
	Mcp,
	Llm,
	#[serde(rename = "a2a")]
	A2a,
	McpTask,
	McpNotification,
	McpReverse,
	McpGet,
	McpDelete,
	Sampling,
	RagEmbedding,
	RagQuery,
}

struct Ledger {
	journal: StateJournal,
	next: u64,
	active: BTreeSet<u64>,
	progress: Progress,
	deliveries: BTreeSet<String>,
	batch: Option<Vec<Entry>>,
	staged: u64,
}
fn time() -> i64 {
	chrono::Utc::now().timestamp_millis()
}

impl Ledger {
	#[cfg(test)]
	fn open(config: &StateJournalConfig) -> io::Result<Self> {
		Self::open_version(config, 2)
	}
	fn open_version(config: &StateJournalConfig, expected: u8) -> io::Result<Self> {
		let start = Instant::now();
		let deadline = || {
			if start.elapsed() > Duration::from_secs(10) {
				Err(io::Error::other("execution recovery timeout"))
			} else {
				Ok(())
			}
		};

		let mut next = 0;
		let mut active = BTreeSet::new();
		let mut progress = Progress::default();
		let mut deliveries = BTreeSet::new();
		let mut journal = StateJournal::open(config, |row: Entry| {
			deadline()?;
			match row {
				Entry::ExecutionJournal {
					version: v @ (2 | 3),
				} if next == 0 && v == expected => {
					next = 1;
				},
				Entry::Intent {
					id,
					request_id,
					protocol,
					input_kind,
					input_digest,
					track_delivery,
					..
				} if next != 0 && id == next && active.len() < LIMIT => {
					if track_delivery {
						deliveries.insert(request_id);
						if deliveries.len() > LIMIT {
							return Err(io::Error::other("too many pending deliveries"));
						}
					}
					if let Some(kind) = input_kind {
						kind.validate(protocol, input_digest.as_deref())?;
						progress.intent(id, protocol);
					}
					active.insert(id);
					next += 1;
				},
				Entry::SendStarted { id, .. } => progress.start(id)?,
				Entry::End { id, evidence, .. } if active.remove(&id) => progress.finish(id, evidence)?,
				Entry::Reconciled {
					id,
					initial_end_id,
					receipt_digest,
					..
				} => progress.resolve(id, initial_end_id, &receipt_digest)?,
				Entry::Delivery {
					request_id,
					state,
					status,
					body_bytes,
					business_body_bytes,
					response_body_bytes,
					delivery_state,
					termination_reason,
					..
				} => {
					// Legacy rows may carry error or denial bytes in bodyBytes.
					// Only the extended format promises a business-byte projection.
					if delivery_state.is_some()
						|| termination_reason.is_some()
						|| business_body_bytes.is_some()
						|| response_body_bytes.is_some()
					{
						let delivery = Delivery {
							state: delivery_state.ok_or_else(Delivery::inconsistent)?,
							status,
							business: business_body_bytes,
							response: response_body_bytes,
							reason: Some(termination_reason.ok_or_else(Delivery::inconsistent)?),
						};
						delivery.validate()?;
						if state != delivery.legacy_state() || body_bytes != delivery.business {
							return Err(Delivery::inconsistent());
						}
					}
					if !deliveries.remove(&request_id) {
						return Err(io::Error::other("invalid execution journal sequence"));
					}
				},
				_ => return Err(io::Error::other("invalid execution journal sequence")),
			}
			Ok(())
		})?;
		if journal.is_fresh() {
			journal.append(&Entry::ExecutionJournal { version: expected })?;
			next = 1;
		}
		let mut ledger = Self {
			progress,
			deliveries,
			batch: None,
			staged: 0,
			journal,
			next,
			active,
		};
		while let Some(&id) = ledger.active.first() {
			deadline()?;
			ledger.finish(id, Evidence::RecoveredUnknown, None)?;
			tracing::warn!(id, "unclosed execution intent recovered as unknown");
		}
		while let Some(id) = ledger.deliveries.first().cloned() {
			deadline()?;
			// Recovery may have only a legacy 256-byte reservation.
			ledger.delivery(
				id,
				Delivery {
					state: Disposition::Unknown,
					status: None,
					business: None,
					response: None,
					reason: None,
				},
			)?;
		}
		deadline()?;
		Ok(ledger)
	}
	fn append(&mut self, entry: Entry) -> io::Result<()> {
		if let Some(rows) = &mut self.batch {
			self.staged += StateJournal::encoded_len(&entry, 2047)? as u64;
			rows.push(entry);
			return Ok(());
		}
		let started = Instant::now();
		self.journal.append(&entry)?;
		tracing::debug!(target:"execution_journal",write_us=started.elapsed().as_micros() as u64,"confirmed");
		Ok(())
	}
	fn begin(
		&mut self,
		request: &str,
		protocol: Protocol,
		target: &str,
		attempt: usize,
		input_digest: Option<String>,
		binding: Option<correlation::Binding>,
		track_delivery: bool,
	) -> io::Result<u64> {
		if track_delivery
			&& (request.len() > 64
				|| !request
					.bytes()
					.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')))
		{
			return Err(io::Error::other("invalid delivery id"));
		}
		let id = self.next;
		let (operation_id, parent_operation_id) = match protocol {
			Protocol::RagEmbedding | Protocol::RagQuery => (
				uuid::Uuid::new_v4().to_string(),
				Some(format!("rag:{request}")),
			),
			Protocol::A2a => (format!("a2a:{request}"), None),
			Protocol::Sampling => (
				format!("llm:{request}"),
				binding.as_ref().and_then(|b| b.parent.clone()),
			),
			Protocol::Mcp
			| Protocol::McpTask
			| Protocol::McpNotification
			| Protocol::McpReverse
			| Protocol::McpGet
			| Protocol::McpDelete => (
				uuid::Uuid::new_v4().to_string(),
				Some(format!("mcp:{request}")),
			),
			Protocol::Llm => (format!("llm:{request}"), None),
		};
		let input_kind = binding
			.as_ref()
			.map(|_| InputKind::classify(protocol, input_digest.as_deref()))
			.transpose()?;
		let entry = Entry::Intent {
			input_kind,
			binding,
			track_delivery,
			id,
			millis: time(),
			request_id: request.into(),
			operation_id,
			parent_operation_id,
			attempt,
			protocol,
			target_digest: crate::security::digest(target),
			input_digest,
		};
		let size = StateJournal::encoded_len(&entry, 2047)? as u64;
		let extra = track_delivery && !self.deliveries.contains(request);
		let pending = self.deliveries.len() + usize::from(extra);
		if self.active.len() >= LIMIT
			|| pending > LIMIT
			|| self.journal.remaining_bytes()
				< self.staged
					+ size
					+ TAIL * ((self.active.len() + 1) as u64)
					+ DELIVERY_TAIL * pending as u64
					+ lifecycle::SEND_BYTES * (self.progress.pending() + u64::from(input_kind.is_some()))
		{
			failures::ADMISSION.report();
			return Err(io::Error::other("execution journal admission exhausted"));
		}
		self.append(entry)?;
		if extra {
			self.deliveries.insert(request.into());
		}
		self.next += 1;
		if input_kind.is_some() {
			self.progress.intent(id, protocol);
		}
		self.active.insert(id);
		Ok(id)
	}
	fn delivery(&mut self, request_id: String, d: Delivery) -> io::Result<()> {
		if !self.deliveries.contains(&request_id) {
			return Err(io::Error::other("unknown delivery"));
		}
		d.validate()?;
		let row = Entry::Delivery {
			request_id: request_id.clone(),
			millis: time(),
			state: d.legacy_state(),
			status: d.status,
			body_bytes: d.business,
			business_body_bytes: d.business,
			response_body_bytes: d.response,
			delivery_state: d.reason.map(|_| d.state),
			termination_reason: d.reason,
		};
		StateJournal::encoded_len(&row, DELIVERY_TAIL as usize - 1)?;
		self.append(row)?;
		self.deliveries.remove(&request_id);
		Ok(())
	}
	fn finish(&mut self, id: u64, evidence: Evidence, status: Option<u16>) -> io::Result<()> {
		if !self.active.contains(&id) {
			return Err(io::Error::other("unknown execution attempt"));
		}
		let entry = Entry::End {
			id,
			millis: time(),
			evidence,
			status,
		};
		StateJournal::encoded_len(&entry, TAIL as usize - 1)?;
		self.progress.finish(id, evidence)?;
		self.append(entry)?;
		self.active.remove(&id);
		Ok(())
	}
}

enum Job {
	Begin {
		request: String,
		protocol: Protocol,
		target: String,
		attempt: usize,
		input: Option<String>,
		binding: Box<correlation::Binding>,
		track: bool,
	},
	Start(u64),
	#[cfg(feature = "gateway-mcp")]
	Resolve(u64, String, TaskReceipt),
	Finish(u64, Evidence, Option<u16>),
	Deliver(String, Delivery),
}
struct Command {
	job: Job,
	ack: Sender<io::Result<u64>>,
	queued: Instant,
}
fn writer(mut log: Ledger, rx: crossbeam::channel::Receiver<Command>) {
	log.batch = Some(Vec::with_capacity(64));
	while let Ok(first) = rx.recv() {
		let mut replies = Vec::with_capacity(64);
		let mut wait = Duration::ZERO;
		for cmd in std::iter::once(first).chain(rx.try_iter().take(63)) {
			wait = wait.max(cmd.queued.elapsed());
			let result = match cmd.job {
				Job::Begin {
					request,
					protocol,
					target,
					attempt,
					input,
					binding,
					track,
				} => log.begin(
					&request,
					protocol,
					&target,
					attempt,
					input,
					Some(*binding),
					track,
				),
				Job::Start(id) => log.start(id).map(|_| id),
				#[cfg(feature = "gateway-mcp")]
				Job::Resolve(id, digest, outcome) => log.resolve(id, digest, outcome).map(|_| id),
				Job::Finish(id, e, status) => log.finish(id, e, status).map(|_| id),
				Job::Deliver(req, d) => log.delivery(req, d).map(|_| 0),
			};
			replies.push((cmd.ack, result));
		}
		let rows = log.batch.as_mut().expect("writer staging");
		let start = Instant::now();
		// On failure discard the entire provisional index and disconnect all waiters.
		// No success ACK can escape before sync_data. Recovery reads the actual file.
		if let Err(error) = log.journal.append_group(rows) {
			failures::WRITER.report();
			tracing::error!(%error,"execution writer quarantined");
			return;
		}
		tracing::debug!(target:"execution_journal",write_us=start.elapsed().as_micros() as u64,rows=rows.len(),wait_us=wait.as_micros() as u64,"confirmed");
		rows.clear();
		log.staged = 0;
		for (ack, r) in replies {
			let _ = ack.send(r);
		}
	}
}
pub(crate) fn initialize() -> anyhow::Result<()> {
	let (path, version) = match (
		std::env::var_os("ASP_EXECUTION_JOURNAL"),
		std::env::var_os("ASP_EXECUTION_JOURNAL_V3"),
	) {
		(None, None) => return Ok(()),
		(Some(path), None) => (path, 2),
		(None, Some(path)) => (path, 3),
		_ => anyhow::bail!("choose one execution journal format"),
	};
	{
		let config = StateJournalConfig {
			path: path.into(),
			max_bytes: 64 * 1024 * 1024,
		};
		let log = Ledger::open_version(&config, version)?;
		let (tx, rx) = bounded(3 * LIMIT);
		std::thread::Builder::new()
			.name("execution-writer".into())
			.spawn(move || writer(log, rx))?;
		STORE
			.set(Store { tx, version })
			.map_err(|_| anyhow::anyhow!("execution journal already active"))?;
	}
	Ok(())
}
pub(crate) fn enabled() -> bool {
	STORE.get().is_some()
}
fn submit(job: Job) -> io::Result<u64> {
	let failed = || {
		failures::UNAVAILABLE.report();
		io::Error::other("execution journal unavailable")
	};
	let tx = &STORE.get().ok_or_else(failed)?.tx;
	security_integration_runtime::with_blocking_io(|| {
		let (ack, rx) = bounded(1);
		let cmd = Command {
			job,
			ack,
			queued: Instant::now(),
		};
		if matches!(cmd.job, Job::Begin { .. }) {
			tx.try_send(cmd).map_err(|err| {
				if err.is_full() {
					failures::QUEUE.report();
					io::Error::other("execution journal queue full")
				} else {
					failed()
				}
			})?;
		} else {
			tx.send(cmd).map_err(|_| failed())?;
		}
		rx.recv().map_err(|_| failed())?
	})
}
pub(crate) struct Ticket {
	id: u64,
	pub(crate) evidence: Evidence,
	pub(crate) status: Option<u16>,
}
#[derive(Default)]
pub(crate) struct References {
	pub config: Option<ConfigRef>,
	pub budget: Option<crate::execution_budget::Operation>,
	pub credential: Option<String>,
	pub sampling_parent: Option<String>,
}
pub(crate) fn begin(
	refs: References,
	a: &security_types::ActionRequest,
	protocol: Protocol,
	target: &str,
	attempt: usize,
	input: Option<String>,
) -> Result<Option<Ticket>, crate::proxy::ProxyError> {
	if !enabled() {
		return Ok(None);
	}
	let (mut binding, track) = correlation::capture(a, refs.config, refs.budget, refs.credential)
		.map_err(|_| crate::proxy::ProxyError::AuthorizationFailed)?;
	binding.parent = refs.sampling_parent;
	let id = submit(Job::Begin {
		request: a.request_id.clone(),
		protocol,
		target: target.into(),
		attempt,
		input,
		binding: Box::new(binding),
		track,
	})
	.map_err(|error| {
		tracing::error!(%error,"execution intent unavailable");
		crate::proxy::ProxyError::AuthorizationFailed
	})?;
	if track {
		correlation::started(&a.request_id);
	}
	Ok(Some(Ticket {
		id,
		evidence: Evidence::NotSent,
		status: None,
	}))
}
impl Drop for Ticket {
	fn drop(&mut self) {
		if let Err(error) = submit(Job::Finish(self.id, self.evidence, self.status)) {
			tracing::error!(id=self.id,%error,"execution outcome unconfirmed");
		}
	}
}
#[cfg(test)]
mod tests {
	use super::*;

	pub(super) fn fixture(test: impl FnOnce(&StateJournalConfig)) {
		let dir = std::env::temp_dir().join(format!("asp-ledger-{}", uuid::Uuid::new_v4()));
		let mut builder = std::fs::DirBuilder::new();
		#[cfg(unix)]
		std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
		builder.create(&dir).unwrap();
		test(&StateJournalConfig {
			path: dir.join("attempts"),
			max_bytes: 1_048_576,
		});
		std::fs::remove_dir_all(dir).unwrap();
	}

	#[test]
	fn versions_are_isolated_and_v3_recovers_one_shared_delivery() {
		for (version, other) in [(2, 3), (3, 2)] {
			fixture(|cfg| {
				let mut log = Ledger::open_version(cfg, version).unwrap();
				if version == 3 {
					for protocol in [Protocol::RagEmbedding, Protocol::RagQuery] {
						log
							.begin("request", protocol, "target", 0, None, None, true)
							.unwrap();
					}
				}
				drop(log);
				let before = std::fs::read(&cfg.path).unwrap();
				assert!(Ledger::open_version(cfg, other).is_err());
				assert_eq!(before, std::fs::read(&cfg.path).unwrap());
				for _ in 0..2 {
					let log = Ledger::open_version(cfg, version).unwrap();
					assert!(log.active.is_empty() && log.deliveries.is_empty());
					if version == 3 {
						let text = std::fs::read_to_string(&cfg.path).unwrap();
						assert_eq!(text.matches("recoveredUnknown").count(), 2);
						assert_eq!(text.matches(r#""kind":"delivery""#).count(), 1);
					}
				}
			});
		}
	}

	#[test]
	fn recovery_closes_only_unfinished_intents_once() {
		fixture(|cfg| {
			let mut log = Ledger::open(cfg).unwrap();
			assert!(Ledger::open(cfg).is_err());
			let first = log
				.begin("req", Protocol::Llm, "host", 0, None, None, false)
				.unwrap();
			log
				.begin("req", Protocol::Llm, "host", 1, None, None, false)
				.unwrap();
			log
				.finish(first, Evidence::BodyComplete, Some(503))
				.unwrap();
			assert!(log.finish(first, Evidence::Unknown, None).is_err());
			drop(log);
			for _ in 0..2 {
				let log = Ledger::open(cfg).unwrap();
				assert!(log.active.is_empty());
				assert_eq!(log.next, 3);
				let raw = std::fs::read_to_string(&cfg.path).unwrap();
				assert_eq!(raw.matches("recoveredUnknown").count(), 1);
				assert_eq!(raw.lines().count(), 5);
				assert!(!raw.contains("host"));
			}
		});
	}

	#[test]
	fn reserved_tails_can_temporarily_exhaust_admission() {
		fixture(|cfg| {
			let mut log = Ledger::open_version(cfg, 3).unwrap();
			let filler = "x".repeat(600);
			let mut active = Vec::new();
			let begin =
				|log: &mut Ledger| log.begin(&filler, Protocol::Llm, "model", 0, None, None, false);
			while let Ok(id) = begin(&mut log) {
				active.push(id);
			}
			assert!(active.len() > 4 && active.len() < LIMIT);
			for id in active {
				log.finish(id, Evidence::BodyComplete, Some(200)).unwrap();
			}
			let id = begin(&mut log).unwrap();
			log.finish(id, Evidence::BodyComplete, Some(200)).unwrap();
			while let Ok(id) = begin(&mut log) {
				log.finish(id, Evidence::BodyComplete, Some(200)).unwrap();
			}
			drop(log);
			let mut reopened = Ledger::open_version(cfg, 3).unwrap();
			assert!(begin(&mut reopened).is_err());
			assert!(std::fs::metadata(&cfg.path).unwrap().len() <= cfg.max_bytes);
		});
	}

	#[test]
	fn reserve_survives_admission_exhaustion() {
		fixture(|cfg| {
			let mut log = Ledger::open(cfg).unwrap();
			let first = log
				.begin("r", Protocol::Mcp, "server", 0, None, None, true)
				.unwrap();
			// Fill with valid pairs while retaining one outstanding reservation.
			let filler = "x".repeat(380);
			while let Ok(id) = log.begin(&filler, Protocol::Llm, "model", 0, None, None, false) {
				log.finish(id, Evidence::BodyComplete, Some(200)).unwrap();
			}
			log.finish(first, Evidence::RpcResult, None).unwrap();
			log
				.delivery(
					"r".into(),
					Delivery {
						state: Disposition::Filtered,
						status: Some(200),
						business: Some(0),
						response: Some(12),
						reason: Some(Termination::Blocked),
					},
				)
				.unwrap();
			assert!(
				log
					.delivery(
						"r".into(),
						Delivery {
							state: Disposition::Complete,
							status: Some(200),
							business: Some(12),
							response: Some(12),
							reason: Some(Termination::Normal)
						}
					)
					.is_err()
			);
			drop(log);
			assert!(Ledger::open(cfg).unwrap().active.is_empty());
		});
	}

	#[test]
	fn error_page_keeps_legacy_eos_without_business_delivery() {
		fixture(|cfg| {
			let mut ledger = Ledger::open(cfg).unwrap();
			let id = ledger
				.begin("request", Protocol::Mcp, "server", 0, None, None, true)
				.unwrap();
			ledger.finish(id, Evidence::TransportError, None).unwrap();
			ledger
				.delivery(
					"request".into(),
					Delivery {
						state: Disposition::NotObserved,
						status: Some(500),
						business: Some(0),
						response: Some(216),
						reason: Some(Termination::ErrorResponse),
					},
				)
				.unwrap();
			drop(ledger);
			let raw = std::fs::read_to_string(&cfg.path).unwrap();
			let row: serde_json::Value = serde_json::from_str(raw.lines().last().unwrap()).unwrap();
			assert_eq!(row["state"], "complete");
			assert_eq!(row["deliveryState"], "notObserved");
			assert_eq!(row["terminationReason"], "errorResponse");
			assert_eq!(row["responseBodyBytes"], 216);
			assert_eq!(row["businessBodyBytes"], 0);
			assert!(row.get("clientReceipt").is_none());
			assert!(Ledger::open(cfg).unwrap().deliveries.is_empty());
		});
	}

	#[test]
	fn malformed_history_is_quarantined() {
		fixture(|cfg| {
			drop(Ledger::open(cfg).unwrap());
			use std::io::Write;
			std::fs::OpenOptions::new()
				.append(true)
				.open(&cfg.path)
				.unwrap()
				.write_all(b"{")
				.unwrap();
			assert!(Ledger::open(cfg).is_err());
		});
	}

	#[test]
	fn one_delivery_for_fanout_and_recovery_is_idempotent() {
		fixture(|cfg| {
			let mut log = Ledger::open(cfg).unwrap();
			for server in ["left", "right"] {
				let id = log
					.begin("request", Protocol::Mcp, server, 0, None, None, true)
					.unwrap();
				log.finish(id, Evidence::RpcResult, None).unwrap();
			}
			assert_eq!(log.deliveries.len(), 1);
			drop(log);
			for _ in 0..2 {
				assert!(Ledger::open(cfg).unwrap().deliveries.is_empty());
				let raw = std::fs::read_to_string(&cfg.path).unwrap();
				assert_eq!(raw.matches("delivery").count(), 1);
				assert_eq!(raw.matches("unknown").count(), 1);
			}
		})
	}
	#[test]
	fn old_format_requires_explicit_archive_without_mutation() {
		fixture(|cfg| {
			let mut journal = StateJournal::open(cfg, |_: Entry| Ok(())).unwrap();
			journal
				.append(&Entry::ExecutionJournal { version: 1 })
				.unwrap();
			drop(journal);
			let before = std::fs::read(&cfg.path).unwrap();
			assert!(Ledger::open(cfg).is_err());
			assert_eq!(before, std::fs::read(&cfg.path).unwrap());
		})
	}
	#[test]
	fn failed_group_never_acknowledges_success() {
		fixture(|cfg| {
			let mut ledger = Ledger::open(cfg).unwrap();
			let id = ledger
				.begin("request", Protocol::Mcp, "target", 0, None, None, true)
				.unwrap();
			let (tx, rx) = bounded(2);
			let (ack, result) = bounded(2);
			for job in [
				Job::Finish(id, Evidence::RpcResult, None),
				Job::Deliver(
					"request".into(),
					Delivery {
						state: Disposition::Complete,
						status: Some(200),
						business: Some(5),
						response: Some(5),
						reason: Some(Termination::Normal),
					},
				),
			] {
				tx.send(Command {
					job,
					ack: ack.clone(),
					queued: Instant::now(),
				})
				.unwrap();
			}
			drop(ack);
			drop(tx);
			let backup = cfg.path.with_extension("bak");
			std::fs::rename(&cfg.path, &backup).unwrap();
			writer(ledger, rx);
			assert!(result.recv().is_err());
			std::fs::rename(backup, &cfg.path).unwrap();
			drop(Ledger::open(cfg).unwrap());
			let raw = std::fs::read_to_string(&cfg.path).unwrap();
			assert!(raw.contains("recoveredUnknown") && !raw.contains("rpcResult"));
		})
	}
}
