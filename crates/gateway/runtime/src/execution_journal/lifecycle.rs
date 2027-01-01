//! Per-attempt handoff and late, session-bound MCP task receipts.
use super::*;

pub(super) const SEND_BYTES: u64 = 96;
#[derive(Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub(super) enum InputKind {
	Body,
	RetrievalQuery,
	NoBody,
	Unavailable,
}
impl InputKind {
	pub(super) fn classify(protocol: Protocol, input: Option<&str>) -> io::Result<Self> {
		let kind = match protocol {
			Protocol::McpGet | Protocol::McpDelete => Self::NoBody,
			Protocol::RagEmbedding | Protocol::RagQuery => Self::RetrievalQuery,
			Protocol::Llm | Protocol::Sampling if input.is_none() => Self::Unavailable,
			_ => Self::Body,
		};
		kind.validate(protocol, input)?;
		Ok(kind)
	}
	pub(super) fn validate(self, protocol: Protocol, input: Option<&str>) -> io::Result<()> {
		let empty = matches!(protocol, Protocol::McpGet | Protocol::McpDelete);
		let valid = match self {
			Self::NoBody => empty && input.is_none(),
			Self::Unavailable => {
				matches!(protocol, Protocol::Llm | Protocol::Sampling) && input.is_none()
			},
			Self::RetrievalQuery => {
				matches!(protocol, Protocol::RagEmbedding | Protocol::RagQuery)
					&& input.is_some_and(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
			},
			Self::Body => {
				!empty
					&& !matches!(protocol, Protocol::RagEmbedding | Protocol::RagQuery)
					&& input.is_some_and(|s| {
						s.len() == 43
							&& s
								.bytes()
								.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
					})
			},
		};
		if valid {
			Ok(())
		} else {
			Err(io::Error::other("invalid input evidence"))
		}
	}
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) enum TaskReceipt {
	Completed,
	Failed,
}

// Only in-flight IDs plus unresolved accepted tasks, bounded by the journal file.
// Old intents (without inputKind) never acquire a fabricated send marker.
#[derive(Default)]
pub(super) struct Progress {
	pending: BTreeSet<u64>,
	started: BTreeSet<u64>,
	tasks: std::collections::BTreeMap<u64, Protocol>,
	unresolved: BTreeSet<u64>,
}
impl Progress {
	pub(super) fn pending(&self) -> u64 {
		self.pending.len() as u64
	}
	pub(super) fn intent(&mut self, id: u64, protocol: Protocol) {
		self.pending.insert(id);
		if matches!(protocol, Protocol::Mcp | Protocol::McpTask) {
			self.tasks.insert(id, protocol);
		}
	}
	pub(super) fn start(&mut self, id: u64) -> io::Result<()> {
		if !self.pending.remove(&id) {
			return Err(io::Error::other("unbound or duplicate send"));
		}
		self.started.insert(id);
		Ok(())
	}
	pub(super) fn finish(&mut self, id: u64, evidence: Evidence) -> io::Result<()> {
		if self.pending.contains(&id)
			&& !matches!(evidence, Evidence::NotSent | Evidence::RecoveredUnknown)
		{
			return Err(io::Error::other("missing send evidence"));
		}
		// V2 uses plain MCP for task acceptance. Retain that observation,
		// but only a dispatched, task-bound MCP attempt can be reconciled.
		if self.started.contains(&id)
			&& matches!(evidence, Evidence::TaskAccepted)
			&& !self.tasks.contains_key(&id)
		{
			return Err(io::Error::other("acceptance for non-task attempt"));
		}
		self.pending.remove(&id);
		let started = self.started.remove(&id);
		if matches!(self.tasks.remove(&id), Some(Protocol::McpTask))
			&& started
			&& matches!(evidence, Evidence::TaskAccepted)
		{
			self.unresolved.insert(id);
		}
		Ok(())
	}
	pub(super) fn resolve(&mut self, id: u64, initial: u64, digest: &str) -> io::Result<()> {
		if id != initial
			|| digest.len() != 64
			|| !digest.bytes().all(|b| b.is_ascii_hexdigit())
			|| !self.unresolved.remove(&id)
		{
			return Err(io::Error::other("invalid or duplicate task reconciliation"));
		}
		Ok(())
	}
}

impl Ledger {
	pub(super) fn start(&mut self, id: u64) -> io::Result<()> {
		let row = Entry::SendStarted { id, millis: time() };
		StateJournal::encoded_len(&row, SEND_BYTES as usize - 1)?;
		self.progress.start(id)?;
		self.append(row)
	}
	#[cfg(any(feature = "gateway-mcp", test))]
	pub(super) fn resolve(
		&mut self,
		id: u64,
		digest: String,
		outcome: TaskReceipt,
	) -> io::Result<()> {
		let row = Entry::Reconciled {
			id,
			initial_end_id: id,
			millis: time(),
			receipt_digest: digest.clone(),
			outcome,
		};
		let size = StateJournal::encoded_len(&row, TAIL as usize - 1)? as u64;
		if self.journal.remaining_bytes()
			< self.staged
				+ size
				+ TAIL * self.active.len() as u64
				+ DELIVERY_TAIL * self.deliveries.len() as u64
				+ SEND_BYTES * self.progress.pending()
		{
			failures::RECONCILIATION.report();
			return Err(io::Error::other("no unreserved reconciliation space"));
		}
		self.progress.resolve(id, id, &digest)?;
		self.append(row)
	}
}
impl Ticket {
	// Commit entry into the adapter handoff. A subsequent local recheck may
	// still prevent I/O. This record alone never proves arrival at a peer.
	pub(crate) fn start(&mut self) -> Result<(), crate::proxy::ProxyError> {
		submit(Job::Start(self.id)).map_err(|error| {
			tracing::error!(%error,id=self.id,"send start unconfirmed");
			crate::proxy::ProxyError::AuthorizationFailed
		})?;
		Ok(())
	}
	#[cfg(feature = "gateway-mcp")]
	pub(crate) fn bind_task(&self, link: &TaskLink) {
		if link.0.set(self.id).is_err() {
			tracing::error!(id = self.id, "duplicate task attempt binding");
		}
	}
}

#[cfg(feature = "gateway-mcp")]
#[derive(Default)]
pub(crate) struct TaskLink(OnceLock<u64>, Mutex<bool>);
#[cfg(feature = "gateway-mcp")]
impl TaskLink {
	pub(crate) fn reconcile(&self, hash: &str, failed: bool) -> Result<(), crate::proxy::ProxyError> {
		let Some(&id) = self.0.get() else {
			return Ok(());
		};
		let mut done = self
			.1
			.lock()
			.map_err(|_| crate::proxy::ProxyError::AuthorizationFailed)?;
		if *done {
			return Ok(());
		}
		let outcome = if failed {
			TaskReceipt::Failed
		} else {
			TaskReceipt::Completed
		};
		submit(Job::Resolve(id, hash.to_owned(), outcome)).map_err(|error| {
			tracing::error!(%error,id,"task reconciliation unconfirmed");
			crate::proxy::ProxyError::AuthorizationFailed
		})?;
		*done = true;
		Ok(())
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	fn fixture(f: impl FnOnce(&StateJournalConfig)) {
		let dir = std::env::temp_dir().join(format!("asp-progress-{}", uuid::Uuid::new_v4()));
		let mut builder = std::fs::DirBuilder::new();
		#[cfg(unix)]
		std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
		builder.create(&dir).unwrap();
		f(&StateJournalConfig {
			path: dir.join("events"),
			max_bytes: 1048576,
		});
		std::fs::remove_dir_all(dir).unwrap();
	}
	fn begin(log: &mut Ledger) -> u64 {
		let binding=serde_json::from_value(serde_json::json!({"action":"toolInvoke","subjectDigest":"s","resourceDigest":"r","contextDigest":"c"})).unwrap();
		log
			.begin(
				"r",
				Protocol::McpTask,
				"s",
				0,
				Some(crate::security::digest("body")),
				Some(binding),
				false,
			)
			.unwrap()
	}
	#[test]
	fn plain_mcp_acceptance_remains_readable_without_granting_reconciliation() {
		fixture(|cfg| {
			let mut log = Ledger::open_version(cfg, 2).unwrap();
			let binding = serde_json::from_value(serde_json::json!({"action":"toolInvoke","subjectDigest":"s","resourceDigest":"r","contextDigest":"c"})).unwrap();
			let id = log
				.begin(
					"test",
					Protocol::Mcp,
					"target",
					0,
					Some(crate::security::digest("body")),
					Some(binding),
					false,
				)
				.unwrap();
			log.start(id).unwrap();
			log.finish(id, Evidence::TaskAccepted, None).unwrap();
			drop(log);
			let before = std::fs::read(&cfg.path).unwrap();
			let mut log = Ledger::open_version(cfg, 2).unwrap();
			assert!(
				log
					.resolve(id, "a".repeat(64), TaskReceipt::Completed)
					.is_err()
			);
			assert_eq!(before, std::fs::read(&cfg.path).unwrap());
		});
	}

	#[test]
	fn non_task_acceptance_and_duplicate_end_do_not_mutate_history() {
		fixture(|cfg| {
			let mut log = Ledger::open_version(cfg, 3).unwrap();
			let binding = serde_json::from_value(serde_json::json!({"action":"agentInvoke","subjectDigest":"s","resourceDigest":"r","contextDigest":"c"})).unwrap();
			let id = log
				.begin(
					"test",
					Protocol::A2a,
					"target",
					0,
					Some(crate::security::digest("body")),
					Some(binding),
					false,
				)
				.unwrap();
			log.start(id).unwrap();
			let before = std::fs::read(&cfg.path).unwrap();
			assert!(log.finish(id, Evidence::TaskAccepted, None).is_err());
			assert_eq!(before, std::fs::read(&cfg.path).unwrap());
			log.finish(id, Evidence::Unknown, None).unwrap();
			let after = std::fs::read(&cfg.path).unwrap();
			assert!(log.finish(id, Evidence::BodyComplete, Some(200)).is_err());
			assert_eq!(after, std::fs::read(&cfg.path).unwrap());
		});
	}

	#[test]
	fn only_matched_acceptance_can_be_reconciled_once() {
		fixture(|cfg| {
			let mut log = Ledger::open_version(cfg, 3).unwrap();
			let id = begin(&mut log);
			assert!(log.finish(id, Evidence::RpcResult, None).is_err());
			log.start(id).unwrap();
			assert!(log.start(id).is_err());
			let digest = "a".repeat(64);
			assert!(
				log
					.resolve(id, digest.clone(), TaskReceipt::Completed)
					.is_err()
			);
			log.finish(id, Evidence::TaskAccepted, None).unwrap();
			let mut log = {
				drop(log);
				Ledger::open_version(cfg, 3).unwrap()
			};
			assert!(log.progress.resolve(id, id + 1, &digest).is_err());
			assert!(log.resolve(id, "bad".into(), TaskReceipt::Failed).is_err());
			log
				.resolve(id, digest.clone(), TaskReceipt::Failed)
				.unwrap();
			drop(log);
			let before = std::fs::read_to_string(&cfg.path).unwrap();
			let mut log = Ledger::open_version(cfg, 3).unwrap();
			assert!(log.resolve(id, digest, TaskReceipt::Completed).is_err());
			assert_eq!(before.matches("taskAccepted").count(), 1);
			assert_eq!(before.matches("reconciled").count(), 1);
			assert_eq!(before, std::fs::read_to_string(&cfg.path).unwrap());
		});
	}
	#[test]
	fn crashes_do_not_fabricate_dispatch_or_receipts() {
		fixture(|cfg| {
			let mut log = Ledger::open_version(cfg, 3).unwrap();
			let a = begin(&mut log);
			let b = begin(&mut log);
			log.start(b).unwrap();
			drop(log);
			let mut log = Ledger::open_version(cfg, 3).unwrap();
			for id in [a, b] {
				assert!(log.start(id).is_err());
				assert!(
					log
						.resolve(id, "a".repeat(64), TaskReceipt::Completed)
						.is_err()
				);
			}
			let text = std::fs::read_to_string(&cfg.path).unwrap();
			assert_eq!(text.matches("recoveredUnknown").count(), 2);
			assert_eq!(text.matches("sendStarted").count(), 1);
		});
	}
	#[test]
	fn exhaustion_preserves_start_and_end() {
		fixture(|cfg| {
			let mut log = Ledger::open_version(cfg, 3).unwrap();
			let id = begin(&mut log);
			while let Ok(n) = log.begin("fill", Protocol::Mcp, "server", 0, None, None, false) {
				log.finish(n, Evidence::NotSent, None).unwrap();
			}
			log.start(id).unwrap();
			log.finish(id, Evidence::Unknown, None).unwrap();
			drop(log);
			assert!(Ledger::open_version(cfg, 3).unwrap().active.is_empty());
		});
	}
	#[test]
	fn empty_body_and_missing_digest_are_distinct() {
		assert!(InputKind::NoBody.validate(Protocol::McpGet, None).is_ok());
		assert!(
			InputKind::NoBody
				.validate(Protocol::McpReverse, None)
				.is_err()
		);
		assert!(InputKind::classify(Protocol::A2a, None).is_err());
		assert!(InputKind::classify(Protocol::McpDelete, Some("bad")).is_err());
		assert!(InputKind::classify(Protocol::McpNotification, Some("raw")).is_err());
	}
}
