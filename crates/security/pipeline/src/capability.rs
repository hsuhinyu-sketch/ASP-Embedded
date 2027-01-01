//! In-process, single-use grants. No wire protocol or durable store.
//! The separate security-capability-broker crate owns the service contract.
use chrono::{DateTime, Duration, Utc};
use security_types::{Action, ActionRequest, Resource, Subject};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap};
use std::sync::Mutex;
use uuid::Uuid;
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capability {
	pub token: String,
	pub request_id: String,
	pub subject: Subject,
	pub action: Action,
	pub resource: Resource,
	pub arguments_hash: String,
	pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CapabilityError {
	Capacity,
	Unavailable,
	NotFound,
	Expired,
	RequestMismatch,
	ArgumentsMismatch,
}

#[derive(Default)]
struct Outstanding {
	entries: HashMap<String, Capability>,
	deadlines: BTreeSet<(DateTime<Utc>, String)>,
	rejected: u64,
	reclaimed: u64,
}

impl Outstanding {
	fn sweep(&mut self, now: DateTime<Utc>) {
		while self
			.deadlines
			.first()
			.is_some_and(|(deadline, _)| *deadline <= now)
		{
			let (_, token) = self
				.deadlines
				.pop_first()
				.expect("first checked under lock");
			self.entries.remove(&token);
			self.reclaimed = self.reclaimed.saturating_add(1);
		}
	}
}

#[derive(Clone, Copy, Debug)]
pub struct CapabilityStats {
	pub live: usize,
	pub rejected: u64,
	pub reclaimed: u64,
}

/// Single-use grants. Both indexes are bounded, including after early consumption.
/// Reclaim lazily on access in deadline order; idle brokers have no background task.
pub struct CapabilityBroker {
	capacity: usize,
	capabilities: Mutex<Outstanding>,
}

impl Default for CapabilityBroker {
	fn default() -> Self {
		Self::with_capacity(4096)
	}
}

impl CapabilityBroker {
	pub fn with_capacity(capacity: usize) -> Self {
		Self {
			capacity,
			capabilities: Mutex::default(),
		}
	}
	pub fn stats(&self) -> Result<CapabilityStats, CapabilityError> {
		let mut state = self
			.capabilities
			.lock()
			.map_err(|_| CapabilityError::Unavailable)?;
		state.sweep(Utc::now());
		Ok(CapabilityStats {
			live: state.entries.len(),
			rejected: state.rejected,
			reclaimed: state.reclaimed,
		})
	}

	pub fn issue(
		&self,
		request: &ActionRequest,
		arguments: &serde_json::Value,
		ttl: Duration,
	) -> Result<Capability, CapabilityError> {
		self.issue_until(
			request,
			arguments,
			Utc::now()
				.checked_add_signed(ttl)
				.ok_or(CapabilityError::Expired)?,
		)
	}

	pub(crate) fn issue_until(
		&self,
		request: &ActionRequest,
		arguments: &serde_json::Value,
		expires_at: DateTime<Utc>,
	) -> Result<Capability, CapabilityError> {
		let capability = Capability {
			token: Uuid::new_v4().to_string(),
			request_id: request.request_id.clone(),
			subject: request.subject.clone(),
			action: request.action.clone(),
			resource: request.resource.clone(),
			arguments_hash: arguments_hash(arguments),
			expires_at,
		};
		let mut state = self
			.capabilities
			.lock()
			.map_err(|_| CapabilityError::Unavailable)?;
		let now = Utc::now();
		state.sweep(now);
		if expires_at <= now {
			return Err(CapabilityError::Expired);
		}
		if state.entries.len() >= self.capacity {
			state.rejected = state.rejected.saturating_add(1);
			return Err(CapabilityError::Capacity);
		}
		if state.entries.contains_key(&capability.token) {
			return Err(CapabilityError::Unavailable);
		}
		state
			.deadlines
			.insert((expires_at, capability.token.clone()));
		state
			.entries
			.insert(capability.token.clone(), capability.clone());
		Ok(capability)
	}

	pub fn consume(
		&self,
		token: &str,
		request: &ActionRequest,
		arguments: &serde_json::Value,
	) -> Result<Capability, CapabilityError> {
		// Remove before validation so a capability is single-use even after a failed replay.
		let capability = {
			let mut state = self
				.capabilities
				.lock()
				.map_err(|_| CapabilityError::Unavailable)?;
			let entry = state.entries.remove(token);
			if let Some(c) = &entry {
				state.deadlines.remove(&(c.expires_at, c.token.clone()));
			}
			state.sweep(Utc::now());
			entry.ok_or(CapabilityError::NotFound)?
		};
		if Utc::now() >= capability.expires_at {
			return Err(CapabilityError::Expired);
		}
		if capability.request_id != request.request_id
			|| capability.subject != request.subject
			|| capability.action != request.action
			|| capability.resource != request.resource
		{
			return Err(CapabilityError::RequestMismatch);
		}
		if capability.arguments_hash != arguments_hash(arguments) {
			return Err(CapabilityError::ArgumentsMismatch);
		}
		Ok(capability)
	}
}

/// Hashes the exact structured Tool arguments bound to an approval or capability.
pub fn arguments_hash(arguments: &serde_json::Value) -> String {
	let bytes = serde_json::to_vec(arguments).expect("JSON values serialize");
	Sha256::digest(bytes)
		.iter()
		.map(|byte| format!("{byte:02x}"))
		.collect()
}

#[cfg(test)]
mod broker_limits {
	use super::*;
	use crate::tool_invoke;
	#[test]
	fn capacity_and_ordered_reclamation() {
		let broker = CapabilityBroker::with_capacity(2);
		let r = tool_invoke("r", None, None, "echo");
		let a = serde_json::json!({});
		let keep = broker.issue(&r, &a, Duration::seconds(60)).unwrap();
		let short = broker.issue(&r, &a, Duration::seconds(10)).unwrap();
		assert_eq!(
			broker.issue(&r, &a, Duration::seconds(60)),
			Err(CapabilityError::Capacity)
		);
		broker.capabilities.lock().unwrap().sweep(short.expires_at);
		let stats = broker.stats().unwrap();
		assert_eq!((stats.live, stats.rejected, stats.reclaimed), (1, 1, 1));
		broker.consume(&keep.token, &r, &a).unwrap();
		assert!(broker.capabilities.lock().unwrap().deadlines.is_empty());
	}
	#[test]
	fn concurrent_issuance_cannot_exceed_limit() {
		let broker = CapabilityBroker::with_capacity(4);
		std::thread::scope(|scope| {
			for _ in 0..16 {
				scope.spawn(|| {
					let r = tool_invoke("r", None, None, "echo");
					let _ = broker.issue(&r, &serde_json::json!({}), Duration::seconds(60));
				});
			}
		});
		let stats = broker.stats().unwrap();
		assert_eq!((stats.live, stats.rejected), (4, 12));
	}
}
