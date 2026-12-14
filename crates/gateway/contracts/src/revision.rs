//! A process-local configuration lease; never accepted from headers or config.
use std::sync::{
	Arc,
	atomic::{AtomicU64, Ordering},
};
use tokio::sync::watch;

// An opaque process-local label for audit correlation only. Authorization continues
// to rely on Arc identity, including across counter wrap and concurrent replacement.
#[derive(Debug)]
struct Generation(u64);
impl Generation {
	fn new() -> Arc<Self> {
		static NEXT: AtomicU64 = AtomicU64::new(1);
		Arc::new(Self(NEXT.fetch_add(1, Ordering::Relaxed)))
	}
}

#[derive(Debug)]
pub struct ConfigRevision(watch::Sender<Arc<Generation>>);
impl Default for ConfigRevision {
	fn default() -> Self {
		Self(watch::channel(Generation::new()).0)
	}
}
impl ConfigRevision {
	pub fn lease(&self) -> ConfigLease {
		let receiver = self.0.subscribe();
		let token = receiver.borrow().clone();
		ConfigLease {
			receiver,
			token,
			_keepalive: self.0.clone(),
		}
	}
	pub fn invalidate(&self) {
		self.0.send_replace(Generation::new());
	}
}
#[derive(Debug, Clone)]
pub struct ConfigLease {
	receiver: watch::Receiver<Arc<Generation>>,
	token: Arc<Generation>,
	// Retain the sender for the lease lifetime; invalidation is an explicit owner action.
	_keepalive: watch::Sender<Arc<Generation>>,
}
impl ConfigLease {
	/// Diagnostic generation captured at issue time. Never use this number as authority.
	pub fn generation(&self) -> u64 {
		self.token.0
	}

	pub fn is_current(&self) -> bool {
		Arc::ptr_eq(&self.token, &self.receiver.borrow())
	}
	pub async fn changed(&mut self) {
		let _ = self.receiver.changed().await;
	}
}
