//! Shared admission for synchronous compatibility calls and awaited blocking security work.
use tokio::sync::{Semaphore, SemaphorePermit};

static REMOTE_DECISIONS: Semaphore = Semaphore::const_new(32);
// Only local durable operations may wait for admission. Remote providers still
// fail immediately at saturation. Waiting futures do not consume blocking threads.
// A released worker permit may already be assigned to a waiting future
// which has not been polled to drop its waiter slot yet. Reserve one bounded
// slot per in-flight local call, including these handoffs. Only 32 can run.
static LOCAL_WAITERS: Semaphore = Semaphore::const_new(256);

#[cfg(test)]
tokio::task_local! { static TEST_POOL: &'static Semaphore; }

fn pool() -> &'static Semaphore {
	#[cfg(test)]
	if let Ok(local) = TEST_POOL.try_with(|p| *p) {
		return local;
	}
	&REMOTE_DECISIONS
}
#[cfg(test)]
pub(super) async fn isolated(local: &'static Semaphore, f: impl std::future::Future<Output = ()>) {
	// Each saturation fixture has its own pool, including cancellation after spawn.
	TEST_POOL.scope(local, f).await
}
/// Preserve synchronous acknowledgement while allowing a multithreaded executor
/// to schedule other tasks during compatibility callbacks. Current-thread
/// embedders must use the owned async bridge for work that needs to yield.
pub fn with_blocking_io<T>(work: impl FnOnce() -> T) -> T {
	if tokio::runtime::Handle::try_current()
		.is_ok_and(|handle| handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread)
	{
		tokio::task::block_in_place(work)
	} else {
		work()
	}
}

pub(super) fn reserve() -> Result<SemaphorePermit<'static>, &'static str> {
	pool()
		.try_acquire()
		.map_err(|_| "remote security worker limit reached")
}

/// Run owned synchronous security work in the existing bounded pool. The caller
/// must recheck its live request before using the result; cancellation does not
/// cancel an already running disk write or release its slot prematurely.
pub(super) async fn evaluate<T: Send + 'static>(
	work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, &'static str> {
	// Reserve before queueing: Tokio's blocking pool must not become an unbounded security queue.
	evaluate_with_admission(false, work).await
}

pub(super) async fn evaluate_with_admission<T: Send + 'static>(
	local_required: bool,
	work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, &'static str> {
	let start = std::time::Instant::now();
	let permit = match reserve() {
		Ok(permit) => permit,
		Err(error) if local_required => {
			let _slot = LOCAL_WAITERS.try_acquire().map_err(|_| {
				tracing::warn!(target: "asp_audit_timing", reason = "slots_full", "admission failed");
				error
			})?;
			tokio::time::timeout(std::time::Duration::from_millis(100), pool().acquire())
				.await
				.map_err(|_| {
					tracing::warn!(target: "asp_audit_timing", reason = "admission_timeout", "admission failed");
					error
				})?
				.map_err(|_| "security worker pool closed")?
		},
		Err(error) => return Err(error),
	};
	if local_required {
		tracing::debug!(target: "asp_audit_timing", admission_ns = start.elapsed().as_nanos() as u64, "admitted");
	}
	tokio::task::spawn_blocking(move || {
		let _permit = permit;
		work()
	})
	.await
	.map_err(|_| "remote security worker failed")
}

#[cfg(test)]
mod tests {
	use super::*;

	#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
	async fn synchronous_confirmation_allows_the_single_executor_worker_to_progress() {
		let started = std::sync::Arc::new(tokio::sync::Notify::new());
		let notice = started.clone();
		let (release, receiver) = std::sync::mpsc::channel();
		let callback = tokio::spawn(async move {
			with_blocking_io(|| {
				notice.notify_one();
				receiver
					.recv_timeout(std::time::Duration::from_secs(1))
					.is_ok()
			})
		});
		let peer = tokio::spawn(async move {
			started.notified().await;
			release.send(()).unwrap();
		});
		assert!(
			callback.await.unwrap(),
			"synchronous I/O stalled the executor"
		);
		peer.await.unwrap();
	}

	#[tokio::test]
	async fn cancelled_waiter_keeps_capacity_until_work_finishes_and_panic_releases_it() {
		static FIXTURE: Semaphore = Semaphore::const_new(32);
		isolated(&FIXTURE, async {
			let (started, running) = tokio::sync::oneshot::channel();
			let (release, wait) = std::sync::mpsc::channel();
			let waiter = tokio::spawn(TEST_POOL.scope(
				pool(),
				evaluate(move || {
					let _ = started.send(());
					wait.recv().unwrap();
				}),
			));
			running.await.unwrap();
			// Occupy every remaining slot without assuming other parallel tests are idle.
			let mut held = Vec::new();
			while let Ok(permit) = reserve() {
				held.push(permit);
			}
			assert!(held.len() < 32);
			waiter.abort();
			assert!(waiter.await.unwrap_err().is_cancelled());
			assert_eq!(
				evaluate(|| ()).await,
				Err("remote security worker limit reached")
			);
			release.send(()).unwrap();
			let permit = tokio::time::timeout(std::time::Duration::from_secs(2), async {
				loop {
					if let Ok(permit) = reserve() {
						break permit;
					}
					tokio::time::sleep(std::time::Duration::from_millis(1)).await;
				}
			})
			.await
			.unwrap();
			drop(permit);
			assert_eq!(
				evaluate(|| panic!("remote worker failure fixture")).await,
				Err("remote security worker failed")
			);
			assert!(evaluate(|| 42).await.is_ok());
		})
		.await;
	}
}
