//! Single-use state transitions for an HTTP upstream attempt. Candidate filtering
//! cannot construct a ready call. Protocol-specific gates retain their own ordering.
use super::{CheckStage, Guard, Guards, ProxyError, Target};
use crate::execution_journal::{self, Evidence, Protocol, Ticket};
use crate::{client, http::Response};

#[must_use]
pub(in crate::proxy) struct AuthorizedRoute<'a> {
	guards: Option<&'a Guards>,
	target: &'a Target,
	input: Option<String>,
	agent_method: Option<String>,
	sampling_parent: Option<String>,
}

#[must_use]
pub(in crate::proxy) struct ReadyRoute<'a>(AuthorizedRoute<'a>, Option<Ticket>);

impl<'a> AuthorizedRoute<'a> {
	pub(in crate::proxy) async fn authorize(
		guards: Option<&'a Guards>,
		target: &'a Target,
	) -> Result<Self, ProxyError> {
		let route = Self {
			guards,
			target,
			input: None,
			agent_method: None,
			sampling_parent: None,
		};
		for guard in route.iter() {
			Box::pin(guard.dispatch(target)).await?;
		}
		route.recheck().await?;
		Ok(route)
	}

	fn iter(&self) -> impl DoubleEndedIterator<Item = &Guard> {
		self
			.guards
			.into_iter()
			.flat_map(|g| g.0.iter().map(AsRef::as_ref))
	}

	async fn recheck(&self) -> Result<(), ProxyError> {
		for guard in self.iter() {
			guard
				.check_current(self.target, CheckStage::Dispatch)
				.await?;
		}
		Ok(())
	}

	pub(in crate::proxy) fn with_input(
		mut self,
		input: Option<String>,
		agent: Option<String>,
		sampling_parent: Option<String>,
	) -> Self {
		self.input = input;
		self.agent_method = agent;
		self.sampling_parent = sampling_parent;
		self
	}
	pub(in crate::proxy) async fn ready_for(
		mut self,
		req: &mut crate::http::Request,
	) -> Result<ReadyRoute<'a>, ProxyError> {
		// Hash the final A2A envelope, after object rewriting. Never hash a truncated prefix.
		#[cfg(feature = "gateway-a2a")]
		if self.agent_method.is_some() {
			let request_body_limit = crate::http::buffer_limit(req);
			let bytes =
				crate::http::inspect_body_with_limit(req.body_mut(), request_body_limit.saturating_add(1))
					.await
					.map_err(|_| ProxyError::AuthorizationFailed)?;
			if bytes.len() > request_body_limit {
				return Err(ProxyError::AuthorizationFailed);
			}
			use base64::Engine;
			use sha2::Digest;
			let digest =
				base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(sha2::Sha256::digest(&bytes));
			self.input = Some(digest);
		}
		#[cfg(not(feature = "gateway-a2a"))]
		let _ = req;
		self.ready().await
	}
	/// Recheck after the durable intent and all asynchronous preparation.
	pub(in crate::proxy) async fn ready(mut self) -> Result<ReadyRoute<'a>, ProxyError> {
		let input = self.input.take();
		let agent = self.agent_method.take();
		let sampling_parent = self.sampling_parent.take();
		let ticket = if execution_journal::enabled()
			&& let Some(guard) = if execution_journal::extended() {
				self.iter().rev().find(|g| {
					if agent.is_some() {
						g.agent
					} else {
						g.model.is_some() || g.inference
					}
				})
			} else {
				self.iter().find(|g| g.model.is_some() || g.inference)
			} {
			let destination = self.target.to_string();
			let (action, protocol) = if let Some(method) = agent {
				(
					security_pipeline::agent_action_for_identity(
						&guard.request_id,
						guard.identity.clone(),
						&destination,
						method,
					),
					Protocol::A2a,
				)
			} else {
				let (action, _) = guard
					.actions(&destination, true)
					.into_iter()
					.flatten()
					.next()
					.ok_or(ProxyError::AuthorizationFailed)?;
				(
					action,
					if sampling_parent.is_some() {
						Protocol::Sampling
					} else {
						Protocol::Llm
					},
				)
			};
			execution_journal::begin(
				execution_journal::References {
					config: execution_journal::ConfigRef::new(&guard.config),
					budget: guard.operation,
					credential: None,
					sampling_parent,
				},
				&action,
				protocol,
				&destination,
				guard.attempt,
				input,
			)?
		} else {
			None
		};
		self.recheck().await?;
		Ok(ReadyRoute(self, ticket))
	}
}

impl ReadyRoute<'_> {
	pub(in crate::proxy) async fn send(
		self,
		upstream: &client::Client,
		call: client::Call,
	) -> Result<Response, ProxyError> {
		self.execute(call, |call| upstream.call(call)).await
	}

	// Check the binding on first poll, including when the budget cancels before polling.
	async fn execute<F, Fut>(self, call: client::Call, send: F) -> Result<Response, ProxyError>
	where
		F: FnOnce(client::Call) -> Fut,
		Fut: Future<Output = Result<Response, ProxyError>>,
	{
		let route = self.0;
		let Some(first) = route.iter().next() else {
			return send(call).await;
		};
		if route.target != &call.target {
			first.record_stale(&call.target, CheckStage::Dispatch);
			return Err(ProxyError::AuthorizationFailed);
		}
		for guard in route.iter() {
			guard
				.runtime_current()
				.inspect_err(|_| guard.record_stale(route.target, CheckStage::Dispatch))?;
		}
		let mut observation = Observation {
			guard: first,
			outcome: Outcome::Cancelled,
		};
		let mut ticket = self.1;
		if let Some(t) = &mut ticket {
			t.start()?;
			for guard in route.iter() {
				guard
					.runtime_current()
					.inspect_err(|_| guard.record_stale(route.target, CheckStage::Dispatch))?;
			}
			t.evidence = Evidence::Unknown;
		}
		let mut result = send(call).await;
		if let Some(mut t) = ticket {
			match &mut result {
				Ok(response) => {
					t.status = Some(response.status().as_u16());
					let body = std::mem::take(response.body_mut());
					if http_body::Body::is_end_stream(&body) {
						t.evidence = Evidence::BodyComplete;
					} else {
						*response.body_mut() = crate::http::Body::new(ObservedBody {
							body,
							ticket: Some(t),
						});
					}
				},
				Err(_) => t.evidence = Evidence::TransportError,
			}
		}
		observation.outcome = match &result {
			Ok(response) => Outcome::Headers(response.status().as_u16()),
			Err(_) => Outcome::TransportError,
		};
		result
	}
}

// Observe upstream frames without consuming, buffering or changing trailers.
struct ObservedBody {
	body: crate::http::Body,
	ticket: Option<Ticket>,
}
impl http_body::Body for ObservedBody {
	type Data = bytes::Bytes;
	type Error = axum_core::Error;
	fn poll_frame(
		mut self: std::pin::Pin<&mut Self>,
		cx: &mut std::task::Context<'_>,
	) -> std::task::Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
		use std::task::Poll;
		let frame = std::pin::Pin::new(&mut self.body).poll_frame(cx);
		let evidence = match &frame {
			Poll::Ready(Some(Err(_))) => Some(Evidence::BodyError),
			Poll::Ready(None) => Some(Evidence::BodyComplete),
			Poll::Ready(Some(Ok(_))) if self.body.is_end_stream() => Some(Evidence::BodyComplete),
			_ => None,
		};
		if let Some(e) = evidence
			&& let Some(mut ticket) = self.ticket.take()
		{
			ticket.evidence = e;
		}
		frame
	}
	fn is_end_stream(&self) -> bool {
		self.body.is_end_stream()
	}
	fn size_hint(&self) -> http_body::SizeHint {
		self.body.size_hint()
	}
}

// Dropping a pending future only tells us about local cancellation. Never infer
// business execution, rollback, or stream completion from a transport result.
enum Outcome {
	Headers(u16),
	TransportError,
	Cancelled,
}
struct Observation<'a> {
	guard: &'a Guard,
	outcome: Outcome,
}
impl Drop for Observation<'_> {
	fn drop(&mut self) {
		let (outcome, status) = match self.outcome {
			Outcome::Headers(status) => ("response_headers", Some(status)),
			Outcome::TransportError => ("transport_error", None),
			Outcome::Cancelled => ("cancelled", None),
		};
		tracing::info!(target:"routing_transport",
            request_id=%self.guard.request_id, attempt=self.guard.attempt,
            config_generation=self.guard.revision.as_ref().map(|r|r.generation()),
            outcome,status,"upstream attempt");
	}
}

#[cfg(test)]
mod tests {
	use super::super::tests::guarded;
	use super::*;
	use crate::http::{Body, Request};

	fn call(target: Target) -> client::Call {
		client::Call {
			req: Request::new(Body::empty()),
			target,
			transport: client::Transport::Plain(Default::default()),
		}
	}

	async fn unexpected(_: client::Call) -> Result<Response, ProxyError> {
		panic!("transport should not be entered")
	}

	#[tokio::test]
	async fn recheck_retains_the_original_generation_and_attempt() {
		let (mut guards, revision, target) = guarded();
		let guard = std::sync::Arc::get_mut(&mut guards.0[0]).unwrap();
		let id = uuid::Uuid::new_v4().to_string();
		guard.request_id = id.clone();
		guard.attempt = 3;
		let generation = revision.lease().generation();
		let route = AuthorizedRoute::authorize(Some(&guards), &target)
			.await
			.unwrap();
		revision.invalidate();
		assert!(route.ready().await.is_err());
		let events = crate::security_events::store().events(Some(&id), 100);
		let checks: Vec<_> = events
			.iter()
			.filter_map(|event| event.details.get("routing"))
			.collect();
		assert_eq!(checks.len(), 2);
		for check in &checks {
			assert_eq!(check["stage"], "dispatch");
			assert_eq!(check["configGeneration"], generation);
			assert_eq!(check["attempt"], 3);
			assert_eq!(
				check["targetDigest"],
				crate::security::digest(&target.to_string())
			);
		}
		assert!(checks.iter().any(|r| r["generationCurrent"] == true));
		assert!(checks.iter().any(|r| r["generationCurrent"] == false));
	}

	#[tokio::test]
	async fn final_poll_checks_every_inherited_lease() {
		let (mut guards, _owner, target) = guarded();
		let (other, revision, _) = guarded();
		guards.0.extend(other.0);
		let ready = AuthorizedRoute::authorize(Some(&guards), &target)
			.await
			.unwrap()
			.ready()
			.await
			.unwrap();
		let send = ready.execute(call(target.clone()), unexpected);
		revision.invalidate();
		assert!(send.await.is_err());
	}

	#[tokio::test]
	async fn dispatch_consumes_only_its_bound_target() {
		let (guards, _owner, target) = guarded();
		let ready = AuthorizedRoute::authorize(Some(&guards), &target)
			.await
			.unwrap()
			.ready()
			.await
			.unwrap();
		assert!(
			ready
				.execute(call(Target::from(("127.0.0.1", 8081))), unexpected)
				.await
				.is_err()
		);
		let ready = AuthorizedRoute::authorize(Some(&guards), &target)
			.await
			.unwrap()
			.ready()
			.await
			.unwrap();
		let response = ready
			.execute(call(target.clone()), |request| {
				assert_eq!(request.target, target);
				std::future::ready(Ok(Response::new(Body::empty())))
			})
			.await
			.unwrap();
		assert_eq!(response.status(), 200);
	}

	#[tokio::test]
	async fn abandoned_attempt_drops_transport_and_never_replays() {
		let (guards, _owner, target) = guarded();
		let ready = AuthorizedRoute::authorize(Some(&guards), &target)
			.await
			.unwrap()
			.ready()
			.await
			.unwrap();
		let (tx, mut rx) = tokio::sync::oneshot::channel::<()>();
		let mut future = Box::pin(ready.execute(call(target.clone()), |_| async move {
			let _sender = tx;
			std::future::pending().await
		}));
		assert!(futures_util::poll!(&mut future).is_pending());
		drop(future);
		assert!(matches!(
			rx.try_recv(),
			Err(tokio::sync::oneshot::error::TryRecvError::Closed)
		));
	}
}
