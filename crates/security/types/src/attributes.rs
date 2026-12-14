//! Borrowed policy constraints. Attribute values originate from verified request fields.
use crate::ActionRequest;
use chrono::{DateTime, Utc};

#[derive(Default, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AttributeSelector<'a> {
	pub tenant: Option<&'a str>,
	pub user: Option<&'a str>,
	pub agent: Option<&'a str>,
	pub client: Option<&'a str>,
	pub session: Option<&'a str>,
	pub delegation: Option<&'a str>,
}

impl AttributeSelector<'_> {
	pub fn matches(self, request: &ActionRequest) -> bool {
		let subject = &request.subject;
		let context = &request.authorization_context;
		self
			.tenant
			.is_none_or(|v| subject.tenant_id.as_deref() == Some(v))
			&& self
				.user
				.is_none_or(|v| subject.user_id.as_deref() == Some(v))
			&& self
				.agent
				.is_none_or(|v| subject.agent_id.as_deref() == Some(v))
			&& self
				.client
				.is_none_or(|v| context.client_id.as_deref() == Some(v))
			&& self
				.session
				.is_none_or(|v| context.session_id.as_deref() == Some(v))
			&& self
				.delegation
				.is_none_or(|v| subject.delegation_id.as_deref() == Some(v))
	}
}

#[derive(Default, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ValidityWindow {
	pub not_before: Option<DateTime<Utc>>,
	pub expires_at: Option<DateTime<Utc>>,
}

impl ValidityWindow {
	pub fn is_empty(self) -> bool {
		matches!((self.not_before, self.expires_at), (Some(start), Some(end)) if start >= end)
	}

	pub fn contains(self, now: DateTime<Utc>) -> bool {
		self.not_before.is_none_or(|start| now >= start) && self.expires_at.is_none_or(|end| now < end)
	}
}
