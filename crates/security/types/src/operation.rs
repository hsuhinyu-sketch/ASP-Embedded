//! Shared action/resource vocabulary for the six deployment baseline operations.
use crate::{ActionRequest, ActionType, ResourceType};
use serde::Serialize;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OperationName {
	Fixed(&'static str),
	ResourceId,
	ProtocolMethod,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CoreOperation {
	Model,
	Inference,
	Agent,
	Tool,
	Ingest,
	Retrieve,
}

impl CoreOperation {
	pub const fn contract(self) -> (ActionType, ResourceType, OperationName) {
		use OperationName::*;
		match self {
			Self::Model => (
				ActionType::ModelInvoke,
				ResourceType::Model,
				Fixed("invoke"),
			),
			Self::Inference => (
				ActionType::InferenceRoute,
				ResourceType::InferenceEndpoint,
				Fixed("select-destination"),
			),
			Self::Agent => (ActionType::AgentInvoke, ResourceType::Agent, ProtocolMethod),
			Self::Tool => (ActionType::ToolInvoke, ResourceType::Tool, ResourceId),
			Self::Ingest => (
				ActionType::KnowledgeIngest,
				ResourceType::Document,
				Fixed("ingest"),
			),
			Self::Retrieve => (
				ActionType::KnowledgeRetrieve,
				ResourceType::KnowledgeBase,
				Fixed("retrieve"),
			),
		}
	}
}

/// Borrowed selector shared by static rules, dynamic rules and delegation scopes.
/// Absence means wildcard. A literal '*' is an ordinary value.
#[derive(Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct OperationSelector<'a> {
	pub action_type: Option<ActionType>,
	pub action_name: Option<&'a str>,
	pub resource_type: Option<ResourceType>,
	pub resource_id: Option<&'a str>,
}

#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum ScopeMismatch {
	ActionType,
	ResourceType,
	ActionName,
	ToolIdentity,
}

impl OperationSelector<'_> {
	pub fn matches(self, request: &ActionRequest) -> bool {
		self
			.action_type
			.is_none_or(|a| a == request.action.action_type)
			&& self
				.action_name
				.is_none_or(|name| name == request.action.name)
			&& self
				.resource_type
				.is_none_or(|r| r == request.resource.resource_type)
			&& self.resource_id.is_none_or(|id| id == request.resource.id)
	}

	/// Structural compatibility only. Does not decide a request or infer subject attributes.
	pub fn check(self, operation: CoreOperation) -> Result<(), ScopeMismatch> {
		let (action, resource, name) = operation.contract();
		if self.action_type.is_some_and(|t| t != action) {
			return Err(ScopeMismatch::ActionType);
		}
		if self.resource_type.is_some_and(|t| t != resource) {
			return Err(ScopeMismatch::ResourceType);
		}
		match name {
			OperationName::Fixed(n) if self.action_name.is_some_and(|v| v != n) => {
				Err(ScopeMismatch::ActionName)
			},
			OperationName::ResourceId if matches!((self.action_name,self.resource_id),(Some(a),Some(b)) if a!=b) => {
				Err(ScopeMismatch::ToolIdentity)
			},
			_ => Ok(()),
		}
	}
}
