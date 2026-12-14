//! Identity-bound RAG context lineage. No caller-supplied labels are trusted.
use crate::proxy::ProxyError;
use security_integration_runtime::{
	SecurityConfig,
	context_store::{ContextBinding, SecurityContextStore},
	cross_component::CrossComponentConfig,
	identity_binding::VerifiedOwner,
};
use security_types::{ActionRequest, DataClassification};
use std::sync::Arc;

pub(crate) const HEADER: &str = "x-aisp-context-id";

#[derive(Clone)]
pub(crate) struct FlowAccess {
	store: Arc<dyn SecurityContextStore>,
	binding: Arc<ContextBinding>,
	policy: Arc<CrossComponentConfig>,
	correlation: String,
	id: String,
}
impl std::fmt::Debug for FlowAccess {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		f.debug_struct("FlowAccess")
			.field("correlation", &self.correlation)
			.finish_non_exhaustive()
	}
}
impl FlowAccess {
	pub(crate) fn audit_digest(&self) -> &str {
		&self.correlation
	}
	#[cfg(feature = "gateway-mcp")]
	pub(crate) fn restricts_untrusted_payloads(&self) -> bool {
		self.policy.restrict_untrusted_payloads
	}
	pub fn recovery_binding(&self) -> Result<String, ProxyError> {
		serde_json::to_string(&(&self.id, &self.binding, &self.policy))
			.map(|v| crate::security::digest(&v))
			.map_err(|_| ProxyError::AuthorizationFailed)
	}
	pub fn same_context(&self, other: &Self) -> bool {
		Arc::ptr_eq(&self.store, &other.store) && self.id == other.id && self.binding == other.binding
	}
	pub fn current(&self) -> Result<(), ProxyError> {
		self.classification().map(|_| ())
	}
	pub async fn current_async(&self) -> Result<(), ProxyError> {
		self.classification_async().await.map(|_| ())
	}
	pub(crate) async fn classification_async(&self) -> Result<DataClassification, ProxyError> {
		self
			.store
			.clone()
			.classification_async(self.id.clone(), (*self.binding).clone())
			.await
			.map_err(|_| ProxyError::AuthorizationFailed)
	}
	pub async fn check_async(
		&self,
		action: &ActionRequest,
		destination: &str,
	) -> Result<(), ProxyError> {
		self.check_classification(self.classification_async().await?, action, destination)
	}
	pub(crate) fn classification(&self) -> Result<DataClassification, ProxyError> {
		self
			.store
			.classification(&self.id, &self.binding)
			.map_err(|_| ProxyError::AuthorizationFailed)
	}
	/// Necessary destination conditions for one selection pass. Never a dispatch grant.
	pub fn permits_classification(
		&self,
		class: DataClassification,
		action: &ActionRequest,
		destination: &str,
	) -> bool {
		self
			.policy
			.applicable_destinations(class)
			.all(|p| p.permits(action, destination))
	}

	fn check_classification(
		&self,
		class: DataClassification,
		action: &ActionRequest,
		destination: &str,
	) -> Result<(), ProxyError> {
		let effective = self.policy.egress_classification(class);
		let mut checked = 0;
		let result: Result<(), ProxyError> = (|| {
			for policy in self.policy.applicable_destinations(class) {
				checked += 1;
				security_integration_runtime::check_data_egress(
					policy,
					action,
					destination,
					&crate::security_events::UiSecurityAuditSink,
				)
				.map_err(|_| ProxyError::AuthorizationFailed)?;
			}
			Ok(())
		})();
		let mut audited = action.clone();
		audited.resource.id = destination.into();
		audit_context(
			&audited,
			result.is_ok(),
			ContextEvent::Destination {
				digest: &self.correlation,
				context: class,
				effective,
				checked,
			},
		);
		result?;
		tracing::debug!(context = %self.correlation, request_id = %action.request_id, ?effective, "cross-component destination authorized");
		Ok(())
	}
}
fn fingerprint(config: &SecurityConfig) -> Result<String, ProxyError> {
	crate::security::configuration_fingerprint(config).map_err(|_| ProxyError::AuthorizationFailed)
}
fn owner(extensions: &http::Extensions) -> Result<VerifiedOwner, ProxyError> {
	let claims = extensions
		.get::<crate::http::jwt::Claims>()
		.ok_or(ProxyError::AuthorizationFailed)?;
	if claims
		.inner
		.get("exp")
		.and_then(|v| v.as_i64())
		.is_none_or(|exp| exp <= chrono::Utc::now().timestamp())
	{
		return Err(ProxyError::AuthorizationFailed);
	}
	let issuer = claims
		.inner
		.get("iss")
		.and_then(|v| v.as_str())
		.ok_or(ProxyError::AuthorizationFailed)?;
	VerifiedOwner::from_identity(
		&crate::security::identity_from_extensions(extensions),
		issuer,
	)
	.map_err(|_| ProxyError::AuthorizationFailed)
}
fn context_id(headers: &http::HeaderMap) -> Result<Option<&str>, ProxyError> {
	if headers.get_all(HEADER).iter().count() > 1 {
		return Err(ProxyError::AuthorizationFailed);
	}
	headers
		.get(HEADER)
		.map(|v| v.to_str().map_err(|_| ProxyError::AuthorizationFailed))
		.transpose()
}
fn store(policy: &CrossComponentConfig) -> Result<Arc<dyn SecurityContextStore>, ProxyError> {
	policy
		.context_store()
		.map_err(|_| ProxyError::AuthorizationFailed)
}
fn resolve_unchecked(
	id: &str,
	owner: &VerifiedOwner,
	config: &SecurityConfig,
) -> Result<FlowAccess, ProxyError> {
	if uuid::Uuid::parse_str(id).is_err() {
		return Err(ProxyError::AuthorizationFailed);
	}
	let policy = config
		.cross_component
		.as_ref()
		.ok_or(ProxyError::AuthorizationFailed)?;
	let binding = Arc::new(ContextBinding {
		owner: owner.clone(),
		namespace: policy.namespace.clone(),
		fingerprint: fingerprint(config)?,
	});
	let access = FlowAccess {
		store: store(policy)?,
		binding,
		policy: Arc::new(policy.clone()),
		correlation: crate::security::digest(id),
		id: id.into(),
	};
	Ok(access)
}
fn resolve(
	id: &str,
	owner: &VerifiedOwner,
	config: &SecurityConfig,
) -> Result<FlowAccess, ProxyError> {
	let access = resolve_unchecked(id, owner, config)?;
	access.current()?;
	Ok(access)
}

#[cfg(feature = "gateway-rag")]
fn issue_documents(
	owner: VerifiedOwner,
	config: &SecurityConfig,
	classification: DataClassification,
	parent: Option<&str>,
	documents: Vec<security_types::DocumentVersion>,
) -> Result<String, ProxyError> {
	if let Some(id) = parent {
		let access = resolve(id, &owner, config)?;
		access
			.store
			.elevate_documents(id, &access.binding, classification, documents)
			.map_err(|_| ProxyError::AuthorizationFailed)?;
		return Ok(id.into()); // No renewal, downgrade, or new weaker copy.
	}
	let fingerprint = fingerprint(config)?;
	let policy = config
		.cross_component
		.as_ref()
		.ok_or(ProxyError::AuthorizationFailed)?;
	store(policy)?
		.issue_documents(
			ContextBinding {
				owner,
				namespace: policy.namespace.clone(),
				fingerprint,
			},
			policy.ttl_seconds,
			policy.max_contexts,
			classification,
			documents,
		)
		.map_err(|_| ProxyError::AuthorizationFailed)
}

#[cfg(feature = "gateway-rag")]
async fn issue_documents_async(
	owner: VerifiedOwner,
	config: &SecurityConfig,
	classification: DataClassification,
	parent: Option<&str>,
	documents: Vec<security_types::DocumentVersion>,
) -> Result<String, ProxyError> {
	if let Some(id) = parent {
		let access = resolve_unchecked(id, &owner, config)?;
		access.current_async().await?;
		access
			.store
			.elevate_documents_async(
				id.into(),
				(*access.binding).clone(),
				classification,
				documents,
			)
			.await
			.map_err(|_| ProxyError::AuthorizationFailed)?;
		return Ok(id.into()); // No renewal, downgrade, or new weaker copy.
	}
	let fingerprint = fingerprint(config)?;
	let policy = config
		.cross_component
		.as_ref()
		.ok_or(ProxyError::AuthorizationFailed)?;
	store(policy)?
		.issue_documents_async(
			ContextBinding {
				owner,
				namespace: policy.namespace.clone(),
				fingerprint,
			},
			policy.ttl_seconds,
			policy.max_contexts,
			classification,
			documents,
		)
		.await
		.map_err(|_| ProxyError::AuthorizationFailed)
}

fn prepare_unchecked(
	config: &SecurityConfig,
	headers: &http::HeaderMap,
	extensions: &http::Extensions,
) -> Result<Option<FlowAccess>, ProxyError> {
	if config.cross_component.is_none() {
		return Ok(None);
	}
	let result = (|| {
		let id = context_id(headers)?
			.or_else(|| extensions.get::<FlowAccess>().map(|f| f.id.as_str()))
			.ok_or(ProxyError::AuthorizationFailed)?;
		resolve_unchecked(id, &owner(extensions)?, config)
	})();
	result.map(Some)
}
fn audit_invalid_context(config: &SecurityConfig, extensions: &http::Extensions) {
	tracing::warn!("cross-component context missing, expired, foreign, or configuration-mismatched");
	let mut extensions = extensions.clone();
	let mut action = security_pipeline::context_assemble_for_identity(
		crate::security::request_id(&mut extensions),
		crate::security::identity_from_extensions(&extensions),
		config
			.cross_component
			.as_ref()
			.expect("enabled")
			.namespace
			.clone(),
	);
	action.action.name = "context/use".into();
	audit_context(&action, false, ContextEvent::Invalid);
}

pub(crate) fn prepare(
	config: &SecurityConfig,
	headers: &http::HeaderMap,
	extensions: &http::Extensions,
) -> Result<Option<FlowAccess>, ProxyError> {
	let result = prepare_unchecked(config, headers, extensions).and_then(|flow| {
		if let Some(flow) = &flow {
			flow.current()?;
		}
		Ok(flow)
	});
	if result.is_err() {
		audit_invalid_context(config, extensions);
	}
	result
}

pub(crate) async fn prepare_async(
	config: &SecurityConfig,
	headers: &http::HeaderMap,
	extensions: &http::Extensions,
) -> Result<Option<FlowAccess>, ProxyError> {
	let result = async {
		let flow = prepare_unchecked(config, headers, extensions)?;
		if let Some(flow) = &flow {
			flow.current_async().await?;
		}
		// A storage wait must not extend the verified credential's lifetime.
		if flow.is_some() {
			owner(extensions)?;
		}
		Ok(flow)
	}
	.await;
	if result.is_err() {
		audit_invalid_context(config, extensions);
	}
	result
}

/// Describes only this retrieval, never the accumulated state of a reused context.
#[cfg(feature = "gateway-rag")]
struct Retrieval {
	class: DataClassification,
	documents: Vec<security_types::DocumentVersion>,
	facts: serde_json::Value,
}

#[cfg(feature = "gateway-rag")]
impl Retrieval {
	fn from_context(context: &security_rag::GuardedContext, extending: bool) -> Self {
		let class = context.classification.unwrap_or_default();
		let documents: Vec<_> = context
			.chunks
			.iter()
			.filter_map(security_rag::lifecycle::document_reference)
			.collect();
		// Sort a borrowed view only. Preserve the original store input and capacity checks.
		let versions: std::collections::BTreeSet<_> = documents.iter().collect();
		let digest = if versions.is_empty() {
			None
		} else {
			serde_json::to_string(&versions)
				.ok()
				.map(|s| crate::security::digest(&s))
		};
		let facts = serde_json::json!({
				"operation": if extending { "extend" } else { "create" },
				"inputClassification": class,
				"classificationDefaulted": context.classification.is_none(),
				"chunkCount": context.chunks.len(),
				"unversionedChunks": context.chunks.len() - documents.len(),
				"documentVersions": versions.len(),
				"documentSetDigest": digest,
		});
		Self {
			class,
			documents,
			facts,
		}
	}
}

#[cfg(feature = "gateway-rag")]
pub(crate) struct RagIssuer {
	pub config: Arc<SecurityConfig>,
	pub owner: VerifiedOwner,
	request_id: String,
}
#[cfg(feature = "gateway-rag")]
pub(crate) fn rag_issuer(
	config: Arc<SecurityConfig>,
	claims: &crate::http::jwt::Claims,
	request_id: String,
) -> Result<RagIssuer, ProxyError> {
	let mut extensions = http::Extensions::new();
	extensions.insert(claims.clone());
	Ok(RagIssuer {
		owner: owner(&extensions)?,
		config,
		request_id,
	})
}
#[cfg(feature = "gateway-rag")]
impl RagIssuer {
	fn revoke_action(&self) -> Result<security_types::ActionRequest, String> {
		let policy = self
			.config
			.cross_component
			.as_ref()
			.ok_or("context controls unavailable")?;
		let mut action = security_pipeline::context_assemble_for_identity(
			self.request_id.clone(),
			self.owner.identity(),
			policy.namespace.clone(),
		);
		action.action.action_type = security_types::ActionType::ContextOperation;
		action.action.name = "context/revoke".into();
		action.resource.resource_type = security_types::ResourceType::SecurityContext;
		Ok(action)
	}
	fn audit_issue(
		&self,
		context: &security_rag::GuardedContext,
		result: Result<String, String>,
		facts: serde_json::Value,
	) -> Result<String, String> {
		let action = security_pipeline::context_assemble_for_identity(
			self.request_id.clone(),
			self.owner.identity(),
			context.corpus_id.clone(),
		);
		let digest = result.as_ref().ok().map(|id| crate::security::digest(id));
		audit_context(
			&action,
			result.is_ok(),
			ContextEvent::Issue(digest.as_deref(), facts),
		);
		result
	}

	fn revoke_authorized(
		&self,
		id: &str,
		action: &security_types::ActionRequest,
	) -> Result<(), String> {
		let policy = self
			.config
			.cross_component
			.as_ref()
			.ok_or("context controls unavailable")?;
		let binding = ContextBinding {
			owner: self.owner.clone(),
			namespace: policy.namespace.clone(),
			fingerprint: fingerprint(&self.config).map_err(|_| "invalid context configuration")?,
		};
		let result = store(policy).and_then(|store| {
			store
				.revoke(id, &binding)
				.map_err(|_| ProxyError::AuthorizationFailed)
		});
		audit_context(
			action,
			result.is_ok(),
			ContextEvent::Revoke(&crate::security::digest(id)),
		);
		result.map_err(|_| "context revocation denied".into())
	}
}

#[cfg(feature = "gateway-rag")]
impl gateway_rag::http::ContextConstraintIssuer for RagIssuer {
	fn revoke(&self, id: &str) -> Result<(), String> {
		let action = self.revoke_action()?;
		security_integration_runtime::evaluate_with_audit(
			&self.config,
			&action,
			None,
			&crate::security_events::UiSecurityAuditSink,
		)
		.map_err(|_| "context revocation denied")?;
		self.revoke_authorized(id, &action)
	}
	fn revoke_async<'a>(
		&'a self,
		id: &'a str,
	) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send + 'a>> {
		Box::pin(async move {
			let action = self.revoke_action()?;
			crate::security::evaluate_async(&self.config, &action)
				.await
				.map_err(|_| "context revocation denied")?;
			let policy = self
				.config
				.cross_component
				.as_ref()
				.ok_or("context controls unavailable")?;
			let binding = ContextBinding {
				owner: self.owner.clone(),
				namespace: policy.namespace.clone(),
				fingerprint: fingerprint(&self.config).map_err(|_| "invalid context configuration")?,
			};
			let result = match store(policy) {
				Ok(store) => store
					.revoke_async(id.into(), binding)
					.await
					.map_err(|_| ProxyError::AuthorizationFailed),
				Err(error) => Err(error),
			};
			audit_context(
				&action,
				result.is_ok(),
				ContextEvent::Revoke(&crate::security::digest(id)),
			);
			result.map_err(|_| "context revocation denied".into())
		})
	}

	fn issue_async<'a>(
		&'a self,
		context: &'a security_rag::GuardedContext,
		parent: Option<&'a str>,
	) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<String, String>> + Send + 'a>> {
		Box::pin(async move {
			let input = Retrieval::from_context(context, parent.is_some());
			let result = issue_documents_async(
				self.owner.clone(),
				&self.config,
				input.class,
				parent,
				input.documents,
			)
			.await
			.map_err(|_| "cross-component context issuance denied".to_string());
			self.audit_issue(context, result, input.facts)
		})
	}

	fn issue(
		&self,
		context: &security_rag::GuardedContext,
		parent: Option<&str>,
	) -> Result<String, String> {
		let input = Retrieval::from_context(context, parent.is_some());
		let result = issue_documents(
			self.owner.clone(),
			&self.config,
			input.class,
			parent,
			input.documents,
		)
		.map_err(|_| "cross-component context issuance denied".to_string());
		self.audit_issue(context, result, input.facts)
	}
}

enum ContextEvent<'a> {
	Destination {
		digest: &'a str,
		context: DataClassification,
		effective: DataClassification,
		checked: usize,
	},
	Invalid,
	#[cfg(feature = "gateway-rag")]
	Issue(Option<&'a str>, serde_json::Value),
	#[cfg(feature = "gateway-rag")]
	Revoke(&'a str),
}

fn audit_context(action: &ActionRequest, allowed: bool, event: ContextEvent<'_>) {
	let (phase, digest, rule) = match event {
		ContextEvent::Destination { digest: id, .. } => {
			("destination", Some(id), format!("cross-component:{id}"))
		},
		ContextEvent::Invalid => ("use", None, "cross-component:invalid-context".into()),
		#[cfg(feature = "gateway-rag")]
		ContextEvent::Issue(Some(id), _) => ("issue", Some(id), format!("cross-component:issue:{id}")),
		#[cfg(feature = "gateway-rag")]
		ContextEvent::Issue(None, _) => ("issue", None, "cross-component:issue-denied".into()),
		#[cfg(feature = "gateway-rag")]
		ContextEvent::Revoke(id) => ("revoke", Some(id), format!("cross-component:revoke:{id}")),
	};
	let decision = security_types::Decision {
		approval: None,
		request_id: action.request_id.clone(),
		effect: if allowed {
			security_types::DecisionEffect::Allow
		} else {
			security_types::DecisionEffect::Deny
		},
		policy_id: Some(rule),
		policy_version: None,
		expires_at: None,
	};
	crate::security_events::UiSecurityAuditSink::record_enriched(
		security_audit::event_from_decision(uuid::Uuid::new_v4().to_string(), action, &decision),
		|details| {
			let mut data = serde_json::json!({"phase":phase,"digest":digest});
			match event {
				ContextEvent::Destination {
					context,
					effective,
					checked,
					..
				} => {
					data["contextClassification"] = serde_json::json!(context);
					data["egressClassification"] = serde_json::json!(effective);
					data["levelsChecked"] = serde_json::json!(checked);
				},
				#[cfg(feature = "gateway-rag")]
				ContextEvent::Issue(Some(_), facts) => data["retrieval"] = facts,
				_ => {},
			}
			details.insert("context".into(), data);
		},
	);
}

#[cfg(all(test, feature = "gateway-rag"))]
mod retrieval_tests {
	use super::*;
	use serde_json::json;

	#[test]
	fn version_summary_is_order_independent_and_distinguishes_missing_provenance() {
		let mut context = security_rag::GuardedContext {
			corpus_id: "docs".into(),
			query_hash: "query".into(),
			chunks: vec![],
			context_tokens: 0,
			classification: None,
			removed_chunk_ids: vec![],
			redacted_chunk_ids: vec![],
			findings: vec![],
		};
		let empty = Retrieval::from_context(&context, false);
		assert_eq!(empty.class, DataClassification::Restricted);
		assert_eq!(empty.facts["classificationDefaulted"], true);
		assert!(empty.facts["documentSetDigest"].is_null());
		let mut chunk: security_rag::KnowledgeChunk = serde_json::from_value(json!({
				"id":"chunk","documentId":"private-id","corpusId":"docs","tenantId":"owner",
				"content":"private-text","sourceHash":"hash","tokenCount":1
		}))
		.unwrap();
		context.chunks.push(chunk.clone());
		let legacy = Retrieval::from_context(&context, false);
		assert_eq!(legacy.facts["unversionedChunks"], 1);
		assert!(legacy.facts["documentSetDigest"].is_null());
		chunk.source_origin = serde_json::from_value(json!({"kind":"lifecycle","authority":"store",
            "version":1,"revision":1,"origin":{"kind":"submitted"}}))
		.unwrap();
		context.chunks.push(chunk.clone());
		chunk.document_id = "other".into();
		context.chunks.push(chunk.clone());
		let first = Retrieval::from_context(&context, false);
		context.chunks.reverse();
		context.chunks.push(chunk);
		let repeated = Retrieval::from_context(&context, true);
		assert_eq!(repeated.documents.len(), 3);
		assert_eq!(repeated.facts["chunkCount"], 4);
		assert_eq!(repeated.facts["documentVersions"], 2);
		assert_eq!(repeated.facts["unversionedChunks"], 1);
		assert!(first.facts["documentSetDigest"].is_string());
		assert_eq!(
			first.facts["documentSetDigest"],
			repeated.facts["documentSetDigest"]
		);
		assert!(!repeated.facts.to_string().contains("private-"));
	}
}
