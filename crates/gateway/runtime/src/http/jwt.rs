// Inspired by https://github.com/cdriehuys/axum-jwks/blob/main/axum-jwks/src/jwks.rs (MIT license)
use std::collections::{HashMap, HashSet};
use std::str::FromStr;

use ::cel::types::dynamic::DynamicType;
use jsonwebtoken::jwk::{AlgorithmParameters, EllipticCurve, JwkSet, KeyAlgorithm};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use secrecy::SecretString;
use serde_json::{Map, Value};

use crate::http::Request;
use crate::http::auth::AuthorizationLocation;
use crate::proxy::dtrace::{self};
use crate::telemetry::log::RequestLog;
use crate::*;

const TRACE_POLICY_KIND: &str = "jwt";

#[derive(Debug, thiserror::Error, PartialEq)]
pub enum TokenError {
	#[error("the token is invalid or malformed: {0:?}")]
	Invalid(jsonwebtoken::errors::Error),

	#[error("the token header is malformed: {0:?}")]
	InvalidHeader(jsonwebtoken::errors::Error),

	#[error("no bearer token found")]
	Missing,

	#[error("the token header does not specify a `kid`")]
	MissingKeyId,

	#[error("token uses the unknown key {0:?}")]
	UnknownKeyId(String),

	#[error("failed to strip validated credentials from the request: {0}")]
	CredentialRemoval(String),
}

#[derive(thiserror::Error, Debug)]
pub enum JwkError {
	#[error("failed to load JWKS: {0}")]
	JwkLoadError(anyhow::Error),
	#[error("failed to parse JWKS: {0}")]
	JwksParseError(#[from] serde_json::Error),
	#[error("the key is missing the `kid` attribute")]
	MissingKeyId,
	#[error("could not construct a decoding key for {key_id:?}: {error:?}")]
	DecodingError {
		key_id: String,
		error: jsonwebtoken::errors::Error,
	},
	#[error(
		"the key {key_id:?} uses an unsupported algorithm {algorithm:?} (supported: RSA, EC, OKP[Ed25519])"
	)]
	UnexpectedAlgorithm {
		algorithm: AlgorithmParameters,
		key_id: String,
	},
	#[error("the key {key_id:?} uses unsupported OKP curve {curve:?} (supported: Ed25519)")]
	UnsupportedCurve {
		key_id: String,
		curve: EllipticCurve,
	},
}

#[derive(Clone)]
pub struct Jwt {
	mode: Mode,
	providers: Vec<Provider>,
	location: AuthorizationLocation,
}

#[derive(Clone)]
pub struct Provider {
	issuer: String,
	keys: HashMap<String, Jwk>,
	trust_fingerprint: String,
}

// TODO: can we give anything useful here?
impl serde::Serialize for Jwt {
	fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
	where
		S: serde::Serializer,
	{
		#[derive(serde::Serialize)]
		#[serde(rename_all = "camelCase")]
		pub struct Serde<'a> {
			mode: Mode,
			providers: &'a Vec<Provider>,
			location: &'a AuthorizationLocation,
		}
		Serde {
			mode: self.mode,
			providers: &self.providers,
			location: &self.location,
		}
		.serialize(serializer)
	}
}

impl serde::Serialize for Provider {
	fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
	where
		S: serde::Serializer,
	{
		#[derive(serde::Serialize)]
		pub struct Serde<'a> {
			issuer: &'a str,
			keys: Vec<&'a str>,
			trust_fingerprint: &'a str,
		}
		Serde {
			issuer: &self.issuer,
			keys: {
				let mut ids = self.keys.keys().map(|x| x.as_str()).collect::<Vec<_>>();
				ids.sort_unstable();
				ids
			},
			trust_fingerprint: &self.trust_fingerprint,
		}
		.serialize(serializer)
	}
}

impl Debug for Jwt {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		f.debug_struct("Jwt").finish()
	}
}

#[apply(schema_de!)]
#[serde(untagged)]
pub enum LocalJwtConfig {
	/// Validate JWTs against one or more trusted token issuers.
	#[serde(rename_all = "camelCase")]
	Multi {
		/// Controls whether requests must include a JWT and how validation failures are handled.
		#[serde(default)]
		mode: Mode,
		/// Where to read the JWT from in incoming requests.
		#[serde(default)]
		location: AuthorizationLocation,
		/// Trusted issuers and their signing keys.
		providers: Vec<ProviderConfig>,
	},
	/// Validate JWTs against a single trusted token issuer.
	#[serde(rename_all = "camelCase")]
	Single {
		/// Controls whether requests must include a JWT and how validation failures are handled.
		#[serde(default)]
		mode: Mode,
		/// Where to read the JWT from in incoming requests.
		#[serde(default)]
		location: AuthorizationLocation,
		/// Expected token issuer, matched against the JWT `iss` claim.
		issuer: String,
		/// Accepted token audiences, matched against the JWT `aud` claim when set.
		audiences: Option<Vec<String>>,
		/// JSON Web Key Set used to verify token signatures. Can be inline, from a file, or fetched remotely.
		jwks: serdes::FileInlineOrRemote,
		/// Claim requirements to enforce after the token signature is verified.
		#[serde(default)]
		jwt_validation_options: JWTValidationOptions,
	},
}

#[apply(schema_de!)]
pub struct ProviderConfig {
	/// Expected token issuer, matched against the JWT `iss` claim.
	pub issuer: String,
	/// Accepted token audiences, matched against the JWT `aud` claim when set.
	pub audiences: Option<Vec<String>>,
	/// JSON Web Key Set used to verify token signatures. Can be inline, from a file, or fetched remotely.
	pub jwks: serdes::FileInlineOrRemote,
	/// Claim requirements to enforce after the token signature is verified.
	#[serde(default)]
	pub jwt_validation_options: JWTValidationOptions,
}

#[apply(schema_enum!)]
#[derive(Default)]
pub enum Mode {
	/// Require a valid JWT from a configured issuer.
	Strict,
	/// Validate the JWT when present.
	/// This is the default option.
	/// Warning: this allows requests without a JWT.
	#[default]
	Optional,
	/// Decode valid JWTs for later policy use.
	/// Warning: this allows requests with missing or invalid JWTs.
	Permissive,
}

/// JWT validation options controlling which claims must be present in a token.
///
/// The `required_claims` set specifies which RFC 7519 registered claims must
/// exist in the token payload before validation proceeds. Only the following
/// values are recognized: `exp`, `nbf`, `aud`, `iss`, `sub`. Other registered
/// claims such as `iat` and `jti` are **not** enforced by the underlying
/// `jsonwebtoken` library and will be silently ignored.
///
/// This only enforces **presence**. Standard claims like `exp` and `nbf`
/// have their values validated independently (e.g., expiry is always checked
/// when the `exp` claim is present, regardless of this setting).
///
/// Defaults to `["exp"]`.
#[derive(Eq, PartialEq)]
#[apply(schema_de!)]
pub struct JWTValidationOptions {
	/// Claims that must be present in the token before validation.
	/// Only "exp", "nbf", "aud", "iss", "sub" are enforced; others
	/// (including "iat" and "jti") are ignored.
	/// Defaults to ["exp"]. Use an empty list to require no claims.
	#[serde(default = "default_required_claims")]
	pub required_claims: HashSet<String>,
}

fn default_required_claims() -> HashSet<String> {
	HashSet::from(["exp".to_owned()])
}

/// The only claim names the jsonwebtoken library actually enforces.
const SUPPORTED_REQUIRED_CLAIMS: &[&str] = &["exp", "nbf", "aud", "iss", "sub"];

/// Log a warning for each claim in `required_claims` that the library silently ignores.
fn warn_unsupported_claims(required_claims: &HashSet<String>) {
	for claim in required_claims {
		if !SUPPORTED_REQUIRED_CLAIMS.contains(&claim.as_str()) {
			tracing::warn!(
				claim = %claim,
				supported = ?SUPPORTED_REQUIRED_CLAIMS,
				"ignoring unrecognized required claim"
			);
		}
	}
}

impl Default for JWTValidationOptions {
	fn default() -> Self {
		Self {
			required_claims: default_required_claims(),
		}
	}
}

impl LocalJwtConfig {
	/// Whether the listener must reject a request without a valid JWT. Security-sensitive gateway
	/// surfaces use this to reject optional/permissive validators at configuration time.
	pub fn is_strict(&self) -> bool {
		match self {
			LocalJwtConfig::Multi { mode, .. } | LocalJwtConfig::Single { mode, .. } => {
				matches!(mode, Mode::Strict)
			},
		}
	}

	pub async fn try_into(
		self,
		resources: &crate::resource_manager::ResourceFetcher,
	) -> Result<Jwt, JwkError> {
		let (mode, authorization_location, providers_cfg) = match self {
			LocalJwtConfig::Multi {
				mode,
				location: authorization_location,
				providers,
			} => (mode, authorization_location, providers),
			LocalJwtConfig::Single {
				mode,
				location: authorization_location,
				issuer,
				audiences,
				jwks,
				jwt_validation_options,
			} => (
				mode,
				authorization_location,
				vec![ProviderConfig {
					issuer,
					audiences,
					jwks,
					jwt_validation_options,
				}],
			),
		};

		let mut providers = Vec::with_capacity(providers_cfg.len());
		for pc in providers_cfg {
			let jwks: JwkSet = pc
				.jwks
				.load::<JwkSet>(resources, crate::resource_manager::ResourceKind::Jwks)
				.await
				.map_err(JwkError::JwkLoadError)?;
			let provider = Provider::from_jwks(jwks, pc.issuer, pc.audiences, pc.jwt_validation_options)?;
			providers.push(provider);
		}
		Ok(Jwt {
			mode,
			providers,
			location: authorization_location,
		})
	}
}

impl Provider {
	pub fn from_jwks(
		jwks: JwkSet,
		issuer: String,
		audiences: Option<Vec<String>>,
		jwt_validation_options: JWTValidationOptions,
	) -> Result<Provider, JwkError> {
		warn_unsupported_claims(&jwt_validation_options.required_claims);

		// Public trust material only; do not serialize DecodingKey or bearer credentials.
		use sha2::Digest;
		let mut material: Vec<_> = jwks
			.keys
			.iter()
			.map(|k| serde_json::to_string(k).expect("JWK serializes"))
			.collect();
		material.sort_unstable();
		let mut trusted_audiences = audiences.clone();
		if let Some(a) = &mut trusted_audiences {
			a.sort_unstable();
		}
		let mut required: Vec<_> = jwt_validation_options.required_claims.iter().collect();
		required.sort_unstable();
		let trust_fingerprint = hex::encode(sha2::Sha256::digest(
			serde_json::to_vec(&(&issuer, material, trusted_audiences, required))
				.expect("trust material serializes"),
		));
		let mut keys = HashMap::new();
		let to_supported_alg = |key_algorithm: Option<KeyAlgorithm>| match key_algorithm {
			Some(key_alg) => jsonwebtoken::Algorithm::from_str(key_alg.to_string().as_str()).ok(),
			_ => None,
		};

		for jwk in jwks.keys {
			let kid = jwk.common.key_id.ok_or(JwkError::MissingKeyId)?;

			let decoding_key =
				match &jwk.algorithm {
					AlgorithmParameters::RSA(rsa) => DecodingKey::from_rsa_components(&rsa.n, &rsa.e)
						.map_err(|err| JwkError::DecodingError {
							key_id: kid.clone(),
							error: err,
						})?,
					AlgorithmParameters::EllipticCurve(ec) => DecodingKey::from_ec_components(&ec.x, &ec.y)
						.map_err(|err| JwkError::DecodingError {
						key_id: kid.clone(),
						error: err,
					})?,
					AlgorithmParameters::OctetKeyPair(okp) => match &okp.curve {
						EllipticCurve::Ed25519 => {
							DecodingKey::from_ed_components(&okp.x).map_err(|err| JwkError::DecodingError {
								key_id: kid.clone(),
								error: err,
							})?
						},
						other => {
							return Err(JwkError::UnsupportedCurve {
								key_id: kid,
								curve: other.clone(),
							});
						},
					},
					other => {
						return Err(JwkError::UnexpectedAlgorithm {
							key_id: kid,
							algorithm: other.to_owned(),
						});
					},
				};

			let supported_algorithms = match to_supported_alg(jwk.common.key_algorithm) {
				None => {
					// If they did not explicitly set the key algorithm, which is optional, then we can infer it
					// based on the algorithm properties.
					// Add each key algorithm in the correct family.
					match &jwk.algorithm {
						AlgorithmParameters::EllipticCurve(_) => {
							vec![Algorithm::ES256, Algorithm::ES384]
						},
						AlgorithmParameters::RSA(_) => {
							vec![
								Algorithm::RS256,
								Algorithm::RS384,
								Algorithm::RS512,
								Algorithm::PS256,
								Algorithm::PS384,
								Algorithm::PS512,
							]
						},
						AlgorithmParameters::OctetKeyPair(_) => {
							vec![Algorithm::EdDSA]
						},
						_ => unreachable!(),
					}
				},
				Some(explicit_alg) => {
					vec![explicit_alg]
				},
			};
			// The new() requires 1 algorithm, so just pass the first before we override it
			let mut validation = Validation::new(*supported_algorithms.first().unwrap());
			validation.algorithms = supported_algorithms;
			// Validate a supplied nbf using the same clock skew as exp. Presence
			// remains a separate choice in required_spec_claims.
			validation.validate_nbf = true;
			// only set audience if audiences were provided
			// otherwise, disable audience validation
			if let Some(audiences) = &audiences {
				validation.set_audience(audiences);
			} else {
				validation.validate_aud = false;
			}
			validation.set_issuer(std::slice::from_ref(&issuer));

			// Override required_spec_claims with the user-configured set.
			// validate_exp remains true, so exp is still validated if present.
			validation.required_spec_claims = jwt_validation_options.required_claims.clone();

			keys.insert(
				kid,
				Jwk {
					decoding: decoding_key,
					validation,
				},
			);
		}

		Ok(Provider {
			issuer,
			keys,
			trust_fingerprint,
		})
	}
}

impl Jwt {
	pub(crate) fn is_strict(&self) -> bool {
		matches!(self.mode, Mode::Strict)
	}
	pub fn from_providers(
		providers: Vec<Provider>,
		mode: Mode,
		authorization_location: AuthorizationLocation,
	) -> Jwt {
		Jwt {
			mode,
			providers,
			location: authorization_location,
		}
	}
}

#[derive(Clone)]
struct Jwk {
	decoding: DecodingKey,
	validation: Validation,
}

#[derive(Clone, Debug, Default)]
pub struct Claims {
	pub inner: Map<String, Value>,
	pub jwt: SecretString,
}

#[cfg(feature = "schema")]
impl schemars::JsonSchema for Claims {
	fn schema_name() -> std::borrow::Cow<'static, str> {
		"JwtClaims".into()
	}

	fn json_schema(_gen: &mut schemars::SchemaGenerator) -> schemars::Schema {
		schemars::json_schema!({
			"type": "object",
			"properties": {
				"rawToken": {
					"type": "string",
					"description": "The raw bearer token. Redacted by default; use `jwt.rawToken.unredacted()` to access the actual value."
				}
			},
			"additionalProperties": true
		})
	}
}

impl DynamicType for Claims {
	fn materialize(&self) -> cel::Value<'_> {
		self.inner.materialize()
	}

	fn field(&self, field: &str) -> Option<cel::Value<'_>> {
		match field {
			"rawToken" => Some(crate::cel::secret_string_to_value(&self.jwt)),
			_ => self.inner.field(field),
		}
	}
}

impl Serialize for Claims {
	fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
	where
		S: Serializer,
	{
		self.inner.serialize(serializer)
	}
}

impl<'de> Deserialize<'de> for Claims {
	fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
	where
		D: serde::Deserializer<'de>,
	{
		let inner = Map::deserialize(deserializer)?;
		Ok(Claims {
			inner,
			jwt: SecretString::new("".into()),
		})
	}
}

impl Jwt {
	pub fn expressions(&self) -> impl Iterator<Item = &crate::cel::Expression> {
		self.location.expression().into_iter()
	}

	pub async fn apply(
		&self,
		log: Option<&mut RequestLog>,
		req: &mut Request,
	) -> Result<(), TokenError> {
		let Some(token) = self.location.extract(req) else {
			// In strict mode, we require a token
			if self.mode == Mode::Strict {
				dtrace::pol_result!(
					dtrace::Error,
					Apply,
					"rejected request because JWT is required but missing"
				);
				crate::security_events::gate(
					crate::security::request_id(req.extensions_mut()),
					"jwt.missing",
					"Authentication",
				);
				return Err(TokenError::Missing);
			}
			// Otherwise with no, don't attempt to authenticate.
			dtrace::pol_result!(
				dtrace::Info,
				Skip,
				"request has no bearer token and JWT mode is not strict"
			);
			return Ok(());
		};
		let claims = match self.validate_claims(&token) {
			Ok(claims) => claims,
			Err(e) if self.mode == Mode::Permissive => {
				dtrace::pol_result!(
					dtrace::Warn,
					Skip,
					"token verification failed ({e}), continue due to permissive mode"
				);
				return Ok(());
			},
			Err(e) => {
				dtrace::pol_result!(
					dtrace::Severity::Error,
					Apply,
					"rejected request because JWT validation failed: {e}"
				);
				crate::security_events::gate(
					crate::security::request_id(req.extensions_mut()),
					"jwt.invalid",
					"Authentication",
				);
				return Err(e);
			},
		};

		if let Some(serde_json::Value::String(sub)) = claims.inner.get("sub")
			&& let Some(log) = log
		{
			log.jwt_sub = Some(sub.to_string());
		};
		// Remove the token.
		self
			.location
			.remove(req)
			.map_err(|e| TokenError::CredentialRemoval(e.to_string()))?;
		// Insert the claims into extensions so we can reference it later
		dtrace::pol_result!(
			dtrace::Severity::Info,
			Apply,
			"authenticated request with JWT claims {}",
			serde_json::to_string(&claims).unwrap_or_else(|_| "invalid claims".to_string())
		);
		req.extensions_mut().insert(claims);
		Ok(())
	}

	pub fn validate_claims(&self, token: &str) -> Result<Claims, TokenError> {
		let header = decode_header(token).map_err(|error| {
			debug!(?error, "Received token with invalid header.");

			TokenError::InvalidHeader(error)
		})?;
		let kid = header.kid.as_ref().ok_or_else(|| {
			debug!(?header, "Header is missing the `kid` attribute.");

			TokenError::MissingKeyId
		})?;

		// Unverified iss is ONLY a selector for statically configured providers.
		// Authentication still requires decode below: signature, algorithm, issuer, audience, exp.
		let hint = jsonwebtoken::dangerous::insecure_decode::<Map<String, Value>>(token)
			.map_err(TokenError::Invalid)?;
		let issuer = hint
			.claims
			.get("iss")
			.and_then(Value::as_str)
			.ok_or_else(|| TokenError::Invalid(jsonwebtoken::errors::ErrorKind::InvalidIssuer.into()))?;
		let mut candidates = self
			.providers
			.iter()
			.filter(|provider| provider.issuer == issuer)
			.peekable();
		if candidates.peek().is_none() {
			return Err(TokenError::Invalid(
				jsonwebtoken::errors::ErrorKind::InvalidIssuer.into(),
			));
		}
		// Duplicate configurations for one issuer must not make selection order-dependent.
		let mut last_error = None;
		let mut known_key = false;
		for key in candidates.filter_map(|provider| provider.keys.get(kid)) {
			known_key = true;
			match decode::<Map<String, Value>>(token, &key.decoding, &key.validation) {
				Ok(decoded) => {
					return Ok(Claims {
						inner: decoded.claims,
						jwt: SecretString::new(token.into()),
					});
				},
				Err(error) => last_error = Some(error),
			}
		}
		if !known_key {
			return Err(TokenError::UnknownKeyId(kid.to_owned()));
		}
		return Err(TokenError::Invalid(
			last_error.expect("at least one key was checked"),
		));
	}
}

#[cfg(test)]
mod not_before_tests {
	use super::{Algorithm, JWTValidationOptions, Provider};
	use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
	use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
	use jsonwebtoken::{
		EncodingKey, Header, decode, encode, errors::ErrorKind, get_current_timestamp,
	};
	use serde_json::{Value, json};

	// Exercise the validation object built for an actual JWK with a fresh test-only key.
	fn check(offset: Option<i64>, required: bool) -> Result<(), ErrorKind> {
		let der = Ed25519KeyPair::generate_pkcs8(&aws_lc_rs::rand::SystemRandom::new()).unwrap();
		let pair = Ed25519KeyPair::from_pkcs8(der.as_ref()).unwrap();
		let jwks = serde_json::from_value(json!({"keys":[{
			"kty":"OKP","crv":"Ed25519","alg":"EdDSA","kid":"unit",
			"x":URL_SAFE_NO_PAD.encode(pair.public_key().as_ref())
		}]}))
		.unwrap();
		let mut options = JWTValidationOptions::default();
		if required {
			options.required_claims.insert("nbf".to_owned());
		}
		let provider = Provider::from_jwks(jwks, "unit".into(), None, options).unwrap();
		let key = &provider.keys["unit"];
		assert_eq!(key.validation.leeway, 60);
		let mut header = Header::new(Algorithm::EdDSA);
		header.kid = Some("unit".into());
		let now = get_current_timestamp() as i64;
		let mut claims = json!({"iss":"unit","exp":now+3600});
		if let Some(delta) = offset {
			claims["nbf"] = json!(now + delta);
		}
		let token = encode(&header, &claims, &EncodingKey::from_ed_der(der.as_ref())).unwrap();
		decode::<Value>(&token, &key.decoding, &key.validation)
			.map(|_| ())
			.map_err(|e| e.kind().clone())
	}

	#[test]
	fn past_is_valid() {
		assert_eq!(check(Some(-300), false), Ok(()));
	}
	#[test]
	fn leeway_is_inclusive() {
		assert_eq!(check(Some(60), false), Ok(()));
	}
	#[test]
	fn future_beyond_leeway_is_rejected_even_when_optional() {
		assert_eq!(check(Some(300), false), Err(ErrorKind::ImmatureSignature));
	}
	#[test]
	fn absent_is_valid_by_default() {
		assert_eq!(check(None, false), Ok(()));
	}
	#[test]
	fn absent_is_rejected_if_required() {
		assert_eq!(
			check(None, true),
			Err(ErrorKind::MissingRequiredClaim("nbf".into()))
		);
	}
}
