//! Keep the guard adapter private. The security domain owns the recognizers.
pub(super) use security_pii_patterns::{CA_SIN, CC, EMAIL, PHONE, Recognizer, SSN, Structured};

#[cfg(test)]
mod tests;
