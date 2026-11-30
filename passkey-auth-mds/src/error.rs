//! Error type.

/// Why a BLOB, certificate chain or entry was refused.
///
/// The enum is `#[non_exhaustive]`; match with a wildcard arm.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The input is larger than the configured limit.
    #[error("input is larger than the {limit} byte limit")]
    TooLarge {
        /// The limit that was exceeded, in bytes.
        limit: usize,
    },
    /// The JWS compact serialisation is malformed.
    #[error("malformed JWS: {0}")]
    Jws(&'static str),
    /// The JWS `alg` is not ES256 or RS256.
    #[error("unsupported JWS algorithm")]
    UnsupportedJwsAlgorithm,
    /// The JWS signature does not verify under the leaf certificate key.
    #[error("JWS signature does not verify")]
    BadSignature,
    /// A certificate is malformed or uses a key or signature this crate does not verify.
    #[error("certificate: {0}")]
    Certificate(&'static str),
    /// The chain does not end in a trust anchor.
    #[error("certificate chain does not reach a trust anchor")]
    UntrustedChain,
    /// A certificate in the chain is outside its validity period at `now`.
    #[error("certificate is not valid at the given time")]
    CertificateNotValid,
    /// A certificate in the chain is not signed by the next one.
    #[error("certificate signature does not verify")]
    BadCertificateSignature,
    /// A certificate in the chain was revoked by a supplied CRL.
    #[error("certificate is revoked")]
    CertificateRevoked,
    /// A CRL is required or supplied but unusable.
    #[error("CRL: {0}")]
    Crl(&'static str),
    /// The BLOB payload is not valid MDS3 JSON.
    #[error("malformed BLOB payload: {0}")]
    Payload(String),
    /// `nextUpdate` is in the past.
    #[error("BLOB is past its nextUpdate date")]
    BlobExpired,
    /// The BLOB serial number is lower than the previous one.
    #[error("BLOB serial {got} is lower than the previous serial {previous}")]
    SerialRollback {
        /// The serial of the BLOB in hand.
        got: u64,
        /// The serial that was already accepted.
        previous: u64,
    },
    /// The entry has no `metadataStatement`, so it has no attestation roots.
    #[error("entry has no attestation root certificates")]
    NoAttestationRoots,
    /// The clock value is before 1970.
    #[error("time is before the Unix epoch")]
    Time,
    /// The download failed (feature `fetch`).
    #[cfg(feature = "fetch")]
    #[error("fetch: {0}")]
    Fetch(String),
}

/// Result alias.
pub type Result<T> = core::result::Result<T, Error>;
