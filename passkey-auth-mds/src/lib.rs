//! FIDO Metadata Service (MDS3) support in pure Rust.
//!
//! The crate verifies the MDS3 BLOB (a JWS compact token) and answers
//! questions about authenticator models: which AAGUID is which device, what
//! certification it holds and whether it is revoked or compromised. There is
//! no OpenSSL; signatures use RustCrypto (`p256`, `p384`, `rsa`, `sha2`) and
//! certificates are parsed with `x509-cert`. The core does no I/O: it takes
//! bytes and a clock value. The `fetch` feature adds an HTTPS download.
//!
//! ```no_run
//! use std::time::SystemTime;
//! use passkey_auth_mds::{MdsBlob, TrustAnchor, Policy, Aaguid, is_acceptable};
//!
//! # fn run(blob: &[u8], aaguid: [u8; 16]) -> Result<(), Box<dyn std::error::Error>> {
//! let meta = MdsBlob::verify(blob, &TrustAnchor::fido_root(), SystemTime::now())?;
//! if let Some(entry) = meta.get(&Aaguid(aaguid)) {
//!     is_acceptable(entry, &Policy::default())?;
//! }
//! # Ok(()) }
//! ```
//!
//! See the README for what is and is not verified.

#![forbid(unsafe_code)]
#![cfg_attr(docsrs, feature(doc_cfg))]

mod anchor;
mod attestation;
mod blob;
mod chain;
#[cfg(feature = "crl")]
mod crl;
mod error;
#[cfg(feature = "fetch")]
mod fetch;
mod jws;
mod metadata;
mod policy;
mod types;

pub use anchor::{FIDO_ROOT_DER, FIDO_ROOT_SHA256, TrustAnchor};
#[cfg(fuzzing)]
pub use blob::fuzz_api;
pub use blob::{DEFAULT_MAX_BLOB_BYTES, MdsBlob, VerifyOptions};
pub use error::{Error, Result};
#[cfg(feature = "fetch")]
#[cfg_attr(docsrs, doc(cfg(feature = "fetch")))]
pub use fetch::{MDS3_URL, fetch_blob};
pub use metadata::{
    CertLevel, Entry, Metadata, MetadataStatement, Status, StatusReport, VerificationMethod,
};
pub use policy::{Policy, Rejection, is_acceptable};
pub use types::{Aaguid, Date, ParseError};
