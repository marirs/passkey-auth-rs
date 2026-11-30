//! Checking an attestation certificate chain against an entry.

use std::time::SystemTime;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;

use crate::chain::{parse_cert, verify_chain};
use crate::error::{Error, Result};
use crate::metadata::Entry;
use crate::types::unix_secs;

impl Entry {
    /// Verifies that `chain` (DER, leaf first, as in the `x5c` of an
    /// attestation statement) ends in one of this entry's
    /// `attestationRootCertificates` at time `now`.
    ///
    /// The chain checks are those of the BLOB chain except that the root is
    /// not required to carry CA basicConstraints, which many authenticator
    /// roots lack. A root that does not parse is skipped. Roots or
    /// attestation certificates signed with SHA-1, or with RSA keys below
    /// 2048 bits, are refused. This does not check the AAGUID extension, the
    /// attestation statement signature or revocation.
    pub fn check_attestation_chain<T: AsRef<[u8]>>(
        &self,
        chain: &[T],
        now: SystemTime,
    ) -> Result<()> {
        let roots = self
            .metadata_statement
            .as_ref()
            .map(|m| m.attestation_root_certificates.as_slice())
            .unwrap_or_default();
        let anchors: Vec<_> = roots
            .iter()
            .filter_map(|r| STANDARD.decode(r).ok().and_then(|d| parse_cert(&d).ok()))
            .collect();
        if anchors.is_empty() {
            return Err(Error::NoAttestationRoots);
        }
        let certs = chain
            .iter()
            .map(|c| parse_cert(c.as_ref()))
            .collect::<Result<Vec<_>>>()?;
        verify_chain(&certs, &anchors, unix_secs(now)?, false).map(|_| ())
    }
}
