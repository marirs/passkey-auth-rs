//! Trust anchors.

use x509_cert::Certificate;

use crate::chain::parse_cert;
use crate::error::Result;

/// The GlobalSign Root CA - R3 certificate, DER. FIDO documents it as the
/// root of the MDS3 signing chain.
///
/// SHA-256: `cbb522d7b7f127ad6a0113865bdf1cd4102e7d0759af635a7cf4720dc963c53b`
/// (valid until 2029-03-18).
pub const FIDO_ROOT_DER: &[u8] = include_bytes!("../roots/globalsign-root-r3.der");

/// SHA-256 of [`FIDO_ROOT_DER`].
pub const FIDO_ROOT_SHA256: [u8; 32] = [
    0xcb, 0xb5, 0x22, 0xd7, 0xb7, 0xf1, 0x27, 0xad, 0x6a, 0x01, 0x13, 0x86, 0x5b, 0xdf, 0x1c, 0xd4,
    0x10, 0x2e, 0x7d, 0x07, 0x59, 0xaf, 0x63, 0x5a, 0x7c, 0xf4, 0x72, 0x0d, 0xc9, 0x63, 0xc5, 0x3b,
];

/// The certificates a chain must end in.
#[derive(Clone, Debug)]
pub struct TrustAnchor {
    pub(crate) certs: Vec<Certificate>,
}

impl TrustAnchor {
    /// The pinned FIDO root, GlobalSign Root CA - R3.
    #[must_use]
    pub fn fido_root() -> Self {
        // The bytes are a compile-time constant checked by a unit test.
        Self {
            certs: vec![parse_cert(FIDO_ROOT_DER).expect("pinned root parses")],
        }
    }

    /// Anchors from DER certificates, for a private test CA or a replaced root.
    pub fn from_der<T: AsRef<[u8]>>(certs: &[T]) -> Result<Self> {
        Ok(Self {
            certs: certs
                .iter()
                .map(|c| parse_cert(c.as_ref()))
                .collect::<Result<_>>()?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    #[test]
    fn pinned_root_matches_documented_digest() {
        assert_eq!(Sha256::digest(FIDO_ROOT_DER).as_slice(), FIDO_ROOT_SHA256);
        let a = TrustAnchor::fido_root();
        assert_eq!(a.certs.len(), 1);
    }
}
