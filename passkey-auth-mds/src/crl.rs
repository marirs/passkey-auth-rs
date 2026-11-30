//! Revocation checks against caller-supplied CRLs (feature `crl`).

use x509_cert::Certificate;
use x509_cert::crl::CertificateList;
use x509_cert::der::{Decode, Encode};

use crate::chain::{Verified, verify_by_cert};
use crate::error::{Error, Result};

const MAX_CRL: usize = 8 * 1024 * 1024;

/// Checks every validated chain member against the CRLs of its issuer.
///
/// A CRL counts when its issuer name equals the issuer certificate's subject,
/// its signature verifies under that certificate and `now` lies in
/// `thisUpdate..=nextUpdate`. With `require`, each member needs such a CRL.
/// The pinned anchor itself is not checked.
pub(crate) fn check(v: &Verified<'_>, crls: &[Vec<u8>], require: bool, now: u64) -> Result<()> {
    let parsed = crls
        .iter()
        .map(|d| {
            if d.len() > MAX_CRL {
                return Err(Error::Crl("CRL too large"));
            }
            CertificateList::from_der(d).map_err(|_| Error::Crl("malformed CRL"))
        })
        .collect::<Result<Vec<_>>>()?;
    for (i, cert) in v.certs.iter().enumerate() {
        let issuer: &Certificate = v.certs.get(i + 1).unwrap_or(v.anchor);
        let mut covered = false;
        for crl in &parsed {
            let t = &crl.tbs_cert_list;
            if t.issuer.to_der().ok() != issuer.tbs_certificate().subject().to_der().ok() {
                continue;
            }
            let tbs = t.to_der().map_err(|_| Error::Crl("cannot re-encode CRL"))?;
            let sig = crl
                .signature
                .as_bytes()
                .ok_or(Error::Crl("signature has unused bits"))?;
            verify_by_cert(issuer, crl.signature_algorithm.oid, &tbs, sig)
                .map_err(|_| Error::Crl("CRL signature does not verify"))?;
            let this = t.this_update.to_unix_duration().as_secs();
            let next = t
                .next_update
                .ok_or(Error::Crl("CRL has no nextUpdate"))?
                .to_unix_duration()
                .as_secs();
            if !(this <= now && now <= next) {
                return Err(Error::Crl("CRL is not current"));
            }
            covered = true;
            if t.revoked_certificates
                .iter()
                .flatten()
                .any(|r| &r.serial_number == cert.tbs_certificate().serial_number())
            {
                return Err(Error::CertificateRevoked);
            }
        }
        if require && !covered {
            return Err(Error::Crl("no current CRL for the issuer"));
        }
    }
    Ok(())
}
