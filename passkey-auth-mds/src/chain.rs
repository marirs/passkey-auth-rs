//! X.509 chain verification up to a pinned trust anchor.
//!
//! Checked: every certificate's validity at `now`; each certificate's
//! signature by the next one and the last by an anchor; issuer and subject
//! names matching (byte-equal DER); CA basicConstraints, `pathLenConstraint`
//! and keyCertSign on every issuer; no unrecognised critical extension; a
//! minimum RSA modulus of 2048 bits. Not checked: name constraints, policy
//! mapping, extended key usage, revocation (see the `crl` feature).

use const_oid::ObjectIdentifier;
use const_oid::db::rfc5280::{
    ID_CE_AUTHORITY_KEY_IDENTIFIER, ID_CE_BASIC_CONSTRAINTS, ID_CE_CERTIFICATE_POLICIES,
    ID_CE_CRL_DISTRIBUTION_POINTS, ID_CE_EXT_KEY_USAGE, ID_CE_KEY_USAGE, ID_CE_SUBJECT_ALT_NAME,
    ID_CE_SUBJECT_KEY_IDENTIFIER, ID_PE_AUTHORITY_INFO_ACCESS,
};
use const_oid::db::rfc5912::{
    ECDSA_WITH_SHA_256, ECDSA_WITH_SHA_384, ID_EC_PUBLIC_KEY, RSA_ENCRYPTION, SECP_256_R_1,
    SECP_384_R_1, SHA_256_WITH_RSA_ENCRYPTION, SHA_384_WITH_RSA_ENCRYPTION,
    SHA_512_WITH_RSA_ENCRYPTION,
};
use rsa::pkcs8::DecodePublicKey;
use rsa::signature::Verifier;
use rsa::traits::PublicKeyParts;
use x509_cert::Certificate;
use x509_cert::der::{Decode, Encode};
use x509_cert::ext::pkix::{BasicConstraints, KeyUsage, KeyUsages};
use x509_cert::spki::SubjectPublicKeyInfoOwned;

use crate::error::{Error, Result};

/// Longest chain accepted, anchor excluded.
pub(crate) const MAX_CHAIN: usize = 8;
/// Largest single certificate accepted.
pub(crate) const MAX_CERT: usize = 16 * 1024;

const RSA_MIN_BITS: usize = 2048;
const RSA_MAX_BITS: usize = 8192;

/// Parses one DER certificate, refusing trailing bytes and oversize input.
pub(crate) fn parse_cert(der: &[u8]) -> Result<Certificate> {
    if der.len() > MAX_CERT {
        return Err(Error::Certificate("certificate too large"));
    }
    Certificate::from_der(der).map_err(|_| Error::Certificate("malformed DER"))
}

/// A public key this crate can verify with.
enum Key {
    P256(p256::ecdsa::VerifyingKey),
    P384(p384::ecdsa::VerifyingKey),
    Rsa(rsa::PublicKey),
}

impl Key {
    fn from_spki(spki: &SubjectPublicKeyInfoOwned) -> Result<Self> {
        const BAD: Error = Error::Certificate("unsupported or malformed public key");
        let point = spki.subject_public_key.as_bytes().ok_or(BAD)?;
        match spki.algorithm.oid {
            ID_EC_PUBLIC_KEY => {
                let curve: ObjectIdentifier = spki
                    .algorithm
                    .parameters
                    .as_ref()
                    .and_then(|p| p.decode_as().ok())
                    .ok_or(BAD)?;
                match curve {
                    SECP_256_R_1 => p256::ecdsa::VerifyingKey::from_sec1_bytes(point)
                        .map(Key::P256)
                        .map_err(|_| BAD),
                    SECP_384_R_1 => p384::ecdsa::VerifyingKey::from_sec1_bytes(point)
                        .map(Key::P384)
                        .map_err(|_| BAD),
                    _ => Err(BAD),
                }
            }
            RSA_ENCRYPTION => {
                let der = spki.to_der().map_err(|_| BAD)?;
                let key = rsa::PublicKey::from_public_key_der(&der).map_err(|_| BAD)?;
                let bits = key.n().bit_width() as usize;
                if !(RSA_MIN_BITS..=RSA_MAX_BITS).contains(&bits) {
                    return Err(Error::Certificate("RSA modulus outside 2048..=8192 bits"));
                }
                Ok(Key::Rsa(key))
            }
            _ => Err(BAD),
        }
    }
}

/// Verifies `msg` against `sig` under an X.509 signature algorithm OID.
fn verify_with(key: &Key, alg: ObjectIdentifier, msg: &[u8], sig: &[u8]) -> Result<()> {
    let ok = match (key, alg) {
        (Key::P256(vk), ECDSA_WITH_SHA_256) => {
            p256::ecdsa::Signature::from_der(sig).is_ok_and(|s| vk.verify(msg, &s).is_ok())
        }
        (Key::P384(vk), ECDSA_WITH_SHA_384) => {
            p384::ecdsa::Signature::from_der(sig).is_ok_and(|s| vk.verify(msg, &s).is_ok())
        }
        (Key::Rsa(k), SHA_256_WITH_RSA_ENCRYPTION) => rsa_ok::<sha2::Sha256>(k, msg, sig),
        (Key::Rsa(k), SHA_384_WITH_RSA_ENCRYPTION) => rsa_ok::<sha2::Sha384>(k, msg, sig),
        (Key::Rsa(k), SHA_512_WITH_RSA_ENCRYPTION) => rsa_ok::<sha2::Sha512>(k, msg, sig),
        _ => {
            return Err(Error::Certificate(
                "unsupported signature algorithm for this key",
            ));
        }
    };
    if ok {
        Ok(())
    } else {
        Err(Error::BadCertificateSignature)
    }
}

fn rsa_ok<D>(key: &rsa::PublicKey, msg: &[u8], sig: &[u8]) -> bool
where
    D: sha2::Digest + sha2::digest::const_oid::AssociatedOid,
{
    let vk = rsa::pkcs1v15::VerifyingKey::<D>::new(key.clone());
    rsa::pkcs1v15::Signature::try_from(sig).is_ok_and(|s| vk.verify(msg, &s).is_ok())
}

/// Verifies `msg`/`sig` with the key of `issuer` under signature algorithm `alg`.
pub(crate) fn verify_by_cert(
    issuer: &Certificate,
    alg: ObjectIdentifier,
    msg: &[u8],
    sig: &[u8],
) -> Result<()> {
    let key = Key::from_spki(issuer.tbs_certificate().subject_public_key_info())?;
    verify_with(&key, alg, msg, sig)
}

/// Verifies that `subject` carries a valid signature by `issuer`'s key.
fn verify_cert_sig(subject: &Certificate, issuer: &Certificate) -> Result<()> {
    if subject.signature_algorithm().oid != subject.tbs_certificate().signature().oid {
        return Err(Error::Certificate("signature algorithm fields disagree"));
    }
    let tbs = subject
        .tbs_certificate()
        .to_der()
        .map_err(|_| Error::Certificate("cannot re-encode TBSCertificate"))?;
    let sig = subject
        .signature()
        .as_bytes()
        .ok_or(Error::Certificate("signature has unused bits"))?;
    if issuer.tbs_certificate().subject().to_der().ok()
        != subject.tbs_certificate().issuer().to_der().ok()
    {
        return Err(Error::BadCertificateSignature);
    }
    verify_by_cert(issuer, subject.signature_algorithm().oid, &tbs, sig)
}

fn check_validity(c: &Certificate, now: u64) -> Result<()> {
    let v = &c.tbs_certificate().validity();
    let (nb, na) = (
        v.not_before.to_unix_duration().as_secs(),
        v.not_after.to_unix_duration().as_secs(),
    );
    if nb <= now && now <= na {
        Ok(())
    } else {
        Err(Error::CertificateNotValid)
    }
}

/// Extensions this verifier understands; any other critical one is refused.
fn known_extension(oid: &ObjectIdentifier) -> bool {
    [
        ID_CE_BASIC_CONSTRAINTS,
        ID_CE_KEY_USAGE,
        ID_CE_EXT_KEY_USAGE,
        ID_CE_SUBJECT_KEY_IDENTIFIER,
        ID_CE_AUTHORITY_KEY_IDENTIFIER,
        ID_CE_CERTIFICATE_POLICIES,
        ID_CE_SUBJECT_ALT_NAME,
        ID_CE_CRL_DISTRIBUTION_POINTS,
        ID_PE_AUTHORITY_INFO_ACCESS,
    ]
    .contains(oid)
}

fn check_extensions(c: &Certificate) -> Result<()> {
    for e in c.tbs_certificate().extensions().into_iter().flatten() {
        if e.critical && !known_extension(&e.extn_id) {
            return Err(Error::Certificate("unrecognised critical extension"));
        }
    }
    Ok(())
}

/// `Ok(Some(pathLen))` for a CA with that constraint, `Ok(None)` for a CA
/// without one, an error when the certificate may not issue certificates.
fn check_ca(c: &Certificate) -> Result<Option<u8>> {
    let mut bc = None;
    for e in c.tbs_certificate().extensions().into_iter().flatten() {
        if e.extn_id == ID_CE_BASIC_CONSTRAINTS {
            bc = BasicConstraints::from_der(e.extn_value.as_bytes()).ok();
        } else if e.extn_id == ID_CE_KEY_USAGE {
            let ku = KeyUsage::from_der(e.extn_value.as_bytes())
                .map_err(|_| Error::Certificate("malformed keyUsage"))?;
            if !ku.0.contains(KeyUsages::KeyCertSign) {
                return Err(Error::Certificate("issuer lacks keyCertSign"));
            }
        }
    }
    match bc {
        Some(b) if b.ca => Ok(b.path_len_constraint),
        _ => Err(Error::Certificate("issuer is not a CA")),
    }
}

/// What a verified chain consists of, for revocation checks.
#[cfg_attr(not(feature = "crl"), allow(dead_code))]
pub(crate) struct Verified<'a> {
    /// Chain members that were validated, leaf first.
    pub certs: &'a [Certificate],
    /// The issuer of the last member: an anchor or the next chain member.
    pub anchor: &'a Certificate,
}

/// Verifies `chain` (leaf first) up to one of `anchors` at unix time `now`.
///
/// `anchors_are_ca`: require the anchor to be a CA (always for the BLOB
/// root; entry roots in the wild are not always well formed).
pub(crate) fn verify_chain<'a>(
    chain: &'a [Certificate],
    anchors: &'a [Certificate],
    now: u64,
    anchors_are_ca: bool,
) -> Result<Verified<'a>> {
    if chain.is_empty() || chain.len() > MAX_CHAIN {
        return Err(Error::Certificate("chain length out of range"));
    }
    let der = |c: &Certificate| c.to_der().ok();
    // A chain member that is itself an anchor ends the walk there.
    let pinned = chain
        .iter()
        .enumerate()
        .find_map(|(i, c)| anchors.iter().find(|a| der(a) == der(c)).map(|a| (i, a)));
    let (end, anchor) = match pinned {
        Some((i, a)) if i > 0 => (i, a),
        Some((_, a)) => {
            check_validity(a, now)?;
            return Ok(Verified {
                certs: &chain[..0],
                anchor: a,
            });
        }
        None => {
            let last = &chain[chain.len() - 1];
            let a = anchors
                .iter()
                .find(|a| verify_cert_sig(last, a).is_ok())
                .ok_or(Error::UntrustedChain)?;
            (chain.len(), a)
        }
    };
    let certs = &chain[..end];
    for c in certs {
        check_validity(c, now)?;
        check_extensions(c)?;
    }
    check_validity(anchor, now)?;
    // Each certificate by the next, the last by the anchor.
    for (i, c) in certs.iter().enumerate() {
        let issuer = certs.get(i + 1).unwrap_or(anchor);
        verify_cert_sig(c, issuer).map_err(|e| match e {
            Error::BadCertificateSignature if i + 1 == certs.len() => Error::UntrustedChain,
            e => e,
        })?;
    }
    // Issuers: intermediates, then the anchor.
    for (i, c) in certs.iter().enumerate().skip(1) {
        let below = i - 1; // intermediates between this CA and the leaf
        if check_ca(c)?.is_some_and(|max| below > usize::from(max)) {
            return Err(Error::Certificate("pathLenConstraint exceeded"));
        }
    }
    if anchors_are_ca {
        let below = certs.len().saturating_sub(1);
        if check_ca(anchor)?.is_some_and(|max| below > usize::from(max)) {
            return Err(Error::Certificate("pathLenConstraint exceeded"));
        }
    }
    Ok(Verified { certs, anchor })
}

/// Verifies a JWS signature over `msg` with the key in `leaf`.
pub(crate) fn verify_jws_sig(
    leaf: &Certificate,
    alg: crate::jws::JwsAlg,
    msg: &[u8],
    sig: &[u8],
) -> Result<()> {
    use crate::jws::JwsAlg;
    let key = Key::from_spki(leaf.tbs_certificate().subject_public_key_info())?;
    let ok = match (key, alg) {
        // JWS ES256 carries r || s, 64 bytes (RFC 7518 3.4).
        (Key::P256(vk), JwsAlg::Es256) => {
            p256::ecdsa::Signature::from_slice(sig).is_ok_and(|s| vk.verify(msg, &s).is_ok())
        }
        (Key::Rsa(k), JwsAlg::Rs256) => rsa_ok::<sha2::Sha256>(&k, msg, sig),
        _ => false,
    };
    if ok { Ok(()) } else { Err(Error::BadSignature) }
}
