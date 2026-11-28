//! Minimal X.509 inspection for attestation certificates.
//!
//! The `packed` and `fido-u2f` attestation formats need three things from
//! the leaf certificate in `x5c`:
//!
//! 1. **The subject public key**, to verify the attestation `sig`. P-256
//!    ECDSA keys and 2048-4096 bit RSA keys (`rsaEncryption`) are read;
//!    with the `es384`, `es512` and `ed448` features also P-384 and P-521
//!    ECDSA keys and Ed448 keys, and with `rs384`, `rs512` or `rsa-pss`
//!    RSA keys up to 8192 bits. The statement's `alg` picks the verifier
//!    ([`CertKey::verifier`]).
//! 2. **The FIDO AAGUID extension** (OID `1.3.6.1.4.1.45724.1.1.4`) when
//!    present. WebAuthn-3 §8.2 requires it to match `authData`'s AAGUID.
//! 3. **The `packed` certificate requirements** of WebAuthn-3 §8.2.1:
//!    version 3; a subject with C, O, CN and OU set to
//!    "Authenticator Attestation"; a Basic Constraints extension with CA
//!    false; and a
//!    non-critical AAGUID extension.
//!
//! This module does not validate the chain against a root store (no FIDO
//! MDS) and does not check expiry: attestation certificates have long
//! validity and rotate per authenticator batch.

use const_oid::ObjectIdentifier;
use const_oid::db::rfc5280::ID_CE_BASIC_CONSTRAINTS;
#[cfg(feature = "es384")]
use const_oid::db::rfc5912::SECP_384_R_1;
#[cfg(feature = "es512")]
use const_oid::db::rfc5912::SECP_521_R_1;
use const_oid::db::rfc5912::{ID_EC_PUBLIC_KEY, RSA_ENCRYPTION, SECP_256_R_1};
#[cfg(feature = "ed448")]
use const_oid::db::rfc8410::ID_ED_448;
use x509_cert::Certificate;
use x509_cert::certificate::Version;
use x509_cert::der::Decode;
use x509_cert::ext::pkix::BasicConstraints;

use crate::cose::{self, CoseKey};
use crate::error::{Error, Result};

/// FIDO Alliance AAGUID extension OID. The extension value is an OCTET
/// STRING wrapping another OCTET STRING of 16 bytes.
const OID_FIDO_AAGUID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.45724.1.1.4");

/// The OU WebAuthn-3 §8.2.1 requires in a `packed` attestation certificate.
const PACKED_SUBJECT_OU: &str = "Authenticator Attestation";

/// Largest RSA modulus an attestation certificate may carry. RS256 keeps
/// its 4096-bit bound in [`CertKey::verifier`].
#[cfg(not(any(feature = "rs384", feature = "rs512", feature = "rsa-pss")))]
const CERT_RSA_MODULUS_BITS: std::ops::RangeInclusive<usize> = cose::RSA_MODULUS_BITS;
#[cfg(any(feature = "rs384", feature = "rs512", feature = "rsa-pss"))]
const CERT_RSA_MODULUS_BITS: std::ops::RangeInclusive<usize> = cose::RSA_MODULUS_BITS_EXTENDED;

/// Subject public key of an attestation certificate.
#[derive(Debug)]
pub(crate) enum CertKey {
    P256(p256::ecdsa::VerifyingKey),
    Rsa(Box<rsa::PublicKey>),
    #[cfg(feature = "es384")]
    P384(p384::ecdsa::VerifyingKey),
    #[cfg(feature = "es512")]
    P521(Box<p521::ecdsa::VerifyingKey>),
    #[cfg(feature = "ed448")]
    Ed448(Box<ed448_goldilocks::VerifyingKey>),
}

impl CertKey {
    /// The verifier for attestation statement algorithm `alg`, or `None`
    /// when `alg` does not belong to this key type, so a key is never
    /// used with an algorithm other than the one the statement names.
    pub(crate) fn verifier(self, alg: i64) -> Result<Option<CoseKey>> {
        Ok(Some(match (self, alg) {
            (Self::P256(key), cose::ALG_ES256) => CoseKey::Es256(key),
            #[cfg(feature = "fully-specified")]
            (Self::P256(key), cose::ALG_ESP256) => CoseKey::Esp256(key),
            (Self::Rsa(key), cose::ALG_RS256) => {
                use rsa::traits::PublicKeyParts as _;
                let bits = key.n().bit_width_vartime() as usize;
                if !cose::RSA_MODULUS_BITS.contains(&bits) {
                    return Err(Error::Cbor(
                        "attestation cert: RS256 needs a 2048-4096 bit RSA key".into(),
                    ));
                }
                CoseKey::Rs256(Box::new(cose::RsaKey::new(*key)))
            }
            #[cfg(feature = "rs384")]
            (Self::Rsa(key), cose::ALG_RS384) => {
                CoseKey::Rs384(Box::new(rsa::pkcs1v15::VerifyingKey::new(*key)))
            }
            #[cfg(feature = "rs512")]
            (Self::Rsa(key), cose::ALG_RS512) => {
                CoseKey::Rs512(Box::new(rsa::pkcs1v15::VerifyingKey::new(*key)))
            }
            #[cfg(feature = "rsa-pss")]
            (Self::Rsa(key), cose::ALG_PS256) => {
                CoseKey::Ps256(Box::new(rsa::pss::VerifyingKey::new(*key)))
            }
            #[cfg(feature = "rsa-pss")]
            (Self::Rsa(key), cose::ALG_PS384) => {
                CoseKey::Ps384(Box::new(rsa::pss::VerifyingKey::new(*key)))
            }
            #[cfg(feature = "rsa-pss")]
            (Self::Rsa(key), cose::ALG_PS512) => {
                CoseKey::Ps512(Box::new(rsa::pss::VerifyingKey::new(*key)))
            }
            #[cfg(feature = "es384")]
            (Self::P384(key), cose::ALG_ES384) => CoseKey::Es384 { key, alg },
            #[cfg(all(feature = "fully-specified", feature = "es384"))]
            (Self::P384(key), cose::ALG_ESP384) => CoseKey::Es384 { key, alg },
            #[cfg(feature = "es512")]
            (Self::P521(key), cose::ALG_ES512) => CoseKey::Es512 { key, alg },
            #[cfg(all(feature = "fully-specified", feature = "es512"))]
            (Self::P521(key), cose::ALG_ESP512) => CoseKey::Es512 { key, alg },
            #[cfg(feature = "ed448")]
            (Self::Ed448(key), cose::ALG_EDDSA) => CoseKey::Ed448 { key, alg },
            #[cfg(all(feature = "fully-specified", feature = "ed448"))]
            (Self::Ed448(key), cose::ALG_ED448) => CoseKey::Ed448 { key, alg },
            _ => return Ok(None),
        }))
    }
}

/// What the attestation formats read from a leaf certificate.
#[derive(Debug)]
pub(crate) struct AttestationCert {
    /// Subject public key.
    pub key: CertKey,
    /// AAGUID from the certificate extension, if present.
    pub aaguid: Option<[u8; 16]>,
    /// The first WebAuthn-3 §8.2.1 requirement the certificate breaks, if
    /// any. Only the `packed` format applies these requirements.
    pub packed_violation: Option<&'static str>,
}

impl AttestationCert {
    /// Parses one DER certificate (an `x5c` element). Refuses keys of
    /// other types (see the module documentation) and a malformed AAGUID
    /// extension.
    pub(crate) fn from_der(der: &[u8]) -> Result<Self> {
        // x509-cert decodes into owned structures. Attestation with x5c is
        // rare (browsers send `none` when the RP asks for it), so this cold
        // path keeps the simple API.
        let cert =
            Certificate::from_der(der).map_err(|e| Error::Cbor(format!("x509 parse: {e}")))?;
        let tbs = cert.tbs_certificate();
        let spki = tbs.subject_public_key_info();
        let key_bits = spki.subject_public_key.as_bytes().ok_or_else(|| {
            Error::Cbor("attestation cert: pubkey bit-string has unused bits".into())
        })?;

        let key = match spki.algorithm.oid {
            ID_EC_PUBLIC_KEY => {
                let curve = spki
                    .algorithm
                    .parameters
                    .as_ref()
                    .and_then(|p| p.decode_as().ok());
                ec_key(curve, key_bits)?
            }
            RSA_ENCRYPTION => {
                let rsa = rsa::pkcs1::RsaPublicKey::<rsa::pkcs1::UintRef<'_>>::from_der(key_bits)
                    .map_err(|_| {
                    Error::Cbor("attestation cert: malformed RSA public key".into())
                })?;
                let key = cose::rsa_public_key(
                    rsa.modulus.as_bytes(),
                    rsa.public_exponent.as_bytes(),
                    CERT_RSA_MODULUS_BITS,
                )?;
                CertKey::Rsa(Box::new(key))
            }
            // RFC 8410 §3: id-Ed448 has absent parameters.
            #[cfg(feature = "ed448")]
            ID_ED_448 => {
                if spki.algorithm.parameters.is_some() {
                    return Err(Error::Cbor(
                        "attestation cert: Ed448 key has parameters".into(),
                    ));
                }
                let bytes: &[u8; 57] = key_bits.try_into().map_err(|_| {
                    Error::Cbor("attestation cert: Ed448 key must be 57 bytes".into())
                })?;
                CertKey::Ed448(cose::ed448_key(bytes)?)
            }
            other => {
                return Err(Error::Cbor(format!(
                    "attestation cert: unsupported public key (alg OID {other})"
                )));
            }
        };

        // Presence of the AAGUID extension is optional, but a malformed one
        // is an error, not "absent": otherwise a garbled inner OCTET STRING
        // would skip the cert-AAGUID == authData-AAGUID check.
        let extensions = tbs.extensions().map(|e| e.as_slice()).unwrap_or_default();
        let aaguid_ext = extensions.iter().find(|e| e.extn_id == OID_FIDO_AAGUID);
        let aaguid = aaguid_ext
            .map(|ext| parse_aaguid_octet_string(ext.extn_value.as_bytes()))
            .transpose()?;

        let basic_constraints = extensions
            .iter()
            .find(|e| e.extn_id == ID_CE_BASIC_CONSTRAINTS)
            .map(|ext| BasicConstraints::from_der(ext.extn_value.as_bytes()));
        let subject = tbs.subject();
        let ou_ok =
            matches!(subject.organization_unit(), Ok(Some(ou)) if ou.value() == PACKED_SUBJECT_OU);

        let packed_violation = if tbs.version() != Version::V3 {
            Some("certificate is not version 3")
        } else if !has(subject.country()) || !has(subject.organization()) {
            Some("subject lacks C or O")
        } else if !has(subject.common_name()) {
            Some("subject lacks CN")
        } else if !ou_ok {
            Some("subject OU is not \"Authenticator Attestation\"")
        } else if !matches!(
            basic_constraints,
            Some(Ok(BasicConstraints { ca: false, .. }))
        ) {
            Some("Basic Constraints missing or CA is not false")
        } else if aaguid_ext.is_some_and(|ext| ext.critical) {
            Some("AAGUID extension is marked critical")
        } else {
            None
        };

        Ok(Self {
            key,
            aaguid,
            packed_violation,
        })
    }
}

/// Decodes an `id-ecPublicKey` subject key on `curve`. The key must be a
/// SEC1 uncompressed point (WebAuthn-3 §8.2.1 asks for an uncompressed
/// P-256 key; the larger curves follow the same rule).
fn ec_key(curve: Option<ObjectIdentifier>, key_bits: &[u8]) -> Result<CertKey> {
    fn sec1<'a>(key_bits: &'a [u8], curve: &str, coord_len: usize) -> Result<&'a [u8]> {
        if key_bits.len() != 1 + 2 * coord_len || key_bits[0] != 0x04 {
            return Err(Error::Cbor(format!(
                "attestation cert: pubkey not SEC1-uncompressed {curve}"
            )));
        }
        Ok(key_bits)
    }
    let off_curve =
        |curve: &str| Error::Cbor(format!("attestation cert: {curve} point not on the curve"));
    match curve {
        Some(SECP_256_R_1) => {
            p256::ecdsa::VerifyingKey::from_sec1_bytes(sec1(key_bits, "P-256", 32)?)
                .map(CertKey::P256)
                .map_err(|_| off_curve("P-256"))
        }
        #[cfg(feature = "es384")]
        Some(SECP_384_R_1) => {
            p384::ecdsa::VerifyingKey::from_sec1_bytes(sec1(key_bits, "P-384", 48)?)
                .map(CertKey::P384)
                .map_err(|_| off_curve("P-384"))
        }
        #[cfg(feature = "es512")]
        Some(SECP_521_R_1) => {
            p521::ecdsa::VerifyingKey::from_sec1_bytes(sec1(key_bits, "P-521", 66)?)
                .map(|key| CertKey::P521(Box::new(key)))
                .map_err(|_| off_curve("P-521"))
        }
        #[cfg(not(any(feature = "es384", feature = "es512")))]
        _ => Err(Error::Cbor("attestation cert: EC key is not P-256".into())),
        #[cfg(any(feature = "es384", feature = "es512"))]
        _ => Err(Error::Cbor("attestation cert: unsupported EC curve".into())),
    }
}

/// The AAGUID extension value is an OCTET STRING containing another
/// OCTET STRING of 16 bytes (per the FIDO spec). Strip the inner DER
/// header by hand - it is always `0x04 0x10 <16 bytes>`.
fn parse_aaguid_octet_string(value: &[u8]) -> Result<[u8; 16]> {
    match value {
        [0x04, 0x10, aaguid @ ..] => aaguid.try_into().map_err(|_| malformed_aaguid()),
        _ => Err(malformed_aaguid()),
    }
}

/// `true` when a subject attribute is present and decodes.
fn has<T>(value: x509_cert::der::Result<Option<T>>) -> bool {
    matches!(value, Ok(Some(_)))
}

fn malformed_aaguid() -> Error {
    Error::Cbor("attestation cert: malformed AAGUID extension".into())
}
