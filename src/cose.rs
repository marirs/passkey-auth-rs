//! COSE_Key (RFC 9052 / RFC 9053) parsing for the credential algorithms
//! this crate verifies.
//!
//! Key layout (CBOR map, integer labels):
//! ```text
//!   1 (kty):  OKP=1, EC2=2, RSA=3, AKP=7
//!   3 (alg):  ES256=-7, EdDSA=-8, RS256=-257, ML-DSA-44/65/87=-48/-49/-50,
//!             ES384=-35, ES512=-36, RS384=-258, RS512=-259,
//!             PS256/384/512=-37/-38/-39, and the RFC 9864 identifiers
//!             ESP256=-9, Ed25519=-19, ESP384=-51, ESP512=-52, Ed448=-53
//!   EC2 / OKP (RFC 9053):  -1 crv (P-256=1, P-384=2, P-521=3, Ed25519=6,
//!                          Ed448=7), -2 x, -3 y (EC2 only)
//!   RSA (RFC 8230):        -1 n (modulus), -2 e (public exponent)
//!   AKP (RFC 9964):        -1 pub (FIPS 204 public key encoding)
//! ```
//!
//! ES256, EdDSA with Ed25519 and RS256 are always parsed. Every other
//! algorithm needs its Cargo feature (`pqc`, `es384`, `es512`, `ed448`,
//! `rs384`, `rs512`, `rsa-pss`, `fully-specified`); without it the key
//! fails with [`Error::UnsupportedAlg`].
//!
//! Parsing builds the verifying key for the declared `alg`, so a key that
//! cannot verify (a point off the curve, a `crv` that does not belong to
//! the `alg`, an RSA modulus out of bounds, a truncated ML-DSA key) is
//! refused at registration instead of at the first sign-in.

use std::ops::RangeInclusive;

use rsa::BoxedUint;
use sha2::Sha256;

use crate::cbor::{self, Value};
use crate::error::{Error, Result};

pub(crate) const ALG_ES256: i64 = -7;
pub(crate) const ALG_EDDSA: i64 = -8;
pub(crate) const ALG_RS256: i64 = -257;
#[cfg(feature = "pqc")]
pub(crate) const ALG_ML_DSA_44: i64 = -48;
#[cfg(feature = "pqc")]
pub(crate) const ALG_ML_DSA_65: i64 = -49;
#[cfg(feature = "pqc")]
pub(crate) const ALG_ML_DSA_87: i64 = -50;
#[cfg(feature = "es384")]
pub(crate) const ALG_ES384: i64 = -35;
#[cfg(feature = "es512")]
pub(crate) const ALG_ES512: i64 = -36;
#[cfg(feature = "rs384")]
pub(crate) const ALG_RS384: i64 = -258;
#[cfg(feature = "rs512")]
pub(crate) const ALG_RS512: i64 = -259;
#[cfg(feature = "rsa-pss")]
pub(crate) const ALG_PS256: i64 = -37;
#[cfg(feature = "rsa-pss")]
pub(crate) const ALG_PS384: i64 = -38;
#[cfg(feature = "rsa-pss")]
pub(crate) const ALG_PS512: i64 = -39;
// RFC 9864 fully-specified algorithms (IANA COSE Algorithms registry).
#[cfg(feature = "fully-specified")]
pub(crate) const ALG_ESP256: i64 = -9;
#[cfg(feature = "fully-specified")]
pub(crate) const ALG_ED25519: i64 = -19;
#[cfg(all(feature = "fully-specified", feature = "es384"))]
pub(crate) const ALG_ESP384: i64 = -51;
#[cfg(all(feature = "fully-specified", feature = "es512"))]
pub(crate) const ALG_ESP512: i64 = -52;
#[cfg(all(feature = "fully-specified", feature = "ed448"))]
pub(crate) const ALG_ED448: i64 = -53;

const KTY: i64 = 1;
const ALG: i64 = 3;
/// `crv` for EC2/OKP, `n` for RSA, `pub` for AKP.
const PARAM_1: i64 = -1;
/// `x` for EC2/OKP, `e` for RSA.
const PARAM_2: i64 = -2;
/// `y` for EC2.
const PARAM_3: i64 = -3;

const KTY_OKP: i64 = 1;
const KTY_EC2: i64 = 2;
const KTY_RSA: i64 = 3;
#[cfg(feature = "pqc")]
const KTY_AKP: i64 = 7;
const CRV_P256: i64 = 1;
#[cfg(feature = "es384")]
const CRV_P384: i64 = 2;
#[cfg(feature = "es512")]
const CRV_P521: i64 = 3;
const CRV_ED25519: i64 = 6;
#[cfg(feature = "ed448")]
const CRV_ED448: i64 = 7;

/// Accepted RSA modulus sizes in bits for RS256. Below 2048 bits RSA is
/// too weak; above 4096 bits verification cost grows without a security
/// need.
pub(crate) const RSA_MODULUS_BITS: RangeInclusive<usize> = 2048..=4096;
/// Accepted RSA modulus sizes in bits for RS384, RS512, PS256, PS384 and
/// PS512.
#[cfg(any(feature = "rs384", feature = "rs512", feature = "rsa-pss"))]
pub(crate) const RSA_MODULUS_BITS_EXTENDED: RangeInclusive<usize> = 2048..=8192;
/// Largest accepted RSA public exponent. Authenticators use 65537; the
/// bound keeps a hostile key from making verification slow.
pub(crate) const RSA_MAX_EXPONENT: u64 = u32::MAX as u64;

/// RS256 verifying key: RSASSA-PKCS1-v1_5 with SHA-256.
pub(crate) type RsaKey = rsa::pkcs1v15::VerifyingKey<Sha256>;

/// A credential public key, ready to verify signatures. Every variant
/// verifies with exactly one algorithm: the `alg` the key declared.
#[derive(Debug, Clone)]
pub(crate) enum CoseKey {
    /// ECDSA on the NIST P-256 curve, hashed with SHA-256.
    Es256(p256::ecdsa::VerifyingKey),
    /// Ed25519 with EdDSA.
    Ed25519(ed25519_dalek::VerifyingKey),
    /// RSASSA-PKCS1-v1_5 with SHA-256, 2048 to 4096 bit modulus.
    Rs256(Box<RsaKey>),
    /// ML-DSA (FIPS 204), pure mode with an empty context string.
    #[cfg(feature = "pqc")]
    MlDsa(crate::crypto::MlDsaKey),
    /// ESP256 (-9): the same verification as ES256 under the RFC 9864
    /// identifier.
    #[cfg(feature = "fully-specified")]
    Esp256(p256::ecdsa::VerifyingKey),
    /// Ed25519 (-19): the same verification as EdDSA with Ed25519 under
    /// the RFC 9864 identifier.
    #[cfg(feature = "fully-specified")]
    Ed25519Fs(ed25519_dalek::VerifyingKey),
    /// ECDSA on P-384 with SHA-384, declared as ES384 (-35) or ESP384 (-51).
    #[cfg(feature = "es384")]
    Es384 {
        key: p384::ecdsa::VerifyingKey,
        alg: i64,
    },
    /// ECDSA on P-521 with SHA-512, declared as ES512 (-36) or ESP512 (-52).
    #[cfg(feature = "es512")]
    Es512 {
        key: Box<p521::ecdsa::VerifyingKey>,
        alg: i64,
    },
    /// Ed448 (RFC 8032, empty context), declared as EdDSA (-8) or Ed448 (-53).
    #[cfg(feature = "ed448")]
    Ed448 {
        key: Box<ed448_goldilocks::VerifyingKey>,
        alg: i64,
    },
    /// RSASSA-PKCS1-v1_5 with SHA-384, 2048 to 8192 bit modulus.
    #[cfg(feature = "rs384")]
    Rs384(Box<rsa::pkcs1v15::VerifyingKey<sha2::Sha384>>),
    /// RSASSA-PKCS1-v1_5 with SHA-512, 2048 to 8192 bit modulus.
    #[cfg(feature = "rs512")]
    Rs512(Box<rsa::pkcs1v15::VerifyingKey<sha2::Sha512>>),
    /// RSASSA-PSS with SHA-256, MGF1 with SHA-256 and a 32-byte salt.
    #[cfg(feature = "rsa-pss")]
    Ps256(Box<rsa::pss::VerifyingKey<Sha256>>),
    /// RSASSA-PSS with SHA-384, MGF1 with SHA-384 and a 48-byte salt.
    #[cfg(feature = "rsa-pss")]
    Ps384(Box<rsa::pss::VerifyingKey<sha2::Sha384>>),
    /// RSASSA-PSS with SHA-512, MGF1 with SHA-512 and a 64-byte salt.
    #[cfg(feature = "rsa-pss")]
    Ps512(Box<rsa::pss::VerifyingKey<sha2::Sha512>>),
}

/// The COSE_Key parameters this parser reads, after the duplicate check.
struct Params<'a> {
    /// Slots in [`Params::LABELS`] order.
    fields: [Option<Value<'a>>; 5],
}

impl<'a> Params<'a> {
    const LABELS: [i64; 5] = [KTY, ALG, PARAM_1, PARAM_2, PARAM_3];

    fn get(&self, label: i64) -> Option<Value<'a>> {
        Self::LABELS
            .iter()
            .position(|&l| l == label)
            .and_then(|i| self.fields[i])
    }

    fn int(&self, label: i64) -> Option<i64> {
        self.get(label).and_then(|v| v.as_i64())
    }

    fn bytes(&self, label: i64, name: &str) -> Result<&'a [u8]> {
        self.get(label)
            .and_then(|v| v.as_bytes())
            .ok_or_else(|| Error::Cbor(format!("cose: missing {name}")))
    }

    /// Checks `crv` and writes the SEC1 uncompressed point
    /// `0x04 || x || y` into `buf`. COSE carries each coordinate as a byte
    /// string of exactly the field size (RFC 9053 §7.1.1); a boolean `y`
    /// (the compressed form, which WebAuthn-3 §5.8.5 forbids) is refused
    /// as a missing `y`.
    fn ec2_sec1<'b>(
        &self,
        alg_name: &str,
        crv: i64,
        curve: &str,
        coord_len: usize,
        buf: &'b mut [u8],
    ) -> Result<&'b [u8]> {
        if self.int(PARAM_1) != Some(crv) {
            return Err(Error::Cbor(format!("cose: {alg_name} expects crv={curve}")));
        }
        let (x, y) = (self.bytes(PARAM_2, "x")?, self.bytes(PARAM_3, "y")?);
        if x.len() != coord_len || y.len() != coord_len {
            return Err(Error::Cbor(format!(
                "cose: {curve} coords must be {coord_len} bytes"
            )));
        }
        let sec1 = &mut buf[..1 + 2 * coord_len];
        sec1[0] = 0x04;
        sec1[1..=coord_len].copy_from_slice(x);
        sec1[1 + coord_len..].copy_from_slice(y);
        Ok(sec1)
    }

    /// The OKP `x` parameter as an `N`-byte public key.
    fn okp_x<const N: usize>(&self, curve: &str) -> Result<&'a [u8; N]> {
        self.bytes(PARAM_2, "x")?
            .try_into()
            .map_err(|_| Error::Cbor(format!("cose: {curve} key must be {N} bytes")))
    }

    fn ed25519(&self) -> Result<ed25519_dalek::VerifyingKey> {
        ed25519_dalek::VerifyingKey::from_bytes(self.okp_x::<32>("Ed25519")?)
            .map_err(|_| Error::Cbor("cose: invalid Ed25519 public key".into()))
    }

    fn p256(&self, alg_name: &str) -> Result<p256::ecdsa::VerifyingKey> {
        let mut buf = [0u8; 65];
        let sec1 = self.ec2_sec1(alg_name, CRV_P256, "P-256", 32, &mut buf)?;
        p256::ecdsa::VerifyingKey::from_sec1_bytes(sec1)
            .map_err(|_| Error::Cbor("cose: P-256 point not on the curve".into()))
    }

    #[cfg(feature = "es384")]
    fn p384(&self, alg_name: &str) -> Result<p384::ecdsa::VerifyingKey> {
        let mut buf = [0u8; 97];
        let sec1 = self.ec2_sec1(alg_name, CRV_P384, "P-384", 48, &mut buf)?;
        p384::ecdsa::VerifyingKey::from_sec1_bytes(sec1)
            .map_err(|_| Error::Cbor("cose: P-384 point not on the curve".into()))
    }

    #[cfg(feature = "es512")]
    fn p521(&self, alg_name: &str) -> Result<Box<p521::ecdsa::VerifyingKey>> {
        let mut buf = [0u8; 133];
        let sec1 = self.ec2_sec1(alg_name, CRV_P521, "P-521", 66, &mut buf)?;
        p521::ecdsa::VerifyingKey::from_sec1_bytes(sec1)
            .map(Box::new)
            .map_err(|_| Error::Cbor("cose: P-521 point not on the curve".into()))
    }

    #[cfg(feature = "ed448")]
    fn ed448(&self) -> Result<Box<ed448_goldilocks::VerifyingKey>> {
        ed448_key(self.okp_x::<57>("Ed448")?)
    }

    /// RSA key for the algorithms that accept [`RSA_MODULUS_BITS_EXTENDED`].
    #[cfg(any(feature = "rs384", feature = "rs512", feature = "rsa-pss"))]
    fn rsa_extended(&self) -> Result<rsa::PublicKey> {
        rsa_public_key(
            self.bytes(PARAM_1, "n")?,
            self.bytes(PARAM_2, "e")?,
            RSA_MODULUS_BITS_EXTENDED,
        )
    }
}

/// Decodes a 57-byte Ed448 public key. Non-canonical encodings are refused
/// here ([`ed448_canonical`]); the decoder refuses points off the curve,
/// the identity and points with a small-order component.
#[cfg(feature = "ed448")]
pub(crate) fn ed448_key(bytes: &[u8; 57]) -> Result<Box<ed448_goldilocks::VerifyingKey>> {
    if !ed448_canonical(bytes) {
        return Err(Error::Cbor("cose: invalid Ed448 public key".into()));
    }
    ed448_goldilocks::VerifyingKey::from_bytes(bytes)
        .map(Box::new)
        .map_err(|_| Error::Cbor("cose: invalid Ed448 public key".into()))
}

/// `true` when `point` is a canonical RFC 8032 §5.2.2 encoding: bits 448
/// to 454 are zero and the y-coordinate (bits 0 to 447) is below
/// p = 2^448 - 2^224 - 1. `ed448-goldilocks` ignores the unused bits and
/// reduces y, so the check runs before it decodes a key or the R half of a
/// signature (Wycheproof Ed448 tcId 63 to 65).
#[cfg(feature = "ed448")]
pub(crate) fn ed448_canonical(point: &[u8; 57]) -> bool {
    let all_ff = |bytes: &[u8]| bytes.iter().all(|&b| b == 0xFF);
    // Little-endian y >= p exactly when its top 216 bits are all set and
    // either byte 28 is 0xFF, or it is 0xFE and the low 224 bits are all
    // set.
    let y_at_least_p = all_ff(&point[29..56])
        && (point[28] == 0xFF || (point[28] == 0xFE && all_ff(&point[..28])));
    point[56] & 0x7F == 0 && !y_at_least_p
}

impl CoseKey {
    /// Parses a COSE_Key CBOR blob (as stored by the caller or as carried
    /// in `attestedCredentialData.credentialPublicKey`).
    pub(crate) fn parse(bytes: &[u8]) -> Result<Self> {
        let map = cbor::decode_exact(bytes)
            .map_err(|e| Error::Cbor(format!("cose: {e}")))?
            .as_map()
            .ok_or_else(|| Error::Cbor("cose: top-level not a map".into()))?;

        // RFC 9052 §3: a map that repeats a label MUST NOT be processed.
        let mut params = Params { fields: [None; 5] };
        for (key, value) in map {
            let Some(slot) = key
                .as_i64()
                .and_then(|k| Params::LABELS.iter().position(|&l| l == k))
            else {
                continue; // a label no key type here uses
            };
            if params.fields[slot].replace(value).is_some() {
                return Err(Error::Cbor("cose: duplicate map label".into()));
            }
        }

        let kty = params
            .get(KTY)
            .ok_or_else(|| Error::Cbor("cose: missing kty".into()))?
            .as_i64()
            .ok_or_else(|| Error::Cbor("cose: kty not an integer".into()))?;
        let alg = params
            .get(ALG)
            .ok_or_else(|| Error::Cbor("cose: missing alg".into()))?
            .as_i64()
            .ok_or_else(|| Error::Cbor("cose: alg not an integer".into()))?;

        match (kty, alg) {
            (KTY_EC2, ALG_ES256) => params.p256("ES256").map(Self::Es256),
            (KTY_OKP, ALG_EDDSA) => match params.int(PARAM_1) {
                Some(CRV_ED25519) => params.ed25519().map(Self::Ed25519),
                // WebAuthn-3 §5.8.5 ties EdDSA to Ed25519; COSE (RFC 9053)
                // also allows Ed448, which the `ed448` feature accepts.
                #[cfg(feature = "ed448")]
                Some(CRV_ED448) => params.ed448().map(|key| Self::Ed448 { key, alg }),
                #[cfg(not(feature = "ed448"))]
                _ => Err(Error::Cbor("cose: EdDSA expects crv=Ed25519".into())),
                #[cfg(feature = "ed448")]
                _ => Err(Error::Cbor(
                    "cose: EdDSA expects crv=Ed25519 or crv=Ed448".into(),
                )),
            },
            (KTY_RSA, ALG_RS256) => {
                rsa_key(params.bytes(PARAM_1, "n")?, params.bytes(PARAM_2, "e")?)
                    .map(|key| Self::Rs256(Box::new(key)))
            }
            #[cfg(feature = "pqc")]
            (KTY_AKP, ALG_ML_DSA_44 | ALG_ML_DSA_65 | ALG_ML_DSA_87) => {
                crate::crypto::MlDsaKey::from_cose(alg, params.bytes(PARAM_1, "pub")?)
                    .map(Self::MlDsa)
            }
            #[cfg(feature = "fully-specified")]
            (KTY_EC2, ALG_ESP256) => params.p256("ESP256").map(Self::Esp256),
            #[cfg(feature = "fully-specified")]
            (KTY_OKP, ALG_ED25519) => {
                if params.int(PARAM_1) != Some(CRV_ED25519) {
                    return Err(Error::Cbor("cose: Ed25519 expects crv=Ed25519".into()));
                }
                params.ed25519().map(Self::Ed25519Fs)
            }
            #[cfg(feature = "es384")]
            (KTY_EC2, ALG_ES384) => params.p384("ES384").map(|key| Self::Es384 { key, alg }),
            #[cfg(all(feature = "fully-specified", feature = "es384"))]
            (KTY_EC2, ALG_ESP384) => params.p384("ESP384").map(|key| Self::Es384 { key, alg }),
            #[cfg(feature = "es512")]
            (KTY_EC2, ALG_ES512) => params.p521("ES512").map(|key| Self::Es512 { key, alg }),
            #[cfg(all(feature = "fully-specified", feature = "es512"))]
            (KTY_EC2, ALG_ESP512) => params.p521("ESP512").map(|key| Self::Es512 { key, alg }),
            #[cfg(all(feature = "fully-specified", feature = "ed448"))]
            (KTY_OKP, ALG_ED448) => {
                if params.int(PARAM_1) != Some(CRV_ED448) {
                    return Err(Error::Cbor("cose: Ed448 expects crv=Ed448".into()));
                }
                params.ed448().map(|key| Self::Ed448 { key, alg })
            }
            #[cfg(feature = "rs384")]
            (KTY_RSA, ALG_RS384) => params
                .rsa_extended()
                .map(|key| Self::Rs384(Box::new(rsa::pkcs1v15::VerifyingKey::new(key)))),
            #[cfg(feature = "rs512")]
            (KTY_RSA, ALG_RS512) => params
                .rsa_extended()
                .map(|key| Self::Rs512(Box::new(rsa::pkcs1v15::VerifyingKey::new(key)))),
            #[cfg(feature = "rsa-pss")]
            (KTY_RSA, ALG_PS256) => params
                .rsa_extended()
                .map(|key| Self::Ps256(Box::new(rsa::pss::VerifyingKey::new(key)))),
            #[cfg(feature = "rsa-pss")]
            (KTY_RSA, ALG_PS384) => params
                .rsa_extended()
                .map(|key| Self::Ps384(Box::new(rsa::pss::VerifyingKey::new(key)))),
            #[cfg(feature = "rsa-pss")]
            (KTY_RSA, ALG_PS512) => params
                .rsa_extended()
                .map(|key| Self::Ps512(Box::new(rsa::pss::VerifyingKey::new(key)))),
            _ => Err(Error::UnsupportedAlg(alg)),
        }
    }

    /// The COSE algorithm the key declared, which is the only algorithm it
    /// verifies with.
    pub(crate) fn alg(&self) -> i64 {
        match self {
            Self::Es256(_) => ALG_ES256,
            Self::Ed25519(_) => ALG_EDDSA,
            Self::Rs256(_) => ALG_RS256,
            #[cfg(feature = "pqc")]
            Self::MlDsa(key) => key.alg(),
            #[cfg(feature = "fully-specified")]
            Self::Esp256(_) => ALG_ESP256,
            #[cfg(feature = "fully-specified")]
            Self::Ed25519Fs(_) => ALG_ED25519,
            #[cfg(feature = "es384")]
            Self::Es384 { alg, .. } => *alg,
            #[cfg(feature = "es512")]
            Self::Es512 { alg, .. } => *alg,
            #[cfg(feature = "ed448")]
            Self::Ed448 { alg, .. } => *alg,
            #[cfg(feature = "rs384")]
            Self::Rs384(_) => ALG_RS384,
            #[cfg(feature = "rs512")]
            Self::Rs512(_) => ALG_RS512,
            #[cfg(feature = "rsa-pss")]
            Self::Ps256(_) => ALG_PS256,
            #[cfg(feature = "rsa-pss")]
            Self::Ps384(_) => ALG_PS384,
            #[cfg(feature = "rsa-pss")]
            Self::Ps512(_) => ALG_PS512,
        }
    }

    /// `true` for an Ed448 key, which registration accepts only when the
    /// relying party enabled Ed448: its `alg` may be EdDSA (-8), which the
    /// default `pubKeyCredParams` already lists for Ed25519.
    #[cfg(feature = "ed448")]
    pub(crate) fn is_ed448(&self) -> bool {
        matches!(self, Self::Ed448 { .. })
    }
}

/// Builds an RS256 verifying key from the big-endian modulus and public
/// exponent, refusing moduli outside [`RSA_MODULUS_BITS`] and exponents
/// that are even, below 3 or above [`RSA_MAX_EXPONENT`].
///
/// Only public-key operations happen here and in verification.
/// RUSTSEC-2023-0071 (the Marvin timing attack on `rsa`) concerns
/// private-key decryption and signing, which this crate never performs.
pub(crate) fn rsa_key(n: &[u8], e: &[u8]) -> Result<RsaKey> {
    rsa_public_key(n, e, RSA_MODULUS_BITS).map(RsaKey::new)
}

/// Builds an RSA public key from the big-endian modulus and public
/// exponent, refusing moduli outside `bits` and exponents that are even,
/// below 3 or above [`RSA_MAX_EXPONENT`].
pub(crate) fn rsa_public_key(
    n: &[u8],
    e: &[u8],
    bits: RangeInclusive<usize>,
) -> Result<rsa::PublicKey> {
    let n = strip_leading_zeros(n);
    let e = strip_leading_zeros(e);
    let (min, max) = (*bits.start(), *bits.end());
    if n.len() * 8 > max + 7 {
        return Err(Error::Cbor(format!("rsa: modulus larger than {max} bits")));
    }
    let exponent = match e.len() {
        1..=8 => e.iter().fold(0u64, |acc, &b| (acc << 8) | u64::from(b)),
        _ => return Err(Error::Cbor("rsa: public exponent out of range".into())),
    };
    if !(3..=RSA_MAX_EXPONENT).contains(&exponent) || exponent % 2 == 0 {
        return Err(Error::Cbor("rsa: public exponent out of range".into()));
    }
    rsa::PublicKey::new_with_size_limits(
        BoxedUint::from_be_slice_vartime(n),
        BoxedUint::from(exponent),
        bits,
    )
    .map_err(|_| {
        Error::Cbor(format!(
            "rsa: modulus must be an odd {min}-{max} bit integer"
        ))
    })
}

fn strip_leading_zeros(bytes: &[u8]) -> &[u8] {
    let start = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
    &bytes[start..]
}

#[cfg(test)]
mod tests {
    use super::*;

    use ciborium::value::Value as CborValue;

    fn encode(entries: Vec<(CborValue, CborValue)>) -> Vec<u8> {
        let mut out = Vec::new();
        ciborium::ser::into_writer(&CborValue::Map(entries), &mut out).unwrap();
        out
    }

    fn int(n: i64) -> CborValue {
        CborValue::Integer(n.into())
    }

    fn p256_entries() -> Vec<(CborValue, CborValue)> {
        let sk = p256::ecdsa::SigningKey::from_bytes(&[7u8; 32].into()).unwrap();
        let point = sk.verifying_key().to_sec1_point(false);
        vec![
            (int(1), int(2)),
            (int(3), int(-7)),
            (int(-1), int(1)),
            (int(-2), CborValue::Bytes(point.x().unwrap().to_vec())),
            (int(-3), CborValue::Bytes(point.y().unwrap().to_vec())),
        ]
    }

    #[test]
    fn parses_es256_key() {
        let key = CoseKey::parse(&encode(p256_entries())).unwrap();
        assert_eq!(key.alg(), ALG_ES256);
    }

    #[test]
    fn refuses_p256_point_off_the_curve() {
        let mut entries = p256_entries();
        entries[4].1 = CborValue::Bytes(vec![0xBB; 32]);
        assert!(matches!(
            CoseKey::parse(&encode(entries)),
            Err(Error::Cbor(_))
        ));
    }

    #[test]
    fn refuses_duplicate_labels() {
        let mut entries = p256_entries();
        entries.push((int(3), int(-7)));
        let err = CoseKey::parse(&encode(entries)).unwrap_err();
        assert!(err.to_string().contains("duplicate"), "{err}");
    }

    #[test]
    fn huge_alg_value_is_not_truncated_to_es256() {
        // 2^64 - 7 as an unsigned CBOR integer truncates to -7 under `as i64`.
        let mut entries = p256_entries();
        entries[1].1 = CborValue::Integer(ciborium::value::Integer::from(u64::MAX - 6));
        assert!(CoseKey::parse(&encode(entries)).is_err());
    }

    #[test]
    fn huge_label_is_not_truncated_to_crv() {
        // Label 2^64 - 1 truncates to -1 (crv) under `as i64`.
        let mut entries = p256_entries();
        entries[2].0 = CborValue::Integer(ciborium::value::Integer::from(u64::MAX));
        assert!(CoseKey::parse(&encode(entries)).is_err());
    }

    #[test]
    fn rsa_exponent_bounds() {
        let n = [0xC5u8; 256]; // odd top byte, 2048 bits
        for e in [&[1u8][..], &[2], &[0x01, 0x00, 0x00], &[1, 0, 0, 0, 1]] {
            assert!(rsa_key(&n, e).is_err(), "exponent {e:02x?} must be refused");
        }
        assert!(rsa_key(&n, &[0x01, 0x00, 0x01]).is_ok());
        assert!(
            rsa_key(&n, &[0x00, 0x01, 0x00, 0x01]).is_ok(),
            "leading zeros allowed"
        );
    }

    #[test]
    fn rsa_modulus_bounds() {
        let e = [0x01, 0x00, 0x01];
        let n = |bytes: usize| vec![0xC5u8; bytes];
        assert!(rsa_key(&n(128), &e).is_err(), "1024 bits");
        assert!(rsa_key(&n(255), &e).is_err(), "2040 bits");
        assert!(rsa_key(&n(256), &e).is_ok(), "2048 bits");
        assert!(rsa_key(&n(512), &e).is_ok(), "4096 bits");
        assert!(rsa_key(&n(513), &e).is_err(), "4104 bits");
        assert!(rsa_key(&[0xC4; 256], &e).is_err(), "even modulus");
    }

    #[cfg(any(feature = "rs384", feature = "rs512", feature = "rsa-pss"))]
    #[test]
    fn rsa_extended_modulus_bounds() {
        let e = [0x01, 0x00, 0x01];
        let key =
            |bytes: usize| rsa_public_key(&vec![0xC5u8; bytes], &e, RSA_MODULUS_BITS_EXTENDED);
        assert!(key(255).is_err(), "2040 bits");
        assert!(key(256).is_ok(), "2048 bits");
        assert!(key(1024).is_ok(), "8192 bits");
        assert!(key(1025).is_err(), "8200 bits");
        // RS256 keeps its 4096-bit bound.
        assert!(rsa_key(&[0xC5; 1024], &e).is_err());
    }

    /// Parses `entries` and returns the error text.
    #[cfg(any(
        feature = "es384",
        feature = "es512",
        feature = "ed448",
        feature = "fully-specified"
    ))]
    fn refusal(entries: Vec<(CborValue, CborValue)>) -> String {
        CoseKey::parse(&encode(entries)).unwrap_err().to_string()
    }

    #[cfg(feature = "es384")]
    fn p384_entries() -> Vec<(CborValue, CborValue)> {
        let sk = p384::ecdsa::SigningKey::from_bytes(&[7u8; 48].into()).unwrap();
        let point = sk.verifying_key().to_sec1_point(false);
        vec![
            (int(1), int(2)),
            (int(3), int(-35)),
            (int(-1), int(2)),
            (int(-2), CborValue::Bytes(point.x().unwrap().to_vec())),
            (int(-3), CborValue::Bytes(point.y().unwrap().to_vec())),
        ]
    }

    #[cfg(feature = "es384")]
    #[test]
    fn es384_key_checks() {
        assert_eq!(CoseKey::parse(&encode(p384_entries())).unwrap().alg(), -35);

        let mut off_curve = p384_entries();
        off_curve[4].1 = CborValue::Bytes(vec![0xBB; 48]);
        assert!(refusal(off_curve).contains("not on the curve"));

        let mut infinity = p384_entries();
        infinity[3].1 = CborValue::Bytes(vec![0; 48]);
        infinity[4].1 = CborValue::Bytes(vec![0; 48]);
        assert!(refusal(infinity).contains("not on the curve"));

        let mut compressed = p384_entries();
        compressed[4].1 = CborValue::Bool(true);
        assert!(refusal(compressed).contains("missing y"));

        let mut short = p384_entries();
        short[3].1 = CborValue::Bytes(vec![0x01; 47]);
        assert!(refusal(short).contains("48 bytes"));

        let mut wrong_curve = p384_entries();
        wrong_curve[2].1 = int(1);
        assert!(refusal(wrong_curve).contains("crv=P-384"));

        // A P-384 key declared ES256 is refused, never verified as P-384.
        let mut es256 = p384_entries();
        es256[1].1 = int(-7);
        assert!(refusal(es256).contains("crv=P-256"));
    }

    #[cfg(feature = "es512")]
    #[test]
    fn es512_key_checks() {
        let mut secret = [7u8; 66];
        secret[0] = 0;
        let sk = p521::ecdsa::SigningKey::from_slice(&secret).unwrap();
        let point = sk.verifying_key().to_sec1_point(false);
        let entries = || {
            vec![
                (int(1), int(2)),
                (int(3), int(-36)),
                (int(-1), int(3)),
                (int(-2), CborValue::Bytes(point.x().unwrap().to_vec())),
                (int(-3), CborValue::Bytes(point.y().unwrap().to_vec())),
            ]
        };
        assert_eq!(CoseKey::parse(&encode(entries())).unwrap().alg(), -36);

        let mut off_curve = entries();
        off_curve[4].1 = CborValue::Bytes(vec![0x01; 66]);
        assert!(refusal(off_curve).contains("not on the curve"));

        // Coordinates without their leading zero byte are refused.
        let mut trimmed = entries();
        trimmed[3].1 = CborValue::Bytes(point.x().unwrap()[1..].to_vec());
        assert!(refusal(trimmed).contains("66 bytes"));

        let mut wrong_curve = entries();
        wrong_curve[2].1 = int(2);
        assert!(refusal(wrong_curve).contains("crv=P-521"));
    }

    #[cfg(feature = "ed448")]
    #[test]
    fn ed448_key_checks() {
        let sk = ed448_goldilocks::SigningKey::from(&ed448_goldilocks::SecretKey::from([7u8; 57]));
        let x = sk.verifying_key().to_bytes().to_vec();
        let entries = |alg: i64, crv: i64, x: Vec<u8>| {
            vec![
                (int(1), int(1)),
                (int(3), int(alg)),
                (int(-1), int(crv)),
                (int(-2), CborValue::Bytes(x)),
            ]
        };
        let key = CoseKey::parse(&encode(entries(-8, 7, x.clone()))).unwrap();
        assert!(key.is_ed448());
        assert_eq!(key.alg(), -8);

        assert!(refusal(entries(-8, 7, x[..56].to_vec())).contains("57 bytes"));
        assert!(refusal(entries(-8, 7, vec![0xFF; 57])).contains("invalid Ed448"));
        // The identity point (x = 0, y = 1).
        let mut identity = vec![0u8; 57];
        identity[0] = 1;
        assert!(refusal(entries(-8, 7, identity)).contains("invalid Ed448"));
        // Unused bits 448 to 454 set, and y = p (non-canonical).
        let mut unused_bits = x.clone();
        unused_bits[56] |= 0x01;
        assert!(refusal(entries(-8, 7, unused_bits)).contains("invalid Ed448"));
        let mut y_is_p = vec![0xFF; 57];
        y_is_p[28] = 0xFE;
        y_is_p[56] = 0;
        assert!(!ed448_canonical(y_is_p.as_slice().try_into().unwrap()));
        y_is_p[0] = 0xFE; // p - 1
        assert!(ed448_canonical(y_is_p.as_slice().try_into().unwrap()));
        // An Ed448 key with crv Ed25519 is read as Ed25519 and refused.
        assert!(refusal(entries(-8, 6, x.clone())).contains("32 bytes"));
        assert!(refusal(entries(-8, 4, x)).contains("crv=Ed25519 or crv=Ed448"));
    }

    #[cfg(feature = "fully-specified")]
    #[test]
    fn fully_specified_keys_need_the_matching_curve() {
        let mut esp256 = p256_entries();
        esp256[1].1 = int(-9);
        assert_eq!(CoseKey::parse(&encode(esp256.clone())).unwrap().alg(), -9);
        esp256[2].1 = int(2);
        assert!(refusal(esp256).contains("ESP256 expects crv=P-256"));

        let ed = ed25519_dalek::SigningKey::from_bytes(&[3u8; 32]);
        let ed25519 = |crv: i64| {
            vec![
                (int(1), int(1)),
                (int(3), int(-19)),
                (int(-1), int(crv)),
                (
                    int(-2),
                    CborValue::Bytes(ed.verifying_key().to_bytes().to_vec()),
                ),
            ]
        };
        assert_eq!(CoseKey::parse(&encode(ed25519(6))).unwrap().alg(), -19);
        assert!(refusal(ed25519(7)).contains("Ed25519 expects crv=Ed25519"));
    }

    #[cfg(all(feature = "fully-specified", feature = "ed448"))]
    #[test]
    fn ed448_fully_specified_needs_crv_ed448() {
        let sk = ed448_goldilocks::SigningKey::from(&ed448_goldilocks::SecretKey::from([7u8; 57]));
        let entries = |crv: i64| {
            vec![
                (int(1), int(1)),
                (int(3), int(-53)),
                (int(-1), int(crv)),
                (
                    int(-2),
                    CborValue::Bytes(sk.verifying_key().to_bytes().to_vec()),
                ),
            ]
        };
        assert_eq!(CoseKey::parse(&encode(entries(7))).unwrap().alg(), -53);
        assert!(refusal(entries(6)).contains("Ed448 expects crv=Ed448"));
    }
}
