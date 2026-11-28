//! Signature verification, the only cryptographic operation the server
//! performs in a WebAuthn ceremony.
//!
//! Algorithms (matching [`CoseKey`]):
//!   * ES256, ES384, ES512 (and ESP256, ESP384, ESP512): ECDSA on P-256,
//!     P-384 or P-521 with SHA-256, SHA-384 or SHA-512, signature
//!     DER-encoded (not raw r||s), as WebAuthn-3 §6.5.5 requires
//!   * EdDSA with Ed25519 (and Ed25519, -19): 64-byte signature
//!   * EdDSA with Ed448 (and Ed448, -53): 114-byte signature, empty context
//!   * RS256, RS384, RS512: RSASSA-PKCS1-v1_5, signature as long as the
//!     modulus
//!   * PS256, PS384, PS512: RSASSA-PSS with MGF1 over the same hash and a
//!     salt as long as the hash (RFC 8230 §2)
//!   * ML-DSA-44/65/87 (`pqc` feature): FIPS 204 pure mode, empty context
//!
//! WebAuthn signs `authenticatorData || SHA-256(clientDataJSON)`. The
//! message arrives as its parts and is hashed part by part, so it is never
//! concatenated into a new buffer, except for Ed448 (see [`verify`]).

use p256::ecdsa::Signature as EsSig;
use rsa::signature::MultipartVerifier as _;

use crate::cose::CoseKey;
use crate::error::{Error, Result};

/// Verifies `sig` over the concatenation of `msg` with `key`. Every failure
/// (malformed signature, wrong key) is [`Error::BadSignature`], so the
/// error does not tell a client which check failed.
pub(crate) fn verify(key: &CoseKey, msg: &[&[u8]], sig: &[u8]) -> Result<()> {
    let ok = match key {
        // Signature malleability (high-S): ECDSA admits (r, s) and
        // (r, n - s) for the same message. WebAuthn does not require
        // rejecting the high-S form, and webauthn-rs, WebAuthn4J and
        // Yubico java-webauthn-server accept both. The single-use
        // challenge makes the malleable variant useless for replay, so
        // either form is accepted here, on every curve.
        CoseKey::Es256(vk) => {
            EsSig::from_der(sig).is_ok_and(|s| vk.multipart_verify(msg, &s).is_ok())
        }
        CoseKey::Ed25519(vk) => ed25519_dalek::Signature::from_slice(sig)
            .is_ok_and(|s| vk.multipart_verify(msg, &s).is_ok()),
        CoseKey::Rs256(vk) => rsa_pkcs1v15(vk, msg, sig),
        #[cfg(feature = "pqc")]
        CoseKey::MlDsa(vk) => vk.verify(msg, sig),
        #[cfg(feature = "fully-specified")]
        CoseKey::Esp256(vk) => {
            EsSig::from_der(sig).is_ok_and(|s| vk.multipart_verify(msg, &s).is_ok())
        }
        #[cfg(feature = "fully-specified")]
        CoseKey::Ed25519Fs(vk) => ed25519_dalek::Signature::from_slice(sig)
            .is_ok_and(|s| vk.multipart_verify(msg, &s).is_ok()),
        #[cfg(feature = "es384")]
        CoseKey::Es384 { key, .. } => p384::ecdsa::Signature::from_der(sig)
            .is_ok_and(|s| key.multipart_verify(msg, &s).is_ok()),
        #[cfg(feature = "es512")]
        CoseKey::Es512 { key, .. } => p521::ecdsa::Signature::from_der(sig)
            .is_ok_and(|s| key.multipart_verify(msg, &s).is_ok()),
        // Ed448 hashes the message with SHAKE256 after R and A, and the
        // crate verifies only a whole message, so the parts are copied
        // into one buffer. R must be a canonical point encoding, which the
        // crate does not check.
        #[cfg(feature = "ed448")]
        CoseKey::Ed448 { key, .. } => {
            sig.get(..57)
                .and_then(|r| <&[u8; 57]>::try_from(r).ok())
                .is_some_and(crate::cose::ed448_canonical)
                && ed448_goldilocks::Signature::from_slice(sig)
                    .is_ok_and(|s| key.verify_raw(&s, &msg.concat()).is_ok())
        }
        #[cfg(feature = "rs384")]
        CoseKey::Rs384(vk) => rsa_pkcs1v15(vk, msg, sig),
        #[cfg(feature = "rs512")]
        CoseKey::Rs512(vk) => rsa_pkcs1v15(vk, msg, sig),
        #[cfg(feature = "rsa-pss")]
        CoseKey::Ps256(vk) => rsa_pss(vk, msg, sig),
        #[cfg(feature = "rsa-pss")]
        CoseKey::Ps384(vk) => rsa_pss(vk, msg, sig),
        #[cfg(feature = "rsa-pss")]
        CoseKey::Ps512(vk) => rsa_pss(vk, msg, sig),
    };
    if ok { Ok(()) } else { Err(Error::BadSignature) }
}

/// RSASSA-PKCS1-v1_5 verification with hash `D`, feeding `msg` part by
/// part.
fn rsa_pkcs1v15<D>(vk: &rsa::pkcs1v15::VerifyingKey<D>, msg: &[&[u8]], sig: &[u8]) -> bool
where
    D: sha2::Digest + sha2::digest::Update,
    rsa::pkcs1v15::VerifyingKey<D>: rsa::signature::DigestVerifier<D, rsa::pkcs1v15::Signature>,
{
    use rsa::signature::DigestVerifier as _;
    let feed = |d: &mut D| {
        msg.iter()
            .for_each(|part| sha2::digest::Update::update(d, part));
        Ok(())
    };
    rsa::pkcs1v15::Signature::try_from(sig).is_ok_and(|s| vk.verify_digest(feed, &s).is_ok())
}

/// RSASSA-PSS verification with hash `D`. `rsa::pss::VerifyingKey::new`
/// fixes MGF1 to `D` and the salt length to the output size of `D`, and
/// verification refuses any other salt length.
#[cfg(feature = "rsa-pss")]
fn rsa_pss<D>(vk: &rsa::pss::VerifyingKey<D>, msg: &[&[u8]], sig: &[u8]) -> bool
where
    D: sha2::Digest + sha2::digest::Update,
    rsa::pss::VerifyingKey<D>: rsa::signature::DigestVerifier<D, rsa::pss::Signature>,
{
    use rsa::signature::DigestVerifier as _;
    let feed = |d: &mut D| {
        msg.iter()
            .for_each(|part| sha2::digest::Update::update(d, part));
        Ok(())
    };
    rsa::pss::Signature::try_from(sig).is_ok_and(|s| vk.verify_digest(feed, &s).is_ok())
}

/// ML-DSA verifying key for one of the three FIPS 204 parameter sets.
/// Boxed because the decoded keys are 1-2.5 KiB.
#[cfg(feature = "pqc")]
#[derive(Debug, Clone)]
pub(crate) enum MlDsaKey {
    MlDsa44(Box<ml_dsa::VerifyingKey<ml_dsa::MlDsa44>>),
    MlDsa65(Box<ml_dsa::VerifyingKey<ml_dsa::MlDsa65>>),
    MlDsa87(Box<ml_dsa::VerifyingKey<ml_dsa::MlDsa87>>),
}

#[cfg(feature = "pqc")]
impl MlDsaKey {
    /// Decodes the AKP `pub` parameter for COSE algorithm `alg`. The key
    /// must be exactly the FIPS 204 encoded size for the parameter set
    /// (1312, 1952 or 2592 bytes).
    pub(crate) fn from_cose(alg: i64, public_key: &[u8]) -> Result<Self> {
        use crate::cose::{ALG_ML_DSA_44, ALG_ML_DSA_65, ALG_ML_DSA_87};
        fn decode<P: ml_dsa::MlDsaParams>(bytes: &[u8]) -> Result<Box<ml_dsa::VerifyingKey<P>>> {
            let encoded = ml_dsa::EncodedVerifyingKey::<P>::try_from(bytes)
                .map_err(|_| Error::Cbor("cose: ML-DSA public key has the wrong length".into()))?;
            Ok(Box::new(ml_dsa::VerifyingKey::decode(&encoded)))
        }
        match alg {
            ALG_ML_DSA_44 => decode(public_key).map(Self::MlDsa44),
            ALG_ML_DSA_65 => decode(public_key).map(Self::MlDsa65),
            ALG_ML_DSA_87 => decode(public_key).map(Self::MlDsa87),
            other => Err(Error::UnsupportedAlg(other)),
        }
    }

    pub(crate) fn alg(&self) -> i64 {
        use crate::cose::{ALG_ML_DSA_44, ALG_ML_DSA_65, ALG_ML_DSA_87};
        match self {
            Self::MlDsa44(_) => ALG_ML_DSA_44,
            Self::MlDsa65(_) => ALG_ML_DSA_65,
            Self::MlDsa87(_) => ALG_ML_DSA_87,
        }
    }

    /// Verifies a pure ML-DSA signature with the empty context string,
    /// which COSE (RFC 9964) requires.
    pub(crate) fn verify(&self, msg: &[&[u8]], sig: &[u8]) -> bool {
        fn check<P: ml_dsa::MlDsaParams>(
            vk: &ml_dsa::VerifyingKey<P>,
            msg: &[&[u8]],
            sig: &[u8],
        ) -> bool {
            ml_dsa::Signature::<P>::try_from(sig)
                .is_ok_and(|s| vk.multipart_verify(msg, &s).is_ok())
        }
        match self {
            Self::MlDsa44(vk) => check(vk, msg, sig),
            Self::MlDsa65(vk) => check(vk, msg, sig),
            Self::MlDsa87(vk) => check(vk, msg, sig),
        }
    }

    /// Verifies with context string `ctx`, for the test vectors that use
    /// contexts other than the empty one.
    #[cfg(test)]
    fn verify_with_context(&self, msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
        fn check<P: ml_dsa::MlDsaParams>(
            vk: &ml_dsa::VerifyingKey<P>,
            msg: &[u8],
            ctx: &[u8],
            sig: &[u8],
        ) -> bool {
            ml_dsa::Signature::<P>::try_from(sig)
                .is_ok_and(|s| vk.verify_with_context(msg, ctx, &s))
        }
        match self {
            Self::MlDsa44(vk) => check(vk, msg, ctx, sig),
            Self::MlDsa65(vk) => check(vk, msg, ctx, sig),
            Self::MlDsa87(vk) => check(vk, msg, ctx, sig),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::Signer as _;
    use p256::ecdsa::SigningKey as EsSigningKey;

    const MSG: &[u8] = b"hello passkey world";

    #[test]
    fn ed25519_round_trip() {
        let sk = ed25519_dalek::SigningKey::from_bytes(&[3u8; 32]);
        let key = CoseKey::Ed25519(sk.verifying_key());
        let sig = sk.sign(MSG).to_bytes();
        verify(&key, &[MSG], &sig).expect("good sig must verify");

        let mut bad = sig;
        bad[0] ^= 0x01;
        assert!(verify(&key, &[MSG], &bad).is_err());
        assert!(verify(&key, &[MSG], &sig[..63]).is_err(), "short signature");
    }

    #[test]
    fn es256_round_trip() {
        use p256::ecdsa::signature::Signer as _;
        let sk = EsSigningKey::from_bytes(&[5u8; 32].into()).unwrap();
        let key = CoseKey::Es256(*sk.verifying_key());
        let sig: EsSig = sk.sign(MSG);
        let der = sig.to_der().to_bytes().to_vec();
        verify(&key, &[MSG], &der).expect("good sig must verify");

        let mut bad = der;
        let n = bad.len();
        bad[n - 1] ^= 0x01;
        assert!(verify(&key, &[MSG], &bad).is_err());
        assert!(
            verify(&key, &[MSG], &sig.to_bytes()).is_err(),
            "raw r||s is not DER"
        );
    }

    /// C2SP Wycheproof RSASSA-PKCS1-v1_5 SHA-256 vectors (2048-bit keys)
    /// through the same key bounds and verify call as a COSE RS256 key.
    #[test]
    fn wycheproof_rs256() {
        let doc: serde_json::Value = serde_json::from_str(include_str!(
            "../tests/fixtures/wycheproof-rsa-2048-sha256.json"
        ))
        .unwrap();
        let mut checked = 0;
        for group in doc["testGroups"].as_array().unwrap() {
            let n = hex::decode(group["n"].as_str().unwrap()).unwrap();
            let e = hex::decode(group["e"].as_str().unwrap()).unwrap();
            let key = CoseKey::Rs256(Box::new(crate::cose::rsa_key(&n, &e).unwrap()));
            for case in group["tests"].as_array().unwrap() {
                let msg = hex::decode(case["msg"].as_str().unwrap()).unwrap();
                let sig = hex::decode(case["sig"].as_str().unwrap()).unwrap();
                let verified = verify(&key, &[&msg], &sig).is_ok();
                match case["result"].as_str().unwrap() {
                    "valid" => assert!(verified, "tcId {} must verify", case["tcId"]),
                    "invalid" => assert!(!verified, "tcId {} must not verify", case["tcId"]),
                    _ => {} // "acceptable": either outcome is allowed
                }
                checked += 1;
            }
        }
        assert_eq!(checked, 259);
    }

    /// COSE_Key bytes for `kty`/`alg` with the parameters in `params`.
    #[cfg(any(
        feature = "es384",
        feature = "es512",
        feature = "ed448",
        feature = "rs384",
        feature = "rs512",
        feature = "rsa-pss"
    ))]
    fn cose(kty: i64, alg: i64, params: Vec<(i64, ciborium::value::Value)>) -> CoseKey {
        use ciborium::value::Value;
        let mut entries = vec![
            (Value::from(1), Value::from(kty)),
            (Value::from(3), Value::from(alg)),
        ];
        entries.extend(params.into_iter().map(|(k, v)| (Value::from(k), v)));
        let mut out = Vec::new();
        ciborium::ser::into_writer(&Value::Map(entries), &mut out).unwrap();
        CoseKey::parse(&out).unwrap()
    }

    /// Runs every case of the trimmed C2SP Wycheproof file `json` through
    /// [`verify`] with the key `key` builds from each test group. Returns
    /// the number of cases.
    #[cfg(any(
        feature = "es384",
        feature = "es512",
        feature = "ed448",
        feature = "rs384",
        feature = "rs512",
        feature = "rsa-pss"
    ))]
    fn wycheproof(json: &str, key: impl Fn(&serde_json::Value) -> CoseKey) -> usize {
        let doc: serde_json::Value = serde_json::from_str(json).unwrap();
        let mut checked = 0;
        for group in doc["testGroups"].as_array().unwrap() {
            let key = key(group);
            for case in group["tests"].as_array().unwrap() {
                let msg = hex::decode(case["msg"].as_str().unwrap()).unwrap();
                let sig = hex::decode(case["sig"].as_str().unwrap()).unwrap();
                let verified = verify(&key, &[&msg], &sig).is_ok();
                match case["result"].as_str().unwrap() {
                    "valid" => assert!(verified, "tcId {} must verify", case["tcId"]),
                    "invalid" => assert!(!verified, "tcId {} must not verify", case["tcId"]),
                    _ => {} // "acceptable": either outcome is allowed
                }
                checked += 1;
            }
        }
        checked
    }

    /// EC2 key from a Wycheproof group's SEC1 uncompressed point.
    #[cfg(any(feature = "es384", feature = "es512"))]
    fn ec2(alg: i64, crv: i64) -> impl Fn(&serde_json::Value) -> CoseKey {
        move |group| {
            let point = hex::decode(group["key"].as_str().unwrap()).unwrap();
            let coord = (point.len() - 1) / 2;
            cose(
                2,
                alg,
                vec![
                    (-1, crv.into()),
                    (-2, point[1..=coord].to_vec().into()),
                    (-3, point[1 + coord..].to_vec().into()),
                ],
            )
        }
    }

    /// RSA key from a Wycheproof group's modulus and exponent.
    #[cfg(any(feature = "rs384", feature = "rs512", feature = "rsa-pss"))]
    fn rsa(alg: i64) -> impl Fn(&serde_json::Value) -> CoseKey {
        move |group| {
            let field = |name: &str| hex::decode(group[name].as_str().unwrap()).unwrap();
            cose(
                3,
                alg,
                vec![(-1, field("n").into()), (-2, field("e").into())],
            )
        }
    }

    /// C2SP Wycheproof ECDSA P-384 / SHA-384 vectors with DER signatures,
    /// through a COSE ES384 key.
    #[cfg(feature = "es384")]
    #[test]
    fn wycheproof_es384() {
        let json = include_str!("../tests/fixtures/wycheproof-ecdsa-p384-sha384.json");
        assert_eq!(wycheproof(json, ec2(-35, 2)), 504);
    }

    /// C2SP Wycheproof ECDSA P-521 / SHA-512 vectors with DER signatures,
    /// through a COSE ES512 key.
    #[cfg(feature = "es512")]
    #[test]
    fn wycheproof_es512() {
        let json = include_str!("../tests/fixtures/wycheproof-ecdsa-p521-sha512.json");
        assert_eq!(wycheproof(json, ec2(-36, 3)), 542);
    }

    /// C2SP Wycheproof Ed448 vectors through a COSE EdDSA key with crv
    /// Ed448.
    #[cfg(feature = "ed448")]
    #[test]
    fn wycheproof_ed448() {
        let json = include_str!("../tests/fixtures/wycheproof-ed448.json");
        let key = |group: &serde_json::Value| {
            let x = hex::decode(group["key"].as_str().unwrap()).unwrap();
            cose(1, -8, vec![(-1, 7.into()), (-2, x.into())])
        };
        assert_eq!(wycheproof(json, key), 87);
    }

    /// C2SP Wycheproof RSASSA-PKCS1-v1_5 SHA-384 vectors (2048-bit key).
    #[cfg(feature = "rs384")]
    #[test]
    fn wycheproof_rs384() {
        let json = include_str!("../tests/fixtures/wycheproof-rsa-2048-sha384.json");
        assert_eq!(wycheproof(json, rsa(-258)), 258);
    }

    /// C2SP Wycheproof RSASSA-PKCS1-v1_5 SHA-512 vectors (2048-bit keys,
    /// e = 65537 and e = 3).
    #[cfg(feature = "rs512")]
    #[test]
    fn wycheproof_rs512() {
        let json = include_str!("../tests/fixtures/wycheproof-rsa-2048-sha512.json");
        assert_eq!(wycheproof(json, rsa(-259)), 259);
    }

    /// C2SP Wycheproof RSASSA-PSS vectors with MGF1 over the same hash and
    /// a salt as long as the hash: SHA-256 (2048-bit key), SHA-384
    /// (2048-bit key) and SHA-512 (4096-bit key).
    #[cfg(feature = "rsa-pss")]
    #[test]
    fn wycheproof_pss() {
        let ps256 = include_str!("../tests/fixtures/wycheproof-rsa-pss-2048-sha256-32.json");
        let ps384 = include_str!("../tests/fixtures/wycheproof-rsa-pss-2048-sha384-48.json");
        let ps512 = include_str!("../tests/fixtures/wycheproof-rsa-pss-4096-sha512-64.json");
        assert_eq!(wycheproof(ps256, rsa(-37)), 108);
        assert_eq!(wycheproof(ps384, rsa(-38)), 141);
        assert_eq!(wycheproof(ps512, rsa(-39)), 179);
    }

    /// PS256 requires a 32-byte salt: the signatures the Wycheproof
    /// SHA-256 file with an empty salt marks valid are all refused.
    #[cfg(feature = "rsa-pss")]
    #[test]
    fn pss_refuses_other_salt_lengths() {
        let doc: serde_json::Value = serde_json::from_str(include_str!(
            "../tests/fixtures/wycheproof-rsa-pss-2048-sha256-0.json"
        ))
        .unwrap();
        let group = &doc["testGroups"][0];
        let key = rsa(-37)(group);
        let mut valid_with_salt_0 = 0;
        for case in group["tests"].as_array().unwrap() {
            let msg = hex::decode(case["msg"].as_str().unwrap()).unwrap();
            let sig = hex::decode(case["sig"].as_str().unwrap()).unwrap();
            if case["result"] == "valid" {
                assert!(
                    verify(&key, &[&msg], &sig).is_err(),
                    "tcId {}",
                    case["tcId"]
                );
                valid_with_salt_0 += 1;
            }
        }
        assert_eq!(valid_with_salt_0, 61);
    }

    /// NIST ACVP ML-DSA sigVer vectors (FIPS 204, external interface, pure
    /// mode) for ML-DSA-44, ML-DSA-65 and ML-DSA-87.
    #[cfg(feature = "pqc")]
    #[test]
    fn acvp_ml_dsa_sigver() {
        use crate::cose::{ALG_ML_DSA_44, ALG_ML_DSA_65, ALG_ML_DSA_87};
        let doc: serde_json::Value =
            serde_json::from_str(include_str!("../tests/fixtures/ml-dsa-acvp-sigver.json"))
                .unwrap();
        let cases = doc["tests"].as_array().unwrap();
        for case in cases {
            let field = |name: &str| hex::decode(case[name].as_str().unwrap()).unwrap();
            let alg = match case["parameterSet"].as_str().unwrap() {
                "ML-DSA-44" => ALG_ML_DSA_44,
                "ML-DSA-65" => ALG_ML_DSA_65,
                "ML-DSA-87" => ALG_ML_DSA_87,
                other => panic!("unknown parameter set {other}"),
            };
            let key = MlDsaKey::from_cose(alg, &field("pk")).unwrap();
            let verified =
                key.verify_with_context(&field("message"), &field("context"), &field("signature"));
            assert_eq!(
                verified,
                case["testPassed"].as_bool().unwrap(),
                "tcId {}",
                case["tcId"]
            );
            // The COSE path always uses the empty context.
            if case["context"].as_str().unwrap().is_empty() {
                let result = verify(
                    &CoseKey::MlDsa(key),
                    &[&field("message")],
                    &field("signature"),
                );
                assert_eq!(result.is_ok(), verified, "tcId {} via verify", case["tcId"]);
            }
        }
        assert_eq!(cases.len(), 9);
    }
}
