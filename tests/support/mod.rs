//! Synthetic authenticator shared by the conformance tests, the
//! allocation test and the benchmarks. It produces the bytes a real
//! authenticator and browser would: COSE keys, authenticator data,
//! attestationObjects, clientDataJSON, assertion signatures and
//! attestation certificates.

#![allow(dead_code)] // each test binary uses a different subset

use std::str::FromStr;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use ciborium::value::Value as Cbor;
use rsa::pkcs8::DecodePrivateKey;
use rsa::traits::PublicKeyParts;
use sha2::{Digest, Sha256};
use x509_cert::builder::profile::BuilderProfile;
use x509_cert::builder::{Builder, CertificateBuilder};
use x509_cert::certificate::TbsCertificate;
use x509_cert::der::Encode;
use x509_cert::ext::Extension;
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::{SubjectPublicKeyInfo, SubjectPublicKeyInfoRef};
use x509_cert::time::Validity;

use passkey_auth::{
    AuthenticationChallenge, AuthenticationResponse, RegistrationChallenge, RegistrationResponse,
};

pub const RP_ID: &str = "example.com";
pub const ORIGIN: &str = "https://example.com";

pub const FLAG_UP: u8 = 1 << 0;
pub const FLAG_UV: u8 = 1 << 2;
pub const FLAG_BE: u8 = 1 << 3;
pub const FLAG_BS: u8 = 1 << 4;
pub const FLAG_AT: u8 = 1 << 6;
pub const FLAG_ED: u8 = 1 << 7;

/// Test-only RSA keys (PKCS#8 DER). They sign synthetic credentials and
/// attestation certificates and protect nothing.
pub const RSA_1024: &[u8] = include_bytes!("../fixtures/rsa-1024-test-key.pk8.der");
pub const RSA_2048: &[u8] = include_bytes!("../fixtures/rsa-2048-test-key.pk8.der");
pub const RSA_4096: &[u8] = include_bytes!("../fixtures/rsa-4096-test-key.pk8.der");
pub const RSA_8192: &[u8] = include_bytes!("../fixtures/rsa-8192-test-key.pk8.der");

/// Signature algorithm of a synthetic credential.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Alg {
    Es256,
    EdDsa,
    Rs256,
    #[cfg(feature = "pqc")]
    MlDsa44,
    #[cfg(feature = "pqc")]
    MlDsa65,
    #[cfg(feature = "pqc")]
    MlDsa87,
    #[cfg(feature = "fully-specified")]
    Esp256,
    #[cfg(feature = "fully-specified")]
    Ed25519,
    #[cfg(feature = "es384")]
    Es384,
    #[cfg(all(feature = "es384", feature = "fully-specified"))]
    Esp384,
    #[cfg(feature = "es512")]
    Es512,
    #[cfg(all(feature = "es512", feature = "fully-specified"))]
    Esp512,
    /// Ed448 declared as EdDSA (-8) with crv Ed448.
    #[cfg(feature = "ed448")]
    Ed448EdDsa,
    /// Ed448 declared as Ed448 (-53).
    #[cfg(all(feature = "ed448", feature = "fully-specified"))]
    Ed448,
    #[cfg(feature = "rs384")]
    Rs384,
    #[cfg(feature = "rs512")]
    Rs512,
    #[cfg(feature = "rsa-pss")]
    Ps256,
    #[cfg(feature = "rsa-pss")]
    Ps384,
    #[cfg(feature = "rsa-pss")]
    Ps512,
}

impl Alg {
    pub const CLASSICAL: [Alg; 3] = [Alg::Es256, Alg::EdDsa, Alg::Rs256];
    #[cfg(feature = "pqc")]
    pub const ML_DSA: [Alg; 3] = [Alg::MlDsa44, Alg::MlDsa65, Alg::MlDsa87];

    /// The optional algorithms other than ML-DSA this build compiles.
    pub const OPTIONAL: &[Alg] = &[
        #[cfg(feature = "fully-specified")]
        Alg::Esp256,
        #[cfg(feature = "fully-specified")]
        Alg::Ed25519,
        #[cfg(feature = "es384")]
        Alg::Es384,
        #[cfg(all(feature = "es384", feature = "fully-specified"))]
        Alg::Esp384,
        #[cfg(feature = "es512")]
        Alg::Es512,
        #[cfg(all(feature = "es512", feature = "fully-specified"))]
        Alg::Esp512,
        #[cfg(feature = "ed448")]
        Alg::Ed448EdDsa,
        #[cfg(all(feature = "ed448", feature = "fully-specified"))]
        Alg::Ed448,
        #[cfg(feature = "rs384")]
        Alg::Rs384,
        #[cfg(feature = "rs512")]
        Alg::Rs512,
        #[cfg(feature = "rsa-pss")]
        Alg::Ps256,
        #[cfg(feature = "rsa-pss")]
        Alg::Ps384,
        #[cfg(feature = "rsa-pss")]
        Alg::Ps512,
    ];

    /// Every algorithm this build supports.
    pub fn all() -> Vec<Alg> {
        let algs = Self::CLASSICAL.to_vec();
        #[cfg(feature = "pqc")]
        let algs = [algs, Self::ML_DSA.to_vec()].concat();
        [algs, Self::OPTIONAL.to_vec()].concat()
    }

    /// `true` for the RSA algorithms, whose deterministic keys all come
    /// from the same test key.
    pub fn is_rsa(self) -> bool {
        self.cose() <= -257 || (-39..=-37).contains(&self.cose())
    }

    pub fn name(self) -> &'static str {
        match self {
            Alg::Es256 => "ES256",
            Alg::EdDsa => "EdDSA",
            Alg::Rs256 => "RS256",
            #[cfg(feature = "pqc")]
            Alg::MlDsa44 => "ML-DSA-44",
            #[cfg(feature = "pqc")]
            Alg::MlDsa65 => "ML-DSA-65",
            #[cfg(feature = "pqc")]
            Alg::MlDsa87 => "ML-DSA-87",
            #[cfg(feature = "fully-specified")]
            Alg::Esp256 => "ESP256",
            #[cfg(feature = "fully-specified")]
            Alg::Ed25519 => "Ed25519",
            #[cfg(feature = "es384")]
            Alg::Es384 => "ES384",
            #[cfg(all(feature = "es384", feature = "fully-specified"))]
            Alg::Esp384 => "ESP384",
            #[cfg(feature = "es512")]
            Alg::Es512 => "ES512",
            #[cfg(all(feature = "es512", feature = "fully-specified"))]
            Alg::Esp512 => "ESP512",
            #[cfg(feature = "ed448")]
            Alg::Ed448EdDsa => "EdDSA-Ed448",
            #[cfg(all(feature = "ed448", feature = "fully-specified"))]
            Alg::Ed448 => "Ed448",
            #[cfg(feature = "rs384")]
            Alg::Rs384 => "RS384",
            #[cfg(feature = "rs512")]
            Alg::Rs512 => "RS512",
            #[cfg(feature = "rsa-pss")]
            Alg::Ps256 => "PS256",
            #[cfg(feature = "rsa-pss")]
            Alg::Ps384 => "PS384",
            #[cfg(feature = "rsa-pss")]
            Alg::Ps512 => "PS512",
        }
    }

    /// COSE algorithm identifier.
    pub fn cose(self) -> i64 {
        match self {
            Alg::Es256 => -7,
            Alg::EdDsa => -8,
            Alg::Rs256 => -257,
            #[cfg(feature = "pqc")]
            Alg::MlDsa44 => -48,
            #[cfg(feature = "pqc")]
            Alg::MlDsa65 => -49,
            #[cfg(feature = "pqc")]
            Alg::MlDsa87 => -50,
            #[cfg(feature = "fully-specified")]
            Alg::Esp256 => -9,
            #[cfg(feature = "fully-specified")]
            Alg::Ed25519 => -19,
            #[cfg(feature = "es384")]
            Alg::Es384 => -35,
            #[cfg(all(feature = "es384", feature = "fully-specified"))]
            Alg::Esp384 => -51,
            #[cfg(feature = "es512")]
            Alg::Es512 => -36,
            #[cfg(all(feature = "es512", feature = "fully-specified"))]
            Alg::Esp512 => -52,
            #[cfg(feature = "ed448")]
            Alg::Ed448EdDsa => -8,
            #[cfg(all(feature = "ed448", feature = "fully-specified"))]
            Alg::Ed448 => -53,
            #[cfg(feature = "rs384")]
            Alg::Rs384 => -258,
            #[cfg(feature = "rs512")]
            Alg::Rs512 => -259,
            #[cfg(feature = "rsa-pss")]
            Alg::Ps256 => -37,
            #[cfg(feature = "rsa-pss")]
            Alg::Ps384 => -38,
            #[cfg(feature = "rsa-pss")]
            Alg::Ps512 => -39,
        }
    }
}

/// A relying party with every optional algorithm this build compiles
/// turned on.
pub fn webauthn_all() -> passkey_auth::Webauthn {
    let wa = passkey_auth::Webauthn::new(RP_ID, "Example", ORIGIN);
    #[cfg(feature = "pqc")]
    let wa = wa.allow_ml_dsa(true);
    #[cfg(feature = "es384")]
    let wa = wa.allow_es384(true);
    #[cfg(feature = "es512")]
    let wa = wa.allow_es512(true);
    #[cfg(feature = "ed448")]
    let wa = wa.allow_ed448(true);
    #[cfg(feature = "rs384")]
    let wa = wa.allow_rs384(true);
    #[cfg(feature = "rs512")]
    let wa = wa.allow_rs512(true);
    #[cfg(feature = "rsa-pss")]
    let wa = wa.allow_rsa_pss(true);
    #[cfg(feature = "fully-specified")]
    let wa = wa.allow_fully_specified(true);
    wa
}

/// A private key of any supported algorithm.
pub enum Key {
    Es256(p256::ecdsa::SigningKey),
    EdDsa(ed25519_dalek::SigningKey),
    Rs256(Box<rsa::pkcs1v15::SigningKey<Sha256>>),
    #[cfg(feature = "pqc")]
    MlDsa44(Box<ml_dsa::SigningKey<ml_dsa::MlDsa44>>),
    #[cfg(feature = "pqc")]
    MlDsa65(Box<ml_dsa::SigningKey<ml_dsa::MlDsa65>>),
    #[cfg(feature = "pqc")]
    MlDsa87(Box<ml_dsa::SigningKey<ml_dsa::MlDsa87>>),
    /// A P-256 key declared as ESP256.
    #[cfg(feature = "fully-specified")]
    Esp256(p256::ecdsa::SigningKey),
    /// An Ed25519 key declared as Ed25519 (-19).
    #[cfg(feature = "fully-specified")]
    Ed25519(ed25519_dalek::SigningKey),
    /// A P-384 key and the algorithm it declares (ES384 or ESP384).
    #[cfg(feature = "es384")]
    P384(p384::ecdsa::SigningKey, Alg),
    /// A P-521 key and the algorithm it declares (ES512 or ESP512).
    #[cfg(feature = "es512")]
    P521(Box<p521::ecdsa::SigningKey>, Alg),
    /// An Ed448 key and the algorithm it declares (EdDSA or Ed448).
    #[cfg(feature = "ed448")]
    Ed448(Box<ed448_goldilocks::SigningKey>, Alg),
    /// An RSA key and the algorithm it signs with (RS384, RS512, PS256,
    /// PS384 or PS512).
    #[cfg(any(feature = "rs384", feature = "rs512", feature = "rsa-pss"))]
    Rsa(Box<rsa::PrivateKey>, Alg),
}

/// RSA test key `pkcs8_der` signing with `alg` (RS384, RS512 or PS*).
#[cfg(any(feature = "rs384", feature = "rs512", feature = "rsa-pss"))]
pub fn rsa_key_for(pkcs8_der: &[u8], alg: Alg) -> Key {
    let private = rsa::PrivateKey::from_pkcs8_der(pkcs8_der).expect("RSA test key");
    Key::Rsa(Box::new(private), alg)
}

/// The P-256 key that signs the certificates of the other key types.
pub fn issuer_key() -> p256::ecdsa::SigningKey {
    p256::ecdsa::SigningKey::from_bytes(&[0x11; 32].into()).expect("p256")
}

pub fn rsa_key(pkcs8_der: &[u8]) -> Key {
    let private = rsa::PrivateKey::from_pkcs8_der(pkcs8_der).expect("RSA test key");
    Key::Rs256(Box::new(rsa::pkcs1v15::SigningKey::new(private)))
}

impl Key {
    /// Deterministic key for `alg` derived from `seed` (RS256 uses the
    /// 2048-bit test key).
    pub fn new(alg: Alg, seed: u8) -> Self {
        match alg {
            Alg::Es256 => {
                Key::Es256(p256::ecdsa::SigningKey::from_bytes(&[seed; 32].into()).expect("p256"))
            }
            Alg::EdDsa => Key::EdDsa(ed25519_dalek::SigningKey::from_bytes(&[seed; 32])),
            Alg::Rs256 => rsa_key(RSA_2048),
            #[cfg(feature = "pqc")]
            Alg::MlDsa44 => {
                Key::MlDsa44(Box::new(ml_dsa::SigningKey::from_seed(&[seed; 32].into())))
            }
            #[cfg(feature = "pqc")]
            Alg::MlDsa65 => {
                Key::MlDsa65(Box::new(ml_dsa::SigningKey::from_seed(&[seed; 32].into())))
            }
            #[cfg(feature = "pqc")]
            Alg::MlDsa87 => {
                Key::MlDsa87(Box::new(ml_dsa::SigningKey::from_seed(&[seed; 32].into())))
            }
            #[cfg(feature = "fully-specified")]
            Alg::Esp256 => {
                Key::Esp256(p256::ecdsa::SigningKey::from_bytes(&[seed; 32].into()).expect("p256"))
            }
            #[cfg(feature = "fully-specified")]
            Alg::Ed25519 => Key::Ed25519(ed25519_dalek::SigningKey::from_bytes(&[seed; 32])),
            #[cfg(feature = "es384")]
            Alg::Es384 => p384_key(seed, alg),
            #[cfg(all(feature = "es384", feature = "fully-specified"))]
            Alg::Esp384 => p384_key(seed, alg),
            #[cfg(feature = "es512")]
            Alg::Es512 => p521_key(seed, alg),
            #[cfg(all(feature = "es512", feature = "fully-specified"))]
            Alg::Esp512 => p521_key(seed, alg),
            #[cfg(feature = "ed448")]
            Alg::Ed448EdDsa => ed448_key(seed, alg),
            #[cfg(all(feature = "ed448", feature = "fully-specified"))]
            Alg::Ed448 => ed448_key(seed, alg),
            #[cfg(feature = "rs384")]
            Alg::Rs384 => rsa_key_for(RSA_2048, alg),
            #[cfg(feature = "rs512")]
            Alg::Rs512 => rsa_key_for(RSA_2048, alg),
            #[cfg(feature = "rsa-pss")]
            Alg::Ps256 | Alg::Ps384 | Alg::Ps512 => rsa_key_for(RSA_2048, alg),
        }
    }

    pub fn alg(&self) -> Alg {
        match self {
            Key::Es256(_) => Alg::Es256,
            Key::EdDsa(_) => Alg::EdDsa,
            Key::Rs256(_) => Alg::Rs256,
            #[cfg(feature = "pqc")]
            Key::MlDsa44(_) => Alg::MlDsa44,
            #[cfg(feature = "pqc")]
            Key::MlDsa65(_) => Alg::MlDsa65,
            #[cfg(feature = "pqc")]
            Key::MlDsa87(_) => Alg::MlDsa87,
            #[cfg(feature = "fully-specified")]
            Key::Esp256(_) => Alg::Esp256,
            #[cfg(feature = "fully-specified")]
            Key::Ed25519(_) => Alg::Ed25519,
            #[cfg(feature = "es384")]
            Key::P384(_, alg) => *alg,
            #[cfg(feature = "es512")]
            Key::P521(_, alg) => *alg,
            #[cfg(feature = "ed448")]
            Key::Ed448(_, alg) => *alg,
            #[cfg(any(feature = "rs384", feature = "rs512", feature = "rsa-pss"))]
            Key::Rsa(_, alg) => *alg,
        }
    }

    /// COSE_Key encoding of the public key.
    pub fn cose_public_key(&self) -> Vec<u8> {
        let (kty, params) = match self {
            Key::Es256(sk) => (
                2,
                ec2_params(1, sk.verifying_key().to_sec1_point(false).as_bytes()),
            ),
            Key::EdDsa(sk) => (
                1,
                vec![
                    (int(-1), int(6)),
                    (int(-2), Cbor::Bytes(sk.verifying_key().to_bytes().to_vec())),
                ],
            ),
            Key::Rs256(sk) => {
                let private: &rsa::PrivateKey = sk.as_ref().as_ref();
                (3, rsa_params(private))
            }
            #[cfg(feature = "pqc")]
            Key::MlDsa44(sk) => (7, vec![(int(-1), Cbor::Bytes(ml_dsa_pub(sk.as_ref())))]),
            #[cfg(feature = "pqc")]
            Key::MlDsa65(sk) => (7, vec![(int(-1), Cbor::Bytes(ml_dsa_pub(sk.as_ref())))]),
            #[cfg(feature = "pqc")]
            Key::MlDsa87(sk) => (7, vec![(int(-1), Cbor::Bytes(ml_dsa_pub(sk.as_ref())))]),
            #[cfg(feature = "fully-specified")]
            Key::Esp256(sk) => (
                2,
                ec2_params(1, sk.verifying_key().to_sec1_point(false).as_bytes()),
            ),
            #[cfg(feature = "fully-specified")]
            Key::Ed25519(sk) => (
                1,
                vec![
                    (int(-1), int(6)),
                    (int(-2), Cbor::Bytes(sk.verifying_key().to_bytes().to_vec())),
                ],
            ),
            #[cfg(feature = "es384")]
            Key::P384(sk, _) => (
                2,
                ec2_params(2, sk.verifying_key().to_sec1_point(false).as_bytes()),
            ),
            #[cfg(feature = "es512")]
            Key::P521(sk, _) => (
                2,
                ec2_params(3, sk.verifying_key().to_sec1_point(false).as_bytes()),
            ),
            #[cfg(feature = "ed448")]
            Key::Ed448(sk, _) => (
                1,
                vec![
                    (int(-1), int(7)),
                    (int(-2), Cbor::Bytes(sk.verifying_key().to_bytes().to_vec())),
                ],
            ),
            #[cfg(any(feature = "rs384", feature = "rs512", feature = "rsa-pss"))]
            Key::Rsa(sk, _) => (3, rsa_params(&**sk)),
        };
        let mut entries = vec![(int(1), int(kty)), (int(3), int(self.alg().cose()))];
        entries.extend(params);
        cbor(&Cbor::Map(entries))
    }

    /// Signs `msg` with the WebAuthn signature encoding of the algorithm
    /// (DER for ECDSA, raw bytes otherwise).
    pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
        use rsa::signature::{SignatureEncoding, Signer};
        match self {
            Key::Es256(sk) => {
                let sig: p256::ecdsa::Signature = sk.sign(msg);
                sig.to_der().to_bytes().to_vec()
            }
            Key::EdDsa(sk) => sk.sign(msg).to_bytes().to_vec(),
            Key::Rs256(sk) => sk.sign(msg).to_vec(),
            #[cfg(feature = "pqc")]
            Key::MlDsa44(sk) => sk.sign(msg).encode().to_vec(),
            #[cfg(feature = "pqc")]
            Key::MlDsa65(sk) => sk.sign(msg).encode().to_vec(),
            #[cfg(feature = "pqc")]
            Key::MlDsa87(sk) => sk.sign(msg).encode().to_vec(),
            #[cfg(feature = "fully-specified")]
            Key::Esp256(sk) => {
                let sig: p256::ecdsa::Signature = sk.sign(msg);
                sig.to_der().to_bytes().to_vec()
            }
            #[cfg(feature = "fully-specified")]
            Key::Ed25519(sk) => sk.sign(msg).to_bytes().to_vec(),
            #[cfg(feature = "es384")]
            Key::P384(sk, _) => {
                let sig: p384::ecdsa::Signature = sk.sign(msg);
                sig.to_der().to_bytes().to_vec()
            }
            #[cfg(feature = "es512")]
            Key::P521(sk, _) => {
                let sig: p521::ecdsa::Signature = sk.sign(msg);
                sig.to_der().to_bytes().to_vec()
            }
            #[cfg(feature = "ed448")]
            Key::Ed448(sk, _) => sk.sign_raw(msg).to_bytes().to_vec(),
            #[cfg(any(feature = "rs384", feature = "rs512", feature = "rsa-pss"))]
            Key::Rsa(sk, alg) => rsa_sign(sk, *alg, msg),
        }
    }
}

/// EC2 parameters (crv, x, y) from a SEC1 uncompressed point.
fn ec2_params(crv: i64, sec1: &[u8]) -> Vec<(Cbor, Cbor)> {
    let coord = (sec1.len() - 1) / 2;
    vec![
        (int(-1), int(crv)),
        (int(-2), Cbor::Bytes(sec1[1..=coord].to_vec())),
        (int(-3), Cbor::Bytes(sec1[1 + coord..].to_vec())),
    ]
}

/// RSA parameters (n, e).
fn rsa_params(public: &impl PublicKeyParts) -> Vec<(Cbor, Cbor)> {
    vec![
        (
            int(-1),
            Cbor::Bytes(public.n().to_be_bytes_trimmed_vartime().to_vec()),
        ),
        (
            int(-2),
            Cbor::Bytes(public.e().to_be_bytes_trimmed_vartime().to_vec()),
        ),
    ]
}

#[cfg(feature = "es384")]
fn p384_key(seed: u8, alg: Alg) -> Key {
    Key::P384(
        p384::ecdsa::SigningKey::from_bytes(&[seed; 48].into()).expect("p384"),
        alg,
    )
}

#[cfg(feature = "es512")]
fn p521_key(seed: u8, alg: Alg) -> Key {
    // The top byte stays below the P-521 group order's 0x01.
    let mut secret = [seed; 66];
    secret[0] = 0;
    Key::P521(
        Box::new(p521::ecdsa::SigningKey::from_slice(&secret).expect("p521")),
        alg,
    )
}

#[cfg(feature = "ed448")]
fn ed448_key(seed: u8, alg: Alg) -> Key {
    let secret = ed448_goldilocks::SecretKey::from([seed; 57]);
    Key::Ed448(Box::new(ed448_goldilocks::SigningKey::from(&secret)), alg)
}

/// Signs with the RSA algorithm `alg`; PSS uses a random salt as long as
/// the hash.
#[cfg(any(feature = "rs384", feature = "rs512", feature = "rsa-pss"))]
pub fn rsa_sign(sk: &rsa::PrivateKey, alg: Alg, msg: &[u8]) -> Vec<u8> {
    #[cfg(feature = "rsa-pss")]
    use rsa::signature::RandomizedSigner;
    use rsa::signature::SignatureEncoding;
    #[cfg(any(feature = "rs384", feature = "rs512"))]
    use rsa::signature::Signer;
    let sk = sk.clone();
    match alg {
        #[cfg(feature = "rs384")]
        Alg::Rs384 => rsa::pkcs1v15::SigningKey::<sha2::Sha384>::new(sk)
            .sign(msg)
            .to_vec(),
        #[cfg(feature = "rs512")]
        Alg::Rs512 => rsa::pkcs1v15::SigningKey::<sha2::Sha512>::new(sk)
            .sign(msg)
            .to_vec(),
        #[cfg(feature = "rsa-pss")]
        Alg::Ps256 => rsa::pss::SigningKey::<Sha256>::new(sk)
            .sign_with_rng(&mut rand::rng(), msg)
            .to_vec(),
        #[cfg(feature = "rsa-pss")]
        Alg::Ps384 => rsa::pss::SigningKey::<sha2::Sha384>::new(sk)
            .sign_with_rng(&mut rand::rng(), msg)
            .to_vec(),
        #[cfg(feature = "rsa-pss")]
        Alg::Ps512 => rsa::pss::SigningKey::<sha2::Sha512>::new(sk)
            .sign_with_rng(&mut rand::rng(), msg)
            .to_vec(),
        other => panic!("{} is not an optional RSA algorithm", other.name()),
    }
}

#[cfg(feature = "pqc")]
fn ml_dsa_pub<P: ml_dsa::MlDsaParams>(sk: &ml_dsa::SigningKey<P>) -> Vec<u8> {
    use ml_dsa::Keypair;
    sk.verifying_key().encode().to_vec()
}

/// One credential on a synthetic authenticator.
pub struct Authenticator {
    pub key: Key,
    pub credential_id: Vec<u8>,
    pub counter: u32,
    /// Flag bits for every authenticator data this authenticator emits
    /// (AT is added for registration).
    pub flags: u8,
    pub aaguid: [u8; 16],
}

pub fn cbor(value: &Cbor) -> Vec<u8> {
    let mut out = Vec::new();
    ciborium::ser::into_writer(value, &mut out).expect("CBOR encode");
    out
}

pub fn int(n: i64) -> Cbor {
    Cbor::Integer(n.into())
}

pub fn text(s: &str) -> Cbor {
    Cbor::Text(s.into())
}

impl Authenticator {
    /// Creates a credential with a deterministic key derived from `seed`.
    pub fn new(alg: Alg, seed: u8) -> Self {
        Self::with_key(Key::new(alg, seed), seed)
    }

    pub fn with_key(key: Key, seed: u8) -> Self {
        Self {
            credential_id: format!("credential-{}-{seed}", key.alg().name()).into_bytes(),
            key,
            counter: 0,
            flags: FLAG_UP | FLAG_UV,
            aaguid: [0; 16],
        }
    }

    pub fn alg(&self) -> Alg {
        self.key.alg()
    }

    pub fn cose_public_key(&self) -> Vec<u8> {
        self.key.cose_public_key()
    }

    pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
        self.key.sign(msg)
    }

    /// Authenticator data for registration: flags | AT, then the
    /// attested credential data.
    pub fn registration_auth_data(&self) -> Vec<u8> {
        let mut data = Sha256::digest(RP_ID.as_bytes()).to_vec();
        data.push(self.flags | FLAG_AT);
        data.extend_from_slice(&self.counter.to_be_bytes());
        data.extend_from_slice(&self.aaguid);
        data.extend_from_slice(&(self.credential_id.len() as u16).to_be_bytes());
        data.extend_from_slice(&self.credential_id);
        data.extend_from_slice(&self.cose_public_key());
        data
    }

    /// Authenticator data for an assertion with the given counter.
    pub fn assertion_auth_data(&self, counter: u32) -> Vec<u8> {
        let mut data = Sha256::digest(RP_ID.as_bytes()).to_vec();
        data.push(self.flags);
        data.extend_from_slice(&counter.to_be_bytes());
        data
    }

    /// `fmt: "none"` attestationObject around `auth_data`.
    pub fn none_attestation(auth_data: Vec<u8>) -> Vec<u8> {
        attestation_object("none", Cbor::Map(Vec::new()), auth_data)
    }

    /// `fmt: "packed"` self-attestation signed with the credential key.
    pub fn packed_self_attestation(&self, auth_data: Vec<u8>, client_data: &[u8]) -> Vec<u8> {
        let sig = self.sign(&signed_message(&auth_data, client_data));
        let stmt = Cbor::Map(vec![
            (text("alg"), int(self.alg().cose())),
            (text("sig"), Cbor::Bytes(sig)),
        ]);
        attestation_object("packed", stmt, auth_data)
    }

    /// Registration response for `challenge` with `fmt: "none"`.
    pub fn register(&self, challenge: &RegistrationChallenge) -> RegistrationResponse {
        let client_data = client_data_json("webauthn.create", &challenge.challenge, ORIGIN);
        registration_response(
            &self.credential_id,
            Self::none_attestation(self.registration_auth_data()),
            &client_data,
        )
    }

    /// Registration response for `challenge` with packed self-attestation.
    pub fn register_packed_self(&self, challenge: &RegistrationChallenge) -> RegistrationResponse {
        let client_data = client_data_json("webauthn.create", &challenge.challenge, ORIGIN);
        let attestation = self.packed_self_attestation(self.registration_auth_data(), &client_data);
        registration_response(&self.credential_id, attestation, &client_data)
    }

    /// Assertion for `challenge`; advances the counter by one.
    pub fn assert(&mut self, challenge: &AuthenticationChallenge) -> AuthenticationResponse {
        self.counter += 1;
        let auth_data = self.assertion_auth_data(self.counter);
        self.assertion_with(&challenge.challenge, auth_data)
    }

    /// Assertion over caller-supplied authenticator data.
    pub fn assertion_with(
        &self,
        challenge_b64: &str,
        auth_data: Vec<u8>,
    ) -> AuthenticationResponse {
        let client_data = client_data_json("webauthn.get", challenge_b64, ORIGIN);
        self.assertion_over(auth_data, &client_data)
    }

    /// Assertion over caller-supplied authenticator data and client data.
    pub fn assertion_over(&self, auth_data: Vec<u8>, client_data: &[u8]) -> AuthenticationResponse {
        let sig = self.sign(&signed_message(&auth_data, client_data));
        AuthenticationResponse {
            id: B64URL.encode(&self.credential_id),
            authenticator_data: B64URL.encode(&auth_data),
            signature: B64URL.encode(sig),
            client_data_json: B64URL.encode(client_data),
            user_handle: None,
        }
    }
}

/// `authData || SHA-256(clientDataJSON)`.
pub fn signed_message(auth_data: &[u8], client_data: &[u8]) -> Vec<u8> {
    let mut msg = auth_data.to_vec();
    msg.extend_from_slice(&Sha256::digest(client_data));
    msg
}

pub fn attestation_object(fmt: &str, att_stmt: Cbor, auth_data: Vec<u8>) -> Vec<u8> {
    cbor(&Cbor::Map(vec![
        (text("fmt"), text(fmt)),
        (text("attStmt"), att_stmt),
        (text("authData"), Cbor::Bytes(auth_data)),
    ]))
}

pub fn client_data_json(kind: &str, challenge_b64: &str, origin: &str) -> Vec<u8> {
    client_data_json_with(kind, challenge_b64, origin, r#","crossOrigin":false"#)
}

/// clientDataJSON with `extra` appended inside the object.
pub fn client_data_json_with(
    kind: &str,
    challenge_b64: &str,
    origin: &str,
    extra: &str,
) -> Vec<u8> {
    format!(r#"{{"type":"{kind}","challenge":"{challenge_b64}","origin":"{origin}"{extra}}}"#)
        .into_bytes()
}

pub fn registration_response(
    credential_id: &[u8],
    attestation_object: Vec<u8>,
    client_data: &[u8],
) -> RegistrationResponse {
    RegistrationResponse {
        id: B64URL.encode(credential_id),
        transports: vec!["internal".into()],
        attestation_object: B64URL.encode(attestation_object),
        client_data_json: B64URL.encode(client_data),
    }
}

// ---------- attestation certificates ----------------------------------------

/// The subject WebAuthn-3 §8.2.1 asks of a `packed` attestation cert.
pub const PACKED_SUBJECT: &str =
    "CN=passkey-auth test attestation,OU=Authenticator Attestation,O=passkey-auth,C=US";

/// Self-issued certificate profile that adds only `extensions`.
pub struct TestProfile {
    pub subject: Name,
    pub extensions: Vec<Extension>,
}

impl BuilderProfile for TestProfile {
    fn get_issuer(&self, subject: &Name) -> Name {
        subject.clone()
    }
    fn get_subject(&self) -> Name {
        self.subject.clone()
    }
    fn build_extensions(
        &self,
        _spk: SubjectPublicKeyInfoRef<'_>,
        _issuer_spk: SubjectPublicKeyInfoRef<'_>,
        _tbs: &TbsCertificate,
    ) -> x509_cert::builder::Result<Vec<Extension>> {
        Ok(self.extensions.clone())
    }
}

/// FIDO AAGUID extension (OCTET STRING wrapping a 16-byte OCTET STRING).
pub fn aaguid_extension(aaguid: [u8; 16], critical: bool) -> Extension {
    let mut inner = vec![0x04, 0x10];
    inner.extend_from_slice(&aaguid);
    Extension {
        extn_id: x509_cert::der::oid::ObjectIdentifier::new_unwrap("1.3.6.1.4.1.45724.1.1.4"),
        critical,
        extn_value: x509_cert::der::asn1::OctetString::new(inner).expect("octet string"),
    }
}

/// Basic Constraints extension with the given CA bit.
pub fn basic_constraints(ca: bool) -> Extension {
    let value = x509_cert::ext::pkix::BasicConstraints {
        ca,
        path_len_constraint: None,
    };
    Extension {
        extn_id: const_oid::db::rfc5280::ID_CE_BASIC_CONSTRAINTS,
        critical: true,
        extn_value: x509_cert::der::asn1::OctetString::new(value.to_der().expect("DER"))
            .expect("octet string"),
    }
}

/// DER certificate for `key`: self-signed for ES256 and RS256 keys,
/// signed by [`issuer_key`] for the other key types (this crate reads the
/// leaf key only, never the certificate signature).
pub fn certificate(key: &Key, subject: &str, extensions: Vec<Extension>) -> Vec<u8> {
    let profile = TestProfile {
        subject: Name::from_str(subject).expect("name"),
        extensions,
    };
    let validity = Validity::from_now(Duration::from_secs(3600)).expect("validity");
    let serial = SerialNumber::from(1u32);
    let cert = match key {
        Key::Es256(sk) => {
            let spki = SubjectPublicKeyInfo::from_key(sk.verifying_key()).expect("spki");
            CertificateBuilder::new(profile, serial, validity, spki)
                .expect("builder")
                .build::<_, p256::ecdsa::DerSignature>(sk)
                .expect("build")
        }
        Key::Rs256(sk) => {
            use rsa::signature::Keypair;
            let spki = SubjectPublicKeyInfo::from_key(&sk.verifying_key()).expect("spki");
            CertificateBuilder::new(profile, serial, validity, spki)
                .expect("builder")
                .build::<_, rsa::pkcs1v15::Signature>(sk.as_ref())
                .expect("build")
        }
        other => {
            let spki = other_spki(other);
            CertificateBuilder::new(profile, serial, validity, spki)
                .expect("builder")
                .build::<_, p256::ecdsa::DerSignature>(&issuer_key())
                .expect("build")
        }
    };
    cert.to_der().expect("cert DER")
}

/// Subject public key info of a key type other than ES256 and RS256.
#[allow(unreachable_code, unused_variables)]
fn other_spki(key: &Key) -> x509_cert::spki::SubjectPublicKeyInfoOwned {
    match key {
        #[cfg(feature = "fully-specified")]
        Key::Esp256(sk) => SubjectPublicKeyInfo::from_key(sk.verifying_key()).expect("spki"),
        #[cfg(feature = "es384")]
        Key::P384(sk, _) => SubjectPublicKeyInfo::from_key(sk.verifying_key()).expect("spki"),
        #[cfg(feature = "es512")]
        Key::P521(sk, _) => SubjectPublicKeyInfo::from_key(sk.verifying_key()).expect("spki"),
        #[cfg(feature = "ed448")]
        Key::Ed448(sk, _) => SubjectPublicKeyInfo::from_key(&sk.verifying_key()).expect("spki"),
        #[cfg(any(feature = "rs384", feature = "rs512", feature = "rsa-pss"))]
        Key::Rsa(sk, _) => {
            let public: &rsa::PublicKey = sk.as_ref().as_ref();
            SubjectPublicKeyInfo::from_key(public).expect("spki")
        }
        _ => panic!("no certificate support for {}", key.alg().name()),
    }
}

/// `fmt: "packed"` with `x5c`, signed by `cert_key` with COSE alg `alg`.
pub fn packed_x5c_attestation(
    auth_data: Vec<u8>,
    client_data: &[u8],
    cert_key: &Key,
    alg: i64,
    x5c: Vec<Vec<u8>>,
) -> Vec<u8> {
    let sig = cert_key.sign(&signed_message(&auth_data, client_data));
    let stmt = Cbor::Map(vec![
        (text("alg"), int(alg)),
        (text("sig"), Cbor::Bytes(sig)),
        (
            text("x5c"),
            Cbor::Array(x5c.into_iter().map(Cbor::Bytes).collect()),
        ),
    ]);
    attestation_object("packed", stmt, auth_data)
}
