//! A throwaway PKI and BLOB signer for the tests. Keys are derived from fixed
//! seeds or the RSA fixture shared with `passkey-auth`; none is a real key.
#![allow(dead_code)]

use std::str::FromStr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use p256::ecdsa::{DerSignature, SigningKey};
use rsa::pkcs8::{DecodePrivateKey, EncodePublicKey};
use rsa::signature::{SignatureEncoding, Signer};
use x509_cert::TbsCertificate;
use x509_cert::builder::profile::BuilderProfile;
use x509_cert::builder::{Builder, CertificateBuilder};
use x509_cert::der::asn1::OctetString;
use x509_cert::der::{Decode, Encode};
use x509_cert::ext::Extension;
use x509_cert::ext::pkix::{BasicConstraints, KeyUsage, KeyUsages};
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::{SubjectPublicKeyInfo, SubjectPublicKeyInfoOwned, SubjectPublicKeyInfoRef};
use x509_cert::time::{Time, Validity};

pub const RSA_2048: &[u8] = include_bytes!("../fixtures/rsa-2048-test-key.pk8.der");

/// The clock of every test.
pub fn now() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(1_800_000_000)
}

pub fn at(delta_days: i64) -> SystemTime {
    let d = Duration::from_secs(delta_days.unsigned_abs() * 86_400);
    if delta_days < 0 { now() - d } else { now() + d }
}

/// `not_before..not_after` in days relative to [`now`].
pub type Span = (i64, i64);
pub const VALID: Span = (-30, 365);

fn validity((nb, na): Span) -> Validity {
    Validity::new(
        Time::try_from(at(nb)).unwrap(),
        Time::try_from(at(na)).unwrap(),
    )
}

struct Prof {
    subject: Name,
    issuer: Name,
    exts: Vec<Extension>,
}

impl BuilderProfile for Prof {
    fn get_issuer(&self, _s: &Name) -> Name {
        self.issuer.clone()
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
        Ok(self.exts.clone())
    }
}

pub fn ext(oid: &str, critical: bool, value: Vec<u8>) -> Extension {
    Extension {
        extn_id: x509_cert::der::oid::ObjectIdentifier::new_unwrap(oid),
        critical,
        extn_value: OctetString::new(value).unwrap(),
    }
}

pub fn basic_constraints(ca: bool, path_len: Option<u8>) -> Extension {
    let v = BasicConstraints {
        ca,
        path_len_constraint: path_len,
    };
    ext("2.5.29.19", true, v.to_der().unwrap())
}

pub fn key_cert_sign() -> Extension {
    ext(
        "2.5.29.15",
        true,
        KeyUsage(KeyUsages::KeyCertSign.into()).to_der().unwrap(),
    )
}

pub fn ca_exts(path_len: Option<u8>) -> Vec<Extension> {
    vec![basic_constraints(true, path_len), key_cert_sign()]
}

/// A certificate authority with a P-256 key.
pub struct Ca {
    pub key: SigningKey,
    pub cn: String,
    pub der: Vec<u8>,
}

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32].into()).unwrap()
}

fn spki_of(k: &SigningKey) -> SubjectPublicKeyInfoOwned {
    SubjectPublicKeyInfo::from_key(k.verifying_key()).unwrap()
}

fn issue(
    subject: &str,
    issuer: &str,
    spki: SubjectPublicKeyInfoOwned,
    signer: &SigningKey,
    exts: Vec<Extension>,
    span: Span,
    serial: u32,
) -> Vec<u8> {
    let p = Prof {
        subject: Name::from_str(&format!("CN={subject}")).unwrap(),
        issuer: Name::from_str(&format!("CN={issuer}")).unwrap(),
        exts,
    };
    CertificateBuilder::new(p, SerialNumber::from(serial), validity(span), spki)
        .unwrap()
        .build::<_, DerSignature>(signer)
        .unwrap()
        .to_der()
        .unwrap()
}

/// A self-signed root.
pub fn root(cn: &str, seed: u8, span: Span) -> Ca {
    let k = key(seed);
    let der = issue(cn, cn, spki_of(&k), &k, ca_exts(None), span, 1);
    Ca {
        key: k,
        cn: cn.into(),
        der,
    }
}

/// An intermediate CA signed by `parent`.
pub fn sub_ca(parent: &Ca, cn: &str, seed: u8, path_len: Option<u8>, span: Span) -> Ca {
    let k = key(seed);
    let der = issue(
        cn,
        &parent.cn,
        spki_of(&k),
        &parent.key,
        ca_exts(path_len),
        span,
        2,
    );
    Ca {
        key: k,
        cn: cn.into(),
        der,
    }
}

/// A P-256 leaf; the signing key is returned with the DER.
pub fn leaf_es256(parent: &Ca, cn: &str, span: Span) -> (SigningKey, Vec<u8>) {
    let k = key(0x77);
    let der = issue(
        cn,
        &parent.cn,
        spki_of(&k),
        &parent.key,
        vec![basic_constraints(false, None)],
        span,
        3,
    );
    (k, der)
}

/// An RSA-2048 leaf.
pub fn leaf_rs256(parent: &Ca, cn: &str, span: Span) -> (rsa::PrivateKey, Vec<u8>) {
    let k = rsa::PrivateKey::from_pkcs8_der(RSA_2048).unwrap();
    let spki = SubjectPublicKeyInfoOwned::from_der(
        k.to_public_key().to_public_key_der().unwrap().as_bytes(),
    )
    .unwrap();
    let der = issue(
        cn,
        &parent.cn,
        spki,
        &parent.key,
        vec![basic_constraints(false, None)],
        span,
        4,
    );
    (k, der)
}

/// A leaf with an arbitrary extension list.
pub fn leaf_with(parent: &Ca, cn: &str, exts: Vec<Extension>) -> (SigningKey, Vec<u8>) {
    let k = key(0x77);
    let der = issue(cn, &parent.cn, spki_of(&k), &parent.key, exts, VALID, 5);
    (k, der)
}

// ---- BLOB building ---------------------------------------------------

/// The ES256 or RS256 key a BLOB is signed with.
pub enum Signer_ {
    Es(SigningKey),
    Rs(rsa::PrivateKey),
}

/// A minimal MDS3 payload.
pub fn payload(no: u64, next_update: &str, entries: serde_json::Value) -> String {
    serde_json::json!({"legalHeader":"test","no":no,"nextUpdate":next_update,"entries":entries})
        .to_string()
}

pub const AAGUID: &str = "11111111-2222-3333-4444-555555555555";

pub fn entries(roots: &[&[u8]]) -> serde_json::Value {
    let roots: Vec<String> = roots.iter().map(|r| STANDARD.encode(r)).collect();
    serde_json::json!([
        {"aaguid": AAGUID,
         "metadataStatement": {"description": "Test key", "authenticatorVersion": 3, "protocolFamily": "fido2",
            "attestationRootCertificates": roots, "keyProtection": ["hardware"],
            "userVerificationDetails": [[{"userVerificationMethod": "passcode_internal"}]], "icon": "data:image/png;base64,AA=="},
         "statusReports": [
            {"status": "FIDO_CERTIFIED_L1", "effectiveDate": "2022-01-01"},
            {"status": "FIDO_CERTIFIED_L2", "effectiveDate": "2023-06-30"}]},
        {"aaguid": "99999999-2222-3333-4444-555555555555",
         "statusReports": [{"status": "REVOKED", "effectiveDate": "2024-02-02"}]}
    ])
}

/// Signs `payload` as a JWS with `x5c`, `chain_der` leaf first.
pub fn sign(payload: &str, signer: &Signer_, chain_der: &[&[u8]]) -> String {
    let alg = match signer {
        Signer_::Es(_) => "ES256",
        Signer_::Rs(_) => "RS256",
    };
    let x5c: Vec<String> = chain_der.iter().map(|c| STANDARD.encode(c)).collect();
    let header = serde_json::json!({"alg": alg, "typ": "JWT", "x5c": x5c}).to_string();
    sign_with_header(&header, payload.as_bytes(), signer)
}

pub fn sign_with_header(header_json: &str, payload: &[u8], signer: &Signer_) -> String {
    let input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(header_json),
        URL_SAFE_NO_PAD.encode(payload)
    );
    let sig = match signer {
        Signer_::Es(k) => {
            let s: p256::ecdsa::Signature = k.sign(input.as_bytes());
            s.to_bytes().to_vec()
        }
        Signer_::Rs(k) => {
            let sk = rsa::pkcs1v15::SigningKey::<sha2::Sha256>::new(k.clone());
            sk.sign(input.as_bytes()).to_bytes().to_vec()
        }
    };
    format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig))
}

/// A complete fixture: root, intermediate, ES256 leaf.
pub struct Pki {
    pub root: Ca,
    pub inter: Ca,
    pub leaf_key: SigningKey,
    pub leaf: Vec<u8>,
}

pub fn pki() -> Pki {
    let root = root("Test Root", 0x11, VALID);
    let inter = sub_ca(&root, "Test Intermediate", 0x22, None, VALID);
    let (leaf_key, leaf) = leaf_es256(&inter, "Test MDS Signer", VALID);
    Pki {
        root,
        inter,
        leaf_key,
        leaf,
    }
}

impl Pki {
    pub fn anchor(&self) -> passkey_auth_mds::TrustAnchor {
        passkey_auth_mds::TrustAnchor::from_der(&[&self.root.der]).unwrap()
    }
    /// A valid BLOB, ES256, chain leaf + intermediate.
    pub fn blob(&self, no: u64) -> String {
        let p = payload(no, "2099-01-01", entries(&[&self.root.der]));
        sign(
            &p,
            &Signer_::Es(self.leaf_key.clone()),
            &[&self.leaf, &self.inter.der],
        )
    }
}
