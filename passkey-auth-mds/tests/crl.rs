//! Revocation against caller-supplied CRLs (feature `crl`).
#![cfg(feature = "crl")]

mod support;

use std::str::FromStr;

use passkey_auth_mds::{Error, MdsBlob, VerifyOptions};
use support::*;
use x509_cert::crl::{CertificateList, RevokedCert, TbsCertList};
use x509_cert::der::Encode;
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::AlgorithmIdentifierOwned;
use x509_cert::time::Time;

/// A CRL issued by `issuer` listing `revoked` serials, current over `span`.
fn crl(issuer: &Ca, signer: &p256::ecdsa::SigningKey, revoked: &[u32], span: Span) -> Vec<u8> {
    use p256::ecdsa::signature::Signer;
    let alg = AlgorithmIdentifierOwned {
        oid: const_oid::db::rfc5912::ECDSA_WITH_SHA_256,
        parameters: None,
    };
    let list = revoked
        .iter()
        .map(|s| RevokedCert {
            serial_number: SerialNumber::from(*s),
            revocation_date: Time::try_from(at(-5)).unwrap(),
            crl_entry_extensions: None,
        })
        .collect::<Vec<_>>();
    let tbs = TbsCertList {
        version: x509_cert::certificate::Version::V2,
        signature: alg.clone(),
        issuer: Name::from_str(&format!("CN={}", issuer.cn)).unwrap(),
        this_update: Time::try_from(at(span.0)).unwrap(),
        next_update: Some(Time::try_from(at(span.1)).unwrap()),
        revoked_certificates: (!list.is_empty()).then_some(list),
        crl_extensions: None,
    };
    let sig: p256::ecdsa::DerSignature = signer.sign(&tbs.to_der().unwrap());
    CertificateList {
        tbs_cert_list: tbs,
        signature_algorithm: alg,
        signature: x509_cert::der::asn1::BitString::from_bytes(sig.as_bytes()).unwrap(),
    }
    .to_der()
    .unwrap()
}

fn run(p: &Pki, crls: Vec<Vec<u8>>, require: bool) -> Result<(), Error> {
    let opts = VerifyOptions::default().crls(crls, require);
    MdsBlob::verify_with(p.blob(1).as_bytes(), &p.anchor(), now(), &opts).map(|_| ())
}

// The leaf has serial 3 and the intermediate serial 2 (see support).

#[test]
fn revoked_leaf() {
    let p = pki();
    let c = crl(&p.inter, &p.inter.key, &[3], (-1, 30));
    assert_eq!(run(&p, vec![c], false), Err(Error::CertificateRevoked));
}

#[test]
fn revoked_intermediate() {
    let p = pki();
    let c = crl(&p.root, &p.root.key, &[2], (-1, 30));
    assert_eq!(run(&p, vec![c], false), Err(Error::CertificateRevoked));
}

#[test]
fn clean_crls_pass_and_satisfy_require() {
    let p = pki();
    let a = crl(&p.inter, &p.inter.key, &[99], (-1, 30));
    let b = crl(&p.root, &p.root.key, &[], (-1, 30));
    assert_eq!(run(&p, vec![a.clone(), b], true), Ok(()));
    // Without a CRL for the intermediate, `require` fails; without `require` it passes.
    assert!(matches!(run(&p, vec![a.clone()], true), Err(Error::Crl(_))));
    assert_eq!(run(&p, vec![a], false), Ok(()));
    assert_eq!(run(&p, vec![], false), Ok(()));
}

#[test]
fn stale_or_forged_or_malformed_crls() {
    let p = pki();
    let stale = crl(&p.inter, &p.inter.key, &[], (-60, -30));
    assert_eq!(
        run(&p, vec![stale], false),
        Err(Error::Crl("CRL is not current"))
    );
    let forger = p256::ecdsa::SigningKey::from_bytes(&[0x5a; 32].into()).unwrap();
    let forged = crl(&p.inter, &forger, &[], (-1, 30));
    assert_eq!(
        run(&p, vec![forged], false),
        Err(Error::Crl("CRL signature does not verify"))
    );
    assert_eq!(
        run(&p, vec![b"junk".to_vec()], false),
        Err(Error::Crl("malformed CRL"))
    );
}
