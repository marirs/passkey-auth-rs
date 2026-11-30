//! Policy and attestation-chain helpers on verified entries.

mod support;

use passkey_auth_mds::{Aaguid, CertLevel, Error, Policy, Rejection, Status, is_acceptable};
use support::*;

fn meta(entries_json: serde_json::Value) -> passkey_auth_mds::Metadata {
    let p = pki();
    let blob = sign(
        &payload(1, "2099-01-01", entries_json),
        &Signer_::Es(p.leaf_key.clone()),
        &[&p.leaf, &p.inter.der],
    );
    passkey_auth_mds::MdsBlob::verify(blob.as_bytes(), &p.anchor(), now()).unwrap()
}

#[test]
fn policy_levels_and_statuses() {
    let m = meta(entries(&[]));
    let ok = m.get(&AAGUID.parse().unwrap()).unwrap(); // L1 then L2
    let revoked = m
        .get(&"99999999-2222-3333-4444-555555555555".parse().unwrap())
        .unwrap();
    assert_eq!(is_acceptable(ok, &Policy::default()), Ok(()));
    assert_eq!(
        is_acceptable(ok, &Policy::with_min_certification(CertLevel::L2)),
        Ok(())
    );
    assert_eq!(
        is_acceptable(ok, &Policy::with_min_certification(CertLevel::L3)),
        Err(Rejection::Certification {
            required: CertLevel::L3,
            found: Some(CertLevel::L2)
        })
    );
    assert_eq!(
        is_acceptable(revoked, &Policy::default()),
        Err(Rejection::Status(Status::Revoked))
    );
    // A custom policy that tolerates nothing but certified entries.
    let none = Policy {
        reject: vec![],
        min_certification: Some(CertLevel::L1),
    };
    assert!(is_acceptable(revoked, &none).is_err());
}

#[test]
fn compromise_statuses_are_refused() {
    for s in [
        "ATTESTATION_KEY_COMPROMISE",
        "USER_VERIFICATION_BYPASS",
        "USER_KEY_REMOTE_COMPROMISE",
        "USER_KEY_PHYSICAL_COMPROMISE",
    ] {
        let m = meta(
            serde_json::json!([{"aaguid": AAGUID, "statusReports": [{"status": "FIDO_CERTIFIED_L1"}, {"status": s}]}]),
        );
        let e = m.get(&AAGUID.parse().unwrap()).unwrap();
        assert!(is_acceptable(e, &Policy::default()).is_err(), "{s}");
    }
}

#[test]
fn attestation_chain_against_entry_roots() {
    let att_root = root("Vendor Root", 0x55, VALID);
    let att_sub = sub_ca(&att_root, "Vendor CA", 0x56, None, VALID);
    let (_, att_leaf) = leaf_es256(&att_sub, "Authenticator", VALID);
    let m = meta(serde_json::json!([{"aaguid": AAGUID, "metadataStatement": {
        "attestationRootCertificates": [base64_std(&att_root.der), "not base64 !!"]}}]));
    let e = m.get(&AAGUID.parse::<Aaguid>().unwrap()).unwrap();
    assert_eq!(
        e.check_attestation_chain(&[&att_leaf, &att_sub.der], now()),
        Ok(())
    );
    // The leaf alone, issued by an intermediate that is not an entry root.
    assert_eq!(
        e.check_attestation_chain(&[&att_leaf], now()),
        Err(Error::UntrustedChain)
    );
    // A chain from another vendor.
    let other = root("Other", 0x66, VALID);
    let (_, ol) = leaf_es256(&other, "X", VALID);
    assert_eq!(
        e.check_attestation_chain(&[&ol], now()),
        Err(Error::UntrustedChain)
    );
    // Expired at the given time.
    assert_eq!(
        e.check_attestation_chain(&[&att_leaf, &att_sub.der], at(1000)),
        Err(Error::CertificateNotValid)
    );
    // Garbage and empty chains are errors, not panics.
    assert!(
        e.check_attestation_chain(&[b"junk".as_slice()], now())
            .is_err()
    );
    assert!(e.check_attestation_chain::<&[u8]>(&[], now()).is_err());
}

#[test]
fn attestation_root_need_not_carry_ca_constraints() {
    // Many authenticator roots omit basicConstraints; the BLOB root may not.
    let (rk, rder) = leaf_with(&root("Anchor Maker", 0x11, VALID), "Bare Root", vec![]);
    let bare = Ca {
        key: rk,
        cn: "Bare Root".into(),
        der: rder,
    };
    // `leaf_with` is signed by another root, not self-signed: pin it directly instead.
    let (_, att_leaf) = leaf_es256(&bare, "Authenticator", VALID);
    let m = meta(serde_json::json!([{"aaguid": AAGUID, "metadataStatement": {
        "attestationRootCertificates": [base64_std(&bare.der)]}}]));
    let e = m.get(&AAGUID.parse().unwrap()).unwrap();
    assert_eq!(e.check_attestation_chain(&[&att_leaf], now()), Ok(()));
}

#[test]
fn entry_without_roots() {
    let m = meta(serde_json::json!([{"aaguid": AAGUID}]));
    let e = m.get(&AAGUID.parse().unwrap()).unwrap();
    assert_eq!(
        e.check_attestation_chain(&[b"x".as_slice()], now()),
        Err(Error::NoAttestationRoots)
    );
}

#[test]
fn key_identifier_lookup() {
    let m = meta(
        serde_json::json!([{"attestationCertificateKeyIdentifiers": ["AB12cd"], "statusReports": []}]),
    );
    assert!(m.get_by_key_identifier("ab12CD").is_some());
    assert!(m.get_by_key_identifier("ab12ce").is_none());
}

fn base64_std(b: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(b)
}
