//! BLOB verification: one positive path per algorithm and the refusals.

mod support;

use passkey_auth_mds::{Aaguid, Date, Error, MdsBlob, TrustAnchor, VerifyOptions};
use support::*;

fn verify(blob: &str, p: &Pki) -> Result<passkey_auth_mds::Metadata, Error> {
    MdsBlob::verify(blob.as_bytes(), &p.anchor(), now())
}

#[test]
fn es256_blob_verifies_and_looks_up() {
    let p = pki();
    let m = verify(&p.blob(7), &p).unwrap();
    assert_eq!(m.no(), 7);
    assert_eq!(m.next_update(), "2099-01-01".parse::<Date>().unwrap());
    assert_eq!(m.entries().len(), 2);
    let e = m.get(&AAGUID.parse::<Aaguid>().unwrap()).unwrap();
    let st = e.metadata_statement.as_ref().unwrap();
    assert_eq!(st.description.as_deref(), Some("Test key"));
    assert_eq!(st.authenticator_version, Some(3));
    assert_eq!(st.key_protection, ["hardware"]);
    assert_eq!(
        st.user_verification_details[0][0]
            .user_verification_method
            .as_deref(),
        Some("passcode_internal")
    );
    assert!(st.icon.as_deref().unwrap().starts_with("data:image/png"));
    assert_eq!(
        e.latest_status()
            .unwrap()
            .effective_date
            .unwrap()
            .to_string(),
        "2023-06-30"
    );
    assert!(m.get(&Aaguid([0; 16])).is_none());
}

#[test]
fn rs256_blob_verifies() {
    let p = pki();
    let (k, leaf) = leaf_rs256(&p.inter, "RSA signer", VALID);
    let blob = sign(
        &payload(1, "2099-01-01", entries(&[])),
        &Signer_::Rs(k),
        &[&leaf, &p.inter.der],
    );
    assert_eq!(verify(&blob, &p).unwrap().no(), 1);
}

#[test]
fn chain_may_include_the_root() {
    let p = pki();
    let blob = sign(
        &payload(1, "2099-01-01", entries(&[])),
        &Signer_::Es(p.leaf_key.clone()),
        &[&p.leaf, &p.inter.der, &p.root.der],
    );
    assert!(verify(&blob, &p).is_ok());
}

#[test]
fn bad_signature() {
    let p = pki();
    let blob = p.blob(1);
    let mut parts: Vec<&str> = blob.split('.').collect();
    let flipped = format!(
        "{}{}",
        &parts[2][..parts[2].len() - 2],
        if parts[2].ends_with("AA") { "BB" } else { "AA" }
    );
    parts[2] = &flipped;
    assert_eq!(
        verify(&parts.join("."), &p).unwrap_err(),
        Error::BadSignature
    );
}

#[test]
fn signed_by_a_different_key() {
    let p = pki();
    let other = leaf_with(&p.inter, "x", vec![]).0; // same seed: use a different key below
    let _ = other;
    let wrong = p256::ecdsa::SigningKey::from_bytes(&[0x42; 32].into()).unwrap();
    let blob = sign(
        &payload(1, "2099-01-01", entries(&[])),
        &Signer_::Es(wrong),
        &[&p.leaf, &p.inter.der],
    );
    assert_eq!(verify(&blob, &p).unwrap_err(), Error::BadSignature);
}

#[test]
fn tampered_payload() {
    let p = pki();
    let good = p.blob(1);
    let parts: Vec<&str> = good.split('.').collect();
    let evil = base64_url(&payload(1, "2099-01-01", serde_json::json!([])));
    let tampered = format!("{}.{}.{}", parts[0], evil, parts[2]);
    assert_eq!(verify(&tampered, &p).unwrap_err(), Error::BadSignature);
}

fn base64_url(s: &str) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(s)
}

#[test]
fn wrong_root() {
    let p = pki();
    let other = root("Other Root", 0x99, VALID);
    let anchor = TrustAnchor::from_der(&[&other.der]).unwrap();
    assert_eq!(
        MdsBlob::verify(p.blob(1).as_bytes(), &anchor, now()).unwrap_err(),
        Error::UntrustedChain
    );
    // The pinned FIDO root does not vouch for a test CA either.
    assert_eq!(
        MdsBlob::verify(p.blob(1).as_bytes(), &TrustAnchor::fido_root(), now()).unwrap_err(),
        Error::UntrustedChain
    );
}

#[test]
fn same_subject_but_different_key_is_not_the_root() {
    let p = pki();
    let impostor = root("Test Root", 0x98, VALID); // same name, other key
    let anchor = TrustAnchor::from_der(&[&impostor.der]).unwrap();
    assert!(MdsBlob::verify(p.blob(1).as_bytes(), &anchor, now()).is_err());
}

#[test]
fn chain_that_does_not_reach_the_root() {
    let p = pki();
    // Missing intermediate: leaf alone is issued by the intermediate, not the root.
    let blob = sign(
        &payload(1, "2099-01-01", entries(&[])),
        &Signer_::Es(p.leaf_key.clone()),
        &[&p.leaf],
    );
    assert_eq!(verify(&blob, &p).unwrap_err(), Error::UntrustedChain);
    // Out of order.
    let blob = sign(
        &payload(1, "2099-01-01", entries(&[])),
        &Signer_::Es(p.leaf_key.clone()),
        &[&p.inter.der, &p.leaf],
    );
    assert!(verify(&blob, &p).is_err());
}

#[test]
fn expired_and_not_yet_valid_certificates() {
    let root = root("R", 0x11, VALID);
    let sub = sub_ca(&root, "I", 0x22, None, VALID);
    for span in [(-400, -10), (10, 400)] {
        let (k, leaf) = leaf_es256(&sub, "L", span);
        let blob = sign(
            &payload(1, "2099-01-01", entries(&[])),
            &Signer_::Es(k),
            &[&leaf, &sub.der],
        );
        let anchor = TrustAnchor::from_der(&[&root.der]).unwrap();
        assert_eq!(
            MdsBlob::verify(blob.as_bytes(), &anchor, now()).unwrap_err(),
            Error::CertificateNotValid
        );
    }
    // An expired intermediate.
    let old = sub_ca(&root, "Old", 0x23, None, (-400, -10));
    let (k, leaf) = leaf_es256(&old, "L", VALID);
    let blob = sign(
        &payload(1, "2099-01-01", entries(&[])),
        &Signer_::Es(k),
        &[&leaf, &old.der],
    );
    let anchor = TrustAnchor::from_der(&[&root.der]).unwrap();
    assert_eq!(
        MdsBlob::verify(blob.as_bytes(), &anchor, now()).unwrap_err(),
        Error::CertificateNotValid
    );
    // The same BLOB is fine when the clock is inside the window.
    assert!(MdsBlob::verify(p_blob_ok(&root).as_bytes(), &anchor, now()).is_ok());
}

fn p_blob_ok(root: &Ca) -> String {
    let sub = sub_ca(root, "I", 0x22, None, VALID);
    let (k, leaf) = leaf_es256(&sub, "L", VALID);
    sign(
        &payload(1, "2099-01-01", entries(&[])),
        &Signer_::Es(k),
        &[&leaf, &sub.der],
    )
}

#[test]
fn intermediate_must_be_a_ca() {
    let root = root("R", 0x11, VALID);
    // An end-entity certificate (no CA bit) acting as issuer.
    let k = p256::ecdsa::SigningKey::from_bytes(&[0x33; 32].into()).unwrap();
    let (_, plain) = leaf_with(&root, "NotACa", vec![basic_constraints(false, None)]);
    let _ = (k, plain);
    let fake = fake_issuer(&root);
    let (lk, leaf) = leaf_es256(&fake, "L", VALID);
    let blob = sign(
        &payload(1, "2099-01-01", entries(&[])),
        &Signer_::Es(lk),
        &[&leaf, &fake.der],
    );
    let anchor = TrustAnchor::from_der(&[&root.der]).unwrap();
    let err = MdsBlob::verify(blob.as_bytes(), &anchor, now()).unwrap_err();
    assert!(
        matches!(err, Error::Certificate(m) if m.contains("not a CA")),
        "{err:?}"
    );
}

/// A certificate signed by `root` whose basicConstraints say CA:FALSE, with a known key.
fn fake_issuer(root: &Ca) -> Ca {
    let (k, der) = leaf_with(root, "Fake Issuer", vec![basic_constraints(false, None)]);
    Ca {
        key: k,
        cn: "Fake Issuer".into(),
        der,
    }
}

#[test]
fn path_length_constraint_is_enforced() {
    let root = root("R", 0x11, VALID);
    let a = sub_ca(&root, "A", 0x22, Some(0), VALID);
    let b = sub_ca(&a, "B", 0x23, None, VALID);
    let (k, leaf) = leaf_es256(&b, "L", VALID);
    let blob = sign(
        &payload(1, "2099-01-01", entries(&[])),
        &Signer_::Es(k),
        &[&leaf, &b.der, &a.der],
    );
    let anchor = TrustAnchor::from_der(&[&root.der]).unwrap();
    let err = MdsBlob::verify(blob.as_bytes(), &anchor, now()).unwrap_err();
    assert!(
        matches!(err, Error::Certificate(m) if m.contains("pathLen")),
        "{err:?}"
    );
}

#[test]
fn unknown_critical_extension_is_refused() {
    let root = root("R", 0x11, VALID);
    let sub = sub_ca(&root, "I", 0x22, None, VALID);
    let (k, leaf) = leaf_with(
        &sub,
        "L",
        vec![
            basic_constraints(false, None),
            ext("1.3.6.1.4.1.99999.1", true, vec![5, 0]),
        ],
    );
    let blob = sign(
        &payload(1, "2099-01-01", entries(&[])),
        &Signer_::Es(k),
        &[&leaf, &sub.der],
    );
    let anchor = TrustAnchor::from_der(&[&root.der]).unwrap();
    let err = MdsBlob::verify(blob.as_bytes(), &anchor, now()).unwrap_err();
    assert!(
        matches!(err, Error::Certificate(m) if m.contains("critical")),
        "{err:?}"
    );
}

#[test]
fn next_update_in_the_past() {
    let p = pki();
    let blob = sign(
        &payload(1, "2001-01-01", entries(&[])),
        &Signer_::Es(p.leaf_key.clone()),
        &[&p.leaf, &p.inter.der],
    );
    assert_eq!(verify(&blob, &p).unwrap_err(), Error::BlobExpired);
    // On the day itself it still passes: now is 2027-01-15.
    let blob = sign(
        &payload(1, "2027-01-15", entries(&[])),
        &Signer_::Es(p.leaf_key.clone()),
        &[&p.leaf, &p.inter.der],
    );
    assert!(verify(&blob, &p).is_ok());
}

#[test]
fn serial_must_not_go_backwards() {
    let p = pki();
    let opts = |n| VerifyOptions::default().previous_no(n);
    let blob = p.blob(5);
    assert!(MdsBlob::verify_with(blob.as_bytes(), &p.anchor(), now(), &opts(5)).is_ok());
    assert!(MdsBlob::verify_with(blob.as_bytes(), &p.anchor(), now(), &opts(4)).is_ok());
    assert_eq!(
        MdsBlob::verify_with(blob.as_bytes(), &p.anchor(), now(), &opts(6)).unwrap_err(),
        Error::SerialRollback {
            got: 5,
            previous: 6
        }
    );
}

#[test]
fn oversized_input() {
    let p = pki();
    let blob = p.blob(1);
    let opts = VerifyOptions::default().max_blob_bytes(blob.len() - 1);
    assert_eq!(
        MdsBlob::verify_with(blob.as_bytes(), &p.anchor(), now(), &opts).unwrap_err(),
        Error::TooLarge {
            limit: blob.len() - 1
        }
    );
    let opts = VerifyOptions::default().max_blob_bytes(blob.len());
    assert!(MdsBlob::verify_with(blob.as_bytes(), &p.anchor(), now(), &opts).is_ok());
}

#[test]
fn unsupported_or_hostile_headers() {
    let p = pki();
    let s = Signer_::Es(p.leaf_key.clone());
    let x5c = serde_json::json!([base64_std(&p.leaf), base64_std(&p.inter.der)]);
    for (hdr, want) in [
        (
            serde_json::json!({"alg":"none","x5c":x5c}),
            Error::UnsupportedJwsAlgorithm,
        ),
        (
            serde_json::json!({"alg":"HS256","x5c":x5c}),
            Error::UnsupportedJwsAlgorithm,
        ),
        (
            serde_json::json!({"alg":"ES256"}),
            Error::Jws("x5c missing or too long"),
        ),
        (
            serde_json::json!({"alg":"ES256","x5c":x5c,"crit":["b64"]}),
            Error::Jws("crit header is not supported"),
        ),
    ] {
        let t = sign_with_header(&hdr.to_string(), b"{}", &s);
        assert_eq!(verify(&t, &p).unwrap_err(), want, "{hdr}");
    }
    // The key type must match alg: ES256 header with an RSA leaf.
    let (_, rleaf) = leaf_rs256(&p.inter, "R", VALID);
    let hdr =
        serde_json::json!({"alg":"ES256","x5c":[base64_std(&rleaf), base64_std(&p.inter.der)]});
    let t = sign_with_header(&hdr.to_string(), b"{}", &s);
    assert_eq!(verify(&t, &p).unwrap_err(), Error::BadSignature);
}

fn base64_std(b: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(b)
}

#[test]
fn garbage_never_panics() {
    let p = pki();
    let good = p.blob(1);
    let mut inputs: Vec<Vec<u8>> = vec![
        vec![],
        b".".to_vec(),
        b"..".to_vec(),
        b"a.b.c".to_vec(),
        b"....".to_vec(),
        vec![0xff; 64],
        b"e30.e30.e30".to_vec(),
        good.as_bytes()[..good.len() / 2].to_vec(),
    ];
    for cut in [1usize, 10, 100, 500] {
        inputs.push(good.as_bytes()[..cut.min(good.len())].to_vec());
    }
    for i in inputs {
        assert!(MdsBlob::verify(&i, &p.anchor(), now()).is_err());
    }
}

#[test]
fn payload_schema_and_depth_are_bounded() {
    let p = pki();
    let s = Signer_::Es(p.leaf_key.clone());
    let chain: [&[u8]; 2] = [&p.leaf, &p.inter.der];
    // Valid signature, wrong schema.
    for body in [
        r#"{"no":1}"#.to_string(),
        r#"{"no":"x","nextUpdate":"2099-01-01","entries":[]}"#.into(),
        "[]".into(),
        r#"{"no":1,"nextUpdate":"2099-13-01","entries":[]}"#.into(),
        r#"{"no":1,"nextUpdate":"2099-01-01","entries":[{"aaguid":"nope"}]}"#.into(),
    ] {
        let t = sign(&body, &s, &chain);
        assert!(matches!(verify(&t, &p), Err(Error::Payload(_))), "{body}");
    }
    // Nesting bombs: the typed schema bounds depth for known fields, and
    // serde_json skips unknown fields iteratively, so neither overflows the stack.
    let deep = format!("{}{}", "[".repeat(200_000), "]".repeat(200_000));
    let body = format!(r#"{{"no":1,"nextUpdate":"2099-01-01","entries":[],"x":{deep}}}"#);
    assert!(verify(&sign(&body, &s, &chain), &p).is_ok());
    let body = format!(r#"{{"no":1,"nextUpdate":"2099-01-01","entries":{deep}}}"#);
    assert!(matches!(
        verify(&sign(&body, &s, &chain), &p),
        Err(Error::Payload(_))
    ));
}

#[test]
fn unknown_statuses_and_fields_are_kept_or_ignored() {
    let p = pki();
    let body = payload(
        1,
        "2099-01-01",
        serde_json::json!([
            {"aaguid": AAGUID, "futureField": {"a": [1,2]}, "statusReports": [{"status": "BRAND_NEW"}]}
        ]),
    );
    let t = sign(
        &body,
        &Signer_::Es(p.leaf_key.clone()),
        &[&p.leaf, &p.inter.der],
    );
    let m = verify(&t, &p).unwrap();
    let e = m.get(&AAGUID.parse().unwrap()).unwrap();
    assert_eq!(
        e.status_reports[0].status,
        passkey_auth_mds::Status::Unknown("BRAND_NEW".into())
    );
}

#[test]
fn leaf_pinned_as_anchor_is_trusted() {
    let p = pki();
    let anchor = TrustAnchor::from_der(&[&p.leaf]).unwrap();
    let blob = sign(
        &payload(1, "2099-01-01", entries(&[])),
        &Signer_::Es(p.leaf_key.clone()),
        &[&p.leaf],
    );
    assert!(MdsBlob::verify(blob.as_bytes(), &anchor, now()).is_ok());
}
