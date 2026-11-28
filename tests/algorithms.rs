//! The optional algorithms: ES384, ES512, Ed448, RS384, RS512, PS256,
//! PS384, PS512 and the RFC 9864 fully-specified identifiers. Each is
//! offered and accepted at registration only when the relying party turns
//! it on, verifies only with the algorithm its key declares, and refuses
//! malformed keys and signatures. The ceremony and backup-flag tests in
//! `conformance.rs` also run for every algorithm here.

#![allow(dead_code, unused_imports, unused_variables)] // each feature set uses a different subset

mod support;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use ciborium::value::Value as Cbor;
use passkey_auth::{CosePublicKey, Error, PasskeyCredential, Webauthn};
use support::*;

fn plain() -> Webauthn {
    Webauthn::new(RP_ID, "Example", ORIGIN)
}

fn offered(wa: &Webauthn) -> Vec<i64> {
    let (challenge, _) = wa.start_registration(b"u", "u", "U", &[]);
    let algs: Vec<i64> = challenge
        .pub_key_cred_params
        .iter()
        .map(|p| p.alg)
        .collect();
    assert_eq!(
        algs,
        wa.allowed_algs(),
        "advertised and enforced lists differ"
    );
    algs
}

fn register(
    wa: &Webauthn,
    authenticator: &Authenticator,
) -> passkey_auth::Result<PasskeyCredential> {
    let (challenge, state) = wa.start_registration(b"user-1", "alice", "Alice", &[]);
    wa.finish_registration(&state, &authenticator.register(&challenge))
}

fn authenticate(
    wa: &Webauthn,
    authenticator: &mut Authenticator,
    credential: &PasskeyCredential,
) -> passkey_auth::Result<passkey_auth::AuthSuccess> {
    let (challenge, state) = wa.start_authentication(std::slice::from_ref(&credential.id));
    wa.finish_authentication(&state, &authenticator.assert(&challenge), credential)
}

/// Registration response whose credential public key is `cose`.
fn register_cose(
    wa: &Webauthn,
    authenticator: &Authenticator,
    cose: &[u8],
) -> passkey_auth::Result<PasskeyCredential> {
    let (challenge, state) = wa.start_registration(b"u", "u", "U", &[]);
    let mut auth_data = authenticator.registration_auth_data();
    auth_data.truncate(auth_data.len() - authenticator.cose_public_key().len());
    auth_data.extend_from_slice(cose);
    let client_data = client_data_json("webauthn.create", &challenge.challenge, ORIGIN);
    wa.finish_registration(
        &state,
        &registration_response(
            &authenticator.credential_id,
            Authenticator::none_attestation(auth_data),
            &client_data,
        ),
    )
}

/// `cose` with its alg (label 3) replaced by `alg`.
fn with_alg(cose: &[u8], alg: i64) -> Vec<u8> {
    let Cbor::Map(mut entries) = ciborium::de::from_reader(cose).unwrap() else {
        panic!("COSE key is a map");
    };
    for (label, value) in &mut entries {
        if *label == int(3) {
            *value = int(alg);
        }
    }
    cbor(&Cbor::Map(entries))
}

/// A credential stored with COSE key `cose`, authenticated by
/// `authenticator`'s signature.
fn authenticate_stored(
    wa: &Webauthn,
    authenticator: &mut Authenticator,
    cose: Vec<u8>,
) -> passkey_auth::Result<passkey_auth::AuthSuccess> {
    let credential = PasskeyCredential::new(
        passkey_auth::CredentialId(authenticator.credential_id.clone()),
        CosePublicKey(cose),
        0,
    );
    authenticate(wa, authenticator, &credential)
}

// ---------- pubKeyCredParams ------------------------------------------------

#[test]
fn defaults_unchanged() {
    assert_eq!(offered(&plain()), [-7, -8, -257]);
}

#[cfg(feature = "es384")]
#[test]
fn es384_offered_after_the_defaults() {
    assert_eq!(offered(&plain().allow_es384(true)), [-7, -8, -257, -35]);
    assert_eq!(offered(&plain().allow_es384(false)), [-7, -8, -257]);
}

#[cfg(feature = "es512")]
#[test]
fn es512_offered_after_the_defaults() {
    assert_eq!(offered(&plain().allow_es512(true)), [-7, -8, -257, -36]);
}

#[cfg(feature = "ed448")]
#[test]
fn ed448_offered_after_the_defaults() {
    assert_eq!(offered(&plain().allow_ed448(true)), [-7, -8, -257, -53]);
}

#[cfg(feature = "rs384")]
#[test]
fn rs384_offered_after_the_defaults() {
    assert_eq!(offered(&plain().allow_rs384(true)), [-7, -8, -257, -258]);
}

#[cfg(feature = "rs512")]
#[test]
fn rs512_offered_after_the_defaults() {
    assert_eq!(offered(&plain().allow_rs512(true)), [-7, -8, -257, -259]);
}

#[cfg(feature = "rsa-pss")]
#[test]
fn pss_offered_after_the_defaults() {
    assert_eq!(
        offered(&plain().allow_rsa_pss(true)),
        [-7, -8, -257, -37, -38, -39]
    );
}

#[cfg(feature = "fully-specified")]
#[test]
fn fully_specified_ids_follow_their_curves() {
    assert_eq!(
        offered(&plain().allow_fully_specified(true)),
        [-7, -8, -257, -9, -19]
    );
}

#[cfg(all(
    feature = "pqc",
    feature = "es384",
    feature = "es512",
    feature = "ed448",
    feature = "rs384",
    feature = "rs512",
    feature = "rsa-pss",
    feature = "fully-specified"
))]
#[test]
fn every_algorithm_in_order() {
    assert_eq!(
        offered(&webauthn_all()),
        [
            -48, -49, -50, -7, -8, -257, -9, -19, -35, -51, -36, -52, -53, -258, -259, -37, -38,
            -39
        ]
    );
    // Each RFC 9864 identifier needs its curve's switch as well.
    let fully_specified = plain().allow_fully_specified(true);
    assert_eq!(
        offered(&fully_specified.clone().allow_es384(true)),
        [-7, -8, -257, -9, -19, -35, -51]
    );
    assert_eq!(
        offered(&fully_specified.clone().allow_es512(true)),
        [-7, -8, -257, -9, -19, -36, -52]
    );
    assert_eq!(
        offered(&fully_specified.allow_ed448(true)),
        [-7, -8, -257, -9, -19, -53]
    );
}

/// WebAuthn-3 §5.8.5: an EdDSA (-8) key MUST be Ed25519. A -8 key with crv
/// Ed448 is refused at registration and at sign-in, in every build and
/// whatever the relying party enabled.
#[test]
fn eddsa_key_with_crv_ed448_refused() {
    let cose = |x: Vec<u8>| {
        cbor(&Cbor::Map(vec![
            (int(1), int(1)),
            (int(3), int(-8)),
            (int(-1), int(7)),
            (int(-2), Cbor::Bytes(x)),
        ]))
    };
    // A real Ed448 public key where the build has one, else 57 bytes.
    #[cfg(feature = "ed448")]
    let x = {
        let key = Authenticator::new(Alg::Ed448, 16).cose_public_key();
        let Cbor::Map(entries) = ciborium::de::from_reader(key.as_slice()).unwrap() else {
            panic!("COSE key is a map");
        };
        entries
            .into_iter()
            .find_map(|(label, value)| (label == int(-2)).then(|| value.into_bytes().unwrap()))
            .unwrap()
    };
    #[cfg(not(feature = "ed448"))]
    let x = vec![1; 57];
    let authenticator = Authenticator::new(Alg::EdDsa, 16);
    let err = register_cose(&webauthn_all(), &authenticator, &cose(x.clone())).unwrap_err();
    assert!(
        err.to_string().contains("EdDSA expects crv=Ed25519"),
        "{err}"
    );

    let mut authenticator = Authenticator::new(Alg::EdDsa, 16);
    let err = authenticate_stored(&webauthn_all(), &mut authenticator, cose(x)).unwrap_err();
    assert!(
        err.to_string().contains("EdDSA expects crv=Ed25519"),
        "{err}"
    );
}

// ---------- registration and authentication policy ---------------------------

#[test]
fn optional_algorithms_refused_at_registration_unless_allowed() {
    for &alg in Alg::OPTIONAL {
        let err = register(&plain(), &Authenticator::new(alg, 2)).unwrap_err();
        assert!(
            matches!(err, Error::UnsupportedAlg(a) if a == alg.cose()),
            "{}: {err:?}",
            alg.name()
        );
    }
}

#[test]
fn optional_credentials_authenticate_without_the_registration_switch() {
    for &alg in Alg::OPTIONAL {
        let mut authenticator = Authenticator::new(alg, 3);
        let credential = register(&webauthn_all(), &authenticator).unwrap();
        authenticate(&plain(), &mut authenticator, &credential)
            .unwrap_or_else(|e| panic!("{}: {e}", alg.name()));
    }
}

#[cfg(all(feature = "ed448", feature = "fully-specified"))]
#[test]
fn ed448_needs_allow_ed448_not_fully_specified() {
    let err = register(
        &plain().allow_fully_specified(true),
        &Authenticator::new(Alg::Ed448, 4),
    )
    .unwrap_err();
    assert!(matches!(err, Error::UnsupportedAlg(-53)), "{err:?}");
    register(
        &plain().allow_ed448(true),
        &Authenticator::new(Alg::Ed448, 4),
    )
    .unwrap();
}

#[cfg(all(feature = "es384", feature = "fully-specified"))]
#[test]
fn fully_specified_alias_needs_its_curve_switch() {
    let wa = plain().allow_fully_specified(true);
    let err = register(&wa, &Authenticator::new(Alg::Esp384, 5)).unwrap_err();
    assert!(matches!(err, Error::UnsupportedAlg(-51)), "{err:?}");
    let wa = plain().allow_es384(true);
    let err = register(&wa, &Authenticator::new(Alg::Esp384, 5)).unwrap_err();
    assert!(matches!(err, Error::UnsupportedAlg(-51)), "{err:?}");
}

// ---------- one algorithm per key ------------------------------------------------

/// A key's declared alg picks the verifier: a key re-labelled with
/// another alg of the same key type is refused at parse time or fails to
/// verify the signature its real algorithm made.
#[test]
fn declared_alg_must_match_the_signature() {
    let wa = webauthn_all();
    let cases: &[(Alg, i64)] = &[
        // RS256 signature, key labelled with the other RSA algorithms.
        #[cfg(feature = "rs384")]
        (Alg::Rs256, -258),
        #[cfg(feature = "rs512")]
        (Alg::Rs256, -259),
        #[cfg(feature = "rsa-pss")]
        (Alg::Rs256, -37),
        // PSS signatures, key labelled with another hash or with PKCS#1.
        #[cfg(feature = "rsa-pss")]
        (Alg::Ps256, -38),
        #[cfg(feature = "rsa-pss")]
        (Alg::Ps384, -39),
        #[cfg(feature = "rsa-pss")]
        (Alg::Ps512, -257),
        #[cfg(all(feature = "rsa-pss", feature = "rs384"))]
        (Alg::Ps384, -258),
        #[cfg(feature = "rs384")]
        (Alg::Rs384, -257),
        #[cfg(all(feature = "rs384", feature = "rs512"))]
        (Alg::Rs384, -259),
    ];
    for &(alg, label) in cases {
        let mut authenticator = Authenticator::new(alg, 6);
        let cose = with_alg(&authenticator.cose_public_key(), label);
        let err = authenticate_stored(&wa, &mut authenticator, cose).unwrap_err();
        assert!(
            matches!(err, Error::BadSignature),
            "{} as {label}: {err:?}",
            alg.name()
        );
    }
}

/// Keys whose `crv` belongs to another alg are refused when parsed.
#[test]
fn declared_alg_must_match_the_curve() {
    let wa = webauthn_all();
    let cases: &[(Alg, i64)] = &[
        #[cfg(feature = "es384")]
        (Alg::Es384, -7),
        #[cfg(feature = "es384")]
        (Alg::Es256, -35),
        #[cfg(all(feature = "es384", feature = "es512"))]
        (Alg::Es384, -36),
        #[cfg(feature = "es512")]
        (Alg::Es512, -7),
        #[cfg(feature = "fully-specified")]
        (Alg::Es256, -51),
        #[cfg(all(feature = "fully-specified", feature = "es384"))]
        (Alg::Es384, -9),
        #[cfg(all(feature = "fully-specified", feature = "es512"))]
        (Alg::Es512, -51),
        #[cfg(feature = "ed448")]
        (Alg::EdDsa, -53),
        #[cfg(feature = "ed448")]
        (Alg::Ed448, -8),
        #[cfg(all(feature = "fully-specified", feature = "ed448"))]
        (Alg::Ed448, -19),
        #[cfg(feature = "rs384")]
        (Alg::Es256, -258),
        #[cfg(feature = "rsa-pss")]
        (Alg::EdDsa, -37),
    ];
    for &(alg, label) in cases {
        let authenticator = Authenticator::new(alg, 7);
        let cose = with_alg(&authenticator.cose_public_key(), label);
        let err = register_cose(&wa, &authenticator, &cose).unwrap_err();
        assert!(
            matches!(err, Error::Cbor(_) | Error::UnsupportedAlg(_)),
            "{} as {label}: {err:?}",
            alg.name()
        );
    }
}

// ---------- RSA key and signature policy ------------------------------------------

#[cfg(any(feature = "rs384", feature = "rs512", feature = "rsa-pss"))]
fn optional_rsa_algs() -> Vec<Alg> {
    Alg::OPTIONAL
        .iter()
        .copied()
        .filter(|alg| alg.is_rsa())
        .collect()
}

#[cfg(any(feature = "rs384", feature = "rs512", feature = "rsa-pss"))]
#[test]
fn optional_rsa_algorithms_refuse_1024_bit_keys() {
    for alg in optional_rsa_algs() {
        let authenticator = Authenticator::with_key(rsa_key_for(RSA_1024, alg), 8);
        let err = register(&webauthn_all(), &authenticator).unwrap_err();
        assert!(matches!(err, Error::Cbor(_)), "{}: {err:?}", alg.name());
    }
}

#[cfg(any(feature = "rs384", feature = "rs512", feature = "rsa-pss"))]
#[test]
fn optional_rsa_algorithms_accept_4096_and_8192_bit_keys() {
    for alg in optional_rsa_algs() {
        for key in [RSA_4096, RSA_8192] {
            let mut authenticator = Authenticator::with_key(rsa_key_for(key, alg), 9);
            let credential = register(&webauthn_all(), &authenticator)
                .unwrap_or_else(|e| panic!("{}: {e}", alg.name()));
            authenticate(&webauthn_all(), &mut authenticator, &credential)
                .unwrap_or_else(|e| panic!("{}: {e}", alg.name()));
        }
    }
}

#[test]
fn rs256_still_refuses_8192_bit_keys() {
    let authenticator = Authenticator::with_key(rsa_key(RSA_8192), 10);
    let err = register(&webauthn_all(), &authenticator).unwrap_err();
    assert!(matches!(err, Error::Cbor(_)), "{err:?}");
}

#[cfg(any(feature = "rs384", feature = "rs512", feature = "rsa-pss"))]
#[test]
fn optional_rsa_algorithms_refuse_bad_exponents() {
    for alg in optional_rsa_algs() {
        let authenticator = Authenticator::new(alg, 11);
        let cose = authenticator.cose_public_key();
        // e = 65537 is the last 3 bytes; make it even (65536).
        let mut even = cose.clone();
        let n = even.len();
        assert_eq!(&even[n - 3..], [0x01, 0x00, 0x01]);
        even[n - 1] = 0x00;
        let err = register_cose(&webauthn_all(), &authenticator, &even).unwrap_err();
        assert!(matches!(err, Error::Cbor(_)), "{}: {err:?}", alg.name());
    }
}

/// PS256/384/512 require a salt as long as the hash: signatures with an
/// empty salt or a 20-byte salt fail.
#[cfg(feature = "rsa-pss")]
#[test]
fn pss_wrong_salt_length_refused() {
    use rsa::pkcs8::DecodePrivateKey;
    use rsa::signature::{RandomizedSigner, SignatureEncoding};
    let private = rsa::PrivateKey::from_pkcs8_der(RSA_2048).unwrap();
    let sign_256 = |salt: usize, msg: &[u8]| {
        rsa::pss::SigningKey::<sha2::Sha256>::new_with_salt_len(private.clone(), salt)
            .sign_with_rng(&mut rand::rng(), msg)
            .to_vec()
    };
    let sign_512 = |salt: usize, msg: &[u8]| {
        rsa::pss::SigningKey::<sha2::Sha512>::new_with_salt_len(private.clone(), salt)
            .sign_with_rng(&mut rand::rng(), msg)
            .to_vec()
    };
    let wa = webauthn_all();
    for (alg, salt) in [
        (Alg::Ps256, 0),
        (Alg::Ps256, 20),
        (Alg::Ps256, 64),
        (Alg::Ps512, 32),
    ] {
        let authenticator = Authenticator::new(alg, 12);
        let credential = register(&wa, &authenticator).unwrap();
        let (challenge, state) = wa.start_authentication(std::slice::from_ref(&credential.id));
        let auth_data = authenticator.assertion_auth_data(1);
        let client_data = client_data_json("webauthn.get", &challenge.challenge, ORIGIN);
        let msg = signed_message(&auth_data, &client_data);
        let mut response = authenticator.assertion_over(auth_data, &client_data);
        let sig = match alg {
            Alg::Ps256 => sign_256(salt, &msg),
            _ => sign_512(salt, &msg),
        };
        response.signature = B64URL.encode(sig);
        let err = wa
            .finish_authentication(&state, &response, &credential)
            .unwrap_err();
        assert!(
            matches!(err, Error::BadSignature),
            "{} salt {salt}: {err:?}",
            alg.name()
        );
    }
}

// ---------- signatures ----------------------------------------------------------

/// ECDSA signatures must be DER, as for ES256: the raw r || s form fails.
#[cfg(any(feature = "es384", feature = "es512"))]
#[test]
fn ecdsa_raw_signatures_refused() {
    let wa = webauthn_all();
    let cases: &[(Alg, usize)] = &[
        #[cfg(feature = "es384")]
        (Alg::Es384, 48),
        #[cfg(feature = "es512")]
        (Alg::Es512, 66),
    ];
    for &(alg, scalar) in cases {
        let mut authenticator = Authenticator::new(alg, 13);
        let credential = register(&wa, &authenticator).unwrap();
        let (challenge, state) = wa.start_authentication(std::slice::from_ref(&credential.id));
        let mut response = authenticator.assert(&challenge);
        let der = B64URL.decode(&response.signature).unwrap();
        response.signature = B64URL.encode(der_to_raw(&der, scalar));
        let err = wa
            .finish_authentication(&state, &response, &credential)
            .unwrap_err();
        assert!(
            matches!(err, Error::BadSignature),
            "{}: {err:?}",
            alg.name()
        );
    }
}

/// Converts a DER ECDSA signature to r || s with `scalar`-byte halves.
fn der_to_raw(der: &[u8], scalar: usize) -> Vec<u8> {
    // SEQUENCE (1- or 2-byte length) { INTEGER r, INTEGER s }
    let mut i = if der[1] & 0x80 != 0 { 3 } else { 2 };
    let mut out = Vec::new();
    for _ in 0..2 {
        assert_eq!(der[i], 0x02);
        let len = der[i + 1] as usize;
        let int = &der[i + 2..i + 2 + len];
        let int = &int[int.len().saturating_sub(scalar)..];
        out.extend(std::iter::repeat_n(0, scalar - int.len()));
        out.extend_from_slice(int);
        i += 2 + len;
    }
    out
}

/// Ed448 signatures are exactly 114 bytes.
#[cfg(feature = "ed448")]
#[test]
fn ed448_signature_length() {
    let wa = webauthn_all();
    let mut authenticator = Authenticator::new(Alg::Ed448, 14);
    let credential = register(&wa, &authenticator).unwrap();
    let (challenge, state) = wa.start_authentication(std::slice::from_ref(&credential.id));
    let mut response = authenticator.assert(&challenge);
    let mut sig = B64URL.decode(&response.signature).unwrap();
    assert_eq!(sig.len(), 114);
    sig.push(0);
    response.signature = B64URL.encode(&sig);
    let err = wa
        .finish_authentication(&state, &response, &credential)
        .unwrap_err();
    assert!(matches!(err, Error::BadSignature), "{err:?}");
}

// ---------- packed attestation with x5c --------------------------------------------

fn x5c_registration(
    wa: &Webauthn,
    cert_key: &Key,
    alg: i64,
) -> passkey_auth::Result<PasskeyCredential> {
    let cert = certificate(
        cert_key,
        PACKED_SUBJECT,
        vec![aaguid_extension(AAGUID, false), basic_constraints(false)],
    );
    let mut authenticator = Authenticator::new(Alg::Es256, 40);
    authenticator.aaguid = AAGUID;
    let (challenge, state) = wa.start_registration(b"u", "u", "U", &[]);
    let client_data = client_data_json("webauthn.create", &challenge.challenge, ORIGIN);
    let attestation = packed_x5c_attestation(
        authenticator.registration_auth_data(),
        &client_data,
        cert_key,
        alg,
        vec![cert],
    );
    wa.finish_registration(
        &state,
        &registration_response(&authenticator.credential_id, attestation, &client_data),
    )
}

const AAGUID: [u8; 16] = *b"passkey-auth-tst";

/// Certificates of the optional key types verify the statement with the
/// algorithm `alg` names.
#[test]
fn packed_x5c_with_optional_certificate_keys() {
    let wa = webauthn_all();
    // Ed25519 certificates are not read (as in 0.3.1), so Ed25519 (-19)
    // has no x5c case.
    let cases: Vec<Alg> = Alg::OPTIONAL
        .iter()
        .copied()
        .filter(|alg| alg.cose() != -19)
        .collect();
    for alg in cases {
        let key = Key::new(alg, 41);
        let credential = x5c_registration(&wa, &key, alg.cose())
            .unwrap_or_else(|e| panic!("{}: {e}", alg.name()));
        assert_eq!(credential.aaguid, AAGUID);
    }
}

/// A statement `alg` that does not belong to the certificate key is
/// refused, never verified with another algorithm.
#[test]
fn packed_x5c_alg_must_match_optional_certificate_keys() {
    let wa = webauthn_all();
    let cases: &[(Alg, i64)] = &[
        #[cfg(feature = "es384")]
        (Alg::Es384, -7),
        #[cfg(all(feature = "es384", feature = "es512"))]
        (Alg::Es384, -36),
        #[cfg(feature = "es512")]
        (Alg::Es512, -35),
        #[cfg(feature = "ed448")]
        (Alg::Ed448, -7),
        #[cfg(feature = "ed448")]
        (Alg::Ed448, -8),
        #[cfg(feature = "ed448")]
        (Alg::Ed448, -19),
        #[cfg(feature = "rs384")]
        (Alg::Rs384, -7),
        #[cfg(feature = "rsa-pss")]
        (Alg::Ps256, -35),
        #[cfg(feature = "fully-specified")]
        (Alg::Es256, -51),
        #[cfg(feature = "fully-specified")]
        (Alg::Es256, -19),
    ];
    for &(alg, statement_alg) in cases {
        let err = x5c_registration(&wa, &Key::new(alg, 42), statement_alg).unwrap_err();
        assert!(
            err.to_string()
                .contains("does not match the certificate key"),
            "{} with {statement_alg}: {err}",
            alg.name()
        );
    }
}

/// The RSA statement algorithm picks PKCS#1 or PSS and the hash: a PS256
/// signature does not verify as PS384 or RS256 against the same cert.
#[cfg(feature = "rsa-pss")]
#[test]
fn packed_x5c_rsa_alg_picks_the_padding_and_hash() {
    let wa = webauthn_all();
    let key = rsa_key_for(RSA_2048, Alg::Ps256);
    let cert = certificate(&key, PACKED_SUBJECT, vec![basic_constraints(false)]);
    for statement_alg in [-38, -257] {
        let authenticator = Authenticator::new(Alg::Es256, 43);
        let (challenge, state) = wa.start_registration(b"u", "u", "U", &[]);
        let client_data = client_data_json("webauthn.create", &challenge.challenge, ORIGIN);
        let attestation = packed_x5c_attestation(
            authenticator.registration_auth_data(),
            &client_data,
            &key, // signs PS256
            statement_alg,
            vec![cert.clone()],
        );
        let err = wa
            .finish_registration(
                &state,
                &registration_response(&authenticator.credential_id, attestation, &client_data),
            )
            .unwrap_err();
        assert!(
            matches!(err, Error::BadSignature),
            "{statement_alg}: {err:?}"
        );
    }
}

/// An RSA certificate key above 4096 bits works with the algorithms that
/// accept 8192 bits, and RS256 still refuses it.
#[cfg(feature = "rsa-pss")]
#[test]
fn packed_x5c_rsa_8192_certificate() {
    let wa = webauthn_all();
    x5c_registration(&wa, &rsa_key_for(RSA_8192, Alg::Ps512), -39).unwrap();
    let err = x5c_registration(&wa, &rsa_key(RSA_8192), -257).unwrap_err();
    assert!(err.to_string().contains("RS256"), "{err}");
}

// ---------- builds without the features ----------------------------------------------

/// Without its feature an optional algorithm's stored credential fails
/// with `UnsupportedAlg`, as in 0.3.1.
#[test]
fn unsupported_without_the_feature() {
    let es384 = || -> Vec<u8> {
        cbor(&Cbor::Map(vec![
            (int(1), int(2)),
            (int(3), int(-35)),
            (int(-1), int(2)),
            (int(-2), Cbor::Bytes(vec![1; 48])),
            (int(-3), Cbor::Bytes(vec![1; 48])),
        ]))
    };
    let ed448 = || -> Vec<u8> {
        cbor(&Cbor::Map(vec![
            (int(1), int(1)),
            (int(3), int(-53)),
            (int(-1), int(7)),
            (int(-2), Cbor::Bytes(vec![1; 57])),
        ]))
    };
    let rsa = |alg: i64| -> Vec<u8> {
        with_alg(&Authenticator::new(Alg::Rs256, 15).cose_public_key(), alg)
    };
    let p256 = |alg: i64| -> Vec<u8> {
        with_alg(&Authenticator::new(Alg::Es256, 15).cose_public_key(), alg)
    };
    let cases: Vec<(i64, Vec<u8>)> = vec![
        #[cfg(not(feature = "es384"))]
        (-35, es384()),
        #[cfg(not(feature = "rs384"))]
        (-258, rsa(-258)),
        #[cfg(not(feature = "rs512"))]
        (-259, rsa(-259)),
        #[cfg(not(feature = "rsa-pss"))]
        (-37, rsa(-37)),
        #[cfg(not(feature = "fully-specified"))]
        (-9, p256(-9)),
        #[cfg(not(feature = "ed448"))]
        (-53, ed448()),
    ];
    for (alg, cose) in cases {
        let mut authenticator = Authenticator::new(Alg::Es256, 15);
        let err = authenticate_stored(&plain(), &mut authenticator, cose).unwrap_err();
        assert!(
            matches!(err, Error::UnsupportedAlg(a) if a == alg),
            "{alg}: {err:?}"
        );
    }
}
