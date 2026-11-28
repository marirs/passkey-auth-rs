//! The test vectors of WebAuthn Level 3 §16 (`fixtures/webauthn-l3-vectors.json`):
//! registration with `none`, packed self and packed x5c attestation for
//! ES256, ES384, ES512, RS256, Ed25519 and Ed448 credentials, `fido-u2f`,
//! and an assertion for each.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use serde_json::Value;

use passkey_auth::{
    AuthenticationResponse, AuthenticationState, Challenge, CredentialId, Error,
    RegistrationResponse, RegistrationState, Webauthn,
};

const FIXTURE: &str = include_str!("fixtures/webauthn-l3-vectors.json");

fn hex_field(section: &Value, name: &str) -> Vec<u8> {
    hex::decode(
        section[name]
            .as_str()
            .unwrap_or_else(|| panic!("missing {name}")),
    )
    .unwrap()
}

fn b64(section: &Value, name: &str) -> String {
    B64URL.encode(hex_field(section, name))
}

fn webauthn() -> Webauthn {
    let wa = Webauthn::new("example.org", "Example", "https://example.org");
    #[cfg(feature = "es384")]
    let wa = wa.allow_es384(true);
    #[cfg(feature = "es512")]
    let wa = wa.allow_es512(true);
    #[cfg(feature = "ed448")]
    let wa = wa.allow_ed448(true);
    #[cfg(feature = "fully-specified")]
    let wa = wa.allow_fully_specified(true);
    wa
}

/// Whether this build verifies vector `name`, and the COSE alg it uses.
fn supported(name: &str) -> (bool, i64) {
    match name {
        "packed-es384" => (cfg!(feature = "es384"), -35),
        "packed-es512" => (cfg!(feature = "es512"), -36),
        "packed-ed448" => (
            cfg!(all(feature = "ed448", feature = "fully-specified")),
            -53,
        ),
        _ => (true, 0),
    }
}

#[test]
fn registration_and_authentication_vectors() {
    let root: Value = serde_json::from_str(FIXTURE).unwrap();
    let vectors = root["vectors"].as_object().unwrap();
    assert_eq!(vectors.len(), 10);
    let wa = webauthn();
    for (name, vector) in vectors {
        let (registration, authentication) = (&vector["registration"], &vector["authentication"]);
        let state = RegistrationState {
            challenge: Challenge(hex_field(registration, "challenge")),
            user_id: Vec::new(),
            created_at: 0,
        };
        let id = b64(registration, "credential_id");
        let response = RegistrationResponse {
            id: id.clone(),
            transports: Vec::new(),
            attestation_object: b64(registration, "attestationObject"),
            client_data_json: b64(registration, "clientDataJSON"),
        };
        let result = wa.finish_registration(&state, &response);
        let (verifies, alg) = supported(name);
        if !verifies {
            let err = result.expect_err(name);
            assert!(
                matches!(err, Error::UnsupportedAlg(a) if a == alg),
                "{name}: {err:?}"
            );
            continue;
        }
        let credential = result.unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(credential.id.to_b64url(), id, "{name}");

        let state = AuthenticationState {
            challenge: Challenge(hex_field(authentication, "challenge")),
            allow_credentials: vec![CredentialId::from_b64url(&id).unwrap()],
            created_at: 0,
            user_handle: None,
        };
        let mut response = AuthenticationResponse {
            id: id.clone(),
            authenticator_data: b64(authentication, "authenticatorData"),
            signature: b64(authentication, "signature"),
            client_data_json: b64(authentication, "clientDataJSON"),
            user_handle: None,
        };
        wa.finish_authentication(&state, &response, &credential)
            .unwrap_or_else(|e| panic!("{name} authentication: {e}"));

        let mut sig = hex_field(authentication, "signature");
        let last = sig.len() - 1;
        sig[last] ^= 0x01;
        response.signature = B64URL.encode(&sig);
        let err = wa
            .finish_authentication(&state, &response, &credential)
            .unwrap_err();
        assert!(
            matches!(err, Error::BadSignature),
            "{name} tampered: {err:?}"
        );
    }
}
