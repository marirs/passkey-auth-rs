# passkey-auth

[![CI](https://github.com/marirs/passkey-auth-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/marirs/passkey-auth-rs/actions/workflows/ci.yml)
[![Crates.io](https://img.shields.io/crates/v/passkey-auth.svg)](https://crates.io/crates/passkey-auth)
[![docs.rs](https://img.shields.io/docsrs/passkey-auth)](https://docs.rs/passkey-auth)
[![License](https://img.shields.io/crates/l/passkey-auth.svg)](#license)
[![MSRV](https://img.shields.io/badge/MSRV-1.89-blue.svg)](https://blog.rust-lang.org/)
[![Dependencies](https://deps.rs/repo/github/marirs/passkey-auth-rs/status.svg)](https://deps.rs/repo/github/marirs/passkey-auth-rs)

Pure-Rust WebAuthn server library focused on the passkey ceremony.
Verifies registration + authentication responses from browsers/OS
authenticators (Touch ID, Windows Hello, Android, iCloud Keychain,
hardware keys).

## Installation

```toml
[dependencies]
passkey-auth = "0.3"
```

With ML-DSA (post-quantum) credentials:

```toml
[dependencies]
passkey-auth = { version = "0.3", features = ["pqc"] }
```

The other optional algorithms have their own features (see
[Optional algorithms](#optional-algorithms)):

```toml
[dependencies]
passkey-auth = { version = "0.3.2", features = ["es384", "rsa-pss", "fully-specified"] }
```

MSRV: **Rust 1.89** (edition 2024), with every feature.

## Why this exists

`webauthn-rs` is the full-featured Rust WebAuthn library. Since 0.6 it
runs on RustCrypto as well (0.5 and earlier needed `openssl`), so both
crates build without a C toolchain. This crate stays small and covers
the passkey ceremonies only; it adds ML-DSA (post-quantum) credentials
and parses with its own borrowing CBOR decoder. Pick `webauthn-rs` when
you need attestation policy against the FIDO Metadata Service.

Compared with `webauthn-rs` 0.6.2 (November 2026):

| Concern                 | This crate (0.3)                                                       | webauthn-rs 0.6.2                                          |
|-------------------------|------------------------------------------------------------------------|------------------------------------------------------------|
| Crypto backend          | RustCrypto (`p256`, `ed25519-dalek`, `rsa`, `sha2`; `p384`, `p521`, `ed448-goldilocks` with their features), no openssl | RustCrypto through `crypto-glue`, no openssl               |
| Signature algorithms    | ES256, EdDSA, RS256; ES384, ES512, Ed448, RS384, RS512, PS256/384/512 and the RFC 9864 identifiers with opt-in features | ES256, ES384, ES512, EdDSA, RS256/384/512, PS256/384/512   |
| ML-DSA (post-quantum)   | ML-DSA-44, -65, -87 with the `pqc` feature (RustCrypto `ml-dsa`)       | not supported                                              |
| CBOR                    | built-in borrowing decoder                                             | `serde_cbor_2`                                             |
| Attestation             | x5c signature verified; root not validated, no FIDO MDS                | full X.509 chain, attestation CA lists, FIDO MDS (`fido-mds`) |
| Backup flags (BE/BS)    | stored; a changed BE is refused                                        | stored; a changed BE is refused, with an opt-in upgrade to eligible |
| Dependencies (normal)   | 123 crates (129 with `pqc`, 137 with every feature)                     | 227 crates                                                 |
| MSRV                    | 1.89                                                                   | 1.89                                                       |
| Licence                 | MIT OR Apache-2.0                                                      | MPL-2.0                                                    |

Dependency counts are `cargo tree -e normal` with default features.

## Scope

- Registration ceremony (parse `AuthenticatorAttestationResponse`, verify origin/challenge, extract public key)
- Authentication ceremony (parse `AuthenticatorAssertionResponse`, verify signature)
- Algorithms, in the order `pubKeyCredParams` offers them:
  - **ML-DSA-44, ML-DSA-65, ML-DSA-87** (COSE alg -48, -49, -50; FIPS 204, AKP keys per RFC 9964) with the `pqc` feature and `.allow_ml_dsa(true)`
  - **ES256** (-7, P-256 ECDSA)
  - **EdDSA** (-8, Ed25519)
  - **RS256** (-257, RSASSA-PKCS1-v1_5 with SHA-256; Windows Hello and TPM keys). Moduli outside 2048-4096 bits and public exponents that are even, below 3 or above 2^32 - 1 are refused.
  - The [optional algorithms](#optional-algorithms) (ES384, ES512, Ed448, RS384, RS512, PS256, PS384, PS512 and the RFC 9864 fully-specified identifiers), each with its feature and builder, after the three above.

  The credential's alg is enforced at registration against the advertised list (WebAuthn-3 §7.1 step 19); `Webauthn::allowed_algs` returns it.
- Attestation formats:
  - `none` (fully)
  - `packed` self-attestation (no cert chain), for every algorithm above
  - `packed` with `x5c` cert chain, ES256 (P-256 cert) or RS256 (RSA cert), and with the optional features ES384 (P-384 cert), ES512 (P-521 cert), Ed448 (Ed448 cert), RS384, RS512 and PS256/384/512 (RSA cert) and the RFC 9864 identifiers of those curves: cert sig and the WebAuthn-3 §8.2.1 certificate requirements verified; chain NOT validated to a root
  - `fido-u2f` (legacy Yubikeys; exactly one P-256 cert; cert sig verified, chain NOT validated)
- Replay protection via the authenticator counter
- Backup flags: BS (backed up) without BE (backup eligible) is refused in both ceremonies. The credential stores BE and BS; an assertion whose BE differs from the stored BE is refused (WebAuthn-3 §7.2 step 17), and the new BS is returned for the caller to store
- Ceremonies run in a cross-origin iframe (`crossOrigin: true` or a `topOrigin`) are refused
- Opt-in **user-verification enforcement** for production passkey deployments (`.require_user_verification(true)`)
- Opt-in **user-handle enforcement** for username-first flows (`start_authentication_for_user` + `.require_user_handle(true)`) — verifies the assertion's `userHandle` matches the expected user (WebAuthn-3 §7.2 step 6)
- Discoverable (usernameless) flows require the assertion's `userHandle` (WebAuthn-3 §7.2 step 6)
- Configurable **authenticator attachment** (platform / cross-platform / any) — see [`Attachment`](https://docs.rs/passkey-auth/latest/passkey_auth/enum.Attachment.html)
- Base64 decoding: lenient by default (accepts url-safe / standard / padded / unpadded inputs); flip `.strict_base64(true)` to require spec-compliant url-safe-no-pad

Not in scope:

- **Cert chain validation against a trusted root.** Without the FIDO
  Metadata Service we cannot tell whether an `x5c` cert really came
  from Yubico / Feitian / etc.; we only confirm the attestation `sig`
  was produced by whoever owns the leaf cert's private key. For "only
  these specific authenticator models" enterprise policy, you need
  full MDS — this crate is not the right pick.
- Conditional UI / discoverable credentials beyond what the server needs to know
- TPM / Android-Key / Android-SafetyNet / Apple attestation formats
- Cross-origin iframe ceremonies and multiple origins per relying party

## Usage

```rust,ignore
use passkey_auth::{
    AuthenticationResponse, PasskeyCredential, RegistrationResponse, Webauthn,
};

// Construct once at boot. Cheap to clone. Production-tightening
// builders:
//   .require_user_verification(true)  reject UV-less assertions
//   .require_user_handle(true)        reject assertions missing the
//                                     userHandle in for_user flows
//   .strict_base64(true)              reject non-spec base64 on wire
let wa = Webauthn::new("example.com", "Example", "https://example.com")
    .require_user_verification(true);

// ── 1. Registration ───────────────────────────────────────────────
let user_id: &[u8] = b"user-handle-bytes"; // stable opaque user id
let (challenge, state) = wa.start_registration(
    user_id,
    "alice@example.com",   // user.name  (RP-facing)
    "Alice",               // user.displayName
    &[],                   // credentials already registered (for excludeCredentials)
);
// → serialise `challenge` to JSON, send to the browser
// ← browser POSTs back a RegistrationResponse JSON
let response: RegistrationResponse = todo!();

let credential: PasskeyCredential = wa.finish_registration(&state, &response)?;
// Persist: credential.id, credential.public_key_cose,
//          credential.counter, credential.transports, credential.aaguid,
//          credential.backup_eligible, credential.backup_state

// ── 2. Authentication (username-first flow) ───────────────────────
// `_for_user` records the user_handle on the state so
// finish_authentication can verify the assertion is FOR this user
// (WebAuthn-3 §7.2 step 6) — defence in depth against credential-id
// collisions in a multi-user store.
//
// Use plain `start_authentication_with_creds(&creds)` for
// discoverable / passwordless flows where the user is unknown
// until the response arrives — see examples/axum_passwordless.rs.
let (challenge, state) = wa.start_authentication_with_creds_for_user(
    user_id,
    &[credential.clone()],
);
let response: AuthenticationResponse = todo!();

let outcome = wa.finish_authentication(&state, &response, &credential)?;
// Update the stored credential:
//   credential.counter = outcome.new_counter;
//   credential.backup_eligible = Some(outcome.backup_eligible);
//   credential.backup_state = Some(outcome.backup_state);
```

### Post-quantum credentials (`pqc` feature)

The `pqc` feature adds ML-DSA (FIPS 204) verification through the
RustCrypto [`ml-dsa`](https://crates.io/crates/ml-dsa) crate. The
relying party then opts in at runtime:

```rust,ignore
let wa = Webauthn::new("example.com", "Example", "https://example.com")
    .allow_ml_dsa(true);
// pubKeyCredParams: ML-DSA-44, ML-DSA-65, ML-DSA-87, ES256, EdDSA, RS256
```

Authenticators that implement ML-DSA register an ML-DSA credential;
all others pick ES256, EdDSA or RS256 further down the list, so no
user is locked out. Signatures use the pure ML-DSA mode with an empty
context string, as RFC 9964 requires. A build with the `pqc` feature
verifies ML-DSA credentials at sign-in whether or not `allow_ml_dsa`
is set; without the feature they fail with `Error::UnsupportedAlg`.

Without the feature the crate does not compile `ml-dsa`.

### Optional algorithms

Each optional algorithm needs its Cargo feature, and registration offers
and accepts it only after the relying party turns it on with the builder:

| Algorithm | COSE alg | Key | Feature | Builder |
|---|---|---|---|---|
| ES384 | -35 | EC2, P-384 | `es384` | `allow_es384(true)` |
| ES512 | -36 | EC2, P-521 | `es512` | `allow_es512(true)` |
| Ed448 | -53 | OKP, crv Ed448 | `ed448` | `allow_ed448(true)` |
| RS384 | -258 | RSA, 2048-8192 bits | `rs384` | `allow_rs384(true)` |
| RS512 | -259 | RSA, 2048-8192 bits | `rs512` | `allow_rs512(true)` |
| PS256, PS384, PS512 | -37, -38, -39 | RSA, 2048-8192 bits | `rsa-pss` | `allow_rsa_pss(true)` |
| ESP256 | -9 | EC2, P-256 | `fully-specified` | `allow_fully_specified(true)` |
| Ed25519 | -19 | OKP, crv Ed25519 | `fully-specified` | `allow_fully_specified(true)` |
| ESP384 | -51 | EC2, P-384 | `fully-specified` + `es384` | both builders |
| ESP512 | -52 | EC2, P-521 | `fully-specified` + `es512` | both builders |

```rust,ignore
// Cargo.toml: features = ["es384", "rsa-pss", "fully-specified"]
let wa = Webauthn::new("example.com", "Example", "https://example.com")
    .allow_es384(true)
    .allow_rsa_pss(true)
    .allow_fully_specified(true);
// pubKeyCredParams: ES256, EdDSA, RS256, ESP256, Ed25519, ES384, ESP384,
//                   PS256, PS384, PS512
```

The default list stays first, so an authenticator that implements
ES256, EdDSA or RS256 picks the same algorithm as before. The optional
algorithms follow in the order ESP256, Ed25519, ES384, ESP384, ES512,
ESP512, Ed448, RS384, RS512, PS256, PS384, PS512. Without any `allow_*`
call the list is ES256, EdDSA, RS256, as in 0.3.1.

What each key and signature must look like:

- A key verifies only with the algorithm it declares. A `crv` that does
  not belong to the `alg` (a P-384 key declared ES256, an Ed25519 key
  declared Ed448) is refused at registration.
- EC2 keys carry both coordinates at the full field size (48 bytes for
  P-384, 66 for P-521). Compressed points, points off the curve and the
  point at infinity are refused. ECDSA signatures are DER, as for ES256.
- Ed448 keys are 57 bytes and signatures 114 bytes, with the empty
  context string (RFC 8032 Ed448, RFC 9053). Keys off the curve, the
  identity and keys with a small-order component are refused.
- RS384, RS512 and PS256/384/512 accept moduli of 2048 to 8192 bits.
  RS256 keeps its 2048-4096 bound. The public exponent rules are those
  of RS256.
- PSS uses MGF1 with the signature's hash and a salt as long as the
  hash (32, 48 or 64 bytes, RFC 8230 §2). Other salt lengths fail.
- The RFC 9864 identifiers verify exactly like their polymorphic
  counterparts: ESP256 like ES256, Ed25519 (-19) like EdDSA with
  Ed25519, ESP384 like ES384 and ESP512 like ES512.

Ed448 has one identifier, Ed448 (-53, RFC 9864). WebAuthn-3 §5.8.5
requires EdDSA (-8) keys to be Ed25519, so a -8 key with crv Ed448 is
refused, as in 0.3.1, with every feature and builder. Since -53 has no
polymorphic form for `fully-specified` to alias, the `ed448` feature and
`allow_ed448(true)` alone offer and accept it.

A build with a feature verifies that algorithm's credentials at sign-in
whether or not the builder is on, as `pqc` does for ML-DSA. Without the
feature they fail with `Error::UnsupportedAlg` and the dependency
(`p384`, `p521`, `ed448-goldilocks`) is not compiled. The RSA and
fully-specified features add no dependency.

The `ed448` feature uses `ed448-goldilocks` 0.14.0-pre.15 from the
RustCrypto `elliptic-curves` repository. That line has only
pre-releases, so the dependency is pinned to that exact version.

### Stored credentials

`PasskeyCredential` JSON stored by 0.1.x and 0.2.0 deserialises and
verifies unchanged, and serialises back to the same bytes
(`tests/compat_0_1_3.rs` checks this against credentials produced by
the published 0.1.3 crate).

Those credentials have no backup flags: `backup_eligible` and
`backup_state` are `None` (unknown). The first assertion is accepted
with either BE value, and `AuthSuccess::backup_eligible` and
`AuthSuccess::backup_state` carry the values to store. From then on an
assertion with a different BE fails with
`Error::BackupEligibilityChanged`. BS may change at any sign-in.

`PasskeyCredential` and `AuthSuccess` are `#[non_exhaustive]`. To turn
a credential kept in your own format into a `PasskeyCredential`, use
the constructor and set the other public fields:

```rust,ignore
use passkey_auth::{CosePublicKey, CredentialId, PasskeyCredential};

let mut credential = PasskeyCredential::new(
    CredentialId(row.id),
    CosePublicKey(row.cose_key), // COSE_Key bytes, as the authenticator sent them
    row.counter,
);
credential.transports = row.transports;
credential.backup_eligible = row.backup_eligible; // Option<bool>, None if never stored
credential.backup_state = row.backup_state;
```

`Error` is `#[non_exhaustive]` too, so a `match` on it needs a `_` arm.

### RP ID parsing from URLs

`Webauthn::new` takes the bare domain (no scheme, no port). If the
value might be a full URL (config file, env var pasted by an operator),
validate it first:

```rust,ignore
use passkey_auth::RpId;

let rp = RpId::try_from_url("https://example.com:8443/auth")?;
assert_eq!(rp.as_str(), "example.com");
```

`RpId::new` itself stores its input verbatim — pass a bare hostname
or call `try_from_url` first.

### Storing ceremony state and credentials

Keep each `RegistrationState` and `AuthenticationState` on the server and
use it once: remove it from the store when `finish_*` is called, whether
the call succeeds or fails. A state that stays in the store lets a captured
response be replayed until the state expires after 300 seconds, and the
counter check does not catch a replay for a credential whose counter stays
at 0. Store the credential ID under a unique key: `finish_registration`
does not know the credentials you already hold, so registering an ID that
exists would otherwise overwrite another user's credential. Pass the
existing IDs to `start_registration` as `existing` too.

### Client-side encoding

The browser's `AuthenticatorResponse` fields (`attestationObject`,
`authenticatorData`, `clientDataJSON`, `signature`) are
`ArrayBuffer`s; the JS layer must base64-encode them before posting.

By default this crate is **lenient**: it accepts url-safe-base64
**or** standard-base64, **with or without** padding — so the obvious
`btoa(...)` pattern works without a separate url-safe-conversion
step. Convenient for getting started.

Production deployments that control their own client JS should flip
the strict toggle:

```rust,ignore
let wa = Webauthn::new("example.com", "Example", "https://example.com")
    .strict_base64(true);
```

Strict mode accepts only the spec-compliant url-safe-no-pad
encoding (WebAuthn §6.1). Any other variant returns
`Error::Base64`, surfacing client-side encoding bugs instead of
papering over them.

## Working examples

Five runnable HTTP-server examples live under [`examples/`](examples/),
covering the most common passkey-app patterns. All bind to
<http://localhost:3000> — run **one at a time** in a passkey-capable
browser (Touch ID, Windows Hello, iCloud Keychain, Yubikey, etc.).

| Example | Framework | What it shows |
|---|---|---|
| [`axum_server`](examples/axum_server.rs) | Axum 0.8 | Minimal single-user register + authenticate; with `--features pqc` it offers ML-DSA-44/65/87 ahead of ES256, EdDSA and RS256 |
| [`rocket_server`](examples/rocket_server.rs) | Rocket 0.5 | Same as above, Rocket variant |
| [`axum_passwordless`](examples/axum_passwordless.rs) | Axum 0.8 | **Multi-user** with **usernameless** sign-in (Gmail-style "tap to sign in", discoverable credentials, browser shows account picker) |
| [`rocket_credential_manager`](examples/rocket_credential_manager.rs) | Rocket 0.5 | **Multiple devices per user**: register additional passkeys while signed in, list them, remove individual ones (refuses to remove the last) |
| [`axum_sqlite`](examples/axum_sqlite.rs) | Axum 0.8 + rusqlite | **Persistent storage**: same as `axum_server` but credentials survive process restart in `passkeys.db` |

```bash
cargo run --example axum_server                # start here
cargo run --example axum_server --features pqc # the same, offering ML-DSA first
cargo run --example axum_passwordless          # then try the Gmail flow
cargo run --example rocket_credential_manager  # then try multi-device
cargo run --example axum_sqlite                # then try persistence
```

All five are explicitly **not for production** (in-memory sessions
where applicable, single hard-coded user in the manager variant, no
CSRF protection on the start endpoints) — read them as references for
wiring the crate into your own server, not as copy-paste starters.

## Testing

```bash
cargo test                      # unit, integration and doc tests
cargo test --all-features       # the same with every optional algorithm
cargo clippy --all-targets --all-features -- -D warnings
cargo fmt --all -- --check
```

The integration tests cover every algorithm and backup-flag combination
(`tests/conformance.rs`), responses recorded from real authenticators
(`tests/interop.rs`, from the py_webauthn test suite), and credentials
stored by 0.1.3 (`tests/compat_0_1_3.rs`), and the WebAuthn Level 3 §16
test vectors for ES256, ES384, ES512, RS256, Ed25519 and Ed448
(`tests/webauthn_l3_vectors.rs`). `tests/algorithms.rs` covers the
opt-in rules, key and signature checks of the optional algorithms. The
verify calls also run the C2SP Wycheproof vectors for RSASSA-PKCS1-v1_5
(SHA-256, SHA-384, SHA-512), RSASSA-PSS (SHA-256, SHA-384, SHA-512 with
matching salt; a salt of 0 must fail), ECDSA P-384 and P-521 with DER
signatures and Ed448, and the NIST ACVP ML-DSA sigVer vectors.
The Wycheproof files and the 8192-bit RSA test key are left out of the
published crate to keep it small, so the test suite runs from a clone of
this repository.

### Benchmarks

```bash
cargo bench --bench verify --all-features              # finish_registration / finish_authentication per algorithm
RUSTFLAGS="--cfg fuzzing" cargo bench --bench parsers  # CBOR, authenticator data, COSE_Key, clientDataJSON
cargo test --all-features --test alloc_count -- --nocapture   # heap allocations per verify path
```

The parsers are reachable from the benchmarks and the fuzz targets only
under `--cfg fuzzing`, which cargo-fuzz sets. No Cargo feature exposes
them, and they are not part of the public API.

### Fuzzing

`fuzz/` holds [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz)
targets for every parser that reads client input: `attestation_object`
(CBOR envelope, authenticator data, COSE_Key and the attestation
statement with its certificates), `cose_key`, `authenticator_data`,
`client_data_json` and `attestation_cert`. `fuzz/seeds/` holds the seed
corpora: real authenticator output and synthetic output for every
algorithm and attestation format. Fuzzing needs a nightly toolchain:

```bash
cargo install cargo-fuzz
cargo +nightly fuzz run attestation_object fuzz/corpus/attestation_object fuzz/seeds/attestation_object -- -max_total_time=600
```

Every parser returns an error, never panics, on any input.

CI exercises Linux x86_64 + aarch64, macOS Apple Silicon, and
Windows x86_64 on every push.

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](APACHE-LICENSE) or
  <http://www.apache.org/licenses/LICENSE-2.0>)
- MIT License ([LICENSE](LICENSE) or <https://opensource.org/licenses/MIT>)

## Related crates

`passkey-auth-mds/` in this repository verifies the FIDO Metadata Service BLOB and looks up authenticators by the AAGUID this crate returns. `passkey-auth` does not depend on it.
