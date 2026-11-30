# passkey-auth-mds

FIDO Metadata Service (MDS3) support in pure Rust. It verifies the signed MDS3 BLOB and looks up authenticator models by AAGUID, with no OpenSSL. It is a companion to [`passkey-auth`](https://crates.io/crates/passkey-auth) and works on its own.

## Install

```toml
[dependencies]
passkey-auth-mds = "0.1"
```

Features: `crl` (check the signing chain against CRLs you supply) and `fetch` (async HTTPS download of the BLOB). Both are off by default. The core does no I/O. MSRV is 1.89.

## Use

```rust
use std::time::SystemTime;
use passkey_auth_mds::{Aaguid, MdsBlob, Policy, TrustAnchor, VerifyOptions, is_acceptable};

// `bytes` is the body of https://mds3.fidoalliance.org/ (a JWS compact token).
let opts = VerifyOptions::default().previous_no(last_accepted_no);
let meta = MdsBlob::verify_with(&bytes, &TrustAnchor::fido_root(), SystemTime::now(), &opts)?;

// `credential.aaguid` from passkey-auth is a [u8; 16].
if let Some(entry) = meta.get(&Aaguid(credential.aaguid)) {
    is_acceptable(entry, &Policy::default())?;   // refuses REVOKED and compromise statuses
    let latest = entry.latest_status();
    // entry.metadata_statement: description, key_protection, icon, ...
}
// An attestation chain (DER, leaf first) against the entry's roots:
// entry.check_attestation_chain(&x5c, SystemTime::now())?;
```

`examples/verify_blob.rs` checks a downloaded BLOB from the command line. `examples/passkey_auth_adapter.rs` shows the lookup and policy step after a `passkey-auth` registration. Neither needs a change in `passkey-auth`.

With the `fetch` feature, `fetch_blob(MDS3_URL, DEFAULT_MAX_BLOB_BYTES).await` returns the bytes. Nothing is trusted until `MdsBlob::verify` succeeds. The feature uses reqwest with rustls, whose TLS provider includes C and assembly code; the core crate has none.

## What is verified

`MdsBlob::verify` checks, in this order:

- the input is at most 64 MiB by default (the FIDO BLOB is about 11 MB);
- the JWS has three parts, `alg` is ES256 or RS256, `crit` is absent, and `x5c` holds 1 to 8 certificates;
- the `x5c` chain reaches a pinned anchor: each certificate is valid at `now`, signed by the next one, and the last by the anchor; issuers are CAs (basicConstraints, `pathLenConstraint`, keyCertSign when keyUsage is present); no unrecognised critical extension; RSA keys are 2048 to 8192 bits. Certificate signatures: RSA PKCS#1 v1.5 with SHA-256, SHA-384 or SHA-512, ECDSA P-256 with SHA-256, ECDSA P-384 with SHA-384;
- the JWS signature verifies under the leaf key, and the key type matches `alg`;
- only then the payload is parsed; `nextUpdate` is not before today (UTC);
- `no` is not lower than `previous_no` when one is given.

The pinned anchor is GlobalSign Root CA - R3, the root FIDO documents for MDS3 signing. Its DER is in the crate (`roots/globalsign-root-r3.der`, `FIDO_ROOT_DER`), SHA-256 `cbb522d7b7f127ad6a0113865bdf1cd4102e7d0759af635a7cf4720dc963c53b`, valid until 2029-03-18. The current FIDO chain is the signing certificate, an intermediate, and a GlobalSign Root R46 cross-certificate signed by R3; the chain verifies against the live BLOB. `TrustAnchor::from_der` takes other anchors, for a replaced root or a private test CA.

`Entry::check_attestation_chain` runs the same chain check against an entry's `attestationRootCertificates`, except that the root need not carry CA constraints, which many authenticator roots lack. Roots or certificates signed with SHA-1, or RSA keys under 2048 bits, are refused.

## What is not verified

- Revocation. Without the `crl` feature no CRL or OCSP check runs. With `crl`, CRLs passed in `VerifyOptions::crls` are checked: issuer name match, CRL signature under the issuer certificate, `thisUpdate <= now <= nextUpdate`, and the serials of the signing chain. With `require_crls` every chain member needs a current CRL. The crate never fetches CRLs, does not read CRL distribution points, does not check `cRLSign`, delta CRLs or CRL extensions, and does not check the pinned anchor.
- Name constraints, policy mapping and extended key usage. A critical extension of these kinds is refused, not evaluated. Names are compared as DER bytes, not by the RFC 5280 matching rules.
- The attestation statement itself: the `packed` or `fido-u2f` signature, the AAGUID extension and the biometric status reports are out of scope.
- BLOB rollback beyond the serial you pass in. Keeping the last accepted `no` is the caller's job.

## Policy

`Policy::default()` refuses an entry with any status report of `REVOKED`, `ATTESTATION_KEY_COMPROMISE`, `USER_KEY_REMOTE_COMPROMISE`, `USER_KEY_PHYSICAL_COMPROMISE` or `USER_VERIFICATION_BYPASS`, whatever its date. `min_certification` asks for a level (`CertLevel::L1` to `L3Plus`) among the reports. A status this version does not know is kept as `Status::Unknown(text)` and passes the default policy unless you add it to `reject`. An entry with no status reports passes too, unless `min_certification` is set. `entry.latest_status()` returns the report with the latest `effectiveDate` for callers that want their own rule.

## Safety

`#![forbid(unsafe_code)]`. Input size is capped (a 64 MiB BLOB parses to several times that in memory, so lower `max_blob_bytes` where memory is tight), header and certificate sizes are capped, and typed parsing bounds JSON depth for known fields; unknown fields are skipped without recursion. Hostile input returns an error. A fuzz target set lives in `fuzz/` (`cargo fuzz run blob_verify`).

## Licence

MIT or Apache-2.0, at your option.
