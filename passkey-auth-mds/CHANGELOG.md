# Changelog

## 0.1.0

### Added

- `MdsBlob::verify` and `verify_with`: size limit, JWS (ES256, RS256) with `x5c`, chain to a pinned anchor, signature, payload schema, `nextUpdate` and serial checks.
- The pinned GlobalSign Root CA - R3 (`TrustAnchor::fido_root`, `FIDO_ROOT_DER`, `FIDO_ROOT_SHA256`).
- Typed entries: status reports with `latest_status` and `highest_certification`, metadata statements, AAGUID and key-identifier lookup.
- `Policy` and `is_acceptable`.
- `Entry::check_attestation_chain`.
- Feature `crl`: revocation checks against caller-supplied CRLs.
- Feature `fetch`: `fetch_blob`, an HTTPS download with a size cap.
- Examples `verify_blob` and `passkey_auth_adapter`; fuzz targets `jws_parse`, `blob_payload`, `blob_verify`.
