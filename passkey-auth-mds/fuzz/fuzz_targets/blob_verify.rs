#![no_main]
//! The whole `MdsBlob::verify` path on hostile input against the pinned root.
use std::time::{Duration, UNIX_EPOCH};

use libfuzzer_sys::fuzz_target;
use passkey_auth_mds::{MdsBlob, TrustAnchor, VerifyOptions};

fuzz_target!(|data: &[u8]| {
    let opts = VerifyOptions::default().max_blob_bytes(1 << 20);
    let now = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    let _ = MdsBlob::verify_with(data, &TrustAnchor::fido_root(), now, &opts);
});
