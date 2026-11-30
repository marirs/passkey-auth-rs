#![no_main]
//! The MDS3 payload JSON schema.
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| passkey_auth_mds::fuzz_api::parse_payload(data));
