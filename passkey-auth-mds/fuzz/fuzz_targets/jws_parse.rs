#![no_main]
//! The JWS compact parser and its `x5c` certificate decoding.
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| passkey_auth_mds::fuzz_api::parse_jws(data));
