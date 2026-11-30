//! `fetch_blob` accepts https only, so a local plain-HTTP server cannot
//! serve it; the test checks that http is refused and reported as an error.
#![cfg(feature = "fetch")]

use passkey_auth_mds::{Error, fetch_blob};

#[tokio::test]
async fn refuses_plain_http() {
    let r = fetch_blob("http://127.0.0.1:9/blob", 1024).await;
    assert!(matches!(r, Err(Error::Fetch(_))), "{r:?}");
}
