//! Optional download of the BLOB (feature `fetch`).

use crate::error::{Error, Result};

/// The FIDO Alliance BLOB location.
pub const MDS3_URL: &str = "https://mds3.fidoalliance.org/";

/// Downloads `url` over HTTPS and returns the body, failing when it exceeds
/// `max_bytes`. Pass the result to
/// [`MdsBlob::verify`](crate::MdsBlob::verify); nothing is trusted until
/// that call succeeds. Redirects are followed only to `https`.
pub async fn fetch_blob(url: &str, max_bytes: usize) -> Result<Vec<u8>> {
    let fail = |e: reqwest::Error| Error::Fetch(e.without_url().to_string());
    let client = reqwest::Client::builder()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::limited(3))
        .timeout(std::time::Duration::from_secs(60))
        .build()
        .map_err(fail)?;
    let mut resp = client
        .get(url)
        .send()
        .await
        .map_err(fail)?
        .error_for_status()
        .map_err(fail)?;
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(fail)? {
        if body.len() + chunk.len() > max_bytes {
            return Err(Error::TooLarge { limit: max_bytes });
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}
