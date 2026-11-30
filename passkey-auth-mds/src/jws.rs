//! JWS compact serialisation (RFC 7515) with an `x5c` header.

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use serde::Deserialize;
use x509_cert::Certificate;

use crate::chain::{MAX_CERT, MAX_CHAIN, parse_cert};
use crate::error::{Error, Result};

const MAX_HEADER_B64: usize = 128 * 1024;

/// The JWS algorithms the MDS uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum JwsAlg {
    Es256,
    Rs256,
}

#[derive(Deserialize)]
struct Header {
    alg: String,
    #[serde(default)]
    x5c: Vec<String>,
    /// Present means the sender requires extensions this crate lacks.
    crit: Option<serde::de::IgnoredAny>,
}

/// A parsed, not yet verified, token.
pub(crate) struct Jws<'a> {
    pub alg: JwsAlg,
    /// `header "." payload` as sent: the signed bytes.
    pub signing_input: &'a str,
    pub payload_b64: &'a str,
    pub signature: Vec<u8>,
    /// The `x5c` chain, leaf first.
    pub chain: Vec<Certificate>,
}

/// Splits and decodes the header; does not decode the payload.
pub(crate) fn parse(token: &str) -> Result<Jws<'_>> {
    let token = token.trim_matches(|c: char| c.is_ascii_whitespace());
    let mut parts = token.split('.');
    let (Some(h), Some(p), Some(s), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(Error::Jws("expected three dot-separated parts"));
    };
    if h.len() > MAX_HEADER_B64 {
        return Err(Error::Jws("header too large"));
    }
    let header: Header = serde_json::from_slice(
        &URL_SAFE_NO_PAD
            .decode(h)
            .map_err(|_| Error::Jws("header is not base64url"))?,
    )
    .map_err(|_| Error::Jws("header is not the expected JSON"))?;
    if header.crit.is_some() {
        return Err(Error::Jws("crit header is not supported"));
    }
    let alg = match header.alg.as_str() {
        "ES256" => JwsAlg::Es256,
        "RS256" => JwsAlg::Rs256,
        _ => return Err(Error::UnsupportedJwsAlgorithm),
    };
    if header.x5c.is_empty() || header.x5c.len() > MAX_CHAIN {
        return Err(Error::Jws("x5c missing or too long"));
    }
    let chain = header
        .x5c
        .iter()
        .map(|c| {
            if c.len() > MAX_CERT * 2 {
                return Err(Error::Certificate("certificate too large"));
            }
            parse_cert(
                &STANDARD
                    .decode(c)
                    .map_err(|_| Error::Jws("x5c entry is not base64"))?,
            )
        })
        .collect::<Result<Vec<_>>>()?;
    let signature = URL_SAFE_NO_PAD
        .decode(s)
        .map_err(|_| Error::Jws("signature is not base64url"))?;
    // `h "." p` is a prefix of the token: h.len() + 1 + p.len().
    let signing_input = &token[..h.len() + 1 + p.len()];
    Ok(Jws {
        alg,
        signing_input,
        payload_b64: p,
        signature,
        chain,
    })
}

/// Decodes the payload part.
pub(crate) fn payload(jws: &Jws<'_>) -> Result<Vec<u8>> {
    URL_SAFE_NO_PAD
        .decode(jws.payload_b64)
        .map_err(|_| Error::Jws("payload is not base64url"))
}
