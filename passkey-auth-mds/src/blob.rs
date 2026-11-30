//! BLOB verification.

use std::time::SystemTime;

use crate::anchor::TrustAnchor;
use crate::chain::{verify_chain, verify_jws_sig};
use crate::error::{Error, Result};
use crate::jws;
use crate::metadata::{Metadata, Payload};
use crate::types::{Date, unix_secs};

/// Default input limit: 64 MiB. The FIDO BLOB is about 11 MB.
pub const DEFAULT_MAX_BLOB_BYTES: usize = 64 * 1024 * 1024;

/// Knobs for [`MdsBlob::verify_with`].
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct VerifyOptions {
    /// Refuse input longer than this many bytes.
    pub max_blob_bytes: usize,
    /// The serial (`no`) of the last BLOB accepted; a lower one is refused
    /// (an equal one is a re-download and passes).
    pub previous_no: Option<u64>,
    /// DER CRLs checked against the signing chain (feature `crl`).
    #[cfg(feature = "crl")]
    pub crls: Vec<Vec<u8>>,
    /// Refuse the chain unless every member has a current CRL from its
    /// issuer among `crls` (feature `crl`).
    #[cfg(feature = "crl")]
    pub require_crls: bool,
}

impl Default for VerifyOptions {
    fn default() -> Self {
        Self {
            max_blob_bytes: DEFAULT_MAX_BLOB_BYTES,
            previous_no: None,
            #[cfg(feature = "crl")]
            crls: Vec::new(),
            #[cfg(feature = "crl")]
            require_crls: false,
        }
    }
}

impl VerifyOptions {
    /// Sets the input size limit.
    #[must_use]
    pub fn max_blob_bytes(mut self, n: usize) -> Self {
        self.max_blob_bytes = n;
        self
    }

    /// Sets the serial of the last accepted BLOB.
    #[must_use]
    pub fn previous_no(mut self, n: u64) -> Self {
        self.previous_no = Some(n);
        self
    }

    /// Adds the CRLs (DER) to check the signing chain against.
    #[cfg(feature = "crl")]
    #[must_use]
    pub fn crls(mut self, crls: Vec<Vec<u8>>, require: bool) -> Self {
        self.crls = crls;
        self.require_crls = require;
        self
    }
}

/// Entry point for BLOB verification.
pub struct MdsBlob;

impl MdsBlob {
    /// Verifies the JWS `bytes` against `anchor` at time `now` and returns
    /// its metadata. Equivalent to [`verify_with`](Self::verify_with) with
    /// default options.
    pub fn verify(bytes: &[u8], anchor: &TrustAnchor, now: SystemTime) -> Result<Metadata> {
        Self::verify_with(bytes, anchor, now, &VerifyOptions::default())
    }

    /// Verifies the BLOB: size limit, JWS structure, `x5c` chain to `anchor`
    /// (validity at `now`), the ES256 or RS256 signature under the leaf key,
    /// the payload schema, `nextUpdate` against `now` and `no` against
    /// `opts.previous_no`. Nothing in the payload is parsed before the
    /// signature has verified.
    pub fn verify_with(
        bytes: &[u8],
        anchor: &TrustAnchor,
        now: SystemTime,
        opts: &VerifyOptions,
    ) -> Result<Metadata> {
        if bytes.len() > opts.max_blob_bytes {
            return Err(Error::TooLarge {
                limit: opts.max_blob_bytes,
            });
        }
        let text = core::str::from_utf8(bytes).map_err(|_| Error::Jws("not UTF-8"))?;
        let token = jws::parse(text)?;
        let now_secs = unix_secs(now)?;
        #[cfg_attr(not(feature = "crl"), allow(unused_variables))]
        let verified = verify_chain(&token.chain, &anchor.certs, now_secs, true)?;
        #[cfg(feature = "crl")]
        crate::crl::check(&verified, &opts.crls, opts.require_crls, now_secs)?;
        verify_jws_sig(
            &token.chain[0],
            token.alg,
            token.signing_input.as_bytes(),
            &token.signature,
        )?;

        let json = jws::payload(&token)?;
        // serde_json refuses nesting deeper than 128 levels.
        let payload: Payload =
            serde_json::from_slice(&json).map_err(|e| Error::Payload(e.to_string()))?;
        if Date::from_system_time(now)? > payload.next_update {
            return Err(Error::BlobExpired);
        }
        if let Some(previous) = opts.previous_no
            && payload.no < previous
        {
            return Err(Error::SerialRollback {
                got: payload.no,
                previous,
            });
        }
        Ok(Metadata::from_payload(payload))
    }
}

/// Parser entry points for the fuzz targets; not part of the API.
#[cfg(fuzzing)]
#[doc(hidden)]
pub mod fuzz_api {
    /// Parses a JWS token and its x5c chain.
    pub fn parse_jws(data: &[u8]) {
        if let Ok(t) = core::str::from_utf8(data) {
            let _ = crate::jws::parse(t);
        }
    }
    /// Parses a payload as MDS3 JSON.
    pub fn parse_payload(data: &[u8]) {
        let _ = serde_json::from_slice::<crate::metadata::Payload>(data);
    }
}
