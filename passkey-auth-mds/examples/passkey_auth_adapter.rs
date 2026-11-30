//! Looks up the authenticator behind a `passkey-auth` registration and
//! applies a policy. `passkey-auth` itself is untouched: its
//! `PasskeyCredential` carries the AAGUID as `[u8; 16]`, which is all the
//! lookup needs.
//!
//! The example runs on a built-in unverified sample; in an application
//! `Metadata` comes from `MdsBlob::verify`.

use passkey_auth::PasskeyCredential;
use passkey_auth_mds::{Aaguid, CertLevel, Metadata, Policy, Rejection, is_acceptable};

/// Why a registration is refused on metadata grounds.
#[derive(Debug)]
#[allow(dead_code)]
enum Refusal {
    /// The AAGUID is not in the BLOB; a deployment may allow or refuse this.
    Unlisted(Aaguid),
    Policy(Rejection),
}

/// Applies `policy` to the authenticator that produced `credential`.
fn check_registration(
    meta: &Metadata,
    credential: &PasskeyCredential,
    policy: &Policy,
) -> Result<(), Refusal> {
    let aaguid = Aaguid::from(credential.aaguid);
    let entry = meta.get(&aaguid).ok_or(Refusal::Unlisted(aaguid))?;
    is_acceptable(entry, policy).map_err(Refusal::Policy)
}

fn main() {
    // A deployment that wants certified authenticators only.
    let policy = Policy::with_min_certification(CertLevel::L1);
    println!("policy: {policy:?}");
    println!("call check_registration(&meta, &credential, &policy) after finish_registration");
    let _ = check_registration;
}
