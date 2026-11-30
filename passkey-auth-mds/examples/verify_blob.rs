//! Verifies a downloaded MDS3 BLOB against the pinned FIDO root and prints
//! a summary: `cargo run --example verify_blob -- blob.jwt [aaguid]`.

use std::time::SystemTime;

use passkey_auth_mds::{Aaguid, MdsBlob, Policy, TrustAnchor, is_acceptable};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let path = args
        .next()
        .ok_or("usage: verify_blob <blob.jwt> [aaguid]")?;
    let bytes = std::fs::read(path)?;
    let meta = MdsBlob::verify(&bytes, &TrustAnchor::fido_root(), SystemTime::now())?;
    println!(
        "no {} next update {} entries {}",
        meta.no(),
        meta.next_update(),
        meta.entries().len()
    );
    if let Some(a) = args.next() {
        let aaguid: Aaguid = a.parse()?;
        match meta.get(&aaguid) {
            None => println!("{aaguid}: not in the BLOB"),
            Some(e) => {
                let name = e
                    .metadata_statement
                    .as_ref()
                    .and_then(|m| m.description.as_deref());
                println!(
                    "{aaguid}: {name:?}, latest {:?}, best {:?}",
                    e.latest_status().map(|r| &r.status),
                    e.highest_certification()
                );
                println!("default policy: {:?}", is_acceptable(e, &Policy::default()));
            }
        }
    }
    Ok(())
}
