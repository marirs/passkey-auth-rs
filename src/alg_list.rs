//! The `pubKeyCredParams` lists [`crate::Webauthn::allowed_algs`] returns.
//!
//! Each opt-in group compiled into the build takes one bit of an
//! [`OptIn`] mask. The table holds one list per combination of those bits
//! and is built at compile time, so `allowed_algs` returns a `&'static`
//! slice whatever the relying party turned on. A build with no optional
//! algorithm features has a single list: ES256, EdDSA, RS256.

/// Opt-in groups the relying party turned on, one bit per group.
pub(crate) type OptIn = u8;

pub(crate) const ML_DSA: OptIn = 1 << 0;
pub(crate) const ES384: OptIn = 1 << 1;
pub(crate) const ES512: OptIn = 1 << 2;
pub(crate) const ED448: OptIn = 1 << 3;
pub(crate) const RS384: OptIn = 1 << 4;
pub(crate) const RS512: OptIn = 1 << 5;
pub(crate) const RSA_PSS: OptIn = 1 << 6;
pub(crate) const FULLY_SPECIFIED: OptIn = 1 << 7;

/// Groups whose Cargo feature this build compiles.
const COMPILED: OptIn = group(cfg!(feature = "pqc"), ML_DSA)
    | group(cfg!(feature = "es384"), ES384)
    | group(cfg!(feature = "es512"), ES512)
    | group(cfg!(feature = "ed448"), ED448)
    | group(cfg!(feature = "rs384"), RS384)
    | group(cfg!(feature = "rs512"), RS512)
    | group(cfg!(feature = "rsa-pss"), RSA_PSS)
    | group(cfg!(feature = "fully-specified"), FULLY_SPECIFIED);

const fn group(compiled: bool, bit: OptIn) -> OptIn {
    if compiled { bit } else { 0 }
}

/// Every COSE algorithm in `pubKeyCredParams` order (WebAuthn-3 §5.4.3:
/// most preferred first), with the groups that must all be on for it to
/// be listed. ES256, EdDSA and RS256 need none.
///
/// ML-DSA leads when enabled. The other opt-in algorithms follow the
/// default three, so the algorithm an authenticator picks does not
/// change for authenticators that implement a default one.
const ORDER: [(OptIn, i64); 18] = [
    (ML_DSA, -48),                  // ML-DSA-44
    (ML_DSA, -49),                  // ML-DSA-65
    (ML_DSA, -50),                  // ML-DSA-87
    (0, -7),                        // ES256
    (0, -8),                        // EdDSA
    (0, -257),                      // RS256
    (FULLY_SPECIFIED, -9),          // ESP256
    (FULLY_SPECIFIED, -19),         // Ed25519
    (ES384, -35),                   // ES384
    (ES384 | FULLY_SPECIFIED, -51), // ESP384
    (ES512, -36),                   // ES512
    (ES512 | FULLY_SPECIFIED, -52), // ESP512
    (ED448 | FULLY_SPECIFIED, -53), // Ed448
    (RS384, -258),                  // RS384
    (RS512, -259),                  // RS512
    (RSA_PSS, -37),                 // PS256
    (RSA_PSS, -38),                 // PS384
    (RSA_PSS, -39),                 // PS512
];

#[derive(Clone, Copy)]
struct AlgList {
    algs: [i64; ORDER.len()],
    len: usize,
}

const TABLE_LEN: usize = 1 << COMPILED.count_ones();

static LISTS: [AlgList; TABLE_LEN] = build();

const fn build() -> [AlgList; TABLE_LEN] {
    let mut table = [AlgList {
        algs: [0; ORDER.len()],
        len: 0,
    }; TABLE_LEN];
    let mut index = 0;
    while index < TABLE_LEN {
        let opt = deposit(index);
        let list = &mut table[index];
        let mut i = 0;
        while i < ORDER.len() {
            let (needs, alg) = ORDER[i];
            if opt & needs == needs {
                list.algs[list.len] = alg;
                list.len += 1;
            }
            i += 1;
        }
        index += 1;
    }
    table
}

/// Spreads the bits of table index `index` over the compiled group bits,
/// lowest first.
const fn deposit(index: usize) -> OptIn {
    let (mut opt, mut rest, mut taken) = (0, COMPILED, 0);
    while rest != 0 {
        let group = rest & rest.wrapping_neg(); // lowest compiled group left
        if index & (1 << taken) != 0 {
            opt |= group;
        }
        taken += 1;
        rest &= !group;
    }
    opt
}

/// The table index of `opt`, the inverse of [`deposit`]. `opt` holds only
/// compiled groups, since the builder methods exist only for those.
fn index(opt: OptIn) -> usize {
    debug_assert_eq!(opt & !COMPILED, 0, "opt-in group not compiled");
    let (mut index, mut rest, mut taken) = (0, COMPILED, 0);
    while rest != 0 {
        let group = rest & rest.wrapping_neg();
        if opt & group != 0 {
            index |= 1 << taken;
        }
        taken += 1;
        rest &= !group;
    }
    index
}

/// The algorithms offered and accepted with the groups in `opt` on.
pub(crate) fn allowed(opt: OptIn) -> &'static [i64] {
    let list = &LISTS[index(opt)];
    &list.algs[..list.len]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_list() {
        assert_eq!(allowed(0), [-7, -8, -257]);
    }

    /// Every combination maps back to its own list, keeps ES256, EdDSA
    /// and RS256 in that order, and lists each algorithm once.
    #[test]
    fn every_compiled_combination() {
        for i in 0..TABLE_LEN {
            let opt = deposit(i);
            assert_eq!(opt & !COMPILED, 0);
            assert_eq!(index(opt), i);
            let list = allowed(opt);
            let defaults: Vec<i64> = list
                .iter()
                .copied()
                .filter(|alg| [-7, -8, -257].contains(alg))
                .collect();
            assert_eq!(defaults, [-7, -8, -257], "opt {opt:#010b}");
            for (n, alg) in list.iter().enumerate() {
                assert!(!list[n + 1..].contains(alg), "opt {opt:#010b}: {alg} twice");
            }
        }
    }
}
