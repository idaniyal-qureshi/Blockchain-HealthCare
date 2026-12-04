//! zkVM guest: proves the ZK authorisation statement (DESIGN_NOTES.md, "Prototype specification").
//! The witness (s, k_e, salt, policy) is read privately and never leaves the guest; only `Public` is committed.
//! If any check fails the guest panics, so no receipt can be produced for an unauthorised request.
use risc0_zkvm::guest::env;
use risc0_zkvm::sha::{Impl, Sha256};
use zkac_core::{policy_preimage, GuestInput, N_POLICIES};

fn sha256(data: &[u8]) -> [u8; 32] {
    let d = Impl::hash_bytes(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_bytes());
    out
}

fn main() {
    let GuestInput { witness: w, public: p } = env::read();
    assert_eq!(p.commitments.len(), N_POLICIES, "commitment list has wrong length");

    // 1. SHA256(s) = p   (paper Eq 6 / 7 / 17, without revealing s)
    assert_eq!(sha256(&w.s), p.p, "consent commitment mismatch");

    // 2. nullifier = SHA256(s || nonce): the proof is bound to this one challenge
    let mut sn = [0u8; 64];
    sn[..32].copy_from_slice(&w.s);
    sn[32..].copy_from_slice(&p.nonce);
    assert_eq!(sha256(&sn), p.nullifier, "nullifier mismatch");

    // 5. entity id = SHA256(k_e);  3. its salted policy commitment is one of the patient's on-chain commitments
    let entity_id = sha256(&w.k_e);
    let c = sha256(&policy_preimage(&entity_id, &w));
    let i = w.index as usize;
    assert!(i < N_POLICIES && p.commitments[i] == c, "policy commitment not on the ledger");

    // 4. the policy covers this request and has not expired
    assert_eq!(w.resource, p.resource, "resource mismatch");
    assert_eq!(w.access, p.access, "access level mismatch");
    assert!(w.expiry > p.now, "policy expired");

    env::commit(&p);
}
