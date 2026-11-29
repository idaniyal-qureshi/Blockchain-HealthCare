//! Types shared by the guest (prover side, inside the zkVM) and the host.
//! Same statement and byte layouts as the circom circuit and zkac.py (DESIGN_NOTES.md, "Prototype specification").
#![no_std]
extern crate alloc;

use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

pub const N_POLICIES: usize = 8;

/// Public inputs: committed to the journal, checked by the verifier against its own ledger view.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Public {
    pub p: [u8; 32],
    pub nonce: [u8; 32],
    pub now: u64,
    pub resource: u32,
    pub access: u32,
    pub nullifier: [u8; 32],
    pub commitments: Vec<[u8; 32]>,
}

/// Private witness: only ever inside the guest; never written to the journal.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Witness {
    pub s: [u8; 32],
    pub k_e: [u8; 32],
    pub salt: [u8; 32],
    pub role: u32,
    pub resource: u32,
    pub access: u32,
    pub expiry: u64,
    pub index: u32,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct GuestInput {
    pub witness: Witness,
    pub public: Public,
}

/// e || role || resource || access || expiry || salt  (32 + 4 + 4 + 4 + 8 + 32 = 84 bytes, big-endian integers)
pub fn policy_preimage(entity_id: &[u8; 32], w: &Witness) -> Vec<u8> {
    let mut m = Vec::with_capacity(84);
    m.extend_from_slice(entity_id);
    m.extend_from_slice(&w.role.to_be_bytes());
    m.extend_from_slice(&w.resource.to_be_bytes());
    m.extend_from_slice(&w.access.to_be_bytes());
    m.extend_from_slice(&w.expiry.to_be_bytes());
    m.extend_from_slice(&w.salt);
    m
}
