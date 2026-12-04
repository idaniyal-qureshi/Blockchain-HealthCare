"""Reference backend: checks the exact statement the circuit and the RISC Zero guest prove, in plain Python.

NOT zero-knowledge (the "proof" is the witness itself). It exists as an oracle: the protocol layer and the tests run against
it on any machine, and both real backends must accept and reject exactly the same requests it does.
"""
from __future__ import annotations

import time

import zkac

def statement_holds(w: zkac.Witness, pub: zkac.Public) -> bool:
    """The five checks of DESIGN_NOTES.md, "Prototype specification"."""
    if not (0 <= w.index < zkac.N_POLICIES):
        return False
    c = zkac.policy_commitment(zkac.H(w.k_e), w.role, w.resource, w.access, w.expiry, w.salt)
    return (zkac.H(w.s) == pub.p                                   # 1. SHA256(s) = p
            and zkac.nullifier(w.s, pub.nonce) == pub.nullifier   # 2. bound to this challenge
            and pub.commitments[w.index] == c                     # 3. + 5. committed policy of entity SHA256(k_e)
            and w.resource == pub.resource and w.access == pub.access
            and w.expiry > pub.now)                               # 4. covers the request, not expired

class ReferenceBackend:
    name = "reference"

    def prove(self, witness: zkac.Witness, public: zkac.Public) -> zkac.Proof:
        t0 = time.perf_counter()
        if not statement_holds(witness, public):
            raise zkac.ProofError("witness does not satisfy the statement")
        return zkac.Proof(self.name, witness, 0, (time.perf_counter() - t0) * 1000)

    def verify(self, proof: zkac.Proof, public: zkac.Public) -> bool:
        return proof.backend == self.name and statement_holds(proof.data, public)
