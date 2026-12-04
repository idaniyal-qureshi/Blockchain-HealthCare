"""circom + snarkjs (Groth16, BN254) backend for zkac.py. Talks to backends/circom/worker.js over stdin/stdout JSON lines.

Not post-quantum: Groth16 relies on elliptic-curve pairings. Trusted setup is a local, single-contributor prototype setup.
"""
from __future__ import annotations

import json, pathlib, shutil, subprocess, threading

import zkac

DIR = pathlib.Path(__file__).resolve().parent / "circom"
BUILD = DIR / "build"

def available() -> bool:
    return (shutil.which("node") is not None and (DIR / "node_modules" / "snarkjs").exists()
            and (BUILD / "authorization.zkey").exists() and (BUILD / "verification_key.json").exists())

def circuit_input(w: zkac.Witness, pub: zkac.Public) -> dict:
    """Witness + public inputs in the circuit's signal names. Big numbers as decimal strings."""
    sel = [1 if i == w.index else 0 for i in range(zkac.N_POLICIES)]
    return {
        "s": zkac.to_bits(w.s), "k_e": zkac.to_bits(w.k_e), "salt": zkac.to_bits(w.salt),
        "role": str(w.role), "resource": str(w.resource), "access": str(w.access), "expiry": str(w.expiry), "sel": sel,
        **public_signals_dict(pub),
    }

def public_signals_dict(pub: zkac.Public) -> dict:
    p_hi, p_lo = zkac.to_limbs(pub.p)
    n_hi, n_lo = zkac.to_limbs(pub.nonce)
    u_hi, u_lo = zkac.to_limbs(pub.nullifier)
    limbs = [zkac.to_limbs(c) for c in pub.commitments]
    return {
        "p_hi": str(p_hi), "p_lo": str(p_lo), "nonce_hi": str(n_hi), "nonce_lo": str(n_lo), "now": str(pub.now),
        "resource_req": str(pub.resource), "access_req": str(pub.access), "nul_hi": str(u_hi), "nul_lo": str(u_lo),
        "c_hi": [str(hi) for hi, _ in limbs], "c_lo": [str(lo) for _, lo in limbs],
    }

def public_signals(pub: zkac.Public) -> list[str]:
    """The public-signal vector in the circuit's declaration order (what snarkjs puts in publicSignals)."""
    d = public_signals_dict(pub)
    return [d["p_hi"], d["p_lo"], d["nonce_hi"], d["nonce_lo"], d["now"], d["resource_req"], d["access_req"],
            d["nul_hi"], d["nul_lo"], *d["c_hi"], *d["c_lo"]]

class CircomBackend:
    name = "circom-groth16"

    def __init__(self):
        if not available():
            raise RuntimeError("circom backend not built: run `npm install` and `python build.py` in backends/circom")
        self._proc = subprocess.Popen(["node", str(DIR / "worker.js")], cwd=DIR, stdin=subprocess.PIPE,
                                      stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, bufsize=1)
        assert json.loads(self._proc.stdout.readline()).get("ready")
        self._lock, self._id = threading.Lock(), 0
        self.last_verify_ms = None

    def _call(self, msg: dict) -> dict:
        with self._lock:
            self._id += 1
            msg["id"] = self._id
            self._proc.stdin.write(json.dumps(msg) + "\n")
            self._proc.stdin.flush()
            return json.loads(self._proc.stdout.readline())

    def prove(self, witness: zkac.Witness, public: zkac.Public) -> zkac.Proof:
        r = self._call({"op": "prove", "input": circuit_input(witness, public)})
        if not r.get("ok"):
            raise zkac.ProofError(r.get("error", "witness does not satisfy the circuit"))
        data = {"proof": r["proof"], "publicSignals": r["publicSignals"]}
        return zkac.Proof(self.name, data, len(json.dumps(r["proof"], separators=(",", ":"))), r["ms"])

    def verify(self, proof: zkac.Proof, public: zkac.Public) -> bool:
        if proof.backend != self.name:
            return False
        # Verify against the verifier's own public inputs, never the prover-supplied publicSignals.
        r = self._call({"op": "verify", "proof": proof.data["proof"], "publicSignals": public_signals(public)})
        self.last_verify_ms = r.get("ms")
        return bool(r.get("ok") and r.get("valid"))

    def close(self):
        if self._proc.poll() is None:
            self._proc.stdin.close()
            self._proc.wait(timeout=10)
