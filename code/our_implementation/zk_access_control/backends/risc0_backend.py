"""RISC Zero (STARK zkVM) backend for zkac.py. Runs the Rust host (backends/risc0/host) inside WSL Ubuntu and talks to it
over stdin/stdout JSON lines, the same protocol as the circom worker.

Receipts: "succinct" (one STARK, default) or "composite" (one STARK per segment). STARKs rely only on hash functions, so
they are believed post-quantum; the optional Groth16 wrapping RISC Zero offers is NOT used, because it would not be.

Build once (inside WSL):  cd backends/risc0 && CARGO_TARGET_DIR=~/.cache/zkac-risc0-target cargo build --release
"""
from __future__ import annotations

import base64, functools, json, shutil, subprocess, threading

import zkac

DISTRO = "Ubuntu-22.04"
HOST = "$HOME/.cache/zkac-risc0-target/release/host"
ENV = 'export PATH="$HOME/.risc0/bin:$HOME/.cargo/bin:$PATH"; unset RISC0_DEV_MODE'

@functools.lru_cache(maxsize=1)
def available() -> bool:
    if shutil.which("wsl") is None:
        return False
    r = subprocess.run(["wsl", "-d", DISTRO, "--", "bash", "-lc", f"test -x {HOST}"], capture_output=True)
    return r.returncode == 0

def _bytes(b: bytes) -> list[int]:
    return list(b)

def public_json(pub: zkac.Public) -> dict:
    return {"p": _bytes(pub.p), "nonce": _bytes(pub.nonce), "now": pub.now, "resource": pub.resource, "access": pub.access,
            "nullifier": _bytes(pub.nullifier), "commitments": [_bytes(c) for c in pub.commitments]}

def witness_json(w: zkac.Witness) -> dict:
    return {"s": _bytes(w.s), "k_e": _bytes(w.k_e), "salt": _bytes(w.salt), "role": w.role, "resource": w.resource,
            "access": w.access, "expiry": w.expiry, "index": w.index}

class Risc0Backend:
    # Proving one request takes ~2 min (composite) on the development PC's CPU, so the verifier's challenge window must be
    # much longer than the baseline's 30 s or every proof arrives stale. Freshness then means "minutes", not "seconds".
    challenge_ttl_s = 600.0

    def __init__(self, kind: str = "succinct", segment_po2: int | None = None):
        if not available():
            raise RuntimeError("RISC Zero host not built (see module docstring)")
        self.kind, self.name = kind, f"risc0-{kind}"
        env = ENV + (f"; export ZKAC_SEGMENT_PO2={segment_po2}" if segment_po2 else "")
        self._proc = subprocess.Popen(["wsl", "-d", DISTRO, "--", "bash", "-lc", f"{env}; exec {HOST}"],
                                      stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                      text=True, bufsize=1)
        ready = json.loads(self._proc.stdout.readline())
        assert ready.get("ready"), ready
        self.image_id = ready.get("image_id")
        self._lock, self._id = threading.Lock(), 0
        self.last_verify_ms = self.last_cycles = None

    def _call(self, msg: dict) -> dict:
        with self._lock:
            self._id += 1
            msg["id"] = self._id
            self._proc.stdin.write(json.dumps(msg) + "\n")
            self._proc.stdin.flush()
            return json.loads(self._proc.stdout.readline())

    def prove(self, witness: zkac.Witness, public: zkac.Public) -> zkac.Proof:
        r = self._call({"op": "prove", "kind": self.kind, "witness": witness_json(witness), "public": public_json(public)})
        if not r.get("ok"):
            raise zkac.ProofError(r.get("error", "guest rejected the witness"))
        self.last_cycles = {k: r.get(k) for k in ("cycles", "user_cycles", "segments")}
        return zkac.Proof(self.name, r["receipt"], len(base64.b64decode(r["receipt"])), r["ms"])

    def verify(self, proof: zkac.Proof, public: zkac.Public) -> bool:
        if proof.backend != self.name:
            return False
        r = self._call({"op": "verify", "receipt": proof.data, "public": public_json(public)})
        self.last_verify_ms = r.get("ms")
        return bool(r.get("ok") and r.get("valid"))

    def close(self):
        if self._proc.poll() is None:
            self._proc.stdin.close()
            self._proc.wait(timeout=30)
