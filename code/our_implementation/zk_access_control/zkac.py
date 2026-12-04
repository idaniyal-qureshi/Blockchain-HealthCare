"""ZK access control: the shared protocol layer (see DESIGN_NOTES.md, "Prototype specification").

Both proof backends (circom + snarkjs, RISC Zero) prove the same statement; this module holds everything around the proof:
the ledger state, the patient device, the requester (hospital) and the verifier. A backend only has to implement
`prove(witness, public) -> Proof` and `verify(proof, public) -> bool`.

The paper's consent secret and pseudonym are reused unchanged by importing the baseline `PatientDevice` from
code/v2_components/access_control.py (Eq 5: s = HMAC(k_dev, patientID || permission); Eq 6 / 17: p = SHA256(s)), so the ZK
version enrols exactly the same on-chain commitment as the paper. The baseline file is imported, never modified.
"""
from __future__ import annotations

import hashlib, os, pathlib, sys, time
from dataclasses import dataclass, field

BASE = pathlib.Path(__file__).resolve().parents[2] / "v2_components"
if str(BASE) not in sys.path:
    sys.path.insert(0, str(BASE))
import access_control as base   # noqa: E402  (paper-faithful baseline, imported read-only)

N_POLICIES = 8                     # on-chain policy slots per patient (circuit size is fixed to this)
CHALLENGE_TTL_S = 30.0             # same acceptable timestamp window as the baseline (Sec 4.3.2 assumption)
RETRY_K = 3                        # Algorithm 4 bound, as in the baseline
RATE_LIMIT = (20, 60.0)            # at most 20 verification attempts per pseudonym per 60 s (ZK verify is not free)

ROLES = {"doctor": 1, "nurse": 2, "auditor": 3}
RESOURCES = {"EHR": 1, "audit_logs": 2}
ACCESS = {"read": 1, "write": 2}
EMPTY_SLOT = bytes(32)             # padding commitment; nobody knows a preimage of all-zero SHA-256 output

def H(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()

# ---------------------------------------------------------------------------------------------------- encodings
def policy_bytes(entity_id: bytes, role: int, resource: int, access: int, expiry: int) -> bytes:
    """Paper Eq 8 tuple pi = <e, r, R, a, t_e> in the fixed big-endian layout the circuit / guest hash."""
    return entity_id + role.to_bytes(4, "big") + resource.to_bytes(4, "big") + access.to_bytes(4, "big") + expiry.to_bytes(8, "big")

def policy_commitment(entity_id: bytes, role: int, resource: int, access: int, expiry: int, salt: bytes) -> bytes:
    return H(policy_bytes(entity_id, role, resource, access, expiry) + salt)

def nullifier(s: bytes, nonce: bytes) -> bytes:
    return H(s + nonce)

def to_limbs(b32: bytes) -> tuple[int, int]:
    return int.from_bytes(b32[:16], "big"), int.from_bytes(b32[16:], "big")

def to_bits(b: bytes) -> list[int]:
    return [(byte >> (7 - j)) & 1 for byte in b for j in range(8)]

# ---------------------------------------------------------------------------------------------------- proof data
@dataclass(frozen=True)
class Public:
    """Everything the verifier checks the proof against. Built independently by prover and verifier."""
    p: bytes                       # consent commitment SHA256(s), from the ledger
    nonce: bytes                   # verifier-issued challenge
    now: int                       # verifier clock, part of the challenge
    resource: int                  # requested resource
    access: int                    # requested access level
    nullifier: bytes               # SHA256(s || nonce), supplied by the prover
    commitments: tuple[bytes, ...] # the patient's N on-chain policy commitments (padded)

@dataclass(frozen=True)
class Witness:
    s: bytes
    k_e: bytes
    salt: bytes
    role: int
    resource: int
    access: int
    expiry: int
    index: int                     # which of the N commitments is ours

@dataclass
class Proof:
    backend: str
    data: object                   # backend-specific proof object
    size_bytes: int
    prove_ms: float

class ProofError(Exception):
    """The prover could not produce a proof (the witness does not satisfy the statement)."""

# ---------------------------------------------------------------------------------------------------- ledger
@dataclass
class Ledger:
    """On-chain state the verifier reads. Only commitments, never secrets, policies or identities."""
    consent: dict = field(default_factory=dict)        # (pseudonym, permission) -> p
    policies: dict = field(default_factory=dict)       # pseudonym -> list of up to N commitments
    audit: list = field(default_factory=list)

    def commitments(self, pseud: str) -> tuple[bytes, ...]:
        cs = list(self.policies.get(pseud, []))
        return tuple(cs + [EMPTY_SLOT] * (N_POLICIES - len(cs)))

    def log(self, event: str, pseud: str):
        self.audit.append(dict(event=event, who=pseud, t=time.time()))

# ---------------------------------------------------------------------------------------------------- patient side
class ZKPatientDevice(base.PatientDevice):
    """The baseline patient device (Eq 5 secret, pseudonym, key rotation on revoke) plus salted policy commitments."""

    def __init__(self, pid: str):
        super().__init__(pid)
        self._policies = {}            # (entity_id, resource) -> commitment; Eq 10 enforced here

    def grant(self, ledger: Ledger, permission: str) -> bytes:
        """Token grant: put p = SHA256(s) on the ledger, return s for the hospital (paper Sec 4.3.2)."""
        p, s = self.issue_token(permission)
        ledger.consent[(self.pseud, permission)] = p
        ledger.log("grant", self.pseud)
        return s

    def revoke_consent(self, ledger: Ledger, permission: str) -> bytes:
        p, s = self.revoke(permission)
        ledger.consent[(self.pseud, permission)] = p
        ledger.log("revoke", self.pseud)
        return s

    def define_policy(self, ledger: Ledger, entity_id: bytes, role: str, resource: str, access: str, expiry: int) -> dict:
        """Eqs 8-9 with a salted commitment. Eq 10 (latest expiry wins) is applied at issuance: a new policy for the same
        (entity, resource) replaces the old one, so at most one is ever active. Returns the opening for the entity."""
        r, R, a = ROLES[role], RESOURCES[resource], ACCESS[access]
        salt = os.urandom(32)
        c = policy_commitment(entity_id, r, R, a, expiry, salt)
        lst = ledger.policies.setdefault(self.pseud, [])
        old = self._policies.get((entity_id, R))
        if old is not None and old in lst:
            lst.remove(old)
        if len(lst) >= N_POLICIES:
            raise ValueError(f"at most {N_POLICIES} active policies per patient")
        lst.append(c)
        self._policies[(entity_id, R)] = c
        ledger.log("policy_define", self.pseud)
        return dict(role=r, resource=R, access=a, expiry=expiry, salt=salt)

    def revoke_policy(self, ledger: Ledger, entity_id: bytes, resource: str):
        c = self._policies.pop((entity_id, RESOURCES[resource]), None)
        if c is not None and c in ledger.policies.get(self.pseud, []):
            ledger.policies[self.pseud].remove(c)
        ledger.log("policy_revoke", self.pseud)

# ---------------------------------------------------------------------------------------------------- requester side
@dataclass
class Request:
    pseud: str
    permission: str
    nonce: bytes
    now: int
    resource: int
    access: int
    nullifier: bytes
    proof: Proof

class ZKRequester:
    """A hospital node: holds its identity key k_e, consent secrets and policy openings. None of them leave this object."""

    def __init__(self, name: str, backend):
        self.name, self.backend = name, backend
        self._k_e = os.urandom(32)
        self._secrets, self._policies = {}, {}

    @property
    def entity_id(self) -> bytes:
        return H(self._k_e)

    def receive_consent(self, pseud: str, permission: str, s: bytes):
        self._secrets[(pseud, permission)] = s

    def receive_policy(self, pseud: str, opening: dict):
        self._policies[(pseud, opening["resource"])] = opening

    def request(self, verifier: "ZKVerifier", pseud: str, permission: str, resource: str, access: str) -> Request:
        """Get a fresh challenge, prove the statement for it, return the request. Raises ProofError if not authorised."""
        nonce, now = verifier.issue_challenge(pseud)
        R, a = RESOURCES[resource], ACCESS[access]
        s = self._secrets.get((pseud, permission))
        op = self._policies.get((pseud, R))
        if s is None or op is None:
            raise ProofError("no consent secret or policy for this request")
        commitments = verifier.ledger.commitments(pseud)
        c = policy_commitment(self.entity_id, op["role"], op["resource"], op["access"], op["expiry"], op["salt"])
        index = commitments.index(c) if c in commitments else 0       # a stale opening simply fails to prove
        n = nullifier(s, nonce)
        public = Public(verifier.ledger.consent.get((pseud, permission), EMPTY_SLOT), nonce, now, R, a, n, commitments)
        witness = Witness(s, self._k_e, op["salt"], op["role"], op["resource"], op["access"], op["expiry"], index)
        proof = self.backend.prove(witness, public)
        return Request(pseud, permission, nonce, now, R, a, n, proof)

# ---------------------------------------------------------------------------------------------------- verifier side
class ZKVerifier:
    def __init__(self, ledger: Ledger, backend, ttl_s: float | None = None, clock=time.time):
        """ttl_s: how long a challenge stays valid. It must exceed the prover's proving time, so by default it comes from
        the backend (`challenge_ttl_s`): 30 s like the baseline for fast provers, longer for slow ones (RISC Zero on a CPU)."""
        if ttl_s is None:
            ttl_s = getattr(backend, "challenge_ttl_s", CHALLENGE_TTL_S)
        self.ledger, self.backend, self.ttl, self.clock = ledger, backend, ttl_s, clock
        self._challenges = {}          # nonce -> (pseud, now, issued_at)
        self._nullifiers = set()
        self._attempts = {}            # pseud -> recent attempt times (rate limit)

    def issue_challenge(self, pseud: str) -> tuple[bytes, int]:
        nonce, now = os.urandom(32), int(self.clock())
        self._challenges[nonce] = (pseud, now, self.clock())
        return nonce, now

    def _rate_ok(self, pseud: str) -> bool:
        limit, window = RATE_LIMIT
        t = self.clock()
        recent = [x for x in self._attempts.get(pseud, []) if t - x < window]
        recent.append(t)
        self._attempts[pseud] = recent
        return len(recent) <= limit

    def verify(self, req: Request) -> bool:
        """Accept iff the challenge is ours, unused and fresh, the nullifier is new, and the proof verifies against
        public inputs the verifier builds itself from the ledger (never taken from the request)."""
        ok = False
        ch = self._challenges.get(req.nonce)
        if (self._rate_ok(req.pseud) and ch is not None and ch[0] == req.pseud and ch[1] == req.now
                and self.clock() - ch[2] <= self.ttl and req.nullifier not in self._nullifiers):
            public = Public(self.ledger.consent.get((req.pseud, req.permission), EMPTY_SLOT), req.nonce, ch[1],
                            req.resource, req.access, req.nullifier, self.ledger.commitments(req.pseud))
            try:
                ok = bool(self.backend.verify(req.proof, public))
            except Exception:
                ok = False
        if ch is not None:
            del self._challenges[req.nonce]      # a challenge is single-use, whatever the outcome
        if ok:
            self._nullifiers.add(req.nullifier)
        self.ledger.log("allow" if ok else "deny", req.pseud)
        return ok

    def verify_with_retry(self, make_request, k: int = RETRY_K) -> int:
        """Algorithm 4 in ZK form: every attempt is a new challenge and a new proof; d = 1 on the first success."""
        for _ in range(k):
            try:
                if self.verify(make_request()):
                    return 1
            except ProofError:
                pass
        return 0
