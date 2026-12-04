"""Behaviour of the ZK access control, run against every available backend.

Mirrors the baseline's access-control scenarios (code/v2_components/tests/test_access_control.py), with one difference that
is the point of this module: the attacks the paper's scheme lets through (captured-token replay, policy token copied from the
ledger, another entity using a policy) must now be rejected. Backends whose toolchain is not installed are skipped.
"""
import base64, json

import pytest

import zkac
import reference_backend
import circom_backend
import risc0_backend

BACKENDS = ["reference", "circom", "risc0"]

@pytest.fixture(scope="module", params=BACKENDS)
def backend(request):
    if request.param == "reference":
        yield reference_backend.ReferenceBackend()
        return
    if request.param == "circom":
        if not circom_backend.available():
            pytest.skip("circom backend not built (npm install + python build.py in backends/circom)")
        b = circom_backend.CircomBackend()
    else:
        if not risc0_backend.available():
            pytest.skip("RISC Zero host not built (cargo build --release in backends/risc0, inside WSL)")
        b = risc0_backend.Risc0Backend(kind="composite")   # fastest receipt kind; compare.py also measures succinct
    yield b
    b.close()

class Clock:
    def __init__(self): self.t = 1_800_000_000.0
    def __call__(self): return self.t

@pytest.fixture
def world(backend):
    """A patient who granted hospA read access to their EHR for one hour."""
    clock = Clock()
    ledger = zkac.Ledger()
    verifier = zkac.ZKVerifier(ledger, backend, clock=clock)
    patient = zkac.ZKPatientDevice("patient-0001")
    hosp = zkac.ZKRequester("hospA", backend)
    hosp.receive_consent(patient.pseud, "read_ehr", patient.grant(ledger, "read_ehr"))
    hosp.receive_policy(patient.pseud, patient.define_policy(ledger, hosp.entity_id, "doctor", "EHR", "read", int(clock.t) + 3600))
    return dict(clock=clock, ledger=ledger, verifier=verifier, patient=patient, hosp=hosp, backend=backend)

def ask(w, who=None, resource="EHR", access="read", permission="read_ehr"):
    who = who or w["hosp"]
    return who.request(w["verifier"], w["patient"].pseud, permission, resource, access)

# ---------------------------------------------------------------------------------------------------- legitimate use
def test_legitimate_request_is_accepted(world):
    assert world["verifier"].verify(ask(world))

def test_secret_is_reusable_with_a_fresh_proof(world):
    assert world["verifier"].verify(ask(world)) and world["verifier"].verify(ask(world))

def test_the_request_never_contains_the_secret_or_identity(world):
    """What travels to the verifier: the proof plus nonce, now, resource, access, nullifier. None may hold s, k_e or e."""
    req = ask(world)
    if req.proof.backend == "reference":
        pytest.skip("the reference backend's proof is the witness itself (not zero-knowledge, by design)")
    if req.proof.backend.startswith("risc0"):
        raw = base64.b64decode(req.proof.data)                       # the receipt bytes
    else:
        raw = json.dumps(req.proof.data["proof"]).encode()
    hosp = world["hosp"]
    for secret in [hosp._secrets[(world["patient"].pseud, "read_ehr")], hosp._k_e, hosp.entity_id]:
        assert secret not in raw and secret.hex().encode() not in raw and secret not in (req.nonce, req.nullifier)

# ---------------------------------------------------------------------------------------------------- attacks the paper lets through
def test_exact_replay_is_rejected(world):
    req = ask(world)
    assert world["verifier"].verify(req)
    assert not world["verifier"].verify(req)

def test_captured_proof_rebound_to_a_fresh_challenge_is_rejected(world):
    """The paper accepts a captured token with a fresh nonce (FP 100 %). A proof is bound to its own challenge."""
    captured = ask(world)
    assert world["verifier"].verify(captured)
    nonce, now = world["verifier"].issue_challenge(world["patient"].pseud)
    captured.nonce, captured.now = nonce, now
    assert not world["verifier"].verify(captured)

def test_policy_commitment_copied_from_the_ledger_is_useless(world):
    """The paper accepts a policy token copied from the ledger (FP 100 %). Here the ledger holds only a salted hash."""
    thief = zkac.ZKRequester("ledger-reader", world["backend"])
    thief.receive_consent(world["patient"].pseud, "read_ehr", world["hosp"]._secrets[(world["patient"].pseud, "read_ehr")])
    c = world["ledger"].policies[world["patient"].pseud][0]
    thief.receive_policy(world["patient"].pseud, dict(role=1, resource=1, access=1, expiry=2**40, salt=c))
    with pytest.raises(zkac.ProofError):
        ask(world, who=thief)

def test_another_entity_cannot_use_hospA_policy(world):
    """Even with hospA's consent secret and full policy opening, hospB lacks hospA's key k_e."""
    hospB = zkac.ZKRequester("hospB", world["backend"])
    pseud = world["patient"].pseud
    hospB.receive_consent(pseud, "read_ehr", world["hosp"]._secrets[(pseud, "read_ehr")])
    hospB.receive_policy(pseud, world["hosp"]._policies[(pseud, zkac.RESOURCES["EHR"])])
    with pytest.raises(zkac.ProofError):
        ask(world, who=hospB)

# ---------------------------------------------------------------------------------------------------- what the paper already rejects
def test_wrong_secret_cannot_prove(world):
    forger = zkac.ZKRequester("forger", world["backend"])
    forger._k_e = world["hosp"]._k_e
    forger.receive_consent(world["patient"].pseud, "read_ehr", bytes(32))
    forger.receive_policy(world["patient"].pseud, world["hosp"]._policies[(world["patient"].pseud, 1)])
    with pytest.raises(zkac.ProofError):
        ask(world, who=forger)

def test_stale_challenge_is_rejected(world):
    req = ask(world)
    world["clock"].t += world["verifier"].ttl + 1
    assert not world["verifier"].verify(req)

def test_challenge_window_exceeds_proving_time(world):
    """A challenge must outlive the proof it asks for, or honest requests arrive stale."""
    req = ask(world)
    assert req.proof.prove_ms / 1000 < world["verifier"].ttl

def test_unknown_challenge_is_rejected(world):
    req = ask(world)
    req.nonce = bytes(32)
    assert not world["verifier"].verify(req)

def test_revoked_consent_old_secret_fails_new_secret_works(world):
    pseud = world["patient"].pseud
    new_s = world["patient"].revoke_consent(world["ledger"], "read_ehr")
    with pytest.raises(zkac.ProofError):
        ask(world)
    world["hosp"].receive_consent(pseud, "read_ehr", new_s)
    assert world["verifier"].verify(ask(world))

# ---------------------------------------------------------------------------------------------------- policies (Eqs 8-10)
@pytest.mark.parametrize("resource,access", [("EHR", "write"), ("audit_logs", "read")])
def test_policy_does_not_cover_other_access_or_resource(world, resource, access):
    with pytest.raises(zkac.ProofError):
        ask(world, resource=resource, access=access)

def test_expired_policy_cannot_prove(world):
    world["clock"].t += 3601
    with pytest.raises(zkac.ProofError):
        ask(world)

def test_eq10_newer_policy_replaces_older_for_same_resource(world):
    pseud, hosp = world["patient"].pseud, world["hosp"]
    old = hosp._policies[(pseud, 1)]
    hosp.receive_policy(pseud, world["patient"].define_policy(world["ledger"], hosp.entity_id, "doctor", "EHR", "write",
                                                             int(world["clock"].t) + 7200))
    assert world["verifier"].verify(ask(world, access="write"))
    hosp.receive_policy(pseud, old)                       # the replaced policy no longer opens any on-chain commitment
    with pytest.raises(zkac.ProofError):
        ask(world, access="read")

def test_policy_for_another_resource_does_not_disable_ehr(world):
    """Unlike the literal reading of Eq 10 in the baseline, an unrelated newer policy leaves EHR access intact."""
    pseud, hosp = world["patient"].pseud, world["hosp"]
    hosp.receive_policy(pseud, world["patient"].define_policy(world["ledger"], hosp.entity_id, "doctor", "audit_logs",
                                                             "read", int(world["clock"].t) + 7200))
    assert world["verifier"].verify(ask(world)) and world["verifier"].verify(ask(world, resource="audit_logs"))

def test_revoked_policy_cannot_prove(world):
    world["patient"].revoke_policy(world["ledger"], world["hosp"].entity_id, "EHR")
    with pytest.raises(zkac.ProofError):
        ask(world)

# ---------------------------------------------------------------------------------------------------- Algorithm 4, rate limit, privacy
def corrupted(req):
    req.nullifier = bytes([req.nullifier[0] ^ 1]) + req.nullifier[1:]
    return req

def test_algorithm4_succeeds_after_two_bad_attempts(world):
    n = iter(range(10))
    assert world["verifier"].verify_with_retry(lambda: corrupted(ask(world)) if next(n) < 2 else ask(world)) == 1

def test_algorithm4_gives_up_after_k(world):
    assert world["verifier"].verify_with_retry(lambda: corrupted(ask(world))) == 0

def test_rate_limit_caps_attempts_per_pseudonym(world, monkeypatch):
    monkeypatch.setattr(zkac, "RATE_LIMIT", (2, 60.0))
    reqs = [ask(world) for _ in range(3)]
    assert [world["verifier"].verify(r) for r in reqs] == [True, True, False]

def test_ledger_and_audit_hold_no_identity_or_role(world):
    ask(world)
    blob = json.dumps({"audit": world["ledger"].audit, "consent": {str(k): v.hex() for k, v in world["ledger"].consent.items()},
                       "policies": {k: [c.hex() for c in v] for k, v in world["ledger"].policies.items()}})
    for leak in ["patient-0001", "hospA", "doctor", world["hosp"].entity_id.hex()]:
        assert leak not in blob

def test_verifier_uses_its_own_public_inputs(world):
    """A prover-supplied public-signal vector is ignored: only the verifier's ledger view counts."""
    req = ask(world)
    if req.proof.backend == "circom-groth16":
        req.proof.data["publicSignals"] = ["0"] * len(req.proof.data["publicSignals"])
    assert world["verifier"].verify(req)

def test_timings_are_recorded(world):
    req = ask(world)
    assert req.proof.prove_ms >= 0 and (req.proof.size_bytes > 0 or req.proof.backend == "reference")
