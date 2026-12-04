"""Side-by-side comparison: the paper's hash-commitment scheme (baseline) vs the ZK versions (circom/Groth16, RISC Zero).

    python compare.py                      # every available backend, results in output/
    python compare.py --attempts 3 --timing-runs 5 --backends circom

Security: the same attack scenarios against every scheme, acceptance counted per attempt. An attacker who cannot produce a
proof at all (ProofError) counts as rejected: that is exactly what zero knowledge buys. Performance: proof generation and
verification time, proof size, one-off setup cost.
"""
from __future__ import annotations

import argparse, json, os, pathlib, statistics, sys, time

HERE = pathlib.Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE / "backends")]
import zkac                                   # noqa: E402  (also puts the baseline on sys.path)
import access_control as base                 # noqa: E402
import reference_backend, circom_backend, risc0_backend   # noqa: E402

OUT = HERE / "output"

# ---------------------------------------------------------------------------------------------------- baseline (paper)
def baseline_attacks(n: int) -> dict:
    """The paper's scheme (code/v2_components/access_control.py, unchanged), same scenarios as the ZK suite."""
    dev = base.PatientDevice("patient-bench"); ac = base.HashCommitmentAC(audit_sink=lambda e: None)
    p, s = dev.issue_token("read_ehr"); ac.enroll(dev.pseud, "read_ehr", p); hosp = base.Requester("hospA", s)
    ps = base.PolicyStore(audit_sink=lambda e: None)
    p_pol = ps.define(dev, "hospA", "doctor", "EHR", "read", time.time() + 3600)
    captured = hosp.request(dev.pseud, "read_ehr"); ac.verify(captured)
    res = {
        "legitimate request": [ac.verify(hosp.request(dev.pseud, "read_ehr")) for _ in range(n)],
        "forged secret": [ac.verify(base.Requester("x", os.urandom(32)).request(dev.pseud, "read_ehr")) for _ in range(n)],
        "exact replay": [ac.verify(captured) for _ in range(n)],
        "captured request, fresh challenge": [ac.verify(base.Requester("x", captured["token"]).request(dev.pseud, "read_ehr")) for _ in range(n)],
        "stale request": [ac.verify(hosp.request(dev.pseud, "read_ehr", now=time.time() - 120)) for _ in range(n)],
        "policy copied from ledger": [ps.check(dev.pseud, ps.pol[dev.pseud][0]["p"], "EHR", "read") for _ in range(n)],
        "other entity uses hospA policy": [ps.check(dev.pseud, p_pol, "EHR", "read") for _ in range(n)],   # no requester check
        "forged policy": [ps.check(dev.pseud, os.urandom(32), "EHR", "read") for _ in range(n)],
    }
    p2, s2 = dev.revoke("read_ehr"); ac.revoke(dev.pseud, "read_ehr", p2)
    res["revoked secret"] = [ac.verify(hosp.request(dev.pseud, "read_ehr")) for _ in range(n)]
    return res

def baseline_timing(n: int) -> dict:
    dev = base.PatientDevice("patient-bench"); ac = base.HashCommitmentAC(audit_sink=lambda e: None)
    p, s = dev.issue_token("read_ehr"); ac.enroll(dev.pseud, "read_ehr", p); hosp = base.Requester("hospA", s)
    gen, ver = [], []
    for i in range(n):
        t0 = time.perf_counter(); base.H(dev.secret(f"perm{i}")); gen.append((time.perf_counter() - t0) * 1000)
        req = hosp.request(dev.pseud, "read_ehr")
        t0 = time.perf_counter(); ac.verify(req); ver.append((time.perf_counter() - t0) * 1000)
    return dict(prove_ms=gen, verify_ms=ver, size_bytes=[32] * n)   # the "proof" is the 32-byte secret itself

# ---------------------------------------------------------------------------------------------------- ZK schemes
def zk_world(backend):
    ledger = zkac.Ledger(); verifier = zkac.ZKVerifier(ledger, backend)
    patient = zkac.ZKPatientDevice("patient-bench"); hosp = zkac.ZKRequester("hospA", backend)
    hosp.receive_consent(patient.pseud, "read_ehr", patient.grant(ledger, "read_ehr"))
    hosp.receive_policy(patient.pseud, patient.define_policy(ledger, hosp.entity_id, "doctor", "EHR", "read", int(time.time()) + 3600))
    return ledger, verifier, patient, hosp

def attempt(verifier, make_request) -> bool:
    try:
        return verifier.verify(make_request())
    except zkac.ProofError:
        return False                     # could not even produce a proof

def zk_attacks(backend, n: int) -> dict:
    ledger, verifier, patient, hosp = zk_world(backend)
    pseud = patient.pseud
    ask = lambda who: who.request(verifier, pseud, "read_ehr", "EHR", "read")
    s = hosp._secrets[(pseud, "read_ehr")]; opening = hosp._policies[(pseud, 1)]

    def rebound():
        cap = ask(hosp); verifier.verify(cap)
        cap.nonce, cap.now = verifier.issue_challenge(pseud)
        return cap
    def replay():
        cap = ask(hosp); verifier.verify(cap)
        return cap
    def stale():
        req = ask(hosp); verifier._challenges[req.nonce] = (pseud, req.now, time.time() - verifier.ttl - 1)
        return req
    def other(name, secret=s, pol=opening, key=None):
        r = zkac.ZKRequester(name, backend)
        if key: r._k_e = key
        r.receive_consent(pseud, "read_ehr", secret); r.receive_policy(pseud, pol)
        return lambda: ask(r)

    c = ledger.policies[pseud][0]
    res = {
        "legitimate request": [attempt(verifier, lambda: ask(hosp)) for _ in range(n)],
        "forged secret": [attempt(verifier, other("forger", secret=os.urandom(32), key=hosp._k_e)) for _ in range(n)],
        "exact replay": [attempt(verifier, replay) for _ in range(n)],
        "captured request, fresh challenge": [attempt(verifier, rebound) for _ in range(n)],
        "stale request": [attempt(verifier, stale) for _ in range(n)],
        "policy copied from ledger": [attempt(verifier, other("reader", pol=dict(role=1, resource=1, access=1, expiry=2**40, salt=c)))
                                      for _ in range(n)],
        "other entity uses hospA policy": [attempt(verifier, other("hospB")) for _ in range(n)],
        "forged policy": [attempt(verifier, other("forger2", pol=dict(opening, salt=os.urandom(32)), key=hosp._k_e)) for _ in range(n)],
    }
    patient.revoke_consent(ledger, "read_ehr")
    res["revoked secret"] = [attempt(verifier, lambda: ask(hosp)) for _ in range(n)]
    return res

def zk_timing(backend, n: int) -> dict:
    ledger, verifier, patient, hosp = zk_world(backend)
    prove, ver, size, extra = [], [], [], []
    for _ in range(n):
        req = hosp.request(verifier, patient.pseud, "read_ehr", "EHR", "read")
        t0 = time.perf_counter(); ok = verifier.verify(req); wall = (time.perf_counter() - t0) * 1000
        assert ok, "legitimate request rejected during timing"
        prove.append(req.proof.prove_ms); size.append(req.proof.size_bytes)
        ver.append(getattr(backend, "last_verify_ms", None) or wall)
        if getattr(backend, "last_cycles", None): extra.append(backend.last_cycles)
    return dict(prove_ms=prove, verify_ms=ver, size_bytes=size, cycles=extra[-1] if extra else None)

# ---------------------------------------------------------------------------------------------------- report
def summarise(name, attacks, timing, setup):
    attack_rows = {k: f"{sum(v)}/{len(v)}" for k, v in attacks.items()}
    att = [k for k in attacks if k != "legitimate request"]
    fp = 100 * sum(sum(attacks[k]) for k in att) / sum(len(attacks[k]) for k in att)
    fn = 100 * (1 - sum(attacks["legitimate request"]) / len(attacks["legitimate request"]))
    med = lambda xs: statistics.median(xs) if xs else float("nan")
    return dict(scheme=name, attacks=attack_rows, fp_pct=round(fp, 2), fn_pct=round(fn, 2),
                prove_ms_median=round(med(timing["prove_ms"]), 4), verify_ms_median=round(med(timing["verify_ms"]), 4),
                proof_bytes=int(med(timing["size_bytes"])), cycles=timing.get("cycles"), setup=setup)

def markdown(rows) -> str:
    names = [r["scheme"] for r in rows]
    out = ["| Attack (accepted / attempts) | " + " | ".join(names) + " |", "|---|" + "---|" * len(names)]
    for k in rows[0]["attacks"]:
        out.append(f"| {k} | " + " | ".join(r["attacks"][k] for r in rows) + " |")
    out += ["", "| Metric | " + " | ".join(names) + " |", "|---|" + "---|" * len(names)]
    for label, key in [("False-positive rate (%)", "fp_pct"), ("False-negative rate (%)", "fn_pct"),
                       ("Proof generation, median (ms)", "prove_ms_median"), ("Verification, median (ms)", "verify_ms_median"),
                       ("Proof size (bytes)", "proof_bytes")]:
        out.append(f"| {label} | " + " | ".join(str(r[key]) for r in rows) + " |")
    return "\n".join(out)

def figures(rows):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    names = [r["scheme"].replace(" (", "\n(").replace("-", "\n", 1) for r in rows]   # two-line tick labels, no overlap
    fig, axs = plt.subplots(1, 3, figsize=(13, 3.8))
    for ax, key, title in zip(axs, ["prove_ms_median", "verify_ms_median", "proof_bytes"],
                              ["Proof generation (ms, log)", "Verification (ms, log)", "Proof size (bytes, log)"]):
        vals = [max(r[key], 1e-4) for r in rows]
        bars = ax.bar(names, vals, color=["#9aa3ad", "#2f5bd3", "#b4531a", "#6b3fb8"][:len(names)])
        ax.set_yscale("log"); ax.set_title(title); ax.bar_label(bars, fmt="%.3g", fontsize=7); ax.tick_params(axis="x", labelsize=7)
    fig.suptitle("Paper's hash commitment vs ZK authorisation proofs")
    plt.tight_layout(); plt.savefig(OUT / "fig_zk_performance.png", dpi=200, bbox_inches="tight"); plt.close(fig)
    fig, ax = plt.subplots(figsize=(6, 3.5))
    ax.bar(names, [r["fp_pct"] for r in rows], color="#c0392b"); ax.set_ylabel("Attacks accepted (%)")
    ax.set_title("False-positive rate under the attack suite"); ax.tick_params(axis="x", labelsize=7)
    plt.tight_layout(); plt.savefig(OUT / "fig_zk_security.png", dpi=200, bbox_inches="tight"); plt.close(fig)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--backends", nargs="*", default=["circom", "risc0-succinct", "risc0-composite"])
    ap.add_argument("--attempts", type=int, default=5, help="attempts per attack for ZK schemes (each needs a proof)")
    ap.add_argument("--timing-runs", type=int, default=10)
    ap.add_argument("--base-attempts", type=int, default=500)
    a = ap.parse_args()
    OUT.mkdir(exist_ok=True)
    rows = [summarise("paper (hash commitment)", baseline_attacks(a.base_attempts), baseline_timing(a.base_attempts), None)]
    print("baseline done", flush=True)
    for name in a.backends:
        if name == "circom" and circom_backend.available():
            b = circom_backend.CircomBackend()
            setup = json.loads((circom_backend.BUILD / "setup_timings.json").read_text())
        elif name.startswith("risc0") and risc0_backend.available():
            b = risc0_backend.Risc0Backend(kind=name.split("-", 1)[1])
            setup = {"image_id": None}
        elif name == "reference":
            b, setup = reference_backend.ReferenceBackend(), None
        else:
            print(f"skip {name}: not available"); continue
        try:
            t0 = time.perf_counter()
            rows.append(summarise(b.name, zk_attacks(b, a.attempts), zk_timing(b, a.timing_runs), setup))
            if hasattr(b, "image_id"): rows[-1]["setup"] = {"image_id": b.image_id}
            print(f"{b.name} done in {time.perf_counter() - t0:.0f} s", flush=True)
        finally:
            if hasattr(b, "close"): b.close()
    (OUT / "comparison.json").write_text(json.dumps(rows, indent=2, default=str))
    md = markdown(rows)
    (OUT / "comparison.md").write_text(md + "\n")
    figures(rows)
    print(md)

if __name__ == "__main__":
    main()
