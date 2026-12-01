"""Real WildPPG sensor records behind the paper's access control (Sec 4.3, Algs 3-4, Eqs 5-10), base access_control.py unchanged.

Flow: each participant's edge records (fig2_wildppg.edge_records: corrected heart rate per 8-s window after the full Fig 2 pipeline)
are admitted to a gateway store under the patient's pseudonym. At consent the patient's device grants hospA a token (Eq 5-6, Alg 3
enrolment) and defines a read policy on its EHR (Eqs 8-9). A hospital gets a patient's records only if BOTH checks pass:
  1. token check: HashCommitmentAC.verify_with_retry (Alg 3 verification + Alg 4 bounded retry, freshness window + nonce);
  2. policy check: PolicyStore.check (submitted policy commitment matched, Eq 10 latest policy of that entity, resource/access/expiry).
The paper's two access-control flaws are kept (it is the paper-faithful layer): the token s' travels in the clear, so a captured one
works with a fresh nonce, and nothing checks that the submitter of a policy commitment is its entity. They show up as ACCEPTED attack
rows, as in access_control.run_checks().

Not wired yet (on purpose, per the current scope): the encryption layer and the blockchain layer. Records are therefore held in
plaintext by the gateway; they carry the pseudonym, not the participant id. The ledger state of the access control (commitments) is
the in-memory state of HashCommitmentAC / PolicyStore, as in the base.
"""
import os, sys, time, json, pathlib
HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import numpy as np, pandas as pd
import run_wildppg as rw                                    # puts code/v2_components on sys.path
from access_control import PatientDevice, Requester, HashCommitmentAC, PolicyStore, identity_leakage
from common import CFG, ci95

PERMISSION, RESOURCE, ACCESS = "read_ehr", "EHR", "read"

class RecordGateway:
    """Holds each patient's sensor records under the pseudonym and releases them only through the paper's access control."""
    def __init__(self):
        self.audit = []
        self.ac, self.ps = HashCommitmentAC(audit_sink=self.audit.append), PolicyStore(audit_sink=self.audit.append)
        self.records = {}
    def admit(self, device, records):
        """Store a patient's records; the participant id in `pid` is replaced by the pseudonym (the store never sees the id)."""
        self.records[device.pseud] = [dict(r, pid=device.pseud) for r in records]
    def consent(self, device, hospital="hospA", role="doctor", ttl_s=3600.0, now=None):
        """Token grant (Eq 5-6, Alg 3 enrolment) + read policy (Eqs 8-9). Returns (Requester holding s, policy commitment p)."""
        p, s = device.issue_token(PERMISSION); self.ac.enroll(device.pseud, PERMISSION, p)
        pol = self.ps.define(device, hospital, role, RESOURCE, ACCESS, (time.time() if now is None else now) + ttl_s)
        return Requester(hospital, s), pol
    def read(self, requester, pseud, policy_p, corrupt_first=0, now=None):
        """Records of `pseud` if the token check (Alg 4) AND the policy check (Eqs 8-10) pass, else None."""
        tok = requester.access(self.ac, pseud, PERMISSION, corrupt_first=corrupt_first)
        pol = self.ps.check(pseud, policy_p, RESOURCE, ACCESS, now=now)
        return list(self.records.get(pseud, [])) if (tok and pol) else None

def setup(records):
    """Gateway with every participant admitted and consented to hospA. Returns (gateway, {name: (device, requester, policy p)})."""
    gw, who = RecordGateway(), {}
    for name, recs in records.items():
        dev = PatientDevice(name); gw.admit(dev, recs); req, pol = gw.consent(dev); who[name] = (dev, req, pol)
    return gw, who

def checks(records):
    """Access scenarios on the real records; each row asserted against what the paper's design must do. Returns a DataFrame."""
    gw, who = setup(records); names = list(records); a, b = names[0], names[1 % len(names)]
    dev_a, req_a, pol_a = who[a]; dev_b, req_b, pol_b = who[b]
    rows = []
    def check(scenario, ref, got, expected):
        ok = got is not None
        assert ok == expected, f"{scenario}: got {'records' if ok else 'denied'}, the paper's design gives {'records' if expected else 'denied'}"
        rows.append(dict(scenario=scenario, paper_ref=ref, result=f"ACCEPTED ({len(got)} records)" if ok else "denied",
                         note="PAPER-FLAW" if (ok and scenario.startswith("attack")) else ""))
        return got
    got = check("hospA reads its patient", "Alg 3/4 + Eqs 8-10", gw.read(req_a, dev_a.pseud, pol_a), True)
    assert [r["hr"] for r in got] == [r["hr"] for r in records[a]] and all(r["pid"] == dev_a.pseud for r in got)
    if b != a:
        check("hospA's token and policy for patient A used on patient B", "Eq 5 (token bound to patient)", gw.read(req_a, dev_b.pseud, pol_a), False)
    check("random token", "Alg 3 line 8", gw.read(Requester("x", os.urandom(32)), dev_a.pseud, pol_a), False)
    check("valid token, forged policy commitment", "Sec 4.3.3", gw.read(req_a, dev_a.pseud, os.urandom(32)), False)
    check("Alg 4: 2 corrupted submissions, 3rd clean", "Alg 4", gw.read(req_a, dev_a.pseud, pol_a, corrupt_first=2), True)
    check("Alg 4: k corrupted submissions", "Alg 4", gw.read(req_a, dev_a.pseud, pol_a, corrupt_first=CFG["RETRY_K"]), False)
    check("after policy expiry", "Eq 8 (t_e)", gw.read(req_a, dev_a.pseud, pol_a, now=time.time() + 7200), False)
    captured = req_a.request(dev_a.pseud, PERMISSION)                  # s' travels in the clear (access_control: PAPER-CONFLICT)
    check("attack: other hospital with captured s' and hospA's policy p", "Sec 4.3.2 vs Eq 7; Sec 4.3.3",
          gw.read(Requester("eavesdropper", captured["token"]), dev_a.pseud, gw.ps.pol[dev_a.pseud][0]["p"]), True)
    p2, s2 = dev_a.revoke(PERMISSION); gw.ac.revoke(dev_a.pseud, PERMISSION, p2)
    check("old token after token revoke", "Sec 4.3.2", gw.read(req_a, dev_a.pseud, pol_a), False)
    check("new token after token revoke", "Sec 4.3.2", gw.read(Requester("hospA", s2), dev_a.pseud, pol_a), True)
    gw.ps.revoke(dev_a, "hospA", RESOURCE)
    check("after policy revocation", "Sec 4.3.3", gw.read(Requester("hospA", s2), dev_a.pseud, pol_a), False)
    ids = {n: who[n][0].pid for n in names}
    rows.append(dict(scenario="audit trail holds no participant id", paper_ref="Sec 4.5",
                     result=str(not any(i in json.dumps(gw.audit, default=str) for i in ids.values())).lower(), note=""))
    rows.append(dict(scenario="record store holds no participant id", paper_ref="Sec 4.3 (pseudonyms)",
                     result=str(not identity_leakage(gw.records, ids)).lower(), note=""))
    assert rows[-1]["result"] == rows[-2]["result"] == "true"
    return pd.DataFrame(rows).set_index("scenario")

def read_timing(records, n_reads=None):
    """Time of one authorised read (token check + policy check + record copy), over all patients. Returns array of ms."""
    gw, who = setup(records); n_reads = CFG["AUTH_ROUNDS"] if n_reads is None else n_reads; names = list(records); t = []
    for i in range(n_reads):
        dev, req, pol = who[names[i % len(names)]]
        t0 = time.perf_counter_ns(); got = gw.read(req, dev.pseud, pol); t.append((time.perf_counter_ns() - t0) / 1e6)
        assert got is not None
    return np.array(t)

def delivered_quality(records, truth):
    """What the authorised doctor actually receives, scored against the ECG: per participant and overall."""
    rows = []
    for name, recs in records.items():
        est = np.array([np.nan if r["hr"] is None else r["hr"] for r in recs], float)
        rows.append(dict(participant=rw._pid(name), records=len(recs), **rw.metrics(est, truth[name])))
    est = np.concatenate([[np.nan if r["hr"] is None else r["hr"] for r in recs] for recs in records.values()]).astype(float)
    rows.append(dict(participant="all", records=len(est), **rw.metrics(est, np.concatenate([truth[n] for n in records]))))
    return pd.DataFrame(rows).set_index("participant")

def summary_ms(t):
    return f"{t.mean():.4f} ± {ci95(t):.4f}"
