"""Tests for the real-data system path: fig2_wildppg.py (full Fig 2 sensor experiment on real readings), ac_wildppg.py (real records
behind the paper's access control) and main_wildppg.py. Synthetic window tables with the wildppg columns: no data, no neurokit2."""
import sys, json, pathlib
import numpy as np, pandas as pd, pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2] / "extensions" / "data_layer"))
import fig2_wildppg as F
import ac_wildppg as A
import main_wildppg as M
import run_wildppg as rw
from common import CFG

NAN = np.nan
pytestmark = pytest.mark.filterwarnings("ignore:(Mean of empty slice|All-NaN slice|Degrees of freedom):RuntimeWarning")

def make_df(T=120, seed=0, missing=0.05, spread=(0.3, 0.5, 2.0, 4.0)):
    r = np.random.default_rng(seed); hr = 70 + 10 * np.sin(np.arange(T) / 15)
    d = dict(window=np.arange(T), t_s=np.arange(T) * 8.0, ecg_hr=hr.copy())
    for loc, s in zip(rw.LOCATIONS, spread):
        v = hr + r.normal(0, s, T); v[r.random(T) < missing] = NAN; d[loc] = v
    for loc in rw.LOCATIONS: d[f"motion_{loc}"] = r.random(T)
    return pd.DataFrame(d)[rw.COLUMNS]

# ---------------- fault injection and authentication ----------------
def test_inject_faults_rate_zero_keeps_real_readings():
    x = rw.readings_matrix(make_df(50))
    xr, kind, inj = F.inject_faults(x, 0.0, np.random.default_rng(0))
    np.testing.assert_array_equal(xr, x); assert not inj.any()
    assert ((kind == 1) == np.isnan(x)).all() and set(np.unique(kind)) <= {0, 1}

def test_inject_faults_follows_the_base_fault_model():
    x = np.full((1, 20000, 4), 70.0); x[0, :100, 0] = NAN                  # real dropouts
    xr, kind, inj = F.inject_faults(x, 1.0, np.random.default_rng(1))
    assert not inj[0, :100, 0].any() and (kind[0, :100, 0] == 1).all()   # a real dropout is never "injected"
    assert inj[0, 100:].all() or inj[0, :, 1:].all()
    sp = np.isin(kind, (2, 3)); dev = np.abs(xr[sp] - 70)
    assert set(np.unique(np.round(dev))) == {15, 25}
    assert abs(np.isnan(xr[inj]).mean() - CFG["P_MISSING"]) < 0.02
    assert abs((kind == 3).sum() / sp.sum() - CFG["P_EXTERNAL_SPOOF"]) < 0.02

def test_authenticate_uses_base_hmac_and_rejects_forged_tags():
    x = np.array([[[70.0, 71.0, NAN, 90.0]]]); kind = np.array([[[0, 2, 1, 3]]], np.int8)
    ok = F.authenticate(x, kind, np.zeros((1, 1), int), np.zeros((1, 1), int), 0, F.make_keys(1))
    assert ok.shape == (1, 1, 4) and ok.tolist() == [[[True, True, False, False]]]

# ---------------- Fig 2 pipeline on real readings ----------------
def test_fig2_real_without_faults_equals_single_attempt():
    # no injected faults -> nothing to re-draw, so retries cannot help: identical to run_wildppg's single attempt
    df = make_df(300, missing=0.2, spread=(0.3, 3, 6, 9)); x = rw.readings_matrix(df)
    pipe = F.fig2_real(x, 0.0, np.random.default_rng(0), F.make_keys(1))
    np.testing.assert_array_equal(pipe["est"], rw.fig2_single_attempt(x)["est"])
    assert pipe["det"]["tp"] == pipe["det"]["fn"] == 0

def test_fig2_real_retry_redraws_only_injected_faults():
    x = np.full((1, 500, 4), 72.0)                                        # perfect real readings
    pipe = F.fig2_real(x, 0.6, np.random.default_rng(3), F.make_keys(1))
    got = pipe["est"][np.isfinite(pipe["est"])]
    assert got.size and np.isclose(got, 72.0).mean() > 0.9                # mostly the real value; with 1 real + 1 spoof left,
    assert set(np.unique(np.round(np.abs(got - 72)))) <= {0, 15, 25}     # the upper middle can be the spoof (base Algorithm 1)
    assert pipe["retx"].sum() > 0 and pipe["quarantined"].mean() < 0.5
    r = pipe["readings"][np.isfinite(pipe["readings"])]
    assert set(np.unique(np.round(np.abs(r - 72)))) <= {0, 15, 25}       # what arrived = real value or a faulty-sensor spoof

def test_padding_never_changes_a_real_window():
    a, b = make_df(80, seed=1), make_df(200, seed=2)
    x, truth, valid, _ = F.stack([("a", a), ("b", b)])
    assert x.shape == (2, 200, 4) and valid[0].sum() == 80 and np.isnan(x[0, 80:]).all() and np.isnan(truth[0, 80:]).all()
    alone = F.fig2_real(rw.readings_matrix(a), 0.0, np.random.default_rng(0), F.make_keys(1))["est"][0]
    both = F.fig2_real(x, 0.0, np.random.default_rng(0), F.make_keys(2), truth, valid)["est"][0, :80]
    np.testing.assert_array_equal(alone, both)

def test_detection_counts_only_readings_that_exist():
    x = np.full((1, 100, 4), 70.0); x[0, :, 3] = NAN                       # sensor 4 never reports (real dropout)
    pipe = F.fig2_real(x, 0.0, np.random.default_rng(0), F.make_keys(1), valid=np.ones((1, 100), bool))
    assert pipe["det"] == dict(tp=0, fp=0, fn=0, fp_real_off=0)

def test_experiment_tables():
    parts = [("WildPPG_Part_zz1", make_df(150, seed=1)), ("WildPPG_Part_zz2", make_df(120, seed=2))]
    res = F.experiment(parts, fault_rates=[0.0, 0.2], n_runs=2, log=lambda *_: None)
    acc = res["acc"]
    assert len(acc) == 2 * 2 * len(F.METHODS) and set(acc.method) == set(F.METHODS)
    assert (acc["n"] == 270).all()                                        # padded windows never scored
    assert acc.query("fault_rate == 0 and method == 'Median (Alg. 1)'")["within_5_pct"].min() > 90
    m, c = F.summarize(acc)
    assert list(m.index) == F.METHODS and list(m.columns) == [0, 20] and (c.loc[:, 0] == 0).all()   # 0 %: identical runs
    assert len(res["pipe"]) == len(res["detect"]) == len(res["classes"]) == 4
    assert res["detect"].query("fault_rate == 20")["recall_pct"].min() > 50

def test_edge_records_format_and_consecutive_check():
    parts = [("WildPPG_Part_zz1", make_df(700, seed=1)), ("WildPPG_Part_zz2", make_df(700, seed=2))]
    recs, truth = F.edge_records(parts)
    assert set(recs) == {"WildPPG_Part_zz1", "WildPPG_Part_zz2"} and all(len(v) == CFG["N_STEPS"] for v in recs.values())
    r0 = recs["WildPPG_Part_zz1"][0]
    assert set(r0) == {"pid", "step", "t_s", "hr", "raw"} and r0["t_s"] == 450 * 8.0 and r0["step"] == 0
    assert len(truth["WildPPG_Part_zz1"]) == CFG["N_STEPS"]
    gap = make_df(700).drop(index=500)                                    # an excluded window inside the block
    with pytest.raises(ValueError, match="consecutive"): F.edge_records([("WildPPG_Part_zz3", gap.reset_index(drop=True))])

# ---------------- access control on the real records ----------------
def _records():
    parts = [("WildPPG_Part_zz1", make_df(700, seed=1)), ("WildPPG_Part_zz2", make_df(700, seed=2))]
    return F.edge_records(parts)

def test_access_checks_follow_the_paper():
    recs, _ = _records(); chk = A.checks(recs)                            # every row is asserted inside
    assert chk.loc["hospA reads its patient", "result"].startswith("ACCEPTED")
    assert chk.loc["hospA's token and policy for patient A used on patient B", "result"] == "denied"
    assert chk.loc["attack: other hospital with captured s' and hospA's policy p", "note"] == "PAPER-FLAW"
    assert chk.loc["record store holds no participant id", "result"] == "true"

def test_gateway_releases_records_only_with_token_and_policy():
    recs, _ = _records(); gw, who = A.setup(recs)
    dev, req, pol = who["WildPPG_Part_zz1"]
    got = gw.read(req, dev.pseud, pol)
    assert len(got) == CFG["N_STEPS"] and all(r["pid"] == dev.pseud for r in got)
    assert "WildPPG_Part_zz1" not in json.dumps(gw.records) and "WildPPG_Part_zz1" not in json.dumps(gw.audit, default=str)
    assert gw.read(req, dev.pseud, b"\x00" * 32) is None                  # policy check fails
    dev2, req2, pol2 = who["WildPPG_Part_zz2"]
    assert gw.read(req2, dev.pseud, pol) is None                          # token of another patient
    assert any(e["event"] == "allow" for e in gw.audit) and any(e["event"] == "policy_deny" for e in gw.audit)

def test_read_timing_and_delivered_quality():
    recs, truth = _records()
    t = A.read_timing(recs, n_reads=20); assert len(t) == 20 and (t > 0).all()
    q = A.delivered_quality(recs, truth)
    assert list(q.index) == ["zz1", "zz2", "all"] and q.loc["all", "records"] == 2 * CFG["N_STEPS"]
    assert q.loc["all", "within_5_pct"] > 80

# ---------------- driver ----------------
def test_main_end_to_end(tmp_path, monkeypatch):
    monkeypatch.setitem(M.plt.rcParams, "savefig.dpi", 40)
    args = []
    for i, pid in enumerate(["zz1", "zz2", "fex"]):
        p = tmp_path / f"WildPPG_Part_{pid}_ppg_g_w8_charlton.csv"; make_df(700, seed=i).to_csv(p, index=False); args += ["--from-csv", str(p)]
    out = tmp_path / "out"
    res = M.main(args + ["--runs", "1", "--out", str(out)])
    assert len(res["records"]) == 2                                       # fex left out (noisy ECG)
    for f in ["summary.md", "sensor_acc.csv", "sensor_pipe.csv", "sensor_detect.csv", "sensor_classes.csv", "edge_records.json",
              "access_checks.csv", "delivered_quality.csv", "fig10_real_accuracy_vs_fault_rate.png", "fig11_real_methods.png"]:
        assert (out / f).stat().st_size > 0, f
    s = (out / "summary.md").read_text(encoding="utf-8")
    for k in ["Within ±1 bpm (Eq 16", "left out for noisy ECG: fex", "PAPER-FLAW", "Caveats", "not wired yet"]: assert k in s
    assert pd.read_csv(out / "sensor_acc.csv")["fault_rate"].nunique() == 1 + len(CFG["FAULT_RATES"])
