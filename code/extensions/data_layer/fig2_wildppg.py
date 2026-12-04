"""The paper's full sensor layer (Sec 4.1 / 5.2-5.3, Fig 2, Figs 10-11) on real WildPPG readings instead of simulated ones.

run_wildppg.py measures the methods on the real readings as recorded (no attacker, no retransmission). This module runs the paper's
sensor EXPERIMENT on them: the same fault model, the same HMAC sensor authentication, the same retry-if-failed loop and the same
fault-rate sweep as `sensors.run()`, so the results line up with the base's Figs 10-11. Base functions are called unchanged.

What is real and what is injected
* Readings: the 4 real PPG heart rates per 8-s window replace the base's x* + N(0, 0.5). Real dropouts (no HR extracted) stay missing.
* Truth: the ECG heart rate per window (answer key), only used for scoring.
* Injected on top, exactly the base fault model (`sensors.draw_readings`): each reading that arrived is faulty with probability
  `fault_rate`; a faulty reading is a dropout (P_MISSING) or a ±15/±25 spoof; half of the spoofs come from an outside attacker
  without the sensor key (threat A2), who cannot produce a valid HMAC tag.
* Authentication: `sensors.sensor_auth` (HMAC-SHA256 per reading, per-sensor keys), unchanged. It is written for N_SENSORS = 5, so
  the 4 real sensors are padded with a 5th that never reports (kind "missing"), which sensor_auth skips; its column is dropped again.
* Retransmission (retry if failed, k = RETRY_K): the base draws fresh simulated readings. A recording cannot be re-measured, so a retry
  here re-draws only the injected faults (they are transient: a dropout or a spoof does not repeat by necessity) while the real
  readings, including their real errors and real dropouts, stay as recorded.
* Padding: participants have different lengths, so they are stacked into one (participants x windows x 4) matrix padded at the END
  with empty windows (no readings, no truth). Every step is causal or per window, so padding never changes a real window; padded
  windows have no truth and are left out of every metric.

Library: inject_faults, authenticate, fig2_real, stack.  Experiment: experiment (fault-rate sweep), edge_records (Sec 3.2 records
for the next layers).  Driver: main_wildppg.py.
"""
import os, sys, pathlib
HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import numpy as np, pandas as pd
import run_wildppg as rw                                    # also puts code/v2_components on sys.path
import sensors
from common import CFG, SEED, ci95

N_REAL = len(rw.LOCATIONS)                                  # 4 real sensors
N_BASE = sensors.N_S                                        # 5: width sensor_auth expects
METHODS = ["No correction", "Mean smoothing", "Majority voting", "Median (Alg. 1)", "Kalman filter", "Adaptive (Alg. 2)",
           "Full Fig 2 pipeline"]                          # the base's Fig 11 list ("No correction" = sensor 0 = sternum)

def stack(parts):
    """parts: list of (name, window DataFrame). Returns x (P, T, 4), truth (P, T), valid (P, T) bool, t_s (P, T); padded at the end."""
    T = max(len(df) for _, df in parts); P = len(parts)
    x = np.full((P, T, N_REAL), np.nan); truth = np.full((P, T), np.nan); valid = np.zeros((P, T), bool); t_s = np.full((P, T), np.nan)
    for i, (_, df) in enumerate(parts):
        n = len(df); x[i, :n] = rw.readings_matrix(df)[0]; truth[i, :n] = df["ecg_hr"].to_numpy(float)
        valid[i, :n] = True; t_s[i, :n] = df["t_s"].to_numpy(float)
    return x, truth, valid, t_s

def inject_faults(x, fault_rate, rng):
    """The base fault model (sensors.draw_readings, minus the simulated signal) on real readings x (..., 4).
    Returns (readings, kind, injected): kind 0 healthy, 1 missing (real or injected), 2 spoof from a faulty sensor (valid MAC),
    3 spoof by an outside attacker (forged MAC); injected marks the readings this call made faulty."""
    shape = x.shape; present = np.isfinite(x)
    faulty = present & (rng.random(shape) < fault_rate)
    missing = faulty & (rng.random(shape) < CFG["P_MISSING"])
    spoof = faulty & ~missing
    xr = np.where(spoof, x + rng.choice(CFG["SPOOF"], size=shape) * rng.choice([-1, 1], size=shape), x)
    xr = np.where(missing, np.nan, xr)
    kind = np.zeros(shape, np.int8); kind[spoof] = 2
    kind[spoof & (rng.random(shape) < CFG["P_EXTERNAL_SPOOF"])] = 3; kind[missing | ~present] = 1
    return xr, kind, faulty

def authenticate(x, kind, pat, stp, attempt, keys):
    """sensors.sensor_auth, unchanged, on 4 sensors: a 5th sensor that never reports (kind 1) is appended and dropped again."""
    pad = x.shape[:-1] + (N_BASE - N_REAL,)
    xp = np.concatenate([x, np.full(pad, np.nan)], -1)
    kp = np.concatenate([kind, np.ones(pad, np.int8)], -1)
    return sensors.sensor_auth(xp, kp, pat, stp, attempt, keys)[..., :N_REAL]

def make_keys(n_patients):
    """One 16-byte HMAC key per sensor per patient, as in sensors.run() (N_BASE keys so the padded sensor has one too)."""
    return [[os.urandom(16) for _ in range(N_BASE)] for _ in range(n_patients)]

def fig2_real(x, fault_rate, rng, keys, truth=None, valid=None, authenticate_readings=True):
    """sensors.fig2_pipeline step for step, on real readings x (P, T, 4) plus injected faults. A retry re-draws only the injected
    faults (see module docstring). Returns est (NaN = quarantined), retx, quarantined, cls (FAULT_CLASSES counts), det (Algorithm 1
    flags vs injected faults: tp/fp/fn as in the base, over readings that really exist; plus fp_real_off = false positives whose real reading was more than
    rw.WIDE_TOL bpm off the ECG, i.e. a real artefact caught, needs `truth`) and readings (what arrived and passed authentication)."""
    P, T, _ = x.shape
    pat = np.repeat(np.arange(P)[:, None], T, 1); stp = np.repeat(np.arange(T)[None, :], P, 0)
    xr, kind, inj = inject_faults(x, fault_rate, rng)
    auth = (lambda xx, kk, pp, ss, a: authenticate(xx, kk, pp, ss, a, keys)) if authenticate_readings else \
           (lambda xx, kk, pp, ss, a: np.isfinite(xx))
    auth_ok = auth(xr, kind, pat, stp, 0)
    tr = np.full((P, T), np.nan) if truth is None else np.asarray(truth, float)
    vd = np.ones((P, T), bool) if valid is None else np.asarray(valid, bool)       # False = padding: left out of the counters
    out, retx, pending = np.full((P, T), np.nan), np.zeros((P, T), int), np.ones((P, T), bool)
    cls, det, eta = np.zeros(5, int), dict(tp=0, fp=0, fn=0, fp_real_off=0), None
    for attempt in range(CFG["RETRY_K"] + 1):
        sel = pending.copy(); idx = np.argwhere(sel)
        xs, ok, injs = xr[sel], auth_ok[sel], inj[sel]
        xv = np.where(ok, xs, np.nan)                                   # unauthenticated readings are discarded
        x_hat, flagged, unreliable = sensors.algorithm1(xv)             # error detection: threshold (Algorithm 1)
        error = flagged.any(-1) | (np.nanstd(xv, -1) > CFG["EPS"])     # error detection: variance
        dev = np.abs(xs - x_hat[:, None])                               # fault classification: type & severity
        code = np.where(np.isnan(xs), 1, np.where(~ok, 2, np.where(dev > CFG["SEVERE_DEV"], 4, np.where(dev > CFG["EPS"], 3, 0))))
        cls += np.bincount(code[vd[sel]].ravel(), minlength=5)
        # detection counts as in the base, over readings that really exist (a real dropout or a padded window has nothing to detect;
        # Algorithm 1 always flags a missing reading, which would otherwise count as a false positive)
        real = np.isfinite(x[sel])
        det["tp"] += int((flagged & injs).sum()); det["fp"] += int((flagged & ~injs & real).sum())
        det["fn"] += int((~flagged & injs).sum())
        real_off = np.abs(x[sel] - tr[sel][:, None]) > rw.WIDE_TOL     # the REAL reading (before injection) was already wrong
        det["fp_real_off"] += int((flagged & ~injs & real_off).sum())
        if eta is None:
            fl = np.zeros((P, T, N_REAL), bool); fl[sel] = flagged; eta = sensors.fault_estimate(fl)
        est = sensors.algorithm2(np.where(flagged, np.nan, xv), eta[sel])   # adaptive correction over the non-flagged readings
        val = np.where(error, est, np.nanmean(xv, -1))
        good = idx[~unreliable]; out[good[:, 0], good[:, 1]] = val[~unreliable]
        pending = np.zeros((P, T), bool); bad = idx[unreliable]; pending[bad[:, 0], bad[:, 1]] = True
        if attempt == CFG["RETRY_K"] or not pending.any(): break
        retx[pending] += 1                                              # retry if failed: re-send, injected faults re-drawn
        xn, kn, injn = inject_faults(x[pending], fault_rate, rng)
        xr[pending], kind[pending], inj[pending] = xn, kn, injn
        auth_ok[pending] = auth(xn, kn, pat[pending], stp[pending], attempt + 1)
    return dict(est=out, retx=retx, quarantined=pending, cls=cls, det=det, readings=np.where(auth_ok, xr, np.nan))

def experiment(parts, fault_rates=None, n_runs=None, seed=SEED + 100, log=print):
    """The base's sensor experiment (sensors.run) on real readings: n_runs x (0 % + the paper's fault rates), every method of the
    base's Fig 11, all participants at once. Returns dict(acc, detect, classes, pipe): long tables (see main_wildppg for the views).
    Rate 0 % = no injected faults (the recorded data as is, now with authentication and retries)."""
    fault_rates = [0.0, *CFG["FAULT_RATES"]] if fault_rates is None else list(fault_rates)
    n_runs = CFG["N_RUNS"] if n_runs is None else n_runs
    x, truth, valid, _ = stack(parts); keys = make_keys(len(parts))
    acc, detect, classes, pipe_rows = [], [], [], []
    for run in range(n_runs):
        r = np.random.default_rng(seed + run)
        for fr in fault_rates:
            xf, _, _ = inject_faults(x, fr, r)                          # what the methods without the pipeline receive
            xh, fl, _ = sensors.algorithm1(xf)
            ests = {"No correction": xf[..., 0], "Mean smoothing": np.nanmean(xf, -1), "Majority voting": sensors.mode_rounded(xf),
                    "Median (Alg. 1)": xh, "Kalman filter": sensors.agg_kalman(xf),
                    "Adaptive (Alg. 2)": sensors.algorithm2(xf, sensors.fault_estimate(fl))}
            pipe = fig2_real(x, fr, r, keys, truth, valid)
            ests["Full Fig 2 pipeline"] = pipe["est"]
            pct = int(round(fr * 100))
            for m in METHODS:
                acc.append(dict(run=run, fault_rate=pct, method=m, **rw.metrics(ests[m][valid], truth[valid])))
            pipe_rows.append(dict(run=run, fault_rate=pct, retx_per_group=pipe["retx"][valid].mean(),
                                  quarantined_pct=pipe["quarantined"][valid].mean() * 100,
                                  baseline_retx_per_group=fl.any(-1)[valid].mean()))   # no correction layer: every anomalous group re-sent
            d = pipe["det"]
            detect.append(dict(run=run, fault_rate=pct, precision_pct=100 * d["tp"] / max(d["tp"] + d["fp"], 1),
                               recall_pct=100 * d["tp"] / max(d["tp"] + d["fn"], 1),
                               false_flags_on_real_artefacts_pct=100 * d["fp_real_off"] / max(d["fp"], 1), **d))
            classes.append(dict(run=run, fault_rate=pct, **{c: int(v) for c, v in zip(sensors.FAULT_CLASSES, pipe["cls"])}))
            log(f"run {run} fault rate {pct:>2d} %: Fig 2 pipeline within ±5 "
                f"{acc[-1]['within_5_pct']:.1f} %, ±1 {acc[-1]['within_1_pct']:.1f} %, coverage {acc[-1]['coverage_pct']:.1f} %")
    return dict(acc=pd.DataFrame(acc), detect=pd.DataFrame(detect), classes=pd.DataFrame(classes), pipe=pd.DataFrame(pipe_rows))

def summarize(acc, col="within_1_pct"):
    """(mean, 95 % CI over runs) tables, rows METHODS, columns fault rate."""
    g = acc.groupby(["method", "fault_rate"])[col]
    return g.mean().unstack().loc[METHODS], g.agg(ci95).unstack().loc[METHODS]

def edge_records(parts, fault_rate=sensors.EDGE_FAULT_RATE, n_steps=CFG["N_STEPS"], start=450, seed=SEED + 7):
    """Sec 3.2 steps 1-3 on real data: what each patient's edge device hands on, in the format of sensors.edge_records
    (pid, step, t_s, hr = corrected value or None if quarantined, raw = readings that arrived and passed authentication).
    One block of n_steps consecutive windows per participant, starting `start` windows in (450 x 8 s = 1 h, past the set-up
    period); the base's EDGE_FAULT_RATE is injected. Returns (records {name: [record, ...]}, truth {name: ECG HR per record})."""
    sub = []
    for name, df in parts:
        blk = df.iloc[start:start + n_steps]
        if len(blk) < n_steps or not np.array_equal(np.diff(blk["window"].to_numpy()), np.ones(n_steps - 1)):
            raise ValueError(f"{name}: windows {start}..{start + n_steps - 1} are not {n_steps} consecutive windows")
        sub.append((name, blk.reset_index(drop=True)))
    x, truth, valid, t_s = stack(sub)
    r = np.random.default_rng(seed)
    pipe = fig2_real(x, fault_rate, r, make_keys(len(sub)), truth, valid)
    est, readings = pipe["est"], pipe["readings"]
    recs, tr = {}, {}
    for p, (name, _) in enumerate(sub):
        recs[name] = [dict(pid=name, step=t, t_s=float(t_s[p, t]), hr=None if np.isnan(est[p, t]) else round(float(est[p, t]), 2),
                           raw=[round(float(v), 2) for v in readings[p, t] if not np.isnan(v)]) for t in range(n_steps)]
        tr[name] = truth[p].tolist()
    return recs, tr
