"""The system on real data, layer by layer, as far as it is wired: sensor layer (full Fig 2 experiment) -> edge records ->
access control. Encryption and blockchain are not wired yet (current scope); see ac_wildppg.py.

    python code/extensions/data_layer/main_wildppg.py                 # all extracted participants (noisy-ECG ones left out)
    python code/extensions/data_layer/main_wildppg.py --runs 1        # quicker
Inputs: the window CSVs from fetch_wildppg.py / wildppg.py (data/wildppg/*_<detector>.csv). Outputs: output/wildppg_system/.
"""
import sys, glob, json, argparse, pathlib
HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import numpy as np, pandas as pd
import run_wildppg as rw, fig2_wildppg as F, ac_wildppg as A, wildppg
import matplotlib.pyplot as plt
from common import CFG

DEFAULT_OUT = HERE / "output" / "wildppg_system"

def load_parts(csvs=None, include_noisy=False, log=print):
    """[(participant name, window table with the dataset-note exclusions applied)], noisy-ECG participants left out unless asked."""
    csvs = sorted(csvs or glob.glob(str(wildppg.DATA_DIR / f"*_w{wildppg.WIN_S}_{wildppg.PPG_METHOD}.csv")))
    if not csvs: raise SystemExit(f"no window CSVs in {wildppg.DATA_DIR}; run fetch_wildppg.py first or pass --from-csv")
    parts, skipped = [], []
    for c in csvs:
        name = rw._participant_name(c)
        if rw._pid(name) in rw.NOISY_ECG and not include_noisy: skipped.append(name); continue
        df, dropped = rw.apply_exclusions(pd.read_csv(c), name)
        if dropped: log(f"{name}: {len(dropped)} windows excluded (dataset notes)")
        parts.append((name, df))
    if skipped: log(f"left out (noisy ECG per the dataset notes): {skipped}")
    if not parts: raise SystemExit("nothing left to evaluate")
    return parts, skipped

def _table(mean, ci, nd=1):
    return pd.DataFrame({f"{c} %": [f"{mean.loc[m, c]:.{nd}f} ± {ci.loc[m, c]:.{nd}f}" for m in mean.index] for c in mean.columns}, index=mean.index)

def _md(df):
    cols = [df.index.name or ""] + [str(c) for c in df.columns]
    lines = ["| " + " | ".join(cols) + " |", "|" + "---|" * len(cols)]
    for i, r in df.iterrows(): lines.append("| " + " | ".join([str(i)] + [f"{v:.2f}" if isinstance(v, float) else str(v) for v in r]) + " |")
    return "\n".join(lines)

def figures(res, out):
    m1, c1 = F.summarize(res["acc"], "within_1_pct"); m5, c5 = F.summarize(res["acc"], "within_5_pct"); rates = list(m1.columns)
    fig, axs = plt.subplots(1, 2, figsize=(11, 4))                        # cf. Fig 10
    for ax, (m, c, lab) in zip(axs, [(m1, c1, "±1 bpm (Eq 16)"), (m5, c5, "±5 bpm")]):
        for meth, mk in [("Median (Alg. 1)", "o"), ("Full Fig 2 pipeline", "s"), ("No correction", "^")]:
            ax.errorbar(rates, m.loc[meth], yerr=c.loc[meth], marker=mk, capsize=3, label=meth)
        ax.set_xlabel("Injected fault rate (%)"); ax.set_ylabel(f"% of windows within {lab}"); ax.set_ylim(0, 100); ax.grid(alpha=.3); ax.legend()
    fig.suptitle("Real WildPPG readings + the paper's injected faults: accuracy vs fault rate (cf. Fig 10)")
    fig.savefig(out / "fig10_real_accuracy_vs_fault_rate.png", bbox_inches="tight", dpi=plt.rcParams["savefig.dpi"]); plt.close(fig)
    fig, axs = plt.subplots(2, 1, figsize=(10, 7), sharex=True)          # cf. Fig 11
    w = 0.8 / len(F.METHODS); xs = np.arange(len(rates))
    for ax, (m, c, lab) in zip(axs, [(m1, c1, "±1 bpm"), (m5, c5, "±5 bpm")]):
        for i, meth in enumerate(F.METHODS): ax.bar(xs + i * w, m.loc[meth], w, yerr=c.loc[meth], capsize=2, label=meth)
        ax.set_ylabel(f"% within {lab}"); ax.set_ylim(0, 100); ax.grid(alpha=.3, axis="y")
    axs[1].set_xticks(xs + 0.4 - w / 2); axs[1].set_xticklabels([f"{r} %" for r in rates]); axs[1].set_xlabel("Injected fault rate")
    axs[0].legend(fontsize=7, bbox_to_anchor=(1.01, 1), loc="upper left")
    fig.suptitle("Sensor correction methods on real readings vs injected fault rate (cf. Fig 11)")
    fig.savefig(out / "fig11_real_methods.png", bbox_inches="tight", dpi=plt.rcParams["savefig.dpi"]); plt.close(fig)

def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--from-csv", action="append", dest="from_csv", help="window CSV (repeatable; default: all in data/wildppg)")
    ap.add_argument("--runs", type=int, default=CFG["N_RUNS"], help=f"runs per fault rate (default {CFG['N_RUNS']}, as the base)")
    ap.add_argument("--include-noisy-ecg", action="store_true", help=f"also use {sorted(rw.NOISY_ECG)}")
    ap.add_argument("--out", default=str(DEFAULT_OUT))
    a = ap.parse_args(argv)
    out = pathlib.Path(a.out); out.mkdir(parents=True, exist_ok=True)
    parts, skipped = load_parts(a.from_csv, a.include_noisy_ecg)
    n_win = sum(len(df) for _, df in parts)

    print(f"\n=== 1. Sensor layer: full Fig 2 experiment on {len(parts)} participants, {n_win} windows, {a.runs} runs ===")
    res = F.experiment(parts, n_runs=a.runs)
    for k, v in res.items(): v.to_csv(out / f"sensor_{k}.csv", index=False)
    m1, c1 = F.summarize(res["acc"], "within_1_pct"); m5, c5 = F.summarize(res["acc"], "within_5_pct")
    mae = res["acc"].groupby(["method", "fault_rate"])["MAE"].mean().unstack().loc[F.METHODS].round(2)
    pipe = res["pipe"].groupby("fault_rate").mean().drop(columns="run").round(3)
    det = res["detect"].query("run == 0").set_index("fault_rate")[["precision_pct", "recall_pct", "false_flags_on_real_artefacts_pct"]].round(1)
    cls = res["classes"].query("run == 0").set_index("fault_rate").drop(columns="run")
    cov = res["acc"].query("method == 'Full Fig 2 pipeline'").groupby("fault_rate")["coverage_pct"].mean().round(1)
    print("within ±1 bpm (Eq 16):\n", _table(m1, c1).to_string()); print("within ±5 bpm:\n", _table(m5, c5).to_string())
    print("Fig 2 pipeline: retransmissions / quarantine\n", pipe.to_string()); print("error detection (run 0)\n", det.to_string())
    figures(res, out)

    print("\n=== 2. Edge records (Sec 3.2 steps 1-3) ===")
    recs, truth = F.edge_records(parts)
    with open(out / "edge_records.json", "w", encoding="utf-8") as f: json.dump(recs, f)
    print(f"{len(recs)} patients x {CFG['N_STEPS']} records (fault rate {F.sensors.EDGE_FAULT_RATE:.0%} injected)")

    print("\n=== 3. Access control on the real records ===")
    chk = A.checks(recs); print(chk.to_string())
    t = A.read_timing(recs); q = A.delivered_quality(recs, truth)
    print(f"authorised read (token + policy check): {A.summary_ms(t)} ms over {len(t)} reads"); print(q.round(2).to_string())
    chk.to_csv(out / "access_checks.csv"); q.to_csv(out / "delivered_quality.csv")

    L = ["# The system on real data (WildPPG): sensor layer -> edge records -> access control", "",
         f"Participants: {len(parts)} ({', '.join(rw._pid(n) for n, _ in parts)}), {n_win} windows of 8 s after the dataset-note "
         "exclusions" + (f"; left out for noisy ECG: {', '.join(rw._pid(s) for s in skipped)}" if skipped else "") + ". "
         "Encryption and blockchain layers are not wired yet.", "",
         "## 1. Sensor layer: the paper's full Fig 2 experiment on real readings", "",
         "Real PPG readings (4 per window) + the paper's injected faults (dropouts, ±15/±25 spoofs, half of them by an outside attacker "
         "with forged HMAC tags), HMAC sensor authentication (`sensors.sensor_auth`), Algorithm 1 detection, fault classification, "
         f"Algorithm 2 correction, retry if failed (k = {CFG['RETRY_K']}; a retry re-draws only the injected faults, the recording stays), "
         f"quarantine. {a.runs} runs per fault rate; mean ± 95 % CI over runs. 0 % = no injected faults. Truth = ECG heart rate.", "",
         "### Within ±1 bpm (Eq 16, the paper's metric)", "", _md(_table(m1, c1)), "",
         "### Within ±5 bpm", "", _md(_table(m5, c5)), "",
         "### Mean absolute error (bpm, windows with an estimate)", "", _md(mae), "",
         "### Fig 2 pipeline: coverage, retransmissions, quarantine", "",
         _md(pd.concat([cov.rename("coverage_%"), pipe], axis=1)), "",
         "### Error detection (run 0): Algorithm 1 flags vs injected faults", "",
         "false_flags_on_real_artefacts = share of the false positives whose real reading was already more than 5 bpm off the ECG, "
         "i.e. real sensor errors caught, which the injected-fault ground truth calls false alarms.", "", _md(det), "",
         "### Fault classes (run 0, all attempts)", "", _md(cls), "",
         "Figures: `fig10_real_accuracy_vs_fault_rate.png`, `fig11_real_methods.png`.", "",
         "## 2. Edge records", "",
         f"{len(recs)} patients x {CFG['N_STEPS']} consecutive windows (from 1 h into each recording), Fig 2 pipeline at the base's "
         f"EDGE_FAULT_RATE = {F.sensors.EDGE_FAULT_RATE:.0%}, in the base record format (pid, step, t_s, hr, raw): `edge_records.json`.", "",
         "## 3. Access control on the real records", "",
         "Records are released only if the token check (Alg 3 + Alg 4 retry, freshness) and the policy check (Eqs 8-10) both pass. "
         "Base `access_control.py` classes, unchanged; the paper's two flaws are kept and show up as ACCEPTED attack rows.", "",
         _md(chk), "", f"Authorised read (token + policy check + record copy): {A.summary_ms(t)} ms over {len(t)} reads.", "",
         "### What the authorised doctor receives, scored against the ECG", "", _md(q.round(2)), "",
         "## Caveats", "",
         "- 4 real sensors instead of 5; `sensor_auth` is fed a 5th sensor that never reports.",
         "- Retransmission cannot re-measure a recording: a retry re-draws the injected faults only. Because injected dropouts can remove "
         "a real bad reading, a retry can make a group reliable that was not; this is why coverage can rise with the fault rate.",
         "- Detection precision is judged against the injected faults only; real PPG errors that Algorithm 1 flags count as false "
         "positives there (see false_flags_on_real_artefacts).",
         "- ε, the Kalman settings and the fault model are the base's, tuned for simulated σ = 0.5 noise; kept unchanged on purpose.",
         "- Records are plaintext at the gateway until the encryption layer is wired; they carry pseudonyms, not participant ids.", ""]
    (out / "summary.md").write_text("\n".join(L), encoding="utf-8")
    print(f"\nSummary: {out / 'summary.md'}")
    return dict(sensor=res, records=recs, truth=truth, checks=chk, read_ms=t, quality=q)


if __name__ == "__main__":
    main()
