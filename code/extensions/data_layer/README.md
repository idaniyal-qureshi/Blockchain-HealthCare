# Data layer: the paper's sensor correction on real data (WildPPG)

The base implementation (`code/v2_components/sensors.py`, Hao et al. 2025, Sec 4.1 / 5.2-5.3) tests its sensor-correction methods
on fully simulated data: an invented true heart rate x\*, five fake sensor readings around it, and injected faults. This extension
runs the **same base functions, unchanged**, on real recordings where both the sensor readings and a reference value are known.
The base code is not modified.

## Dataset

**WildPPG** (Meier, Demirel, Holz, *WildPPG: A Real-World PPG Dataset of Long Continuous Recordings*, NeurIPS 2024 Datasets and
Benchmarks, ETH Zürich; <https://siplab.org/projects/WildPPG>).

- 16 participants, about 13.5 h each, recorded outdoors during everyday life.
- 4 body-worn devices (forehead, sternum, wrist, ankle), each with a 3-colour optical heart sensor (PPG) at 128 Hz, plus motion,
  temperature and altitude. The sternum device also records a Lead-I ECG.
- Here: the 4 green PPG sensors are the 4 real redundant sensors; the ECG heart rate is the answer key x\*.

**Licence:** CC BY-NC-SA 4.0 per the authors' repository (the Hugging Face copy is labelled MIT). Academic, non-commercial use with
attribution. The data is **never committed or redistributed**: `data/` and `output/` are gitignored by this folder's `.gitignore`.

Each participant file is 1.1-1.4 GB (about 20 GB for all 16), from the public share
<https://polybox.ethz.ch/index.php/s/NWTuyNojU7aya1y> (`data/WildPPG_Part_<id>.mat`). To avoid keeping 20 GB on disk,
`fetch_wildppg.py` handles one participant at a time: download, extract, check, then delete the raw file. What stays is the
window table plus the detected beat times, about 1.7 MB per participant. Extraction is deterministic, so a re-download reproduces it.

## Files

| File | Role |
|---|---|
| `wildppg.py` | Loads a participant, turns raw ECG/PPG into one heart rate per 8-s window, caches the table as CSV |
| `fetch_wildppg.py` | Download -> extract -> check -> delete, one participant at a time (resumable; `--list`, `--only <id>`) |
| `run_wildppg.py` | Runs the paper's methods (base functions) on the 4 real sensors, grades them against the ECG, writes figures and `summary.md` |
| `fig2_wildppg.py` | The paper's full sensor experiment on real readings: injected faults (dropouts, ±15/±25 spoofs, outside attacker), HMAC sensor authentication, Algorithm 1/2, retry if failed, quarantine, fault-rate sweep (cf. Figs 10-11); edge records for the next layers |
| `ac_wildppg.py` | The real edge records behind the paper's access control: token check (Alg 3 + Alg 4) and policy check (Eqs 8-10) before any record is released |
| `storage.py` | Where encrypted records live: off-chain object storage (local folder or Amazon S3), returning a small receipt (key, SHA-256, version) for the ledger; every read is checked against its receipt |
| `main_wildppg.py` | Runs the system on real data as far as it is wired: sensor layer -> edge records -> access control (`output/wildppg_system/`) |
| `../../v2_components/tests/test_wildppg.py`, `test_run_wildppg.py`, `test_fetch_wildppg.py`, `test_wildppg_system.py` | Tests; run in CI without the data or NeuroKit2 (beat-detection tests skip themselves) |

## Method in short

- **Windows:** non-overlapping 8 s. Heart rate = 60 / median inter-beat interval, beats limited to 35-185 bpm (paper Sec 3.3.1).
- **ECG answer key:** NeuroKit2 Pan-Tompkins R-peaks, plus a regularity rule (≥ 3 intervals, shortest/longest ≥ 0.75) that
  approximates the authors' cleaning.
- **PPG sensors:** NeuroKit2 `charlton` beat detector (MSPTDfast) on the negated signal, identical for all 4 locations. The ECG is
  used only to compare detectors, never to choose a reading in a window.
- **Methods:** single sensors, mean, majority voting (`mode_rounded`), median (`algorithm1`), Kalman (`agg_kalman`), Algorithm 2
  (`algorithm2` + `fault_estimate`), and a single-attempt Fig 2 pipeline (no HMAC, no retransmission: recorded data cannot be
  re-measured). All from `sensors.py`, unchanged.
- **Grading:** the paper's ±1 bpm (Eq 16), plus ±5 bpm, MAE, RMSE and coverage, overall and by activity level.
- **Exclusions:** sample ranges that the dataset's own notes mark as invalid are dropped for all sensors: an0 has a 15-s ankle gap, k2s a 53-min wrist gap and l38 a 27-min wrist gap.
- **Noisy ECG:** the notes say the ECG of fex, kjd and p5d is noisy. Their answer key covers only 28-34 % of windows, so they are
  left out of the main pooled result. `--include-noisy-ecg` adds them back.

## Running

Needs `neurokit2` in addition to `code/v2_components/requirements.txt`.

```bash
python code/extensions/data_layer/fetch_wildppg.py            # all participants, one at a time (about 20-30 min each)
python code/extensions/data_layer/run_wildppg.py $(for f in code/extensions/data_layer/data/wildppg/*_charlton.csv; do echo --from-csv $f; done)
python code/extensions/data_layer/run_wildppg.py --from-csv code/extensions/data_layer/data/wildppg/WildPPG_Part_an0_ppg_g_w8_charlton.csv
```

The system path (sensor layer with the paper's fault injection, then access control; about 7 minutes):

```bash
python code/extensions/data_layer/main_wildppg.py
```

Encryption and blockchain are not wired to the real data yet: the access-controlled records are held in plaintext at the gateway, under
pseudonyms.

Outputs go to `output/wildppg/`: per participant `windows.csv`, `metrics.csv` and four figures, plus `summary.md`.

## Limitations

- 4 sensors instead of the paper's 5.
- Errors include beat-detection errors, not only sensor faults.
- The ECG reference approximates, but is not identical to, the authors' cleaned reference.
- ±1 bpm is very strict for optical sensors, so ±5 bpm and MAE are reported too.
- The base's Kalman and ε settings were tuned for the simulation's tiny noise and are deliberately left unchanged.

## Encrypted-record storage (Amazon S3)

The ciphertext is kept **off-chain** in object storage. The ledger would hold only a receipt per record: the object key, its SHA-256
and the S3 version, about 100 bytes. Keys are content-addressed (`records/<scheme label>/<sha256>`, e.g. `records/kyber-mock-768/...`), so they carry no patient id. On every
read the object is checked against its receipt, and a changed or swapped object raises `IntegrityError`. Decryption keys never go to
AWS. This module stores bytes as given and does not change the encryption or blockchain layer.

**One-time setup** (regular AWS account):

1. Install the AWS SDK: `pip install boto3`.
2. Create credentials for a dedicated IAM user (not the root account) and store them with `aws configure`. They live in
   `~/.aws/credentials`, never in this repository. Give the user access to this bucket only:

   ```json
   {"Version": "2012-10-17", "Statement": [
     {"Effect": "Allow", "Action": ["s3:PutObject", "s3:GetObject", "s3:GetObjectVersion", "s3:ListBucket",
                                    "s3:PutObjectRetention"],
      "Resource": ["arn:aws:s3:::BUCKET", "arn:aws:s3:::BUCKET/*"]}]}
   ```

   Bucket creation needs more rights (`s3:CreateBucket`, `s3:PutBucket*`, `s3:PutBucketObjectLockConfiguration`): do it once as an
   admin, or add them temporarily.
3. Create the bucket. Bucket names are global, so pick a unique one. `ap-south-1` (Mumbai) is the nearest region to Pakistan that is
   enabled by default; `me-central-1` (UAE) must first be enabled in the account settings.

   ```bash
   python code/extensions/data_layer/storage.py create-bucket --bucket NAME --region ap-south-1 --lock-days 30
   ```

   The bucket is private (all public access blocked), versioned, encrypted at rest (SSE-S3), and has Object Lock switched on.
   `--lock-days` sets a default retention in GOVERNANCE mode: objects cannot be deleted or overwritten for that many days, except by
   an admin with the bypass permission. Omit it for no default retention. COMPLIANCE mode (not lifted by anyone, root included) is
   deliberately not the default.

**Use:**

```bash
# encryption.py writes ciphertext_store.csv (code/v2_components/output/)
python code/extensions/data_layer/storage.py upload-csv --csv code/v2_components/output/ciphertext_store.csv --out receipts.json --bucket NAME
python code/extensions/data_layer/storage.py verify --receipts receipts.json --bucket NAME
```

Use `--local DIR` instead of `--bucket` to keep everything on disk.

**Cost:** the base's 10 patients × 200 records is a few MB, which costs a fraction of a cent per month in S3. A retention lock keeps
objects (and their storage charge) until it expires, so use short `--lock-days` values for experiments.

**Tests** (`tests/test_storage.py`) run against moto's fake S3, so they need no AWS account. They skip when `boto3`/`moto` are not
installed (as in CI); the local-backend tests always run.

