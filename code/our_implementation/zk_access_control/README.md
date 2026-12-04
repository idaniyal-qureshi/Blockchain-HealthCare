# ZK access control

Our replacement for the paper's hash-commitment access control (`code/v2_components/access_control.py`). A hospital
proves in zero knowledge that it is authorised to access a patient's record, without sending its consent secret, its
identity or its policy. The same statement is implemented in two proof systems and benchmarked against the paper's scheme:

| Backend | Proof system | Trusted setup | Post-quantum |
|---|---|---|---|
| `circom-groth16` | circom circuit + snarkjs, Groth16 on BN254 | yes (local, one contributor: prototype only) | no |
| `risc0-composite` | RISC Zero zkVM (Rust guest), one STARK per segment | no | believed yes |
| `risc0-succinct` | RISC Zero zkVM, segments recursed into one constant-size STARK | no | believed yes |

The paper baseline is imported read-only, never modified. Design decisions, the full statement and findings are in
[DESIGN_NOTES.md](DESIGN_NOTES.md).

## What is proved

Without revealing `s`, `k_e`, the policy or its salt, the requester proves:

1. `SHA256(s) = p`: it knows the consent secret behind the on-ledger commitment (paper Eqs 5-7, checked inside the proof).
2. `n = SHA256(s ‖ nonce)`: the proof is bound to a single-use challenge issued by the verifier (the nullifier stops reuse).
3. `SHA256(SHA256(k_e) ‖ role ‖ R ‖ a ‖ t_e ‖ salt)` is one of the patient's 8 on-ledger policy commitments (which one stays hidden).
4. The policy's resource and access level equal the request's, and it has not expired (`t_e > now`).
5. The policy names the requester's own entity, so another hospital cannot use it.

The verifier builds every public input itself from its ledger and its own challenge; nothing the prover supplies is trusted.

## Results (2026-11-27, development PC, CPU only)

`python compare.py --attempts 3 --timing-runs 3` (paper baseline: 500 attempts per attack).

| Attack (accepted / attempts) | paper | circom-groth16 | risc0-succinct | risc0-composite |
|---|---|---|---|---|
| legitimate request | 500/500 | 3/3 | 3/3 | 3/3 |
| forged secret | 0/500 | 0/3 | 0/3 | 0/3 |
| exact replay | 0/500 | 0/3 | 0/3 | 0/3 |
| captured request, fresh challenge | **500/500** | 0/3 | 0/3 | 0/3 |
| stale request | 0/500 | 0/3 | 0/3 | 0/3 |
| policy copied from ledger | **500/500** | 0/3 | 0/3 | 0/3 |
| other entity uses hospA policy | **500/500** | 0/3 | 0/3 | 0/3 |
| forged policy | 0/500 | 0/3 | 0/3 | 0/3 |
| revoked secret | 0/500 | 0/3 | 0/3 | 0/3 |

| Metric | paper | circom-groth16 | risc0-succinct | risc0-composite |
|---|---|---|---|---|
| False-positive rate | 37.5 % | 0 % | 0 % | 0 % |
| False-negative rate | 0 % | 0 % | 0 % | 0 % |
| Proof generation (median) | 0.012 ms | 12.1 s | 137.4 s | 100.9 s |
| Verification (median) | 0.006 ms | 21 ms | 17 ms | 22 ms |
| Proof size | 32 B | 723 B | 226 KB | 259 KB |
| Statement size | 1 hash | 179,031 non-linear + 9,914 linear constraints | 262,144 cycles (124,419 user), 1 segment | same |
| One-off setup | none | ~1.7 h (ptau 2^18, mostly phase-2 preparation) | none (build only) | none |

Caveats: RISC Zero ran on the CPU inside WSL with ~4 GB of RAM, so its proving times are an upper bound. Because a proof
takes ~2 min there, its challenge window is 600 s instead of the baseline's 30 s (see DESIGN_NOTES.md, "Finding"). The ZK
columns use only 3 attempts per attack and 3 timing runs. Peak memory has not been measured yet.

## Layout

```
zkac.py                     shared protocol: ledger, patient device, requester, verifier (Algorithm 4, rate limit)
compare.py                  attack suite + timings for the paper and each backend -> output/
backends/
  reference_backend.py      plain-Python check of the statement (an oracle for tests; not zero-knowledge)
  circom_backend.py         talks to backends/circom/worker.js (snarkjs) over JSON lines
  circom/                   authorization.circom, build.py (compile + trusted setup), worker.js
  risc0_backend.py          talks to the Rust host inside WSL over JSON lines
  risc0/                    core (shared types), methods/guest (the checks), host (prove / verify server)
tests/test_zkac.py          the behaviour tests, run against every backend that is built
```

## Setup

Python 3.10+ with `pytest`, `matplotlib` and `ruff`. Each backend is optional: tests skip any backend that is not built.

### circom (Windows)

1. Put the circom 2.2.3 binary at `.tools/circom.exe` (from the circom GitHub releases).
2. Install Node.js 18+, then:

```powershell
cd backends/circom
npm install
python build.py
```

`build.py` compiles the circuit and runs the local trusted setup. It is idempotent (finished steps are skipped) and writes
its timings to `build/setup_timings.json`. The setup takes ~1.7 h and several GB of RAM; run it when nothing heavy is running.

### RISC Zero (WSL Ubuntu 22.04)

Inside WSL, install Rust and the RISC Zero toolchain (`rzup`, risc0-zkvm 3.1), then build the host:

```bash
cd backends/risc0
CARGO_TARGET_DIR=~/.cache/zkac-risc0-target cargo build --release
```

The Python backend starts `~/.cache/zkac-risc0-target/release/host` through `wsl -d Ubuntu-22.04`. The target directory is
kept inside WSL's own filesystem because building on the Windows drive is very slow. The host refuses to run with
`RISC0_DEV_MODE` set, so fake receipts can never be measured.

## Running

```powershell
python -m pytest tests -q                       # all built backends
python -m pytest tests -q -k "reference or circom"   # skip RISC Zero (~1 h 15 min for its 24 tests)
python compare.py --attempts 3 --timing-runs 3  # writes output/comparison.{json,md} and two figures
python compare.py --backends circom             # one backend only
python -m ruff check .
```

Expected: 23 tests pass for circom and 24 for RISC Zero. The reference backend passes 23 and skips 1, because the
"request holds no secret" test does not apply to a non-ZK backend.
