"""Compile the circuit and run a local Groth16 trusted setup (prototype only: one contributor, so whoever ran this
could forge proofs; a real deployment needs a multi-party ceremony). Idempotent: finished steps are skipped.

    python build.py            # compile + setup, timings written to build/setup_timings.json

Needs ../../.tools/circom.exe (circom 2.2.3) and `npm install` in this folder (snarkjs 0.7.6, circomlib 2.0.5).
"""
import json, os, pathlib, secrets, subprocess, sys, time

HERE = pathlib.Path(__file__).resolve().parent
BUILD = HERE / "build"
CIRCOM = HERE.parents[1] / ".tools" / ("circom.exe" if os.name == "nt" else "circom")
SNARKJS = [str(HERE / "node_modules" / ".bin" / ("snarkjs.cmd" if os.name == "nt" else "snarkjs"))]
PTAU_POWER = 18          # 2^18 = 262,144 >= ~189k constraints

def run(cmd):
    t0 = time.perf_counter()
    subprocess.run(cmd, cwd=HERE, check=True, stdout=subprocess.DEVNULL)
    return round(time.perf_counter() - t0, 2)

def main():
    BUILD.mkdir(exist_ok=True)
    timings_path = BUILD / "setup_timings.json"
    timings = json.loads(timings_path.read_text()) if timings_path.exists() else {}
    steps = [
        ("compile", BUILD / "authorization.r1cs",
         [str(CIRCOM), "authorization.circom", "--r1cs", "--wasm", "--sym", "-l", "node_modules", "-o", "build"]),
        ("ptau_new", BUILD / "pot_0000.ptau",
         SNARKJS + ["powersoftau", "new", "bn128", str(PTAU_POWER), "build/pot_0000.ptau"]),
        ("ptau_contribute", BUILD / "pot_0001.ptau",
         SNARKJS + ["powersoftau", "contribute", "build/pot_0000.ptau", "build/pot_0001.ptau",
                    "--name=zkac-prototype", "-e=" + secrets.token_hex(32)]),
        ("ptau_prepare_phase2", BUILD / "pot_final.ptau",
         SNARKJS + ["powersoftau", "prepare", "phase2", "build/pot_0001.ptau", "build/pot_final.ptau"]),
        ("groth16_setup", BUILD / "authorization_0000.zkey",
         SNARKJS + ["groth16", "setup", "build/authorization.r1cs", "build/pot_final.ptau", "build/authorization_0000.zkey"]),
        ("zkey_contribute", BUILD / "authorization.zkey",
         SNARKJS + ["zkey", "contribute", "build/authorization_0000.zkey", "build/authorization.zkey",
                    "--name=zkac-prototype", "-e=" + secrets.token_hex(32)]),
        ("export_vkey", BUILD / "verification_key.json",
         SNARKJS + ["zkey", "export", "verificationkey", "build/authorization.zkey", "build/verification_key.json"]),
    ]
    for name, out, cmd in steps:
        if out.exists():
            print(f"{name:22s} skip ({out.name} exists)")
            continue
        print(f"{name:22s} ...", end="", flush=True)
        timings[name] = run(cmd)
        print(f" {timings[name]} s", flush=True)
        timings_path.write_text(json.dumps(timings, indent=2))
    print("setup complete:", json.dumps(timings))

if __name__ == "__main__":
    sys.exit(main())
