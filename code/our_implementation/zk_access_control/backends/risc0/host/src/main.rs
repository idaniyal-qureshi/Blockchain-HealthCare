//! Host for the RISC Zero backend: a long-lived JSON-lines server, same protocol as the circom worker.
//!   {"id":1,"op":"prove","kind":"succinct","witness":{...},"public":{...}}
//!       -> {"id":1,"ok":true,"receipt":"<base64 bincode>","size":N,"ms":T,"cycles":C,"segments":S}
//!   {"id":2,"op":"verify","receipt":"<base64>","public":{...}} -> {"id":2,"ok":true,"valid":true,"ms":T}
//! Verification checks the receipt against the guest's image ID AND that the journal equals the verifier's own public inputs.
use std::io::{BufRead, Write};
use std::time::Instant;

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use methods::{AUTHORIZATION_ELF, AUTHORIZATION_ID};
use risc0_zkvm::{default_prover, ExecutorEnv, ProverOpts, Receipt};
use serde_json::{json, Value};
use zkac_core::{GuestInput, Public, Witness};

fn prove(msg: &Value) -> Result<Value, String> {
    let witness: Witness = serde_json::from_value(msg["witness"].clone()).map_err(|e| e.to_string())?;
    let public: Public = serde_json::from_value(msg["public"].clone()).map_err(|e| e.to_string())?;
    let opts = match msg["kind"].as_str().unwrap_or("succinct") {
        "composite" => ProverOpts::composite(),
        _ => ProverOpts::succinct(),
    };
    let mut builder = ExecutorEnv::builder();
    builder.write(&GuestInput { witness, public }).map_err(|e| e.to_string())?;
    if let Ok(po2) = std::env::var("ZKAC_SEGMENT_PO2") {
        builder.segment_limit_po2(po2.parse().map_err(|_| "bad ZKAC_SEGMENT_PO2".to_string())?);
    }
    let env = builder.build().map_err(|e| e.to_string())?;
    let t0 = Instant::now();
    let info = default_prover()
        .prove_with_opts(env, AUTHORIZATION_ELF, &opts)
        .map_err(|e| format!("guest rejected the witness: {e}"))?;
    let ms = t0.elapsed().as_secs_f64() * 1000.0;
    let bytes = bincode::serialize(&info.receipt).map_err(|e| e.to_string())?;
    Ok(json!({"ok": true, "receipt": B64.encode(&bytes), "size": bytes.len(), "ms": ms,
              "cycles": info.stats.total_cycles, "user_cycles": info.stats.user_cycles, "segments": info.stats.segments}))
}

fn verify(msg: &Value) -> Result<Value, String> {
    let expected: Public = serde_json::from_value(msg["public"].clone()).map_err(|e| e.to_string())?;
    let bytes = B64.decode(msg["receipt"].as_str().unwrap_or("")).map_err(|e| e.to_string())?;
    let t0 = Instant::now();
    let valid = match bincode::deserialize::<Receipt>(&bytes) {
        Ok(receipt) => receipt.verify(AUTHORIZATION_ID).is_ok()
            && receipt.journal.decode::<Public>().map(|j| j == expected).unwrap_or(false),
        Err(_) => false,
    };
    Ok(json!({"ok": true, "valid": valid, "ms": t0.elapsed().as_secs_f64() * 1000.0}))
}

fn main() {
    if std::env::var("RISC0_DEV_MODE").map(|v| v != "0" && !v.is_empty()).unwrap_or(false) {
        eprintln!("refusing to run with RISC0_DEV_MODE set: dev-mode receipts are not real proofs");
        std::process::exit(2);
    }
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    writeln!(out, "{}", json!({"ready": true, "image_id": format!("{:?}", AUTHORIZATION_ID)})).unwrap();
    out.flush().unwrap();
    for line in std::io::stdin().lock().lines() {
        let line = match line { Ok(l) => l, Err(_) => break };
        if line.trim().is_empty() { continue; }
        let msg: Value = match serde_json::from_str(&line) {
            Ok(v) => v,
            Err(e) => { writeln!(out, "{}", json!({"ok": false, "error": e.to_string()})).unwrap(); out.flush().unwrap(); continue; }
        };
        let result = match msg["op"].as_str() {
            Some("prove") => prove(&msg),
            Some("verify") => verify(&msg),
            _ => Err("unknown op".to_string()),
        };
        let mut reply = result.unwrap_or_else(|e| json!({"ok": false, "error": e}));
        reply["id"] = msg["id"].clone();
        writeln!(out, "{}", reply).unwrap();
        out.flush().unwrap();
    }
}
