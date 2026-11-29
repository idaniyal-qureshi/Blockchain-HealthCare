// Long-lived snarkjs worker: one JSON request per stdin line, one JSON reply per stdout line.
//   {"id": 1, "op": "prove",  "input": {...circuit input...}}  -> {"id": 1, "ok": true, "proof": {...}, "publicSignals": [...], "ms": 1234.5}
//   {"id": 2, "op": "verify", "proof": {...}, "publicSignals": [...]} -> {"id": 2, "ok": true, "valid": true, "ms": 8.1}
// Keeping one process alive means the timings measure proving / verifying, not Node start-up.
const path = require("path");
const fs = require("fs");
const readline = require("readline");
const snarkjs = require("snarkjs");

const BUILD = path.join(__dirname, "build");
const WASM = path.join(BUILD, "authorization_js", "authorization.wasm");
const ZKEY = path.join(BUILD, "authorization.zkey");
const VKEY = JSON.parse(fs.readFileSync(path.join(BUILD, "verification_key.json"), "utf8"));
const quiet = { debug() {}, info() {}, warn() {}, error() {} };

async function handle(msg) {
  const t0 = performance.now();
  if (msg.op === "prove") {
    const { proof, publicSignals } = await snarkjs.groth16.fullProve(msg.input, WASM, ZKEY, quiet);
    return { ok: true, proof, publicSignals, ms: performance.now() - t0 };
  }
  if (msg.op === "verify") {
    const valid = await snarkjs.groth16.verify(VKEY, msg.publicSignals, msg.proof, quiet);
    return { ok: true, valid, ms: performance.now() - t0 };
  }
  return { ok: false, error: `unknown op ${msg.op}` };
}

const rl = readline.createInterface({ input: process.stdin });
let queue = Promise.resolve();
rl.on("line", (line) => {
  queue = queue.then(async () => {
    let msg;
    try {
      msg = JSON.parse(line);
      const reply = await handle(msg);
      process.stdout.write(JSON.stringify({ id: msg.id, ...reply }) + "\n");
    } catch (e) {
      process.stdout.write(JSON.stringify({ id: msg && msg.id, ok: false, error: String(e && e.message || e) }) + "\n");
    }
  });
});
rl.on("close", () => queue.then(() => process.exit(0)));
process.stdout.write(JSON.stringify({ ready: true }) + "\n");
