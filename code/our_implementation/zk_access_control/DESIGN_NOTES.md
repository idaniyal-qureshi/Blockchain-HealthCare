# ZK access control: design notes

Notes for the zero-knowledge access-control module that will replace the paper's hash-commitment scheme.
The base implementation (`code/v2_components/access_control.py`) stays untouched as the paper-faithful baseline;
this module is built separately on top of it and benchmarked against it.

## Weaknesses of the base it must fix

Measured in the base (7-attack suite, 500 attempts each): false-negative rate 0 %, false-positive rate 28.6 % (2/7).

1. **Captured-token replay.** The requester sends the secret `s'` itself (Eq 7 / Algorithm 3 need it), and the
   nonce/timestamp are separate fields not bound to it (Sec 4.3.2 gives no construction). Anyone who sees one request
   replays `s'` with a fresh nonce and timestamp; `p` is static, so it keeps working until revocation.
   Test: `TestFreshness::test_captured_token_with_fresh_nonce_is_rejected` (strict xfail in the base).
2. **Policy token copied from the ledger.** Eq 9 stores `p = HMAC(k_s, pi)` itself on-chain, and the policy check
   only matches the submitted token against stored ones. Any ledger reader can submit it.
   Test: `TestPolicies::test_commitment_copied_from_the_ledger_is_rejected` (strict xfail in the base).
3. **No requester identity.** The base policy check has no notion of who submits a token, so another hospital using
   hospA's token is indistinguishable from hospA. The ZK check needs a requester identity (or a proof bound to it);
   add a test for "another entity cannot use hospA's policy" once that exists.

Target: 0 % acceptance on the attack suite, and no secret, identity or role visible to the verifier.

## Requirements

- **Proof of knowledge, not disclosure:** prove "I know `s` with `H(s) = p`" without sending `s`.
- **Bind each proof to its request:** the request nonce (and timestamp) are public inputs of the proof, so a proof is
  valid for exactly one request and cannot be replayed or re-bound.
- **Prevent reuse without linking users:** publish a nullifier derived from `s` and the request context.
- **Policies inside the proof:** prove role / resource / access level / expiry satisfy a committed policy
  (Eqs 8-10 semantics) without revealing them; nothing usable is stored on-chain in clear.
- **Post-quantum:** prefer a hash-based (STARK-style) proof system; pairing-based SNARKs (Groth16, PLONK) are broken
  by quantum computers, which contradicts the project's PQC premise.

## Algorithm 4 (bounded retry) in the ZK version

Algorithm 4 itself is not a security hole in the base (a wrong token fails all `k` attempts; 256-bit secrets cannot be
guessed; replay bypasses it by succeeding on the first try), so the base keeps it as written. In the ZK module:

1. **Every retry is a brand-new proof** bound to a brand-new nonce. A nonce-bound proof cannot be resent, so "request
   retry" (Algorithm 4 line 7) means "generate a new proof". This matches the base's interpretation (each retry is a
   new submission).
2. **Keep the bound `k` and add a per-pseudonym rate limit.** ZK verification costs milliseconds instead of one
   SHA-256 hash (~0.002 ms); unbounded retries would let anyone force expensive verifier work (denial of service).
3. **Handle transmission errors below the verifier.** Corruption in transit should be caught and resent by the
   transport layer (TLS / checksums), so a failed proof at the verifier means "not authorised", not "bad network".
   The retry loop then becomes mostly redundant, but stays bounded and harmless.

## Prototype specification (agreed 2026-11-25)

Location: `code/our_implementation/zk_access_control/` (our own implementation, separate from the paper baseline in
`code/v2_components` and from `code/extensions`). Two backends prove the **same statement** through one Python interface
(`zkac.py`), so they can be compared like for like: **circom + snarkjs (Groth16)** and **RISC Zero (STARK zkVM)**.

### Statement

Hash: SHA-256 everywhere (keeps `p = H(s)` from the paper's Eq 6 / Eq 17 and makes the two backends comparable).
Fixed byte layouts, big-endian integers.

| Item | Definition | Visibility |
|---|---|---|
| consent secret `s` | 32 B, `HMAC(k_dev, patientID ‖ permission)` (paper Eq 5, unchanged) | private |
| consent commitment `p` | `SHA256(s)` (paper Eq 6 / 17, unchanged) | public (ledger) |
| requester key `k_e` | 32 B random, held by the hospital | private |
| entity id `e` | `SHA256(k_e)` | private (inside the policy) |
| policy `π` | `e(32) ‖ role(u32) ‖ resource R(u32) ‖ access a(u32) ‖ expiry t_e(u64)` (paper Eq 8 fields) | private |
| policy commitment `c` | `SHA256(π ‖ salt)`, salt 32 B random | public (ledger, list of up to N = 8 per patient) |
| challenge `nonce` | 32 B random, **issued by the verifier**, single use, expires after the timestamp window | public |
| `now` | verifier's clock (u64), part of the challenge | public |
| request `R_req`, `a_req` | requested resource and access level | public |
| nullifier `n` | `SHA256(s ‖ nonce)` | public |

The proof shows, without revealing `s`, `k_e`, `π` or `salt`:

1. `SHA256(s) = p` (the paper's Eq 7 check, done inside the proof: fixes captured-token replay).
2. `n = SHA256(s ‖ nonce)`: the proof is bound to this one challenge; the verifier also rejects a repeated nonce or nullifier.
3. `c = SHA256(SHA256(k_e) ‖ role ‖ R ‖ a ‖ t_e ‖ salt)` is one of the patient's on-chain commitments (one-hot selector over
   the N-slot list, so the verifier does not learn which policy). Only `c` is on-chain, so copying it is useless (fixes the
   ledger-copied policy token).
4. `R = R_req`, `a = a_req` (exact match, as in the baseline), `t_e > now`.
5. The policy's entity is `SHA256(k_e)` for a key the prover knows: another hospital cannot use hospA's policy (fixes the
   missing requester identity).

Eq 10 (latest expiry wins) is enforced at **issuance**: the patient device keeps at most one active policy per
(entity, resource); defining a new one replaces the old commitment, revocation removes it.

### Proof systems

- **circom + snarkjs**: Groth16 on BN254, circomlib `Sha256` (≈6 compressions, ≈180k constraints), 256-bit values passed
  as two 128-bit field elements. Trusted setup generated locally (prototype-only, single contributor). Not post-quantum.
- **RISC Zero**: the same checks as ordinary Rust in a zkVM guest (accelerated SHA-256); public values committed to the
  journal; STARK receipt verified against the guest's image ID. Proving runs in WSL Ubuntu; segments kept small because
  WSL has ≈4 GB of RAM on this machine.
- A Poseidon variant of the circom circuit may be added later as a cost comparison.

### Verifier flow (Python, shared by both backends)

`issue_challenge(pseudonym)` → nonce + now; `verify(request)` checks: challenge issued, unused, not expired; ledger lookups
for `p` and the policy list; backend proof verification on the public inputs; nullifier unseen; then marks both used and
writes a pseudonymous audit event. Algorithm 4: each retry needs a new challenge (and so a new proof); bounded by `k`, plus
a per-pseudonym rate limit.

### Finding: the challenge window must exceed the proving time (2026-11-27)

The baseline accepts requests up to 30 s old. With the verifier issuing the challenge, the window has to cover the whole
proof generation. circom proves well inside 30 s, but one RISC Zero composite proof took ~121 s on the development PC
(CPU only, ~4 GB RAM for WSL), so every honest request arrived stale and was rejected. The window is now a property of the
backend (`challenge_ttl_s`: 30 s default, 600 s for RISC Zero on CPU). Trade-off for the comparison: a slower prover forces a
longer freshness window, which widens the time an issued challenge stays usable (it is still single-use and bound to the
proof, so this does not reopen replay).

### Comparison metrics

Attack suite and identity leakage (base vs circom vs RISC Zero); proof generation time, verification time, proof size,
one-off setup time, circuit size (constraints) / guest size (cycles), peak memory.

## Testing plan

- Reuse the base's access-control tests against the ZK module, **without** the `xfail` marks: both flaw tests must pass.
- Re-run the base attack suite and identity-leakage measurement on the ZK module; report base vs ZK side by side.
- Report proof generation and verification times next to the base's ~0.002 ms (expect milliseconds).
