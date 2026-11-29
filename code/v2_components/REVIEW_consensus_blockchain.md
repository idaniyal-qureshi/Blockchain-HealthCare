# Fidelity review: consensus.py and blockchain.py

Checks `consensus.py` and `blockchain.py` against Hao et al. (PLOS ONE 20(12): e0332887, 2025): Algorithm 5, Eqs 11-13, and the
sections they come from. Each finding has a test in `tests/test_consensus.py` or `tests/test_blockchain.py`.

**Source limitation.** In the online article, Algorithm 5, Eqs 11-13 and the rows of Table 2 are images, so their exact content
could not be quoted. Findings that rest on them are marked *check against PDF*. Everything else is checked against the prose.

Status key:
* **MATCH**: the code does what the paper says.
* **GAP**: the paper gives no value or mechanism, so an assumption is used. All assumptions are listed in ASSUMPTIONS.md.
* **CONFLICT**: the paper contradicts itself, and the code follows one reading.
* **ISSUE**: the code departs from the paper or is wrong. Each has a test.
* **FIXED**: was an ISSUE and is fixed in this branch.

## Algorithm 5 and Eq 11 (Raft, Sec 4.4 and 4.7)

| Paper | Code | Status |
|---|---|---|
| "The leader L is selected randomly each round" (4.4) | `ConsensusCluster.run_round`: `L ~ U(healthy nodes)` every round | MATCH (`TestLeader`) |
| "skips unresponsive nodes during leader selection and vote collection" (4.4) | Crashed nodes are never leaders and never reply | MATCH (`TestLeader`, `test_crashed_nodes_send_no_replies`) |
| Commit "when a majority of nodes acknowledge" / Eq 11 | Quorum ⌊N/2⌋+1, leader included; returns no commit (NULL) when there is no quorum | MATCH (`TestQuorum`, `TestAvailability`); Eq 11 is an image, *check against PDF* |
| Lemma 2: consensus holds with fewer than half of the nodes faulty | Commits with 499 of 1000 crashed, not with 500 | MATCH (`test_lemma2_at_1000_nodes`, `TestAvailabilityReport`) |
| Eq 11 ⌊N/2⌋+1 vs Lemma 2 / Table 2 ⌈N/2⌉+1 | Follows Eq 11 | CONFLICT (ASSUMPTIONS.md) |
| Raft "is crash-fault tolerant (CFT)" (4.4), but threat Node Compromise means a node "attempts to inject tampered data" (4.7) | Honest validators check the gateway HMAC tag, so a tampered block is rejected and the next leader commits it | CONFLICT. The paper does not cover this; it is handled at the data layer (`test_compromised_leader_was_rejected...`) |
| Network: "synchronous, constant-delay" (4.4) | 1 ms per hop, CPU costs per message with 20% jitter | GAP (values assumed) |
| Failover: "leader re-election every 10 rounds" (6.2) | Every 10th Raft round adds a RequestVote round plus a 150-300 ms election timeout | MATCH, timeout GAP (`test_failover_elects_every_10_rounds`) |
| Congestion: "artificial message delay" (6.2) | Hop delay x3 | GAP (`test_congestion_adds_the_extra_hop_delay`) |

## Baselines: PBFT, HotStuff, Tendermint (Sec 5.5, 6.2, 6.3)

The paper names these three protocols but does not describe how it simulated them. Their message patterns follow the
original protocols. The tests pin the message counts, the 2f+1 quorums, tolerance of f crashes but not f+1, the three sequential
HotStuff QCs, and the signature costs. Tendermint with zero-cost signatures gives exactly the same result as PBFT (`TestBFTProtocols`).

| Paper | Code | Status |
|---|---|---|
| PBFT "only a 20-node configuration was simulated" (6.3); larger sizes "extrapolated from the literature" (6.2) | Simulated at 4/10/20 nodes, then a non-negative quadratic fit up to 1000 | GAP: no method is given. The fit puts the message count 2.8% low at 1000 nodes (`test_pbft_extrapolated_messages_close_to_exact_count`) |
| PBFT growth: O(N²) (5.5, 6.2) vs "exponential" (6.3) | Quadratic | CONFLICT, follows O(N²) |
| PBFT 1000-node TPS of 1.08 M (6.10) although PBFT ran only at 20 nodes (5.5, 6.13) | 1000-node PBFT is extrapolated, plus an optional full-scale simulation as a check | CONFLICT |

## Throughput and Table 3 (Sec 6.10, 6.11)

| Paper | Code | Status |
|---|---|---|
| TPS: no formula, transaction size or batch size given (5.5, 6.13) | TPS per round = BLOCK_SIZE / latency, with blocks committed one after another | GAP |
| Raft 1.26 M TPS (6.10, 6.11) | At most about 250 TPS is possible with 10-20 tx per block and 80-150 ms blocks | CONFLICT (ASSUMPTIONS.md) |
| Throughput of sequential blocks = transactions / total time | `run()` averages the per-round TPS instead: mean(B/latency), not B/mean(latency). Failover TPS is overstated about 1.7x at 1000 nodes and about 5.5x at 100 nodes | **ISSUE** (`test_throughput_is_total_transactions_over_total_time`) |
| Table 3 mean latency | `1000·B / mean(TPS)` is the harmonic mean of the latencies; with failover it understates latency (about 33 vs 57 ms) | **ISSUE** (`test_table3_mean_latency_is_the_mean_latency`) |

Both ISSUEs only matter where latency varies a lot (failover). In normal mode the two formulas agree to within 0.1%, so the
headline numbers in `report.py` do not change. **Proposed fix (not applied):** compute throughput per (protocol, nodes) as
`BLOCK_SIZE / mean(latency)`, keep the per-round TPS only for the Welch tests, and report the arithmetic mean latency in Table 3.
It is not applied here because it changes reported numbers and the Table 3 statistics, so the team should agree on it first.

## Raft speed vs the paper (Sec 6.2, 6.4, 6.11)

| Paper | Code | Status |
|---|---|---|
| Raft at 1000 nodes: < 115 ms (6.2), 145 ms (6.11), < 200 ms (6.3) | About 30 ms with the assumed CPU costs | **ISSUE → documented, not tuned** |
| "about 0.1 ms ... per node" (6.4) | About 0.03 ms per node | same |

**Decision:** keep the assumed CPU costs. With `SEND_COST_MS = 0.04` and `PROC_COST_MS = 0.12` the simulator reproduces both
paper numbers (`TestCalibration`, a passing test). Tuning constants until the paper's figure appears would make the comparison
circular, and the paper gives three different Raft latencies. The two `TestAgainstPaperNumbers` tests remain expected failures.

## Eq 12 (block structure, Sec 4.5)

| Paper | Code | Status |
|---|---|---|
| B_i = ⟨H(B_i-1), {c_j}, {p_j}, timestamp, metadata⟩; "{c_j} are ciphertext records, and {p_j} are authorization proofs" | `Block` / `Chain`, SHA-256 over every field | MATCH (`TestBlockStructure`, `TestTamperDetection`); Eq 12 is an image, *check against PDF* |
| "immutability, traceability" | `verify()` detects any change except a rewrite of the newest block, which only replicas can catch | MATCH, with a documented limit (`test_limitation_last_block_rewrite_needs_replicas`) |
| Table 2: 10-20 transactions per block | Records: 10 per block. Audit: at most 20 per block (was 80) | **FIXED** (`test_blocks_hold_at_most_block_size_transactions`); Table 2 is an image, *check against PDF* |
| Replicated ledger on every hospital node (3.1, 4.5) | One `Chain` object; nodes are counters with no copy of the ledger | GAP. This is the main target of the HotStuff testbed (FYP-II) |

## Audit trail (Sec 4.3.2, 4.3.3)

| Paper | Code | Status |
|---|---|---|
| "All proof updates and access decisions are logged immutably" (4.3.2); "All policy definitions and verifications are appended to the blockchain" (4.3.3) | Every event is committed through consensus into an audit block | MATCH (`test_all_decision_types_are_on_chain`) |
| Every access decision triggers the access-audit contract | The rule ignored `policy_allow` | **FIXED**: `ACCESS_DECISIONS` (`test_access_audit_rule_covers_every_decision`) |
| "logged immutably", and the Node Compromise threat (4.7) | Audit transactions carry `tag=None`, and validators skip the tag check for them, so a compromised leader can change or drop audit events | **ISSUE** (`test_every_on_chain_transaction_is_authenticated`). Fix: signed audit events in the testbed design |
| Revocation: old p "invalidated by overwriting it" (4.3.2) vs "logged immutably" | The latest value is overwritten in the verifier's table; the history stays on-chain | CONFLICT |
| Gateway key known to all validators | Any validator could forge a valid transaction | GAP (ASSUMPTIONS.md). Fix: one signing key per gateway in the testbed |

## Eq 13 (energy, Sec 4.6, 6.12)

| Paper | Code | Status |
|---|---|---|
| E_tx = n_enc·e_enc + n_cons·e_cons + n_re·e_re; 30.2 µJ per crypto op, 16.5 µJ per consensus message | Same, with the measured CPU time used to scale crypto energy | MATCH (`test_eq13_matches_hand_calculation`); Eq 13 is an image, *check against PDF* |
| e_cons and e_re are never defined; "transaction" is never defined | e_cons = e_re = 16.5 µJ (one message); transaction = one record per patient per minute | GAP |
| n_re is per transaction | It used retransmissions of one reading group; one transaction holds 20 groups | **FIXED**: `GROUPS_PER_TX` (`test_retransmissions_counted_per_transaction`). This raises the retransmission term 20x in both systems. On the test inputs the saving moves from 93.9% to 92.9%, because the proposed system's total is small and the extra term weighs more there. It stays far from the paper's 9.4% |
| Energy reduction 9.4-12.3% (abstract, 4.6) vs 9.4% (6.12) | Measured value is reported | CONFLICT |

## Summary of this branch

* **Fixed (3 expected failures now pass):** the audit rule now counts every decision; audit blocks are capped at 20 transactions; the tamper demo now hits a patient record.
  Because the demo now shrinks a real record, the ledger storage figure is measured before the demo runs (`test_storage_is_measured_before_the_tamper_demo`).
* **Fixed (1 expected failure now passes):** Eq 13 retransmissions are counted per transaction.
* **Documented:** Raft runs about 3x faster than the paper because of the assumed CPU costs. A calibration test proves this; the defaults are deliberately not tuned.
* **New expected failures:**
  * throughput and Table 3 averaging (2 tests);
  * unauthenticated audit transactions (1 test).
* **New coverage:**
  * HotStuff and Tendermint;
  * `consensus.run()`: aggregation, PBFT extrapolation, RESULTS, figures, Table 3;
  * `run_availability()`;
  * splitting audit blocks;
  * the energy terms.
