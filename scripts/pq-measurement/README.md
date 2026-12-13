# PQ timing reports

Run a syncing devnet-0 beacon node without a validator client. Pass the network, execution layer and leanVM sidecar settings used by your deployment, and add:

```sh
lighthouse beacon_node --testnet-dir /path/to/devnet-0 \
  --execution-endpoint http://127.0.0.1:8551 --execution-jwt /path/to/jwt.hex \
  --pq-prover-socket /path/to/leanvm.sock \
  --pq-measurement --pq-timing-output /path/to/timing-runs
```

The existing `lighthouse-pq-bn` launcher supplies the socket when it starts its own sidecar. Observer mode enables every configured attestation subnet and plans one experiment every three slots. The experiment receives real network inputs and uses the real proving lane. Synthetic outputs stay private. A regular validator-serving beacon node can use `--pq-timing-output` alone to export its real workload.

The output root contains one directory per process run. It holds `run.json` and finalized `events-*.jsonl.zst` chunks. Temporary chunks end in `.partial`. The manifest records which chunks are available, queue drops and retention gaps. Terminate the beacon node normally to finish the last chunk. Aggregate operation durations use a monotonic clock, and receive/completion placement uses the recorded wall/slot clock. Receipts are stamped after libp2p's Snappy transform and deduplication, before SSZ decode. Rollovers retain their full offset from the reference slot.

```sh
python3 -m pip install 'matplotlib>=3.10,<4' 'zstandard>=0.20,<1'
python3 scripts/pq-measurement/plot.py /path/to/timing-runs/run-id --output reports
```

The renderer emits PNG and SVG per scenario and known geometry, plus a receipt-only overview. Use `--scenario combined` to select the combined schedule and `--mean` to show means. R1 is the initial merge phase. An initial single-proof reuse produces no backend timing point, and the first improvement is still R2. Median checked readiness is shown separately from backend completion. Arrivals are message-weighted and deduplicated by network message ID within one run. The raw export retains arrivals for all observed slots, while scenario plots use arrivals for their reference slots. No proof or signature payloads are exported.

Run the report logic checks with `python3 scripts/pq-measurement/test_plot.py`.

The [private sixteen-committee observer experiment](observer-merge.md) writes a separate local stream.

## WAP covering-proof hedge experiment

Each remote proof selected to cover a local duty has a lifetime budget for
alternate requests, with at most one alternate per piece after the primary has
flushed.
The hedge window opens at the listed offset before the local duty's scheduled
publication deadline and closes at the deadline. The cap counts outstanding
primary and alternate pieces together, per peer. A verified signed header must
match the pending duty's attestation data and committee and cover its signer set.

| Arm | Permutation key | Outstanding pieces per peer | Alternate admissions per proof | Hedge window |
| --- | ---: | ---: | ---: | ---: |
| A | 1 | 8 | 32 | 150 ms |
| B | 2 | 8 | 32 | 250 ms |
| C | 4 | 16 | 32 | 250 ms |
| D | 8 | 16 | 64 | 250 ms |

Use the aggregate's vote slot `s` (`message.slot`). For each epoch, sort the
keys by `SHA-256(b"lighthouse/wap/v1" || LE64(s // 32) || U8(key))`, with the key
ascending as the tie-breaker. Pick the key at zero-based index `(s % 32) // 8`.
This gives each arm one contiguous eight-slot block per epoch with the same
assignment across Lighthouse nodes. Scope the mapping to producer contexts whose
`wap.acceleration.description` declares this arm table. Earlier experiments
used the same permutation keys with different arm settings.

On `pq.aggregate_received` and `pq.aggregate_receive_incomplete`, the
`wap_acceleration` attachment reports `strategy="hedged"` and the assigned
`max_outstanding_per_peer`. Replay the vote-slot assignment to recover the
window and lifetime budget, including eligible observations without
`activated_at` or alternate admissions. Rows with a missing duty reference use
the same vote-slot assignment.
Prometheus counter `pq_measurement_wap_acceleration_total` splits
the capture outcomes by `cap`, `overlap_budget` and `hedge_window_ms`.
The attachment schema remains compatible with Xatu.
