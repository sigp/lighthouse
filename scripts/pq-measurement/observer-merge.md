# Private PQ observer merge

Enable the experiment on a non-validating Lighthouse beacon node on a PQ network.

```sh
lighthouse beacon_node --testnet-dir=/network-config --subscribe-all-subnets \
  --pq-observer-merge-output=/pq-timing/observer-merge
```

Use the observer's existing network and execution arguments. The node needs the in-process PQ prover and the output directory must be writable. Keep validator clients disconnected. Disable `--pq-measurement`, `--pq-aggregate-all` and `--proposer-only` on this node. Passive `--pq-timing-output=/pq-timing` and standard telemetry can run alongside the experiment. Use the same `--pq-prover-threads` and `LEANVM_TIER` settings for trial and control periods. A thread value of zero requests the backend's default physical-core count.

## Workload and schedule

The observer retains original, verified inbound single-committee proofs. A sample uses one proof per committee across the latest contiguous `16 / committees_per_slot` vote slots in its geometry stage. The first window begins at stage start. Further windows advance by the greater of three slots and the window width. The cutoff is the start of the second slot after the final vote slot. Same-stage windows are disjoint.

At each cutoff the observer selects proofs for the cached canonical block root, then prefers the largest authenticated signer count and earliest retained proof. Missing committees, synchronization, startup, head lag and a busy worker can cause a skipped window. A known skipped block has the prior canonical block root. An explicit unknown canonical root can occur when the head has not advanced far enough. Compare `canonical_at_completion` and `live_generation_at_completion` before including a completed job in a live cohort.

| Committees per slot | Vote slots per window | Cadence in slots | Nominal full claims |
| ---: | ---: | ---: | ---: |
| 1 | 16 | 16 | 32,768 |
| 2 | 8 | 8 | 16,384 |
| 4 | 4 | 4 | 8,192 |
| 8 | 2 | 3 | 4,096 |
| 16 | 1 | 3 | 2,048 |

These claim counts assume 65,536 active validators and full participation. A `nominal_full` row meets the measured member and unique-claim targets for its geometry. `live_partial` has all sixteen proofs with at least one undersubscribed child. `live_full_other_workload` has full observed participation with different dimensions. Use the recorded actual signer, claim, message, and byte counts to compare workloads. A window with fewer than sixteen selected proofs does no backend work.

## Clocks and interpretation

Nanosecond points carry source UTC for host or deployment joins and a process-monotonic time for durations. Treat the scheduled cutoff's UTC timestamp as the window label. Use the observed input and freeze points for collection time. Use submission to worker start for dispatch delay, worker start to merge start for preparation, and the separate merge and verification point pairs for their API wall times.

The merge timing includes Lighthouse's adapter, proof decode and serialization, proving, and any wait for leanVM's process-wide proving mutex. The private worker admits one job at a time with zero backlog. Both verification and proving use the beacon process's configured backend. Use the run manifest and external node CPU, memory, throttling and head-lag measurements to describe the run conditions.

## Retrieve a run

Find its `observer-merge-*` directory under the configured output root. Preserve `run.json` and the listed completed files from the host before analysis. Use a single manifest snapshot as the file list, record file hashes, and report any listed chunk missing during retrieval. The following commands capture a local copy of the host mount.

```sh
run=/path/to/observer-merge/observer-merge-RUN_ID
capture=/path/to/capture
mkdir -p "$capture"
cp "$run/run.json" "$capture/run.json"
jq -r '.chunks[].name' "$capture/run.json" |
  while IFS= read -r chunk; do
    cp "$run/$chunk" "$capture/$chunk" || exit 1
    shasum -a 256 "$capture/$chunk" || exit 1
  done
```

Use `zstd -dc` to read a completed JSONL chunk. The newest `.partial` chunk is pending. Files finalize roughly every five minutes or at the 1 MiB uncompressed rotation threshold. The writer retains up to 1,024 finalized chunks per run, about 85 hours at five-minute rotation, subject to the 16 MiB compressed cap. Whichever cap is reached first determines the oldest retained record. Starting a fifth run in one output root evicts the oldest prior run. Copy a retained run before that point if it is needed later.

An `admitted` row without a terminal `window` row may indicate interruption or record loss. Compare manifest sequence high-watermarks and evictions to the retrieved chunks and use the manifest cadence, window rows, and `missed_cutoffs` reports to construct the denominator. Missing records leave their associated outcomes unknown.
