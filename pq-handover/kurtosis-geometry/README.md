# Local rotating-geometry smoke test

This tests rotation with **128 validators** using Lighthouse's compiled `minimal`
preset. It is a functional test; its small committees do not represent mainnet
proving load. It does not change any existing devnet or enclave.

| Epochs | Committees per slot | Validators per committee |
|---|---:|---:|
| 0–7 | 4 | 4 |
| 8–15 | 2 | 8 |
| 16–23 | 1 | 16 |
| 24–31 | 4 | 4 |

Every validator still attests once per epoch. There are eight 6-second slots per
epoch, and the geometry changes every eight epochs. The first change is 6m24s
after genesis; a complete cycle takes 19m12s.

## Build and launch

Requires Docker, Kurtosis, curl, tar, patch, and Python 3. From the repository root:

```sh
./pq-handover/kurtosis-geometry/build.sh
./pq-handover/kurtosis-geometry/launch.sh
```

The build script stages current source in a temporary directory, excluding old
benchmark data and simulation output. It labels the image with the source
revision (and `-worktree` if the checkout has uncommitted changes).
The image is built for the host architecture, with `spec-minimal`. It includes
the native leanVM backend. Do not substitute an ordinary image without the
rotation implementation or without minimal-preset support.

The launch script downloads pinned ethereum-package revision
`85e0a8c83ca2cd9512c3a11915a6f863e3dfcf78`, applies `rotating-geometry.patch`,
and starts two Lighthouse/geth nodes with 64 validator keys each. The generator
and geth images are pinned by manifest digest in `network.yaml`. Public PQ
devnet key/cache artifacts are supplied by the pinned package. An Internet
connection is required on first launch for images and those artifacts.

The local image tag is used with `--image-download missing`. Use
`PQ_ENCLAVE=another-name ./pq-handover/kurtosis-geometry/launch.sh` for a second
run. The script leaves its temporary package checkout for inspection and does
not remove or restart other networks.

## Verify the rotation

After genesis, retrieve the first beacon node's HTTP endpoint and check it:

```sh
BN_URL=$(kurtosis port print lighthouse-pq-geometry cl-1-lighthouse-geth http)
python3 pq-handover/kurtosis-geometry/check-rotation.py "$BN_URL" --watch
```

The checker verifies the config API's exported schedule/cap, then queries actual
committee assignments at a pinned head state,
checks every slot, ensures all 128 validators appear exactly once per epoch,
and prints the finalized epoch. At epochs 7, 15, and 23 it also checks next-epoch
assignments before the boundary. It watches through epoch 24 to observe all
stages, a return to the initial geometry, and finalization through epoch 16.
Start it before epoch 8 to observe
the whole first cycle. If your Kurtosis version prints an endpoint without a
scheme, prefix it with `http://`.

You can inspect service names/ports with `kurtosis enclave inspect
lighthouse-pq-geometry`. To stop this test explicitly when finished:

```sh
kurtosis enclave rm -f lighthouse-pq-geometry
```

## Why a package patch is included

The upstream package does not yet pass `X_COMMITTEE_COUNTS`. This patch adds
`X_COMMITTEE_COUNTS: [4, 2, 1]` to the generated consensus config. The normal
minimal genesis generator already uses four committees per slot for 128
validators, and its initial aggregator window covers epochs 0–1, with an empty
previous-epoch segment. Therefore it matches the complete initial stage without rewriting genesis.

The patch deliberately rejects a different preset or validator count. Do not
change the initial geometry or static cap without also checking genesis
aggregator duties. `X_MAX_COMMITTEE_COUNT_PER_SLOT=4` remains the compiled
minimal-compatible static cap. Runtime config cannot change compiled
`TARGET_COMMITTEE_SIZE` or `SLOTS_PER_EPOCH`.

The schedule and static cap must be identical on all clients and remain fixed
for the network's lifetime. Use a fresh enclave and fresh databases for a changed
schedule. Genesis validation detects a mismatched initial aggregator window; it
cannot detect changes to later schedule entries that retain the same initial
stage.

`network.yaml` alone is not a complete reproducible setup: use the launch script
and patch, plus the locally built Lighthouse image. Dora is omitted because
this test is specifically for Lighthouse's temporary geometry feature.

## Observed local smoke test

On 2026-11-30, the native arm64 image built from geometry commit
`c454bea236819ecc1418c3478ca5416a206aea0c` completed a full cycle on two nodes:

| Epoch | Committees/slot | Validators/committee | Finalized epoch |
|---:|---:|---:|---:|
| 0 | 4 | 4 | 0 |
| 8 | 2 | 8 | 6 |
| 16 | 1 | 16 | 14 |
| 24 | 4 | 4 | 22 |

All 128 validators appeared exactly once per epoch. Next-epoch API assignments
were correct before each transition (epochs 7, 15, and 23). Both nodes agreed
on block roots across all three boundaries. Blocks immediately after each
transition successfully included votes from the preceding geometry.

Both nodes' block-192 root was
`0x1a1382e90e8d01223d9ba2cf8b1aeb8c330f93b1bef9616c48f6159ccb3dc47a`;
both had finalized epoch 22. See [smoke-evidence.json](smoke-evidence.json)
for fixed-slot roots, attestation masks, timestamps, and API observations.

The final local tag `lighthouse-pq:rotating-geometry` is arm64, built from
`e0c239afd3113b09e99a87645a404754f035e43f`, with image ID
`sha256:b57eefeb759f0ba95ca0c4c7dac50f4ae7498ed41f64c89bfa579caed33f38f4`.
It was built locally; this tag has not been published to a registry.

The follow-up source commit `e0c239afd3` only hardens malformed-config parsing
(an explicit null static cap is rejected). The final image is rebuilt from that
commit and checked separately; the live cycle above used the geometry commit.
With networking disabled, the final image successfully parsed and exported the
actual generated config (`X_COMMITTEE_COUNTS: [4, 2, 1]`, cap 4), then exited
using `--immediate-shutdown`. It rejected the same config with an explicitly
null cap. Its version output confirms minimal-preset support.
