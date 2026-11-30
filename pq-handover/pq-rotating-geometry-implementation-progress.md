# Rotating committee geometry implementation

Status: implementing on `codex/pq-rotating-committee-geometries`, based on `3c019621e6`.
PR #5879 reviewed at `3965ae9af688839f6ef424fa5bb596565bf69905`.

- Preserve unrelated plotting changes.
- Implement static cap plus immutable actual-count schedule, eight epochs each.
- Validate configuration and genesis; preserve requested-epoch cache semantics.
- Fix early-attester cached count and geometry-dependent scoring.
- Smoke target: standard minimal preset, 128 validators, `[4,2,1]`, committee sizes 4/8/16. Initial stage matches ordinary minimal genesis so its initial aggregation window should match existing generator.
- Kurtosis/image preparation and downstream consumers delegated; core config/state work in progress.
- Required hooks already installed in shared git common directory; `make install-hooks` assumes `.git` directory and fails on this worktree. Existing hooks will run.

## Validation/build milestone

- `cargo check -p lighthouse --features spec-minimal` passed.
- Three config/count tests passed: boundaries and static fallback, strict YAML/API formats, genesis feasibility.
- State-transition test added for epochs 7/8,15/16,23/24; verifies lookahead, previous/current committee access, mixed geometry statement derivation and no extra duties. Running.
- Independent review fixed fresh-genesis validation and CLI config-dump canonical YAML. Scoring refresh aligns to epoch boundaries; score history is preserved.
- Native arm64 minimal image build running with an explicit worktree source label. Dedicated `pq-handover/kurtosis-geometry/` config/scripts ready. Pinned genesis initial stage matches default minimal geometry; no SSZ rewrite is required for this exact schedule.

- Final integrated `cargo check -p lighthouse --features spec-minimal` passed, including epoch-aligned scoring timer.
- New targeted tests: config/count 3, early-attester cache 2, gossip scoring 3, genesis/state transitions 2; all passed.
- State tests cover mixed previous/current geometry statements, current duties/subnets, 7→8/15→16/23→24 windows, full validator permutation, and generated/loaded genesis checks.
- `cargo fmt --check` and `git diff --check` passed. Native release image is linking; live Kurtosis verification pending.
- Configuration must remain immutable for the network and database. Restart validation checks the genesis window but cannot detect changing later schedule entries that leave that initial window unchanged. Use a fresh network/database for configuration changes.
