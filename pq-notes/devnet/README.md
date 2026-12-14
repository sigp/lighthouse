# A 4-node local devnet for the Pq fork

Status (2026-12-14): **the compose route runs.** `start_pq_devnet.sh compose` starts 4 x (geth
+ Lighthouse beacon node + Lighthouse validator client) from a genesis that Lighthouse builds,
and the network finalizes. Two runs, each watched for 42 slots on the minimal preset with 6 s
slots and stock `ethereum/client-go:stable`:

| Run | Validators | Attesting set | Result at slot 42 |
|---|---|---|---|
| `VALIDATORS_PER_NODE=16` | 64 | all 64 in the core | justified epoch 4, finalized epoch 3 on all four nodes; no missed slot; every payload built on; 8 votes in every block; 64 validators with a target reward |
| default, `LH_PQ_CONFIG_OVERRIDES="CORE_SIZE=192 ORBIT_SIZE=32"` | 256 | core 192, orbit 32 | the same finality; no missed slot; every payload built on; 28 votes in every block (1,148 in 41 blocks); 224 validators with a target reward |

In both, the four geth nodes agreed on the head of the execution chain, and no Lighthouse
process logged a WARN, ERROR or CRIT line after genesis. The lines before genesis are the
validator clients that start before their beacon node answers, and "Unable to determine slot
in state advance timer" once on each beacon node.

A third run was a soak of two hours with disruptions, see "The soak run" below.

A fourth run (2026-12-15) was on the spec at `ff59f22`, on a new genesis: the default 256
validators with `CORE_SIZE=192 ORBIT_SIZE=32`, 85 epochs in 68 minutes, with node 5 started
around slot 100. Every epoch had its 8 blocks, and from epoch 1 on all 224 votes; every payload
was built on; finality stayed 2 epochs behind on all five nodes; the five geth nodes agreed;
no Lighthouse process logged a WARN, ERROR or CRIT line after genesis (this time the
validator clients logged no error before it either). With the entry rules of `ff59f22` the
core changes every epoch: 4 or 5 of the 64 validators outside it swap in for 96 ETH of the
448 ETH budget each. The state of slot 72 and the blocks 73 to 89, replayed with the pyspec
under the config of the run, give the same state roots. The epoch lines of `watch` are in
`target/pq-devnet/run-2026-12-15.log`.

What this used, and what is still open, is in section 5. Sections 1 to 4 and 8 are the
research of 2026-12-11 and are not updated; where they call a file untested or a command a
proposal, section 5 says what became of it. The Kurtosis route is still untested.

### The soak run (2026-12-14, 17:56 to 19:56)

256 validators, `CORE_SIZE=192 ORBIT_SIZE=32`, 1,200 slots (150 epochs). `start_pq_devnet.sh
watch` wrote a line after each epoch (kept as `target/pq-devnet/soak-2026-12-14.log`): 140
epochs had all 8 blocks with all 224 votes, the other 10 are the ones below. At the end the
five beacon nodes were at slot 1,200 with epoch 148 finalized, and the five geth nodes agreed
on block 1,191. From epoch 53 on the checks and tests of the tree ran next to it at low
priority on 4 of 16 threads (`nice -n 19`, `CARGO_BUILD_JOBS=4`), with no effect on it.

| Epoch | Disruption | What happened |
|---|---|---|
| 0 | none | the votes of slot 0 are in no block (168 of 196), as in the short runs |
| 10 | validator client 2 stopped for 15 s and started again | 1 block and 10 votes missed, the next epoch was full. Its 64 keys had used 768 leaves before and went on after them, without a gap |
| 13, 14 | beacon node 3 restarted | 2 blocks missed (it proposed one while it had no peer); then the bug below |
| 27 to 30 | beacon node 4 and validator client 4 stopped for 3 epochs | 5 to 7 blocks and 165 to 175 votes an epoch; finality went on, 2 to 3 epochs behind. Node 4 was synced 4 s after its start, and epoch 31 was full with epoch 30 finalized |
| 32 | node 5 (no validators) started for the first time (`start_pq_devnet.sh late`) | synced the 262 slots from genesis in 17 s (range sync, its geth executing the payloads), no warning |
| 34, 35 | validator client 1: slashing protection database moved away, started on an image with the leaf counter guard | it signed nothing ("XMSS keys without a leaf counter will not sign", keys: 64). Started again with `VC_EXTRA_FLAGS="--xmss-leaf-counter-start 4096"` it signed from leaf 4,096 on (its keys had been at leaf 51 at most), which the signatures in the blocks show |

**A bug this found:** after the restart of beacon node 3 a re-org changed the attester duties
of epoch 15, and four validators of validator client 3 that had a duty before had none after
it (they were no longer in the orbit). The validator client kept their old duties, signed
attestations for committees they were not in, and the beacon node refused them
(`AttesterNotInCommittee`, 4 ERROR lines in the client and 8 in the node). Before Pq every
active validator has a duty in every epoch, so a duty was always replaced and never taken
away. Fixed in `validator_services::duties_service::remove_stale_attester_duties`, with a
test; the network of the soak still ran the code without the fix, so the fix has not been
seen at work on a network.

Leaves used in the two hours, from the databases of the validator clients: 95 to 220 for
each key (at most 1.5 an epoch), no key with a gap, no message at two leaves. At that rate
an interop key of 2^15 leaves lasts about 12 days of 6 s slots. Every ERROR line of the run
is one of: the refused attestations above, a validator client that started before its beacon
node answered, and the guard test. Resources at the end: a beacon node about 5 % of a thread
and 200 MiB, a validator client 5 to 25 % and 200 MiB, geth 1 to 3 % and 190 MiB; the data
directory was 8.7 GB (per node: geth 1.4 GB, beacon node 0.4 GB).

Files in this directory:

| File | What it is |
|---|---|
| `README.md` | this document |
| `start_pq_devnet.sh` | modes `image`, `compose`, `late`, `watch`, `stop` (run), and `kurtosis` (untested) |
| `docker-compose.yaml` | 4 x (geth + beacon node + validator client) from a Lighthouse-built testnet directory, and a fifth node without validators in the profile `late` |
| `Dockerfile.host-binaries` | the Lighthouse image of `start_pq_devnet.sh image`: `lighthouse` and `lcli` as built on the host, on a base image of the host's distribution |
| `network_params_pq.yaml` | Kurtosis args for the upstream `ethereum-package@pq`, every placeholder marked; untested |

Short version:

- pq-devnet-2 is 65,536 validators on the mainnet preset, every consensus client paired with
  stock geth, genesis from `ethpandaops/ethereum-genesis-generator:pq`, keys derived from one
  mnemonic with ERC-8517 and shipped as ERC-8519 keystores plus precomputed key files.
- That tooling targets the older, aggregating spec. Its genesis state and its key files do not
  fit this tree.
- What runs here: the genesis is built by Lighthouse itself (`lcli pq-testnet`, interop keys,
  option A), the validator clients sign with the same interop keys
  (`--insecure-interop-pq-signers`), and the ethpandaops generator is used only for the
  execution genesis.
- The local `ethereum-package` checkout cannot start it at all (section 4).

## 1. What pq-devnet-2 is

Repository: <https://github.com/ethpandaops/pq-devnets> (`master` at `d7d7e3dea8`, 2026-12-10).
It is the usual ethpandaops devnet template: Terraform creates hosts, Ansible installs the
clients as docker containers, Kubernetes runs the tooling. On 2026-12-10 the devnet-2 hosts were
reused for pq-devnet-3 with the `-waggle` images (commit `ad52e53727`), and the devnet-2
`inventory.ini` and Kubernetes config were archived (`6702212ce5`). The devnet-2 group vars and
network config are still in the repository.

| Fact | Value | Source (paths in `ethpandaops/pq-devnets` unless noted) |
|---|---|---|
| Consensus images | `ethpandaops/{lighthouse,lodestar,nimbus-eth2,prysm-beacon-chain,prysm-validator,teku,grandine,ethlambda,silver}:pq-devnet-2` | `ansible/inventories/devnet-2/group_vars/all/images.yaml` |
| Execution image | `ethereum/client-go:stable` for every node (the file also lists besu, erigon, nethermind, reth, nimbus-eth1, ethrex, unused) | same file; `terraform/devnet-2/nodes.tf` has `*-geth` hosts only |
| Genesis generator | `ethpandaops/ethereum-genesis-generator:pq`, config templates from branch `pq` of that repository | `images.yaml`; `group_vars/all/all.yaml` lines 44-59 |
| Other tooling | dora `ethpandaops/dora:pq-latest`, checkpointz `ethpandaops/checkpointz:pq-support-1374a37`, xatu sentry `ghcr.io/ethpandaops/xatu:pq-devnet-2-3359107`, consensus boot node `protolambda/eth2-bootnode:cleanup` | `images.yaml` |
| Preset, slot time | mainnet, 12 s | `network-configs/devnet-2/metadata/config.yaml` |
| Validators | 65,536 from one mnemonic (sops-encrypted), `0x02` credentials | `all.yaml` `values.env` block, lines 60-92 |
| Fleet | 182 validating hosts: 127 with about 500 validators each, 30 with 64, 25 with 8; 66 of them Lighthouse. Plus two observer supernodes and one boot node | `terraform/devnet-2/nodes.tf` |
| Chain id | 708091750 | `all.yaml` |
| Genesis time | 1796725800 (2026-12-08 10:30 UTC), delay 0 | `all.yaml`, `config.yaml` |
| Fork epochs | Altair to Gloas at 0, `PQ_FORK_EPOCH: 0`, `HEZE_FORK_EPOCH` and `EIP8483_FORK_EPOCH` never | `config.yaml` |
| Fork versions | `0x10770090` (genesis) to `0x90770090` (Heze), Pq `0xe0770090` | `config.yaml` |
| Pq config keys | `ATTESTATION_SUBNET_COUNT_PQ: 16`, `AGGREGATION_CUTOFF_BPS: 4000`, `AGGREGATE_DUE_BPS_PQ: 6000`, `AGGREGATOR_DELAY_BPS: 500`, `X_MAX_COMMITTEE_COUNT_PER_SLOT: 16`, `X_COMMITTEE_COUNTS: [1, 2, 4, 8, 16]`, `UNREGISTERED_VALIDATOR_WITHDRAWABILITY_DELAY: 16384` | `config.yaml` (end) |
| Other values | gas limit schedule 200M from epoch 0, blob schedule max 21 from epoch 0, sidecar retention 256 epochs, gated deposit contract | `all.yaml`, `config.yaml` |
| Execution genesis | Shanghai, Cancun, Prague, Osaka, BPO1, BPO2 and Amsterdam all at time 0; no Bogota (Heze); gas limit 200M; request contracts for EIP-7002, EIP-7251 and EIP-8282 deployed as inert stubs | `network-configs/devnet-2/metadata/genesis.json`; `DEPLOY_*_CONTRACTS=stub` in `all.yaml` |
| Lighthouse beacon node | `lighthouse beacon_node --testnet-dir=/network-config --boot-nodes=... --telemetry-events=...`, `--subscribe-all-subnets` on supernodes; OTLP export to a xatu sentry | `group_vars/lighthouse.yaml` |
| Lighthouse validator client | `--testnet-dir=/network-config --telemetry-events=pq --graffiti=<host> --vrf-state-url=/pq-keys/<id>.vrf --xmss-cache-url=/pq-keys/<id>.xmss` | `group_vars/lighthouse.yaml` |
| geth | `--override.genesis=/network-config/genesis.json --syncmode=full --discovery.v4=false --discovery.v5=true --engine.maxreorgdepth=0`, HTTP APIs `eth,net,web3,debug,admin,txpool` | `group_vars/geth.yaml` |

How the genesis was generated. Ansible runs the generator image with the `values.env` above.
`entrypoint.sh` (repository `ethpandaops/ethereum-genesis-generator`, branch `pq`, head
`7883808d3a`) writes the execution `genesis.json`, fills the `config.yaml` template and appends
the Pq keys, then calls `eth-genesis-state-generator beaconchain` (built from
`ethpandaops/eth-beacon-genesis@pq`) for `genesis.ssz`. The generator derives each validator's
leanXMSS key and VRF root from the mnemonic with ERC-8517 (account seed at
`m/5326/3600/<CHAIN_ID>/<role>/<index>`), or reads them from precomputed files
(`XMSS_PUBKEY_URL` / `XMSS_PUBKEY_CACHE`, 64 bytes per index). On devnet-2 the cache directory
is mounted at `/xmss-keys`. The generator README says deriving takes a few CPU seconds per
validator, hence the precomputed files.

How the keys were generated and distributed. All from the genesis mnemonic:

- `a7e8b3b74ee07fec-708091750-validator.bin` (XMSS public key and VRF root per index, for the
  generator), `.vrf` (VRF proof state, 1,028 bytes per index) and `.xmss` (XMSS tree cache,
  14,696 bytes per index, in four parts), and an archive of ERC-8519 keystores (version 5,
  scheme `leanxmss`). They sit in a private R2 bucket; `ansible/pq_keys_fetch.yaml` downloads
  and checksums them (`all.yaml` lines 513-541).
- `scripts/pq-keystore-layout.py` sorts the keystores into one directory per host by validator
  range. `ansible/pq_keys.yaml` with `scripts/pq-key-slice.py` cuts each host's records out of
  `.vrf` and `.xmss` and copies them to `/data/pq-keys`, mounted read-only into the validator
  client.
- The keystores themselves come from `eth2-val-tools pq-keys` (image
  `ghcr.io/ethpandaops/eth2-val-tools:master`), as the Kurtosis package shows.

The Kurtosis equivalent is branch `pq` of `ethpandaops/ethereum-package` (head `a2ad4ea055`,
2026-12-03):

- `.github/tests/pq-devnet-2.yaml`: silver and prysm with geth, 64 validators each, mainnet
  preset, `gloas_fork_epoch: 0`, `pq_fork_epoch: 0`, `x_committee_counts: [1]`,
  `genesis_delay: 60`, dora.
- `src/package_io/constants.star`: generator `ethpandaops/ethereum-genesis-generator:pq`, dora
  `ethpandaops/dora:pq`, and default key files for the first 1,000 keys of the default mnemonic
  at `https://pq-keys.ethpandaops.io/public/v2/kurtosis/1000`.
- `src/package_io/input_parser.star` lines 522-553 and 1741-1770: `pq_fork_epoch` must be 0;
  the key file URLs are defaulted; more than 1,000 validators need your own key files.
- `src/prelaunch_data_generator/validator_keystores/validator_keystore_generator.star`: runs
  `eth2-val-tools pq-keys --mnemonic ... --chain-id <network id>` and hands every client the
  ERC-8519 keystores (`pq-keys/keys`, `pq-keys/secrets`) instead of BLS keystores.
- `src/cl/lighthouse/lighthouse_launcher.star` lines 253-258: starts the node with
  `$(command -v lighthouse-pq-bn || echo lighthouse beacon_node)` and adds
  `--subscribe-all-subnets`.
- `src/vc/lighthouse.star` lines 90-100: adds `--vrf-state-url` and `--xmss-cache-url`.
- `src/prelaunch_data_generator/el_cl_genesis/el_cl_genesis_generator.star`: runs the generator
  with `./entrypoint.sh all`; on a pq network the three request contracts are stubs. The image
  and extra environment come from `ethereum_genesis_generator_params`.

## 2. What the old Lighthouse branch did locally

Revision `343c977b` (bookmark `pq-devnet-2@upstream`, 2026-12-09). Read the files with
`jj file show -r 343c977b <path>`.

1. Build the image from the repository root:
   `docker build --build-arg FEATURES=spec-minimal -t lighthouse:pq-devnet-2-minimal .`
   Its `Dockerfile` uses `rust:1.99.1-bookworm` and copies three things into the image: the
   `lighthouse` binary, the wrapper `scripts/local_testnet/pq-genesis/lighthouse-pq-bn`, and
   `leanvm-revision`.
2. Run `scripts/local_testnet/pq-devnet-2/start_smoke.sh`. It checks that docker and kurtosis
   exist and that the image is there, then runs
   `kurtosis run --enclave pq-devnet-2-smoke github.com/ethpandaops/ethereum-package@85627e652359da1fb019c4a71861c4b5eb2a3bb6 --args-file smoke.yaml`.
3. `smoke.yaml`: two participants, each `ethereum/client-go:stable` plus a Lighthouse beacon node
   and validator client, 64 validators, `supernode: true`; minimal preset,
   `gloas_fork_epoch: 0`, `pq_fork_epoch: 0`, `x_committee_counts: [4, 2, 1]`,
   `genesis_delay: 120`; telemetry flags and environment for both clients, the `weaver` and
   `dora` services, debug logging.
4. The package does the rest. It generates ERC-8519 keystores per node with `eth2-val-tools
   pq-keys`, runs the `:pq` generator (which fetches or derives the XMSS keys and VRF roots),
   and starts geth, then the beacon node through the `lighthouse-pq-bn` wrapper (it adds
   `--pq-prover-threads`), then the validator client.
5. The validator client discovers the ERC-8519 keystores, authenticates and loads the VRF proof
   state from `--vrf-state-url` and the XMSS tree cache from `--xmss-cache-url` (the package
   defaults for the default mnemonic and network id).
6. Inspect with `kurtosis enclave inspect pq-devnet-2-smoke`, stop with
   `kurtosis enclave rm -f pq-devnet-2-smoke`.

There was no in-tree genesis tool. `lcli` only gained `pq-bench`, and
`beacon_node/genesis/src/pq.rs` held the VRF tree and the "legacy" BLS-derived seeds for test
harnesses. `scripts/local_testnet/pq-genesis/README.md` still describes devnet-1 (seeds from
BLS keystores) and is out of date for that revision.

A second, self-contained variant is in `pq-handover/kurtosis-geometry/`: `build.sh` stages the
source and builds with its own `Dockerfile`, `launch.sh` downloads a pinned package tarball
(`85e0a8c8`), applies `rotating-geometry.patch` and runs `network.yaml` (generator and geth
pinned by digest, `network_id: "3151930"`, `genesis_delay: 180`,
`heze_fork_epoch: 18446744073709551615`). It is the precedent for patching the package.

## 3. The plan for this tree

### Topology and parameters

| Item | Choice | Why |
|---|---|---|
| Nodes | 4 x (geth + Lighthouse beacon node + Lighthouse validator client) | as asked; one execution client per beacon node as on pq-devnet-2 |
| Execution image | `ethereum/client-go:stable` | what pq-devnet-2 and the old smoke config use; present locally. Fallbacks: `ethpandaops/geth:master` (old handover config, present locally) or `ethereum/client-go:latest` |
| Preset | minimal: 8 slots per epoch, `PTC_SIZE_PQ: 8`, `MAX_ATTESTATION_SIGNATURES_PER_BLOCK: 128` | the Pq spec tests and `pq-sim` ran on minimal only; finality shows after about 3 minutes. Needs an image built with `spec-minimal` |
| Slot time | 6 s (`SLOT_DURATION_MS: 6000`) | minimal default. XMSS signing is about 61 ms per signature, so a client with 64 validators signs about 8 votes per slot, about half a second |
| Validators | 64 per node, 256 in total | as the old smoke config. 32 attesters per slot in 4 committees |
| Attesting set | defaults: all validators are in the core. With `LH_PQ_CONFIG_OVERRIDES="CORE_SIZE=192 ORBIT_SIZE=32"`: a core of 192 and an orbit of 32 of the other 64 (both were run) | `pq-sim` runs with an orbit; the keys are config values |
| Fork epochs | everything at 0, **including Heze**, and `PQ_FORK_EPOCH: 0` | see G4: this tree builds a Pq genesis by upgrading a Heze state |
| Genesis delay | 180 s (compose), 240 s (Kurtosis) | key expansion is about 0.6 CPU seconds per XMSS key, once for the genesis and once in each validator client. Not measured |
| Flags | beacon node: `--subscribe-all-subnets --supernode --disable-light-client-server`; no checkpoint sync | as `pq-sim` and the old smoke config |

A smaller run starts faster: `VALIDATORS_PER_NODE=16` gives 64 validators and 8 votes per
slot, close to the shape `pq-sim` covers (2 nodes x 20 validators). Both sizes were run.

### How the genesis is produced

A Pq genesis state holds each validator's XMSS public key and VRF root
(`validator_pq_registrations`) and the attesting set. Whoever builds it must derive the keys
exactly as the validator client will.

**A. Interop genesis built by Lighthouse, validator clients on the interop signer.**
`InteropGenesisBuilder` (`beacon_node/genesis/src/interop.rs`) derives an XMSS key and a VRF
tree of depth 14 from each BLS secret key (`beacon_node/genesis/src/pq.rs`); the validator
client's `insecure_interop_pq_signers` derives the same keys from the BLS keystores it holds.
Missing:

- A way to get that state onto disk. The beacon node CLI can only start from a `genesis.ssz`
  in the testnet directory or from a checkpoint (`beacon_node/src/config.rs:557-601`);
  `ClientGenesis::InteropMerge` is reachable from the simulator only. So a command has to write
  `genesis.ssz` and `config.yaml` (G2).
- The execution genesis block. The state keeps the execution genesis hash as
  `latest_block_hash` (`consensus/state_processing/src/genesis.rs:189-207`), so the command
  needs the genesis block of geth as input.
- BLS keystores for the validator clients: `validator_dir::insecure_keys::build_deterministic_validator_dirs`
  exists as a library function, no command calls it (G2).
- A CLI flag for the signer option (G1).

**B. The ethpandaops generator plus post-processing.** The `:pq` generator builds the beacon
state of the older spec (aggregation, `X_COMMITTEE_COUNTS`), which this tree cannot decode, and
it writes Heze as "never". Post-processing therefore means throwing its `genesis.ssz` away and
building a new one with Lighthouse, from the generator's `genesis.json` and mnemonic. That
needs the command of A or C anyway, plus a shim image (K1). What the generator is good for
without any change: the execution `genesis.json` with every fork at genesis, system contracts
and funded accounts (`entrypoint.sh el`). The compose route uses it for exactly that.

**C. A new in-tree tool that builds the genesis from ERC-8519 keystores.** This is the real
key path, the one other clients use, and the one the Kurtosis package hands to Lighthouse on a
pq network. Missing:

- A genesis path for validators that have no BLS key. Today the builder makes BLS-signed
  deposits from keypairs. A keystore validator is named in the registry by
  `xmss_deposit_pubkey(xmss_public_key)`.
- Expanding every keystore (or deriving the ERC-8517 seeds from the mnemonic) into an XMSS key
  and a VRF tree of a chosen depth.
- `vrf_tree_depth` in every definition: discovery leaves it empty and the client then refuses
  to load the definition (K3).
- Agreement with other clients on the VRF tree. This tree zero-fills beyond `2^depth` slots;
  the ethpandaops `.vrf` files carry 31 siblings, a full-depth tree. Interop needs one
  convention or an import of those files.
- Keystore validators have never driven the duty services (work log, section 3).

**Recommendation: A, on docker compose, with the generator of B for the execution genesis
only.**

- Everything consensus-critical already exists in process and is exercised by `pq-sim`. The
  missing parts are a command line and a flag.
- It survives the spec update. The same binary builds the state, writes `config.yaml` from its
  own `ChainSpec` and signs, so no file format, byte size or key name is shared with an
  external tool. The ethpandaops key files and keystores are tied to the pq-devnet-2 key
  format; A does not touch them.
- C is the follow-up once the chain runs, and the precondition for interop with another
  client. Write the command of G2 so that the key source is a parameter.

## 4. Can the local `ethereum-package` checkout run it?

No. `/home/daniel/CLionProjects/ethereum-package` is on branch `fork-config` at `b046c396`
(2025-02-20, a fork of the package; its last upstream commit is from 2025-01-16). It knows forks
up to Fulu only:

- `src/package_io/sanity_check.star`, the `network_params` allowlist at lines 140-175: no
  `gloas_fork_epoch`, `heze_fork_epoch`, `pq_fork_epoch`, `slot_duration_ms`, `builder_count`.
  `validate_params` in the same file fails with "Invalid parameter ... for network_params".
- `src/package_io/constants.star:91`: generator `ethpandaops/ethereum-genesis-generator:3.5.4`.
  Its `static_files/genesis-generation-config/el-cl/values.env.tmpl` ends at
  `FULU_FORK_EPOCH`, so there is no Amsterdam execution genesis and no Gloas or Pq state.
- A search for `gloas`, `xmss`, `pq_fork`, `vrf_state`, `heze` and `eip7732` in its `.star`,
  `.yaml`, `.tmpl` and `.md` files finds nothing.

The tree's own `scripts/local_testnet/start_local_testnet.sh` does not use the checkout either;
it runs `github.com/ethpandaops/ethereum-package@main`.

The upstream branch `pq` can express a Pq network, with two conflicts with this tree:

1. Its generator writes a state this tree cannot read. The package lets you replace the image
   (`ethereum_genesis_generator_params.image`), which is where a shim goes (K1).
2. On a pq network it gives the Lighthouse validator client ERC-8519 keystores, not BLS
   keystores, so option A does not fit as is. Either build the genesis from the same mnemonic
   with ERC-8517 (option C, K2b and K3), or do not tell the package it is a pq network and let
   the shim add `PQ_FORK_EPOCH: 0` (the variant at the end of `network_params_pq.yaml`).

Both need more Lighthouse work than the compose route, so Kurtosis is the second step.
`network_params_pq.yaml` is written for the upstream branch. The closest alternative that needs
the least is `docker-compose.yaml` with `start_pq_devnet.sh compose`.

## 5. Gap list

**Where the gaps stand (2026-12-14).** The tables below are the list as it was written.

| Id | State |
|---|---|
| G1 | Done: `--insecure-interop-pq-signers` and `--interop-pq-vrf-tree-depth <DEPTH>` (`validator_client/src/{cli,config}.rs`, a test in `lighthouse/tests/validator_client.rs`, `book/src/help_vc.md`) |
| G2 | Done: `lcli --spec minimal pq-testnet` (`lcli/src/pq_testnet.rs`), with the flags proposed below, `--force`, and `--config-override KEY=VALUE` for any key of `config.yaml`. Without `--execution-genesis-block` it builds on the genesis block of `lcli mock-el`. 256 validators take about 21 s on this machine |
| G3 | Done: a beacon node starts from the `genesis.ssz` that the command writes (both runs), and `genesis::interop::test::pq_interop_state_is_read_back_from_ssz` reads a state back from its encoding |
| G4 | As planned: the command writes Heze at epoch 0 next to Pq, and the execution genesis has no Bogota. Interop with a config that has Heze "never" is still open |
| G5 | Worked around, not closed: `start_pq_devnet.sh image` packages the binaries that cargo built on the host (`Dockerfile.host-binaries`, base `archlinux:latest`), which rebuilds in seconds. A build of the root `Dockerfile` with `spec-minimal`, with `lcli` added, has still not been tried |
| G6 | Done for what a devnet does: stock `ethereum/client-go:stable` takes the engine calls of this tree, the first payload builds on the genesis block, and in the soak 1,191 payloads were built on, through restarts of a beacon node and of validator clients, a node that was down for 3 epochs, and a node that synced from genesis. Not exercised: deposits, withdrawal and consolidation requests, blobs, a re-org deeper than a block, checkpoint sync, a restart of geth |
| G7 | Works as the script does it (node 1's ENR into `bootstrap_nodes.yaml`); every node had its 3 peers |
| G8, G9, G10 | Unchanged |
| G11 | The script switches the BPOs off in the execution genesis; no blob was sent |
| K1 to K4 | Unchanged: the Kurtosis route is untested |

Found on the way:

- The containers run as the user that starts the network (`user:` in the compose file), so
  the data directory belongs to that user and `rm -rf` removes it. The binaries in the image
  must then be executable by everyone (`COPY --chmod=0755`).
- The data directory is `target/pq-devnet/data` (`DEVNET_DIR`), and the `.env` of compose is
  written into it, not next to the compose file.
- A block body of this fork has no `payload_attestations`: payload timeliness votes go to fork
  choice only. The validator clients log "Successfully published payload attestations".
- `POST /eth/v1/beacon/rewards/attestations/<epoch>` answers 404 for an epoch whose state the
  node no longer has (epoch 1 once epoch 3 was finalized).

Ordered. Sizes are rough: S under an hour to half a day, M up to a day, L more. "Lines" are
new or changed lines of Rust unless noted.

### Needed for the compose route

| Id | Gap | Where | Size |
|---|---|---|---|
| G1 | CLI flags for the interop signer: `--insecure-interop-pq-signers` and `--interop-pq-vrf-tree-depth <n>` (default 14). Today `Config::insecure_interop_pq_signers` is set in code only | `validator_client/src/cli.rs` (two fields), `validator_client/src/config.rs` (`from_cli`), tests in `lighthouse/tests/validator_client.rs`, `book/src/help_vc.md` through `make cli-local` | S, about 50 lines |
| G2 | A command that writes the testnet directory and the validator directories. Proposal: `lcli --spec minimal pq-testnet --output-dir <dir> --validators-dir <dir> --node-count 4 --validators-per-node 64 --genesis-time <unix> --execution-genesis-block <json> --deposit-chain-id <id> [--vrf-tree-depth 14] [--config-override KEY=VALUE]...`. Steps: (a) spec = `ForkName::Pq.make_genesis_spec(E::default_spec())` plus chain id, genesis time, slot time and overrides; (b) the execution genesis block (the JSON that `eth_getBlockByNumber("0x0", false)` returns) becomes the Fulu `ExecutionPayloadHeader`; (c) `InteropGenesisBuilder` builds the state; (d) `Eth2NetworkConfig::write_to_file` writes `config.yaml`, `genesis.ssz`, `deposit_contract_block.txt`; (e) `build_deterministic_validator_dirs` writes `node_<n>/validators` and `node_<n>/secrets`; (f) print the genesis validators root. The old `lcli new-testnet --interop-genesis-state` and `lcli insecure-validators` did this before Kurtosis replaced them: `jj file show -r 5fc01454dc6c- lcli/src/new_testnet.rs` (also `insecure_validators.rs`, `create_payload_header.rs`, and `scripts/local_testnet/setup.sh` there) | new `lcli/src/pq_testnet.rs`, `lcli/src/main.rs` (subcommand and dispatch), `lcli/Cargo.toml` (add `genesis`, then `cargo sort`) | M, 300 to 350 lines |
| G3 | Starting from an external Pq `genesis.ssz` is untested (work log, section 1). Add a decode round trip with caches and a start through `ClientGenesis::GenesisState` | test next to `pq_interop_state` in `beacon_node/genesis/src/interop.rs`; `beacon_node/client/src/builder.rs:350` is the path | S, about 60 lines, plus whatever it finds |
| G4 | Heze. Building a Pq genesis needs `HEZE_FORK_EPOCH: 0`: `upgrade_to_pq` takes a Heze state (`consensus/state_processing/src/upgrade/pq.rs:23`) and `genesis.rs:209-231` only upgrades to Heze when Heze is at epoch 0. With Heze "never" and Pq at 0, as ethpandaops writes it, genesis construction fails. For a Lighthouse-only devnet: write Heze 0 (G2 does, through `make_genesis_spec`) and keep Bogota out of the execution genesis. This also answers the open item "confirm that listing Heze at epoch 0 next to PQ is harmless" for the consensus side; it stays open for the execution side, which is why the generator is run with Heze unset. For interop with other clients: accept Heze "never", and check that fork digests and the ENR fork id do not depend on the Heze epoch | compose route: nothing beyond G2. Interop: `consensus/state_processing/src/genesis.rs`, tests in `consensus/types/src/core/chain_spec.rs` | S now, M for interop |
| G5 | Image. Root `Dockerfile` with `--build-arg FEATURES=spec-minimal` (the tree's own script uses `portable,spec-minimal`). Two issues. (a) The image has no `lcli`: add `make install-lcli` and a `COPY` to a devnet Dockerfile, or build `lcli/Dockerfile` as a second image. (b) The builder is `rust:1.91.0-bookworm`; the old branch moved to `rust:1.99.1-bookworm` and its notes say leanVM v0.19 does not build on 1.91. This tree pins the leanVM bindings v0.19.2 for `lean_xmss`; the host toolchain is 1.100.1. One `docker build` settles it; bump the base image if it fails | `Dockerfile` or a new `scripts/local_testnet/pq/Dockerfile` (about 30 lines; `pq-handover/kurtosis-geometry/Dockerfile` at `343c977b` is a model) | S. Build time not measured: expect 15 to 25 minutes cold on this 16-thread machine (release profile, no LTO), a few minutes warm with the BuildKit cache mounts, a few more for `lcli` |
| G6 | A real execution client has never been driven at Pq (work log: "Not done at PQ: ... a real execution client"). At Pq the node uses the Gloas engine methods (`beacon_node/execution_layer/src/engine_api/http.rs:1117,1523`: `engine_newPayloadV5`, `engine_getPayloadV6`, `engine_forkchoiceUpdatedV4`). Unknowns: whether `client-go:stable` speaks the same Gloas engine API as this tree's base, including the third `custodyColumns` parameter this tree sends with `engine_forkchoiceUpdatedV4` (`http.rs:1199-1241`, EIP-8070); the first payload on top of the genesis hash; execution requests (retyped from the Gloas response) | debugging, mostly `beacon_node/execution_layer` and `beacon_node/beacon_chain/src/block_production/pq.rs` | unknown; this is where the first run will fail if it fails. A fallback that isolates it: replace geth with `lcli mock-el` (it has `--amsterdam-time`, `--heze-time`, `--pq-time`, `--all-payloads-valid`) and let G2 take the mock genesis header (`generate_genesis_header`) |

### Not blocking, but know about them

| Id | Topic | State |
|---|---|---|
| G7 | Boot nodes and ENRs | no code gap. Compose: the script reads node 1's ENR from `/eth/v1/node/identity` and writes `bootstrap_nodes.yaml` into the testnet directory, as `pq-sim` and Kurtosis do in their own way. Private addresses need `--enable-private-discovery --disable-packet-filter` and a fixed `--enr-address` |
| G8 | Checkpoint sync | untested at Pq (`ClientGenesis::CheckpointSyncUrl`, `beacon_node/client/src/builder.rs:433`). Not needed: all four nodes start before genesis, and `pq-sim` shows a late node syncing from genesis. pq-devnet-2 runs a patched checkpointz |
| G9 | Metrics and explorers | `--metrics` works as on any fork; prometheus and grafana can scrape. The only Pq-specific metrics are `vc_pq_key_work_wait_seconds` and `vc_pq_key_work_running` in the validator client. Nothing for XMSS verification time, the single-attestation pool or the attesting set (`beacon_node/beacon_chain/src/metrics.rs`, S if wanted). `dora:pq` decodes the older spec and cannot show this chain. The validator monitor is not Pq-aware |
| G10 | HTTP API at Pq | the headers endpoints answer 501, block production errors surface as 500, `GET beacon/pool/attestations` is not Pq-aware (work log, section 2). The checks in section 7 avoid them |
| G11 | Blob limits | the generator's default execution genesis schedules BPO1 and BPO2 at time 0 (max 15 and 21 blobs). The minimal beacon config has no blob schedule. The script switches the BPOs off in the execution genesis; the alternative is a matching `BLOB_SCHEDULE` through `--config-override` |

### Additional, for the Kurtosis route

| Id | Gap | Where | Size |
|---|---|---|---|
| K1 | Genesis shim image: `FROM ethpandaops/ethereum-genesis-generator:pq`, add `lcli`, and replace `/usr/local/bin/eth-genesis-state-generator` with a script. The package runs `./entrypoint.sh all`, which calls that binary with `--config`, `--eth1-config`, `--mnemonics`, `--state-output`, `--json-output` and then reads `.eth1_data.block_hash` and `.genesis_validators_root` from the JSON. A workable design for the script: call the stock generator once with a single validator to learn the execution genesis block hash, set `HEZE_FORK_EPOCH: 0` and the tree's Pq keys in `config.yaml`, run the command of G2 in a mnemonic mode, and rewrite `genesis_validators_root` in the JSON | new `scripts/local_testnet/pq/genesis-shim/{Dockerfile,eth-genesis-state-generator}` | S to M, about 100 lines of shell and Dockerfile; needs G2 and K2 |
| K2 | Key sources for G2 beyond interop indices. (a) BLS keys of a mnemonic (EIP-2334, as `lcli mnemonic-validators` derives them) with the interop derivation on top: enough for the "interop signer" variant. (b) ERC-8517 from the mnemonic (`PqAccountSeed::derive`, `crypto/eth2_keystore/src/pq.rs`) and a registry built without BLS deposits: option C | `lcli/src/pq_testnet.rs`; for (b) also a helper next to `initialize_pq_genesis` in `consensus/state_processing/src/genesis.rs` | (a) S, about 60 lines. (b) M to L, 150 to 200 lines plus tests |
| K3 | Default VRF tree depth for discovered ERC-8519 keystores, e.g. `--pq-vrf-tree-depth`. Only for K2b | `validator_client/src/{cli,config,lib}.rs`, `common/account_utils/src/pq_validator_definitions.rs` | S, about 40 lines; and the keystore duty path gets its first real run |
| K4 | Package settings that avoid flags this tree does not have: a non-default `network_id` (otherwise the validator client gets `--vrf-state-url` and `--xmss-cache-url`), no `telemetry_events`, no dora | already in `network_params_pq.yaml` | none |

## 6. Commands

Build the two binaries and the image (repository root):

```sh
cd /home/daniel/CLionProjects/lighthouse_claude
cargo build --release --features spec-minimal -p lighthouse --bin lighthouse
cargo build --release -p lcli
./pq-notes/devnet/start_pq_devnet.sh image       # tags lighthouse:pq-local-minimal
```

Do not reuse the local tags `lighthouse:pq-devnet-2-minimal` or `lighthouse:pq-devnet-2-waggle*`:
they are builds of the old branch.

Compose route (genesis, start, inspect, stop):

```sh
./pq-notes/devnet/start_pq_devnet.sh compose
# Variables: VALIDATORS_PER_NODE (64), GENESIS_DELAY (180), VRF_TREE_DEPTH (14), CHAIN_ID,
# DEVNET_DIR (target/pq-devnet/data), LH_PQ_CONFIG_OVERRIDES="CORE_SIZE=192 ORBIT_SIZE=32"
dc() { docker compose --env-file target/pq-devnet/data/.env -f pq-notes/devnet/docker-compose.yaml "$@"; }
dc ps
dc logs -f bn-1 vc-1
./pq-notes/devnet/start_pq_devnet.sh watch        # a line about the network after each epoch
./pq-notes/devnet/start_pq_devnet.sh late         # start node 5, which syncs from genesis
./pq-notes/devnet/start_pq_devnet.sh stop
rm -rf target/pq-devnet/data                      # before the next start
```

A validator client that lost its slashing protection database does not sign after the fork has
begun. Start it with the leaf that its counters start at, above every leaf its keys signed at:

```sh
VC_EXTRA_FLAGS="--xmss-leaf-counter-start 4096" dc up -d vc-1
```

The script, in order: creates the data directory, a JWT secret and `.env`; runs the generator
in `el` mode for `genesis.json`; starts the four geth nodes and saves the genesis block of
geth-1; runs `lcli pq-testnet`; starts `bn-1`, writes its ENR to `bootstrap_nodes.yaml`; starts
everything else; connects the geth nodes with `admin_addPeer`. With the default delay, genesis
is about 140 s after the script returns. The genesis step by hand:

```sh
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD/target/pq-devnet/data:/devnet" \
  lighthouse:pq-local-minimal lcli --spec minimal pq-testnet \
  --output-dir /devnet/testnet --force --validators-dir /devnet \
  --node-count 4 --validators-per-node 64 \
  --genesis-time "$GENESIS_TIME" \
  --execution-genesis-block /devnet/testnet/el_genesis_block.json \
  --deposit-chain-id 3151977 --vrf-tree-depth 14 \
  --config-override CORE_SIZE=192 --config-override ORBIT_SIZE=32
```

Kurtosis route (after K1 to K3 as well):

```sh
./start_pq_devnet.sh kurtosis
kurtosis enclave inspect lh-pq-devnet
kurtosis service logs lh-pq-devnet cl-1-lighthouse-geth -f
BN=$(kurtosis port print lh-pq-devnet cl-1-lighthouse-geth http)
kurtosis enclave rm -f lh-pq-devnet
```

Any `kurtosis` command, `kurtosis enclave ls` included, starts the Kurtosis engine and its
helper containers if they are not running. `kurtosis engine stop` stops the engine.

## 7. Is it healthy?

With `BN=http://127.0.0.1:15052` (compose; nodes 2 to 4 are on 25052, 35052, 45052) and
`EL=http://127.0.0.1:18545`. JSON field names are the ones of this tree and may change with the
spec update.

```sh
# Up, peered, on the right fork
curl -s $BN/eth/v1/node/syncing | jq .data             # is_syncing false, el_offline false, head_slot rising
curl -s $BN/eth/v1/node/peer_count | jq -r .data.connected                    # 3
curl -s $BN/eth/v1/config/spec | jq '.data | {PRESET_BASE, SLOT_DURATION_MS, HEZE_FORK_EPOCH, PQ_FORK_EPOCH, CORE_SIZE, ORBIT_SIZE}'
curl -s $BN/eth/v1/beacon/states/head/fork | jq .data  # current_version is PQ_FORK_VERSION

# Finality: an epoch is 48 s. At the start of epoch 4 (192 s after genesis) finalized.epoch is 2,
# which is what pq-sim's `verify_first_finalization` expects; after that it stays 2 behind the
# current epoch (both runs: justified 4 and finalized 3 at slot 42). Compare all four nodes.
for p in 15052 25052 35052 45052; do
  curl -s http://127.0.0.1:$p/eth/v1/beacon/states/head/finality_checkpoints \
    | jq -c '.data | {justified: .current_justified.epoch, finalized: .finalized.epoch}'
done

# Blocks: one per slot, version "pq", one attestation with the votes of the slot before
# (8 slots per epoch: an eighth of the attesting set). The body has no payload attestations.
curl -s $BN/eth/v2/beacon/blocks/head | jq '{version, slot: .data.message.slot,
  proposer: .data.message.proposer_index,
  attestations: (.data.message.body.attestations | length),
  votes: ([.data.message.body.attestations[] | (.signature | length)] | add),
  bid: .data.message.body.signed_execution_payload_bid.message | {parent_block_hash, block_hash}}'

# Attestation inclusion: validators with a target reward in a finished epoch. Expect the size
# of the attesting set (all validators, or CORE_SIZE + ORBIT_SIZE if that is lower). A 404
# means the node no longer has the state of the epoch: ask for a later one.
curl -s -X POST -H 'content-type: application/json' -d '[]' \
  $BN/eth/v1/beacon/rewards/attestations/2 \
  | jq '[.data.total_rewards[] | select((.target | tonumber) > 0)] | length'

# Payloads: a block builds on its parent's payload if its bid's parent_block_hash is the
# parent's bid block_hash. This is the check pq-sim makes.
for s in 20 21; do
  curl -s $BN/eth/v2/beacon/blocks/$s \
    | jq -c '.data.message.body.signed_execution_payload_bid.message | {parent_block_hash, block_hash}'
done

# Execution chain: the block number rises about once per slot, and all four agree on the hash.
for p in 18545 28545 38545 48545; do
  curl -s -X POST -H 'content-type: application/json' \
    --data '{"jsonrpc":"2.0","id":1,"method":"eth_getBlockByNumber","params":["latest",false]}' \
    http://127.0.0.1:$p | jq -r '.result | "\(.number) \(.hash)"'
done
```

In the logs: the validator client prints "Deriving INSECURE interop PQ keys" once at start,
and must finish before genesis; the beacon node must not log engine API errors after slot 1.
`pq-sim`'s thresholds are a fair bar: at most 2 missed slots and 2 missing payloads in 8 epochs,
at least 90 % of the attester votes included, finality on schedule.

## 8. What changes with the spec update (`pq-orbit`)

Compared at `pq-orbit` head `fc4c91ad` (2026-12-11) against `c3bc1480`, config and preset
files only:

- Config: `MAX_ACTIVE_VALIDATORS` and `RESERVE_REWARD_QUOTIENT` are gone; `CORE_SIZE: 6144` and
  `ORBIT_SIZE: 2048` are new; `ATTESTATION_SUBNET_COUNT_PQ: 1` and `SUBNETS_PER_NODE_PQ: 1` are
  new.
- Presets: new `ATTESTING_SET_EPOCHS: 3`, `ATTESTING_SET_LIMIT: 16384`,
  `MAX_ATTESTATIONS_PQ: 16`, `MAX_BUILDER_PREREGISTRATION_REQUESTS_PER_PAYLOAD: 4`;
  `VALIDATOR_PREREGISTRATIONS_LIMIT` is renamed `PREREGISTRATIONS_LIMIT`; mainnet `PTC_SIZE_PQ`
  goes from 128 to 32.

What that means here:

- Nothing in this directory names a byte size. The only spec-dependent names are
  `MAX_ACTIVE_VALIDATORS` (README and the `LH_PQ_CONFIG_OVERRIDES` comment); after the update
  the reserve is set with `CORE_SIZE` and `ORBIT_SIZE`.
- G2 should write `config.yaml` from the binary's `ChainSpec` and take overrides as
  `KEY=VALUE`, so the command does not change when keys are renamed.
- Option A is unaffected by new key sizes: the genesis and the signer use the same code.
  Options B and C depend on external artefacts (the `:pq` generator, `eth2-val-tools pq-keys`
  keystores, the `.bin`/`.vrf`/`.xmss` files) that follow the ethpandaops devnets, not
  `pq-orbit`.
- One subnet on `pq-orbit` makes `--subscribe-all-subnets` redundant, not wrong.

## 9. Sources

- Work log: `jj file show -r kplvwxzr PQ_TODO.md`.
- This tree: `beacon_node/genesis/src/{interop,pq}.rs`, `consensus/state_processing/src/genesis.rs`,
  `consensus/state_processing/src/upgrade/pq.rs`, `validator_client/src/{cli,config,lib}.rs`,
  `common/account_utils/src/pq_validator_definitions.rs`, `crypto/eth2_keystore/src/pq.rs`,
  `testing/simulator/src/{pq_sim,local_network,checks}.rs`, `beacon_node/src/config.rs`,
  `beacon_node/client/src/builder.rs`, `common/eth2_network_config/src/lib.rs`, `lcli/src/main.rs`,
  `Dockerfile`, `scripts/local_testnet/`.
- Old branch: `jj file show -r 343c977b` on `scripts/local_testnet/pq-devnet-2/{smoke.yaml,start_smoke.sh}`,
  `scripts/local_testnet/pq-genesis/{README.md,lighthouse-pq-bn}`, `pq-handover/kurtosis-geometry/*`,
  `Dockerfile`, `beacon_node/genesis/src/pq.rs`.
- Pre-Kurtosis scripts: `jj file list -r 5fc01454dc6c-` under `lcli/src/` and `scripts/local_testnet/`.
- Upstream, read on 2026-12-11 with `gh api`: `ethpandaops/pq-devnets@d7d7e3dea8`,
  `ethpandaops/ethereum-package@a2ad4ea055` (branch `pq`),
  `ethpandaops/ethereum-genesis-generator@7883808d3a` (branch `pq`),
  `ethereum/consensus-specs` at `pq-orbit` (`fc4c91ad`) and `c3bc1480`.
- Local machine: `kurtosis` CLI 1.23.0, docker compose 5.8.1, images `ethereum/client-go:stable`,
  `ethpandaops/ethereum-genesis-generator:pq`, `ghcr.io/ethpandaops/eth2-val-tools:master`,
  `ethpandaops/geth:master` present.
