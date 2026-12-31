# Lighthouse on orb-devnet-2

This branch targets the [ethPandaOps launch specification](https://notes.ethereum.org/@ethpandaops/orb-devnet-2) and [consensus-specs commit 3da78e0f](https://github.com/ethereum/consensus-specs/commit/3da78e0f1886539ed991758d1f278d6370a19f4d). The Lighthouse allocation is 50 of 200 nodes, all paired with Geth. The two-second publication delay applies to ten designated Lodestar nodes.

## Network and genesis

Use the coordinator's network directory and genesis. To prepare a config for genesis generation, merge [consensus-overrides.yaml](consensus-overrides.yaml) into the coordinator's base config with the overlay taking precedence. This preserves deployment-specific fork versions, chain identity and genesis time. A generated genesis and its clients must use the same resulting config.

```sh
yq eval-all 'select(fileIndex == 0) * select(fileIndex == 1)' \
  coordinator-base.yaml scripts/local_testnet/orb-devnet-2/consensus-overrides.yaml > config.yaml
```

The mainnet preset on this branch supports an attesting set of 32,768 validators and 1,600 ordinary signatures per block. Populate genesis with all 45,216 validators and the initial attesting sets. The core starts at 4,096, holds for two epochs, then grows by 1,024 at each step. The orbit redraws 1,024 validators each epoch. Check 160 scheduled votes per slot in epochs 0–1, 256 in epochs 6–7, 640 in epochs 30–31, and 160 again at epoch 32. The attestation deadline is three seconds after slot start.

## Assigned validator keys

Use the coordinator's generation-0 [ERC-8517 keys](https://github.com/ethereum/ERCs/blob/7bfb439981cf7b719c8879552f9e0ccd34a02e9c/ERCS/erc-8517.md) and [ERC-8519 version-5 keystores](https://github.com/ethereum/ERCs/blob/6604c3ba0df34ad6c5be614cdf0027e63d8e1fed/ERCS/erc-8519.md). The reference tool is [eth-xmss-vrf v0.7.0](https://github.com/ethereum/eth-xmss-vrf/tree/9fecc3ce987f890132b48a9708e29dfa5fb3d0dd). Lighthouse accepts XMSS cache levels 10, 13 and 16. The VRF cache level is the ceiling of half the key's VRF log lifetime.

Before starting the VC, run the check below against its enabled local XMSS definitions. It uses the production loader to open each keystore and its adjacent caches, and checks the authenticated XMSS public key and VRF root against genesis. The command needs the same password-file access as the VC and obtains each keystore lock in turn. An absent cache is built from the seed by the normal loader.

```sh
lcli --testnet-dir "$NETWORK_DIR" verify-izar-keys \
  --genesis "$NETWORK_DIR/genesis.ssz" \
  --definitions "$VALIDATORS_DIR/validator_definitions.yml" \
  --allow-devnet-pruning
```

## Launch flags

Give both processes the collector settings and a shared, unique-per-node `eth.node.id` in `OTEL_RESOURCE_ATTRIBUTES`. Give the BN its Geth execution endpoint, JWT and coordinator-provided network directory. Add these flags to the regular node commands.

| Process | Additional flags |
| --- | --- |
| Lighthouse BN | `--testnet-dir "$NETWORK_DIR" --slasher --telemetry-events=cl,orbit,cl-attestation,cl-ptc,bandwidth` |
| Lighthouse VC | `--testnet-dir "$NETWORK_DIR" --allow-devnet-pruning --telemetry-events=orbit` |

Use the coordinator's common within-epoch sampling lists for `--telemetry-attestation-slots` and `--telemetry-ptc-slots`. In their absence the BN samples every slot. The BN reports block and envelope lifecycle, vote samples, packing, verification and bandwidth. The VC reports local proposer duty scheduling and completion. [Pinned telemetry contract](https://github.com/ethDreamer/pq-measurement-spec/tree/fbd01887e8869c4a4c8415082b25b15324648a5e)
