# Izar mixed-client checks

Use consensus-specs v1.7.3 and leanVM 0.25.0. Regenerate genesis with the seven-list execution request root. A v1.7.2 genesis commits to nine lists and is incompatible.

Use an isolated Kurtosis enclave with matching Izar-at-genesis consensus configuration, Bogotá-capable execution clients, and a separate keystore assignment for each validator client. The harness consumes a running network. Record the CL and EL commits, image digests, genesis validators root, complete config, assigned indices and network caps with the results. Use the orb-devnet-1 genesis allocation including the inactive registration contracts. A pre-Izar package with PQ_FORK_VERSION is incompatible.

## Lighthouse validator client

Mount the local genesis.ssz, config.yaml and deposit_contract_block.txt in the testnet directory. Keep the eth2-val-tools leanVM 0.25 validator package separate. Give each VC only its own keys and secrets subdirectories, plus the shared public .bin, .vrf, .xmss and .json files. Preserve account offsets in sparse files. The keystore directory must allow lock files. Set the suggested fee recipient. For fresh, unused synthetic keys only, initialize the database and reserve leaf zero for registration.

```sh
lighthouse --testnet-dir "$TESTNET" vc --datadir "$DATA" --beacon-nodes "$BN_URL" \
  --izar-key-package "$MANIFEST_JSON" --suggested-fee-recipient "$RECIPIENT" \
  --init-slashing-protection --xmss-leaf-counter-start 1
```

On restart omit the last two flags and reuse the same database. Never start from a stale copy or share an XMSS signer across clients. EIP-3076 exports do not contain the leaf history. The beacon node's in-memory XMSS proposer slashing pool only collects evidence for inclusion and cannot protect validator signing. Lighthouse currently selects local payloads only. It validates and relays signed preferences and bids.

## Acceptance run

The following example assumes indices 0–15 belong to Lighthouse and 16–31 to Teku. Use the actual disjoint assignments. The defaults are cl-1-lighthouse-geth, cl-2-teku-geth, cl-3-lighthouse-geth and REST port ID http. All are configurable. The two optional lifecycle flags stop and start the named Lighthouse beacon node and start a separately provisioned, stopped Lighthouse node configured for checkpoint sync with an empty database. Do not point these flags at a shared network.

```sh
python3 scripts/tests/izar/izar_interop.py "$ENCLAVE" --genesis-root "$GENESIS_VALIDATORS_ROOT" \
  --lighthouse-validators 0-15 --teku-validators 16-31 \
  --el el-1-geth-lighthouse --el el-2-geth-teku --rpc-port rpc \
  --restart --start-checkpoint
```

Run at least one node with historical states available, for example Teku with `--data-storage-mode=ARCHIVE`. If a node returns 404 for a historical committee lookup, the observer tries the other nodes at the same finalized checkpoint.

The harness compares equal-epoch finalized roots, checks canonical block roots on all nodes and resolves included XMSS voters through the committee API. It requires both assignments to propose and attest in a finalized range, then requires new observations after each lifecycle operation. Record checkpoint sync startup logs independently to establish that the provisioned service used the intended anchor. A matching final head alone cannot establish its bootstrap method.

For the long run use a 256-epoch committee period, independently schedule authorized full exits (zero-amount withdrawal requests), partial withdrawals (positive amounts) and consolidations from eligible genesis validators after 256 epochs, and add `--delayed-operations --timeout 129600`. The observer checks inclusion on the common finalized chain and never submits transactions. Verify their state effects separately. The fast minimal preset with a shorter committee period is unsuitable for this phase.

Run `python3 -B scripts/tests/izar/test_izar_interop.py` for offline checks. To exercise pre-aged transitions run `cargo test -p state_processing --lib per_block_processing::izar::tests`. Two additional ignored Rust tests use IZAR_TESTNET_DIR and, for signing, IZAR_KEY_PACKAGE. Use throwaway fixture keys that will never sign on a live network.

```sh
cargo test -p beacon_chain --features spec-minimal --lib external_izar_genesis -- --ignored --nocapture
cargo test -p lighthouse_validator_store --features types/spec-minimal --lib external_izar_signing_restart -- --ignored
```
