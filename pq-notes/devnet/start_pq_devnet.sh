#!/usr/bin/env bash

# Start the 4-node Lighthouse Pq devnet described in README.md.
#
#   start_pq_devnet.sh image      build the Lighthouse image from the binaries built on this host
#   start_pq_devnet.sh compose    docker compose, interop genesis built by Lighthouse (option A)
#   start_pq_devnet.sh late       start node 5, which has no validators, on the running network
#   start_pq_devnet.sh watch      print a line about the health of the network after each epoch
#   start_pq_devnet.sh stop       stop the compose network (keeps the data directory)
#   start_pq_devnet.sh kurtosis   ethereum-package@pq with network_params_pq.yaml (UNTESTED)
#
# The image needs `lighthouse`, built with the `spec-minimal` feature, and `lcli`. `image`
# packages the two from `target/release` (see Dockerfile.host-binaries):
#   cargo build --release --features spec-minimal -p lighthouse --bin lighthouse
#   cargo build --release -p lcli
#
# The data directory is `target/pq-devnet/data` unless DEVNET_DIR names another. The containers
# run as the user that starts the network, so its files belong to that user.

set -Eeuo pipefail

SCRIPT_DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" && pwd )"
REPO_DIR="$( cd "$SCRIPT_DIR/../.." && pwd )"
MODE=${1:-}
DEVNET_DIR=${DEVNET_DIR:-$REPO_DIR/target/pq-devnet/data}

LH_IMAGE=${LH_IMAGE:-lighthouse:pq-local-minimal}
GETH_IMAGE=${GETH_IMAGE:-ethereum/client-go:stable}

die() { echo "error: $*" >&2; exit 1; }

require_tools() {
    for tool in "$@"; do
        command -v "$tool" &> /dev/null || die "$tool command not found"
    done
}

require_image() {
    docker image inspect "$1" &> /dev/null || die "image $1 not found. $2"
}

# ---------------------------------------------------------------------------------------------
# Image
# ---------------------------------------------------------------------------------------------

build_image() {
    local release_dir=${RELEASE_DIR:-$REPO_DIR/target/release}
    local context
    require_tools docker
    for binary in lighthouse lcli; do
        [ -x "$release_dir/$binary" ] || die "$release_dir/$binary not found, build it first"
    done
    # Other builds of the same path replace the binary, e.g. the release tests of `lighthouse`.
    "$release_dir/lighthouse" --version | grep -q 'minimal (true)' \
        || die "$release_dir/lighthouse is built without the spec-minimal feature"
    context=$(mktemp -d)
    cp "$release_dir/lighthouse" "$release_dir/lcli" "$context/"
    docker build -t "$LH_IMAGE" -f "$SCRIPT_DIR/Dockerfile.host-binaries" "$context"
    rm -rf "$context"
    docker run --rm "$LH_IMAGE" lighthouse --version
}

# ---------------------------------------------------------------------------------------------
# Kurtosis
# ---------------------------------------------------------------------------------------------

start_kurtosis() {
    local enclave=${ENCLAVE_NAME:-lh-pq-devnet}
    local params=${NETWORK_PARAMS_FILE:-$SCRIPT_DIR/network_params_pq.yaml}
    # Branch `pq` of the upstream package. The local checkout in ~/CLionProjects/ethereum-package
    # is a Fulu-era fork and rejects gloas_fork_epoch / pq_fork_epoch.
    local package=${ETHEREUM_PACKAGE:-github.com/ethpandaops/ethereum-package@a2ad4ea0558ef2b8912333d8f09b3579c264c205}
    local genesis_image=${GENESIS_IMAGE:-lighthouse-pq-genesis:local}

    require_tools docker kurtosis
    require_image "$LH_IMAGE" "Build it with: docker build --build-arg FEATURES=spec-minimal -t $LH_IMAGE ."
    require_image "$genesis_image" "It is the genesis shim of gap K1 (README.md section 5); it does not exist yet."

    # Note: any kurtosis command starts the Kurtosis engine containers if they are not running.
    kurtosis run --enclave "$enclave" --image-download missing "$package" --args-file "$params"

    echo "Started. Inspect with: kurtosis enclave inspect $enclave"
    echo "Stop with: kurtosis enclave rm -f $enclave"
}

# ---------------------------------------------------------------------------------------------
# docker compose
# ---------------------------------------------------------------------------------------------

dc() {
    docker compose --env-file "$DEVNET_DIR/.env" -f "$SCRIPT_DIR/docker-compose.yaml" "$@"
}

# rpc <host port> <method> <params as JSON>
rpc() {
    curl -sf -X POST -H 'content-type: application/json' \
        --data "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$2\",\"params\":$3}" \
        "http://127.0.0.1:$1"
}

# wait_for <description> <command...>: retry once a second for two minutes.
wait_for() {
    local what=$1
    shift
    for _ in $(seq 1 120); do
        if "$@" &> /dev/null; then
            return 0
        fi
        sleep 1
    done
    die "timed out waiting for $what"
}

start_compose() {
    local devnet_dir=$DEVNET_DIR
    local user
    user="$(id -u):$(id -g)"
    local generator_image=${GENESIS_GENERATOR_IMAGE:-ethpandaops/ethereum-genesis-generator:pq}
    local chain_id=${CHAIN_ID:-3151977}
    local net_prefix=${NET_PREFIX:-10.77.0}
    local validators_per_node=${VALIDATORS_PER_NODE:-64}
    local vrf_tree_depth=${VRF_TREE_DEPTH:-14}
    # Must cover everything below up to the last `dc up`, plus each validator client expanding
    # its keys (about 1.1 CPU seconds per validator for the XMSS key and the VRF tree).
    local genesis_delay=${GENESIS_DELAY:-180}
    # Values of config.yaml, e.g. LH_PQ_CONFIG_OVERRIDES="CORE_SIZE=192 ORBIT_SIZE=32".
    local config_overrides=()
    for config_override in ${LH_PQ_CONFIG_OVERRIDES:-}; do
        config_overrides+=(--config-override "$config_override")
    done
    local far_future=18446744073709551615

    require_tools docker curl jq openssl
    require_image "$LH_IMAGE" "Build it with: $0 image"
    require_image "$GETH_IMAGE" "Pull it with: docker pull $GETH_IMAGE"
    require_image "$generator_image" "Pull it with: docker pull $generator_image"

    # The two pieces of Lighthouse work this mode needs. Fail before anything is started.
    docker run --rm "$LH_IMAGE" lcli pq-testnet --help &> /dev/null \
        || die "the image has no 'lcli pq-testnet' (gaps G2 and G5 in README.md)"
    docker run --rm "$LH_IMAGE" lighthouse validator_client --help 2> /dev/null \
        | grep -q -- '--insecure-interop-pq-signers' \
        || die "the validator client has no --insecure-interop-pq-signers flag (gap G1 in README.md)"

    if [ -e "$devnet_dir" ]; then
        die "$devnet_dir exists. Stop the network and remove it first."
    fi
    mkdir -p "$devnet_dir"/{testnet,jwt,generator}
    for node in 1 2 3 4 5; do
        mkdir -p "$devnet_dir/node_$node"/{geth,beacon}
    done
    openssl rand -hex 32 | tr -d '\n' > "$devnet_dir/jwt/jwtsecret"

    cat > "$devnet_dir/.env" <<EOF
DEVNET_DIR=$devnet_dir
DEVNET_USER=$user
LH_IMAGE=$LH_IMAGE
GETH_IMAGE=$GETH_IMAGE
CHAIN_ID=$chain_id
NET_PREFIX=$net_prefix
VRF_TREE_DEPTH=$vrf_tree_depth
EOF

    local genesis_time=$(( $(date +%s) + genesis_delay ))
    echo "Genesis time: $genesis_time ($(date -d "@$genesis_time"))"

    # 1. Execution genesis with every fork up to Amsterdam (Gloas) at genesis, from the
    #    ethpandaops generator in `el` mode. Heze stays unscheduled (no `bogotaTime`). The blob
    #    parameter forks are switched off so that the blob limits are the ones of the minimal
    #    beacon config; the request contracts are inert stubs as on pq-devnet-2.
    docker run --rm \
        -e PRESET_BASE=minimal \
        -e CHAIN_ID="$chain_id" \
        -e GENESIS_TIMESTAMP="$genesis_time" \
        -e GENESIS_DELAY=0 \
        -e SLOT_DURATION_MS=6000 \
        -e FULU_FORK_EPOCH=0 \
        -e GLOAS_FORK_EPOCH=0 \
        -e HEZE_FORK_EPOCH="$far_future" \
        -e BPO_1_EPOCH="$far_future" \
        -e BPO_2_EPOCH="$far_future" \
        -e DEPLOY_EIP7002_CONTRACTS=stub \
        -e DEPLOY_EIP7251_CONTRACTS=stub \
        -e DEPLOY_EIP8282_CONTRACTS=stub \
        -v "$devnet_dir/generator:/data" \
        "$generator_image" el
    # The generator writes as root.
    docker run --rm --entrypoint chown -v "$devnet_dir/generator:/data" "$generator_image" \
        -R "$user" /data
    cp "$devnet_dir/generator/metadata/genesis.json" "$devnet_dir/testnet/genesis.json"

    # 2. The beacon genesis state commits to the execution genesis block, so ask geth for it.
    dc up -d geth-1 geth-2 geth-3 geth-4
    wait_for "the JSON-RPC of geth-1" rpc 18545 eth_blockNumber '[]'
    rpc 18545 eth_getBlockByNumber '["0x0",false]' | jq -e '.result' \
        > "$devnet_dir/testnet/el_genesis_block.json"

    # 3. Beacon genesis, config.yaml and the validator directories.
    docker run --rm --user "$user" -v "$devnet_dir:/devnet" "$LH_IMAGE" \
        lcli --spec minimal pq-testnet \
        --output-dir /devnet/testnet --force \
        --validators-dir /devnet \
        --node-count 4 \
        --validators-per-node "$validators_per_node" \
        --genesis-time "$genesis_time" \
        --execution-genesis-block /devnet/testnet/el_genesis_block.json \
        --deposit-chain-id "$chain_id" \
        --vrf-tree-depth "$vrf_tree_depth" \
        "${config_overrides[@]}"

    # 4. Node 1 first: its ENR is the boot node of the others, read from the testnet directory.
    dc up -d bn-1
    wait_for "the HTTP API of bn-1" curl -sf http://127.0.0.1:15052/eth/v1/node/identity
    local enr
    enr=$(curl -sf http://127.0.0.1:15052/eth/v1/node/identity | jq -er '.data.enr')
    printf -- '- "%s"\n' "$enr" > "$devnet_dir/testnet/bootstrap_nodes.yaml"
    dc up -d

    # 5. The geth nodes run with --nodiscover: connect 2..4 to 1.
    local enode
    enode=$(rpc 18545 admin_nodeInfo '[]' | jq -er '.result.enode')
    for port in 28545 38545 48545; do
        wait_for "the JSON-RPC on port $port" rpc "$port" eth_blockNumber '[]'
        rpc "$port" admin_addPeer "[\"$enode\"]" > /dev/null
    done

    local now
    now=$(date +%s)
    if [ "$now" -ge "$genesis_time" ]; then
        echo "WARNING: genesis time passed $(( now - genesis_time )) s ago. Raise GENESIS_DELAY and start again."
    else
        echo "Started. Genesis in $(( genesis_time - now )) s."
    fi
    echo "Beacon APIs: http://127.0.0.1:{15052,25052,35052,45052}"
    echo "Logs:        docker compose --env-file $devnet_dir/.env -f $SCRIPT_DIR/docker-compose.yaml logs -f bn-1 vc-1"
    echo "Stop:        $0 stop"
}

# Node 5 syncs the beacon chain from genesis, and its geth executes the payloads it is given.
start_late_node() {
    require_tools docker curl jq
    dc --profile late up -d geth-5 bn-5
    local enode
    enode=$(rpc 18545 admin_nodeInfo '[]' | jq -er '.result.enode')
    wait_for "the JSON-RPC on port 58545" rpc 58545 eth_blockNumber '[]'
    rpc 58545 admin_addPeer "[\"$enode\"]" > /dev/null
    echo "Started node 5. Beacon API: http://127.0.0.1:55052"
}

# One line after each epoch: the head slot, the finalized epoch and the peers of each node
# (`-` for a node that does not answer), and of the epoch that ended, as the first node that
# answers has it: its blocks, the votes in them, and the blocks that do not build on the
# payload of the block before.
watch_network() {
    require_tools curl jq
    local ports=(15052 25052 35052 45052 55052)
    local slots_per_epoch last_epoch=-1
    get() { curl -sf -m 5 "http://127.0.0.1:$1$2"; }
    slots_per_epoch=$(get 15052 /eth/v1/config/spec | jq -er '.data.SLOTS_PER_EPOCH') \
        || die "the beacon API of node 1 does not answer"
    while true; do
        local source="" head="" port
        for port in "${ports[@]}"; do
            if head=$(get "$port" /eth/v1/node/syncing | jq -er '.data.head_slot'); then
                source=$port
                break
            fi
        done
        if [ -z "$source" ]; then
            echo "$(date +%T) no node answers"
            sleep 10
            continue
        fi
        local epoch=$(( head / slots_per_epoch ))
        if [ "$epoch" -le "$last_epoch" ] || [ "$epoch" -eq 0 ]; then
            sleep 3
            continue
        fi
        last_epoch=$epoch

        local nodes=""
        for port in "${ports[@]}"; do
            local slot finalized peers
            slot=$(get "$port" /eth/v1/node/syncing | jq -er '.data.head_slot') || slot="-"
            finalized=$(get "$port" /eth/v1/beacon/states/head/finality_checkpoints \
                | jq -er '.data.finalized.epoch') || finalized="-"
            peers=$(get "$port" /eth/v1/node/peer_count | jq -er '.data.connected') || peers="-"
            nodes+=" $slot/$finalized/$peers"
        done

        local ended=$(( epoch - 1 ))
        local blocks=0 votes=0 not_built_on=0 previous_hash="" slot block
        for slot in $(seq $(( ended * slots_per_epoch )) $(( epoch * slots_per_epoch - 1 ))); do
            block=$(get "$source" "/eth/v2/beacon/blocks/$slot") || continue
            blocks=$(( blocks + 1 ))
            votes=$(( votes + $(jq '[.data.message.body.attestations[] | (.signature | length)] | add // 0' <<< "$block") ))
            local parent_hash
            parent_hash=$(jq -r '.data.message.body.signed_execution_payload_bid.message.parent_block_hash' <<< "$block")
            # The bid of the genesis block has no block hash to build on.
            if [ -n "$previous_hash" ] && [ "$slot" -gt 1 ] && [ "$parent_hash" != "$previous_hash" ]; then
                not_built_on=$(( not_built_on + 1 ))
            fi
            previous_hash=$(jq -r '.data.message.body.signed_execution_payload_bid.message.block_hash' <<< "$block")
        done
        echo "$(date +%T) epoch $ended: blocks $blocks/$slots_per_epoch votes $votes not_built_on $not_built_on | head/finalized/peers:$nodes"
    done
}

stop_compose() {
    require_tools docker
    dc --profile late down
    echo "Stopped. The data directory $DEVNET_DIR is kept."
}

case "$MODE" in
    image) build_image ;;
    compose) start_compose ;;
    late) start_late_node ;;
    watch) watch_network ;;
    kurtosis) start_kurtosis ;;
    stop) stop_compose ;;
    *)
        echo "usage: $0 image|compose|late|watch|stop|kurtosis"
        exit 1
        ;;
esac
