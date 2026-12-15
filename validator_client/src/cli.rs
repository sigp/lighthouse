use beacon_node_fallback::ApiTopic;
use clap::builder::ArgPredicate;
pub use clap::{FromArgMatches, Parser};
use clap_utils::FLAG_HEADER;
use clap_utils::get_color_style;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use types::Address;

#[derive(Parser, Clone, Deserialize, Serialize, Debug)]
#[clap(
    name = "validator_client",
    visible_aliases = &["v", "vc", "validator"],
    about = "When connected to a beacon node, performs the duties of a staked \
                validator (e.g., proposing blocks and attestations).",
    styles = get_color_style(),
    next_line_help = true,
    term_width = 80,
    disable_help_flag = true,
    disable_help_subcommand = true,
    display_order = 0,
)]
pub struct ValidatorClient {
    #[clap(
        long,
        value_name = "NETWORK_ADDRESSES",
        value_delimiter = ',',
        help = "Comma-separated addresses to one or more beacon node HTTP APIs. \
                Default is http://localhost:5052.",
        display_order = 0
    )]
    pub beacon_nodes: Option<Vec<String>>,

    #[clap(
        long,
        value_name = "NETWORK_ADDRESSES",
        value_delimiter = ',',
        help = "Comma-separated addresses to one or more beacon node HTTP APIs. \
                These specify nodes that are used to send beacon block proposals. \
                A failure will revert back to the standard beacon nodes specified in --beacon-nodes.",
        display_order = 0
    )]
    pub proposer_nodes: Option<Vec<String>>,

    #[clap(
        long,
        value_name = "FAMILY",
        value_parser = ["orbit"],
        help = "Enable Orbit proposer-duty measurement events. Set eth.node.id in OTEL_RESOURCE_ATTRIBUTES and configure export with OTEL_EXPORTER_OTLP_*.",
        display_order = 0
    )]
    pub telemetry_events: Option<String>,

    #[clap(
        long,
        value_name = "API_TOPICS",
        value_delimiter = ',',
        help = "Comma-separated list of beacon API topics to broadcast to all beacon nodes. \
                Default (when flag is omitted) is to broadcast subscriptions only.",
        display_order = 0
    )]
    pub broadcast: Option<Vec<ApiTopic>>,

    #[clap(
        long,
        alias = "validator-dir",
        value_name = "VALIDATORS_DIR",
        conflicts_with = "datadir",
        help = "The directory which contains the validator keystores, deposit data for \
                each validator along with the common slashing protection database \
                and the validator_definitions.yml",
        display_order = 0
    )]
    pub validators_dir: Option<PathBuf>,

    #[clap(
        long,
        value_name = "SECRETS_DIRECTORY",
        help = "The directory which contains the password to unlock the validator \
                voting keypairs. Each password should be contained in a file where the \
                name is the 0x-prefixed hex representation of the validators voting public \
                key. Defaults to ~/.lighthouse/{network}/secrets.",
        display_order = 0
    )]
    pub secrets_dir: Option<PathBuf>,

    #[clap(
        long,
        help = "If present, do not require the slashing protection database to exist before \
                running. You SHOULD NOT use this flag unless you're certain that a new \
                slashing protection database is required. Usually, your database \
                will have been initialized when you imported your validator keys. If you \
                misplace your database and then run with this flag you risk being slashed.",
        display_order = 0,
        help_heading = FLAG_HEADER
    )]
    pub init_slashing_protection: bool,

    #[clap(
        long,
        help = "If present, do not attempt to discover new validators in the validators-dir. Validators \
                will need to be manually added to the validator_definitions.yml file.",
        display_order = 0,
        help_heading = FLAG_HEADER
    )]
    pub disable_auto_discover: bool,

    #[clap(
        long,
        help = "Disable the performance of attestation duties (and sync committee duties). This \
                flag should only be used in emergencies to prioritise block proposal duties.",
        display_order = 0,
        help_heading = FLAG_HEADER
    )]
    pub disable_attesting: bool,

    #[clap(
        long,
        help = "Fetch proposer duties using the v1 beacon node endpoint instead of v2. The v1 \
                endpoint reports an incorrect dependent root which causes spurious proposer duty \
                re-org warnings. Only enable this flag if your beacon node does not serve the v2 \
                proposer duties endpoint.",
        display_order = 0,
        help_heading = FLAG_HEADER
    )]
    pub disable_proposer_duties_v2: bool,

    #[clap(
        long,
        help = "If present, the validator client will use longer timeouts for requests \
                made to the beacon node. This flag is generally not recommended, \
                longer timeouts can cause missed duties when fallbacks are used.",
        display_order = 0,
        help_heading = FLAG_HEADER
    )]
    pub use_long_timeouts: bool,

    #[clap(
        long,
        requires = "use_long_timeouts",
        default_value_t = 1,
        help = "If present, the validator client will use a multiplier for the timeout \
                when making requests to the beacon node. This only takes effect when \
                the `--use-long-timeouts` flag is present. The timeouts will be the slot \
                duration multiplied by this value. This flag is generally not recommended, \
                longer timeouts can cause missed duties when fallbacks are used.",
        display_order = 0,
        help_heading = FLAG_HEADER,
    )]
    pub long_timeouts_multiplier: u32,

    #[clap(
        long,
        value_name = "CERTIFICATE-FILES",
        value_delimiter = ',',
        help = "Comma-separated paths to custom TLS certificates to use when connecting \
                to a beacon node (and/or proposer node). These certificates must be in PEM format and are used \
                in addition to the OS trust store. Commas must only be used as a \
                delimiter, and must not be part of the certificate path.",
        display_order = 0
    )]
    pub beacon_nodes_tls_certs: Option<Vec<String>>,

    // This overwrites the graffiti configured in the beacon node.
    #[clap(
        long,
        value_name = "GRAFFITI",
        help = "Specify your custom graffiti to be included in blocks.",
        display_order = 0
    )]
    pub graffiti: Option<String>,

    #[clap(
        long,
        num_args = 0..=1,
        help = "Client version info will be appended to user custom graffiti, with a space in between. \
        This should only be set to false when using a Lighthouse beacon node.",
        display_order = 0,
        default_value = "true",
        help_heading = FLAG_HEADER
    )]
    pub graffiti_append: Option<bool>,

    #[clap(
        long,
        value_name = "GRAFFITI-FILE",
        conflicts_with = "graffiti",
        help = "Specify a graffiti file to load validator graffitis from.",
        display_order = 0
    )]
    pub graffiti_file: Option<PathBuf>,

    #[clap(
        long,
        value_name = "FEE-RECIPIENT",
        help = "Once the merge has happened, this address will receive transaction fees \
                from blocks proposed by this validator client. If a fee recipient is \
                configured in the validator definitions it takes priority over this value.",
        display_order = 0
    )]
    pub suggested_fee_recipient: Option<Address>,

    #[clap(
        long,
        help = "Enables functionality required for running the validator in a distributed validator cluster.",
        display_order = 0,
        help_heading = FLAG_HEADER
    )]
    pub distributed: bool,

    #[clap(
        long,
        help = "Request the execution payload with each Gloas block and publish the self-built \
                payload envelope from that response, so it can be published via any beacon node \
                rather than only the one that built the block.",
        display_order = 0,
        help_heading = FLAG_HEADER
    )]
    pub stateless_block_production: bool,

    /* REST API related arguments */
    #[clap(
        long,
        help = "Enable the RESTful HTTP API server. Disabled by default.",
        display_order = 0,
        help_heading = FLAG_HEADER
    )]
    pub http: bool,

    /*
     * Note: The HTTP server is **not** encrypted (i.e., not HTTPS) and therefore it is
     * unsafe to publish on a public network.
     *
     * If the `--http-address` flag is used, the `--unencrypted-http-transport` flag
     * must also be used in order to make it clear to the user that this is unsafe.
     */
    #[clap(
        long,
        value_name = "ADDRESS",
        requires = "unencrypted_http_transport",
        help = "Set the address for the HTTP address. The HTTP server is not encrypted \
                and therefore it is unsafe to publish on a public network. When this \
                flag is used, it additionally requires the explicit use of the \
                `--unencrypted-http-transport` flag to ensure the user is aware of the \
                risks involved. For access via the Internet, users should apply \
                transport-layer security like a HTTPS reverse-proxy or SSH tunnelling.",
        display_order = 0
    )]
    pub http_address: Option<String>,

    #[clap(
        long,
        requires = "http_address",
        help = "This is a safety flag to ensure that the user is aware that the http \
                transport is unencrypted and using a custom HTTP address is unsafe.",
        display_order = 0,
        help_heading = FLAG_HEADER
    )]
    pub unencrypted_http_transport: bool,

    #[clap(
        long,
        requires = "http",
        value_name = "PORT",
        default_value_t = 5062,
        help = "Set the listen TCP port for the RESTful HTTP API server.",
        display_order = 0
    )]
    pub http_port: u16,

    #[clap(
        long,
        value_name = "ORIGIN",
        help = "Set the value of the Access-Control-Allow-Origin response HTTP header. \
                    Use * to allow any origin (not recommended in production). \
                    If no value is supplied, the CORS allowed origin is set to the listen \
                    address of this server (e.g., http://localhost:5062).",
        display_order = 0
    )]
    pub http_allow_origin: Option<String>,

    #[clap(
        long,
        requires = "http",
        help = "If present, allow access to the DELETE /lighthouse/keystores HTTP \
                API method, which allows exporting keystores and passwords to HTTP API \
                consumers who have access to the API token. This method is useful for \
                exporting validators, however it should be used with caution since it \
                exposes private key data to authorized users.",
        display_order = 0,
        help_heading = FLAG_HEADER
    )]
    pub http_allow_keystore_export: bool,

    #[clap(
        long,
        requires = "http",
        help = "If present, any validators created via the HTTP will have keystore \
                passwords stored in the secrets-dir rather than the validator \
                definitions file.",
        display_order = 0,
        help_heading = FLAG_HEADER
    )]
    pub http_store_passwords_in_secrets_dir: bool,

    #[clap(
        long,
        requires = "http",
        help = "Path to file containing the HTTP API token for validator client authentication. \
                If not specified, defaults to {validators-dir}/api-token.txt.",
        display_order = 0
    )]
    pub http_token_path: Option<String>,

    /* Prometheus metrics HTTP server related arguments */
    #[clap(
        long,
        help = "Enable the Prometheus metrics HTTP server. Disabled by default.",
        display_order = 0,
        help_heading = FLAG_HEADER
    )]
    pub metrics: bool,

    #[clap(
        long,
        value_name = "ADDRESS",
        requires = "metrics",
        default_value_if("metrics", ArgPredicate::IsPresent, "127.0.0.1"),
        help = "Set the listen address for the Prometheus metrics HTTP server. [default: 127.0.0.1]",
        display_order = 0
    )]
    pub metrics_address: Option<String>,

    #[clap(
        long,
        value_name = "PORT",
        requires = "metrics",
        default_value_t = 5064,
        help = "Set the listen TCP port for the Prometheus metrics HTTP server.",
        display_order = 0
    )]
    pub metrics_port: u16,

    #[clap(
        long,
        value_name = "ORIGIN",
        requires = "metrics",
        help = "Set the value of the Access-Control-Allow-Origin response HTTP header. \
                Use * to allow any origin (not recommended in production). \
                If no value is supplied, the CORS allowed origin is set to the listen \
                address of this server (e.g., http://localhost:5064).",
        display_order = 0
    )]
    pub metrics_allow_origin: Option<String>,

    #[clap(
        long,
        help = "Enable per validator metrics for > 64 validators. \
                Note: This flag is automatically enabled for <= 64 validators. \
                Enabling this metric for higher validator counts will lead to higher volume \
                of prometheus metrics being collected.",
        display_order = 0,
        help_heading = FLAG_HEADER
    )]
    pub enable_high_validator_count_metrics: bool,

    /* Explorer metrics */
    #[clap(
        long,
        value_name = "ADDRESS",
        help = "Enables the monitoring service for sending system metrics to a remote endpoint. \
                This can be used to monitor your setup on certain services (e.g. beaconcha.in). \
                This flag sets the endpoint where the validator client metrics will be sent. \
                Note: This will send information to a remote sever which may identify and associate your \
                validators, IP address and other personal information. Always use a HTTPS connection \
                and never provide an untrusted URL.",
        display_order = 0
    )]
    pub monitoring_endpoint: Option<String>,

    #[clap(
        long,
        value_name = "SECONDS",
        requires = "monitoring_endpoint",
        default_value_t = 60,
        help = "Defines how many seconds to wait between each message sent to \
                the monitoring-endpoint.",
        display_order = 0
    )]
    pub monitoring_endpoint_period: u64,

    #[clap(
        long,
        value_name = "BOOLEAN",
        help = "If this flag is set, Lighthouse will delay startup for three epochs and \
                monitor for messages on the network by any of the validators managed by this \
                client. This will result in three (possibly four) epochs worth of missed \
                attestations. If an attestation is detected during this period, it means it is \
                very likely that you are running a second validator client with the same keys. \
                This validator client will immediately shutdown if this is detected in order \
                to avoid potentially committing a slashable offense. Use this flag in order to \
                ENABLE this functionality, without this flag Lighthouse will begin attesting \
                immediately.",
        display_order = 0,
        help_heading = FLAG_HEADER
    )]
    pub enable_doppelganger_protection: bool,

    #[clap(
        long,
        alias = "private-tx-proposals",
        help = "If this flag is set, Lighthouse will query the Beacon Node for only block \
                headers during proposals and will sign over headers. Useful for outsourcing \
                execution payload construction during proposals.",
        display_order = 0,
        help_heading = FLAG_HEADER
    )]
    pub builder_proposals: bool,

    #[clap(
        long,
        value_name = "UNIX-TIMESTAMP",
        help = "This flag takes a unix timestamp value that will be used to override the \
                timestamp used in the builder api registration.",
        display_order = 0
    )]
    pub builder_registration_timestamp_override: Option<u64>,

    #[clap(
        long,
        value_name = "INTEGER",
        help = "The gas limit for all validators managed by this validator client. \
                pre-Gloas, it is sent to builders in the validator registration. \
                post-Gloas, it is the target_gas_limit in proposer preferences. \
                If this value is not set, the gas limit schedule from \
                the network config is used, falling back to a default of 60,000,000. Note this \
                will not necessarily be used if the gas limit set here moves too far from the \
                previous block's gas limit.",
        display_order = 0
    )]
    pub gas_limit: Option<u64>,

    #[clap(
        long,
        value_name = "BOOLEAN",
        help = "Disables the service that periodically attempts to measure latency to BNs.",
        display_order = 0,
        help_heading = FLAG_HEADER
    )]
    pub disable_latency_measurement_service: bool,

    #[clap(
        long,
        value_name = "INTEGER",
        default_value_t = 500,
        help = "Defines the number of validators per \
                validator/register_validator request sent to the BN. This value \
                can be reduced to avoid timeouts from builders.",
        display_order = 0
    )]
    pub validator_registration_batch_size: usize,

    #[clap(
        long,
        value_name = "UINT64",
        help = "Defines the boost factor, \
                a percentage multiplier to apply to the builder's payload value \
                when choosing between a builder payload header and payload from \
                the local execution node.",
        conflicts_with = "prefer_builder_proposals",
        display_order = 0
    )]
    pub builder_boost_factor: Option<u64>,

    #[clap(
        long,
        help = "If this flag is set, Lighthouse will always prefer blocks \
                constructed by builders, regardless of payload value.",
        display_order = 0,
        help_heading = FLAG_HEADER
    )]
    pub prefer_builder_proposals: bool,

    #[clap(
        long,
        help = "A comma-separated list of 3 values which sets the size of each sync distance range when \
                determining the health of each connected beacon node. \
                The first value determines the `Synced` range. \
                If a connected beacon node is synced to within this number of slots it is considered 'Synced'. \
                The second value determines the `Small` sync distance range. \
                This range starts immediately after the `Synced` range. \
                The third value determines the `Medium` sync distance range. \
                This range starts immediately after the `Small` range. \
                Any sync distance value beyond that is considered `Large`. \
                For example, a value of `8,8,48` would have ranges like the following: \
                `Synced`: 0..=8 \
                `Small`: 9..=16 \
                `Medium`: 17..=64 \
                `Large`: 65.. \
                These values are used to determine what ordering beacon node fallbacks are used in. \
                Generally, `Synced` nodes are preferred over `Small` and so on. \
                Nodes in the `Synced` range will tie-break based on their ordering in `--beacon-nodes`. \
                This ensures the primary beacon node is prioritised.",
        display_order = 0,
        value_delimiter = ',',
        default_value = "8,8,48",
        help_heading = FLAG_HEADER,
        value_name = "SYNC_TOLERANCES"
    )]
    pub beacon_nodes_sync_tolerances: Vec<u64>,

    #[clap(
        long,
        help = "Disable the beacon head monitor which triggers attestations and sync committee \
                messages when a configured beacon node sends a head event. Leaving it enabled is \
                recommended, but disabling it can lead to reduced bandwidth and more predictable \
                usage of the primary beacon node (rather than the fastest BN).",
        display_order = 0,
        help_heading = FLAG_HEADER
    )]
    pub disable_beacon_head_monitor: bool,

    #[clap(
        long,
        help = "Disable the payload available monitor. This monitor listens for notifications from \
                beacon nodes indicating when a new payload (execution block) is available and attempts \
                to attest as soon as a notification is received. This monitor is enabled by default. \
                Keeping it enabled can help your validator produce more timely attestations whenever \
                payloads become available, by leveraging the fastest of your configured beacon nodes.",
        display_order = 0,
        help_heading = FLAG_HEADER
    )]
    pub disable_payload_available_monitor: bool,

    #[clap(
        long,
        help = "Disable Lighthouse's slashing protection for all web3signer keys. This can \
                reduce the I/O burden on the VC but is only safe if slashing protection \
                is enabled on the remote signer and is implemented correctly. DO NOT ENABLE \
                THIS FLAG UNLESS YOU ARE CERTAIN THAT SLASHING PROTECTION IS ENABLED ON \
                THE REMOTE SIGNER. YOU WILL GET SLASHED IF YOU USE THIS FLAG WITHOUT \
                ENABLING WEB3SIGNER'S SLASHING PROTECTION.",
        display_order = 0,
        help_heading = FLAG_HEADER
    )]
    pub disable_slashing_protection_web3signer: bool,

    /*  Experimental/development options */
    #[clap(
        long,
        value_name = "MILLIS",
        default_value_t = 20000,
        help = "Keep-alive timeout for each web3signer connection. Set to '0' to never \
                timeout.",
        display_order = 0
    )]
    pub web3_signer_keep_alive_timeout: u64,

    #[clap(
        long,
        value_name = "COUNT",
        help = "Maximum number of idle connections to maintain per web3signer host. Default \
                is unlimited.",
        display_order = 0
    )]
    pub web3_signer_max_idle_connections: Option<usize>,

    #[clap(
        long,
        value_name = "LEAF",
        help = "Start the leaf counter of every XMSS key of this client at no less than LEAF. \
                An XMSS key must never sign two messages at one leaf, and the slashing \
                protection database is the only record of the leaves that a key has signed at. \
                A client that starts after the Pq fork has begun does not sign with a key that \
                its database has no record of, unless this flag states where the counter of \
                the key starts: LEAF must be above every leaf that the keys of this client \
                have signed at. Use 1 only for keys that have never signed. A counter that is \
                above LEAF is left as it is.",
        display_order = 0
    )]
    pub xmss_leaf_counter_start: Option<u32>,

    #[clap(long, requires_all = ["xmss_leaves", "vrf_slots"], conflicts_with = "disable_auto_discover",
        help = "Read ERC-8519 keystores from this directory. Accepts flat 0x<pubkey>.json files and the eth2-val-tools keys directory layout.")]
    pub pq_keystores_dir: Option<PathBuf>,

    #[clap(
        long,
        requires = "pq_keystores_dir",
        help = "Read ERC-8519 password files from this directory. Defaults to --secrets-dir."
    )]
    pub pq_secrets_dir: Option<PathBuf>,

    #[clap(
        long,
        value_name = "FIRST:LAST",
        requires = "vrf_slots",
        help = "Inclusive registered XMSS leaf range for ERC-8519 keystores, or full."
    )]
    pub xmss_leaves: Option<account_utils::pq_validator_definitions::XmssLeaves>,

    #[clap(
        long,
        value_name = "FIRST:LAST",
        requires = "xmss_leaves",
        help = "Inclusive registered VRF slot range for ERC-8519 keystores, or full."
    )]
    pub vrf_slots: Option<account_utils::pq_validator_definitions::XmssLeaves>,

    #[clap(
        long,
        requires = "xmss_leaves",
        help = "Load eth2-val-tools .xmss records by ERC-8517 account index. Requires the trusted PQ genesis state."
    )]
    pub xmss_cache_file: Option<PathBuf>,

    #[clap(
        long,
        requires = "vrf_slots",
        help = "Load eth2-val-tools .vrf records by ERC-8517 account index. Requires the trusted PQ genesis state."
    )]
    pub vrf_cache_file: Option<PathBuf>,

    #[clap(
        long,
        requires = "xmss_leaves",
        conflicts_with = "xmss_cache_file",
        help = "Fetch eth2-val-tools .xmss cache records with HTTP range requests."
    )]
    pub xmss_cache_url: Option<sensitive_url::SensitiveUrl>,

    #[clap(
        long,
        requires = "vrf_slots",
        conflicts_with = "vrf_cache_file",
        help = "Fetch eth2-val-tools .vrf cache records with HTTP range requests."
    )]
    pub vrf_state_url: Option<sensitive_url::SensitiveUrl>,

    #[clap(
        long,
        help = "INSECURE, for interop testing only. From the Pq fork on, every validator with \
                a local BLS keystore signs with the post-quantum keys of an interop validator, \
                which are derived from its BLS secret key. These are the keys that an interop \
                genesis state registers for the validator (see `lcli pq-testnet`).",
        display_order = 0,
        help_heading = FLAG_HEADER
    )]
    pub insecure_interop_pq_signers: bool,

    #[clap(
        long,
        value_name = "DEPTH",
        requires = "insecure_interop_pq_signers",
        help = "The depth of the populated part of the VRF trees of the interop post-quantum \
                keys: a validator can propose in the first 2^DEPTH slots. It must be the depth \
                that the genesis state was built with. [default: 14]",
        display_order = 0
    )]
    pub interop_pq_vrf_tree_depth: Option<usize>,
}
