#!/bin/bash

# SPDX-FileCopyrightText: © 2025 Phala Network <dstack@phala.network>
#
# SPDX-License-Identifier: Apache-2.0

set -e

DATA_DIR="/data"
GATEWAY_BASE_DIR="$DATA_DIR/gateway"
CONFIG_PATH="$GATEWAY_BASE_DIR/gateway.toml"
CERTS_DIR="$GATEWAY_BASE_DIR/certs"
WG_KEY_PATH="$GATEWAY_BASE_DIR/wg.key"
mkdir -p $GATEWAY_BASE_DIR/
mkdir -p $DATA_DIR/wireguard/

# Generate or load WireGuard keys
if [ -f "$WG_KEY_PATH" ]; then
    PRIVATE_KEY=$(cat "$WG_KEY_PATH")
else
    PRIVATE_KEY=$(wg genkey)
    echo "$PRIVATE_KEY" >"$WG_KEY_PATH"
    chmod 600 "$WG_KEY_PATH" # Secure the private key file
fi
PUBLIC_KEY=$(echo "$PRIVATE_KEY" | wg pubkey)

validate_env() {
    if [[ "$1" =~ \" ]]; then
        echo "Invalid environment variable"
        exit 1
    fi
}

validate_env "$WG_ENDPOINT"
validate_env "$NODE_ID"
validate_env "$WG_IP"
validate_env "$WG_RESERVED_NET"
validate_env "$WG_CLIENT_RANGE"
validate_env "$ADMIN_API_TOKEN"

if [ -z "$ADMIN_API_TOKEN" ]; then
    echo "ADMIN_API_TOKEN must be set when admin API is enabled"
    exit 1
fi

# Validate $NODE_ID, must be a number
if [[ ! "$NODE_ID" =~ ^[0-9]+$ ]]; then
    echo "Invalid NODE_ID: $NODE_ID"
    exit 1
fi

# Sync is always enabled when NODE_ID > 0. Peer auto-discovery works via incoming
# sync connections: when another node syncs to us, we learn about it automatically
# through WaveKV's envelope handler, which auto-adds the sender as a peer.
# BOOTNODE_URL is optional — it speeds up initial discovery but is not required.
SYNC_ENABLED=$([ "$NODE_ID" -gt 0 ] && echo "true" || echo "false")

echo "WG_IP: $WG_IP"
echo "WG_RESERVED_NET: $WG_RESERVED_NET"
echo "WG_CLIENT_RANGE: $WG_CLIENT_RANGE"
echo "SYNC_ENABLED: $SYNC_ENABLED"
echo "RPC_DOMAIN: $RPC_DOMAIN"

# Create gateway.toml configuration
cat >$CONFIG_PATH <<EOF
[listeners.guest]
address = "0.0.0.0:8000"

[listeners.guest.tls]
key = "$CERTS_DIR/gateway-rpc.key"
certs = "$CERTS_DIR/gateway-rpc.cert"

[listeners.guest.tls.mutual]
ca_certs = "$CERTS_DIR/gateway-ca.cert"
mandatory = false

[listeners.admin]
enabled = true
address = "${ADMIN_LISTEN_ADDR:-0.0.0.0}"
port = ${ADMIN_LISTEN_PORT:-8001}
auth_token = "${ADMIN_API_TOKEN}"

[core]
set_ulimit = true
rpc_domain = "$RPC_DOMAIN"

[core.sync]
enabled = $SYNC_ENABLED
node_id = $NODE_ID
interval = "${SYNC_INTERVAL:-1m}"
timeout = "${SYNC_TIMEOUT:-2m}"
my_url = "$MY_URL"
bootnode = "$BOOTNODE_URL"
data_dir = "$DATA_DIR"
persist_interval = "${SYNC_PERSIST_INTERVAL:-5m}"
sync_connections_enabled = ${SYNC_CONNECTIONS_ENABLED:-true}
sync_connections_interval = "${SYNC_CONNECTIONS_INTERVAL:-30s}"

[core.wg]
public_key = "$PUBLIC_KEY"
private_key = "$PRIVATE_KEY"
ip = "$WG_IP"
reserved_net = ["$WG_RESERVED_NET"]
listen_port = 51820
client_ip_range = "$WG_CLIENT_RANGE"
config_path = "$DATA_DIR/wireguard/wg-ds-gw.conf"
interface = "wg-ds-gw"
endpoint = "$WG_ENDPOINT"

[core.proxy]
tls_crypto_provider = "aws-lc-rs"
tls_versions = ["1.2", "1.3"]
listen_addr = "0.0.0.0"
listen_port = "${PROXY_LISTEN_PORT:-443}"
connect_top_n = 3
app_address_ns_compat = true
workers = ${PROXY_WORKERS:-32}
max_connections_per_app = ${MAX_CONNECTIONS_PER_APP:-0}
inbound_pp_enabled = ${INBOUND_PP_ENABLED:-false}

[core.proxy.timeouts]
connect = "${TIMEOUT_CONNECT:-5s}"
handshake = "${TIMEOUT_HANDSHAKE:-15s}"
cache_top_n = "${TIMEOUT_CACHE_TOP_N:-30s}"
handshake_stale = "${TIMEOUT_HANDSHAKE_STALE:-30m}"
dns_resolve = "${TIMEOUT_DNS_RESOLVE:-5s}"
data_timeout_enabled = ${TIMEOUT_DATA_ENABLED:-true}
idle = "${TIMEOUT_IDLE:-10m}"
write = "${TIMEOUT_WRITE:-5s}"
shutdown = "${TIMEOUT_SHUTDOWN:-5s}"
total = "${TIMEOUT_TOTAL:-5h}"
pp_header = "${TIMEOUT_PP_HEADER:-5s}"

[core.proxy.health_check]
enabled = ${HEALTH_CHECK_ENABLED:-true}
interval = "${HEALTH_CHECK_INTERVAL:-5s}"
timeout = "${HEALTH_CHECK_TIMEOUT:-2s}"
concurrency = ${HEALTH_CHECK_CONCURRENCY:-16}
failure_threshold = ${HEALTH_CHECK_FAILURE_THRESHOLD:-2}

[core.proxy.port_policy_fetch]
timeout = "${PORT_POLICY_FETCH_TIMEOUT:-10s}"
max_retries = ${PORT_POLICY_FETCH_MAX_RETRIES:-5}
backoff_initial = "${PORT_POLICY_FETCH_BACKOFF_INITIAL:-1s}"
backoff_max = "${PORT_POLICY_FETCH_BACKOFF_MAX:-30s}"

[core.recycle]
enabled = true
interval = "5m"
timeout = "10h"
node_timeout = "10m"
EOF

echo "Configuration file generated: $CONFIG_PATH"

# Path MTU discovery depends on ICMP errors that some paths, such as nested
# tunnels, never deliver. Large packets then vanish and the TLS handshake hangs.
# 1 lets TCP lower its segment size once it detects such a black hole (RFC 4821).
# The setting is per network namespace, so it must be set where the gateway runs.
enable_mtu_probing() {
    local knob=/proc/sys/net/ipv4/tcp_mtu_probing
    local current
    current=$(cat "$knob" 2>/dev/null) || current=""
    # Keep a value the operator has already chosen.
    if [ -n "$current" ] && [ "$current" != "0" ]; then
        echo "TCP MTU probing already enabled: $current"
    elif { echo 1 >"$knob"; } 2>/dev/null; then
        echo "TCP MTU probing enabled"
    else
        echo "WARNING: cannot set net.ipv4.tcp_mtu_probing=1, set it on the host; clients behind a path MTU black hole may fail to connect" >&2
    fi
}
enable_mtu_probing

exec "$@"
