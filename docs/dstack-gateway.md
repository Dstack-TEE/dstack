# Setup dstack-gateway for Production

> **This guide is for self-hosted deployments** on your own TDX hardware. For cloud deployments, see [Quickstart](./quickstart.md).

To set up dstack-gateway for production, you need a wildcard domain and a
Cloudflare API token. You do not need to obtain a certificate yourself: the
gateway links the `certbot` crate and runs ACME over dns-01 in its own process,
keeping the ACME account key and every certificate in its WaveKV store. The
`certbot` CLI under `dstack/certbot/cli` is a testing tool for the same crate
and has no part in this path.

## Step 1: Set up the wildcard domain

Set up a second-level wildcard domain using Cloudflare; make sure to disable proxy mode and use **DNS Only**.

![add-wildcard-domain](./assets/tproxy-add-wildcard-domain.jpg)

Then create an API token that can edit this zone's DNS records. The gateway uses
it to publish the `_acme-challenge` TXT records that answer dns-01, and the CAA
records that pin issuance to its own ACME account.

## Step 2: Configure `gateway.toml`

Focus on these fields in the `core.proxy` section:

- `listen_addr` & `listen_port`: listen on `0.0.0.0` and preferably `443` in production. If using another port, specify it in the URL (see [URL Format](#url-format))

For example, if your base domain is `gateway.example.com`, app ID is `<app_id>`, listening on `80`, and dstack-gateway is on port 7777, the URL would be `https://<app_id>-80.gateway.example.com:7777`

The base domain is not set here: it is the ZT domain you add in Step 3.

Two more sections matter for certificates:

```toml
[listeners.admin]
enabled = true
address = "127.0.0.1:9016"
auth_token = "<paste output of: openssl rand -hex 32>"

[core.sync]
data_dir = "/var/lib/dstack-gateway/data"
```

The admin API is where the ACME settings, the Cloudflare token and the domain
list live — they are stored in the gateway's KV store and there is no file to
put them in, so certificates cannot be issued without it. See
[Admin API authentication](#admin-api-authentication) for the credential
options. `data_dir` is where the ACME account key and the issued certificates
are persisted; point it somewhere writable that survives restarts, or the
gateway asks the CA for a fresh certificate every time it starts and will run
into Let's Encrypt's rate limits. The section is named for cluster sync, but
this store is used whether or not `enabled` is set.

Start the gateway.

## Step 3: Give the gateway its ACME configuration

Open the admin dashboard at `http://<listeners.admin.address>` and fill in **Certbot
Configuration**, **DNS Credentials** and **ZT-Domains**, or do the same over the
admin API:

```bash
ADMIN_ADDR=127.0.0.1:9016
AUTH=(-H "Authorization: Bearer $ADMIN_API_TOKEN")

# Start on staging: its certificates are not browser-trusted, but its rate
# limits leave room for mistakes.
curl -sf -X POST "${AUTH[@]}" "http://$ADMIN_ADDR/prpc/SetCertbotConfig" \
  -H "Content-Type: application/json" \
  -d '{"acme_url":"https://acme-staging-v02.api.letsencrypt.org/directory",
       "renew_interval_secs":3600,"renew_before_expiration_secs":864000,
       "renew_timeout_secs":300}'

curl -sf -X POST "${AUTH[@]}" "http://$ADMIN_ADDR/prpc/CreateDnsCredential" \
  -H "Content-Type: application/json" \
  -d '{"name":"cloudflare","provider_type":"cloudflare",
       "cf_api_token":"'"$CF_API_TOKEN"'","set_as_default":true}'

curl -sf -X POST "${AUTH[@]}" "http://$ADMIN_ADDR/prpc/AddZtDomain" \
  -H "Content-Type: application/json" \
  -d '{"domain":"gateway.example.com","port":443,"priority":100}'
```

Add a ZT domain for every name the gateway terminates TLS on. An entry for
`gateway.example.com` gets a certificate covering `*.gateway.example.com`, which
is what app URLs live under — a certificate for `*.example.com` would not, since
a wildcard does not span a further label. `port` is the port that domain is
served on and `priority` breaks ties when more than one entry could be the
default base domain.

Certificates are requested on the next renewal round rather than the moment a
domain is added. Watch for them to arrive:

```bash
curl -sf "${AUTH[@]}" "http://$ADMIN_ADDR/prpc/ListZtDomains" \
  | jq '.domains[] | {domain: .config.domain, cert: .cert_status}'
```

`has_cert: true` with a `not_after` roughly 90 days out means the domain is
served. `POST /prpc/RenewCert` forces a round immediately instead of waiting for
`renew_interval_secs`.

If something else issues the certificate, import it instead of adding a ZT
domain. It is replicated like an issued one, but the gateway never renews it:

```bash
jq -n --arg cert "$(cat fullchain.pem)" --arg key "$(cat privkey.pem)" \
  '{domain: "gateway.example.com", cert_pem: $cert, key_pem: $key}' \
  | curl -sf -X POST "${AUTH[@]}" "http://$ADMIN_ADDR/prpc/ImportCert" \
      -H "Content-Type: application/json" -d @-
```

Pin issuance with `POST /prpc/SetCaa`, which writes CAA records naming Let's
Encrypt and the gateway's ACME account URI for every configured domain, so no
other account can have a certificate issued for them.

Once the gateway serves traffic on staging certificates, switch to production:
`SetCertbotConfig` with `https://acme-v02.api.letsencrypt.org/directory`, then
`RotateAcmeCredentials` to register an account there and re-pin every domain's
CAA to it. Renewals refuse to run while the stored account and the configured
ACME URL disagree, so do not skip the rotation.

## Step 4: Adjust Configuration in `vmm.toml`

Open `vmm.toml` and adjust dstack-gateway configuration in the `gateway` section:

- `base_domain`: The ZT domain added in Step 3
- `port`: Same as `listen_port` from `gateway.toml`'s `core.proxy` section

## URL Format

The gateway supports the following URL format:
- `<app_id>[-<port>][<suffix>].<base_domain>`

Where:
- `<app_id>`: The application identifier
- `<port>`: Optional port number (defaults to 80 for HTTP, 443 for HTTPS)
- `<suffix>`: Optional suffix flags:
  - `s`: Enable TLS passthrough (proxy passes encrypted traffic directly to backend)
  - `g`: Enable HTTP/2 (gRPC) support (proxy advertises h2 via ALPN)

Examples:
- `<app_id>.gateway.example.com` - Default HTTP on port 80
- `<app_id>-8080.gateway.example.com` - HTTP on port 8080
- `<app_id>-s.gateway.example.com` - TLS passthrough on port 443
- `<app_id>-443s.gateway.example.com` - TLS passthrough on port 443
- `<app_id>-50051g.gateway.example.com` - HTTP/2/gRPC on port 50051

Note: The `s` and `g` suffixes cannot be used together

## Admin API authentication

The gateway exposes a separate admin API (used for sync, WireGuard peer management, and other operator RPCs). Configure it in the `listeners.admin` section of `gateway.toml`:

```toml
[listeners.admin]
enabled = true
address = "0.0.0.0:9016"
# generate with: openssl rand -hex 32
auth_token = "<paste output of: openssl rand -hex 32>"
# alternatively, an Apache bcrypt htpasswd file (htpasswd -B -c admin.htpasswd admin)
# htpasswd_file = "/etc/dstack/gateway-admin.htpasswd"
insecure_no_auth = false
```

- `enabled`: enable the admin API server.
- `address`: bind address/port for the admin API.
- `auth_token`: shared admin token. It can also be supplied via the environment variables `DSTACK_GATEWAY_ADMIN_TOKEN` or `ADMIN_API_TOKEN` instead of the config file. The older name `admin_token` is still accepted.
- `htpasswd_file`: path to an Apache bcrypt htpasswd file (create with `htpasswd -B -c admin.htpasswd admin`); only bcrypt entries are accepted. Can be used instead of, or alongside, `auth_token`.
- `insecure_no_auth`: development-only escape hatch that disables admin authentication. Never enable it on a network-reachable admin interface.

The admin server is fail-closed: if it is enabled with no `auth_token` and no `htpasswd_file`, and `insecure_no_auth` is `false`, it refuses to start rather than exposing an unauthenticated admin API.

Clients authenticate by sending `Authorization: Bearer <token>` or the `X-Admin-Token: <token>` header.

## PROXY protocol on the gateway's own listeners

Behind a TCP proxy such as HAProxy, the gateway's RPC and admin listeners see
the proxy's address. Set `proxy_protocol = true` in `[listeners.default]`, or in
one listener's section (`[listeners.guest]`, `[listeners.admin]`,
`[listeners.debug]`), to read the client address from a PROXY protocol (v1 or
v2) header; the RPC request logs then carry it as `remote`. With it on, the listener drops connections that send
no header within five seconds, and trusts the header as sent, so make it
reachable only through the proxy (HAProxy `send-proxy-v2`, plus
`check-send-proxy` for health checks). This is separate from
`[core.proxy] inbound_pp_enabled`, which covers the app traffic the gateway
proxies. It works on TCP listeners only: a listener bound to a Unix socket
(`address = "unix:..."`) fails to start with it, so set `proxy_protocol = false`
in that listener's section when `[listeners.default]` turns it on.

## WireGuard key proof on registration

A CVM registers its WireGuard public key with `RegisterCvm`. Without a proof
the gateway takes that key on trust, so a CVM that learned another CVM's public
key could claim it while the other CVM's record is recycled, and keep it once
that CVM comes back. Newer CVMs read the node's WireGuard key from `Info` and
attach a proof that they hold the matching private key, bound to their attested
app and instance ids.

Whether registrations with a missing or invalid proof are refused is one
cluster-wide switch stored in the replicated KV, read with
`GetWgKeyProofConfig` and toggled at runtime with `SetWgKeyProofConfig`
(admin RPCs). It is off until set. Off, a missing or invalid proof is accepted:
an invalid one is logged as a warning, a missing one only at `debug` level. On,
both are refused.
Turn it on only after [every CVM sends a
proof](#check-that-every-cvm-sends-a-proof) and every node is upgraded: a node
verifies only the registrations it receives, and its peers accept whatever it
replicates. If the stored policy cannot be decoded, nodes fail closed and
require proofs until it is overwritten. The proof is checked at registration
and not stored, so records written before the policy was turned on are not
re-checked: see [Records from before the
policy](#records-from-before-the-policy).

A proof is made for one node's key, so if the CVM's gateway URL is a balancer,
it must keep a connection on one node (`Info` and `RegisterCvm` share it). A
balancer that routes each request separately can split the two, and that node
then refuses the proof.

### Check that every CVM sends a proof

Guests before 0.6.6 send no proof. If you turn the policy on too early, running
CVMs keep their route, so nothing seems wrong. But the old ones are refused when
they start again, and a 0.5.x guest then reboots in a loop instead of starting
its app. Turning the policy off lets them in again. But a VMM from 0.6.0 on stops
after five restarts by default, and then you have to start the CVM by hand.

Check the images first: on each VMM host, `vmm-cli.py lsvm -v` lists the image
of every CVM, including the stopped ones. Upgrade every guest older than 0.6.6.

Then check what the gateway receives, because a newer guest can fail to send a
valid proof too. Restart every node, one at a time, with
`RUST_LOG=info,dstack_gateway::main_service=debug`, since a CVM registers with
only one of them. When all of them run with it, wait ten minutes and save what
each node logged in that time as `gateway-<node>.log`:

```bash
grep -h 'WireGuard key proof' gateway-*.log
# ... [<instance id>] registering without a WireGuard key proof
```

If every node ran with this value, no output means that every CVM that
registered sent a valid proof. The log alone is not enough: stopped CVMs do not
register, and guests before 0.5.7 do so only when they start or lose their
tunnel.

A gateway that runs as a CVM sets `RUST_LOG` in its `docker-compose.yaml`, so
changing it also changes the compose hash. Allow the new hash before you restart
the node.

### Records from before the policy

A record from before can hold another CVM's key, and the CVM that owns the key
is then refused although its proof is valid. The node it registers with logs
`cvm registration refused` with `WireGuard public key is already registered to
another instance`. With proofs required, only a CVM that holds the private key
gets as far as this error, so the other record is the wrong one. The refused
CVM's own tunnel can keep that record from expiring, because the gateway counts
handshakes by key.

Look for such records once, after turning the policy on. A CVM that sends proofs
registers again about every three minutes, and each success is logged as `cvm
registered`, so a record without such a line has not been proven. When
`GetWgKeyProofConfig` shows the policy on every node, wait ten minutes and save
what each node logged in that time as `gateway-<node>.log`. With `ADMIN_ADDR`
and `AUTH` from Step 3, this lists the unproven records of the whole cluster:

```bash
sed -n '/ ra_rpc/d; s/.*cvm registered.* instance_id=\([0-9a-f]*\).*/\1/p' \
  gateway-*.log | sort -u > proven.txt
curl -sSf "${AUTH[@]}" "http://$ADMIN_ADDR/prpc/Status" |
  jq -r '.hosts[].instance_id' | sort | comm -23 - proven.txt
```

No output and no error means that every record has been proven. A healthy CVM is
listed too if a node's log is missing (rotated, or its container re-created) or
leaves out `info` lines, so get that log first. Then look for `cvm registration
refused` with the listed id: a CVM whose proof is missing or invalid stays out
once removed, until that is fixed.

Removing a healthy CVM cuts its route until it registers again, about three
minutes, or until it starts if it is stopped. It also deletes what was set with
`SetInstanceReady` and `SetInstancePortPolicy`. Remove the records on any one
node, then run the list again:

```bash
curl -sSf -X POST "${AUTH[@]}" "http://$ADMIN_ADDR/prpc/RemoveCvm" \
  -H "Content-Type: application/json" -d '{"instance_id":"<instance id>"}'
# {"record_existed":true,"removed_locally":true}
```

The refused CVM gets in on its next attempt. Restarting it works too, because a
CVM makes a new key when it boots.

## WireGuard pre-shared keys

A WireGuard handshake rests on Curve25519, so tunnel traffic recorded today
could be decrypted by a future quantum computer. WireGuard's mitigation is a
symmetric pre-shared key mixed into each handshake. Each CVM generates a random
32-byte key per gateway cluster and sends it with `RegisterCvm`, which runs
over RA-TLS, so the key never travels over WireGuard itself. The CVM keeps the
key as long as it keeps its WireGuard key: until it reboots.

The CVM sends the key only over a post-quantum TLS key exchange. Gateways up to
0.6.7 have none, so a CVM registers with them without a key. Do not add such a
node, or roll one back, while the switch below is on: the other nodes would
sync the stored keys to it over a classical key exchange.

Both ends of a tunnel must agree. If only one side has the key, every
handshake fails. Whether the gateway uses the key is one cluster-wide switch
in the replicated KV, read with `GetWgPresharedKeyConfig` and toggled at
runtime with `SetWgPresharedKeyConfig` (admin RPCs). It is off until set. When
it is on, the node that takes a registration stores the key in the instance
record and replies with `use_preshared_key = true`. Every node then sets the
key as that peer's `PresharedKey`, and the CVM sets it on every gateway peer.
When it is off, the node stores no key and the reply says not to use one. Old
CVMs send no key and keep working without one.

The switch is read only at registration, so each CVM picks up a change at its
next registration (within three minutes). Its tunnels to other nodes fail
handshakes until the updated record reaches them through sync. If the stored
policy cannot be decoded, nodes use keys until it is overwritten.

Every node needs a build that supports the key before the switch goes on. A
node that predates it renders no key, so its tunnels to CVMs that use one fail.
Each node therefore publishes its supported features at startup, and
`SetWgPresharedKeyConfig` refuses to turn the switch on while any node in the
cluster has not published support, naming those nodes. A node rolled back to
an older build reads as unsupported again. The check runs only when the switch
is turned on: before rolling a node back, or adding one on an older build,
turn the switch off and let every CVM re-register.

If a node was rolled back with the switch still on, turning the switch off is
not enough: the older build never clears the keys already set on its WireGuard
interface, so its handshakes keep failing. Turn the switch off, then stop the
gateway on that node, delete the interface (`ip link del <interface>`) or reboot
the machine, and start the gateway again.

A CVM that registers through such a node anyway is told to run without a key,
but the node carries the stored key forward in the instance record. The other
nodes ignore the key in a record last written by a node without support, so
they keep matching the CVM.

The admin `Status` and `GetInfo` RPCs report per CVM whether the answering node
uses a key for it (`uses_wg_preshared_key`). The CVM's guest API reports the
same for each of its WireGuard interfaces in `NetworkInfo`.

The key itself is kept out of logs, the dashboard and the status, peer and debug
RPCs. It is stored in the instance record in the replicated KV and in each
node's rendered WireGuard config (mode `0600`), next to the node's own
WireGuard private key.

## Metrics

The admin server exposes Prometheus metrics at `GET /metrics`. It is part of the
admin API, so it is only reachable when `listeners.admin.enabled` is true and it
requires the same credentials — unless `insecure_no_auth` is set, which exposes
it along with the rest of the admin API. The series name domains, node ids and
instance counts, which is topology that should not be readable without
authentication.

```yaml
scrape_configs:
  - job_name: dstack-gateway
    static_configs:
      - targets: ["<listeners.admin.address>"]
    authorization:
      credentials: "<the admin token>"
```

### Cluster-scoped vs node-local series

`dstack_gateway_cluster_*` describes replicated state: every node in the cluster
reports the same value, so summing across targets multiplies it by the number of
nodes. Everything else describes what one process did and sums normally.

```promql
# Instances in the routing table — replicated, so take one node's view
max(dstack_gateway_cluster_instances)

# Connections across the fleet — node-local, so add them up
sum(dstack_gateway_connections)

# Nodes disagreeing about who is up: this is the replication-lag signal
max(dstack_gateway_cluster_nodes_active) - min(dstack_gateway_cluster_nodes_active)
```

### Series worth alerting on

| Metric | Why |
|---|---|
| `dstack_gateway_wg_reconfigure_failures_total` | The gateway could not push a WireGuard config: it failed to render, failed to write, or `wg syncconf` rejected the whole file over one bad peer stanza. Routing updates have stopped reaching the data plane while the gateway still looks healthy. |
| `dstack_gateway_kv_decode_failures_total` | A replicated record that fails to decode is skipped, which makes the CVM behind it silently unroutable. Labelled by key prefix. Alert on `> 0`; the magnitude counts how often a bad record was *read*, not how many are bad, so do not read it as a severity. |
| `dstack_gateway_kv_peer_buffered_logs` | Entries still buffered for a peer. Sustained growth means that peer stopped acknowledging and the two nodes are drifting apart. |
| `dstack_gateway_cluster_cert_not_after_seconds` | Certificate expiry per domain; alert on `- time()` falling under the renewal window. Capped at 256 series — compare `dstack_gateway_cluster_cert_domains` to see whether the cap was hit. |
| `dstack_gateway_kv_persist_failures_total` | Periodic snapshots are failing, so a restart replays a growing WAL. |
