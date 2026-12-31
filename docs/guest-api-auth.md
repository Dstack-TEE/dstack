# Guest Agent API access control

The guest agent's external listener (port 8090) is reachable by anyone who can
route to the CVM. It refuses callers it cannot identify: every request names a
scope, and a scope is granted either by a signed token or by the host's
configuration.

This is an exposure control, not a confidentiality one. It decides who may
*ask*. The app's measured `public_logs` / `public_sysinfo` / `public_tcbinfo`
switches decide whether container logs, sysinfo and the app-compose document are
served here at all. [The two gates](#the-two-gates) lists what they do not cover.

## Scopes

| Scope | Grants |
|---|---|
| `guest:version` | `Worker.Version` on either pRPC surface. Every response, 401s included, carries the same version in `X-App-Version`, so withholding the scope does not hide it |
| `guest:health` | `Worker.Health` (`/prpc/v1`) |
| `guest:info` | `Worker.Info` on either surface, and the identity block on the dashboard |
| `guest:attest-app-key` | the frozen `Worker.GetAttestationForAppKey` |
| `guest:dashboard` | the dashboard page itself |
| `guest:containers` | the container table on the dashboard |
| `guest:logs` | `/logs/<container>`, when the app sets `public_logs` |
| `guest:metrics` | `/metrics`, and the sysinfo block on the dashboard, when the app sets `public_sysinfo` |

`/prpc`, `/prpc/v0` and `/prpc/v1` are matched after percent-decoding and
segment normalisation, so `/prpc/Worker.Info`, `/prpc/v0/Info` and
`/%70rpc/Info` all need `guest:info`.

The check fails closed: a path the table does not name is answered with 401,
not passed to the router.

## Default: nothing anonymous

With no `[cvm.guest_agent_api]` block, an anonymous caller is granted nothing:
the dashboard, its identity block, `/metrics` and the log views all need a
token. The gateway still works, because it is issued one internally. The app's
own SDKs are unaffected: they use the internal Unix socket, which is
unauthenticated and reachable only by the application.

The sample `vmm.toml` ships the block filled in with what an unconfigured 8090
used to serve, so a host that copies the sample keeps the page it had:

| Scope | Effect |
|---|---|
| `guest:version` | `Worker.Version` answers |
| `guest:health` | `Worker.Health` answers |
| `guest:info` | the identity block renders |
| `guest:dashboard` | the page loads at all |

Everything else is about the app's *contents* and stays behind a token even in
that sample: the container table, `/metrics`, the log views and
`Worker.GetAttestationForAppKey`.

The dashboard does not fetch `Info` unless a block would show it, so an
anonymous visitor granted only `guest:dashboard` costs the TEE no attestation.

## Configuring anonymous access

Anonymous access is a host decision, made in sys-config. The VMM writes it from
`[cvm.guest_agent_api]`:

```toml
[cvm.guest_agent_api]
anonymous_scopes = ["guest:dashboard", "guest:version", "guest:health", "guest:info"]
```

The same block in the guest's `/dstack/.host-shared/.sys-config.json`:

```json
{
  "guest_agent_api": {
    "anonymous_scopes": ["guest:dashboard", "guest:version", "guest:health", "guest:info"]
  }
}
```

The list is whole, not additive, and there is no built-in default to fall back
on: omitting `anonymous_scopes`, or leaving the list empty, closes the listener
to anonymous callers. Removing the block entirely does the same.

Listing `guest:dashboard` without `guest:containers`, `guest:info`, `guest:logs`
or `guest:metrics` gives an anonymous visitor the page with every block hidden.
Scopes are independent: each one adds exactly its own block.

An unknown name is a boot error rather than a permission that silently never
matches.

## External issuers

Other than its own token, the agent accepts tokens from issuers the host names:

```toml
[[cvm.guest_agent_api.external_issuers]]
name = "ops"
public_keys = ["2f8d...c1"]  # hex Ed25519 public keys, 32 bytes each
```

`name` is the exact `iss` claim a token must carry; `public_keys` is a list so a
key can be rotated by publishing the new one beside the old, waiting until the
tokens it signed have expired, then dropping the old one. The agent does not
cap token lifetimes; there is no revocation list, so `exp` is the issuer's
only exposure control.

Tokens must be Ed25519. `alg: none`, HMAC, and headers carrying key material
(`jku`, `x5u`, `jwk`) are not rejected by policy -- the header is a constant,
so they cannot be expressed.

### Where the internal issuer comes from

The gateway does not hold the app root key; the CVM mints its token and hands
it over on registration, bound to the app id:

1. The agent and `dstack-util`, both inside the CVM, derive the same Ed25519
   key: `derive_app_key(app_root_key, "dstack:guest-api:issuer:v1", Ed25519)`.
   That domain string is final: it is a wire contract between `dstack-util` and
   the agent, which are upgraded together but may briefly disagree, so it is
   never versioned again.
2. `dstack-util` signs a token with `iss = "dstack:guest-api:<app_id>"`,
   `aud = <app_id>`, only the `guest:health` scope, `iat` rounded down to the
   year and `exp` ten years later. Every registration within a year carries
   the same token, and it never lapses while registration is down.
3. Registration carries it to the gateway, which presents it on the v1 `Health`
   poll.

The host cannot mint an internal token: the signing key is derived from the app
root key, which KMS releases only after the boot measurement is verified. The
host can still name its own [external issuer](#external-issuers) and grant
itself any scope; that is the same exposure as listing the scope in
`anonymous_scopes`, and the measured switches still apply.

### Trust inside the CVM

The CVM is one trust domain; the agent does not sandbox the processes in it. The
issuer key is an ordinary v1 application key, so any process that can reach
`dstack.sock` can obtain it with
`GetKey(domain = "dstack:guest-api:issuer:v1", algorithm = ed25519)` and mint a
token with any scope. That is by design -- the same process can already read
the data those scopes expose -- and it is also how an app issues tokens of its
own. Do not mount `dstack.sock` into a container you would not trust with
that.

## The two gates

Two independent checks decide what a caller sees, and both must pass:

| Gate | Source | Measured | Answers |
|---|---|---|---|
| `public_logs`, `public_sysinfo`, `public_tcbinfo` | app-compose | yes | does this listener serve the data the switch covers? |
| scopes | sys-config | no | may this caller ask? |

They combine with `&&`. An anonymous caller cannot see a block it was not
granted, however public the app made it, and a switch that is `false` withholds
its data from every caller of this listener, whatever scopes they hold:

| Switch | If left out | Withheld when `false` |
|---|---|---|
| `public_logs` | `false` | `/logs/<container>` |
| `public_sysinfo` | `false` | `/metrics`, and the sysinfo and GPU blocks on the dashboard |
| `public_tcbinfo` | `true` | the app-compose document; `vm_config` in both `Info` methods, `key_provider_info` in v1's, and `tcb_info` in v0's and on the dashboard |

`public_tcbinfo` does not cover attestations, whose contents a verifier needs:
`GetAttestationForAppKey` returns `vm_config`, the event log and a quote with
the measurement registers either way, and the `app_cert` in v0's `Info` embeds
an attestation with the same VM config. v0's `Info` and the dashboard also keep
serving `key_provider_info`.

Everything else has its scope as the only gate. That includes container names:
the dashboard lists them, and `Health` names the unhealthy ones if the app sets
`requirements.health_check` without a `health_status_file`.

Over its vsock API the host gets `SysInfo`, `GpuInfo`, `NetworkInfo` and
`ListContainers` whatever the switches say. The app-compose document and the VM
config come from the host in the first place. That API has no method that
returns container logs, but the host also reads the CVM's serial log. The output
of `init_script`, `pre_launch_script`, the `bash` runner's `bash_script` and
`docker compose up --build` goes there, whatever `public_logs` says.

Scope configuration is deliberately unmeasured. Host-supplied sys-config is not
part of the attestation, so a host could grant a caller more than the operator
intended. That grants nothing beyond what anonymous 8090 access already granted
before this change: the measured switches still apply, and a host cannot alter
them without changing the compose hash.

## Compatibility

A guest with this change answers 401 to an old gateway that presents no token.
The gateway counts that as unreachable and drops the instance after
`failure_threshold` consecutive polls, so a mixed cluster rebalances away from
new guests until the gateway is upgraded.

During the rollout, either upgrade the gateway first, or leave the host open:

```toml
[cvm.guest_agent_api]
anonymous_scopes = ["guest:version", "guest:health", "guest:info", "guest:dashboard"]
```

The reverse direction is quieter. A new guest registers with an old gateway
node that does not store `agent_token`; when that record syncs to an upgraded
node, the missing token means the upgraded node's health probe is refused too.
The instance drops out of rotation while `order_by_stickiness` keeps routing
user traffic to it. Upgrade every gateway node in the cluster before rolling
guests, not just the one the VMM talks to.
