# Self-hosted quick onboarding

Use this guide to get a first dstack app running on one Intel TDX host. The workflow uses `dstackup` for host setup and `dstack` for app deployment:

```bash
curl -fsSL https://raw.githubusercontent.com/Dstack-TEE/dstack/next/dstack/scripts/install.sh | sh
sudo dstackup install
sudo dstack deploy \
  -n hello-nginx \
  -c /usr/local/share/dstack/examples/hello-nginx/docker-compose.yaml \
  --port 8080:80
curl http://127.0.0.1:8080/
```

AMD SEV-SNP hosts use the same `dstackup` and `dstack` commands after you
provide a guest image that contains the image digest (`digest.txt`); see
[AMD SEV-SNP Support](./amd-sev-snp.md) for the platform's image, attestation,
and KMS requirements.

The default onboarding flow uses a published image. To build or customize the
guest OS first, follow [Build the dstack guest OS](./building-guest-os.md), then
install the resulting `dstack-<version>.tar.gz` bundle.

For multi-node production, Gateway TLS, custom domains, or on-chain governance, use the full [deployment guide](./deployment.md).

## What this workflow creates

- User commands under `/usr/local/bin`.
- Host daemon binaries under `/usr/local/libexec/dstack`.
- Static assets and examples under `/usr/local/share/dstack`.
- Generated host config under `/etc/dstack`.
- Host state, KMS keys, VMs, and verified guest images under `/var/lib/dstack`.
- Source and build cache under `/var/cache/dstack`.
- Runtime sockets and process state under `/run/dstack`.
- A localhost-only VMM dashboard on port `9080`.
- A local `dstack-auth` webhook (development, testing and evaluation only) and `dstack-vmm` systemd unit.
- A single KMS CVM unless you pass `--no-kms`.
- A direct host port mapping for your app.

## Prerequisites

Run these commands on the self-hosted dstack machine.

- Root or sudo access.
- A TDX host that satisfies [Hardware enablement](./hardware-enablement.md).
- Outbound HTTPS access to GitHub.

If the host is not enabled yet, start with [Hardware enablement](./hardware-enablement.md).

Install the build packages used by the onboarding flow:

```bash
sudo apt update
sudo apt install -y \
  build-essential \
  ca-certificates \
  curl \
  git \
  libssl-dev \
  pkg-config \
  tar
```

Install and start Docker if it is not already available. The default TDX key provider uses Docker. Use your normal Docker installation process, or on Ubuntu:

```bash
sudo apt install -y docker.io docker-compose-v2
sudo systemctl enable --now docker
```

Install Rust and load Cargo into your shell:

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
. "$HOME/.cargo/env"
```

Build and install the `dstackup` bootstrap command:

```bash
curl -fsSL https://raw.githubusercontent.com/Dstack-TEE/dstack/next/dstack/scripts/install.sh | sh
```

The bootstrap installer builds `dstackup` from a temporary source checkout and installs it under `/usr/local/bin`. The `dstackup install` command then builds and installs `dstack`, `dstack-auth`, `dstack-vmm`, `supervisor`, static assets, and host config into the system layout.

## 1. Install the host stack

Run:

```bash
sudo dstackup install
```

`dstackup install` auto-detects TDX or AMD SEV-SNP. If no local guest image exists, it downloads the latest unified image from [dstack guest-OS releases](https://github.com/Dstack-TEE/dstack/releases?q=guest-os-v), requires the release SHA-256 digest by default, verifies the tarball, stages the unpack, and only then adopts the image. Current images include NVIDIA support conditionally and work on CPU-only hosts too. Pinned versions below 0.6.0 are read directly from the archived [`meta-dstack` releases](https://github.com/Dstack-TEE/meta-dstack/releases); versions 0.6.0 and later come from this repository.

On TDX, `dstackup install` starts the SGX key provider automatically from `/usr/local/share/dstack/local-key-provider/build`. To use a different provider, pass one of:

```bash
sudo dstackup install --key-provider-src /path/to/local-key-provider/build
sudo dstackup install --use-existing-key-provider 127.0.0.1:3443
```

On AMD SEV-SNP, no SGX key provider is needed. The selected guest image must include `digest.txt`; otherwise, `dstackup install` fails before it starts the host units because apps could not be pinned to the measured OS image.

The normal pull command is sufficient for current CPU and GPU hosts:

```bash
sudo dstackup image pull
sudo dstackup install
```

`dstackup image pull --gpu` remains a compatibility option for older releases that published a separate `dstack-nvidia-*` archive; it falls back to the unified archive when a release has no separate GPU asset.

If multiple images are present, pass the image name or release version to `--image`, such as `dstack-0.6.0`, legacy `dstack-nvidia-0.5.11`, or `0.6.0`. If the requested release-shaped image is not local, `dstackup install` downloads it.

When install succeeds, it prints the dashboard URL, the KMS address, and a `dstack deploy` command template. The default dashboard URL is:

```text
http://127.0.0.1:9080
```

If you connect from your laptop, open an SSH tunnel first:

```bash
ssh -L 9080:127.0.0.1:9080 <user>@<host>
```

Then open `http://127.0.0.1:9080` locally. `dstackup install --expose` is intentionally disabled until the remote TLS and token transport exists.

## 2. Deploy a first app

Deploy the checked-in nginx example:

```bash
sudo dstack deploy \
  -n hello-nginx \
  -c /usr/local/share/dstack/examples/hello-nginx/docker-compose.yaml \
  --port 8080:80
```

The deploy command:

- converts the Docker Compose file into a dstack app-compose manifest,
- computes the compose hash and app ID,
- uses the VMM endpoint, guest image, and auth allowlist from `dstackup install`,
- registers the compose hash in the single-node auth allowlist,
- creates the CVM with the default app resources of 2 vCPU, 2048 MB memory, and 20 GB disk, and
- maps `http://127.0.0.1:8080/` on the host to port `80` in the CVM.

Pass `--vcpu`, `--memory`, or `--disk` to change the app resources before you deploy.

The `--port 8080:80` mapping means `host_port:vm_port` and uses TCP on `127.0.0.1`. The full accepted forms are `vm`, `host:vm`, `proto:host:vm`, and `proto:addr:host:vm`, each optionally suffixed with `@<nic>` to name which NIC the traffic enters through (a single-NIC VM never needs it). Use `tcp` or `udp` for `proto`. Fixed host and VM ports must be between 1 and 65535. If you omit the host port, or use `auto` or `0`, `dstack` picks a free localhost port and prints the selected mapping after deploy.

Open the app from the host:

```bash
curl http://127.0.0.1:8080/
```

If you are connecting from your laptop, tunnel the app port too:

```bash
ssh -L 8080:127.0.0.1:8080 <user>@<host>
```

## Common operations

Check deployed apps:

```bash
dstack apps
```

Show recent app logs:

```bash
dstack logs <vm-id>
```

`dstack apps` and `dstack logs` read the VMM endpoint from the local `dstackup install` state, so they work with the default localhost dashboard endpoint. For a custom prefix, pass the same `--prefix` you used for install.

Remove a local image:

```bash
sudo dstackup image rm <image-name>
```

List local images:

```bash
sudo dstackup image list
```

Tear down the host units and KMS CVM:

```bash
sudo dstackup destroy
```

Add `--purge` only when you also want to delete generated config, state, cached source, runtime files, and KMS keys for that install. For a custom `--prefix`, purge also removes dstack-owned installed files under that prefix.

## Install with a custom prefix

Use `--prefix` when you want a second isolated install on the same host. A custom prefix relocates the install layout under that directory:

| Purpose | Example path for `--prefix /opt/dstack-test` |
| --- | --- |
| User commands | `/opt/dstack-test/bin` |
| Host daemons | `/opt/dstack-test/libexec/dstack` |
| Static assets | `/opt/dstack-test/share/dstack` |
| Config | `/opt/dstack-test/etc/dstack` |
| State and images | `/opt/dstack-test/var/lib/dstack` |
| Source and build cache | `/opt/dstack-test/var/cache/dstack` |
| Runtime files | `/opt/dstack-test/run/dstack` |

Install `dstackup` into the prefix, then use the same prefix for `dstackup` and `dstack`:

```bash
curl -fsSL https://raw.githubusercontent.com/Dstack-TEE/dstack/next/dstack/scripts/install.sh | sh -s -- --prefix /opt/dstack-test

sudo /opt/dstack-test/bin/dstackup install \
  --prefix /opt/dstack-test \
  --dashboard-port 19080 \
  --auth-port 18001 \
  --host-api-port 10001

sudo /opt/dstack-test/bin/dstack \
  --prefix /opt/dstack-test \
  deploy \
  -n hello-nginx \
  -c /opt/dstack-test/share/dstack/examples/hello-nginx/docker-compose.yaml \
  --port 18080:80
```

For a custom prefix, `dstackup` derives distinct systemd unit names from the prefix unless you pass `--instance`. You still need distinct TCP and vsock ports for each running install.

Remove a custom-prefix install with the same prefix:

```bash
sudo /opt/dstack-test/bin/dstackup destroy --prefix /opt/dstack-test --purge
```

## Security boundaries

This onboarding path is designed for one operator on one host.

- The VMM dashboard and management API bind to `127.0.0.1` by default. Use SSH tunneling for remote access.
- `dstackup install` pins the app OS image hash from the selected guest image
  (`digest.txt` on all platforms). If the digest cannot be read in KMS mode,
  install fails before creating any VM.
- Re-running `dstackup install` preserves existing `apps`, `kmsContractAddr`,
  and `rootEpochs` in `auth-allowlist.json`, and appends any newly selected
  image digest to `osImages` (append-only; edit `auth-allowlist.json` directly
  or run `dstackup destroy --purge` to revoke an older OS image).
- `dstack deploy` registers the app compose hash in the local auth allowlist from `dstackup install`. Without that allowlist update, a KMS-mode app can boot but will not receive keys.
- Gateway is not part of this flow. Apps are exposed through direct host port mappings.

Use the [deployment guide](./deployment.md) when you need domain routing, Gateway certificates, on-chain authorization, KMS replicas, or multi-node operation.

## Troubleshooting

### Image download fails

`dstackup install` downloads the latest CPU image when KMS mode needs an image and none exists locally. If the download fails, check network access to GitHub and the dstack guest-OS release:

```bash
sudo dstackup image pull
```

If a release does not publish a SHA-256 digest, `dstackup image pull` and `dstackup install` fail before unpacking it. Use `--insecure` only when you intentionally accept an unverified image download.

If you use a custom prefix or image directory, pass the same `--prefix` or `--image-path` to `install` and `image` commands.

### Missing `digest.txt`

All platforms pin apps with `digest.txt`. If the selected image does not contain `digest.txt`, install fails with:

```text
no os-image pin: could not read digest.txt
```

Use `--image` or `--image-path` with an image that contains `digest.txt` (or pass `--no-kms` if you only want VMM + auth without KMS).

### No key provider on TDX

TDX uses an SGX-backed key provider for KMS sealing. `dstackup install` uses the installed key provider assets by default. To override that, pass one of:

```bash
sudo dstackup install --use-existing-key-provider 127.0.0.1:3443
sudo dstackup install --key-provider-src /path/to/local-key-provider/build
```

AMD SEV-SNP does not use this key provider.

### Port already in use

Move the conflicting port explicitly:

```bash
sudo dstackup install --dashboard-port 19080 --auth-port 18001 --host-api-port 10001
```

For app ports, change the `--port` mapping:

```bash
sudo dstack deploy \
  -c /usr/local/share/dstack/examples/hello-nginx/docker-compose.yaml \
  --port 18080:80
```

### KMS bootstrap does not finish

Check the VMM service and the KMS CVM logs:

```bash
sudo journalctl -u dstack-vmm -n 200 --no-pager
dstack logs <kms-vm-id>
```

The KMS VM ID is printed by `dstackup install` when it creates or reuses the KMS CVM.

### Upgrading the local KMS to root epochs

Fresh `dstackup install` runs deploy KMS 0.6.6+ and automatically verify the KMS
bootstrap attestation before recording `kmsContractAddr` and `rootEpochs[0]` in
`auth-allowlist.json`. Bootstrap verification requires outbound network access
to the configured PCCS on TDX (default `https://pccs.phala.network`), AMD KDS
on SEV-SNP, and `download.dstack.org` if you boot a legacy TDX guest image
without `measurement.tdx.cbor`. On re-runs (including after a non-purge `dstackup destroy`, which keeps `auth-allowlist.json` and the
KMS VM disk), `dstackup install` reuses the existing KMS CVM and verifies that
it matches the active registered root epoch. When no KMS CVM exists, `dstackup
install` refuses in preflight to deploy a fresh KMS CVM against an allowlist
that already registers `rootEpochs` (clean up `auth-allowlist.json` or run
`dstackup destroy --purge` first; note that `--purge` deletes KMS keys).

Re-running `dstackup install` on an existing pre-0.6.6 local install preserves
the existing KMS CVM and keys, skips automatic root-epoch registration, and
prints a warning pointing to this section. Note that re-running `dstackup
install` does not upgrade an existing KMS CVM in place or restart an already
running `dstack-auth` unit. When upgrading an older local install manually,
restart the upgraded `dstack-auth` service together with the KMS upgrade, set
`kmsContractAddr` in the host's `auth-allowlist.json` to the KMS's attested app
ID, and register the verified bootstrap CA/k256 public keys in `rootEpochs`
(epoch zero). Use the bootstrap evidence to verify these keys; do not trust an
unauthenticated metadata response. Set `currentRootEpoch` to the active
registered epoch (initially zero). See
[root registration and rotation](deployment.md#rotating-kms-root-keys).

The Rust backend implements `/authorizeKms` and `/authorizeApp` with the same
registered-root requirement as the other backends. Missing registration denies key
release, and invalid epoch configuration returns HTTP 503. Legacy `/bootAuth/*`
routes remain available for bootstrap. Local compose/device allowlists apply to
all permitted historical roots; they are not the on-chain per-epoch matrices.

Application entries also accept `currentAppEpoch` (default zero). Keep this value
monotonic, restart the application after advancing it, and retain permissions for
historical keys needed during migration. `/app/:appId` exposes the current app
epoch; legacy app boot authorization is denied once it is nonzero. The Rust
backend uses the same normalized app ID lookup for policy and epoch selection.
