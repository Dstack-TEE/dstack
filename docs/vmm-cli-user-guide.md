# VMM CLI User Guide

> **This guide is for self-hosted deployments** on your own TDX hardware. For cloud deployments, see [Quickstart](./quickstart.md).

Welcome to the **VMM CLI**! This tool helps you manage CVMs in the dstack platform.

## Table of Contents

- [Getting Started](#getting-started)
- [Basic Commands](#basic-commands)
- [VM Management](#vm-management)
- [Application Deployment](#application-deployment)
- [Security Features](#security-features)
- [Advanced Usage](#advanced-usage)
- [Troubleshooting](#troubleshooting)

## Getting Started

### Prerequisites

Before using the VMM CLI, ensure you have:
- Python 3.6 or higher installed
- Access to a dstack-vmm server
- Required Python packages (cryptography, eth_keys, eth_utils)

### Installation

The VMM CLI is a single Python script (`vmm-cli.py`) that you can run directly:

```bash
./vmm-cli.py --help
```

### Basic Configuration

By default, the CLI connects to `http://localhost:8080`. You can configure the server URL in several ways:

### Server URL Configuration

#### Environment Variable (Recommended)

Set the `DSTACK_VMM_URL` environment variable:

```bash
# Set for current shell session
export DSTACK_VMM_URL=http://your-server:8080
./vmm-cli.py lsvm
```

#### Command Line Argument

Override the environment variable or default with `--url`:

```bash
./vmm-cli.py --url http://your-server:8080 <command>
```

#### Unix Domain Sockets

For local Unix socket connections:
```bash
# Via environment variable
export DSTACK_VMM_URL=unix:/path/to/socket

# Via command line
./vmm-cli.py --url unix:/path/to/socket <command>
```

**Priority Order:** Command line `--url` > `DSTACK_VMM_URL` environment variable > default `http://localhost:8080`

For an `https://` URL (a TLS-terminating proxy in front of the VMM), the
certificate is verified against the system CA store. Point `SSL_CERT_FILE` at
your own CA for a private certificate. `--insecure` skips verification, and then
anyone on the path can read the credentials sent with each request.

### Authentication

When the dstack-vmm server has `[auth] enabled = true`, the token now guards the
*entire* management surface (listing/creating/stopping VMs, deploys, logs, and
the web UI) — not just the logs endpoint. Provide credentials in one of two
forms.

#### Bearer token (Recommended)

Pass the VMM API token directly; it is sent as `Authorization: Bearer <token>`.

```bash
# your VMM API token. `dstackup install` writes it to
# <config-dir>/vmm-auth-token (default /etc/dstack/vmm-auth-token) — and the
# local `dstack` CLI reads it automatically; a manual setup (see the VMM
# configuration tutorial) stores it at ~/.dstack/secrets/vmm-auth-token.
export DSTACK_VMM_TOKEN=$(cat /etc/dstack/vmm-auth-token)
./vmm-cli.py lsvm

# or as a flag
./vmm-cli.py --token "$DSTACK_VMM_TOKEN" lsvm
```

#### HTTP Basic

The server also accepts HTTP Basic, where the password may be the shared token
(any username, e.g. `admin`) or an entry in the server's `htpasswd_file`.

```bash
export DSTACK_VMM_AUTH_USER=admin
export DSTACK_VMM_AUTH_PASSWORD=$(cat /etc/dstack/vmm-auth-token)
./vmm-cli.py lsvm

# or as flags
./vmm-cli.py --auth-user admin --auth-password "$DSTACK_VMM_AUTH_PASSWORD" lsvm
```

**Note:** A bearer token takes precedence over Basic when both are set. For each
setting, command-line flags take precedence over environment variables, which
take precedence over the config file. Setting only one half of a Basic
credential (e.g. `DSTACK_VMM_AUTH_PASSWORD` without `DSTACK_VMM_AUTH_USER`) is
rejected with an error rather than silently sending an unauthenticated request.


## Basic Commands

### List Virtual Machines

View all your VMs and their current status:

```bash
# Basic list
./vmm-cli.py lsvm

# Detailed view with configuration info
./vmm-cli.py lsvm -v
```

This shows VM ID, App ID, Name, Status, and Uptime. The verbose mode adds vCPU, Memory, Disk, Image, and GPU assignment information.

### List Available Images

See what VM images you can deploy:

```bash
./vmm-cli.py lsimage
```

### List Available GPUs

Check what GPU resources are available:

```bash
./vmm-cli.py lsgpu
```

This command shows available GPU slots, their descriptions, and availability status. GPU information is also displayed in the GPUs column when using `./vmm-cli.py lsvm -v`.

#### GPU Display in VM Listings

When using the verbose list command (`lsvm -v`), the GPUs column will show:
- **"All GPUs"** - when the VM is configured with `--ppcie` mode (all available GPUs)
- **"0a:00.0, 1a:00.0"** - specific GPU slot assignments when using `--gpu` flags
- **"-"** - when no GPUs are assigned to the VM

Example output:
```
┌──────────────────────┬─────────┬──────────┬─────────┬─────────┬──────┬─────────┬───────┬─────────────┬────────────────────┐
│ VM ID                │ App ID  │ Name     │ Status  │ Uptime  │ vCPU │ Memory  │ Disk  │ Image       │ GPUs               │
├──────────────────────┼─────────┼──────────┼─────────┼─────────┼──────┼─────────┼───────┼─────────────┼────────────────────┤
│ abc123...            │ xyz789  │ ml-model │ running │ 2h 30m  │ 8    │ 32GB    │ 500GB │ dstack-0.5.3│ 18:00.0, 9a:00.0  │
│ def456...            │ uvw012  │ web-app  │ running │ 1h 15m  │ 2    │ 4GB     │ 50GB  │ dstack-0.5.3│ -                  │
│ ghi789...            │ rst345  │ ai-train │ running │ 45m     │ 16   │ 64GB    │ 1TB   │ dstack-0.5.3│ All GPUs           │
└──────────────────────┴─────────┴──────────┴─────────┴─────────┴──────┴─────────┴───────┴─────────────┴────────────────────┘
```

## VM Management

### Starting and Stopping VMs

```bash
# Start a VM
./vmm-cli.py start <vm-id>

# Gracefully stop a VM
./vmm-cli.py stop <vm-id>

# Force stop a VM
./vmm-cli.py stop -f <vm-id>
```

### Viewing VM Logs

Monitor your VM's output:

```bash
# Show last 20 lines of logs
./vmm-cli.py logs <vm-id>

# Show last 50 lines
./vmm-cli.py logs <vm-id> -n 50

# Follow logs in real-time (like tail -f)
./vmm-cli.py logs <vm-id> -f
```

Press `Ctrl+C` to stop following logs.

### Removing VMs

When you're done with a VM:

```bash
./vmm-cli.py remove <vm-id>
```

**⚠️ Warning:** This permanently deletes the VM and all its data!

## Application Deployment

Deploying applications involves two main steps: creating an app compose file and deploying the VM.

### Step 1: Create App Compose File

First, create an application composition file that describes your application:

```bash
./vmm-cli.py compose \
  --name "my-web-app" \
  --docker-compose ./docker-compose.yml \
  --output ./app-compose.json
```

#### App Compose Options

- `--name`: Friendly name for your application
- `--docker-compose`: Path to your Docker Compose file
- `--prelaunch-script`: Optional script to run before starting containers. It runs after dockerd, so containers restored by a Docker restart policy may already be running; do not put security gates here (see [security best practices](./security/security-best-practices.md#security-semantics-must-not-depend-on-pre_launch_script-running-first))
- `--init-script`: Optional Bash script to run before dockerd starts. Repeat it for up to 5 scripts, which run in order; several scripts set `manifest_version` to `"3"`, which guests before 0.6.0 reject. For a one-line script, Bash process substitution saves a file: `--init-script <(echo 'sysctl -w net.core.somaxconn=4096')`
- `--kms`: Enable Key Management Service for secrets
- `--gateway`: Enable dstack-gateway for external access
- `--local-key-provider`: Use local key provider
- `--public-logs`: Make logs publicly accessible
- `--public-sysinfo`: Make system info publicly accessible
- `--env-file`: File with environment variables to encrypt
- `--env-spec`: Allow an environment variable, as `NAME`, or also constrain its value, as `NAME: SPEC`, e.g. `--env-spec 'PORT: int(1..=65535)'`; repeat for more variables. See [environment value specs](./security/cvm-boundaries.md#environment-value-specs). Variables of `--env-file` that no `--env-spec` names are allowed without a spec
- `--no-instance-id`: Disable unique instance identification
- `--no-storage-discard`: Keep deleted data-disk blocks instead of returning them to the host. Required by `deploy --disk-prealloc falloc|full`, and it also keeps filesystem allocation and deletion patterns from the host. The cost is that the image only ever grows: space freed inside the guest is never given back

#### Example with Security Features

```bash
./vmm-cli.py compose \
  --name "secure-app" \
  --docker-compose ./docker-compose.yml \
  --kms \
  --gateway \
  --env-file ./secrets.env \
  --output ./app-compose.json
```

### Step 2: Deploy the VM

Deploy your application with the compose file:

```bash
./vmm-cli.py deploy \
  --name "my-app-vm" \
  --image "dstack-0.5.3" \
  --compose ./app-compose.json \
  --vcpu 2 \
  --memory 2G \
  --disk 50G
```

#### Deployment Options

- `--name`: VM instance name
- `--image`: Base VM image to use
- `--compose`: Path to your app-compose.json file
- `--vcpu`: Number of virtual CPUs (default: 1)
- `--memory`: Memory size (e.g., 1G, 512M, 2048M)
- `--disk`: Disk size (e.g., 20G, 100G)
- `--disk-prealloc`: Preallocate the disk on the host: `off`, `metadata`, `falloc` or `full`. Omitting it uses the node's `cvm.disk_prealloc`, which ships as `off`. `falloc` reserves the full size up front, so a host that is out of space fails the VM's first start instead of leaving the guest to hit ENOSPC mid-run; `full` also zeroes it, which takes as long as writing the whole disk. The disk is created on first start, not at deploy time, so this is where the reservation -- and any failure to make it -- shows up. The VMM's `cvm.disk_prealloc` provides the default.

  `falloc` and `full` reserve host blocks and therefore require `storage_discard: false` in the compose file (`compose --no-storage-discard`), because a guest that may discard returns the reserved blocks to the host on its first trim. Deploying either with discard still enabled is rejected:

  ```
  disk preallocation (falloc) reserves host blocks, so app-compose must set
  storage_discard = false; either turn discard off in the compose file, or redeploy
  with disk_prealloc = "off" or "metadata" -- the mode is fixed at deployment
  ```

  Editing app-compose changes its hash and so the app id, which for a KMS-backed app means another on-chain whitelist entry. `metadata` reserves no data blocks, needs no compose change, and is left alone by this check.
- `--port`: Port mappings (see Port Mapping section)
- `--gpu`: GPU assignments
- `--ppcie`: Enable PPCIE mode (attach ALL available GPUs and NVSwitches)
- `--env-file`: Environment variables file
- `--sealed-env-version`: Encryption format of `--env-file`. The default, `2`, is post-quantum. If the image or KMS does not support it, the command fails rather than fall back; pass `1` for an image or KMS without version 2, or `0` (legacy X25519) for one without SealedEnv, such as images before 0.6.4. See [SealedEnv](./sealed-env.md#image-compatibility)
- `--user-config`: Path to user config file (will be placed at `/dstack/.host-shared/.user-config` in the CVM)
- `--kms-url`: KMS server URL
- `--gateway-url`: Gateway server URL
- `--stopped`: Create VM in stopped state (requires dstack-vmm >= 0.5.4)
- `--launch-ticket-file`: File holding the launch ticket the guest presents to the KMS (see below)
- `--app-epoch`: Pin the app key epoch the guest requests from the KMS; `update --app-epoch N` changes the pin and `update --no-app-epoch` removes it (see [app key epochs](app-key-epochs.md#measurement))

#### Launch Tickets

When the app's `DstackApp` contract requires a launch ticket, the KMS releases
keys only to a CVM presenting a ticket whose hash the contract allows. Create a
fresh ticket per deployment, allow its hash on chain, and deploy with it:

```bash
./vmm-cli.py launch-ticket new ./prod.ticket   # writes the ticket (mode 0600), prints its hash
# addLaunchTicket(<hash>, "prod") on the DstackApp contract, then:
./vmm-cli.py deploy ... --launch-ticket-file ./prod.ticket
```

`launch-ticket hash FILE` prints the hash of an existing ticket, for
`addLaunchTicket` or, for a KMS onboarding ticket, `addKmsLaunchTicket`. A KMS
takes its ticket in the `Onboard` request rather than from
`--launch-ticket-file`, so deploy a KMS CVM without it. `update
--launch-ticket-file FILE` replaces the ticket of a VM and `update
--no-launch-ticket` removes it. The VMM keeps the ticket and writes it to the
guest's sys-config at every boot; it returns only its hash, which `info` shows.
The host holds the ticket, so remove that hash from the contract once the host
stops serving the app. Tickets need dstack-vmm, the KMS and the auth backend at
0.6.5 or later, and a guest OS at 0.6.5 or later, or 0.5.15 or later on 0.5.x.
See
[launch tickets](../dstack/kms/README.md#launch-tickets).

#### Port Mapping

Expose services running in your VM:

```bash
# Format: protocol:host_port:vm_port
--port tcp:8080:80

# Format: protocol:host_address:host_port:vm_port
--port tcp:127.0.0.1:8080:80

# Multiple ports
--port tcp:8080:80 --port tcp:8443:443

# Pin a mapping to one NIC: protocol[:host_address]:host_port:vm_port@<nic>
# Without @<nic> the mapping enters through the first user-mode NIC. A VM
# with no user-mode NIC has no backend that can publish the mapping.
--port tcp:0.0.0.0:8443:443@0
```

#### GPU Assignment

The VMM CLI supports two GPU attachment modes:

##### Specific GPU Assignment

Assign individual GPUs by their slot identifiers:

```bash
# Single GPU
--gpu "0a:00.0"

# Multiple specific GPUs
--gpu "0a:00.0" --gpu "1a:00.0" --gpu "2a:00.0"
```

You can find the slot identifiers by running `./vmm-cli.py lsgpu`.

##### PPCIE (Protected PCIe) Mode

To run the CVM in PPCIE mode, use the `--ppcie` flag. This will attach ALL available GPUs and NVSwitches to the CVM.

```bash
# Enable PPCIE (Protected PCIe) mode - attach ALL available GPUs and NVSwitches
--ppcie
```

**Important Notes:**
- `--ppcie` takes precedence over individual `--gpu` specifications
- Use `./vmm-cli.py lsgpu` to see available GPU slots before assignment
- PPCIE mode (`--ppcie`) provides the best performance for GPU-intensive workloads in a CVM

#### Testing Your Deployment

After successful deployment, verify your VM is running correctly:

```bash
# Check if your VM appears in the list
./vmm-cli.py lsvm -v

# Monitor the startup process
./vmm-cli.py logs <vm-id> -f
```

#### Complete Deployment Examples

##### Simple Web Application (Local Development)

```bash
# Connect to local VMM instance
export DSTACK_VMM_URL=http://127.0.0.1:12000

# If authentication is required
export DSTACK_VMM_TOKEN=$(cat ~/.dstack/secrets/vmm-auth-token)

# Create a basic docker-compose.yml
cat > docker-compose.yml << 'EOF'
version: '3.8'
services:
  web:
    image: nginx:alpine
    ports:
      - "80:80"
EOF

# Create app compose file
./vmm-cli.py compose \
  --name "test-webapp" \
  --docker-compose ./docker-compose.yml \
  --output ./app-compose.json

# Deploy the VM
./vmm-cli.py deploy \
  --name "test-vm" \
  --image "dstack-dev-0.5.3" \
  --compose ./app-compose.json \
  --vcpu 2 \
  --memory 4G \
  --disk 30G

# Verify deployment
./vmm-cli.py lsvm -v
```

##### Web Server with Specific GPUs

```bash
./vmm-cli.py deploy \
  --name "web-server" \
  --image "dstack-0.5.3" \
  --compose ./app-compose.json \
  --vcpu 4 \
  --memory 4G \
  --disk 100G \
  --port tcp:8080:80 \
  --port tcp:8443:443 \
  --gpu "0" --gpu "1" \
  --env-file ./production.env \
  --kms-url http://kms-server:9000
```

##### High-Performance ML Workload with All GPUs

```bash
# Set VMM URL via environment
export DSTACK_VMM_URL=http://ml-cluster:8080

# Deploy with all GPUs in PPCIE mode
./vmm-cli.py deploy \
  --name "ml-training" \
  --image "pytorch:latest" \
  --compose ./ml-app-compose.json \
  --vcpu 16 \
  --memory 32G \
  --disk 500G \
  --ppcie \
  --hugepages \
  --pin-numa \
  --env-file ./ml-secrets.env
```

##### VM with User Configuration and Stopped State

```bash
# Create a user configuration file
cat > user-config.json << EOF
{
  "timezone": "UTC",
  "locale": "en_US.UTF-8",
  "custom_settings": {
    "debug_mode": false,
    "log_level": "INFO"
  }
}
EOF

# Deploy VM in stopped state with user config
./vmm-cli.py deploy \
  --name "configured-vm" \
  --image "dstack-0.5.4" \
  --compose ./app-compose.json \
  --vcpu 4 \
  --memory 8G \
  --disk 100G \
  --user-config ./user-config.json \
  --stopped

# The VM is created but not started - start it manually when ready
./vmm-cli.py start configured-vm
```

**Note:** The `--stopped` flag is useful for:
- Pre-staging VMs for later use
- Preparing VMs with specific configurations before startup

### Environment Variable Encryption

The VMM CLI automatically encrypts sensitive environment variables before sending them to the server.

#### Creating Environment Files

Create a `secrets.env` file with your variables:

```bash
# secrets.env
DATABASE_URL=postgresql://user:pass@db:5432/myapp
API_KEY=secret-api-key-12345
JWT_SECRET=your-jwt-secret-here
```

Lines starting with `#` are ignored as comments.

#### Using Encrypted Variables

```bash
# During compose creation
./vmm-cli.py compose \
  --name "my-app" \
  --docker-compose ./docker-compose.yml \
  --env-file ./secrets.env \
  --kms \
  --output ./app-compose.json

# During deployment
./vmm-cli.py deploy \
  --name "my-app-vm" \
  --image "dstack-0.5.3" \
  --compose ./app-compose.json \
  --env-file ./secrets.env
```

### KMS (Key Management Service)

KMS provides secure key management and CVM execution verification.

#### Trusted KMS Public Key Whitelist

Manage trusted KMS public keys for enhanced security:

```bash
# List current trusted KMS public keys
./vmm-cli.py kms list

# Add a trusted KMS public key
./vmm-cli.py kms add 0x1234567890abcdef...

# Remove a trusted KMS public key
./vmm-cli.py kms remove 0x1234567890abcdef...
```

The whitelist is stored in `~/.dstack-vmm/kms-whitelist.json`; set `DSTACK_VMM_KMS_WHITELIST_PATH` to use a different file.

After a KMS root rotation, first remove the old signer with `kms remove`, then
add the new one with `kms add`. The whitelist is a flat set and the CLI cannot
tell which epoch is current, so a signer left in it stays trusted: anyone
holding the rotated, possibly leaked, root can sign env public keys that the
CLI accepts, whatever root epoch the response claims.

### Updating Running VMs

#### Update User Configuration

```bash
./vmm-cli.py update-user-config <vm-id> ./new-config.json
```

#### Update Port Mapping

Update port mappings for an existing VM:

```bash
./vmm-cli.py update-ports <vm-id> --port tcp:8080:80 --port tcp:8443:443
```

#### Update Multiple Aspects at Once

Use the all-in-one `update` command to update multiple VM aspects in a single operation:

```bash
# Update resources (requires VM to be stopped)
./vmm-cli.py update <vm-id> \
  --vcpu 4 \
  --memory 8G \
  --disk 100G \
  --image "dstack-0.5.4"

# Update application configuration
./vmm-cli.py update <vm-id> \
  --compose ./new-app-compose.json \
  --env-file ./new-secrets.env \
  --user-config ./new-config.json

# Update networking and GPU
./vmm-cli.py update <vm-id> \
  --port tcp:8080:80 \
  --port tcp:8443:443 \
  --gpu "18:00.0" --gpu "2a:00.0"

# Detach all GPUs from a VM
./vmm-cli.py update <vm-id> --no-gpus

# Remove all port mappings from a VM
./vmm-cli.py update <vm-id> --no-ports

# Update everything at once
./vmm-cli.py update <vm-id> \
  --vcpu 8 \
  --memory 16G \
  --disk 200G \
  --compose ./new-app-compose.json \
  --env-file ./new-secrets.env \
  --port tcp:8080:80 \
  --ppcie
```

**Available Options:**
- **Resource changes** (requires VM to be stopped): `--vcpu`, `--memory`, `--disk`, `--image`
- **Application updates**: `--compose` (an app-compose.json made by `compose`, sent unchanged), `--env-file`, `--user-config`. To change the Docker Compose file, scripts or swap, run `compose` again and pass its output. `--env-file` refuses variables missing from the compose's `allowed_envs` and an `APP_LAUNCH_TOKEN` that does not match its `launch_token_hash`; pass a compose made with the same `--env-file`
- **Networking** (mutually exclusive):
  - `--port <mapping>` (can be used multiple times)
  - `--no-ports` (remove all port mappings)
  - _No port flag: port configuration remains unchanged_
- **GPU** (mutually exclusive):
  - `--gpu <slot>` (can be used multiple times for specific GPUs)
  - `--ppcie` (attach all available GPUs)
  - `--no-gpus` (detach all GPUs)
  - _No GPU flag: GPU configuration remains unchanged_
- **Environment encryption**: `--sealed-env-version` selects the format of `--env-file`, as for `deploy`
- **KMS**: `--kms-url` replaces the VM's KMS URLs and also encrypts `--env-file`; `--kms-encrypt-url` only encrypts `--env-file` and leaves the KMS URLs as they are

**Notes:**
- Resource changes (vCPU, memory, disk, image) require the VM to be stopped
- Application updates can be applied to running VMs
- Port and GPU options are mutually exclusive within their groups
- If no flag is specified for ports or GPUs, those configurations remain unchanged

### Performance Optimization

#### NUMA Pinning

For better performance on multi-socket systems:

```bash
./vmm-cli.py deploy \
  --name "high-perf-vm" \
  --image "dstack-0.5.3" \
  --compose ./app-compose.json \
  --pin-numa
```

#### Huge Pages

Enable huge pages for memory-intensive applications:

```bash
./vmm-cli.py deploy \
  --name "memory-intensive-vm" \
  --image "dstack-0.5.3" \
  --compose ./app-compose.json \
  --hugepages
```

### Size Specifications

The CLI accepts human-readable size formats:

#### Memory Sizes
- `1G` or `1GB` = 1024 MB
- `512M` or `512MB` = 512 MB
- `2T` or `2TB` = 2,097,152 MB

#### Disk Sizes
- `50G` or `50GB` = 50 GB
- `1T` or `1TB` = 1024 GB

## Troubleshooting
#### VM Won't Start

1. Check VM logs: `./vmm-cli.py logs <vm-id>`
2. Verify image exists: `./vmm-cli.py lsimage`
3. Check resource availability: `./vmm-cli.py lsgpu`

#### Port Mapping Problems

Ensure ports are not already in use:
```bash
# Check if port is available
netstat -tuln | grep :8080
```

### Getting Help

- Use `--help` with any command for detailed options
- Check the server logs for additional error information
- Verify your Docker Compose file is valid before creating the app compose
- Use `./vmm-cli.py lsgpu` to see available GPU slots and their status
- Set `DSTACK_VMM_URL` environment variable to avoid typing `--url` repeatedly

### Error Messages

#### "API call failed"
- Check server URL and connectivity
- Verify server is running and accessible

#### "Invalid signature"
- Add the signer to your trusted whitelist
- Or confirm to proceed with untrusted signer

#### "VM not found"
- Use `./vmm-cli.py lsvm` to verify VM ID
- Check if VM was removed
