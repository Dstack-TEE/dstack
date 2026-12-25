# dstack Usage Guide

> **This guide is for self-hosted deployments** on your own TDX hardware. For cloud deployments, see [Quickstart](./quickstart.md).

This guide covers deploying and managing applications on self-hosted dstack infrastructure. For initial setup, see the [Deployment Guide](./deployment.md).

You can manage VMs via the VMM dashboard or [CLI](./vmm-cli-user-guide.md).

## Deploy an App

Open the dstack-vmm webpage [http://localhost:9080](http://localhost:9080) (change the port according to your configuration) on your local machine to deploy a `docker-compose.yaml` file:

<div align="center">
<img src="./assets/vmm.png" alt="VMM Interface" height="400">
</div>

After the container is deployed, it should take some time to start the CVM and the containers. Time would vary depending on your workload.

- **[Logs]**: Click this button to view the CVM logs and monitor container startup progress
- **[Dashboard]**: Once the container is running, click this button to view container information and logs, as far as `[cvm.guest_agent_api]` grants the dashboard scopes to anonymous callers; see [Guest Agent API access control](./guest-api-auth.md). (Note: This button is only visible when dstack-gateway is enabled. If disabled, you'll need to add a port mapping to port 8090)

<div align="center">
<img src="./assets/guest-agent.png" alt="Guest Agent Dashboard" height="300">
</div>

## Pass Secrets to Apps

When deploying a new App, you can pass private data via Encrypted Environment Variables. These variables can be referenced in the docker-compose.yaml file as shown below:

<div align="center">
<img src="./assets/secret.png" alt="Secret Management" height="300">
</div>

The environment variables will be encrypted on the client-side and decrypted in the CVM before being passed to the containers.

## Access the App

Once your app is deployed and listening on an HTTP port, you can access it through dstack-gateway's public domain using these ingress mapping rules:

- `<id>[-[<port>][s|g]].<base_domain>` maps to port `<port>` in the CVM

**Examples:**

- `3327603e03f5bd1f830812ca4a789277fc31f577-8080.test0.dstack.org` - port `8080` (TLS termination to any TCP)
- `3327603e03f5bd1f830812ca4a789277fc31f577-8080g.test0.dstack.org` - port `8080` (TLS termination with HTTP/2 negotiation)
- `3327603e03f5bd1f830812ca4a789277fc31f577-8080s.test0.dstack.org` - port `8080` (TLS passthrough to any TCP)

The `<id>` can be either the app ID or instance ID. When using the app ID, the load balancer will select one of the available instances. Adding an `s` suffix enables TLS passthrough to the app instead of terminating at dstack-gateway. Adding a `g` suffix enables HTTPS/2 with TLS termination for gRPC applications.

**Note:** If dstack-gateway is disabled, you'll need to use port mappings configured during deployment to access your application via the host's IP address and mapped ports.

For development images (`dstack-dev-x.x.x`), you can SSH into the CVM for inspection. The image accepts only public keys and ships none, so authorize yours from an `init_script` in `app-compose.json`:

```bash
# /root is read-only, so mount a tmpfs over its .ssh directory
mount -t tmpfs -o mode=700 tmpfs /root/.ssh
echo "ssh-ed25519 AAAA... you@example.com" > /root/.ssh/authorized_keys
```

```bash
# Find the CVM wg IP address in the dstack-vmm dashboard
ssh root@10.0.3.2
```

## Get Attestation Evidence in Containers

Most applications should use the dstack socket to get attestation evidence from inside a container.

**1. Mount the socket in your Compose file**

```yaml
version: '3'
services:
  nginx:
    image: nginx:latest
    volumes:
      - /var/run/dstack.sock:/var/run/dstack.sock
    ports:
      - "8080:80"
    restart: always
```

**2. Execute the quote request command**

```bash
# The argument report_data accepts binary data encoding in hex string.
# The report_data passed to the underlying TEE is padded to 64 bytes.
curl --unix-socket /var/run/dstack.sock http://localhost/GetQuote?report_data=0x1234deadbeef | jq .
```

`GetQuote` needs Intel TDX. On platforms without it (AMD SEV-SNP, AWS Nitro) it
returns an error. On GCP Confidential VMs it answers, but with the TDX quote
alone -- GCP's verification also binds a vTPM quote, which this response has no
field for, so a verifier that takes it at face value checks less than it should.

`Attest` is the replacement in both cases. It returns a platform-adaptive
attestation carrying whatever evidence the platform actually produces:

```bash
curl --unix-socket /var/run/dstack.sock http://localhost/Attest?report_data=0x1234deadbeef | jq .
```

For advanced compatibility with unmodified binaries that expect native Linux TEE interfaces such as `/dev/tdx_guest`, `/dev/sev-guest`, or configfs-tsm, see [Advanced Native TEE Interfaces in Containers](./native-tee-interfaces.md).

## Container Logs

If the app sets `public_logs` in `app-compose.json`, the guest agent serves container logs on port 8090 to callers with the `guest:logs` [scope](./guest-api-auth.md#scopes). A browser sends no token, so the log links on the CVM's `dashboard` page need that scope in the host's `anonymous_scopes`. With curl you can send a token:

```bash
curl -H 'Authorization: Bearer <token>' \
  'https://<appid>-8090.<the domain you set for dstack-gateway>/logs/<container name>?since=0&until=0&follow=true&text=true&timestamps=true&bare=true'
```

Replace `<token>`, `<appid>` and `<container name>` with actual values. The answer is 401 without the scope and 404 without `public_logs`. Available parameters:

| Parameter | Description |
|-----------|-------------|
| `since=0` | Starting Unix timestamp for log retrieval |
| `until=0` | Ending Unix timestamp for log retrieval |
| `follow` | Enables continuous log streaming |
| `text` | Returns human-readable text instead of base64 encoding |
| `timestamps` | Adds timestamps to each log line |
| `bare` | Returns the raw log lines without json format |

**Example response:**
```bash
$ curl 'http://0.0.0.0:9190/logs/zk-provider-server?text&timestamps'
{"channel":"stdout","message":"2024-09-29T03:05:45.209507046Z Initializing Rust backend...\n"}
{"channel":"stdout","message":"2024-09-29T03:05:45.209543047Z Calling Rust function: init\n"}
{"channel":"stdout","message":"2024-09-29T03:05:45.209544957Z [2024-09-29T03:05:44Z INFO  rust_prover] Initializing...\n"}
{"channel":"stdout","message":"2024-09-29T03:05:45.209546381Z [2024-09-29T03:05:44Z INFO  rust_prover::groth16] Starting setup process\n"}
```

## TLS Passthrough with Custom Domain

dstack-gateway supports TLS passthrough for custom domains.

See the example [here](https://github.com/Dstack-TEE/dstack-examples/tree/main/custom-domain/dstack-ingress) for more details.

## Upgrade an App

Go to the dstack-vmm webpage, click the **[Upgrade]** button, select or paste the compose file you want to upgrade to, and click the **[Upgrade]** button again. The app id does not change after the upgrade. Stop and start the app to apply the upgrade.
