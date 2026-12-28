<!--
SPDX-FileCopyrightText: © 2026 Phala Network <dstack@phala.network>

SPDX-License-Identifier: Apache-2.0
-->

# dstack-api-auth

Shared authentication primitives for dstack HTTP and RPC administration APIs.

HTTP integrations support:

- `Authorization: Bearer <token>`;
- the shared `X-Admin-Token` header used by Gateway and VMM;
- `Authorization: Basic ...` backed by a bcrypt Apache htpasswd file;
- optional GET-only `?token=` links for the Gateway and VMM dashboards.

Generate a compatible password file with:

```bash
htpasswd -B -c /etc/dstack/admin.htpasswd admin
```

Gateway's existing token configuration and environment variables remain
supported. VMM's existing `[auth] enabled` and `tokens` fields remain supported;
when enabled, authentication now covers the complete externally listening
Rocket server. The separate VMM host-vsock server is intentionally unaffected.

The KMS admin listener uses the same authentication, without `?token=` links.
Its token can also be configured as a SHA-256, `listeners.admin.auth_token_hash`.
The public KMS application APIs are not placed behind operator HTTP Basic auth.
