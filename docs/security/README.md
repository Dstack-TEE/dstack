# Security Documentation

Use these resources to understand dstack's trust model, production requirements, audit history, and public security report status.

## Resources

- [Security Model](./security-model.md) - threat model, trust boundaries, and verifier checklist
- [Security Best Practices](./security-best-practices.md) - production hardening for KMS, gateway, and VMM deployments
- [App Key Compromise Recovery](./app-key-compromise-recovery.md) - containment and identity replacement when app keys may be disclosed
- [Security Audit](./dstack-audit.pdf) - zkSecurity audit report
- [Formal Verification](./formal-verification.md) - what we prove about key release, key rotation, and governance, and where the proofs stop
- [Public Security Reports](./public-security-reports.md) - status of already-public reports and findings
- [CVM Boundaries](./cvm-boundaries.md) - data exchanged across the CVM, host, KMS, and gateway
- [Post-Quantum Readiness](./post-quantum.md) - which cryptography is post-quantum today and the migration plan for the rest

## Report a Vulnerability

Do not disclose exploitable vulnerabilities in public GitHub issues. Use the private reporting path in [SECURITY.md](../../SECURITY.md). If GitHub private reporting is unavailable, contact security@phala.network.
