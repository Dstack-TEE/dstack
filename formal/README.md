# Formal proofs

Lean 4 models of security-relevant logic in the KMS, gateway and guest OS,
with machine-checked proofs. Core Lean only (no Mathlib).

```sh
cd formal && lake build
```

## Scope

| Module | Rust / Solidity modeled | Main results |
| --- | --- | --- |
| `Kms.RootEpoch` | `root_epoch.rs: chain_hashes`, `servable_epoch`, `authorized_epoch`, `ensure_handover_registered`, `DstackKms.sol` root epochs | contract invariants; the contract stores the Rust chain hashes; a served epoch binds the registered keys; rotation never collides with a pending epoch |
| `Kms.KeyDerivation` | `kms/src/crypto.rs`, key derivations in `main_service.rs` | HKDF inputs of distinct derivations never coincide, nor do the preimages of distinct signed messages |
| `Kms.RaTlsEncoding` | `ra-tls/src/api_v1.rs` | length-prefixed encodings are injective; derivation info and claims never collide |
| `Kms.KeyRelease` | `ensure_key_release_allowed`, `get_app_key`, `sign_cert`, handover | a released key implies every attestation, authorization, epoch and platform check passed; the self-authorization cache is per operation |
| `Kms.RpcQuorum` | `kms/auth-eth/index.ts: quorumTransport` (`agree`, `reached`) | with fewer than n faulty providers, an agreed answer is the honest one, n honest votes suffice, and a tag resolves to a block no higher than an honest provider has reached, and no lower when n honest providers answer; with 2n > m the answer is unique; with m/m one provider can hold the block back arbitrarily |
| `Gateway.Import` | `kv/import.rs` (#1604) | accepted instances are injective on IP and WireGuard key, carry no gateway key the node knows, are order-independent, and partition the input; nodes with equal KV contents that validate every record alike agree once their own keys have replicated; key squatting: counterexample without proof of possession, key binding stable if every record in the KV was registered with one (#1615, modeled abstractly) |
| `Gateway.IpAlloc` | `alloc_ip`, `valid_ip`, `release_ip` (#1605), `forget_instance`, reload, rebuild | allocation returns a free valid IP, none iff exhausted; a node never reissues the IP of a live instance it knows, even when shared during a conflict loser's grace period; equal KV contents give equal accepted sets if the nodes' own keys have replicated, every IP comes from a node's pool, every `reg_time` is within the drift bound and `PoolsClear` holds (an assumption; #1606 only warns) |
| `Gateway.CertLock` | `kv/mod.rs: try_acquire_lock`, `release_lock`, `lease_still_held` (#1599–#1601) | single-node ownership under any clock and force releases; single-node exclusion with a monotone clock and no force release; cross-node, a release loses to the lease of a node that took over the expired one, and a lease-guarded commit to that node's later writes (its clock monotone and within the drift bound, overwritten entries stamped at least two ticks before the deadline); limitations: replication gap, skew beyond the drift bound, cross-node force release |
| `Gateway.PortPolicy`, `CertStore`, `Ingress`, `HealthCheck` | `port_policy.rs`, `cert_store.rs` (#1603), `parse_dst_info`, `apply_hysteresis`, backend selection | port policy fails closed while a registered instance's policy is unknown; wildcards cover exactly one non-empty label; canonical port spelling; hysteresis and selection soundness |
| `Gateway.Sni`, `MsgpackSkip` | `proxy/sni.rs` (#1602), `kv/compat.rs: skip_value` | the SNI lies within every declared enclosing block; `skip_value` stays in bounds and skips exactly one value |
| `Guest.EventLog` | `cc-eventlog/src/runtime_events.rs`, `tdx.rs: validate_v2_preimages` | V1 preimages are injective for colon-free names (`RuntimeEvent::validate`); V2 JSON is injective; replay binds a log of validated events |
| `Guest.BootTrace` | `dstack-util/src/system_setup.rs` boot sequence | event order; keys requested only after `boot-mr-done`; the key provider, storage options, allowed env names and identity values the steps use are the measured ones |
| `Guest.MrConfig`, `InstanceId`, `EnvFile`, `Policy` | `mr_config.rs`, `config_id_verifier.rs`, instance-id derivation, `parse_env_file.rs`, compose requirement checks | injective config-id encodings; instance-id preimages injective only for seeds of equal length; exact verifier acceptance conditions; env values without newlines round-trip; fail-closed checks |
| `Guest.ValueSpec` | `value-spec/src/lib.rs`: the `int` parser, the bound comparison of `range`, `has_int`, `ValueSpec::matches` for `int` specs | an accepted integer text is the one canonical spelling of an `i128`, and the length limit rejects none; an `int` spec accepts exactly the values inside its ranges; only empty ranges are rejected, and an accepted `int` range is never empty; the `float` grammar, the spec syntax and regexes are not modeled |
| `Vmm.Lifecycle`, `Safety`, `Traces` | `vmm/src/app.rs` (start, stop, removal, reloads, guest power-off, auto-restart), `main_service.rs` RPCs, `app/workdir.rs`, `supervisor.rs: deploy` (#1609–#1614, #1616, #1617) | one VM id, async ops as steps between awaits, crash and boot reload: no deploy once a removal holds the lock (a deploy can land while the id is merely claimed, by design); one running QEMU process per id; an acknowledged stop sticks until an explicit start; deletion only with no QEMU running and netd released; recovery stops only marked or missing workdirs; reload never removes a VM being created; power-off never cancels a later start; traces replay the bugs #1609, #1610, #1611, #1616 and #1617 fix |

Each module header lists the functions it mirrors, its assumptions, and what it
leaves out. Several Rust unit tests are restated as `example`s.

## Trust base

- Models are written by hand from the code, not extracted. A change to the
  modeled Rust or Solidity code should update the model.
- Hash, KDF and signature functions are parameters. Idealized properties such
  as injectivity (standing in for collision resistance) are explicit theorem
  hypotheses, never axioms.
- CI rejects `sorry`, `axiom`, `native_decide` and unchecked code; warnings are
  errors.
