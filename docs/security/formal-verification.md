# Formal Verification

A small amount of dstack logic decides who gets keys. That covers which key the KMS releases, to whom, and at which epoch. It also covers what a guest measures before it asks for that key, and which node owns a certificate or an IP in the gateway. A bug in this logic would undo the hardware's guarantees, so we check it with machine-checked proofs and exhaustive model checking, not only tests.

We use three tools, each where it fits best. Lean proves properties of the core logic for every input. TLA+ explores every interleaving of the key rotation protocol, including crashes in the middle of it. Halmos checks the on-chain governance contracts against their specification, with every argument symbolic.

## Lean proofs of the core logic

The [`formal/`](../../formal/) directory holds Lean 4 models of the KMS, gateway, guest OS and VMM code, with about 500 machine-checked theorems. Some of the results:

- **Key release.** If the KMS releases app keys, signs an app certificate or hands over its root keys, every attestation, authorization, epoch and platform check passed for that request. Two different KMS key derivations never feed the same input to HKDF. The [key claims](../guest-api-v1.md#link-0-the-key-claim) of guest API v1 have an injective encoding, so one claim can't be read as another.
- **Boot measurement.** At boot, the guest requests keys only after it has measured its app ID, compose file and instance ID, and mounts the data disk only with the encryption and filesystem options it has measured. As long as no [V1 runtime event](./security-best-practices.md#runtime-event-log-v2-policies) has a colon in its name, no two events share an encoding, so a log that replays to the quoted measurement is the log that was recorded.
- **Gateway state.** A node never allocates the IP of a live instance it knows, and nodes with separate address pools never allocate the same IP. When a node takes over an expired certificate lease, a late release of the old lease never removes the new one, as long as clock drift stays within a stated bound. SNI parsing stays inside the declared record lengths.
- **VMM lifecycle.** Under any interleaving of the async start, stop and remove calls, and across VMM crashes, each VM has at most one running QEMU process, and an acknowledged stop holds until the next explicit start.

Hash, KDF and signature functions are parameters of the models. Where a proof needs a cryptographic property, such as collision resistance, the theorem takes it as an explicit hypothesis. CI builds the proofs and fails on `sorry`, axioms, or any escape hatch that would skip checking.

## TLA+ models of key rotation

Key rotation is a protocol across KMS nodes, the governance contract and every running guest, and it has to survive a crash at any step. The [TLA+ models](../formal/key-rotation/) cover the root epoch registry and KMS handover, the migration of a guest's disk encryption keys, env re-encryption during updates, and the epoch policy rows in the contracts. TLC explores every reachable state within small bounds, up to about six million states for the policy model.

Each model is also checked against deliberately broken variants of the implementation, and each broken variant produces a counterexample. This shows the properties are strong enough to catch the bugs they target. The env update model, for example, finds the flaw that [#1546](https://github.com/Dstack-TEE/dstack/pull/1546) fixed: when the host never answered the guest's env update, the guest started apps anyway and left the update window open, so application code could replace the sealed env.

## Symbolic tests of the governance contracts

`DstackKms` and `DstackApp` decide on-chain which OS images, KMS instances and app versions may receive keys. The [Halmos tests](../../dstack/kms/auth-eth/test/) run against the compiled contracts with symbolic callers and arguments. They show that authorization returns exactly what the configured policy says, that removing an entry revokes it at every epoch, that no call re-enables upgrades once they are disabled, and that upgrading a v0.6.7 contract leaves every decision unchanged. They run in CI whenever the contracts change. [`formal-verification.md`](../../dstack/kms/auth-eth/docs/formal-verification.md) lists each property and the mutations it catches.

## What it has caught

Halmos caught the contracts reporting the wrong root epoch when they rejected a request of the wrong kind, which [#1538](https://github.com/Dstack-TEE/dstack/pull/1538) fixed. The gateway and VMM models were written alongside a series of concurrency and state fixes ([#1599](https://github.com/Dstack-TEE/dstack/pull/1599) to [#1617](https://github.com/Dstack-TEE/dstack/pull/1617)), and the VMM model includes traces that replay five of the bugs they fix. The gateway import model shows the WireGuard key-squatting attack that [#1615](https://github.com/Dstack-TEE/dstack/pull/1615) addresses, and proves key bindings stay stable once every node requires proof of possession and no instance record from before is left. That check is off by default, and it runs only when a CVM registers: a key squatted before operators turn it on stays squatted until the squatter's record is removed.

## Where the guarantees stop

These results hold for the models, and the models are written by hand from the code, not extracted from it. That leaves gaps:

- A change to the Rust code doesn't break the Lean build, so a model can fall behind until someone updates it.
- TLC checks small bounds, not every configuration, and no CI job runs it yet.
- The Rust implementation itself isn't verified. Memory safety, parsing outside the modeled functions, and the cryptographic libraries are out of scope.
- The TEE hardware, its attestation roots, and the governance owner's decisions are trusted, as described in the [security model](./security-model.md).

## Running the checks

Each command starts from the repository root. The Lean toolchain is pinned in `formal/lean-toolchain`, TLC comes from `tla2tools.jar` in the [TLA+ releases](https://github.com/tlaplus/tlaplus/releases), and the Halmos setup and the full list of test contracts are in the [auth-eth README](../../dstack/kms/auth-eth/README.md).

```bash
cd formal && lake build

cd docs/formal/key-rotation && java -cp tla2tools.jar tlc2.TLC -config KmsRotation.cfg KmsRotation.tla

cd dstack/kms/auth-eth && FOUNDRY_DYNAMIC_TEST_LINKING=false halmos --contract DstackKmsEpochSymbolicTest
```
