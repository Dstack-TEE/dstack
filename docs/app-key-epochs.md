# Application key epochs

Application owners can rotate their app's derived keys without rotating KMS root
keys or other apps. This extends SealedEnv (#1528); the PR dependency order is
#1519 → #1517 → #1520 → #1521 → #1528 → application epochs.

## Authorization and rotation

`authorizeApp` returns `currentAppEpoch` together with the current root
epoch and its chain hash. `requestedRootEpoch` and `requestedAppEpoch` are
independent `OptionalUint256` values: omitted selects current, explicit zero selects
historical epoch zero. Future epochs are denied through `rejectionReason`.
`authorizeKms` remains separate and uses app epoch zero.

`DstackApp.currentAppEpoch` starts at zero. Its owner calls
`advanceAppEpoch(expectedCurrentEpoch)` to increment it. The expected value
prevents a stale or retried transaction from advancing twice. Epochs cannot be
rolled back and are limited to uint32. Prepare the next row before advancing, as
with a pending root epoch: approve its materials with `*AtEpoch(N + 1, ...)`,
then call `advanceAppEpoch(N)`, so guests that restart after the advance are
authorized at once. `AdvanceAppEpoch` in `Manage.s.sol` exposes
this operation; `GetAppEpoch` in `Query.s.sol` reads it. Upgrade the app policy
implementation before advancing, and upgrade the KMS/auth backend and guests
before using nonzero epochs. Once the app epoch is nonzero, the legacy
`isAppAllowed` of both `DstackApp` and `DstackKms` refuses, since its callers
derive epoch-zero keys, so the KMS contract calling the app policy must support
epochs before the app epoch advances. The ERC-165 `IAppEpochAuth` capability combines
`currentAppEpoch()` and `authorizeApp(AuthorizationRequest)` in one interface; the
policy returns the same `AuthorizationResult` struct as `DstackKms`. The request
also carries `teeVariant`, the platform name the KMS reports, which
`allowAnyTeeVariant` and `allowedTeeVariants` in `DstackApp` and `DstackKms`
restrict to the platforms listed in `TeeVariantPolicy.sol`; listing a new
platform takes a contract upgrade. Like `allowAnyDevice`, the policy covers every
epoch: which platforms may hold an app's keys is a trust decision, not a property
of a key generation. Legacy policies
without this capability remain at zero; failures of an advertised getter propagate.

The Ethereum auth backends query the policy through the KMS contract. The simple
backend reads `apps[appId].currentAppEpoch` (default zero); operators must preserve
its monotonicity. Public encryption-key lookup uses `GET /app/:appId` to read this
value. With `APP_AUTH_URL` unset, auth-eth reads it at the `latest` block, so a
new app gets its key at once and an advanced epoch never hands out the retired
key. When `APP_AUTH_URL` is set, that service answers `GET /app/:appId` and owns
the epoch's freshness, and key release takes the app epoch from the delegate's
`currentAppEpoch` — the KMS only range-checks a requested epoch against it —
not from a value read at the policy block. The monotonicity requirement moves
with it: auth-eth only range-checks the delegate's epoch, so a delegate that
goes back an epoch, through a restore or a bug, makes environment public-key
lookups and default boots use a retired epoch's keys; delegate operators must
preserve its monotonicity. On the chain path, key release still reads the
policy block, so an
environment sealed to a just-advanced epoch boots only once the advance reaches
that block. Legacy boot authorization and
legacy environment public-key issuance are rejected once the app epoch is nonzero,
preventing old clients from silently continuing with epoch-zero keys.

## Epoch-scoped allowlists

Material approvals are an exact `epoch × material` matrix, not a maximum epoch.
Authorization checks only the selected row, with O(1) add, removal and lookup:

- `DstackKms`: OS images, KMS aggregated measurements and KMS device IDs are
  indexed by **root epoch**. OS image limits also apply to app key requests.
- `DstackApp`: compose hashes, device IDs and OS images are indexed by **app
  epoch**. Each required material must be allowed in the selected row.
  `allowAnyDevice` is a single switch over every app epoch: which hosts may run
  the app is not a property of a key generation, and a per-epoch switch could
  leave an older epoch open to any host after the current one is restricted.
  `allowAnyOsImage` is likewise one switch, on by default; once off, the
  selected row must also allow the OS image, on top of the `DstackKms` row.
  A restricted app must therefore list its OS images in the next row before
  `advanceAppEpoch`, as it does its compose hashes: an empty row refuses
  every image.

There is no implicit access in either direction. Rotating keys starts an empty
row; approving a new row neither copies old approvals nor grants historical keys.
Root and app selectors remain independent. Omitted selectors select the current
epochs. For an image handover, explicitly approve the new image in the old row so
it can migrate old keys, approve it in the new row, and remove the old image from
the old row after the handover. The old image never needs access to the new row.

A request may select any epoch up to the current one and is decided on that
epoch's row, so a value is revoked only once every row allowing it is cleared.
Neither contract has epoch-less material setters:
`*AtEpochs(fromEpoch, toEpoch, material)` changes every row in the range, and in
`DstackApp` `*AtEpoch(epoch, material)` one row (in `DstackKms`, pass the epoch
twice). One transaction revokes a value from all rows, with
`remove*AtEpochs(0, latest, …)` in `DstackKms` and
`remove*AtEpochs(0, currentAppEpoch, …)` in `DstackApp`. `DstackKms` writes
registered root epochs (before any is registered, only epoch zero); `DstackApp`
writes app epochs up to the next one.
`DstackApp` reports these setters as the ERC-165 interface
`IAppEpochManagement` and no longer reports `IAppAuthBasicManagement`
(`0x8fd37527`), whose epoch-less setters it removed. The scripts in
`Manage.s.sol` take `ROOT_EPOCH` or `APP_EPOCH` for one row, or
`FROM_ROOT_EPOCH`/`TO_ROOT_EPOCH` and `FROM_APP_EPOCH`/`TO_APP_EPOCH` for a range,
and fail without them.

App policies deployed before app epochs (v0.5.x, v0.6.0) keep working with an
upgraded `DstackKms` and KMS: they report no `IAppEpochAuth`, so `authorizeApp`
asks their `isAppAllowed` and only for app epoch zero, and `currentAppEpoch`
reports zero for them. Their owners keep the epoch-less setters until they
upgrade, which `Manage.s.sol` detects and uses with no epoch or `APP_EPOCH=0`.
Upgrading keeps their allowlists as app epoch zero. See
[onchain-governance.md](./onchain-governance.md#apps-deployed-before-app-epochs).

Disk and environment migration after a root rotation fetches the keys of the
recorded epoch, so a new image migrating old data must be allowed in that old
row too. Without it the guest stops with an error naming the root and app epoch
it could not get keys for.

The `*AtEpoch` getters read the selected row, including legacy epoch zero.
`EpochPolicyChanged` events include the row and the resulting permission. Legacy
bool getters and events describe **epoch zero only**; changing a nonzero row does
not change its legacy bool or emit a misleading legacy material event. The
exception is `allowAnyDevice` and its `AllowAnyDeviceSet` event, which cover every
app epoch.
Root policy rows from epoch 1 belong to the epoch's registration, so a row can
be written only once the epoch is registered (register, prepare the row, then
activate). A popped epoch's rows do not carry over: the next registration of the
number starts with empty rows, even with the same keys, which must be prepared
again before activation. Epoch 0 keeps the legacy mappings.

### KMS keyring handover

Keyring handover is deliberately different from app key access: approval in the
**highest exported root epoch** authorizes the entire keyring, including all older
roots. The KMS passes that epoch explicitly to `authorizeKms`, so approval in the
current row cannot accidentally authorize a newer pending keyring. A registered
pending root may be authorized for KMS handover before activation; app key requests
still cannot select it. KMS self-authorization without a selector continues to
check the active root epoch. The source checks `kms_import_keys` for the recipient, and the recipient
checks `kms_export_keys` for the source, both at the highest transferred epoch.
This permits staged key distribution without changing which epoch the KMS serves.

### Upgrading existing proxies

The original bool mappings and `allowAnyDevice` retain their storage locations and
are used directly as row zero. New storage consumes storage-gap slots in each
contract (seven in `DstackKms`, four in `DstackApp`); no entries are copied and no reinitializer is required. Existing
owners, pending owners, policy flags, root registries and app epoch counters are
preserved. Even if the pre-upgrade counter is nonzero, old global material
approvals grant only row zero after upgrading: explicitly populate the intended
nonzero rows. `allowAnyDevice` keeps covering every app epoch.

Upgrade the KMS policy before app policies, then approve the intended rows before
restarting guests or activating a new root. `DstackApp` advertises the optional
ERC-165 `IAppEpochAuth` capability. `DstackKms.authorizeApp` first applies the
checks it owns (operation scope, registered root epoch, requested root epoch not
beyond the current one, app registration, OS image at the selected root epoch,
deployed contract), then forwards the request unchanged to the policy's
`authorizeApp`. The policy validates the operation and the requested app epoch and
fills `authorized`, `rejectionReason` and `currentAppEpoch`; the KMS then sets
`gatewayAppId` and the current and latest root epoch fields. The decision and
its app epoch therefore come from one policy call. Its interface ID is the XOR of
both method selectors; policies advertising only either former single-method
interface must upgrade to the combined interface. Policies without that capability can only
authorize app epoch zero; failures of an advertised method propagate instead of
falling back.
Direct legacy app checks use the current app epoch; legacy KMS app authorization
still rejects nonzero app epochs.

These material matrices are implemented by the Solidity policies. Config-file auth
backends such as dstack-auth retain their own policy model; dstack-auth applies the
same epoch limits, accepting a registered pending root epoch for KMS handover and
only active epochs for key-issuing operations.

## Derivation and lifetime

Every key is identified by `(root_epoch, app_epoch)`. App epoch zero keeps existing derived keys and app-key signatures. Nonzero app epochs append
`"app-epoch-v1:" || app_epoch[4, big-endian]` to the existing derivation context
for disk, environment, SealedEnv, app CA and secp256k1 keys.

The root signature for a nonzero app secp256k1 key signs Keccak256 of
`"dstack-kms-issued-v2:" || app_id[20] || app_epoch[4, big-endian] || public_key[33]`.
Relying parties must verify this format against the trusted root key for the
returned root epoch. Epoch zero keeps the original `dstack-kms-issued` format.

Restart CVMs after advancing the policy. A running CVM continues to use its boot
key pair; omitted guest-agent GetKey selectors mean that CVM's boot epochs, not a
fresh chain lookup. Explicit historical requests select each dimension
independently and cache by the complete pair. Historical requests must be approved
in the selected root/app rows. Revoking one row does not revoke other rows or
keys already delivered. Supplied `trusted_ca` always pins the KMS connection,
regardless of epoch selection; historical responses cannot replace that pin.

The guest migrates disk headers and environment ciphertext if either dimension
changes and rejects future epochs in either dimension. Disk migration also
requires `requirements.unsafe_allow_disk_migration` in the app compose, which is
strongly discouraged; see
[the emergency rotation protocol](kms-emergency-key-rotation-protocol.md#5-os-slot-migration-and-luks-header-metadata). LUKS tokens record both
epochs (missing app epoch means zero). Rekeying replaces the keyslot wrapping key;
it does not rotate the volume encryption key or erase host snapshots. Once a disk
header carries an epoch token, older guest images reject that header as malformed;
reverting the VM image therefore requires migrating the disk with a compatible
image or restoring a compatible header backup. App rotation isolates future app
keys from an exposed old derived key, but cannot recover from compromise of the
KMS root or revoke already disclosed secrets.

Certificates issued by `SignCert` carry the app epoch they were issued under in
the `PHALA_RATLS_APP_EPOCH` extension (OID `1.3.6.1.4.1.62397.1.10`, a DER
OCTET STRING holding a 4-byte big-endian integer), which
`CertExt::get_app_epoch` reads. The root epoch needs no extension: the issuing
root CA identifies it. There is no revocation list:
certificates issued before a rotation stay valid until they expire, and the
requester chooses their `not_after`. A verifier that reads the current app epoch
from the policy can reject a peer certificate from an older one. Certificates
without the extension come from a local CA or a KMS predating it, so a verifier
enforcing epochs must reject them as well.

## Key formats

Each root epoch has a key format, independent of its number. Bootstrap and
rotation always create key format v2; v1 epochs only arrive by handover from a
KMS that holds them.

In v1 every app key is derived from the root CA and root k256 private keys, and
every guest-derived key from the app k256 key. All three public keys are
published: the root CA in certificates, the root k256 key in `GetMeta` and the
app k256 key in every signature chain. Recovering one of those private keys
from its public key, as a quantum computer could, yields every key below it.

A v2 epoch stores only a 32-byte `root_seed`, and no key with a public key is
the parent of another:

```text
root_seed
├── root CA (P-256)        leaf
├── root k256              leaf, signs the deprecated chain
└── app(app_id, app_epoch)
    ├── disk(instance_id)
    ├── env, sealed env v1 X25519
    ├── sealed env v2      X-Wing
    ├── app CA (P-256)     leaf
    ├── app k256           leaf, signs the deprecated chain
    └── app_key_seed       sent to the guest; every guest-derived key comes from it
```

Each step is HKDF-SHA256 with salt `dstack-kms-v2` and
`info = LP(label) || LP(field)...`, where `LP(x)` is `x` prefixed by its 4-byte
big-endian length. `app` binds `app_id` and the 4-byte big-endian app epoch, for
every app epoch including zero. A P-256 or secp256k1 scalar is 48 bytes of
output reduced modulo the group order. The guest uses `app_key_seed` where its
v1 counterpart used the app k256 key, so the v0 and v1 guest key derivations are
otherwise unchanged.

The format changes no public interface. Chain hashes, the generated-keys
attestation and signature formats stay as they are. A guest only receives a v2
epoch if it sets `GetAppKeyRequest.app_key_seed`; older guests are refused.
Roll out in this order: upgrade every KMS, approve guest images that set it,
then register and activate the v2 epoch. A KMS predating v2 fails to load a v2
epoch, which has no root key files, and fails to import one by handover, so
rolling a KMS back past v2 is not supported.

### Telling the format of a root

A v2 root looks like a v1 root from outside, on purpose: the generated-keys
attestation names the keys, not the format. A relying party gets the format from
the KMS release that generated the root:

1. Take the root CA public key from the app's verified attestation: it is the
   `id` in the `key-provider` event, as DER SubjectPublicKeyInfo.
2. Find the attestation produced when that root was generated. DstackKms
   registers the same bytes as `caPubkey`, along with the root k256 key and the
   attestation's `evidenceUrl`.
3. Verify the attestation, and that its report data
   [binds both root public keys](./kms-emergency-key-rotation-protocol.md).
4. Match its measurements to a KMS release. A release that supports v2 only ever
   generates v2 roots, so its root is v2; an older release's root is v1.

Use the measurements in the generation attestation, not those of the KMS serving
the root now: a KMS that supports v2 also serves v1 roots it received by
handover. The format of a root without a generation attestation cannot be proved.

The guest agent also logs at startup whether app keys derive from `app_key_seed`
(v2) or the app k256 key (v1, or a key provider other than the KMS). An app or its
operator can read that log, but it proves nothing to a relying party.

An app that must not run on a v1 root can rely on
[`GetSecret`](guest-api-v1.md#secret-derivation): the agent serves it only from
an `app_key_seed` and fails otherwise.

Moving to v2 protects new keys only. Keys issued under a v1 epoch, LUKS volume
keys (rewrapping changes only the keyslot) and secrets in environment
ciphertext recorded before the move stay exposed to a v1 root key compromise
and must be rotated by the app. Key providers other than the KMS keep the v1
layout.

## Measurement

A guest with KMS keys measures the app epoch it booted with in an `app-epoch`
runtime event, right after `key-provider`, as a 4-byte big-endian integer. The
root epoch is already identified by the KMS root key in `key-provider`. The
event extends RTMR3 on TDX and PCR14 on TPM platforms. SEV-SNP and Nitro Enclave
have no runtime register, so there the event is only logged and proves nothing.
`SignCert` signs under the app epoch the attestation records: the boot-time
`app-epoch` event where a register replays it, or the MrConfigV3 pin on
SEV-SNP. The requester cannot choose it, and the certificate's
`PHALA_RATLS_APP_EPOCH` matches the measurement. Where nothing records it, on
older guests and Nitro Enclave, `SignCert` uses the current app epoch.

A deployment can pin the app epoch with the optional MrConfigV3 field
`app_epoch`, bound by TDX `MR_CONFIG_ID` or SEV-SNP `HOST_DATA`. The guest then
requests that app epoch instead of the current one and refuses to boot when the
KMS serves another. The pin requires the KMS key provider, and on TDX it requires
`use_mrconfigid`. Set it with `vmm-cli.py deploy --app-epoch N`, change it with
`update --app-epoch N`, and remove it with `update --no-app-epoch`; the VMM web
UI has an App Epoch field in its deploy and update dialogs. The VMM
refuses the pin for other key providers, for launches without MrConfigV3,
including `no_tee` and every simulator except SEV-SNP, and for images whose
`metadata.json` lacks `app_epoch_pin`. `ListImages` reports that flag, and
vmm-cli and the web UI offer the pin only for an image it marks, so a VMM
predating pins, which never sets the flag, is never sent a pin it would drop.

SEV-SNP has no runtime register, so there the document always carries the app
epoch for KMS keys: without a pin, the VMM asks the KMS for the current app
epoch at every launch and binds it, so a restart still moves to a new epoch. A
guest of this release refuses to boot on SEV-SNP with KMS keys when the
document has no `app_epoch`, so it needs a VMM of this release, and that VMM
must reach the KMS URLs of the VM itself. Older KMS, gateways and verifiers
reject a document carrying `app_epoch`, so upgrade them before the VMM and the
guest images.

The pin lets the host choose any app epoch whose policy row still allows the
instance, and the CVM then runs on that epoch's keys. Clear the rows of an epoch
whose keys may be exposed, and have relying parties check the `app-epoch` event
or, on SEV-SNP, the `app_epoch` in the document; dstack-verifier reports either
as `app_epoch`.

Boot fails when the disk header records an app epoch newer than the pin, like
any other request for an older epoch. The env of a pinned VM must be sealed at
the pinned epoch, since the guest rejects one sealed at a newer epoch than its
own: vmm-cli and the VMM web UI pass the pin to `GetSealedEnvPubKey`, which then
returns the key of that app epoch. For the same reason, lowering the pin of a VM
below the epoch of its existing env makes its next boot fail until a new env is
sealed.

## SDK selection

Both selectors are optional; specify zero explicitly to recover an old key.
For example, Python `client.get_key("storage", "secp256k1", root_epoch=3,
app_epoch=0)` selects exactly that pair. JavaScript uses
`client.getKey("storage", "secp256k1", 3, 0)`. Rust uses
`client.get_key(GetKeyConfig::builder().domain("storage").algorithm("secp256k1").root_epoch(3).app_epoch(0).build())`.
Go provides `GetKeyAtEpochs` with pointer selectors. Responses report both epochs.

Sealing helpers (`seal_env`, `SealEnv`, `sealEnv`) and the SealedEnv public-key
verifiers take both epochs, with no default: they work offline and cannot know
the current epochs, so pass the ones `GetSealedEnvPubKey` returned with the key. See [SealedEnv](sealed-env.md) for the wire and signature
formats. The VMM UI and CLI use the epochs returned with the encryption key. Both
SealedEnv versions always include both epochs.
