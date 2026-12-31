# Foundry Scripts

This directory contains Foundry scripts for deploying and managing dstack contracts.

## Deployment Scripts (`Deploy.s.sol`)

### DeployScript
Deploys both DstackKms and DstackApp implementation:
```bash
forge script script/Deploy.s.sol:DeployScript --broadcast --rpc-url $RPC_URL
```

### DeployKmsOnly
Deploys only DstackKms (requires APP_IMPLEMENTATION, a `DstackApp` with
`deployProxy`; with an older one, `deployAndRegisterApp` reverts):
```bash
APP_IMPLEMENTATION=0x... forge script script/Deploy.s.sol:DeployKmsOnly --broadcast --rpc-url $RPC_URL
```

### DeployAppOnly
Deploys only DstackApp implementation:
```bash
forge script script/Deploy.s.sol:DeployAppOnly --broadcast --rpc-url $RPC_URL
```

## Management Scripts (`Manage.s.sol`)

Type-safe contract management scripts. Set the environment variables and run the scripts.

### KMS Management

The KMS material scripts below write root epoch rows: `ROOT_EPOCH=e` one row, or
`FROM_ROOT_EPOCH` through `TO_ROOT_EPOCH`. One of them is required. A request
may select any epoch up to the current one, so revoke a value with
`FROM_ROOT_EPOCH=0` and `TO_ROOT_EPOCH` the latest registered epoch.

#### Add KMS Aggregated MR
```bash
KMS_CONTRACT_ADDR=0x... ROOT_EPOCH=0 MR_AGGREGATED=0x1234... \
forge script script/Manage.s.sol:AddKmsAggregatedMr --broadcast --rpc-url $RPC_URL
```

#### Add OS Image
```bash
KMS_CONTRACT_ADDR=0x... ROOT_EPOCH=0 OS_IMAGE_HASH=0x1234... \
forge script script/Manage.s.sol:AddOsImage --broadcast --rpc-url $RPC_URL
```

#### Add KMS Device
```bash
KMS_CONTRACT_ADDR=0x... ROOT_EPOCH=0 DEVICE_ID=0x1234... \
forge script script/Manage.s.sol:AddKmsDevice --broadcast --rpc-url $RPC_URL
```

#### Set KMS TEE Variants
`TEE_VARIANTS` is `any`, or the comma-separated platform names, as the KMS reports
them, that alone are allowed: `dstack-tdx`, `dstack-gcp-tdx`, `dstack-nitro-enclave`,
`dstack-amd-sev-snp` or `dstack-aws-nitro-tpm` (see `contracts/TeeVariantPolicy.sol`).
It applies to KMS instances and every app at every root epoch. A restricted policy
refuses the legacy `isKmsAllowed`/`isAppAllowed`, whose callers report no platform.
```bash
KMS_CONTRACT_ADDR=0x... TEE_VARIANTS=dstack-tdx \
forge script script/Manage.s.sol:SetKmsTeeVariants --broadcast --rpc-url $RPC_URL
```

#### Require KMS Launch Tickets
A KMS instance must then present an allowed launch ticket to import the root keys.
Upgrade every KMS instance to 0.6.4 first: older ones authorize serving through
`isKmsAllowed`, which then refuses, so they stop serving every app.
```bash
KMS_CONTRACT_ADDR=0x... REQUIRE_LAUNCH_TICKET=true \
forge script script/Manage.s.sol:RequireKmsLaunchTicket --broadcast --rpc-url $RPC_URL
```

#### Add or Remove a KMS Launch Ticket
`LAUNCH_TICKET_HASH` is `sha256("dstack-launch-ticket/v1:" || ticket)`; the
label is public. Remove the ticket once the instance has joined.
```bash
LAUNCH_TICKET_HASH=0x$(printf 'dstack-launch-ticket/v1:%s' "$TICKET" | sha256sum | cut -d' ' -f1)
KMS_CONTRACT_ADDR=0x... LAUNCH_TICKET_HASH=$LAUNCH_TICKET_HASH LAUNCH_TICKET_LABEL=kms-node-2 \
forge script script/Manage.s.sol:AddKmsLaunchTicket --broadcast --rpc-url $RPC_URL
KMS_CONTRACT_ADDR=0x... LAUNCH_TICKET_HASH=$LAUNCH_TICKET_HASH \
forge script script/Manage.s.sol:RemoveKmsLaunchTicket --broadcast --rpc-url $RPC_URL
```

#### Set SEV-SNP TCB Requirements
The minimum TCB each CPU must meet for an SEV-SNP TCB to report `UpToDate`, as a JSON list
(see [AMD SEV-SNP](../../../../docs/amd-sev-snp.md)). While it is empty,
a KMS judges a CPU only against its own list, and refuses one neither lists.
```bash
KMS_CONTRACT_ADDR=0x... \
SEV_SNP_TCB_REQUIREMENTS='[{"cpuid":"00a00f11","bootloader":0,"tee":0,"snp":27,"microcode":222}]' \
forge script script/Manage.s.sol:SetSevSnpTcbRequirements --broadcast --rpc-url $RPC_URL
```

#### Set Gateway App ID
```bash
KMS_CONTRACT_ADDR=0x... GATEWAY_APP_ID="my-gateway" \
forge script script/Manage.s.sol:SetGatewayAppId --broadcast --rpc-url $RPC_URL
```

#### Register a KMS Root Epoch
Use this for initial setup as well as subsequent root rotations. The legacy
`setKmsInfo`, `setKmsQuote`, and `setKmsEventlog` entry points have been removed;
calls to them revert even before epoch 0 is registered. For an upgraded proxy
with legacy roots in `kmsInfo`, epoch 0 must register those same public keys.

Appends the next root epoch (the original roots are epoch 0). Epoch 0 takes
effect when registered; later epochs take effect when activated, and each takes
over `kmsInfo` then, clearing its quote and event log. `EVIDENCE_URL`
points to the attestation the KMS returned when it generated the keys (Bootstrap,
or Onboard with `rotate`), published where verifiers can fetch it; verify it
before registering. Registered keys cannot be changed, only a pending epoch popped;
the evidence URL can be updated when the evidence moves.
```bash
KMS_CONTRACT_ADDR=0x... CA_PUBKEY=0x... K256_PUBKEY=0x... EVIDENCE_URL=ipfs://... \
forge script script/Manage.s.sol:RegisterRootEpoch --broadcast --rpc-url $RPC_URL
```

#### Activate a KMS Root Epoch
Makes the next registered root epoch the one KMS instances serve. Activate it
only once every KMS node holds it; nodes still at the previous epoch stop
serving, and nodes holding it restart to switch. Epochs only move forward.
`CHAIN_HASH` is the expected epoch chain hash (see `Query.s.sol`),
so a stale activation cannot activate replacement keys at the same epoch.
```bash
KMS_CONTRACT_ADDR=0x... ROOT_EPOCH=1 CHAIN_HASH=0x... \
forge script script/Manage.s.sol:ActivateRootEpoch --broadcast --rpc-url $RPC_URL
```

#### Update a Root Epoch's Evidence URL
Points an epoch at a new copy of its attestation, e.g. when the old host goes away.
```bash
KMS_CONTRACT_ADDR=0x... ROOT_EPOCH=0 EVIDENCE_URL=ipfs://... \
forge script script/Manage.s.sol:SetRootEpochEvidenceUrl --broadcast --rpc-url $RPC_URL
```

#### Pop a Pending KMS Root Epoch
Drops the last registered epoch while it is not yet current, e.g. when the nodes
holding it are lost before it could be activated. Re-rotate to register a new one.
`CHAIN_HASH` is the epoch's chain hash (see `Query.s.sol`), so only that exact
registration is dropped.
```bash
KMS_CONTRACT_ADDR=0x... ROOT_EPOCH=1 CHAIN_HASH=0x... \
forge script script/Manage.s.sol:PopRootEpoch --broadcast --rpc-url $RPC_URL
```

#### Remove KMS Aggregated MR
```bash
KMS_CONTRACT_ADDR=0x... ROOT_EPOCH=0 MR_AGGREGATED=0x1234... \
forge script script/Manage.s.sol:RemoveKmsAggregatedMr --broadcast --rpc-url $RPC_URL
```

#### Remove OS Image
```bash
KMS_CONTRACT_ADDR=0x... ROOT_EPOCH=0 OS_IMAGE_HASH=0x1234... \
forge script script/Manage.s.sol:RemoveOsImage --broadcast --rpc-url $RPC_URL
```

#### Remove KMS Device
```bash
KMS_CONTRACT_ADDR=0x... ROOT_EPOCH=0 DEVICE_ID=0x1234... \
forge script script/Manage.s.sol:RemoveKmsDevice --broadcast --rpc-url $RPC_URL
```

#### Set App Implementation
```bash
KMS_CONTRACT_ADDR=0x... APP_IMPLEMENTATION=0x... \
forge script script/Manage.s.sol:SetAppImplementation --broadcast --rpc-url $RPC_URL
```

#### Register Existing App
```bash
KMS_CONTRACT_ADDR=0x... APP_ADDRESS=0x... \
forge script script/Manage.s.sol:RegisterApp --broadcast --rpc-url $RPC_URL
```

#### Batch KMS Setup
Configure multiple settings at once:
```bash
KMS_CONTRACT_ADDR=0x... ROOT_EPOCH=0 \
GATEWAY_APP_ID="my-gateway" \
MR_AGGREGATED_LIST=0x1111...,0x2222...,0x3333... \
OS_IMAGE_LIST=0xaaaa...,0xbbbb... \
DEVICE_LIST=0xcccc...,0xdddd... \
forge script script/Manage.s.sol:BatchKmsSetup --broadcast --rpc-url $RPC_URL
```

### App Management

The app scripts write app epoch rows: `APP_EPOCH=e`, or `FROM_APP_EPOCH` through
`TO_APP_EPOCH` (at most the next epoch); one of them is required. Revoke a value
with `FROM_APP_EPOCH=0` and `TO_APP_EPOCH` the current app epoch. App contracts
deployed before app epochs (no `IAppEpochManagement`) have only app epoch 0: the
scripts call their epoch-less setters and accept only `APP_EPOCH=0` or no epoch.

#### Add Compose Hash
```bash
KMS_CONTRACT_ADDR=0x... APP_CONTRACT_ADDR=0x... APP_EPOCH=0 COMPOSE_HASH=0x1234... \
forge script script/Manage.s.sol:AddComposeHash --broadcast --rpc-url $RPC_URL
```

#### Add Device
```bash
KMS_CONTRACT_ADDR=0x... APP_CONTRACT_ADDR=0x... APP_EPOCH=0 DEVICE_ID=0x1234... \
forge script script/Manage.s.sol:AddDevice --broadcast --rpc-url $RPC_URL
```

#### Set Allow Any Device
```bash
KMS_CONTRACT_ADDR=0x... APP_CONTRACT_ADDR=0x... ALLOW_ANY_DEVICE=true \
forge script script/Manage.s.sol:SetAllowAnyDevice --broadcast --rpc-url $RPC_URL
```

#### Set TEE Variants
Same `TEE_VARIANTS` values as for the KMS; applies to every app epoch.
```bash
KMS_CONTRACT_ADDR=0x... APP_CONTRACT_ADDR=0x... TEE_VARIANTS=dstack-tdx,dstack-gcp-tdx \
forge script script/Manage.s.sol:SetTeeVariants --broadcast --rpc-url $RPC_URL
```

#### Restrict OS Images
An app admits any OS image `DstackKms` allows until `ALLOW_ANY_OS_IMAGE=false`;
then the selected app epoch row must allow the image too. Add the images first:
a restricted empty row refuses every image, so also add them to the next app
epoch row before `AdvanceAppEpoch`. The switch covers every app epoch, and
needs an app implementation that has it: upgrade older apps first. Fill the
app's current app epoch row, which is `0` only until the first `AdvanceAppEpoch`.
```bash
APP_EPOCH=$(cast call $APP_CONTRACT_ADDR "currentAppEpoch()(uint256)" --rpc-url $RPC_URL)
KMS_CONTRACT_ADDR=0x... APP_CONTRACT_ADDR=0x... APP_EPOCH=$APP_EPOCH OS_IMAGE_HASH=0x1234... \
forge script script/Manage.s.sol:AddAppOsImage --broadcast --rpc-url $RPC_URL
KMS_CONTRACT_ADDR=0x... APP_CONTRACT_ADDR=0x... ALLOW_ANY_OS_IMAGE=false \
forge script script/Manage.s.sol:SetAllowAnyAppOsImage --broadcast --rpc-url $RPC_URL
KMS_CONTRACT_ADDR=0x... APP_CONTRACT_ADDR=0x... FROM_APP_EPOCH=0 TO_APP_EPOCH=0 OS_IMAGE_HASH=0x1234... \
forge script script/Manage.s.sol:RemoveAppOsImage --broadcast --rpc-url $RPC_URL
```

#### Require Launch Tickets
The app must then present an allowed launch ticket, at every app epoch. For a new
app, deploy it without `INITIAL_COMPOSE_HASH`, require the ticket and add it, then
add the compose hash: a key released in between cannot be taken back.
```bash
KMS_CONTRACT_ADDR=0x... APP_CONTRACT_ADDR=0x... REQUIRE_LAUNCH_TICKET=true \
forge script script/Manage.s.sol:RequireLaunchTicket --broadcast --rpc-url $RPC_URL
```

#### Add or Remove a Launch Ticket
`LAUNCH_TICKET_HASH` is `sha256("dstack-launch-ticket/v1:" || ticket)`; the label
is public.
```bash
LAUNCH_TICKET_HASH=0x$(printf 'dstack-launch-ticket/v1:%s' "$TICKET" | sha256sum | cut -d' ' -f1)
KMS_CONTRACT_ADDR=0x... APP_CONTRACT_ADDR=0x... LAUNCH_TICKET_HASH=$LAUNCH_TICKET_HASH LAUNCH_TICKET_LABEL=prod \
forge script script/Manage.s.sol:AddLaunchTicket --broadcast --rpc-url $RPC_URL
KMS_CONTRACT_ADDR=0x... APP_CONTRACT_ADDR=0x... LAUNCH_TICKET_HASH=$LAUNCH_TICKET_HASH \
forge script script/Manage.s.sol:RemoveLaunchTicket --broadcast --rpc-url $RPC_URL
```

#### Remove Compose Hash
```bash
KMS_CONTRACT_ADDR=0x... APP_CONTRACT_ADDR=0x... APP_EPOCH=0 COMPOSE_HASH=0x1234... \
forge script script/Manage.s.sol:RemoveComposeHash --broadcast --rpc-url $RPC_URL
```

#### Remove Device
```bash
KMS_CONTRACT_ADDR=0x... APP_CONTRACT_ADDR=0x... APP_EPOCH=0 DEVICE_ID=0x1234... \
forge script script/Manage.s.sol:RemoveDevice --broadcast --rpc-url $RPC_URL
```

#### Disable App Upgrades
```bash
KMS_CONTRACT_ADDR=0x... APP_CONTRACT_ADDR=0x... \
forge script script/Manage.s.sol:DisableAppUpgrades --broadcast --rpc-url $RPC_URL
```

### Factory Deployment

Deploy a new app via factory:
```bash
KMS_CONTRACT_ADDR=0x... \
APP_OWNER=0x... \
DISABLE_UPGRADES=false \
REQUIRE_TCB_UP_TO_DATE=false \
ALLOW_ANY_DEVICE=true \
INITIAL_DEVICE_ID=0x1234... \
INITIAL_COMPOSE_HASH=0x5678... \
forge script script/Manage.s.sol:DeployApp --broadcast --rpc-url $RPC_URL
```

`REQUIRE_TCB_UP_TO_DATE=true` makes the deployed app reject boot info whose
`tcbStatus` is not `"UpToDate"`. Default is `false`; you can also toggle it
later via `app.setRequireTcbUpToDate(bool)`.

## Query Scripts (`Query.s.sol`)

Query scripts provide read-only access to contract state without transactions.

### KMS Queries

#### Get All KMS Settings
```bash
KMS_CONTRACT_ADDR=0x... \
forge script script/Query.s.sol:GetKmsSettings --rpc-url $RPC_URL
```

#### Check KMS Aggregated MR
```bash
KMS_CONTRACT_ADDR=0x... MR_AGGREGATED=0x1234... \
forge script script/Query.s.sol:CheckKmsAggregatedMr --rpc-url $RPC_URL
```

#### Check KMS Device
```bash
KMS_CONTRACT_ADDR=0x... DEVICE_ID=0x1234... \
forge script script/Query.s.sol:CheckKmsDevice --rpc-url $RPC_URL
```

#### Check OS Image
```bash
KMS_CONTRACT_ADDR=0x... OS_IMAGE_HASH=0x1234... \
forge script script/Query.s.sol:CheckOsImage --rpc-url $RPC_URL
```

#### Check App Registration
```bash
KMS_CONTRACT_ADDR=0x... APP_ADDRESS=0x... \
forge script script/Query.s.sol:CheckAppRegistration --rpc-url $RPC_URL
```

#### Check KMS Boot Authorization
```bash
KMS_CONTRACT_ADDR=0x... \
APP_ID=0x... COMPOSE_HASH=0x... DEVICE_ID=0x... \
MR_AGGREGATED=0x... OS_IMAGE_HASH=0x... \
forge script script/Query.s.sol:CheckKmsAllowed --rpc-url $RPC_URL
```

#### Check App Boot Authorization
```bash
KMS_CONTRACT_ADDR=0x... \
APP_ID=0x... COMPOSE_HASH=0x... DEVICE_ID=0x... \
MR_AGGREGATED=0x... OS_IMAGE_HASH=0x... \
forge script script/Query.s.sol:CheckAppAllowed --rpc-url $RPC_URL
```

### App Queries

#### Get All App Settings
```bash
APP_CONTRACT_ADDR=0x... \
forge script script/Query.s.sol:GetAppSettings --rpc-url $RPC_URL
```

#### Check Compose Hash
```bash
APP_CONTRACT_ADDR=0x... COMPOSE_HASH=0x1234... \
forge script script/Query.s.sol:CheckComposeHash --rpc-url $RPC_URL
```

#### Check App Device
```bash
APP_CONTRACT_ADDR=0x... DEVICE_ID=0x1234... \
forge script script/Query.s.sol:CheckAppDevice --rpc-url $RPC_URL
```

### Storage Queries

#### Get Storage Slot Value
```bash
TARGET_ADDRESS=0x... STORAGE_SLOT=0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc \
forge script script/Query.s.sol:GetStorageSlot --rpc-url $RPC_URL
```

## Upgrade Scripts (`Upgrade.s.sol`)

The upgrade scripts use OpenZeppelin's Foundry upgrades plugin for safe
contract upgrades with storage-layout validation.

### Production upgrades

Upgrade a live proxy to the current `contracts/DstackKms.sol` /
`contracts/DstackApp.sol` source. This is the routine upgrade path.

`REFERENCE_CONTRACT` names the release the proxy runs now, whose storage layout
the new one is checked against. Name the release that was deployed, not the
current source: a wrong one makes the check meaningless.

| Deployed from | `UpgradeKms` | `UpgradeApp` |
| --- | --- | --- |
| 0.5.4 and later 0.5.x | `DstackKmsV059.sol:DstackKms` | `DstackAppV059.sol:DstackApp` |
| 0.6.0 to 0.6.3 | `DstackKmsV060.sol:DstackKms` | `DstackAppV060.sol:DstackApp` |
| 0.6.6, 0.6.7 | build info | `DstackAppV067.sol:DstackApp` |
| other | build info | build info |

The contracts of 0.5.0 to 0.5.3, `KmsAuth` and `AppAuth`, have a different
storage layout and cannot be upgraded in place. Do not name V059 for them: the
check would pass, and the upgraded proxy would misread its state.

For "build info", build the contracts of that release and copy the result:
```bash
# in dstack/kms/auth-eth of a checkout of the release, for example kms-auth-eth-v0.6.5
forge clean && forge build
cp -r out/build-info /path/to/build-info-v0.6.5

# then, for the upgrade, in dstack/kms/auth-eth of the current source
export REFERENCE_BUILD_INFO_DIR=/path/to/build-info-v0.6.5
export REFERENCE_CONTRACT=build-info-v0.6.5:contracts/DstackKms.sol:DstackKms
```

The upgrade scripts take the signer, the owner of the proxy, from the flags of
`forge`, such as `--account`, `--ledger` or `--private-key`, and ignore
`PRIVATE_KEY`. Run `forge clean` first: the check refuses a contract that it
finds in more than one build.

#### Upgrade KMS
```bash
forge clean
KMS_CONTRACT_ADDR=0x... REFERENCE_CONTRACT=DstackKmsV060.sol:DstackKms \
forge script script/Upgrade.s.sol:UpgradeKms --broadcast --rpc-url $RPC_URL --account <account> --ffi
```

`DstackKms` deploys apps through its `appImplementation`, which must be a
`DstackApp` with `deployProxy`. The script sets it in the same upgrade call:
to `APP_IMPLEMENTATION` if set, otherwise to a newly deployed `DstackApp`, so
the upgrade replaces whatever implementation was set before. If you upgrade
another way, also call `setAppImplementation`; until then,
`deployAndRegisterApp` reverts.

#### Upgrade App
```bash
forge clean
APP_CONTRACT_ADDR=0x... REFERENCE_CONTRACT=DstackAppV060.sol:DstackApp \
forge script script/Upgrade.s.sol:UpgradeApp --broadcast --rpc-url $RPC_URL --account <account> --ffi
```

### Test-only V2 upgrade targets

`UpgradeKmsToV2` / `UpgradeAppToV2` upgrade to the V2 mock contracts in
`contracts/test-utils/`. These are scaffolding for the upgrade-flow tests
only — **do not run them against live proxies.**

### Important Notes on Upgrades

- **FFI Required**: Upgrade scripts require `--ffi` flag for the OpenZeppelin plugin
- **Validation**: The plugin automatically validates storage layout compatibility
- **Safety Checks**: Prevents common upgrade mistakes like storage collisions

## Environment Variables

### Required
- `KMS_CONTRACT_ADDR` - Address of deployed KMS proxy
- `APP_CONTRACT_ADDR` - Address of specific app (for app operations)
- `PRIVATE_KEY` - Private key for transactions of the deployment and
  management scripts; the upgrade scripts take the signer from the flags of `forge`
- `REFERENCE_CONTRACT` - Release a proxy runs before its upgrade (see [Production upgrades](#production-upgrades))

### Optional
- `RPC_URL` - RPC endpoint (default: http://localhost:8545)
- Various operation-specific variables (see examples above)

## Script Categories

### Management Scripts (`Manage.s.sol`)
- Write operations: Add/remove/set functions
- Factory deployment
- Batch operations

### Query Scripts (`Query.s.sol`)  
- Read-only operations: Check/get functions
- Storage inspection
- Boot authorization validation

### Upgrade Scripts (`Upgrade.s.sol`)
- Safe contract upgrades with validation
- Version-specific upgrade paths

### Deploy Scripts (`Deploy.s.sol`)
- Initial contract deployment
- Various deployment configurations

## Benefits

1. **Type Safety**: Solidity types prevent encoding errors
2. **Validation**: Built-in parameter validation
3. **Logging**: Clear console output
4. **Batch Operations**: Execute multiple transactions efficiently  
5. **Maintainability**: Easy to modify and extend

## Creating Custom Scripts

To create your own management script:

1. Extend `BaseScript` for common functionality
2. Implement the `run()` function
3. Use `vm.env*` functions to read parameters
4. Use `vm.startBroadcast()` / `vm.stopBroadcast()` for transactions
5. Add console.log statements for clarity

Example:
```solidity
contract MyCustomScript is BaseScript {
    function run() external {
        // Read parameters
        uint256 value = vm.envUint("MY_VALUE");

        // Execute transaction
        vm.startBroadcast();
        kms.someFunction(value);
        vm.stopBroadcast();

        // Log result
        console.log("Executed with value:", value);
    }
}
```

## Tips

- Use `--dry-run` to simulate without broadcasting
- Add `-vvvv` for detailed trace output
- Check gas usage with `--gas-report`
- Use `.env` files to manage environment variables
