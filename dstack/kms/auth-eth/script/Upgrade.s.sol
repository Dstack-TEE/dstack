/*
 * SPDX-FileCopyrightText: © 2025 Phala Network <dstack@phala.network>
 *
 * SPDX-License-Identifier: Apache-2.0
 */

pragma solidity ^0.8.24;

import "forge-std/Script.sol";
import "openzeppelin-foundry-upgrades/Upgrades.sol";
import "../contracts/DstackKms.sol";
import "../contracts/DstackApp.sol";

// The new storage layout is checked against that of the release the proxy runs,
// which only the operator knows. REFERENCE_CONTRACT names it: one of the
// releases in contracts/test-utils/reference, such as
// `DstackKmsV060.sol:DstackKms`, or a contract in REFERENCE_BUILD_INFO_DIR, the
// build info of that release (see README.md).
abstract contract ProductionUpgrade is Script {
    function deployedRelease() internal view returns (Options memory opts) {
        opts.referenceContract = vm.envString("REFERENCE_CONTRACT");
        opts.referenceBuildInfoDir = vm.envOr("REFERENCE_BUILD_INFO_DIR", string(""));
    }
}

// Production upgrade path: upgrade the live DstackKms proxy to the current
// `contracts/DstackKms.sol` implementation. Use this for routine upgrades.
// DstackKms deploys apps through `appImplementation`, so the upgrade also
// points it at a current DstackApp implementation: APP_IMPLEMENTATION if set,
// otherwise a newly deployed one.
contract UpgradeKms is ProductionUpgrade {
    function run() external {
        address kmsProxy = vm.envAddress("KMS_CONTRACT_ADDR");
        Options memory opts = deployedRelease();

        console.log("=== Upgrading DstackKms (production) ===");
        console.log("Proxy address:", kmsProxy);

        vm.startBroadcast();
        address appImpl = vm.envOr("APP_IMPLEMENTATION", address(0));
        if (appImpl == address(0)) appImpl = address(new DstackApp());
        Upgrades.upgradeProxy(
            kmsProxy, "DstackKms.sol", abi.encodeCall(DstackKms.setAppImplementation, (appImpl)), opts
        );
        vm.stopBroadcast();

        console.log("DstackApp implementation:", appImpl);
        console.log("Success: DstackKms upgraded.");
    }
}

// Production upgrade path: upgrade a live DstackApp proxy to the current
// `contracts/DstackApp.sol` implementation.
contract UpgradeApp is ProductionUpgrade {
    function run() external {
        address appProxy = vm.envAddress("APP_CONTRACT_ADDR");
        Options memory opts = deployedRelease();

        console.log("=== Upgrading DstackApp (production) ===");
        console.log("Proxy address:", appProxy);

        vm.startBroadcast();
        Upgrades.upgradeProxy(appProxy, "DstackApp.sol", "", opts);
        vm.stopBroadcast();

        console.log("Success: DstackApp upgraded.");
    }
}

// Test-only: upgrade to a specific version (e.g., V2 mock). The V2 contracts
// in contracts/test-utils/ are scaffolding for the upgrade-flow tests — do
// NOT run these against live proxies.
contract UpgradeKmsToV2 is Script {
    function run() external {
        address kmsProxy = vm.envAddress("KMS_CONTRACT_ADDR");

        console.log("=== Upgrading DstackKms to V2 ===");
        console.log("Proxy address:", kmsProxy);

        vm.startBroadcast();

        // Upgrade to a specific contract version
        Upgrades.upgradeProxy(kmsProxy, "DstackKmsV2.sol:DstackKmsV2", "");

        vm.stopBroadcast();

        console.log("Success: DstackKms upgraded to V2!");
    }
}

contract UpgradeAppToV2 is Script {
    function run() external {
        address appProxy = vm.envAddress("APP_CONTRACT_ADDR");

        console.log("=== Upgrading DstackApp to V2 ===");
        console.log("Proxy address:", appProxy);

        vm.startBroadcast();

        // Upgrade to a specific contract version
        Upgrades.upgradeProxy(appProxy, "DstackAppV2.sol:DstackAppV2", "");

        vm.stopBroadcast();

        console.log("Success: DstackApp upgraded to V2!");
    }
}
