/*
 * SPDX-FileCopyrightText: © 2026 Phala Network <dstack@phala.network>
 *
 * SPDX-License-Identifier: Apache-2.0
 */

pragma solidity ^0.8.24;

import "forge-std/Test.sol";
import "openzeppelin-foundry-upgrades/Upgrades.sol";
import "../script/Manage.s.sol";
import "../script/Query.s.sol";
import "../script/Upgrade.s.sol";

contract ManageScriptTest is Test {
    function deployApp(string memory release, address owner) internal returns (address) {
        return Upgrades.deployUUPSProxy(
            release,
            abi.encodeWithSignature(
                "initialize(address,bool,bool,bytes32,bytes32)", owner, false, false, bytes32(0), bytes32(0)
            )
        );
    }

    function addComposeHash(address app) internal returns (AddComposeHash script) {
        vm.setEnv("APP_CONTRACT_ADDR", vm.toString(app));
        script = new AddComposeHash();
        script.setUp();
    }

    // Environment variables persist across tests, so the cases run in order.
    function test_AppScriptsUseTheSettersTheAppHas() public {
        (address owner, uint256 key) = makeAddrAndKey("owner");
        address legacy = deployApp("DstackAppV060.sol:DstackApp", owner);
        address current = deployApp("DstackApp.sol", owner);
        bytes32 composeHash = bytes32(uint256(0xc0));
        vm.setEnv("KMS_CONTRACT_ADDR", vm.toString(address(1)));
        vm.setEnv("PRIVATE_KEY", vm.toString(key));
        vm.setEnv("COMPOSE_HASH", vm.toString(composeHash));
        // Before any app epoch variable is set, which SetAllowAnyAppOsImage refuses.
        setAllowAnyOsImage(current);

        // A legacy app takes its epoch-less setter, which writes app epoch 0.
        addComposeHash(legacy).run();
        assertTrue(DstackApp(legacy).allowedComposeHashes(composeHash));
        // An epoch-aware app needs its rows named.
        AddComposeHash script = addComposeHash(current);
        vm.expectRevert(bytes("set APP_EPOCH, or FROM_APP_EPOCH and TO_APP_EPOCH"));
        script.run();

        vm.setEnv("APP_EPOCH", "1");
        addComposeHash(current).run();
        assertFalse(DstackApp(current).allowedComposeHashesAtEpoch(0, composeHash));
        assertTrue(DstackApp(current).allowedComposeHashesAtEpoch(1, composeHash));
        script = addComposeHash(legacy);
        vm.expectRevert(bytes("this app predates app epochs: only APP_EPOCH=0 applies"));
        script.run();

        // TEE variant policies take `any` or names, and exist only in current apps.
        vm.setEnv("APP_EPOCH", "0");
        vm.setEnv("APP_CONTRACT_ADDR", vm.toString(current));
        vm.setEnv("TEE_VARIANTS", "dstack-tdx,dstack-gcp-tdx");
        SetTeeVariants teeScript = new SetTeeVariants();
        teeScript.setUp();
        teeScript.run();
        assertFalse(DstackApp(current).allowAnyTeeVariant());
        string[] memory names = DstackApp(current).allowedTeeVariants();
        assertEq(names.length, 2);
        assertEq(names[1], "dstack-gcp-tdx");
        vm.setEnv("TEE_VARIANTS", "any");
        teeScript.run();
        assertTrue(DstackApp(current).allowAnyTeeVariant());
        // An unset or empty TEE_VARIANTS must not lock everything out.
        vm.setEnv("TEE_VARIANTS", "");
        vm.expectRevert(bytes("set TEE_VARIANTS to any or platform names"));
        teeScript.run();
        assertTrue(DstackApp(current).allowAnyTeeVariant());
        vm.setEnv("TEE_VARIANTS", "any");
        vm.setEnv("APP_CONTRACT_ADDR", vm.toString(legacy));
        teeScript = new SetTeeVariants();
        teeScript.setUp();
        vm.expectRevert(bytes("this app predates TEE variant policies"));
        teeScript.run();

        appOsImageScripts(current, owner);
    }

    function setAllowAnyOsImage(address current) internal {
        vm.setEnv("APP_CONTRACT_ADDR", vm.toString(current));
        vm.setEnv("ALLOW_ANY_OS_IMAGE", "false");
        SetAllowAnyAppOsImage script = new SetAllowAnyAppOsImage();
        script.setUp();
        script.run();
        assertFalse(DstackApp(current).allowAnyOsImage());
        vm.setEnv("ALLOW_ANY_OS_IMAGE", "true");
        script.run();
        assertTrue(DstackApp(current).allowAnyOsImage());
    }

    // APP_CONTRACT_ADDR still names the legacy app.
    function appOsImageScripts(address current, address owner) internal {
        // App OS image rows take app epochs, and exist only in current apps; the
        // switch covers every epoch, so it refuses one.
        bytes32 imageHash = bytes32(uint256(0x1a));
        vm.setEnv("OS_IMAGE_HASH", vm.toString(imageHash));
        // GetAppSettings reports the policies an older app lacks instead of reverting.
        GetAppSettings settings = new GetAppSettings();
        settings.setUp();
        settings.run();
        AddAppOsImage imageScript = new AddAppOsImage();
        imageScript.setUp();
        bytes memory predates = bytes("this app predates OS image policies: upgrade the app implementation first");
        vm.expectRevert(predates);
        imageScript.run();
        // An epoch-aware app from before the policy is refused the same way.
        vm.setEnv("APP_CONTRACT_ADDR", vm.toString(deployApp("DstackAppV067.sol:DstackApp", owner)));
        settings = new GetAppSettings();
        settings.setUp();
        settings.run();
        imageScript = new AddAppOsImage();
        imageScript.setUp();
        vm.expectRevert(predates);
        imageScript.run();
        SetAllowAnyAppOsImage anyImageScript = new SetAllowAnyAppOsImage();
        anyImageScript.setUp();
        vm.setEnv("ALLOW_ANY_OS_IMAGE", "false");
        vm.expectRevert(predates);
        anyImageScript.run();
        vm.setEnv("APP_CONTRACT_ADDR", vm.toString(current));
        imageScript = new AddAppOsImage();
        imageScript.setUp();
        imageScript.run();
        assertTrue(DstackApp(current).allowedOsImagesAtEpoch(0, imageHash));
        anyImageScript = new SetAllowAnyAppOsImage();
        anyImageScript.setUp();
        vm.expectRevert(
            bytes("allowAnyOsImage covers every app epoch: unset APP_EPOCH, FROM_APP_EPOCH and TO_APP_EPOCH")
        );
        anyImageScript.run();
        RemoveAppOsImage removeImageScript = new RemoveAppOsImage();
        removeImageScript.setUp();
        removeImageScript.run();
        assertFalse(DstackApp(current).allowedOsImagesAtEpoch(0, imageHash));
        checkUpgradeScripts(owner);
    }

    // The upgrade scripts upgrade released proxies, keep their state, and
    // refuse a storage layout that differs from the deployed one. They name no
    // signer, so forge takes the only key it knows, the owner's.
    function checkUpgradeScripts(address owner) internal {
        address appImpl = deployCode("DstackAppV060.sol:DstackApp");
        address kms = Upgrades.deployUUPSProxy(
            "DstackKmsV060.sol:DstackKms", abi.encodeWithSignature("initialize(address,address)", owner, appImpl)
        );
        address app = deployApp("DstackAppV060.sol:DstackApp", owner);
        vm.prank(owner);
        DstackKms(kms).setGatewayAppId("gateway");
        vm.setEnv("KMS_CONTRACT_ADDR", vm.toString(kms));
        vm.setEnv("APP_CONTRACT_ADDR", vm.toString(app));
        address kmsImpl = Upgrades.getImplementationAddress(kms);

        UpgradeKms upgradeKms = new UpgradeKms();
        vm.setEnv("REFERENCE_CONTRACT", "DstackAppV060.sol:DstackApp");
        try upgradeKms.run() {
            assertTrue(false, "upgraded over an incompatible storage layout");
        } catch Error(string memory reason) {
            assertTrue(vm.contains(reason, "Replaced `allowedComposeHashes` with `gatewayAppId`"), reason);
        }
        vm.stopBroadcast();
        assertEq(Upgrades.getImplementationAddress(kms), kmsImpl);

        vm.setEnv("REFERENCE_CONTRACT", "DstackKmsV060.sol:DstackKms");
        upgradeKms.run();
        assertEq(DstackKms(kms).owner(), owner);
        assertEq(DstackKms(kms).gatewayAppId(), "gateway");
        assertEq(DstackKms(kms).rootEpochCount(), 0);

        vm.setEnv("REFERENCE_CONTRACT", "DstackAppV060.sol:DstackApp");
        new UpgradeApp().run();
        assertEq(DstackApp(app).owner(), owner);
        assertTrue(DstackApp(app).allowAnyOsImage());
    }
}
