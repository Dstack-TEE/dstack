# SPDX-FileCopyrightText: © 2026 Phala Network <dstack@phala.network>
# SPDX-License-Identifier: Apache-2.0

"""Focused regression tests for vmm-cli update request construction."""

from __future__ import annotations

import argparse
import base64
import contextlib
import hashlib
import importlib.util
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from eth_keys import keys
from eth_utils import keccak
from pyhpke import AEADId, CipherSuite, KDFId, KEMId


def load_vmm_cli():
    """Load the executable vmm-cli.py as a normal Python module."""
    path = Path(__file__).resolve().parents[1] / "vmm-cli.py"
    spec = importlib.util.spec_from_file_location("dstack_vmm_cli", path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


VMM_CLI = load_vmm_cli()


def xwing_open(seed: bytes, envelope: dict) -> bytes:
    """Open a version 2 envelope with an X-Wing seed, independently of vmm-cli's sender."""
    expanded = hashlib.shake_256(seed).digest(96)
    sk_x = X25519PrivateKey.from_private_bytes(expanded[64:])
    enc = base64.b64decode(envelope["enc"], validate=True)
    ss_m = MLKEM768PrivateKey.from_seed_bytes(expanded[:64]).decapsulate(enc[:1088])
    ss_x = sk_x.exchange(X25519PublicKey.from_public_bytes(enc[1088:]))
    pk_x = sk_x.public_key().public_bytes_raw()
    shared_secret = hashlib.sha3_256(
        ss_m + ss_x + enc[1088:] + pk_x + b"\\.//^\\"
    ).digest()
    # Reuse pyhpke's key schedule through a KEM that returns the shared secret.
    suite = VMM_CLI.xwing_cipher_suite()
    suite.kem.decap = lambda *_: shared_secret
    info = "dstack-sealed-env-v2:{root_epoch}:{app_epoch}".format(**envelope)
    context = suite.create_recipient_context(enc, None, info=info.encode())
    return context.open(base64.b64decode(envelope["ciphertext"], validate=True))


def xwing_public_key(seed: bytes) -> bytes:
    """Return the X-Wing public key of a seed."""
    expanded = hashlib.shake_256(seed).digest(96)
    pk_m = MLKEM768PrivateKey.from_seed_bytes(expanded[:64]).public_key()
    pk_x = X25519PrivateKey.from_private_bytes(expanded[64:]).public_key()
    return pk_m.public_bytes_raw() + pk_x.public_bytes_raw()


def listed_image(name, metadata):
    """Return a ListImages entry with the raw metadata.json as its description."""
    return {
        "name": name,
        "description": json.dumps(metadata),
        **{
            key: metadata[key]
            for key in ("sealed_env", "app_epoch_pin")
            if key in metadata
        },
    }


class UpdateVmTests(unittest.TestCase):
    """Verify update flags are not silently discarded by the CLI."""

    def test_kms_urls_are_sent_to_upgrade_app(self) -> None:
        """Send both the update flag and requested KMS URL list."""
        cli = VMM_CLI.VmmCLI("http://127.0.0.1:8080")
        calls: list[tuple[str, dict]] = []
        cli.rpc_call = lambda method, params=None: calls.append((method, params)) or {}

        with contextlib.redirect_stdout(io.StringIO()):
            cli.update_vm("vm-id", kms_urls=["https://kms.example:8000"])

        self.assertEqual(
            calls,
            [
                (
                    "UpgradeApp",
                    {
                        "id": "vm-id",
                        "update_kms_urls": True,
                        "kms_urls": ["https://kms.example:8000"],
                    },
                )
            ],
        )

    def test_launch_ticket_is_sent_and_removed(self) -> None:
        """Send a replacement ticket, and an empty one to remove it."""
        cli = VMM_CLI.VmmCLI("http://127.0.0.1:8080")
        calls: list[tuple[str, dict]] = []
        cli.rpc_call = lambda method, params=None: calls.append((method, params)) or {}

        with contextlib.redirect_stdout(io.StringIO()):
            cli.update_vm("vm-id", launch_ticket="t" * 32)
            cli.update_vm("vm-id", launch_ticket="")

        self.assertEqual(
            [params["launch_ticket"] for _, params in calls], ["t" * 32, ""]
        )

    def test_app_epoch_is_pinned_and_removed(self) -> None:
        """Pin epoch zero, then remove the pin; refuse before any change lands."""
        cli = VMM_CLI.VmmCLI("http://127.0.0.1:8080")
        updates: list[dict] = []
        supported = True

        def rpc(method, params=None):
            if method == "GetInfo":
                return {"found": True, "info": {"configuration": {"image": "img"}}}
            if method == "ListImages":
                return {"images": [{"name": "img", "app_epoch_pin": supported}]}
            updates.append(params)
            return {}

        cli.rpc_call = rpc
        with contextlib.redirect_stdout(io.StringIO()):
            cli.update_vm("vm-id", vcpu=2, app_epoch=0)
            cli.update_vm("vm-id", no_app_epoch=True)
            with self.assertRaises(ValueError):
                cli.update_vm("vm-id", app_epoch=-1)
            supported = False
            with self.assertRaisesRegex(Exception, "does not support app epoch pins"):
                cli.update_vm("vm-id", vcpu=4, app_epoch=1)

        self.assertEqual(
            updates,
            [
                # The resize rides on the same request as the pin.
                {"id": "vm-id", "vcpu": 2, "update_app_epoch": True, "app_epoch": 0},
                {"id": "vm-id", "update_app_epoch": True},
            ],
        )

    def test_env_is_sealed_only_at_a_typed_app_epoch(self) -> None:
        """Never seal at an epoch only the host reports."""
        seal = VMM_CLI.VmmCLI.sealing_app_epoch
        self.assertIsNone(seal("vm", {}, None, False))
        self.assertEqual(seal("vm", {"app_epoch": 1}, 1, False), 1)
        self.assertIsNone(seal("vm", {"app_epoch": 1}, None, True))
        with self.assertRaisesRegex(Exception, "pass --app-epoch 1"):
            seal("vm", {"app_epoch": 1}, None, False)

    def test_compose_is_sent_as_is_with_env(self) -> None:
        """Send the rendered compose unchanged, refusing envs it does not allow."""
        cli = VMM_CLI.VmmCLI("http://127.0.0.1:8080")
        cli.rpc_call = Mock(return_value={"found": True, "info": {"app_id": "app"}})
        cli.encrypt_env_payload = Mock(return_value={"encrypted_env": "00"})
        cli.sealed_env_version = Mock(return_value=0)
        compose = '{"allowed_envs": ["A"]}'

        with (
            patch.object(VMM_CLI, "parse_env_file", return_value={"A": "1"}),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            cli.update_vm(
                "vm", app_compose=compose, env_file="env", kms_urls=["https://kms"]
            )
            method, payload = cli.rpc_call.call_args.args
            self.assertEqual(method, "UpgradeApp")
            self.assertEqual(payload["compose_file"], compose)
            self.assertEqual(payload["encrypted_env"], "00")
            with self.assertRaisesRegex(Exception, "A not in allowed_envs"):
                cli.update_vm("vm", env_file="env", kms_urls=["https://kms"])
            cli.update_vm(
                "vm",
                app_compose='{"allowed_envs": ["A: int"]}',
                env_file="env",
                kms_urls=["https://kms"],
            )

    def test_env_only_update_keeps_compose_and_kms_urls(self) -> None:
        """Send neither a compose nor KMS URLs when only the env changes."""
        cli = VMM_CLI.VmmCLI("http://127.0.0.1:8080")
        info = {
            "app_id": "app",
            "configuration": {"compose_file": '{"allowed_envs": ["A"]}'},
        }
        cli.rpc_call = Mock(return_value={"found": True, "info": info})
        cli.encrypt_env_payload = Mock(return_value={"encrypted_env": "00"})
        cli.sealed_env_version = Mock(return_value=0)

        with (
            patch.object(VMM_CLI, "parse_env_file", return_value={"A": "1"}),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            cli.update_vm("vm", env_file="env", kms_encrypt_url="https://kms")

        self.assertEqual(cli.encrypt_env_payload.call_args.args[2], "https://kms")
        self.assertEqual(
            cli.rpc_call.call_args.args,
            ("UpgradeApp", {"id": "vm", "encrypted_env": "00"}),
        )

    def test_launch_token_must_match_compose(self) -> None:
        """Refuse an APP_LAUNCH_TOKEN the compose does not pin."""
        cli = VMM_CLI.VmmCLI("http://127.0.0.1:8080")
        cli.rpc_call = Mock(return_value={"found": True, "info": {"app_id": "app"}})
        cli.encrypt_env_payload = Mock(return_value={})
        cli.sealed_env_version = Mock(return_value=0)
        token_hash = hashlib.sha256(b"token").hexdigest()

        def update(token: str) -> None:
            compose = {
                "allowed_envs": ["APP_LAUNCH_TOKEN"],
                "launch_token_hash": token_hash,
            }
            with patch.object(
                VMM_CLI, "parse_env_file", return_value={"APP_LAUNCH_TOKEN": token}
            ):
                cli.update_vm(
                    "vm",
                    app_compose=json.dumps(compose),
                    env_file="env",
                    kms_urls=["https://kms"],
                )

        with contextlib.redirect_stdout(io.StringIO()):
            update("token")
            with self.assertRaisesRegex(Exception, "launch_token_hash"):
                update("other")


class ComposeTests(unittest.TestCase):
    """Verify the app compose written by `compose`."""

    def compose(self, *scripts: str, env: str = "", specs: tuple = ()) -> dict:
        """Run `compose` with these init scripts, env file and env specs."""
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            (tmp / "docker-compose.yaml").write_text("services: {}")
            (tmp / ".env").write_text(env)
            paths = []
            for i, script in enumerate(scripts):
                paths.append(tmp / f"init{i}.sh")
                paths[-1].write_text(script)
            args = argparse.Namespace(
                name="app",
                docker_compose=tmp / "docker-compose.yaml",
                env_file=tmp / ".env",
                env_spec=list(specs),
                kms=bool(env),
                gateway=False,
                local_key_provider=False,
                key_provider_id=None,
                key_provider=None,
                public_logs=False,
                public_sysinfo=False,
                no_instance_id=False,
                secure_time=False,
                no_storage_discard=False,
                prelaunch_script=None,
                init_script=paths,
                swap=None,
                event_log_version=None,
                output=tmp / "app-compose.json",
            )
            with contextlib.redirect_stdout(io.StringIO()):
                VMM_CLI.VmmCLI("http://127.0.0.1:8080").create_app_compose(args)
            return json.loads(args.output.read_text())

    def test_init_script_shape_follows_manifest_version(self) -> None:
        """Write one script as a v2 string and several as a v3 array."""
        self.assertNotIn("init_script", self.compose())
        one = self.compose("echo a")
        self.assertEqual((one["manifest_version"], one["init_script"]), (2, "echo a"))
        two = self.compose("echo a", "echo b")
        self.assertEqual(
            (two["manifest_version"], two["init_script"]), ("3", ["echo a", "echo b"])
        )

    def test_launch_token_hash_is_written_last(self) -> None:
        """Pin APP_LAUNCH_TOKEN after every other field, where jq would add it."""
        compose = self.compose("echo a", env="APP_LAUNCH_TOKEN=token\nA=1\n")
        self.assertEqual(compose["allowed_envs"], ["APP_LAUNCH_TOKEN", "A"])
        self.assertEqual(
            list(compose.items())[-1],
            ("launch_token_hash", hashlib.sha256(b"token").hexdigest()),
        )

    def test_env_specs_come_first(self) -> None:
        """List `--env-spec` entries in order, then names they do not cover."""
        specs = ("PORT: int(1..=65535)", "TOKEN", "PORT: /8.*/")
        compose = self.compose(env="A=1\nPORT=8080\nTOKEN=t\n", specs=specs)
        self.assertEqual(compose["allowed_envs"], [*specs, "A"])


class EnvSpecTests(unittest.TestCase):
    """Verify `--env-spec` arguments."""

    def test_env_spec_arguments_are_checked(self) -> None:
        """Accept a bare name or a name with a spec, and nothing else."""
        for entry in ["TOKEN", "_A1", "PORT: int(1..=65535)", "NET:/a|b/"]:
            self.assertEqual(VMM_CLI.env_spec(entry), entry)
        for entry in ["", "PORT int", "PORT : int", "1A", "A-B", "PORT:", "PORT: "]:
            with self.assertRaises(argparse.ArgumentTypeError):
                VMM_CLI.env_spec(entry)


class LaunchTicketTests(unittest.TestCase):
    """Pin the hash the contracts allow; the KMS computes the same."""

    def test_hash_is_domain_separated(self) -> None:
        """Hash under the dstack-launch-ticket/v1 domain."""
        self.assertEqual(
            VMM_CLI.launch_ticket_hash("t" * 32),
            "0x8185a84114cfd5c0fb70e2233dee133cfa6467b58537ece8b27137828baabecc",
        )


class SealedEnvTests(unittest.TestCase):
    """Exercise signed recipient selection and SealedEnv compatibility."""

    def setUp(self):
        """Create synthetic keys, a signed response and an isolated client."""
        self.app_id = "11" * 20
        self.epoch = 3
        self.timestamp = 1700000000
        self.clock = patch.object(VMM_CLI.time, "time", return_value=self.timestamp)
        self.clock.start()
        self.addCleanup(self.clock.stop)
        self.signer = keys.PrivateKey(b"\x22" * 32)
        self.pin = self.signer.public_key.to_compressed_bytes().hex()
        self.suite = CipherSuite.new(
            KEMId.DHKEM_X25519_HKDF_SHA256, KDFId.HKDF_SHA256, AEADId.AES256_GCM
        )
        self.recipient = self.suite.kem.derive_key_pair(b"test recipient key material")
        self.response = {
            "public_key": self.recipient.public_key.to_public_bytes().hex(),
            "root_epoch": self.epoch,
            "timestamp": self.timestamp,
        }
        digest = keccak(
            b"dstack-sealed-env-pubkey-v1:"
            + bytes.fromhex(self.app_id)
            + self.epoch.to_bytes(4, "big")
            + (0).to_bytes(4, "big")
            + bytes.fromhex(self.response["public_key"])
            + self.timestamp.to_bytes(8, "big")
        )
        self.response["signature"] = self.signer.sign_msg_hash(digest).to_bytes().hex()
        self.xwing_seed = b"\x07" * 32
        self.response["xwing_public_key"] = xwing_public_key(self.xwing_seed).hex()
        self.sign_xwing(b"dstack-sealed-env-pubkey-v2:")
        self.cli = VMM_CLI.VmmCLI("https://vmm.example")
        self.cli.client.request = Mock(return_value=(200, self.response))
        self.cli.get_app_env_encrypt_pub_key = Mock(
            return_value=self.response["public_key"]
        )
        self.pins = patch.object(VMM_CLI, "load_whitelist", return_value=[self.pin])
        self.pins.start()
        self.addCleanup(self.pins.stop)
        self.envs = {"SECRET": "synthetic test value", "UNICODE": "测试"}

    def sign_xwing(self, prefix: bytes) -> None:
        """Sign the response's X-Wing key under `prefix`."""
        digest = keccak(
            prefix
            + bytes.fromhex(self.app_id)
            + self.epoch.to_bytes(4, "big")
            + self.response.get("app_epoch", 0).to_bytes(4, "big")
            + bytes.fromhex(self.response["xwing_public_key"])
            + self.timestamp.to_bytes(8, "big")
        )
        self.response["xwing_signature"] = (
            self.signer.sign_msg_hash(digest).to_bytes().hex()
        )

    def decrypt_v2(self, payload, app_epoch=0):
        """Open a version 2 payload with the X-Wing recipient seed."""
        self.assertNotIn("encrypted_env", payload)
        envelope = json.loads(bytes.fromhex(payload["sealed_env"]))
        self.assertEqual(
            (envelope["version"], envelope["root_epoch"], envelope["app_epoch"]),
            (2, self.epoch, app_epoch),
        )
        self.assertEqual(
            json.loads(xwing_open(self.xwing_seed, envelope)),
            {"env": [{"key": k, "value": v} for k, v in self.envs.items()]},
        )
        with self.assertRaises(Exception):
            xwing_open(self.xwing_seed, {**envelope, "root_epoch": self.epoch + 1})

    def test_xwing_payload_round_trip(self):
        """Seal version 2 to the signed X-Wing key."""
        self.decrypt_v2(self.cli.encrypt_env_payload(self.envs, self.app_id, None, 2))
        self.cli.get_app_env_encrypt_pub_key.assert_not_called()

    def test_xwing_key_is_required_and_signed(self):
        """Never fall back to version 1 when the X-Wing key is missing or unsigned."""
        for change in [
            {"xwing_public_key": None, "xwing_signature": None},
            {"xwing_public_key": "", "xwing_signature": ""},
            {"xwing_signature": ""},
            {"xwing_public_key": "44" * 1216},
            {"xwing_public_key": self.response["public_key"]},
            # The version 1 signature never authenticates the X-Wing key.
            {"xwing_signature": self.response["signature"]},
        ]:
            response = {k: v for k, v in {**self.response, **change}.items() if v}
            with self.subTest(change=change):
                self.cli.client.request.return_value = (200, response)
                with self.assertRaises(ValueError):
                    self.cli.encrypt_env_payload(self.envs, self.app_id, None, 2)
        self.cli.get_app_env_encrypt_pub_key.assert_not_called()

    def test_historical_xwing_key_only_at_a_pinned_app_epoch(self):
        """Accept the historical version 2 tag only for a pinned app epoch."""
        self.response["app_epoch"] = 2
        self.sign_xwing(b"dstack-sealed-env-pubkey-historical-v2:")
        self.decrypt_v2(
            self.cli.encrypt_env_payload(self.envs, self.app_id, None, 2, 2), 2
        )
        with self.assertRaisesRegex(ValueError, "not pinned"):
            self.cli.encrypt_env_payload(self.envs, self.app_id, None, 2)
        # The version 1 historical tag does not authenticate the X-Wing key.
        digest = keccak(
            b"dstack-sealed-env-pubkey-historical-v1:"
            + bytes.fromhex(self.app_id)
            + self.epoch.to_bytes(4, "big")
            + (2).to_bytes(4, "big")
            + bytes.fromhex(self.response["xwing_public_key"])
            + self.timestamp.to_bytes(8, "big")
        )
        self.response["xwing_signature"] = (
            self.signer.sign_msg_hash(digest).to_bytes().hex()
        )
        with self.assertRaisesRegex(ValueError, "not pinned"):
            self.cli.encrypt_env_payload(self.envs, self.app_id, None, 2, 2)

    def test_image_metadata_never_selects_a_weaker_version(self):
        """Seal version 2 unless another is requested; metadata can only refuse."""
        old_image_or_vmm = "the image or the VMM may be outdated"
        for metadata, requested, version in [
            ({}, None, old_image_or_vmm),
            ({}, 1, old_image_or_vmm),
            ({}, 2, old_image_or_vmm),
            ({}, 0, 0),
            ({"sealed_env": True, "sealed_env_versions": [1, 2]}, 0, 0),
            (
                {"sealed_env": False, "sealed_env_versions": [1, 2]},
                None,
                "does not report SealedEnv support",
            ),
            ({"sealed_env": True, "sealed_env_versions": [1, 2]}, None, 2),
            ({"sealed_env": True, "sealed_env_versions": [2]}, None, 2),
            ({"sealed_env": True, "sealed_env_versions": [1, 2]}, 1, 1),
            ({"sealed_env": True}, 1, 1),
            ({"sealed_env": True, "sealed_env_versions": []}, 1, 1),
            ({"sealed_env": True}, None, old_image_or_vmm),
            ({"sealed_env": True}, 2, old_image_or_vmm),
            (
                {"sealed_env": True, "sealed_env_versions": [1]},
                None,
                "version 2; upgrade it",
            ),
            ({"sealed_env": True, "sealed_env_versions": [2]}, 1, "version 1$"),
        ]:
            with self.subTest(metadata=metadata, requested=requested):
                self.cli.rpc_call = Mock(
                    return_value={"images": [listed_image("image", metadata)]}
                )
                if isinstance(version, str):
                    with self.assertRaisesRegex(Exception, version):
                        self.cli.sealed_env_version("image", requested)
                else:
                    self.assertEqual(
                        self.cli.sealed_env_version("image", requested), version
                    )
                if requested != 0:
                    for image in ("other", None):
                        with self.assertRaisesRegex(Exception, "SealedEnv support"):
                            self.cli.sealed_env_version(image, requested)

    def decrypt(self, payload):
        """Check plaintext recovery and rejection under a different epoch context."""
        self.assertNotIn("encrypted_env", payload)
        envelope = json.loads(bytes.fromhex(payload["sealed_env"]))
        self.assertEqual(
            set(envelope), {"version", "root_epoch", "app_epoch", "enc", "ciphertext"}
        )
        self.assertEqual(envelope["version"], 1)
        self.assertEqual(envelope["root_epoch"], self.epoch)
        enc = base64.b64decode(envelope["enc"], validate=True)
        ciphertext = base64.b64decode(envelope["ciphertext"], validate=True)
        receiver = self.suite.create_recipient_context(
            enc,
            self.recipient.private_key,
            info=f"dstack-sealed-env-v1:{self.epoch}:0".encode(),
        )
        plaintext = json.loads(receiver.open(ciphertext, aad=b""))
        self.assertEqual(
            plaintext, {"env": [{"key": k, "value": v} for k, v in self.envs.items()]}
        )
        wrong_epoch = self.suite.create_recipient_context(
            enc, self.recipient.private_key, info=b"dstack-sealed-env-v1:0:0"
        )
        with self.assertRaises(Exception):
            wrong_epoch.open(ciphertext, aad=b"")

    def test_sealed_payload_round_trip_and_normalized_pins(self):
        """Accept equivalent pin encodings without using legacy encryption."""
        for pin in [self.pin, "0x" + self.pin.upper()]:
            with (
                self.subTest(pin=pin),
                patch.object(VMM_CLI, "load_whitelist", return_value=[pin]),
            ):
                self.decrypt(
                    self.cli.encrypt_env_payload(self.envs, self.app_id, None, 1)
                )
        self.cli.get_app_env_encrypt_pub_key.assert_not_called()

    def test_app_epoch_is_signed_and_used_for_sealing(self):
        """Bind the app epoch in both the signature and HPKE context."""

        def sign(prefix: bytes) -> None:
            digest = keccak(
                prefix
                + bytes.fromhex(self.app_id)
                + self.epoch.to_bytes(4, "big")
                + (2).to_bytes(4, "big")
                + bytes.fromhex(self.response["public_key"])
                + self.timestamp.to_bytes(8, "big")
            )
            self.response["signature"] = (
                self.signer.sign_msg_hash(digest).to_bytes().hex()
            )

        self.response["app_epoch"] = 2
        sign(b"dstack-sealed-env-pubkey-v1:")
        payload = self.cli.encrypt_env_payload(self.envs, self.app_id, None, 1)
        envelope = json.loads(bytes.fromhex(payload["sealed_env"]))
        self.assertEqual(envelope["version"], 1)
        self.assertEqual(envelope["app_epoch"], 2)
        receiver = self.suite.create_recipient_context(
            base64.b64decode(envelope["enc"]),
            self.recipient.private_key,
            info=f"dstack-sealed-env-v1:{self.epoch}:2".encode(),
        )
        plaintext = json.loads(receiver.open(base64.b64decode(envelope["ciphertext"])))
        self.assertEqual(
            plaintext, {"env": [{"key": k, "value": v} for k, v in self.envs.items()]}
        )
        self.cli.encrypt_env_payload(self.envs, self.app_id, None, 1, 2)
        self.assertEqual(
            self.cli.client.request.call_args.kwargs["body"],
            {"app_id": self.app_id, "app_epoch": 2},
        )
        # A KMS predating app epoch selection serves the current epoch instead.
        with self.assertRaisesRegex(Exception, "instead of the pinned 1"):
            self.cli.encrypt_env_payload(self.envs, self.app_id, None, 1, 1)
        # A retired epoch's key is accepted only for the epoch the caller pinned.
        sign(b"dstack-sealed-env-pubkey-historical-v1:")
        self.cli.encrypt_env_payload(self.envs, self.app_id, None, 1, 2)
        with self.assertRaises(ValueError):
            self.cli.encrypt_env_payload(self.envs, self.app_id, None, 1)
        self.response["app_epoch"] = 1
        with self.assertRaises(ValueError):
            self.cli.encrypt_env_payload(self.envs, self.app_id, None, 1)

    def test_unpinned_signer_never_becomes_trusted(self):
        """Reject recipients without an independently trusted signer."""
        for pins in [
            [],
            [keys.PrivateKey(b"\x33" * 32).public_key.to_compressed_bytes().hex()],
        ]:
            with (
                self.subTest(pins=pins),
                patch.object(VMM_CLI, "load_whitelist", return_value=pins),
                patch.object(self.cli, "confirm_untrusted_signer") as confirm,
            ):
                with self.assertRaisesRegex(ValueError, "not pinned"):
                    self.cli.encrypt_env_payload(self.envs, self.app_id, None, 1)
                confirm.assert_not_called()
        self.cli.get_app_env_encrypt_pub_key.assert_not_called()

    def test_signature_binds_every_field_and_app(self):
        """Reject mutations of the signed claim or application identity."""
        cases = [
            ("public_key", "44" * 32),
            ("root_epoch", 4),
            ("timestamp", self.timestamp + 1),
            ("signature", "00" * 65),
            ("signature", "00" * 64),
            ("public_key", "00" * 31),
            ("root_epoch", -1),
            ("root_epoch", 2**32),
            ("root_epoch", True),
            ("timestamp", -1),
            ("timestamp", 2**64),
            ("timestamp", True),
        ]
        for field, value in cases:
            with self.subTest(field=field, value=value):
                self.cli.client.request.return_value = (
                    200,
                    {**self.response, field: value},
                )
                with self.assertRaises(Exception):
                    self.cli.encrypt_env_payload(self.envs, self.app_id, None, 1)
        self.cli.client.request.return_value = (200, self.response)
        for app_id in ["55" * 20, "11" * 19]:
            with self.assertRaises(ValueError):
                self.cli.encrypt_env_payload(self.envs, app_id, None, 1)
        self.cli.get_app_env_encrypt_pub_key.assert_not_called()

    def test_pinned_signed_key_timestamp_window(self):
        """Enforce the freshness window for a trusted signer."""
        for age in [-60, 0, 300]:
            with (
                self.subTest(age=age),
                patch.object(VMM_CLI.time, "time", return_value=self.timestamp + age),
            ):
                self.decrypt(
                    self.cli.encrypt_env_payload(self.envs, self.app_id, None, 1)
                )
        for age, reason in [(-61, "future"), (301, "stale")]:
            with (
                self.subTest(age=age),
                patch.object(VMM_CLI.time, "time", return_value=self.timestamp + age),
            ):
                with self.assertRaisesRegex(ValueError, reason):
                    self.cli.encrypt_env_payload(self.envs, self.app_id, None, 1)
        self.cli.get_app_env_encrypt_pub_key.assert_not_called()

    def test_public_key_request_contains_only_app_id(self):
        """Keep epoch selection on the KMS rather than in the lookup request."""
        response = self.cli.get_sealed_env_pub_key(self.app_id)
        self.assertEqual(
            self.cli.client.request.call_args.kwargs["body"],
            {"app_id": self.app_id},
        )
        self.assertEqual(response["root_epoch"], self.epoch)

    def test_missing_rpc_cannot_replay_a_legacy_recipient(self):
        """Reject capability downgrade attempts using a captured legacy key."""
        legacy_digest = keccak(
            b"dstack-env-encrypt-pubkey:"
            + bytes.fromhex(self.app_id)
            + bytes.fromhex(self.response["public_key"])
        )
        legacy = {
            "public_key": self.response["public_key"],
            "signature": self.signer.sign_msg_hash(legacy_digest).to_bytes().hex(),
        }
        missing = {"error": "Service not found: GetSealedEnvPubKey"}
        errors = [(status, missing) for status in [400, 404]]
        errors += [
            (
                400,
                {
                    "error": f"Request failed with status={status}, error={json.dumps(missing)}"
                },
            )
            for status in ["400 Bad Request", "404 Not Found"]
        ]
        for error in errors:
            with (
                self.subTest(error=error),
                patch.object(VMM_CLI, "VmmClient") as client,
            ):
                client.return_value.request.side_effect = [error, (200, legacy)]
                with self.assertRaises(RuntimeError):
                    self.cli.encrypt_env_payload(
                        self.envs, self.app_id, "https://kms.example", 1
                    )
                client.return_value.request.assert_called_once()
        self.cli.get_app_env_encrypt_pub_key.assert_not_called()

    def test_errors_and_bad_responses_do_not_downgrade(self):
        """Fail closed on lookup errors and malformed key responses."""
        for status, body in [
            (401, {"error": "Service not found: GetSealedEnvPubKey"}),
            (403, {"error": "forbidden"}),
            (404, "Not Found"),
            (400, {"error": "invalid app"}),
            (500, {"error": "unavailable"}),
            (
                400,
                {
                    "error": 'Request failed with status=500 Internal Server Error, error={"error":"Service not found: GetSealedEnvPubKey"}'
                },
            ),
            (
                400,
                {
                    "error": 'Request failed with status=404 Not Found, error={"error":"other service"}'
                },
            ),
            (400, {"error": "Request failed with status=404 Not Found, error=invalid"}),
            (200, {}),
            (200, "invalid JSON"),
        ]:
            with self.subTest(status=status, body=body):
                self.cli.client.request.return_value = (status, body)
                with self.assertRaises(Exception):
                    self.cli.encrypt_env_payload(self.envs, self.app_id, None, 1)
        self.cli.client.request.side_effect = TimeoutError("test timeout")
        with self.assertRaises(TimeoutError):
            self.cli.encrypt_env_payload(self.envs, self.app_id, None, 1)
        self.cli.get_app_env_encrypt_pub_key.assert_not_called()

    def test_direct_kms_verifies_pin_and_does_not_forward_vmm_credentials(self):
        """Authenticate direct KMS keys without forwarding VMM credentials."""
        with patch.object(VMM_CLI, "VmmClient") as client:
            client.return_value.request.return_value = (200, self.response)
            self.decrypt(
                self.cli.encrypt_env_payload(
                    self.envs, self.app_id, "https://kms.example", 1
                )
            )
            client.assert_called_once_with("https://kms.example", verify_tls=False)
        self.cli.get_app_env_encrypt_pub_key.assert_not_called()

    def test_image_downgrade_and_env_replacement_share_one_request(self):
        """Replace the image and environment format in the same update."""

        def rpc(method, params=None):
            if method == "GetInfo":
                return {
                    "found": True,
                    "info": {
                        "app_id": self.app_id,
                        "configuration": {
                            "image": "new",
                            "compose_file": json.dumps(
                                {"allowed_envs": list(self.envs)}
                            ),
                        },
                    },
                }
            if method == "ListImages":
                return {
                    "images": [{"name": "new", "sealed_env": True}, {"name": "old"}]
                }
            return {}

        self.cli.rpc_call = Mock(side_effect=rpc)
        with (
            patch.object(VMM_CLI, "parse_env_file", return_value=self.envs),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            with self.assertRaisesRegex(Exception, "pass --sealed-env-version 0"):
                self.cli.update_vm(
                    "vm", image="old", env_file="env", kms_urls=["https://kms.example"]
                )
            self.cli.update_vm(
                "vm",
                image="old",
                env_file="env",
                kms_urls=["https://kms.example"],
                sealed_env_version=0,
            )
        calls = self.cli.rpc_call.call_args_list
        self.assertNotIn("ResizeVm", [call.args[0] for call in calls])
        method, payload = calls[-1].args
        self.assertEqual(method, "UpgradeApp")
        self.assertEqual(payload["image"], "old")
        self.assertIn("encrypted_env", payload)
        self.assertNotIn("sealed_env", payload)
        self.cli.client.request.assert_not_called()

    def test_create_and_update_send_only_the_negotiated_field(self):
        """Use the selected ciphertext field consistently across CLI commands."""
        compose = json.dumps({"kms_enabled": True, "allowed_envs": list(self.envs)})
        args = argparse.Namespace(
            compose="compose.json",
            env_file="env",
            name="vm",
            image="image",
            vcpu=1,
            memory=1024,
            disk=10,
            app_id=self.app_id,
            user_config=None,
            port=None,
            hugepages=False,
            pin_numa=False,
            stopped=False,
            no_tee=False,
            annotation=None,
            launch_ticket_file=None,
            app_epoch=None,
            disk_prealloc=None,
            simulated_tee=None,
            swap=None,
            ppcie=False,
            gpu=None,
            kms_url=["https://kms.example"],
            gateway_url=None,
            net_queues=None,
            net=None,
            net_vhost=None,
            kms_encrypt_url=None,
            sealed_env_version=None,
        )

        def rpc(method, params=None):
            if method == "ListImages":
                return {"images": [listed_image("image", capability)]}
            if method == "GetInfo":
                return {
                    "found": True,
                    "info": {
                        "app_id": self.app_id,
                        "configuration": {
                            "compose_file": compose,
                            "image": "image",
                            "app_epoch": args.app_epoch,
                        },
                    },
                }
            return {"id": "vm"}

        self.cli.rpc_call = Mock(side_effect=rpc)
        with (
            patch.object(VMM_CLI.os.path, "exists", return_value=True),
            patch.object(VMM_CLI, "read_utf8", return_value=compose),
            patch.object(VMM_CLI, "parse_env_file", return_value=self.envs),
            patch.object(VMM_CLI, "VmmClient") as client,
            contextlib.redirect_stdout(io.StringIO()),
        ):
            for capability, args.sealed_env_version in [
                ({"sealed_env": True, "sealed_env_versions": [1, 2]}, None),
                ({"sealed_env": True}, 1),
                ({"sealed_env": False}, 0),
                ({}, 0),
            ]:
                client.return_value.request.return_value = (200, self.response)
                for action in [
                    lambda: self.cli.create_vm(args),
                    lambda: self.cli.update_vm(
                        "vm",
                        env_file="env",
                        kms_urls=args.kms_url,
                        sealed_env_version=args.sealed_env_version,
                    ),
                ]:
                    with self.subTest(capability=capability, action=action):
                        self.cli.rpc_call.reset_mock()
                        action()
                        method, payload = self.cli.rpc_call.call_args.args
                        self.assertIn(method, ["CreateVm", "UpgradeApp"])
                        if args.sealed_env_version is None and capability.get(
                            "sealed_env"
                        ):
                            self.decrypt_v2(payload)
                        elif capability.get("sealed_env"):
                            self.decrypt(payload)
                        else:
                            self.assertIn("encrypted_env", payload)
                            self.assertNotIn("sealed_env", payload)

            # A pin is sent only to an image the VMM reports honoring it.
            args.env_file, args.app_epoch = None, 0
            for capability in [{"app_epoch_pin": True}, {}]:
                self.cli.rpc_call.reset_mock()
                if capability:
                    self.cli.create_vm(args)
                    method, payload = self.cli.rpc_call.call_args.args
                    self.assertEqual((method, payload["app_epoch"]), ("CreateVm", 0))
                else:
                    with self.assertRaisesRegex(Exception, "does not support"):
                        self.cli.create_vm(args)
                    methods = [c.args[0] for c in self.cli.rpc_call.call_args_list]
                    self.assertNotIn("CreateVm", methods)

            # --env-file with --kms-encrypt-url works without overriding manifest kms_urls.
            capability = {"sealed_env": True}
            args.sealed_env_version = 1
            args.env_file = "env"
            args.app_epoch = None
            args.kms_url = None
            args.kms_encrypt_url = "https://127.0.0.1:13444"
            client.return_value.request.return_value = (200, self.response)
            self.cli.rpc_call.reset_mock()
            self.cli.create_vm(args)
            method, payload = self.cli.rpc_call.call_args.args
            self.assertEqual(method, "CreateVm")
            self.assertNotIn("kms_urls", payload)
            self.decrypt(payload)


if __name__ == "__main__":
    unittest.main()
