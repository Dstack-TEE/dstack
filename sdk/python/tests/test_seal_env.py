# SPDX-FileCopyrightText: © 2026 Phala Network <dstack@phala.network>
#
# SPDX-License-Identifier: Apache-2.0

import base64
import hashlib
import json

from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey
from pyhpke import AEADId
from pyhpke import CipherSuite
from pyhpke import KDFId
from pyhpke import KEMId
from pyhpke import KEMKeyInterface
import pytest

from dstack_sdk import EnvVar
from dstack_sdk import seal_env
from dstack_sdk import seal_env_v2
from dstack_sdk.seal_env import _XWing


@pytest.mark.parametrize("app_epoch", [0, 2])
def test_sealed_env_round_trip(app_epoch):
    suite = CipherSuite.new(
        KEMId.DHKEM_X25519_HKDF_SHA256, KDFId.HKDF_SHA256, AEADId.AES256_GCM
    )
    keys = suite.kem.derive_key_pair(b"public sealed env test fixture")
    envelope = json.loads(
        seal_env(
            [EnvVar("MESSAGE", "Hello 世界")],
            keys.public_key.to_public_bytes().hex(),
            2,
            app_epoch,
        )
    )
    assert envelope["version"] == 1
    assert envelope["root_epoch"] == 2
    assert envelope["app_epoch"] == app_epoch
    context = suite.create_recipient_context(
        base64.b64decode(envelope["enc"]),
        keys.private_key,
        info=f"dstack-sealed-env-v1:2:{app_epoch}".encode(),
    )
    plaintext = context.open(base64.b64decode(envelope["ciphertext"]))
    assert json.loads(plaintext) == {"env": [{"key": "MESSAGE", "value": "Hello 世界"}]}
    wrong_epoch = suite.create_recipient_context(
        base64.b64decode(envelope["enc"]),
        keys.private_key,
        info=f"dstack-sealed-env-v1:3:{app_epoch}".encode(),
    )
    with pytest.raises(Exception):
        wrong_epoch.open(base64.b64decode(envelope["ciphertext"]))


@pytest.mark.parametrize("epoch", [-1, 2**32, True, 0.5])
def test_invalid_sealed_epoch(epoch):
    with pytest.raises(ValueError, match="uint32"):
        seal_env([], "", epoch, 0)


@pytest.mark.parametrize("app_epoch", [0, 2])
def test_sealed_key_signature_context(app_epoch):
    import time

    from eth_keys import keys
    from eth_utils import keccak

    from dstack_sdk import verify_sealed_env_public_key

    signer = keys.PrivateKey(bytes([7]) * 32)
    app = bytes([1]) * 20
    public_key = bytes([2]) * 32
    epoch = 3
    timestamp = int(time.time())
    message = (
        b"dstack-sealed-env-pubkey-v1:"
        + app
        + epoch.to_bytes(4, "big")
        + app_epoch.to_bytes(4, "big")
        + public_key
        + timestamp.to_bytes(8, "big")
    )
    signature = signer.sign_msg_hash(keccak(message)).to_bytes()
    trusted = "0x" + signer.public_key.to_compressed_bytes().hex()
    assert (
        verify_sealed_env_public_key(
            public_key, signature, app.hex(), epoch, app_epoch, timestamp
        )
        == trusted
    )
    assert (
        verify_sealed_env_public_key(
            public_key, signature, app.hex(), epoch + 1, app_epoch, timestamp
        )
        != trusted
    )
    assert (
        verify_sealed_env_public_key(
            public_key,
            signature,
            app.hex(),
            epoch,
            app_epoch,
            timestamp - 1000,
        )
        is None
    )

    assert (
        verify_sealed_env_public_key(
            public_key, signature, app.hex(), epoch, app_epoch + 1, timestamp
        )
        != trusted
    )


class _XWingReceiver(_XWing):
    """Test-only X-Wing decapsulation from a 32-byte seed."""

    def decap(self, enc, skr, pks=None):
        expanded = hashlib.shake_256(skr.raw).digest(96)
        sk_x = X25519PrivateKey.from_private_bytes(expanded[64:])
        pk_x = sk_x.public_key().public_bytes_raw()
        ss_m = MLKEM768PrivateKey.from_seed_bytes(expanded[:64]).decapsulate(enc[:1088])
        ss_x = sk_x.exchange(X25519PublicKey.from_public_bytes(enc[1088:]))
        return hashlib.sha3_256(
            ss_m + ss_x + enc[1088:] + pk_x + bytes.fromhex("5c2e2f2f5e5c")
        ).digest()


def _xwing_public_key(seed):
    expanded = hashlib.shake_256(seed).digest(96)
    pk_m = MLKEM768PrivateKey.from_seed_bytes(expanded[:64]).public_key()
    pk_x = X25519PrivateKey.from_private_bytes(expanded[64:]).public_key()
    return pk_m.public_bytes_raw() + pk_x.public_bytes_raw()


@pytest.mark.parametrize("app_epoch", [0, 2])
def test_sealed_env_v2_round_trip(app_epoch):
    seed = bytes([7]) * 32
    envelope = json.loads(
        seal_env_v2(
            [EnvVar("MESSAGE", "Hello 世界")],
            _xwing_public_key(seed).hex(),
            3,
            app_epoch,
        )
    )
    assert envelope["version"] == 2
    assert envelope["root_epoch"] == 3
    assert envelope["app_epoch"] == app_epoch
    enc = base64.b64decode(envelope["enc"])
    assert len(enc) == 1120
    base = CipherSuite.new(
        KEMId.DHKEM_X25519_HKDF_SHA256, KDFId.HKDF_SHA256, AEADId.AES256_GCM
    )
    suite = CipherSuite(_XWingReceiver(), base.kdf, base.aead)

    def open_with(info):
        context = suite.create_recipient_context(
            enc, KEMKeyInterface(seed), info=info.encode()
        )
        return context.open(base64.b64decode(envelope["ciphertext"]))

    plaintext = open_with(f"dstack-sealed-env-v2:3:{app_epoch}")
    assert json.loads(plaintext) == {"env": [{"key": "MESSAGE", "value": "Hello 世界"}]}
    for info in [
        f"dstack-sealed-env-v1:3:{app_epoch}",
        f"dstack-sealed-env-v2:4:{app_epoch}",
    ]:
        with pytest.raises(Exception):
            open_with(info)


def test_sealed_env_v2_rejects_x25519_key():
    with pytest.raises(ValueError, match="X-Wing"):
        seal_env_v2([], "00" * 32, 0, 0)


def test_sealed_key_v2_signature_context():
    import time

    from eth_keys import keys
    from eth_utils import keccak

    from dstack_sdk import verify_sealed_env_public_key
    from dstack_sdk import verify_sealed_env_public_key_v2

    signer = keys.PrivateKey(bytes([7]) * 32)
    app = bytes([1]) * 20
    public_key = bytes([2]) * 1216
    timestamp = int(time.time())

    def sign(prefix, app_epoch):
        message = (
            prefix
            + app
            + (3).to_bytes(4, "big")
            + app_epoch.to_bytes(4, "big")
            + public_key
            + timestamp.to_bytes(8, "big")
        )
        return signer.sign_msg_hash(keccak(message)).to_bytes()

    trusted = "0x" + signer.public_key.to_compressed_bytes().hex()
    signature = sign(b"dstack-sealed-env-pubkey-v2:", 2)
    verify = verify_sealed_env_public_key_v2
    assert verify(public_key, signature, app.hex(), 3, 2, timestamp) == trusted
    assert verify(public_key, signature, app.hex(), 4, 2, timestamp) != trusted
    assert verify(public_key, signature, app.hex(), 3, 1, timestamp) != trusted
    assert verify(public_key, signature, app.hex(), 3, 2, timestamp - 1000) is None
    assert verify(public_key[:32], signature, app.hex(), 3, 2, timestamp) is None
    historical = sign(b"dstack-sealed-env-pubkey-historical-v2:", 2)
    assert verify(public_key, historical, app.hex(), 3, 2, timestamp) != trusted
    # A v1 verifier never accepts the X-Wing key.
    assert (
        verify_sealed_env_public_key(public_key, signature, app.hex(), 3, 2, timestamp)
        is None
    )
