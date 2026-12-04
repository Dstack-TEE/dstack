# SPDX-FileCopyrightText: © 2026 Phala Network <dstack@phala.network>
#
# SPDX-License-Identifier: Apache-2.0

"""HPKE encryption for the versioned .sealed-env envelope."""

import base64
import hashlib
import json
from typing import Any
from typing import List
from typing import Optional

from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey
from pyhpke import AEADId
from pyhpke import CipherSuite
from pyhpke import KDFId
from pyhpke import KEMId
from pyhpke import KEMInterface
from pyhpke import KEMKeyInterface
from pyhpke import KEMKeyPair

from .encrypt_env_vars import EnvVar

_XWING_PUBLIC_KEY_SIZE = 1216
_MLKEM768_PUBLIC_KEY_SIZE = 1184
# XWingLabel of draft-connolly-cfrg-xwing-kem, the ASCII bytes of \./ /^\
_XWING_LABEL = bytes.fromhex("5c2e2f2f5e5c")


class _XWingKEMId:
    """HPKE KEM identifier of X-Wing, which pyhpke's KEMId does not list."""

    value = 0x647A


class _XWingPublicKey(KEMKeyInterface):
    def to_public_bytes(self) -> bytes:
        return bytes(self._key)


class _XWing(KEMInterface):
    """Sender side of the X-Wing KEM (ML-KEM-768 + X25519) for pyhpke."""

    @property
    def id(self) -> Any:
        return _XWingKEMId

    def deserialize_public_key(self, key: bytes) -> KEMKeyInterface:
        if len(key) != _XWING_PUBLIC_KEY_SIZE:
            raise ValueError("invalid sealed env X-Wing public key")
        return _XWingPublicKey(key)

    def encap(
        self,
        pkr: KEMKeyInterface,
        sks: Optional[KEMKeyInterface] = None,
        eks: Optional[KEMKeyPair] = None,
    ) -> tuple[bytes, bytes]:
        if sks is not None or eks is not None:
            raise ValueError("X-Wing supports only HPKE base mode")
        pk = pkr.to_public_bytes()
        pk_x = pk[_MLKEM768_PUBLIC_KEY_SIZE:]
        ss_m, ct_m = MLKEM768PublicKey.from_public_bytes(
            pk[:_MLKEM768_PUBLIC_KEY_SIZE]
        ).encapsulate()
        ek_x = X25519PrivateKey.generate()
        ct_x = ek_x.public_key().public_bytes_raw()
        ss_x = ek_x.exchange(X25519PublicKey.from_public_bytes(pk_x))
        shared_secret = hashlib.sha3_256(
            ss_m + ss_x + ct_x + pk_x + _XWING_LABEL
        ).digest()
        return shared_secret, ct_m + ct_x


def _check_epochs(root_epoch: int, app_epoch: int) -> None:
    if (
        isinstance(root_epoch, bool)
        or not isinstance(root_epoch, int)
        or not 0 <= root_epoch <= 0xFFFFFFFF
    ):
        raise ValueError("root_epoch must be a uint32")
    if (
        isinstance(app_epoch, bool)
        or not isinstance(app_epoch, int)
        or not 0 <= app_epoch <= 0xFFFFFFFF
    ):
        raise ValueError("app_epoch must be a uint32")


def _seal(
    suite: CipherSuite,
    version: int,
    envs: List[EnvVar],
    public_key_hex: str,
    root_epoch: int,
    app_epoch: int,
) -> str:
    _check_epochs(root_epoch, app_epoch)
    info = f"dstack-sealed-env-v{version}:{root_epoch}:{app_epoch}"
    public_key = suite.kem.deserialize_public_key(
        bytes.fromhex(public_key_hex.removeprefix("0x"))
    )
    plaintext = json.dumps(
        {"env": [{"key": env.key, "value": env.value} for env in envs]}
    ).encode()
    enc, context = suite.create_sender_context(public_key, info=info.encode())
    ciphertext = context.seal(plaintext)
    return json.dumps(
        {
            "version": version,
            "root_epoch": root_epoch,
            "app_epoch": app_epoch,
            "enc": base64.b64encode(enc).decode("ascii"),
            "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
        }
    )


def seal_env(
    envs: List[EnvVar], public_key_hex: str, root_epoch: int, app_epoch: int
) -> str:
    """Seal envs to a trusted epoch X25519 public key as a version 1 envelope."""
    suite = CipherSuite.new(
        KEMId.DHKEM_X25519_HKDF_SHA256, KDFId.HKDF_SHA256, AEADId.AES256_GCM
    )
    return _seal(suite, 1, envs, public_key_hex, root_epoch, app_epoch)


def seal_env_v2(
    envs: List[EnvVar], xwing_public_key_hex: str, root_epoch: int, app_epoch: int
) -> str:
    """Seal envs to a trusted epoch X-Wing public key as a version 2 envelope.

    Version 2 replaces the X25519 KEM with the post-quantum hybrid X-Wing
    (ML-KEM-768 + X25519). Pass the ``xwing_public_key`` of a
    ``GetSealedEnvPubKey`` response after checking it with
    :func:`verify_sealed_env_public_key_v2`.
    """
    # pyhpke has no X-Wing; borrow the KDF and AEAD of a standard suite. The
    # key schedule derives its suite ID from the KEM's id, 0x647A.
    base = CipherSuite.new(
        KEMId.DHKEM_X25519_HKDF_SHA256, KDFId.HKDF_SHA256, AEADId.AES256_GCM
    )
    suite = CipherSuite(_XWing(), base.kdf, base.aead)
    return _seal(suite, 2, envs, xwing_public_key_hex, root_epoch, app_epoch)
