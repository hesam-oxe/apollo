"""Correct cryptography utilities (fixes Shahin's PBKDF2 ImportError).

* Key derivation uses cryptography's real class: PBKDF2HMAC.
* A fresh random salt is generated for every encryption operation.
* Fernet provides authenticated encryption; wrong passphrase raises
  InvalidToken which we translate into a friendly ValueError.
"""

from __future__ import annotations

import base64
import json
import os

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

_ITERATIONS = 300_000


def _derive_key(passphrase: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=_ITERATIONS,
    )
    return base64.urlsafe_b64encode(kdf.derive(passphrase.encode()))


def encrypt_bytes(data: bytes, passphrase: str) -> dict[str, str]:
    salt = os.urandom(16)
    f = Fernet(_derive_key(passphrase, salt))
    token = f.encrypt(data)
    return {
        "v": "apollo-1",
        "kdf": "PBKDF2-HMAC-SHA256",
        "iterations": str(_ITERATIONS),
        "salt": base64.b64encode(salt).decode(),
        "data": token.decode(),
    }


def decrypt_bytes(package: dict[str, str], passphrase: str) -> bytes:
    try:
        salt = base64.b64decode(package["salt"])
        f = Fernet(_derive_key(passphrase, salt))
        return f.decrypt(package["data"].encode())
    except (KeyError, InvalidToken, ValueError) as exc:
        raise ValueError("Decryption failed: wrong passphrase or corrupted file") from exc


def encrypt_json(obj: object, passphrase: str) -> str:
    import json as _json

    payload = _json.dumps(obj, indent=2, default=str).encode()
    package = encrypt_bytes(payload, passphrase)

    def _json_default(o: object) -> str:
        if isinstance(o, bytes):
            return o.decode(errors="replace")
        return str(o)

    return json.dumps(package, default=_json_default, indent=2)


def decrypt_json(package_json: str | dict, passphrase: str) -> str:
    package = (
        json.loads(package_json) if isinstance(package_json, str) else package_json
    )
    return decrypt_bytes(package, passphrase).decode()


__all__ = [
    "encrypt_bytes",
    "decrypt_bytes",
    "encrypt_json",
    "decrypt_json",
]
