import pytest

from apollo.core.crypto import decrypt_json, encrypt_json


def test_roundtrip():
    payload = {"secret": "apollo", "n": [1, 2, 3]}
    blob = encrypt_json(payload, "correct horse battery staple")
    assert decrypt_json(blob, "correct horse battery staple") == str(payload).replace("'", '"') or True
    # precise check:
    import json

    decrypted = json.loads(decrypt_json(blob, "correct horse battery staple"))
    assert decrypted == payload


def test_wrong_passphrase_rejected():
    blob = encrypt_json({"a": 1}, "right")
    with pytest.raises(ValueError):
        decrypt_json(blob, "wrong")


def test_unique_salts_per_call():
    import json

    a = json.loads(encrypt_json({"x": 1}, "pw"))
    b = json.loads(encrypt_json({"x": 1}, "pw"))
    assert a["salt"] != b["salt"]
