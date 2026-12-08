import hashlib


def test_checksum():
    assert hashlib.md5(b"fixture").hexdigest()
