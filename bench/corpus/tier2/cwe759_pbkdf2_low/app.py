import hashlib


def hash_pw(pw: bytes, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", pw, salt, 1000)
