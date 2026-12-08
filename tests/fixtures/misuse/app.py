import hashlib
import random
import ssl

from Crypto.Cipher import AES, DES
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers import modes

KEY = b"0123456789abcdef"


def weak_key():
    return rsa.generate_private_key(65537, 1024)


def legacy_tls():
    return ssl.SSLContext(ssl.PROTOCOL_TLSv1)


def checksum(data):
    return hashlib.md5(data).hexdigest()


def old_cipher(data):
    return DES.new(b"8bytekey", DES.MODE_ECB).encrypt(data)


def ecb(data):
    return AES.new(KEY, AES.MODE_ECB).encrypt(data)


def fixed_iv():
    return modes.CBC(b"\x00" * 16)


def token():
    return random.getrandbits(128)


def password_hash(pw, salt):
    return hashlib.pbkdf2_hmac("sha256", pw, salt, 1000)


def strong_key():
    return rsa.generate_private_key(65537, 2048)
