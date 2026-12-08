from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import os

aead = AESGCM(os.urandom(32))
ct = aead.encrypt(b"\x00" * 12, b"m", None)
