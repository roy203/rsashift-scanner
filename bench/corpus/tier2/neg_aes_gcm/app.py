from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import os

key = AESGCM.generate_key(bit_length=256)
ct = AESGCM(key).encrypt(os.urandom(12), b"m", None)
