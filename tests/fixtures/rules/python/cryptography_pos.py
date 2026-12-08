from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dh, ec, ed25519, rsa
from cryptography.hazmat.primitives.ciphers import algorithms
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.ciphers import modes

rsa.generate_private_key(65537, 2048)  # rsashift-expect: RS-PY-CRYPTOGRAPHY-RSA-KEYGEN
ec.generate_private_key(ec.SECP256R1())  # rsashift-expect: RS-PY-CRYPTOGRAPHY-EC-KEYGEN
ed25519.Ed25519PrivateKey.generate()  # rsashift-expect: RS-PY-CRYPTOGRAPHY-ED25519
dh.generate_parameters(2, 2048)  # rsashift-expect: RS-PY-CRYPTOGRAPHY-DH
algorithms.AES(b"k" * 32)  # rsashift-expect: RS-PY-CRYPTOGRAPHY-AES
algorithms.TripleDES(b"k" * 24)  # rsashift-expect: RS-PY-CRYPTOGRAPHY-3DES
hashes.SHA1()  # rsashift-expect: RS-PY-CRYPTOGRAPHY-SHA1
PBKDF2HMAC(hashes.SHA256(), 32, b"salt", 600000)  # rsashift-expect: RS-PY-CRYPTOGRAPHY-PBKDF2
AESGCM.generate_key(bit_length=128)  # rsashift-expect: RS-PY-CRYPTOGRAPHY-AESGCM
modes.ECB()  # rsashift-expect: RS-PY-CRYPTOGRAPHY-MODE-ECB
modes.CBC(b"\x00" * 16)  # rsashift-expect: RS-PY-CRYPTOGRAPHY-MODE-IV
AESGCM(b"k" * 16).encrypt(b"\x00" * 12, b"m", None)  # rsashift-expect: RS-PY-CRYPTOGRAPHY-AEAD-NONCE
aead = AESGCM(b"k" * 16)
aead.encrypt(b"\x00" * 12, b"m", None)  # rsashift-expect: RS-PY-CRYPTOGRAPHY-AEAD-NONCE
