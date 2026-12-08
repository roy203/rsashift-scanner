from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dh, ec, ed25519, rsa
from cryptography.hazmat.primitives.ciphers import algorithms

rsa.generate_private_key(65537, 2048)  # rsashift-expect: RS-PY-CRYPTOGRAPHY-RSA-KEYGEN
ec.generate_private_key(ec.SECP256R1())  # rsashift-expect: RS-PY-CRYPTOGRAPHY-EC-KEYGEN
ed25519.Ed25519PrivateKey.generate()  # rsashift-expect: RS-PY-CRYPTOGRAPHY-ED25519
dh.generate_parameters(2, 2048)  # rsashift-expect: RS-PY-CRYPTOGRAPHY-DH
algorithms.AES(b"k" * 32)  # rsashift-expect: RS-PY-CRYPTOGRAPHY-AES
algorithms.TripleDES(b"k" * 24)  # rsashift-expect: RS-PY-CRYPTOGRAPHY-3DES
hashes.SHA1()  # rsashift-expect: RS-PY-CRYPTOGRAPHY-SHA1
