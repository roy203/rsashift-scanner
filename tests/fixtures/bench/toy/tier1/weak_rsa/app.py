from cryptography.hazmat.primitives.asymmetric import rsa
import hashlib

k = rsa.generate_private_key(public_exponent=65537, key_size=1024)
d = hashlib.md5(b"x")
