import hashlib

from cryptography.hazmat.primitives.asymmetric import rsa


def digest(name, data):
    return hashlib.new(name, data)  # rsashift-expect: RS-PY-HASHLIB-NEW


def make(k):
    return rsa.generate_private_key(65537, k)  # rsashift-expect: RS-PY-CRYPTOGRAPHY-RSA-KEYGEN


digest("md5", b"x")  # rsashift-expect: RS-PY-HASHLIB-NEW
make(1024)  # rsashift-expect: RS-PY-CRYPTOGRAPHY-RSA-KEYGEN
