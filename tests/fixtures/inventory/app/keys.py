import paramiko
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def signer():
    return paramiko.RSAKey.generate(bits=2048)


def backup_signer():
    return paramiko.RSAKey.generate(2048)


def data_key():
    return AESGCM.generate_key(bit_length=256)
