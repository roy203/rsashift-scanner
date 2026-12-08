from cryptography.hazmat.primitives.asymmetric import rsa


def make(bits):
    return rsa.generate_private_key(public_exponent=65537, key_size=bits)


k = make(1024)
