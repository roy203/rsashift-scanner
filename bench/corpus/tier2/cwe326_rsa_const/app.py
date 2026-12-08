from cryptography.hazmat.primitives.asymmetric import rsa

BITS = 1024
k = rsa.generate_private_key(public_exponent=65537, key_size=BITS)
