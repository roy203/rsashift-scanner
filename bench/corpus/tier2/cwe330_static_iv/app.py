from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
import os

IV = b"0123456789abcdef"
c = Cipher(algorithms.AES(os.urandom(32)), modes.CBC(IV))
