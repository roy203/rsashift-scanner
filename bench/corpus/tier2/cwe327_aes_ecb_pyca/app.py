from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
import os

c = Cipher(algorithms.AES(os.urandom(32)), modes.ECB())
