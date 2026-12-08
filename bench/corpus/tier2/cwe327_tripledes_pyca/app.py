from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
import os

k = TripleDES(os.urandom(24))
