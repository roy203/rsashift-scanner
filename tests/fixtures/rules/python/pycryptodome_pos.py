from Crypto.Cipher import AES, DES
from Cryptodome.PublicKey import RSA

RSA.generate(2048)  # rsashift-expect: RS-PY-PYCRYPTODOME-RSA
DES.new(b"k" * 8, DES.MODE_ECB)  # rsashift-expect: RS-PY-PYCRYPTODOME-DES
AES.new(b"k" * 16, AES.MODE_GCM)  # rsashift-expect: RS-PY-PYCRYPTODOME-AES
