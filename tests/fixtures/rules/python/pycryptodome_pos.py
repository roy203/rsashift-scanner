from Crypto.Cipher import AES, ARC4, DES, DES3
from Crypto.Hash import MD5, SHA1
from Cryptodome.PublicKey import RSA

RSA.generate(2048)  # rsashift-expect: RS-PY-PYCRYPTODOME-RSA
DES.new(b"k" * 8, DES.MODE_ECB)  # rsashift-expect: RS-PY-PYCRYPTODOME-DES
AES.new(b"k" * 16, AES.MODE_GCM)  # rsashift-expect: RS-PY-PYCRYPTODOME-AES
DES3.new(b"k" * 24, DES3.MODE_CBC)  # rsashift-expect: RS-PY-PYCRYPTODOME-DES3
ARC4.new(b"k" * 16)  # rsashift-expect: RS-PY-PYCRYPTODOME-ARC4
MD5.new(b"x")  # rsashift-expect: RS-PY-PYCRYPTODOME-MD5
SHA1.new(b"x")  # rsashift-expect: RS-PY-PYCRYPTODOME-SHA1
