from Crypto.Cipher import DES3
import os

c = DES3.new(os.urandom(24), DES3.MODE_CBC, iv=os.urandom(8))
