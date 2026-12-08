from Crypto.Cipher import AES
import os

c = AES.new(os.urandom(16), AES.MODE_ECB)
