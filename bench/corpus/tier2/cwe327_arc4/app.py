from Crypto.Cipher import ARC4
import os

c = ARC4.new(os.urandom(16))
