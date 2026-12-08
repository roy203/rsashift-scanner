from Crypto.Cipher import DES

KEY = bytes(8)
c = DES.new(KEY, DES.MODE_ECB)
