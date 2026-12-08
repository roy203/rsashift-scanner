from Crypto.Cipher import AES

AES.new(b"k" * 16, AES.MODE_GCM)
