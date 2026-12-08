import hashlib
import os

salt = os.urandom(16)
dk = hashlib.pbkdf2_hmac("sha256", b"pw", salt, 600000)
