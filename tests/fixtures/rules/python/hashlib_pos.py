import hashlib
from hashlib import sha1 as s

hashlib.md5(b"x")  # rsashift-expect: RS-PY-HASHLIB-MD5
s(b"x")  # rsashift-expect: RS-PY-HASHLIB-SHA1
hashlib.new("md5")  # rsashift-expect: RS-PY-HASHLIB-NEW
hashlib.pbkdf2_hmac("sha256", b"pw", b"salt", 1000)  # rsashift-expect: RS-PY-HASHLIB-PBKDF2
