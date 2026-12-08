import base64
import hashlib

hashlib.new(base64.b64decode(b"bWQ1").decode())  # rsashift-expect: RS-PY-HASHLIB-NEW
