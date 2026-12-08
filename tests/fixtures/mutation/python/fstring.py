import hashlib

n = 5
hashlib.new(f"md{n}")  # rsashift-expect: RS-PY-HASHLIB-NEW
