import jwt

jwt.encode({"a": 1}, "k", algorithm="HS256")  # rsashift-expect: RS-PY-PYJWT-ENCODE
