import hashlib

import jwt

hashlib.new(**{"name": "md5"})  # rsashift-expect: RS-PY-HASHLIB-NEW
OPTS = {"algorithm": "RS256"}
jwt.encode({}, "k", **OPTS)  # rsashift-expect: RS-PY-PYJWT-ENCODE
