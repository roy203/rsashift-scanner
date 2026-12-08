import hmac

hmac.new(b"k", b"m", "sha256")  # rsashift-expect: RS-PY-HMAC-NEW
