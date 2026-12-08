import ssl

ctx = ssl.create_default_context()  # rsashift-expect: RS-PY-SSL-CONTEXT
ctx.minimum_version = ssl.TLSVersion.TLSv1  # rsashift-expect: RS-PY-SSL-LEGACY-PROTOCOL
