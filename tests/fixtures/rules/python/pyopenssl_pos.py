from OpenSSL import SSL, crypto

k = crypto.PKey()
k.generate_key(crypto.TYPE_RSA, 2048)  # rsashift-expect: RS-PY-PYOPENSSL-RSA-TYPE
SSL.Context(SSL.TLS_METHOD)  # rsashift-expect: RS-PY-PYOPENSSL-TLS
