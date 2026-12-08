import hashlib


def digest(algo, data):
    return getattr(hashlib, algo)(data)  # rsashift-expect: RS-PY-DYNAMIC-ACCESS
