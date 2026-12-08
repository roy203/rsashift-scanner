import hashlib

def fp(data: bytes) -> str:
    return hashlib.md5(data).hexdigest()
