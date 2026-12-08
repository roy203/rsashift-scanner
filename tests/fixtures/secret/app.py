import hmac

SIGNING_KEY = b"rsashift-canary-7f3a91c2e5d84b06"


def sign(msg):
    return hmac.new(b"rsashift-canary-7f3a91c2e5d84b06", msg, "sha256").digest()
