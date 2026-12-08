from nacl import public, signing

signing.SigningKey.generate()  # rsashift-expect: RS-PY-NACL-SIGNING
public.PrivateKey.generate()  # rsashift-expect: RS-PY-NACL-BOX
