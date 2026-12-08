import jwt from 'jsonwebtoken';
import bcrypt from 'bcrypt';
import forge from 'node-forge';
import nacl from 'tweetnacl';
import { secp256k1 } from '@noble/curves/secp256k1';
import { ed25519, x25519 } from '@noble/curves/ed25519';
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { sha1, md5 } from '@noble/hashes/legacy';

jwt.sign(payload, secret, { algorithm: 'HS256' }); // rsashift-expect: RS-JS-JSONWEBTOKEN
bcrypt.hashSync(password, 12); // rsashift-expect: RS-JS-BCRYPT
forge.cipher.createCipher('AES-ECB', key); // rsashift-expect: RS-JS-FORGE-CIPHER
forge.pki.rsa.generateKeyPair({ bits: 1024 }); // rsashift-expect: RS-JS-FORGE-RSA
forge.md.md5.create(); // rsashift-expect: RS-JS-FORGE-MD5
forge.md.sha1.create(); // rsashift-expect: RS-JS-FORGE-SHA1
nacl.box.keyPair(); // rsashift-expect: RS-JS-TWEETNACL-BOX
nacl.sign.keyPair(); // rsashift-expect: RS-JS-TWEETNACL-SIGN
secp256k1.sign(msg, sk); // rsashift-expect: RS-JS-NOBLE-EC
ed25519.sign(msg, sk); // rsashift-expect: RS-JS-NOBLE-ED25519
x25519.getSharedSecret(a, b); // rsashift-expect: RS-JS-NOBLE-X25519
ml_kem768.encapsulate(pk); // rsashift-expect: RS-JS-NOBLE-MLKEM
ml_dsa65.sign(sk, msg); // rsashift-expect: RS-JS-NOBLE-MLDSA
sha1(data); // rsashift-expect: RS-JS-NOBLE-LEGACY-HASH
md5(data); // rsashift-expect: RS-JS-NOBLE-MD5
