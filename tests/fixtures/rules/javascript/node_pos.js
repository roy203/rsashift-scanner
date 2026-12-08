'use strict';
const crypto = require('node:crypto');
const tls = require('tls');

const KEY_BITS = 1024;
crypto.createCipheriv('aes-128-ecb', key, null); // rsashift-expect: RS-JS-NODE-CIPHER
crypto.createHash('md5').update(data); // rsashift-expect: RS-JS-NODE-HASH
crypto.createHmac('sha1', key); // rsashift-expect: RS-JS-NODE-HMAC
crypto.generateKeyPairSync('rsa', { modulusLength: KEY_BITS }); // rsashift-expect: RS-JS-NODE-KEYPAIR
crypto.createDiffieHellman(1024); // rsashift-expect: RS-JS-NODE-DH
crypto.createECDH('secp256k1'); // rsashift-expect: RS-JS-NODE-ECDH
crypto.createSign('RSA-SHA1'); // rsashift-expect: RS-JS-NODE-SIGN
crypto.publicEncrypt(pub, data); // rsashift-expect: RS-JS-NODE-RSA-ENCRYPT
crypto.pbkdf2Sync(pw, salt, 1000, 32, 'sha256'); // rsashift-expect: RS-JS-NODE-PBKDF2
crypto.scryptSync(pw, salt, 32); // rsashift-expect: RS-JS-NODE-SCRYPT
crypto.randomBytes(32); // rsashift-expect: RS-JS-NODE-RANDOM
const token = Math.random().toString(36); // rsashift-expect: RS-JS-MATH-RANDOM
tls.connect({ host, minVersion: 'TLSv1' }); // rsashift-expect: RS-JS-NODE-TLS
