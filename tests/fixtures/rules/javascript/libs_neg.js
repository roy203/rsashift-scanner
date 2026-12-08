// Same names from other modules or local definitions must not match.
import jwt from './jwt-helpers';
import { sha1 } from './hashes';
const forge = { cipher: { createCipher() {} } };
jwt.sign(payload, secret, { algorithm: 'HS256' });
sha1(data);
forge.cipher.createCipher('AES-ECB', key);
