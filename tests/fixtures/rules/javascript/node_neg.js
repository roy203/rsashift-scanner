'use strict';
// Look-alikes: local modules, shadowed names and strings must not match.
const crypto = require('./crypto-shim');
crypto.createCipheriv('aes-128-ecb', key, null);
function hash(Math) {
  return Math.random();
}
const doc = "crypto.createHash('md5')";
const tls = { connect() {} };
tls.connect({ minVersion: 'TLSv1' });
