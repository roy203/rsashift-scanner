'use strict';
const crypto = require('node:crypto');
function enc(legacy, key, iv, data) {
  const alg = legacy ? 'aes-128-ecb' : 'aes-128-gcm';
  const c = crypto.createCipheriv(alg, key, legacy ? null : iv);
  return c.update(data);
}
module.exports = enc;
