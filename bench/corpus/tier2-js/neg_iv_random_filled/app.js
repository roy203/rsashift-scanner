'use strict';
const crypto = require('node:crypto');
function enc(key, data) {
  const iv = Buffer.alloc(16);
  crypto.randomFillSync(iv);
  return [iv, crypto.createCipheriv('aes-256-cbc', key, iv).update(data)];
}
module.exports = enc;
