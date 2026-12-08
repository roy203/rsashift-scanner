'use strict';
const crypto = require('node:crypto');
function enc(hw, key, iv, data) {
  const alg = hw ? 'aes-256-gcm' : 'chacha20-poly1305';
  return crypto.createCipheriv(alg, key, iv).update(data);
}
module.exports = enc;
