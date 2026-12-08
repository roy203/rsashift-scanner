'use strict';
const crypto = require('node:crypto');
function enc(mode, key, iv, data) {
  return crypto.createCipheriv(mode === 'fast' ? 'des-cbc' : 'aes-256-gcm', key, iv).update(data);
}
module.exports = enc;
