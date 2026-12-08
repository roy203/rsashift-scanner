'use strict';
const crypto = require('node:crypto');
const IV = Buffer.alloc(16);
function enc(key, data) {
  return crypto.createCipheriv('aes-256-cbc', key, IV).update(data);
}
module.exports = enc;
