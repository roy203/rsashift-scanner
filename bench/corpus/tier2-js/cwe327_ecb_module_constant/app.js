'use strict';
const crypto = require('node:crypto');
const MODE = 'aes-256-ecb';
function enc(key, data) {
  const c = crypto.createCipheriv(MODE, key, null);
  return c.update(data);
}
module.exports = enc;
