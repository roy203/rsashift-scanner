'use strict';
const crypto = require('node:crypto');
function enc(key, data) {
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', key, iv);
  return [iv, c.update(data), c.final(), c.getAuthTag()];
}
module.exports = enc;
