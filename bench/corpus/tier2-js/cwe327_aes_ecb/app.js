'use strict';
const crypto = require('node:crypto');
function enc(key, data) {
  const c = crypto.createCipheriv('aes-128-ecb', key, null);
  return Buffer.concat([c.update(data), c.final()]);
}
module.exports = enc;
