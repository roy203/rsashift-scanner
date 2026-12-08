'use strict';
const crypto = require('node:crypto');
function enc(key, data) {
  return crypto.createCipheriv('rc4', key, null).update(data);
}
module.exports = enc;
