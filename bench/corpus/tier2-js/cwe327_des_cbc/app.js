'use strict';
const crypto = require('node:crypto');
function enc(key, iv, data) {
  return crypto.createCipheriv('des-cbc', key, iv).update(data);
}
module.exports = enc;
