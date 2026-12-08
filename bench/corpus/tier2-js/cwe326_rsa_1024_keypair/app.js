'use strict';
const crypto = require('node:crypto');
function keys() {
  return crypto.generateKeyPairSync('rsa', { modulusLength: 1024 });
}
module.exports = keys;
