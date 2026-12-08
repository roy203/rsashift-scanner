'use strict';
const crypto = require('node:crypto');
function make(bits) {
  return crypto.generateKeyPairSync('rsa', { modulusLength: bits });
}
module.exports = () => make(1024);
