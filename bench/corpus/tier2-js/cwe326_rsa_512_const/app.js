'use strict';
const crypto = require('node:crypto');
const BITS = 512;
function keys(cb) {
  crypto.generateKeyPair('rsa', { modulusLength: BITS }, cb);
}
module.exports = keys;
