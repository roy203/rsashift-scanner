'use strict';
const crypto = require('node:crypto');
function derive(pw, salt) {
  return crypto.pbkdf2Sync(pw, salt, 600000, 32, 'sha256');
}
module.exports = derive;
