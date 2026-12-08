'use strict';
const crypto = require('node:crypto');
function digest(data) {
  return crypto.createHash('sha256').update(data).digest('hex');
}
module.exports = digest;
