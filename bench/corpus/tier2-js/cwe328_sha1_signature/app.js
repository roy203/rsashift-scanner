'use strict';
const crypto = require('node:crypto');
function sign(key, data) {
  const s = crypto.createSign('RSA-SHA1');
  s.update(data);
  return s.sign(key);
}
module.exports = sign;
