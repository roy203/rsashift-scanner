'use strict';
const crypto = { createCipheriv: (a, k, iv) => ({ a, k, iv }) };
function enc(key) {
  return crypto.createCipheriv('aes-128-ecb', key, null);
}
module.exports = enc;
