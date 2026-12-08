'use strict';
const forge = require('node-forge');
function enc(key, iv, data) {
  const c = forge.cipher.createCipher('DES-CBC', key);
  c.start({ iv });
  c.update(forge.util.createBuffer(data));
  return c.finish();
}
module.exports = enc;
