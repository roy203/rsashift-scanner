'use strict';
const forge = require('node-forge');
function digest(data) {
  const md = forge.md.md5.create();
  md.update(data);
  return md.digest().toHex();
}
module.exports = digest;
