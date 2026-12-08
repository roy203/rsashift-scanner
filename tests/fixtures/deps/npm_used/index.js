const forge = require('node-forge');
const keys = forge.pki.rsa.generateKeyPair({bits: 2048});
module.exports = keys;
