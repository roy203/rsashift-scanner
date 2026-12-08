'use strict';
const crypto = require('node:crypto');
const gen = (b) => crypto.generateKeyPairSync('rsa', { modulusLength: b });
module.exports = () => gen(512);
