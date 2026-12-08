'use strict';
const tls = require('node:tls');
function open(host) {
  return tls.connect({ host, port: 443, minVersion: 'TLSv1.3' });
}
module.exports = open;
