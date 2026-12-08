'use strict';
function token() {
  return Math.random().toString(36).slice(2);
}
module.exports = token;
