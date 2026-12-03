// The pinned MCP accepts a ws:// URL. Connect its reserved host directly to
// the paired broker socket so no HTTP bridge listens on the host network.
'use strict';
const net = require('node:net');
const connect = net.Socket.prototype.connect;
net.Socket.prototype.connect = function (...args) {
  const values = Array.isArray(args[0]) ? args[0] : args;
  const [options, callback] = values;
  if (options && options.host === 'fleet-browser.invalid') {
    return connect.call(this, {path: process.env.BROWSER_CDP_SOCKET}, callback);
  }
  return connect.apply(this, args);
};
