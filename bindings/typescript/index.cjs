'use strict';

const native = require('./bedplate_crypto.node');
const { isSharedArrayBuffer, isUint8Array } = require('node:util').types;
const bufferOf = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(Uint8Array.prototype), 'buffer').get;

function bytes(value) {
  if (!isUint8Array(value) || isSharedArrayBuffer(bufferOf.call(value))) {
    throw new TypeError('Expected Buffer or Uint8Array backed by non-shared memory');
  }
  return value;
}

exports.MlKem768 = Object.freeze({
  async generateKeypair() { return native.kemGenerate(); },
  async encapsulate(publicKey) { return native.kemEncapsulate(bytes(publicKey)); },
  async decapsulate(secretKey, ciphertext) { return native.kemDecapsulate(secretKey, bytes(ciphertext)); },
});

exports.MlDsa65 = Object.freeze({
  async generateKeypair() { return native.dsaGenerate(); },
  async importPkcs8(encoded) { return native.dsaImportPkcs8(bytes(encoded)); },
  async sign(secretKey, message) { return native.dsaSign(secretKey, bytes(message)); },
  async verify(publicKey, message, signature) {
    await native.dsaVerify(bytes(publicKey), bytes(message), bytes(signature));
  },
});
