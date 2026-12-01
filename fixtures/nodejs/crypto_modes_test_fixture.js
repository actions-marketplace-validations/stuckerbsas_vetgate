// FIXTURE-RULES: WEAK_CRYPTO
const crypto = require('crypto');
const CryptoJS = require('crypto-js');
const NodeRSA = require('node-rsa');
const forge = require('node-forge');

const STATIC_IV = Buffer.from('0123456789abcdef');
const ZERO_IV = Buffer.alloc(16, 0);

function ecb(key, data) {
  const c = crypto.createCipheriv('aes-128-ecb', key, null); // EXPECT: WEAK_CRYPTO
  return Buffer.concat([c.update(data), c.final()]);
}

function ecbCryptoJs(data, key) {
  return CryptoJS.AES.encrypt(data, key, { mode: CryptoJS.mode.ECB }); // EXPECT: WEAK_CRYPTO
}

function staticIv(key, data) {
  const c = crypto.createCipheriv('aes-256-cbc', key, STATIC_IV); // EXPECT: WEAK_CRYPTO
  return Buffer.concat([c.update(data), c.final()]);
}

function zeroIv(key, data) {
  const c = crypto.createCipheriv('aes-256-cbc', key, ZERO_IV); // EXPECT: WEAK_CRYPTO
  return Buffer.concat([c.update(data), c.final()]);
}

function inlineIv(key, data) {
  return crypto.createCipheriv('aes-256-cbc', key, Buffer.from('abcdefghijklmnop')); // EXPECT: WEAK_CRYPTO
}

function cryptoJsIv(data, key) {
  return CryptoJS.AES.encrypt(data, key, { iv: CryptoJS.enc.Utf8.parse('0123456789abcdef') }); // EXPECT: WEAK_CRYPTO
}

function legacy(password, data) {
  const c = crypto.createCipher('aes-256-cbc', password); // EXPECT: WEAK_CRYPTO
  return c.update(data);
}

function randomIv(key, data) {
  const iv = crypto.randomBytes(16);
  const c = crypto.createCipheriv('aes-256-cbc', key, iv);
  return Buffer.concat([iv, c.update(data), c.final()]);
}

function ivFromParam(key, iv, data) {
  const c = crypto.createCipheriv('aes-256-cbc', key, iv);
  return c.update(data);
}

function gcmTruncated(key, iv) {
  return crypto.createDecipheriv('aes-256-gcm', key, iv, { authTagLength: 4 }); // EXPECT: WEAK_CRYPTO
}

function gcmOk(key, iv) {
  return crypto.createDecipheriv('aes-256-gcm', key, iv, { authTagLength: 16 });
}

function gcmDefault(key, iv) {
  return crypto.createDecipheriv('aes-256-gcm', key, iv);
}

function keys() {
  crypto.generateKeyPairSync('rsa', { modulusLength: 1024 }); // EXPECT: WEAK_CRYPTO
  new NodeRSA({ b: 1024 }); // EXPECT: WEAK_CRYPTO
  forge.pki.rsa.generateKeyPair({ bits: 1024 }); // EXPECT: WEAK_CRYPTO
  crypto.generateKeyPairSync('rsa', { modulusLength: 4096 });
  forge.pki.rsa.generateKeyPair({ bits: 2048 });
}

function padding(publicKey, privateKey, data) {
  crypto.publicEncrypt({ key: publicKey, padding: crypto.constants.RSA_PKCS1_PADDING }, data); // EXPECT: WEAK_CRYPTO
  crypto.privateDecrypt({ key: privateKey, padding: crypto.constants.RSA_PKCS1_PADDING }, data); // EXPECT: WEAK_CRYPTO
  crypto.publicEncrypt({ key: publicKey, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' }, data);
  crypto.privateEncrypt({ key: privateKey, padding: crypto.constants.RSA_PKCS1_PADDING }, data); // SAFE: signing primitive
}
