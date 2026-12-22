'use strict';
const crypto = require('crypto');
/**
 * ChaCha20 (RFC 8439), 32-byte key, 12-byte nonce, 32-bit counter.
 * Proven against the RFC's own test vector in test.js.
 */

function rotl(v, c) {
  return ((v << c) | (v >>> (32 - c))) >>> 0;
}

function quarterRound(s, a, b, c, d) {
  s[a] = (s[a] + s[b]) >>> 0; s[d] = rotl(s[d] ^ s[a], 16);
  s[c] = (s[c] + s[d]) >>> 0; s[b] = rotl(s[b] ^ s[c], 12);
  s[a] = (s[a] + s[b]) >>> 0; s[d] = rotl(s[d] ^ s[a], 8);
  s[c] = (s[c] + s[d]) >>> 0; s[b] = rotl(s[b] ^ s[c], 7);
}

function block(key, counter, nonce) {
  if (key.length !== 32) throw new Error('chacha20 key must be 32 bytes, got ' + key.length);
  if (nonce.length !== 12) throw new Error('chacha20 nonce must be 12 bytes, got ' + nonce.length);
  const state = new Uint32Array(16);
  const constants = Buffer.from('expand 32-byte k', 'ascii');
  state[0] = constants.readUInt32LE(0);
  state[1] = constants.readUInt32LE(4);
  state[2] = constants.readUInt32LE(8);
  state[3] = constants.readUInt32LE(12);
  for (let i = 0; i < 8; i++) state[4 + i] = key.readUInt32LE(i * 4);
  state[12] = counter >>> 0;
  state[13] = nonce.readUInt32LE(0);
  state[14] = nonce.readUInt32LE(4);
  state[15] = nonce.readUInt32LE(8);

  const working = Uint32Array.from(state);
  for (let i = 0; i < 10; i++) {
    quarterRound(working, 0, 4, 8, 12);
    quarterRound(working, 1, 5, 9, 13);
    quarterRound(working, 2, 6, 10, 14);
    quarterRound(working, 3, 7, 11, 15);
    quarterRound(working, 0, 5, 10, 15);
    quarterRound(working, 1, 6, 11, 12);
    quarterRound(working, 2, 7, 8, 13);
    quarterRound(working, 3, 4, 9, 14);
  }
  for (let i = 0; i < 16; i++) working[i] = (working[i] + state[i]) >>> 0;

  const out = Buffer.alloc(64);
  for (let i = 0; i < 16; i++) out.writeUInt32LE(working[i], i * 4);
  return out;
}

/** XORs `data` with the ChaCha20 keystream. Same call encrypts and decrypts. */
function chacha20(key, nonce, counter, data) {
  const out = Buffer.alloc(data.length);
  let offset = 0;
  let c = counter >>> 0;
  while (offset < data.length) {
    const ks = block(key, c, nonce);
    const take = Math.min(64, data.length - offset);
    for (let i = 0; i < take; i++) out[offset + i] = data[offset + i] ^ ks[i];
    offset += take;
    c = (c + 1) >>> 0;
  }
  return out;
}

module.exports = { chacha20, block };

// ------------------------------------------------- ChaCha20-Poly1305 (RFC 8439)
//
// The client's class_215.method_1400 encrypts and appends a 16-byte tag, so the
// AEAD is what it speaks. Poly1305 below is plain BigInt; `seal`/`open` are the
// RFC 8439 2.8 construction with no AAD.

const P1305 = (1n << 130n) - 5n;
const MASK128 = (1n << 128n) - 1n;

function leToBig(buf) {
  let v = 0n;
  for (let i = buf.length - 1; i >= 0; i--) v = (v << 8n) | BigInt(buf[i]);
  return v;
}

function bigToLe(v, bytes) {
  const out = Buffer.alloc(bytes);
  for (let i = 0; i < bytes; i++) { out[i] = Number(v & 0xffn); v >>= 8n; }
  return out;
}

function poly1305(key, msg) {
  if (key.length !== 32) throw new Error('poly1305 key must be 32 bytes, got ' + key.length);
  const r = leToBig(key.subarray(0, 16)) & 0x0ffffffc0ffffffc0ffffffc0fffffffn;
  const s = leToBig(key.subarray(16, 32));
  let acc = 0n;
  for (let i = 0; i < msg.length; i += 16) {
    const chunk = msg.subarray(i, Math.min(i + 16, msg.length));
    const block = Buffer.concat([chunk, Buffer.from([1])]);
    acc = ((acc + leToBig(block)) * r) % P1305;
  }
  return bigToLe((acc + s) & MASK128, 16);
}

function pad16(len) {
  return Buffer.alloc((16 - (len % 16)) % 16);
}

function tagFor(key, nonce, ciphertext, aad = Buffer.alloc(0)) {
  const otk = block(key, 0, nonce).subarray(0, 32);
  const lengths = Buffer.alloc(16);
  lengths.writeBigUInt64LE(BigInt(aad.length), 0);
  lengths.writeBigUInt64LE(BigInt(ciphertext.length), 8);
  const mac = Buffer.concat([aad, pad16(aad.length), ciphertext, pad16(ciphertext.length), lengths]);
  return poly1305(otk, mac);
}

/** ciphertext || 16-byte tag, the shape class_215.method_1400 produces */
function seal(key, nonce, plaintext, aad = Buffer.alloc(0)) {
  const ciphertext = chacha20(key, nonce, 1, plaintext);
  return Buffer.concat([ciphertext, tagFor(key, nonce, ciphertext, aad)]);
}

/** inverse of seal; returns null when the tag does not match */
function open(key, nonce, sealed, aad = Buffer.alloc(0)) {
  if (sealed.length < 16) return null;
  const ciphertext = sealed.subarray(0, sealed.length - 16);
  const tag = sealed.subarray(sealed.length - 16);
  const expect = tagFor(key, nonce, ciphertext, aad);
  if (!crypto.timingSafeEqual(tag, expect)) return null;
  return chacha20(key, nonce, 1, ciphertext);
}

module.exports = { chacha20, block, poly1305, seal, open };
