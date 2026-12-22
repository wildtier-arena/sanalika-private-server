'use strict';
/**
 * Sanalika wire codec, both directions.
 *
 * Written against WIRE-FORMAT.md (from the client's own serializer class_2808)
 * and checked field by field against encode.py. Both directions use the same
 * scheme; the server's own ack in the capture decodes with this reader.
 *
 * TRANSPORT FRAMING
 *   3-byte length | controller | 0x00 | action | body
 *   The length counts controller + zero + action + body, i.e. everything after
 *   the length itself. The high bit of the first length byte means the body is
 *   zlib-deflated.
 *
 *   Actions on controller 0: 0 handshake, 1 login, 2 logout, 4 join room,
 *   12 room list, 29 keepalive. Controller 1 action 0 is an extension call.
 *
 *   Note for anyone comparing with earlier notes: there is no "extra leading
 *   byte" on the client's frames. The length is three bytes, not two, so the
 *   first packet starts 00 00 1b, not 00 | 00 1b. Treating it as a two-byte
 *   length plus a stray byte happens to work for small packets and breaks the
 *   moment a packet needs the third length byte.
 *
 * BODY
 *   Object: 0x12, 2-byte count, then per entry a 1-byte key length, the key
 *   bytes, a type byte, and the value. Keys carry no type byte.
 *
 * TYPES
 *   0 null, 1 bool, 2 byte, 3 short, 4 int (4B), 5 long (8B), 6 float,
 *   7 double, 8 string (2B length), 10 byte array (4B length),
 *   17 array (2B count of typed values), 18 object, 19 short string (1B length),
 *   20 long string (4B length).
 *
 * Lengths count UTF-8 BYTES, not characters.
 */

const TYPE = {
  NULL: 0x00,
  BOOL: 0x01,
  BYTE: 0x02,
  SHORT: 0x03,
  INT: 0x04,
  LONG: 0x05,
  FLOAT: 0x06,
  DOUBLE: 0x07,
  STRING: 0x08,
  BYTE_ARRAY: 0x0a,
  ARRAY: 0x11,
  OBJECT: 0x12,
  SHORT_STRING: 0x13,
  LONG_STRING: 0x14,
};

const ACTION = {
  HANDSHAKE: 0,
  LOGIN: 1,
  LOGOUT: 2,
  JOIN_ROOM: 4,
  ROOM_LIST: 12,
  KEEPALIVE: 29,
  EXTENSION: 0, // with controller 1
};

// ---------------------------------------------------------------- reading

class Reader {
  constructor(buffer) {
    this.buf = buffer;
    this.pos = 0;
  }

  u8() {
    if (this.pos >= this.buf.length) throw new Error('read past end at ' + this.pos);
    return this.buf[this.pos++];
  }

  u16() {
    return (this.u8() << 8) | this.u8();
  }

  u32() {
    const v = this.buf.readUInt32BE(this.pos);
    this.pos += 4;
    return v;
  }

  i32() {
    const v = this.buf.readInt32BE(this.pos);
    this.pos += 4;
    return v;
  }

  i64() {
    const v = this.buf.readBigInt64BE(this.pos);
    this.pos += 8;
    return Number(v);
  }

  bytes(n) {
    if (this.pos + n > this.buf.length) throw new Error('read ' + n + ' past end at ' + this.pos);
    const out = this.buf.subarray(this.pos, this.pos + n);
    this.pos += n;
    return out;
  }

  utf(n) {
    return this.bytes(n).toString('utf8');
  }

  value(type, path) {
    switch (type) {
      case TYPE.NULL: return null;
      case TYPE.BOOL: return this.u8() !== 0;
      case TYPE.BYTE: { const v = this.u8(); return v > 127 ? v - 256 : v; }
      case TYPE.SHORT: { const v = this.u16(); return v > 32767 ? v - 65536 : v; }
      case TYPE.INT: return this.i32();
      case TYPE.LONG: return this.i64();
      case TYPE.FLOAT: { const v = this.buf.readFloatBE(this.pos); this.pos += 4; return v; }
      case TYPE.DOUBLE: { const v = this.buf.readDoubleBE(this.pos); this.pos += 8; return v; }
      case TYPE.STRING: return this.utf(this.u16());
      case TYPE.SHORT_STRING: return this.utf(this.u8());
      case TYPE.LONG_STRING: return this.utf(this.u32());
      case TYPE.BYTE_ARRAY: return this.bytes(this.u32());
      case TYPE.ARRAY: {
        const n = this.u16();
        const out = [];
        for (let i = 0; i < n; i++) out.push(this.value(this.u8(), path + '[' + i + ']'));
        return out;
      }
      case TYPE.OBJECT:
        return this.object(path);
      default:
        throw new Error('unrecognised type 0x' + type.toString(16).padStart(2, '0') +
          ' at offset ' + (this.pos - 1) + ' for ' + path);
    }
  }

  object(path = '$') {
    const count = this.u16();
    const out = {};
    for (let i = 0; i < count; i++) {
      const key = this.utf(this.u8());
      out[key] = this.value(this.u8(), path + '.' + key);
    }
    return out;
  }

  /** Reads a body that starts with the object marker. */
  root(path = '$') {
    const marker = this.u8();
    if (marker !== TYPE.OBJECT) {
      throw new Error('body does not start with an object: 0x' + marker.toString(16));
    }
    return this.object(path);
  }
}

// ---------------------------------------------------------------- writing

/**
 * Explicit numeric wrappers. Plain JS numbers are written as int when they fit,
 * but the client reads some fields with getShort, so those must go out as
 * type 3. Wrap them: new Short(60).
 */
// Forces the type-0x08 encoding (2-byte length) for a string that would
// otherwise be written as a short string. The real server sends its login name
// and the "$NEW_LOGIN_NAME" field that way, so we do too.
class Text {
  constructor(value) {
    if (typeof value !== 'string') throw new Error('not a string: ' + value);
    this.value = value;
  }
}

class Short {
  constructor(value) {
    if (!Number.isInteger(value) || value < -32768 || value > 32767) {
      throw new Error('not a short: ' + value);
    }
    this.value = value;
  }
}

class Byte {
  constructor(value) {
    if (!Number.isInteger(value) || value < -128 || value > 127) throw new Error('not a byte: ' + value);
    this.value = value;
  }
}

class Int {
  constructor(value) {
    if (!Number.isInteger(value)) throw new Error('not an int: ' + value);
    this.value = value;
  }
}

class Float {
  constructor(value) { this.value = value; }
}

class Double {
  constructor(value) { this.value = value; }
}

class Long {
  constructor(value) { this.value = value; }
}

class Writer {
  constructor() {
    this.parts = [];
  }

  push(b) {
    this.parts.push(b);
    return this;
  }

  u8(v) { return this.push(Buffer.from([v & 0xff])); }
  u16(v) {
    if (v < 0 || v > 32767) throw new Error('count out of range: ' + v);
    return this.push(Buffer.from([(v >> 8) & 0xff, v & 0xff]));
  }
  u32(v) {
    const b = Buffer.alloc(4);
    b.writeUInt32BE(v >>> 0, 0);
    return this.push(b);
  }
  i16(v) {
    const b = Buffer.alloc(2);
    b.writeInt16BE(v | 0, 0);
    return this.push(b);
  }
  f32(v) {
    const b = Buffer.alloc(4);
    b.writeFloatBE(v, 0);
    return this.push(b);
  }
  f64(v) {
    const b = Buffer.alloc(8);
    b.writeDoubleBE(v, 0);
    return this.push(b);
  }
  i32(v) {
    const b = Buffer.alloc(4);
    b.writeInt32BE(v | 0, 0);
    return this.push(b);
  }
  i64(v) {
    const b = Buffer.alloc(8);
    b.writeBigInt64BE(BigInt(Math.trunc(v)), 0);
    return this.push(b);
  }

  key(s) {
    const b = Buffer.from(s, 'utf8');
    if (b.length > 255) throw new Error('key over 255 bytes: ' + b.length);
    return this.u8(b.length).push(b);
  }

  value(v, path) {
    if (v === null || v === undefined) return this.u8(TYPE.NULL);
    if (v instanceof Short) return this.u8(TYPE.SHORT).i16(v.value);
    if (v instanceof Byte) return this.u8(TYPE.BYTE).u8(v.value & 0xff);
    if (v instanceof Int) return this.u8(TYPE.INT).i32(v.value);
    if (v instanceof Long) return this.u8(TYPE.LONG).i64(v.value);
    if (v instanceof Float) return this.u8(TYPE.FLOAT).f32(v.value);
    if (v instanceof Double) return this.u8(TYPE.DOUBLE).f64(v.value);
    if (typeof v === 'boolean') return this.u8(TYPE.BOOL).u8(v ? 1 : 0);
    if (typeof v === 'number') {
      if (Number.isInteger(v) && v >= -2147483648 && v <= 2147483647) {
        return this.u8(TYPE.INT).i32(v);
      }
      if (Number.isInteger(v)) return this.u8(TYPE.LONG).i64(v);
      // Anything fractional is a double (type 7). Truncating it into a long
      // would silently turn 1.5 into 1.
      const d = Buffer.alloc(8);
      d.writeDoubleBE(v, 0);
      return this.u8(TYPE.DOUBLE).push(d);
    }
    if (v instanceof Text) {
      const b = Buffer.from(v.value, 'utf8');
      if (b.length > 65535) throw new Error('string too long for type 8 at ' + path);
      return this.u8(TYPE.STRING).u16(b.length).push(b);
    }
    if (typeof v === 'string') {
      const b = Buffer.from(v, 'utf8');
      if (b.length <= 255) return this.u8(TYPE.SHORT_STRING).u8(b.length).push(b);
      if (b.length <= 32767) return this.u8(TYPE.STRING).u16(b.length).push(b);
      return this.u8(TYPE.LONG_STRING).u32(b.length).push(b);
    }
    if (Buffer.isBuffer(v)) return this.u8(TYPE.BYTE_ARRAY).u32(v.length).push(v);
    if (Array.isArray(v)) {
      this.u8(TYPE.ARRAY).u16(v.length);
      v.forEach((item, i) => this.value(item, path + '[' + i + ']'));
      return this;
    }
    if (typeof v === 'object') return this.u8(TYPE.OBJECT).object(v, path);
    throw new Error('cannot write a ' + typeof v + ' at ' + path);
  }

  object(obj, path = '$') {
    const keys = Object.keys(obj);
    this.u16(keys.length);
    for (const k of keys) {
      this.key(k);
      this.value(obj[k], path + '.' + k);
    }
    return this;
  }

  root(obj) {
    this.u8(TYPE.OBJECT);
    this.object(obj, '$');
    return Buffer.concat(this.parts);
  }
}

// ---------------------------------------------------------------- framing

/** Encodes one packet: 3-byte length, controller, zero, action, body. */
function encodeFrame({ controller = 0, action = 0, body, deflate = false }) {
  const length = 3 + body.length;
  if (length > 0x7fffff) throw new Error('body too large for the 3-byte length: ' + length);
  let first = (length >> 16) & 0xff;
  if (deflate) first |= 0x80;
  const header = Buffer.from([first, (length >> 8) & 0xff, length & 0xff, controller, 0x00, action]);
  return Buffer.concat([header, body]);
}

/**
 * Pulls complete frames out of a stream buffer.
 * Returns { frames: [{controller, action, body, deflated}], rest: Buffer }.
 */
function parseFrames(buffer) {
  const frames = [];
  let offset = 0;
  while (buffer.length - offset >= 6) {
    const first = buffer[offset];
    const deflated = (first & 0x80) !== 0;
    const length = ((first & 0x7f) << 16) | (buffer[offset + 1] << 8) | buffer[offset + 2];
    const total = 3 + length;
    if (buffer.length - offset < total) break;
    const controller = buffer[offset + 3];
    const zero = buffer[offset + 4];
    const action = buffer[offset + 5];
    const body = buffer.subarray(offset + 6, offset + total);
    frames.push({ controller, action, zero, body, deflated });
    offset += total;
  }
  return { frames, rest: buffer.subarray(offset) };
}

module.exports = {
  TYPE, ACTION, Reader, Writer, encodeFrame, parseFrames,
  Short, Byte, Int, Long, Float, Double, Text,
};
