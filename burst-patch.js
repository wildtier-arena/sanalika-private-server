'use strict';
/**
 * The street burst was captured from THEIR session, so its payloads carry
 * their ids: user 5280, login name 1797608520453, avatar "Guest#1797608520453",
 * room 678 "street01" 800x515, and a second player (5311) who was in their room.
 * The client applies a message only to the ids it knows, so before we send each
 * frame we rewrite those values to ours: our user id, the login name this
 * connection actually got in the login reply, and the room we told it it is in.
 *
 * Values are rewritten on a typed tree (type byte preserved per node) so the
 * frames stay byte-identical apart from the fields we change.
 */

const T = {
  NULL: 0x00, BOOL: 0x01, BYTE: 0x02, SHORT: 0x03, INT: 0x04, LONG: 0x05,
  FLOAT: 0x06, DOUBLE: 0x07, STRING: 0x08, BYTE_ARRAY: 0x0a, ARRAY: 0x11,
  OBJECT: 0x12, SHORT_STRING: 0x13, LONG_STRING: 0x14,
};

function parse(buf) {
  let i = 0;
  const u8 = () => buf[i++];
  const u16 = () => (buf[i++] << 8) | buf[i++];
  const u32 = () => buf.readUInt32BE((i += 4) - 4);
  function node() {
    const t = u8();
    switch (t) {
      case T.NULL: return { t, v: null };
      case T.BOOL: return { t, v: u8() !== 0 };
      case T.BYTE: { const v = buf[i++]; return { t, v: v > 127 ? v - 256 : v }; }
      case T.SHORT: { const v = u16(); return { t, v: v > 32767 ? v - 65536 : v }; }
      case T.INT: return { t, v: buf.readInt32BE((i += 4) - 4) };
      case T.LONG: { const v = Number(buf.readBigInt64BE(i)); i += 8; return { t, v }; }
      case T.FLOAT: { const v = buf.readFloatBE(i); i += 4; return { t, v }; }
      case T.DOUBLE: { const v = buf.readDoubleBE(i); i += 8; return { t, v }; }
      case T.STRING: { const n = u16(); const v = buf.toString('utf8', i, i + n); i += n; return { t, v }; }
      case T.SHORT_STRING: { const n = u8(); const v = buf.toString('utf8', i, i + n); i += n; return { t, v }; }
      case T.LONG_STRING: { const n = u32(); const v = buf.toString('utf8', i, i + n); i += n; return { t, v }; }
      case T.BYTE_ARRAY: { const n = u32(); const v = Buffer.from(buf.subarray(i, i + n)); i += n; return { t, v }; }
      case T.ARRAY: { const n = u16(); const v = []; for (let k = 0; k < n; k++) v.push(node()); return { t, v }; }
      case T.OBJECT: {
        const n = u16(); const v = [];
        for (let k = 0; k < n; k++) { const kl = u8(); const key = buf.toString('utf8', i, i + kl); i += kl; v.push([key, node()]); }
        return { t, v };
      }
      default: throw new Error('burst-patch: type 0x' + t.toString(16) + ' at ' + (i - 1));
    }
  }
  const root = node();
  if (i !== buf.length) throw new Error('burst-patch: ' + (buf.length - i) + ' trailing bytes');
  return root;
}

function encode(n) {
  const out = [];
  const w16 = (v) => out.push(Buffer.from([(v >> 8) & 0xff, v & 0xff]));
  const w32 = (v) => { const b = Buffer.alloc(4); b.writeUInt32BE(v >>> 0); out.push(b); };
  const write = (x) => {
    out.push(Buffer.from([x.t]));
    switch (x.t) {
      case T.NULL: break;
      case T.BOOL: out.push(Buffer.from([x.v ? 1 : 0])); break;
      case T.BYTE: out.push(Buffer.from([x.v & 0xff])); break;
      case T.SHORT: { const b = Buffer.alloc(2); b.writeInt16BE(x.v); out.push(b); break; }
      case T.INT: { const b = Buffer.alloc(4); b.writeInt32BE(x.v); out.push(b); break; }
      case T.LONG: { const b = Buffer.alloc(8); b.writeBigInt64BE(BigInt(x.v)); out.push(b); break; }
      case T.FLOAT: { const b = Buffer.alloc(4); b.writeFloatBE(x.v); out.push(b); break; }
      case T.DOUBLE: { const b = Buffer.alloc(8); b.writeDoubleBE(x.v); out.push(b); break; }
      case T.STRING: { const s = Buffer.from(x.v, 'utf8'); w16(s.length); out.push(s); break; }
      case T.SHORT_STRING: { const s = Buffer.from(x.v, 'utf8'); out.push(Buffer.from([s.length])); out.push(s); break; }
      case T.LONG_STRING: { const s = Buffer.from(x.v, 'utf8'); w32(s.length); out.push(s); break; }
      case T.BYTE_ARRAY: w32(x.v.length); out.push(x.v); break;
      case T.ARRAY: w16(x.v.length); x.v.forEach(write); break;
      case T.OBJECT: {
        w16(x.v.length);
        for (const [k, child] of x.v) { const kb = Buffer.from(k, 'utf8'); out.push(Buffer.from([kb.length])); out.push(kb); write(child); }
        break;
      }
      default: throw new Error('burst-patch: cannot encode type ' + x.t);
    }
  };
  write(n);
  return Buffer.concat(out);
}

/** Walks every node, replacing values through `sub`. */
function walk(n, sub, path) {
  sub(n, path);
  if (n.t === T.OBJECT) n.v.forEach(([k, child]) => walk(child, sub, path + '.' + k));
  else if (n.t === T.ARRAY) n.v.forEach((child, idx) => walk(child, sub, path + '[' + idx + ']'));
}

/**
 * Rewrites one captured frame for our session.
 * opts: { userId, loginName, roomKey, roomId, roomWidth, roomHeight }
 */
function patchFrame(plain, opts) {
  const root = parse(plain);
  const { userId, loginName, roomKey, roomId, roomWidth, roomHeight } = opts;
  const theirs = { userId: 5280, loginName: '1797608520453', avatar: 'Guest#1797608520453' };
  walk(root, (n, path) => {
    if (n.t === T.INT && n.v === theirs.userId) n.v = userId;
    if (n.t === T.LONG && n.v === theirs.userId) n.v = userId;
    if ((n.t === T.STRING || n.t === T.SHORT_STRING) && n.v === theirs.loginName) n.v = loginName;
    if ((n.t === T.STRING || n.t === T.SHORT_STRING) && n.v === theirs.avatar) n.v = 'Guest#' + loginName;
    if ((n.t === T.STRING || n.t === T.SHORT_STRING) && n.v === 'w1#street01') n.v = 'w1#' + roomKey;
    if ((n.t === T.STRING || n.t === T.SHORT_STRING) && n.v === 'street01') n.v = roomKey;
  });

  // The room frame: r = [roomId, "w1#street01", "OUTDOOR", …, width, [props]]
  // and ul = the occupant list, which held their user and a second player.
  if (root.t === T.OBJECT) {
    for (const [k, child] of root.v) {
      if (k === 'r' && child.t === T.ARRAY) {
        if (child.v[0] && child.v[0].t === T.INT) child.v[0].v = roomId;
        for (const prop of child.v) {
          if (prop.t !== T.ARRAY) continue;
          for (const entry of prop.v) {
            if (entry.t !== T.ARRAY || !entry.v.length) continue;
            const name = entry.v[0] && entry.v[0].v;
            const value = entry.v[2] || entry.v[1];
            if (!value) continue;
            if (name === 'width' && value.t === T.INT) value.v = roomWidth;
            if (name === 'height' && value.t === T.INT) value.v = roomHeight;
          }
        }
        // width/height also sit directly in the r array (positions 8 and 9 in the capture)
        child.v.forEach((el) => {
          if (el.t === T.INT && el.v === 515) el.v = roomHeight;
          if (el.t === T.INT && el.v === 678) el.v = roomId;
        });
      }
      if (k === 'ul' && child.t === T.ARRAY) {
        child.v = child.v.filter((entry) => {
          const first = entry.t === T.ARRAY && entry.v[0];
          return first && (first.t === T.INT || first.t === T.LONG) && first.v === userId;
        });
      }
    }
  }
  return encode(root);
}

module.exports = { parse, encode, patchFrame, T };
