'use strict';

// Deployment defaults: any key the environment does not set is taken from
// defaults.json, so a fresh deploy on a host without a dashboard-configured
// environment still runs the right build. Real environment variables always win.
(function loadDefaults() {
  try {
    const p = require('path').join(__dirname, 'defaults.json');
    if (!require('fs').existsSync(p)) return;
    const d = JSON.parse(require('fs').readFileSync(p, 'utf8'));
    for (const [k, v] of Object.entries(d)) if (process.env[k] === undefined) process.env[k] = String(v);
  } catch (err) { /* a missing or broken defaults file is not fatal */ }
  // Hosts tell the app its own public name; the platform already knows it.
  if (!process.env.SANALIKA_PUBLIC_HOST) {
    const host = process.env.RENDER_EXTERNAL_HOSTNAME || process.env.RAILWAY_PUBLIC_DOMAIN || '';
    if (host) process.env.SANALIKA_PUBLIC_HOST = host;
  }
})();

/**
 * Sanalika game server, Node. Speaks the client's own wire format
 * (see compact.js and WIRE-FORMAT.md). Plain mode: no packet encryption,
 * no zlib unless a frame says so.
 *
 * The relay terminates the client's WebSocket and pipes raw bytes here, so
 * this listens on TCP. One client per connection.
 *
 *   node server.js [--port 9933] [--host 127.0.0.1]
 *
 * Every frame is logged with its controller, action, hex and decoded body.
 */

const net = require('net');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const zlib = require('zlib');
const { Reader, Writer, encodeFrame, parseFrames, ACTION, Short, Byte, Int, Text } = require('./compact');
const bp2 = require('./burst-patch');
const { patchFrame: patchBurstFrame } = require('./burst-patch');
const { StreetSet } = require('./streets');
const { chacha20, seal, open } = require('./chacha20');
const { createChat, DEFAULT_BALLOON } = require('./chat');

const streets = new StreetSet();

const args = process.argv.slice(2);
function arg(name, fallback) {
  const i = args.indexOf('--' + name);
  return i >= 0 && args[i + 1] ? args[i + 1] : fallback;
}

const PORT = Number(arg('port', process.env.PORT || 9933));
const HOST = arg('host', '0.0.0.0');

// Login reply fields. The client reads its login reply from the `data` object
// inside the params; that object must exist or the next line of client code
// throws, so it is always present. The rest are the fields the client's login
// handler expects; their exact meaning is not documented, these are the
// documented shapes (numbers for id/pi/rs, an array for rl).
let ZONE = 'global';

// ---------------------------------------------------------------- crypto config
//
// The login reply carries a session envelope inside p.n. Its payload is
// ChaCha20(key, nonce, counter) over an 18-byte SFSObject holding an 8-byte
// session key. Every part of that is settable from the environment so a wrong
// guess costs a restart, not a code change:
//
//   SANALIKA_LOGIN_KEY   64 hex chars (32 bytes)
//   SANALIKA_SESSION_KEY 16 hex chars (8 bytes); random per connection if unset
//   SANALIKA_NONCE       24 hex chars (12 bytes); random per connection if unset
//   SANALIKA_COUNTER     integer, default 0

function envHex(name, bytes, fallback) {
  const raw = process.env[name];
  if (!raw) return fallback;
  const buf = Buffer.from(raw.replace(/[^0-9a-fA-F]/g, ''), 'hex');
  if (buf.length !== bytes) {
    throw new Error(name + ' must be ' + bytes + ' bytes (' + bytes * 2 + ' hex chars), got ' + buf.length);
  }
  return buf;
}

// SANALIKA_LOGIN_KEY takes a comma-separated list of candidate keys. The server
// uses the next one on each new connection, so a page reload tries the next
// candidate and the log says which index was used.
// Rotation order: all three keys at counter 0, then all three again at counter
// 1 (the counter incremented before use). Each connection takes the next
// candidate, so a page reload walks the list.
// The class_219 key: class_129.method_735 opens the login reply's p.n with it
// (seed 691362687 / -639335609 both land on these bytes), and the plaintext
// inside is an SFSObject whose "s" byte array becomes the session key every
// later packet uses. The other two candidates we carried are kept in the notes
// only: 70db8fb0... (class_216, seed 516986286) and c1b3b821... (class_219 in
// the parent's run) - neither opened the login envelope.
const DEFAULT_LOGIN_KEYS = [
  '563bd9e85326b6b2d23c788801645edea9a56ac6b9966d495d8629ef548d0948',
];

const LOGIN_KEYS = (() => {
  const raw = process.env.SANALIKA_LOGIN_KEY;
  const parts = raw ? raw.split(',').map((x) => x.trim()).filter(Boolean) : DEFAULT_LOGIN_KEYS;
  return parts.map((hex, i) => {
    const buf = Buffer.from(hex.replace(/[^0-9a-fA-F]/g, ''), 'hex');
    if (buf.length !== 32) {
      throw new Error('SANALIKA_LOGIN_KEY entry ' + i + ' must be 32 bytes (64 hex chars), got ' + buf.length);
    }
    return buf;
  });
})();

const cskSeen = new Map();

// Each candidate is a (key, counter) pair: every key at the base counter, then
// every key again with the counter incremented before use.
const COUNTER_BASE = process.env.SANALIKA_COUNTER === undefined ? 0 : Number(process.env.SANALIKA_COUNTER);
// One candidate only: the class_219 key at the counter the environment names
// (0 by default). Rotation was useful while the key was unknown; now that the
// key is settled, every connection must send the same envelope so two page
// loads can be compared byte for byte. Counter 0 also makes the two possible
// keystream conventions (tag block at c, data at c+1 - or tag at 0, data at 1)
// land on the same bytes.
const CANDIDATES = [];
for (const counter of [COUNTER_BASE]) {
  LOGIN_KEYS.forEach((key, keyIndex) => {
    CANDIDATES.push({ key, keyIndex, counter, variant: 'counter ' + counter });
  });
}

let connectionCount = 0;
let candidateCursor = 0;
function nextCandidate() {
  const index = candidateCursor % CANDIDATES.length;
  candidateCursor += 1;
  return Object.assign({ index, total: CANDIDATES.length }, CANDIDATES[index]);
}
// The envelope's "s" is the session key the client salts its outgoing nonce
// with. 16 bytes is the default; SANALIKA_SESSION_BYTES=32 is the only other
// shape worth trying.
// The new build's client reads exactly 8 bytes out of the envelope and uses
// them as the nonce prefix for its next request, so that build gets 8.
const SESSION_KEY_BYTES = Number(process.env.SANALIKA_SESSION_BYTES
  || (process.env.SANALIKA_BUILD === 'new' ? 8 : 16));
const FIXED_SESSION_KEY = envHex('SANALIKA_SESSION_KEY', SESSION_KEY_BYTES, null);

// The client->server direction uses its own constant key (class_216), and the
// nonce it builds is sessionKey[0..7] + LE32(counter). With both in hand we can
// read the enter request the client sends after a login envelope it accepted.
const OUTGOING_KEY = envHex('SANALIKA_OUTGOING_KEY', 32,
  Buffer.from('6349f5fea73546394ce7c7d49286b1c0e930c702548b6ba87c6c2c3be9924098', 'hex'));
// Which key seals server->client frames. The project notes name a separate
// outgoing (s2c) key, and the client opens what we send with that one; sealing
// with the client's packet key makes every frame undecryptable and the client
// drops them silently. SANALIKA_S2C_KEY=outgoing switches the send paths to it.
let S2C_KEY = null; // set right after PACKET_KEY is resolved below

function outgoingNonce(sessionKey, counter) {
  const nonce = Buffer.alloc(12);
  (sessionKey || Buffer.alloc(0)).copy(nonce, 0, 0, Math.min(8, sessionKey ? sessionKey.length : 0));
  nonce.writeUInt32LE(counter >>> 0, 8);
  return nonce;
}
const FIXED_NONCE = envHex('SANALIKA_NONCE', 12, null);

// ------------------------------------------------------- reply crypto (game)
//
// Everything the client accepts after login arrives as an encrypted payload:
// class_566.method_2700 reads p.d, p.n and p.c and decrypts with the key
// class_219 builds. The key is not confirmed yet, so this path stays behind an
// environment variable. Set SANALIKA_PACKET_KEY (64 hex chars) and every
// prepared reply goes out encrypted; leave it unset and the server says in the
// log that it cannot answer that way yet, instead of sending something the
// client would throw on.
//
//   SANALIKA_PACKET_KEY      64 hex chars, the ChaCha20-Poly1305 key
//   SANALIKA_PACKET_COUNTER  counter put in "c", default 0
//   SANALIKA_ENVELOPE        "p" (default) puts {d,n,c} under params.p,
//                            "flat" puts them at the top level
// Their client was rebuilt on 2026-12-19 (build 13089b5f…, wasm sha256 3b61024c…)
// and the rebuilt module uses a different packet key and a different set of
// config field names. SANALIKA_BUILD=new makes the server speak that build:
// its keys, its names, and the enter reply we decrypted from its own traffic.
const NEW_BUILD = process.env.SANALIKA_BUILD === 'new';
const NEW_BUILD_S2C = '53bf63a4cfe927803a527016ccb5595db07d2e981558d5a95ec02762e41b8a00';
const NEW_BUILD_C2S = '5c33b4864f59bd6dd88aef6242e1e16a7652cecfe2a5d867d420b38d6e20b76a';
const MSG_NAME = NEW_BUILD ? 'Q' : 'E';
const PACKET_KEY = NEW_BUILD && !process.env.SANALIKA_PACKET_KEY
  ? Buffer.from(NEW_BUILD_S2C, 'hex')
  : envHex('SANALIKA_PACKET_KEY', 32, null);
S2C_KEY = process.env.SANALIKA_S2C_KEY === 'outgoing' ? OUTGOING_KEY : PACKET_KEY;
const PACKET_COUNTER = process.env.SANALIKA_PACKET_COUNTER === undefined
  ? 0 : Number(process.env.SANALIKA_PACKET_COUNTER);
// One counter for the whole connection, incremented for every message we send.
// The real server went 257148 on the login envelope, then 257149 on the enter
// reply, each with a fresh random nonce.
let MSG_COUNTER = PACKET_COUNTER;
let KEEPALIVE_COUNT = 0;
const ENVELOPE_FLAT = (process.env.SANALIKA_ENVELOPE || 'p') === 'flat';

// How replies go out in "d":
//   plain     (default) the payload's own SFS bytes go in "d" with a zero nonce
//             and no tag - what a client whose encrypt/decrypt are identity
//             functions reads back verbatim.
//   encrypted seal() with SANALIKA_PACKET_KEY, for an unpatched client.
const REPLY_MODE = process.env.SANALIKA_REPLY_MODE || 'plain';


// The plaintext inside d: an SFSObject with one entry, "s", holding the 32-byte
// session key. The client reads that array out of the decrypted object and uses
// it as the key for every packet after login.
const LOGIN_AEAD = process.env.SANALIKA_LOGIN_AEAD !== '0';

// The live state is the ts-only login reply: it is the only build in which the
// client reaches the enter request, and that request is the packet the key work
// depends on. SANALIKA_LOGIN_ENVELOPE=1 puts the encrypted p.n back.
const ENVELOPE_ENABLED = process.env.SANALIKA_LOGIN_ENVELOPE === '1';

function sessionEnvelope(loginKey, counter, sessionKey32) {
  const plain = new Writer().root({ s: sessionKey32 });
  const nonce = FIXED_NONCE || crypto.randomBytes(12);
  // class_215.method_730 is an AEAD open: ciphertext with a 16-byte tag on the
  // end. SANALIKA_LOGIN_AEAD=0 falls back to bare ChaCha20 if that ever fails.
  const d = LOGIN_AEAD ? seal(loginKey, nonce, plain) : chacha20(loginKey, nonce, counter, plain);
  return { plain, nonce, counter, d, payload: { c: counter, d, n: nonce } };
}

// The capture's user id was 5280; starting there keeps ids in the same range
// the client saw from the real server.
let nextUserId = 5280;

// The client's enter request arrives as an extension call whose command name is
// this three-character string (section sign, U+7125, section sign). It is not
// ASCII, so it is matched by code points rather than by a literal in the source.
const ENTER_COMMAND = String.fromCodePoint(0x00a7, 0x7125, 0x00a7);
const WEB_HOST = process.env.SANALIKA_WEB_HOST || 'sanalika-sandbox-production.up.railway.app';

// The enter reply has no errorCode, a settings object under var_81 and an empty
// list under name_33. The client null-checks every field, so both must be
// present even when they carry nothing.
function enterReply() {
  return {
    var_81: { zn: ZONE, rs: 0 },
    name_33: [],
  };
}

// ---------------------------------------------------- enter reply, served build
//
// Field names from the served client's constant pool, in the order its handler
// reads them. Each is five bytes: C2 A7, three UTF-8 bytes, C2 A7. The roles are
// mapped by position and are still provisional until the decompile agent
// re-reads each use in this build.
//
//   pos  name            type     value we send
//   1    c2a7e69e95c2a7  int      server time in seconds
//   2    c2a7e7bb8ec2a7  any      0
//   3    c2a7e4bcb8c2a7  any      0
//   4    c2a7e79d91c2a7  any      0
//   5    c2a7e98486c2a7  string   OMITTED (ban reason - shows the banned panel)
//   6    c2a7e7a285c2a7  object   OMITTED (ban detail)
//   7    c2a7e5a9abc2a7  any      0
//   8    c2a7e6baa3c2a7  array    []
//   9    c2a7e9b1a2c2a7  object   {}   (avatar settings; sub-fields null-guarded)
//   10   c2a7e69691c2a7  any      0
//   11   c2a7e58383c2a7  any      0
//   12   c2a7e780bac2a7  any      0
//   13   c2a7e6af8fc2a7  any      0
//   14   c2a7e98ba3c2a7  any      0
//   15   c2a7e9b8a3c2a7  boolean  false
//   16   c2a7e78ab5c2a7  int      0
//   17   c2a7e99d9ec2a7  boolean  false  (true opens avatar creation and returns)
//   18   c2a7e6b9a7c2a7  int      1      (0 opens avatar creation in BaseCloth)
//   19   c2a7e882a3c2a7  any      0
//   20   c2a7e9a581c2a7  any      0
//   21   c2a7e9b380c2a7  object   {}   (dereferenced unconditionally)
//
// rsn is the build-independent string U+00A7 U+7125 U+00A7, and there is no rid
// and no errorCode.
const ENTER_FIELDS = {
  time: '\u00a7\u69e9\u00a7',
};
// Names as raw bytes, so no editor can normalise them.
function fname(hex) {
  return Buffer.from(hex, 'hex').toString('utf8');
}
const ENTER_NAMES = [
  'c2a7e69e95c2a7', 'c2a7e7bb8ec2a7', 'c2a7e4bcb8c2a7', 'c2a7e79d91c2a7',
  'c2a7e98486c2a7', 'c2a7e7a285c2a7', 'c2a7e5a9abc2a7', 'c2a7e6baa3c2a7',
  'c2a7e9b1a2c2a7', 'c2a7e69691c2a7', 'c2a7e58383c2a7', 'c2a7e780bac2a7',
  'c2a7e6af8fc2a7', 'c2a7e98ba3c2a7', 'c2a7e9b8a3c2a7', 'c2a7e78ab5c2a7',
  'c2a7e99d9ec2a7', 'c2a7e6b9a7c2a7', 'c2a7e882a3c2a7', 'c2a7e9a581c2a7',
  'c2a7e9b380c2a7',
].map(fname);

/** the plaintext the patched client reads straight out of "d" */
function enterReplyPatched() {
  const n = ENTER_NAMES;
  const obj = {};
  obj.rsn = ENTER_COMMAND;
  obj[n[0]] = Math.floor(Date.now() / 1000);
  obj[n[1]] = 0;
  obj[n[2]] = 0;
  obj[n[3]] = 0;
  obj[n[6]] = 0;
  obj[n[7]] = [];
  obj[n[8]] = {};
  obj[n[9]] = 0;
  obj[n[10]] = 0;
  obj[n[11]] = 0;
  obj[n[12]] = 0;
  obj[n[13]] = 0;
  obj[n[14]] = false;
  obj[n[15]] = 0;
  obj[n[16]] = false;
  obj[n[17]] = 1;
  obj[n[18]] = 0;
  obj[n[19]] = 0;
  obj[n[20]] = {};
  return obj;
}

/** full reply body for the patched client: cmd + p{d plain, n zeros, c 0} */
function enterReplyPatchedBody() {
  const plaintext = enterReplyPatched();
  const d = new Writer().root(plaintext);
  log('   enter reply plaintext:', d.toString('hex'));
  log('   enter reply fields:', Object.keys(plaintext).map((k) => Buffer.from(k, 'utf8').toString('hex')).join(' '));
  return { cmd: 'cmd', p: { c: 0, d, n: Buffer.alloc(12) } };
}

const ENTER_REPLY_MODE = process.env.SANALIKA_ENTER_REPLY || 'legacy';

// The client's street request, and the burst the real server answers it with:
// eleven payloads, one {r, ul} room frame plus per-player {u, vl} attribute
// frames, captured and decrypted with the reply key. SANALIKA_STREET=1 sends
// them, each sealed separately with the reply key.
const STREET_COMMAND = Buffer.from('c2a7e6b3abc2a7', 'hex').toString('utf8');
const STREET_BURST_PATH = path.join(__dirname, 'data', 'street-burst.json');
// Frame #323 is their bot-quest state, carrying a quest token minted for their
// session; it is not part of the room/avatar picture we are restoring, so it is
// left out rather than replayed with someone else's token.
const STREET_BURST = fs.existsSync(STREET_BURST_PATH)
  ? JSON.parse(fs.readFileSync(STREET_BURST_PATH, 'utf8'))
    // Frame 323 is normally dropped (it looked like a duplicate in the capture).
    // SANALIKA_BURST_323=1 puts it back so we can test whether it is the frame
    // the client treats as "world ready".
    .filter((f) => process.env.SANALIKA_BURST_323 === '1' || f.n !== 323)
    .map((f) => ({
    n: f.n, c: f.c, plain: Buffer.from(f.pt, 'hex'),
  }))
  : [];
const STREET_ENABLED = process.env.SANALIKA_STREET === '1';
let OCCUPANT_CURSOR = 0;

// The burst was captured from their session, so its payloads name their ids.
// Each frame is rewritten for this connection before it is sealed: user 5280
// becomes ours, their login name becomes this connection's login name, their
// room 678 "street01" 800x515 becomes our room, and the occupant list keeps
// only our own user.
// Their server does not push the street: after the enter reply the client loads
// for a couple of minutes and then asks for the room itself, and the room comes
// back in the same second. These are their plaintext payloads, re-encrypted with
// our key and sent in answer to that second request, with our ids substituted.
const STREET_REPLAY_PATH = path.join(__dirname, 'data', 'street-replay.bin');
const STREET_REPLAY = (() => {
  if (!fs.existsSync(STREET_REPLAY_PATH)) return [];
  const buf = fs.readFileSync(STREET_REPLAY_PATH);
  const out = [];
  let i = 0;
  while (i + 4 <= buf.length) {
    const len = buf.readUInt32BE(i); i += 4;
    out.push(buf.subarray(i, i + len)); i += len;
  }
  return out;
})();

// The BROWSER build's own street burst: 14 frames captured from the real server
// in a live browser-client guest session (2026-12-19, build 13089b5f...). Plaintext
// bodies, 4-byte big-endian length prefixed. The room record inside it is left
// exactly as captured (rid 1360, room key 'w1#street01', the H.Pb5 map blob);
// only the local player's identity is substituted at send time.
const BROWSER_REPLAY_PATH = path.join(__dirname, 'data', 'street-replay-browser.bin');
const BROWSER_REPLAY = (() => {
  if (!fs.existsSync(BROWSER_REPLAY_PATH)) return [];
  const buf = fs.readFileSync(BROWSER_REPLAY_PATH);
  const out = [];
  let i = 0;
  while (i + 4 <= buf.length) {
    const len = buf.readUInt32BE(i); i += 4;
    out.push(buf.subarray(i, i + len)); i += len;
  }
  return out;
})();

function publicOrigin() {
  return process.env.PUBLIC_ORIGIN || 'https://sanalika-sandbox-production.up.railway.app';
}

// Every absolute URL the capture still carries on their domains is re-pointed
// at us with its port and path kept exactly as captured, so a field the client
// parses keeps the shape it expects: cast.sanalika.com:8443/egypt becomes
// <our host>:8443/egypt, and fs.sanalika.com/global/static/pubs/x.png becomes
// <our host>/global/static/pubs/x.png - which we serve from public/, so the
// news images in frame 12 resolve instead of 404ing.
function replayUrl(url, origin) {
  const m = String(url).match(/^https?:\/\/([^\/?#]+)([^]*)$/);
  if (!m) return url;
  const port = (m[1].match(/:(\d+)$/) || [])[0] || '';
  return String(origin).replace(/\/+$/, '') + port + (m[2] || '');
}

function sendBrowserReplay(socket, state) {
  if (!PACKET_KEY || !BROWSER_REPLAY.length) {
    log('   browser replay: not sent (key set:', Boolean(PACKET_KEY), '| frames:', BROWSER_REPLAY.length + ')');
    return false;
  }
  const loginName = (state && state.user && state.user.loginName) || '179763689865';
  const origin = publicOrigin();
  const repeat = Boolean(state && state.replaySent);
  if (state) state.replaySent = true;
  log('   browser replay: sending', (repeat ? BROWSER_REPLAY.length - 1 : BROWSER_REPLAY.length),
    'frames' + (repeat ? ' (repeat: no Brv)' : '') + ' for u=' + LOGIN_USER_ID,
    'login=' + loginName, 'origin=' + origin);
  BROWSER_REPLAY.forEach((plainIn, idx) => {
    if (process.env.SANALIKA_ROOM_ONLY === '1' && idx !== 8) {
      log('    room-only test: skipping frame', idx + 1);
      return;
    }
    if (repeat && idx === 0) {
      log('    repeat join: skipping frame 1 (Brv, the queue frame) - the panel is already painted');
      return;
    }
    let plain = plainIn;
    let pushU = null;
    try {
      const bp = require('./burst-patch');
      const tree = bp.parse(plainIn);
      const uf = (tree.v || []).find(([k]) => k === 'u');
      if (uf && uf[1] && (uf[1].t === 0x04 || uf[1].t === 0x05)) pushU = uf[1].v;
      // TtA: the client tests it against zero. Zero builds the avatar panel;
      // non-zero means "already has an avatar" and falls through to the rest.
      if (process.env.SANALIKA_TTA) {
        const f = (tree.v || []).find(([k]) => k === 'TtA');
        if (f) { f[1].v = Number(process.env.SANALIKA_TTA); log('    TtA override ->', f[1].v, 'in frame', idx + 1); }
      }
      const walk = (n) => {
        if (n.t === 0x12) n.v.forEach(([, c]) => walk(c));
        else if (n.t === 0x11) n.v.forEach((c) => walk(c));
        if (n.t === 0x08 || n.t === 0x13) {
          if (n.v === '1797642820621') n.v = loginName;
          else if (n.v === 'Guest#1797642820621') n.v = 'Guest#' + loginName;
          else if (typeof n.v === 'string' && /^https?:\/\/[^\/]*(sanalika|oyunstudyosu)\.com/i.test(n.v)) {
            const before = n.v;
            n.v = replayUrl(before, origin);
            log('    replay URL rewritten:', before, '->', n.v);
          }
        }
        if ((n.t === 0x04 || n.t === 0x05) && n.v === 13417) n.v = LOGIN_USER_ID;
      };
      walk(tree);
      plain = bp.encode(tree);
    } catch (err) {
      log('   browser replay: frame', idx + 1, 'kept as captured:', err.message);
    }
    if (idx === 11) {
      try {
        const wire = bp2.parse(plain);
        const pick = (k) => {
          const f = wire.v.find(([kk]) => kk === k);
          return f ? k + '=' + JSON.stringify(f[1].v) + ' (type ' + f[1].t + ')' : k + '=ABSENT';
        };
        log('    frame 12 on the wire:', ['TtA', 'Op', 'OJf', 'R6f'].map(pick).join(' | '),
          '| bytes', plain.length);
      } catch (e) { log('    frame 12 type log failed:', e.message); }
    }
    const counter = MSG_COUNTER++;
    const nonce = crypto.randomBytes(12);
    const d = chacha20(S2C_KEY, nonce, counter, plain);
    log('    browser replay frame', idx + 1, plain.length, 'bytes, counter', counter);
    // Two envelope shapes on this wire. Named frames (replies) carry the name in
    // "c" as a string with the sealed body wrapped in "p". Unnamed frames
    // (pushes) carry an INT counter in "c" and put d, u and n at the top level
    // with no "p" at all. Pushes are recognised by a top-level integer "u".
    const isPush = pushU !== null && process.env.SANALIKA_PUSH_ENVELOPE !== '0';
    const envelope = isPush
      ? { c: counter, d, u: new Int(pushU), n: nonce }
      : { c: 'cmd', p: { c: counter, d, n: nonce } };
    if (isPush) log('    push envelope: c(int)=' + counter, 'u=' + pushU, 'no p');
    // Capture the exact bytes of each frame as it goes out, so a later push can
    // re-send a frame we already sent (the room record, frame 8).
    const origWrite = socket.write.bind(socket);
    let captured = null;
    socket.write = (b) => { captured = b; return origWrite(b); };
    try {
      if (process.env.SANALIKA_REPLAY_DEFLATE === '1') {
        // Their server zlib-deflates the body and sets the high bit of the length
        // for everything above a small size. Send the replay the same way so the
        // client's reader takes the same path it takes on their wire.
        sendDeflatedWhole(socket, 1, 0, envelope, 'browser replay ' + (isPush ? 'push' : 'named') + ' (deflated)');
      } else {
        sendObject(socket, 1, 0, envelope, 'browser replay ' + (isPush ? 'push' : 'named'));
      }
    } finally {
      socket.write = origWrite;
      if (captured) LAST_BURST[idx] = captured;
    }
  });
  return true;
}

function sendStreetReplay(socket, state) {
  if (!PACKET_KEY || !STREET_REPLAY.length) {
    log('   street replay: not sent (key set:', Boolean(PACKET_KEY), '| frames:', STREET_REPLAY.length + ')');
    return false;
  }
  const loginName = (state && state.user && state.user.loginName) || '179763689865';
  log('   street replay: sending', STREET_REPLAY.length, 'frames for u=' + LOGIN_USER_ID, 'login=' + loginName);
  for (const plainIn of STREET_REPLAY) {
    let plain = plainIn;
    try {
      const tree = require('./burst-patch').parse(plainIn);
      const walk = (n) => {
        if (n.t === 0x12) n.v.forEach(([, c]) => walk(c));
        else if (n.t === 0x11) n.v.forEach((c) => walk(c));
        if (n.t === 0x08 || n.t === 0x13) {
          if (n.v === '1797608520453') n.v = loginName;
          else if (n.v === 'Guest#1797608520453') n.v = 'Guest#' + loginName;
          else if (n.v === 'street01') n.v = ROOM_KEY;
          else if (n.v.indexOf('w1#') === 0) n.v = 'w1#' + ROOM_KEY;
        }
        if ((n.t === 0x04 || n.t === 0x05) && n.v === 5280) n.v = LOGIN_USER_ID;
        if ((n.t === 0x04 || n.t === 0x05) && n.v === 678) n.v = ROOM_ID;
      };
      walk(tree);
      plain = require('./burst-patch').encode(tree);
    } catch (err) {
      log('   street replay: frame kept as captured:', err.message);
    }
    const counter = MSG_COUNTER++;
    const nonce = crypto.randomBytes(12);
    const d = chacha20(S2C_KEY, nonce, counter, plain);
    log('    replay frame', plain.length, 'bytes, counter', counter);
    sendObject(socket, 1, 0, { c: 'cmd', p: { c: counter, d, n: nonce } }, 'street replay');
  }
  return true;
}

// The guest burst we replay for the CURRENT build, captured from their own guest
// flow and rewritten: their ids, session string, login name, room, timestamps
// and cast host are replaced (or left as placeholders the server fills in), the
// bot quest frame is dropped, and every frame keeps this build's own message
// name and field names.
const NEW_BURST_PATH = path.join(__dirname, 'data', 'new-guest-burst.json');
const NEW_BURST = fs.existsSync(NEW_BURST_PATH)
  ? JSON.parse(fs.readFileSync(NEW_BURST_PATH, 'utf8'))
  : [];
const BURST_LOGIN_PLACEHOLDER = '@@LOGIN@@';
const BURST_TS_PLACEHOLDER = 1797000000;

function cloneTree(n) {
  if (n.t === 0x12) return { t: n.t, v: n.v.map(([k, c]) => [k, cloneTree(c)]) };
  if (n.t === 0x11) return { t: n.t, v: n.v.map(cloneTree) };
  if (n.t === 0x0a) return { t: n.t, v: Buffer.from(n.v) };
  return { t: n.t, v: n.v };
}

const BURST_HOST_RE = /sanalika-sandbox-production(-[0-9a-f]+)?\.up\.railway\.app/g;
function rewriteHosts(n, host) {
  if (!host) return;
  if (n.t === 0x12) n.v.forEach(([, c]) => rewriteHosts(c, host));
  else if (n.t === 0x11) n.v.forEach((c) => rewriteHosts(c, host));
  if (n.t === 0x08 || n.t === 0x13 || n.t === 0x14) {
    if (typeof n.v === 'string' && BURST_HOST_RE.test(n.v)) { BURST_HOST_RE.lastIndex = 0; n.v = n.v.replace(BURST_HOST_RE, host); }
  }
}

function stampBurstTree(n, loginName, ts) {
  if (n.t === 0x12) n.v.forEach(([, c]) => stampBurstTree(c, loginName, ts));
  else if (n.t === 0x11) n.v.forEach((c) => stampBurstTree(c, loginName, ts));
  if ((n.t === 0x08 || n.t === 0x13) && n.v === BURST_LOGIN_PLACEHOLDER) n.v = loginName;
  // The captured stream names the guest of THAT session (12580). Re-stamp every
  // occurrence with our own user id, otherwise the client applies the user
  // variables to a player it does not control and never treats itself as spawned.
  if ((n.t === 0x03 || n.t === 0x04 || n.t === 0x05) && n.v === 12580) n.v = LOGIN_USER_ID;
  if ((n.t === 0x04 || n.t === 0x05) && n.v === BURST_TS_PLACEHOLDER) n.v = ts;
}

function sendNewGuestBurst(socket, state, mode) {
  mode = mode || 'all';
  if (!PACKET_KEY || !NEW_BURST.length) {
    log('   new-build burst: not sent (key set:', Boolean(PACKET_KEY), '| frames:', NEW_BURST.length + ')');
    return false;
  }
  const loginName = (state && state.user && state.user.loginName) || '179763689865';
  const ts = Math.floor(Date.now() / 1000);
  const gap = Number(process.env.EANEW_BURST_GAP || 0);
  log('   new-build burst: sending', NEW_BURST.length, 'frames for u=' + LOGIN_USER_ID,
    'login=' + loginName, '| gap', gap + 'ms');
  let idx = 0;
  function sendOne() {
    if (socket.destroyed) return;
    const f = NEW_BURST[idx++];
    if (!f) return;
    const isBrv = f.i === 62;
    const skip = (mode === 'brv-only' && !isBrv) || (mode === 'rest' && isBrv);
    if (!skip) {
      const tree = cloneTree(f.tree);
      stampBurstTree(tree, loginName, ts);
      rewriteHosts(tree, process.env.SANALIKA_PUBLIC_HOST || '');
      const plain = require('./burst-patch').encode(tree);
      const counter = MSG_COUNTER++;
      const nonce = crypto.randomBytes(12);
      const d = chacha20(S2C_KEY, nonce, counter, plain);
      const body = f.envelope === 'raw'
        ? { c: counter, d, u: -1, n: nonce }
        : { c: 'cmd', p: { c: counter, d, n: nonce } };
      log('    burst frame', f.i, 'ctrl', f.ctrl, 'action', f.action, plain.length, 'bytes, counter', counter);
      sendObject(socket, f.ctrl, f.action, body, 'new burst frame ' + f.i);
    }
    if (gap > 0 && idx < NEW_BURST.length) setTimeout(sendOne, gap);
    else if (idx < NEW_BURST.length) sendOne();
  }
  sendOne();
  return true;
}

// One id and one room for every connection, and the same values in the login
// reply, the room push and the burst, so every message names the client's own
// user and the room we told it it is in.
const LOGIN_USER_ID = 8187;
// The room identity follows the captured browser session: frame 9 says room
// 1360 / 'w1#street01' and the H map blob in frame 12 is keyed 'street01',
// so our own state has to agree with the frames instead of fighting them.
const ROOM_ID = 1360;
const ROOM_KEY = 'w1#street01';
const ROOM_WIDTH = 800;
const ROOM_HEIGHT = 550;

function sendStreetBurst(socket, action, state) {
  if (!PACKET_KEY || !STREET_BURST.length) {
    log('   street burst: not sent (key set:', Boolean(PACKET_KEY), '| frames:', STREET_BURST.length + ')');
    return false;
  }
  const loginName = (state && state.user && state.user.loginName) || '179763347259';
  const opts = {
    userId: LOGIN_USER_ID,
    loginName,
    roomKey: ROOM_KEY,
    roomId: ROOM_ID,
    roomWidth: ROOM_WIDTH,
    roomHeight: ROOM_HEIGHT,
  };
  log('   street burst: sending', STREET_BURST.length, 'frames for u=' + opts.userId,
    'login=' + opts.loginName, 'room=' + opts.roomId + '/' + opts.roomKey);
  STREET_BURST.forEach((f, i) => {
    let plain = f.plain;
    try {
      plain = patchBurstFrame(f.plain, opts);
    } catch (err) {
      log('    frame', i + 1, 'patch failed, sending as captured:', err.message);
    }
    const counter = MSG_COUNTER++;
    const nonce = crypto.randomBytes(12);
    const d = chacha20(S2C_KEY, nonce, counter, plain);
    log('    frame', i + 1, 'of', STREET_BURST.length, '(capture #' + f.n + ')',
      plain.length, 'bytes, counter', counter, 'nonce', nonce.toString('hex'));
    sendObject(socket, 1, action, { p: { c: counter, d, n: nonce }, c: 'cmd' },
      'street frame ' + (i + 1));
  });
  return true;
}

// The real server's own enter reply, decrypted from the capture with the reply
// key: 4044 bytes of SFSObject, 21 entries, first key "okeyEnabled",
// rsn = c2a7e6ae88c2a7, rid = 0. We send exactly these bytes, sealed the way the
// real server seals: bare ChaCha20 from the block counter in "c", no tag.
const REAL_ENTER_REPLY_PATH = path.join(__dirname, 'data',
  NEW_BUILD ? 'enter-reply-new.bin' : 'enter-reply.bin');
// The captured enter reply carries fileServer and webServer as bare hostnames.
// They were written against whatever host was live when the file was produced,
// so a reply replayed on a different host points the client at a name that does
// not resolve and its very next fetch (data/ifile.<n>) fails silently. Rewrite
// any hostname string in the blob to the host we are actually served from.
// SANALIKA_REPLY_HOST_PATCH=0 turns it off; the host comes from the environment
// (SANALIKA_PUBLIC_HOST, else SANALIKA_WEB_HOST) so a new host needs no code.
function patchReplyHosts(buf) {
  const host = process.env.SANALIKA_PUBLIC_HOST || process.env.SANALIKA_WEB_HOST;
  if (!host || process.env.SANALIKA_REPLY_HOST_PATCH === '0') return { buf, patched: [] };
  const hostBytes = Buffer.from(host, 'utf8');
  // Only our own stale sandbox names, never a third-party host we may still need.
  const looksLikeHost = (s) => /^[a-z0-9][a-z0-9.-]*\.railway\.app$/i.test(s);
  const widths = { 0x08: 2, 0x13: 1, 0x14: 4 };
  const parts = [];
  const patched = [];
  let i = 0;
  let copied = 0;
  while (i < buf.length - 2) {
    const w = widths[buf[i]];
    if (w) {
      let len;
      if (w === 1) len = buf[i + 1];
      else if (w === 2) len = buf.readUInt16BE(i + 1);
      else len = buf.readUInt32BE(i + 1);
      if (len > 4 && len < 300 && i + 1 + w + len <= buf.length) {
        const s = buf.toString('utf8', i + 1 + w, i + 1 + w + len);
        if (looksLikeHost(s)) {
          parts.push(buf.subarray(copied, i));
          if (w === 1) {
            parts.push(Buffer.from([0x13, hostBytes.length]));
          } else if (w === 2) {
            const head = Buffer.alloc(3);
            head[0] = 0x08;
            head.writeUInt16BE(hostBytes.length, 1);
            parts.push(head);
          } else {
            const head = Buffer.alloc(5);
            head[0] = 0x14;
            head.writeUInt32BE(hostBytes.length, 1);
            parts.push(head);
          }
          parts.push(hostBytes);
          patched.push({ from: s, to: host });
          i += 1 + w + len;
          copied = i;
          continue;
        }
      }
    }
    i++;
  }
  if (!patched.length) return { buf, patched };
  parts.push(buf.subarray(copied));
  return { buf: Buffer.concat(parts), patched };
}

// Experimental: the captured reply carries the two hostname fields with
// different types - GkD is a bare string, OV is an array of one string. If the
// client casts one of them to the other shape it throws "illegal cast" in the
// wasm before anything else happens. SANALIKA_REPLY_SWAP_HOSTS=1 rewrites the
// two entries so GkD becomes an array and OV a plain string, which is the
// cheapest way to find out which shape the module wants.
function swapHostFieldTypes(buf) {
  const want = process.env.SANALIKA_REPLY_SWAP_HOSTS === '1';
  if (!want) return { buf, swapped: false };
  const find = (key) => {
    const k = Buffer.from(key, 'utf8');
    for (let i = 0; i + k.length < buf.length; i++) {
      if (buf[i] === k.length && buf.compare(k, 0, k.length, i + 1, i + 1 + k.length) === 0) {
        return i + 1 + k.length; // index of the value's type byte
      }
    }
    return -1;
  };
  const host = process.env.SANALIKA_PUBLIC_HOST || process.env.SANALIKA_WEB_HOST || '';
  const hb = Buffer.from(host, 'utf8');
  const asString = Buffer.concat([Buffer.from([0x08, (hb.length >> 8) & 0xff, hb.length & 0xff]), hb]);
  const asArray = Buffer.concat([Buffer.from([0x11, 0x00, 0x01, 0x08, (hb.length >> 8) & 0xff, hb.length & 0xff]), hb]);
  const cuts = [];
  for (const [key, to] of [['GkD', asArray], ['OV', asString]]) {
    const at = find(key);
    if (at < 0) continue;
    let end;
    if (buf[at] === 0x11) {
      end = at + 3 + 3 + buf.readUInt16BE(at + 4);
    } else if (buf[at] === 0x08) {
      end = at + 3 + buf.readUInt16BE(at + 1);
    } else continue;
    cuts.push({ at, end, to, key });
  }
  if (cuts.length !== 2) return { buf, swapped: false };
  cuts.sort((a, b) => a.at - b.at);
  const parts = [buf.subarray(0, cuts[0].at), cuts[0].to, buf.subarray(cuts[0].end, cuts[1].at), cuts[1].to, buf.subarray(cuts[1].end)];
  return { buf: Buffer.concat(parts), swapped: true };
}

const REAL_ENTER_REPLY_RAW = fs.existsSync(REAL_ENTER_REPLY_PATH)
  ? fs.readFileSync(REAL_ENTER_REPLY_PATH)
  : null;
const REAL_ENTER_REPLY_PATCH = REAL_ENTER_REPLY_RAW
  ? patchReplyHosts(REAL_ENTER_REPLY_RAW)
  : { buf: null, patched: [] };
const REAL_ENTER_REPLY_SWAP = REAL_ENTER_REPLY_PATCH.buf ? swapHostFieldTypes(REAL_ENTER_REPLY_PATCH.buf) : { buf: null, swapped: false };
const REAL_ENTER_REPLY = REAL_ENTER_REPLY_SWAP.buf;

// Diagnostic: SANALIKA_REPLY_MIN=1 replaces the captured payload with the
// smallest object that still names the world files. If the client's illegal
// cast survives this, the contents of our object are irrelevant and the module
// is rejecting the frame or the object itself, not a field in it.
let ENTER_COUNTER = parseInt(process.env.SANALIKA_REPLY_COUNTER_START || '2150', 10);
const MIN_ENTER_REPLY = process.env.SANALIKA_REPLY_MIN === '1'
  ? new Writer().root({
      okeyEnabled: true,
      GkD: process.env.SANALIKA_PUBLIC_HOST || 'localhost',
      OV: [process.env.SANALIKA_PUBLIC_HOST || 'localhost'],
      Y6p: 'data/vf.489',
      NLp: 'data/ifile.2171',
      S0o: 'ar',
      rsn: 'Q',
      rid: 0,
    })
  : null;

// The real server compresses the controller/action pair together with the body
// and puts the compressed length in the 3-byte field with the 0x80 flag. Our
// normal encoder deflates only the body, so this mirrors theirs exactly.
function sendDeflatedWhole(socket, controller, action, bodyObj, label) {
  const body = new Writer().root(bodyObj);
  const payload = Buffer.concat([Buffer.from([controller, 0x00, action]), body]);
  const z = zlib.deflateSync(payload);
  const first = ((z.length >> 16) & 0xff) | 0x80;
  const frame = Buffer.concat([Buffer.from([first, (z.length >> 8) & 0xff, z.length & 0xff]), z]);
  socket.write(frame);
  log('->', label, frame.length + 'B (deflated whole, flag 0x80)', hex(frame, 48));
}

// Same framing as sendDeflatedWhole, but the body is already-serialised bytes.
// Used by the "realflat" mode, where the captured enter payload object is spliced
// in whole as the value of "p" instead of being nested one level deeper in "d".
function sendRawDeflated(socket, controller, action, bodyBuf, label) {
  const payload = Buffer.concat([Buffer.from([controller, 0x00, action]), bodyBuf]);
  const z = zlib.deflateSync(payload);
  const first = ((z.length >> 16) & 0xff) | 0x80;
  const frame = Buffer.concat([Buffer.from([first, (z.length >> 8) & 0xff, z.length & 0xff]), z]);
  socket.write(frame);
  log('->', label, frame.length + 'B (deflated whole, flag 0x80)', hex(frame, 48));
}

// body = {p: <raw SFS object>, c: "cmd"} assembled byte for byte:
//   0x12, count=2 | key "p" (0x01 'p') | <raw payload> | key "c" (0x01 'c') | 0x13 len "cmd"
function flatEnvelopeBody(rawPayload, name) {
  const n = Buffer.from(name, 'utf8');
  return Buffer.concat([
    Buffer.from([0x12, 0x00, 0x02, 0x01, 0x70]),
    rawPayload,
    Buffer.from([0x01, 0x63, 0x13, n.length]),
    n,
  ]);
}


// The browser build's enter reply: a plain ASCII room object. The client parks
// the response and reads it by name - flatID and roomType gate progress, the
// rest degrades with defaults. In this build the reply IS the room.
// The rebuilt module reads the same seventeen config fields under new names.
// Canonical name -> old wire name -> new wire name, from the build's own
// translation table; the client is blind to any name not in the right column.
const NEW_BUILD_NAMES = {
  Lbn: 'COm', MRz: 'Hi', NF: 'HXa', Ug: 'Es', BVG: 'Zra', RW8: 'OV', VU: 'NLp',
  O0: 'YBE', BK: 'S0o', I9n: 'La', S49: 'NgD', VQ1: 'GbD', Jw0: 'RC', Yw: 'HEO',
  Nb5: 'WQ', Ow: 'Y6p', KoY: 'GkD',
};

function renameForNewBuild(cfg) {
  const out = {};
  for (const [k, v] of Object.entries(cfg)) out[NEW_BUILD_NAMES[k] || k] = v;
  return out;
}

function buildWireConfig(versionStr) {
  const host = process.env.SANALIKA_PUBLIC_HOST || 'sanalika-sandbox-production.up.railway.app';
  const MOODS = [['Cheerful', 0], ['Peaceful', 1], ['Crazy', 2], ['Run Down', 3], ['Unhappy', 4], ['Nervous', 5], ['Broken Heart', 6], ['Pessimistic', 7], ['Pensive', 8], ['Energetic', 9], ['Romantical', 10], ['Sensitive', 11], ['Excited', 12], ['Curious', 13], ['Depressed', 14], ['Unstable', 15], ['Worried', 16], ['Thoughtful', 17], ['Mysterious', 18], ['Mixed', 19], ['Optimistic', 20], ['Confused', 21], ['Sucks', 22], ['Resents', 23], ['Desperate', 24], ['Regret', 25], ['Alone', 26], ['Questionable', 27], ['Lethargic', 28], ['Approachable', 29], ['Stressful', 30]];
  const ROLES = [['TRANSFER', 2], ['BARTER', 3], ['VIP', 4], ['VIP_GOLD', 5], ['WHISPER', 6], ['VIP_DIAMOND', 7], ['VIP_SILVER', 8], ['AGE_18PLUS', 9], ['AGE_13MINUS', 10], ['VERIFIED_EMAIL', 11], ['VERIFIED_PHONE', 12], ['HOLIDAY_VISA_TURKEY', 13], ['DIAMOND_CLUB', 14], ['HOLIDAY_VISA_ABUDABI', 15], ['CARD_SECURITY', 16], ['HOLIDAY_VISA_SPAIN', 17], ['CARD_JOURNALIST', 18], ['CARD_DIRECTOR', 19], ['MODERATOR', 20], ['CARD_PHOTOGRAPHER', 21], ['EDITOR_SECURITY', 22], ['CARD_PAINTER', 23], ['PARTY', 24], ['SPACE_COSTUME', 25], ['KEY', 26], ['CARD_ACTOR', 27], ['CARD_GUARD', 28], ['CARD_GUIDE', 29], ['PLATO', 30], ['FORUM', 31], ['CARD_SANALIKAX', 32], ['KIDO', 33], ['AIRPASS', 34], ['RUNWIN', 35], ['SNOWBALL', 36], ['HOLIDAY_VISA_JAPON', 37], ['HOLIDAY_VISA_TR_JPN', 38], ['VISITOR', 39], ['SECURITY', 40], ['SWIM', 41], ['SKATE', 42], ['CARD_MUSIC', 43], ['BONUS_X2', 44], ['SHORTCUT', 45], ['SHIP_LICENSE', 46], ['CARD_CAPITAN', 47], ['EVENT', 48], ['NPC', 49], ['STAGE', 50], ['NOT_VISITOR', 51], ['GAME_ISLAND', 52], ['CARD_CAFE', 53], ['OLDIES', 54], ['GREENSCREEN', 55]];
  const THEME_ORDER = ['snow', 'fest', 'christmas', 'halloween', 'blackfriday', 'valentine', 'snowLand', 'ramadan'];
  const cfg = {};
  // Wire names for the seventeen canonical config fields, exactly as the module
  // side recovered them. The client reads these short randomised names, not the
  // canonical ones.
  cfg.Lbn = [];                                   // baseClothes
  cfg.MRz = [];                                   // chatBaloons
  cfg.NF = 1;                                     // diamondExchangeRate
  cfg.Ug = 0;                                     // farmCleaningCost
  cfg.BVG = 0;                                    // farmMaxPlantedItemSize
  cfg.RW8 = [host];                                 // fileServer
  cfg.VU = 'data/ifile.2171';                     // itemFile
  cfg.O0 = 'locale/ar_AR.766';                    // langFile
  cfg.BK = 'ar';                                  // language
  cfg.I9n = ROLES.map((r) => ({ name: r[0], id: r[1] }));   // masterRoles
  cfg.S49 = MOODS.map((m) => ({ name: m[0], id: m[1] }));   // moods
  cfg.VQ1 = THEME_ORDER.slice();                  // order
  cfg.Jw0 = ['fest', 'christmas'];                // roomTheme
  cfg.Yw = 1;                                     // silentVisitorLimit (positive)
  cfg.Nb5 = String(versionStr);                   // version
  cfg.Ow = 'data/vf.489';                         // versionFile
  cfg.KoY = host;                                 // webServer
  if (NEW_BUILD) return renameForNewBuild(cfg);
  return cfg;
}

function sealAndSend(socket, ctrl, action, obj, label) {
  const plain = new Writer().root(obj);
  const counter = MSG_COUNTER++;
  const nonce = crypto.randomBytes(12);
  const d = chacha20(S2C_KEY, nonce, counter, plain);
  log('   ' + label + ': plaintext', plain.length, 'bytes | counter', counter,
    '| nonce', nonce.toString('hex'));
  sendObject(socket, ctrl, action, { c: 'cmd', p: { c: counter, d: d, n: nonce } }, label);
}

// The enter config we replay: the old build's capture, or - for the current
// build - the payload we decrypted from its own enter reply, already rewritten
// to carry our host in GkD and OV.
const FULL_ENTER_PATH = require('path').join(__dirname, 'data', 'enter-reply-full.bin');
const LIVE_PAYLOAD_PATH = require('path').join(__dirname,
  NEW_BUILD
    ? (fs.existsSync(FULL_ENTER_PATH) ? 'data/enter-reply-full.bin' : 'data/enter-reply-new.bin')
    : 'live-enter-payload.bin');
let LIVE_PAYLOAD = null;
let LIVE_PAYLOAD_TRIED = false;
function getLivePayload() {
  if (LIVE_PAYLOAD_TRIED) return LIVE_PAYLOAD;
  LIVE_PAYLOAD_TRIED = true;
  try {
    LIVE_PAYLOAD = new Reader(fs.readFileSync(LIVE_PAYLOAD_PATH)).root();
    log('   live enter payload loaded:', Object.keys(LIVE_PAYLOAD).length, 'fields');
  } catch (err) {
    LIVE_PAYLOAD = null;
    log('   live enter payload load failed:', err.message);
  }
  return LIVE_PAYLOAD;
}

function buildLiveConfig() {
  const host = process.env.SANALIKA_PUBLIC_HOST || 'sanalika-sandbox-production.up.railway.app';
  const live = getLivePayload() || {};
  const cfg = {};
  for (const k of Object.keys(live)) cfg[k] = live[k];
  // Point the two server fields at us; everything else stays exactly as the
  // real browser client receives it.
  if (NEW_BUILD) {
    cfg.OV = [host];    // fileServer
    cfg.GkD = host;     // webServer
  } else {
    cfg.RW8 = [host];
    cfg.KoY = host;
  }
  return cfg;
}

function sendConfigPair(socket, ctrl, action, versionStr, tag) {
  let e;
  if (getLivePayload()) {
    e = buildLiveConfig();
  } else {
    e = { rsn: new Text(MSG_NAME) };
    Object.assign(e, buildWireConfig(versionStr));
  }
  sealAndSend(socket, ctrl, action, e, tag + ' E (live payload, host patched)');
}

// The client seals every extension request with the c2s key, and the request's
// name lives inside that sealed payload - the outer body only carries "c" and
// "p". Decrypt it here so the dispatcher knows what is being asked for.
const C2S_KEY = Buffer.from(process.env.SANALIKA_C2S_KEY || NEW_BUILD_C2S, 'hex');
function requestName(body, state) {
  try {
    const p = body && body.p;
    if (!p || !Buffer.isBuffer(p.d) || !state || !state.sessionKey) return {};
    const counter = Number(p.c) || 0;
    const nonce = Buffer.alloc(12);
    state.sessionKey.copy(nonce, 0, 0, Math.min(8, state.sessionKey.length));
    nonce.writeUInt32LE(counter >>> 0, 8);
    const plain = chacha20(C2S_KEY, nonce, 1, p.d);
    // The current build seals client requests with bare ChaCha20 (no Poly1305
    // tag), so the whole plaintext parses. Older builds appended a 16-byte tag;
    // fall back to stripping it only if the full buffer will not parse.
    let obj;
    try {
      obj = new Reader(plain).root();
    } catch (e1) {
      obj = new Reader(plain.subarray(0, plain.length - 16)).root();
    }
    return { sn: obj.sn, rid: obj.rid, obj };
  } catch (err) { return { error: err.message }; }
}

let LAST_BURST = [];
let LAST_REQ_C = 0;

function sendRoomReply(socket, action, sn, rid, state, reqDLen) {
  // The current build expects the enter reply and the burst to arrive as one
  // continuous stream, so both are collected and written in a single call.
  let collected = null;
  const realWrite = socket.write.bind(socket);
  if (NEW_BUILD) {
    collected = [];
    socket.write = (buf) => { collected.push(buf); return true; };
  }
  const flush = () => {
    if (!collected) return;
    socket.write = realWrite;
    const parts = collected.slice();
    LAST_BURST = parts;
    // Seal-compatibility test: take one captured frame, unseal it with the
    // session key, reseal it with our own seal(), and put it back in its place.
    // If the client stops accepting the burst, our seal is the problem.
    if (process.env.SANALIKA_RESEAL_FRAME) {
      const idx = Number(process.env.SANALIKA_RESEAL_FRAME) - 1;
      try {
        const fr = parseFrames(parts[idx])[0];
        const b = decodeBody(fr);
        const env = (b && b.p) ? b.p : b;
        const plain = open(PACKET_KEY, env.n, env.d);
        const nn = crypto.randomBytes(12);
        const nd = seal(PACKET_KEY, nn, plain);
        const newBody = new Writer().root({ p: { c: env.c, d: nd, n: nn } });
        const payload = Buffer.concat([Buffer.from([fr.controller, 0x00, fr.action]), newBody]);
        const z = zlib.deflateSync(payload);
        const first = ((z.length >> 16) & 0xff) | 0x80;
        const nf = Buffer.concat([Buffer.from([first, (z.length >> 8) & 0xff, z.length & 0xff]), z]);
        log('   reseal test: frame', idx + 1, 'was', parts[idx].length, 'B, unsealed',
          env.d.length, 'B -> plain', plain.length, 'B, resealed', nf.length, 'B, c', env.c,
          'old nonce', Buffer.from(env.n).toString('hex'), 'new nonce', nn.toString('hex'));
        parts[idx] = nf;
      } catch (err) {
        log('   reseal test FAILED:', err.message);
      }
    }
    const all = Buffer.concat(parts);
    if (process.env.SANALIKA_SPLIT_WRITES === '0') {
      realWrite(all);
      log('   enter reply + burst written in one go:', all.length, 'bytes');
      return;
    }
    // One frame per write, with a small gap, so the relay turns each frame into
    // its own WebSocket message. Written together they arrive as one 32 KB blob,
    // and the client answers a 32 KB blob by asking for the room again.
    log('   burst:', parts.length, 'frames,', all.length, 'bytes total, one write each');
    let i = 0;
    const step = () => {
      if (i >= parts.length || socket.destroyed) return;
      realWrite(parts[i]);
      log('    wrote frame', i + 1, parts[i].length, 'bytes');
      i += 1;
      setTimeout(step, 15);
    };
    step();
  };
  const onlyBrowserFrames = process.env.SANALIKA_STREET_REPLAY === '1';
  if (onlyBrowserFrames && sn === 'FWv') {
    // FWv is what the client asks for when it believes the player already has
    // an avatar. Answer it with the room record we hold (burst frame 8) and
    // nothing else.
    const room = LAST_BURST[7];
    if (room) {
      socket.write(room);
      log('   FWv request -> room record (burst frame 8),', room.length, 'bytes, sock', socket.remotePort);
      flush();
      return;
    }
    log('   FWv request -> no room record held yet, falling through');
  }
  if (onlyBrowserFrames && sn === 'BBM' && process.env.SANALIKA_BBM_REPLY !== '0') {
    // BBM is the avatar-flow request and it carries a callback: the reply is
    // matched by rsn, so it must come back named "BBM". The dialog is built from
    // the controller's state and the message is only read when a button is
    // pressed, so this minimal answer is enough to make the dialog appear.
    const who = (state && state.user && state.user.loginName) || '179763347259';
    const base = Number(rid) || 0;
    const rids = process.env.SANALIKA_BBM_RID_SWEEP === '1' ? [0, 1, 2, 3] : [base];
    log('   BBM request -> named reply, request rid', rid, 'name', who,
      'sending rids', rids.join(','), 'sweep', rids.length > 1);
    rids.forEach((r, idx) => {
      setTimeout(() => {
        if (socket.destroyed) return;
        log('    BBM reply -> rid', r, '(sweep ' + (idx + 1) + '/' + rids.length + ')');
        if (process.env.SANALIKA_BBM_FRAME12 === '1') {
          const f12 = LAST_BURST[11];
          if (!f12) { log('   frame-12 experiment: no burst captured yet'); return; }
          socket.write(f12);
          log('   frame-12 experiment: wrote burst frame 12 verbatim,', f12.length, 'bytes, sock', socket.remotePort,
            'first16', f12.subarray(0, 16).toString('hex'));
          flush();
          return;
        }
        // Sealed, always: this client reads sealed payloads on this controller,
        // and the plain fallback is the one shape it has never acted on.
        const plain = new Writer().root({
          rsn: new Text('BBM'),
          rid: new Int(r),
          un: new Text(who),
          clothes: new Text('[]'),
          hasAvatar: false,
        });
        if (!PACKET_KEY) {
          log('   BBM reply: no packet key, cannot seal - not sending');
          return;
        }
        const reqC = LAST_REQ_C;
        // s2c is plain ChaCha20 with NO Poly1305 tag (see the seal spec): the
        // client XORs d with the keystream and parses it. Our seal() adds a
        // 16-byte tag, which would leave trailing garbage and throw inside the
        // client's unseal - silently. So seal the server direction with the
        // raw stream cipher, and use `c` as the block counter it is.
        const shapes = [
          { name: 'reply', delay: 0, ctrl: 1, act: action },
        ];
        shapes.forEach((sh) => {
          setTimeout(() => {
            if (socket.destroyed) return;
            const plainStep = new Writer().root({
              rsn: new Text('BBM'),
              rid: new Int(r),
              un: new Text(who),
              clothes: new Text(process.env.SANALIKA_BBM_CLOTHES || '[{"id":1}]'),
              hasAvatar: process.env.SANALIKA_BBM_HASAVATAR !== '0',
            });
            const n = crypto.randomBytes(12);
            const c = 121116;
            const d = chacha20(S2C_KEY, n, c, plainStep);
            log('   BBM shape', sh.name, 'plaintext:', plainStep.toString('hex'),
              '| rid type bytes 03 72 69 64 04 00 00 00 0' + r);
            sendObject(socket, sh.ctrl, sh.act, ENVELOPE_FLAT ? { c, d, n } : { p: { c, d, n } },
              'BBM reply ' + sh.name + ' rid ' + r);
            flush();
          }, sh.delay);
        });
    });
    });
    // Their server pushes the room record half a second after BBM arrives,
    // unsolicited - it is not an answer to anything. Copy that timeline.
    if (process.env.SANALIKA_ROOM_PUSH !== '0') {
      setTimeout(() => {
        if (socket.destroyed) return;
        const room = LAST_BURST[7];
        if (!room) { log('   room push: no frame held yet'); return; }
        socket.write(room);
        log('   room record PUSHED unsolicited,', room.length, 'bytes, sock', socket.remotePort,
          'first16', room.subarray(0, 16).toString('hex'));
      }, Number(process.env.SANALIKA_ROOM_PUSH_DELAY || 500));
    }
    return;
  }
  if (onlyBrowserFrames) {
    // Split by request, the way their server does it: the 86-byte request (42-byte
    // sealed body) is the enter request and gets the enter reply ONLY; the 88-byte
    // request (44-byte sealed body) is the room join and gets the captured frames
    // ONLY. One answer per request, nothing of ours in front of the capture.
    const isEnterOnly = reqDLen === 59;   // 86-byte frame; the retry variant carries 61
    log('   split mode: sealed body', reqDLen, 'bytes ->',
      isEnterOnly ? 'enter reply ONLY (no frames)' : 'captured frames ONLY (no enter reply)');
    if (!state.user.entered) state.user.entered = true;
    log('   client asked for the room:', JSON.stringify(sn || ''));
    if (isEnterOnly) {
      sendConfigPair(socket, 1, action, '766', 'live');
      flush();
      return;
    }
    if (process.env.SANALIKA_JOIN_SILENT === '1') {
      // Their client asks for the room only after the player is done with the
      // avatar editor, so a join this early means the flow has already gone
      // wrong. Leave it unanswered and see whether the editor opens on its own.
      log('   join left unanswered on purpose (SANALIKA_JOIN_SILENT=1): no frames, no late timers');
      flush();
      return;
    }
    sendBrowserReplay(socket, state);
    flush();
    // Their client joins about 164 s in, after its progress bar is full. Ours
    // asks ~10 s in because everything is local, so the frames land while it is
    // still loading. Re-publish the state later, frames 2-14 only, no Brv.
    if (!state.lateTimers) {
      state.lateTimers = true;
      [8000, 20000].forEach((ms) => setTimeout(() => {
        if (socket.destroyed) return;
        log('   late re-publish at +' + (ms / 1000) + 's (frames 2-14 only)');
        sendBrowserReplay(socket, state);
      }, ms));
    }
    return;
  }
  sendConfigPair(socket, 1, action, '766', 'live');
  try {
    const streetPlain = fs.readFileSync(require('path').join(__dirname, 'street-payload-real.bin'));
    const counter = MSG_COUNTER++;
    const nonce = crypto.randomBytes(12);
    const d = chacha20(S2C_KEY, nonce, counter, streetPlain);
    log('   street push: plaintext', streetPlain.length, 'bytes | counter', counter);
    sendObject(socket, 1, action, { c: 'cmd', p: { c: counter, d: d, n: nonce } }, 'street push (real payload)');
    // Third message: the room itself. Their server opens the room/avatar screen
    // with a burst after the guest request; this is our version of that burst.
    const roomObj = {
      rsn: new Text(MSG_NAME),
      rid: 0,
      flatID: 1,
      roomType: 1,
      isInteractiveRoom: false,
      roomKey: ROOM_KEY,
      roomID: ROOM_ID,
      roomTitle: '1. Cadde',
      ownerID: LOGIN_USER_ID,
      ownerName: (state && state.user && state.user.loginName) || '179763347259',
      width: ROOM_WIDTH,
      height: ROOM_HEIGHT,
      source: '',
      occupants: [{ clothes: '', gender: '0', position: { x: 415, y: 270 }, direction: 0 }],
    };
    const roomPlain = new Writer().root(roomObj);
    const roomCounter = MSG_COUNTER++;
    const roomNonce = crypto.randomBytes(12);
    const roomD = chacha20(S2C_KEY, roomNonce, roomCounter, roomPlain);
    log('   room push: plaintext', roomPlain.length, 'bytes | counter', roomCounter);
    sendObject(socket, 1, action, { c: 'cmd', p: { c: roomCounter, d: roomD, n: roomNonce } }, 'room push (ours)');
    // Fourth: for the current build, their own guest burst in their own order;
    // for the old build, the street frames we captured from it.
    if (NEW_BUILD) {
      // Their server answers the first request with the enter reply alone. The
      // client loads for a couple of minutes and then asks for the room itself;
      // that second request is what the street replay answers.
      // The street replay frames come from the FLASH client's capture
      // (frames-decoded.json: Host global-sfs.sanalika.com:8080, config fields
      // $NEW_LOGIN_NAME / csk / okeyEnabled / allRoomTheme, none of which exist
      // in our WASM build). Feeding them to our client makes it load to 9 of 9,
      // take the frames, and restart the loader at 0. Off by default until we
      // have the browser build's own room record; set SANALIKA_STREET_REPLAY=1
      // to turn it back on.
      if (!state.user.entered) state.user.entered = true;
      log('   client asked for the room:', JSON.stringify(sn || ''));
      if (process.env.SANALIKA_STREET_REPLAY === '1') {
        sendBrowserReplay(socket, state);
      } else if (process.env.SANALIKA_STREET_REPLAY === 'flash') {
        sendStreetReplay(socket, state);
      } else if (process.env.EANEW_BURST === 'onrequest') {
        log('   client asked for the room -> sending the NEW-BUILD burst (onrequest mode)');
        sendNewGuestBurst(socket, state);
      } else {
        log('   street replay OFF (SANALIKA_STREET_REPLAY unset): room request left unanswered on purpose');
      }
      flush();
    } else {
      sendStreetBurst(socket, action, state);
      flush();
    }
  } catch (err) {
    log('   street push failed:', err.message);
  }
}

function sendRealEnterReply(socket, action, connState, cOverride) {
  // Which controller the settings reply rides on. 1 = the extension reply the client asked for;
  // 0 = the system channel, the other shape a client can receive config on.
  const CTRL = process.env.SANALIKA_REPLY_CONTROLLER === '0' ? 0 : 1;
  // Muse's sequence: the settings may have to ride a different action than the request they answer.
  if (process.env.SANALIKA_SETTINGS_ACTION !== undefined && process.env.SANALIKA_SETTINGS_ACTION !== '') {
    action = Number(process.env.SANALIKA_SETTINGS_ACTION);
  }
  let payload = MIN_ENTER_REPLY || REAL_ENTER_REPLY;
  // Field bisect: SANALIKA_REAL_FIELDS="a,b,c" rebuilds the payload with only those keys, so one
  // run tells us whether a field is required (the wasm cast/pointer error is the oracle).
  // Canary: put unique, unmistakable values in the three data-file fields. If the client keeps
  // the settings at all, one of these must show up — in /reqs as a request, or in the heap scan.
  if (process.env.SANALIKA_CANARY && REAL_ENTER_REPLY) {
    try {
      const o = new Reader(REAL_ENTER_REPLY).root();
      const tag = String(process.env.SANALIKA_CANARY);
      // The captured payload is 50 bytes longer than the real one, and the hostname appears
      // twice: 3127 - 2*(42 - 17) = 3077. So the real host is 17 characters. Use a 17-char host
      // here so the payload length matches the capture byte for byte.
      if (process.env.SANALIKA_CANARY_HOST) {
        const h = String(process.env.SANALIKA_CANARY_HOST);
        if (typeof o.GkD === 'string') o.GkD = h;
        if (Array.isArray(o.OV) && typeof o.OV[0] === 'string') o.OV[0] = h;
      }
      if (typeof o.NLp === 'string') o.NLp = 'data/canary-' + tag + '-ifile.2171';
      if (typeof o.Y6p === 'string') o.Y6p = 'data/canary-' + tag + '-vf.489';
      if (typeof o.YBE === 'string') o.YBE = 'locale/canary-' + tag + '-ar_AR.766';
      payload = new Writer().root(o);
      log('   CANARY: data paths rewritten to canary-' + tag, '->', payload.length, 'bytes');
    } catch (err) { log('   canary failed:', err.message); }
  }
  if (process.env.SANALIKA_REAL_FIELDS && REAL_ENTER_REPLY) {
    try {
      const keep = process.env.SANALIKA_REAL_FIELDS.split(',').map((x) => x.trim()).filter(Boolean);
      const src = new Reader(REAL_ENTER_REPLY).root();
      const out = {};
      for (const k of keep) if (Object.prototype.hasOwnProperty.call(src, k)) out[k] = src[k];
      payload = new Writer().root(out);
      log('   field bisect: keeping', keep.join(','), '->', payload.length, 'bytes');
    } catch (err) { log('   field bisect failed:', err.message); }
  }
  if (!payload) {
    log('   real enter reply file missing:', REAL_ENTER_REPLY_PATH);
    return false;
  }
  if (!PACKET_KEY) {
    log('   real enter reply: no reply key (SANALIKA_PACKET_KEY unset)');
    return false;
  }
  if ((process.env.SANALIKA_ENTER_REPLY || '') === 'realflat') {
    // The payload object itself sits under "p", beside "c" - no d, no nonce.
    const body = flatEnvelopeBody(payload, 'cmd');
    log('   real enter reply FLAT: payload', payload.length, 'bytes directly under p, body',
      body.length, 'bytes, sha256', crypto.createHash('sha256').update(payload).digest('hex').slice(0, 16));
    sendRawDeflated(socket, CTRL, action, body, 'enter reply (real payload FLAT under p, deflated)');
    return true;
  }
  if ((process.env.SANALIKA_ENTER_REPLY || '') === 'garbage' || (process.env.SANALIKA_ENTER_REPLY || '') === 'garbageascii') {
    // Control test: the same frame shape as realplain, but d is deliberate garbage.
    // If the client still shows zero wasm errors, the reply never reaches its parser.
    const c = ENTER_COUNTER++;
    const d = (process.env.SANALIKA_ENTER_REPLY === 'garbageascii')
      ? Buffer.from('THIS-IS-NOT-A-VALID-PAYLOAD-'.repeat(12), 'utf8')
      : crypto.randomBytes(300);
    const body = { p: { c, d, n: Buffer.alloc(12) }, c: 'cmd' };
    log('   GARBAGE enter reply: p.c', c, '| d', d.length, 'bytes', d.subarray(0, 12).toString('hex'));
    if (process.env.SANALIKA_ENTER_REPLY_DEFLATE === '1') {
      sendDeflatedWhole(socket, CTRL, action, body, 'enter reply (GARBAGE d, deflated)');
    } else {
      sendObject(socket, CTRL, action, body, 'enter reply (GARBAGE d)');
    }
    return true;
  }
  if ((process.env.SANALIKA_ENTER_REPLY || '') === 'realplain') {
    // The client sends its own requests unsealed when it holds no session key,
    // so its frame layer passes plaintext through in both directions. Send the
    // real enter payload in "d" with a zero nonce and let it copy straight
    // through: no key, no counter, nothing for the client to fail to decrypt.
    // Their enter reply carries a session packet counter in p.c - 2150 in the
    // captured session, rising with every frame after it. Send the same shape
    // rather than a zero, which is the one field where our value differed in
    // kind rather than in content.
    const c = ENTER_COUNTER++;
    const body = { p: { c, d: payload, n: Buffer.alloc(12) }, c: 'cmd' };
    log('   real enter reply PLAIN: p.c', c, '| plaintext', payload.length,
      'bytes, sha256', crypto.createHash('sha256').update(payload).digest('hex').slice(0, 16));
    if (process.env.SANALIKA_ENTER_REPLY_DEFLATE === '1') {
      sendDeflatedWhole(socket, CTRL, action, body, 'enter reply (real payload, PLAIN d, deflated)');
    } else {
      sendObject(socket, CTRL, action, body, 'enter reply (real payload, PLAIN d)');
    }
    return true;
  }
  // Which counter the reply carries. The client's own request carries p.c (0 in the capture),
  // and a reply keyed to the request may have to echo it. SANALIKA_REPLY_C_MODE picks:
  //   request   -> the request's own c        request+1 -> one past it        fixed -> a counter
  const cMode = cOverride !== null && cOverride !== undefined ? 'override'
    : (process.env.SANALIKA_REPLY_C_MODE || 'fixed');
  const counter = cMode === 'override' ? cOverride
    : cMode === 'request' ? LAST_REQ_C
    : cMode === 'request+1' ? LAST_REQ_C + 1
    : MSG_COUNTER++;
  if (cMode === 'fixed') MSG_COUNTER = counter + 1;
  // The client builds the nonce for a sealed payload as sessionKey[0..7] + LE32(counter)
  // (class_219). With the session key delivered in the login envelope we can use exactly
  // that convention instead of a random nonce. SANALIKA_SEAL_NONCE=session turns it on.
  const sk = (connState && connState.sessionKey) || (typeof state !== 'undefined' && state && state.sessionKey) || null;
  // SANALIKA_S2C_KEY=session makes the session key itself the sealing key: the 8 bytes the
  // client received in the login envelope, repeated to 32. That is the only secret the two
  // sides share once the envelope is in play.
  if (process.env.SANALIKA_S2C_KEY === 'session' && sk) {
    const k = Buffer.alloc(32);
    for (let i = 0; i < 32; i += sk.length) sk.copy(k, i, 0, Math.min(sk.length, 32 - i));
    S2C_KEY = k;
  }
  const nonce = (process.env.SANALIKA_SEAL_NONCE === 'session' && sk)
    ? outgoingNonce(sk, counter)
    : crypto.randomBytes(12);
  const d = chacha20(S2C_KEY, nonce, counter, payload);
  log('   real enter reply: plaintext', payload.length, 'bytes, sha256',
    crypto.createHash('sha256').update(payload).digest('hex').slice(0, 16));
  log('   real enter reply: counter', counter, '| nonce', nonce.toString('hex'),
    '| ciphertext', d.length, 'bytes', d.subarray(0, 16).toString('hex') + '...');
  const body = { p: { c: counter, d, n: nonce }, c: 'cmd' };
  if (process.env.SANALIKA_ENTER_REPLY_DEFLATE === '1') {
    sendDeflatedWhole(socket, CTRL, action, body, 'enter reply (real payload, sealed, deflated)');
  } else {
    sendObject(socket, CTRL, action, body, 'enter reply (real payload, sealed)');
  }
  return true;
}

// The real server's own login reply, captured off the wire: the SFSObject body
// only, without the 3-byte length or the controller/action pair. Replaying it
// answers one question - can the client we serve open an envelope the real
// server sealed? SANALIKA_LOGIN_REPLAY=1 sends exactly these bytes.
const REPLAY_LOGIN_BODY = Buffer.from(
  '12000701701200030f244e45575f4c4f47494e5f4e414d4508000d31373937363232323832373034016e1200030163040003ec7c01640a00000012ae5f154db6c616d26751ddfc458a2f3c1809016e0a0000000c89213c63734fa2869becbf10027473046b258a0a02727303003c027a6e1305656779707402756e130d3137393736323232383237303402706903000002726c1100000269640400001ffb',
  'hex');
const LOGIN_REPLAY = process.env.SANALIKA_LOGIN_REPLAY === '1';

function codePoints(str) {
  return Array.from(str).map((ch) => 'U+' + ch.codePointAt(0).toString(16).toUpperCase().padStart(4, '0')).join(' ');
}

// The handshake reply the real server sends, from the capture. The client sits
// on "connecting to Sanalika" until it arrives and does not send its login
// before then, so this packet is mandatory.
function handshakeReply() {
  return {
    ct: 1024,                             // int
    ase: false,                           // bool
    ms: 150000,                           // int
    tk: crypto.randomBytes(16).toString('hex'),  // 32 hex chars
    aph: false,                           // bool
    ut: crypto.randomBytes(16).toString('hex'),  // 32 hex chars
  };
}

// --log FILE also appends every line to a file, so the client agent can hand
// back the exact frame log instead of a screenshot of a terminal.
const LOG_FILE = (() => {
  const i = process.argv.indexOf('--log');
  return i >= 0 && process.argv[i + 1] ? process.argv[i + 1] : null;
})();

function log(...parts) {
  const stamp = new Date().toISOString();
  const line = '[' + stamp + '] ' + parts.join(' ');
  console.log(line);
  if (LOG_FILE) {
    try { fs.appendFileSync(LOG_FILE, line + '\n'); } catch (err) { /* logging must not kill the server */ }
  }
}

function hex(buf, max = 256) {
  const s = buf.subarray(0, max).toString('hex').match(/../g);
  return (s ? s.join(' ') : '') + (buf.length > max ? ' …(' + buf.length + ' bytes)' : '');
}

const FRAMES = [];
function dumpFrames() {
  try { require('fs').writeFileSync('/data/frames.json', JSON.stringify(FRAMES.slice(-400))); } catch (e) {}
}
function send(socket, controller, action, body, label) {
  const frame = encodeFrame({ controller, action, body });
  label = (label || '') + ' [sock ' + socket.remotePort + ']';
  FRAMES.push({ t: Date.now(), dir: 'out', c: controller, a: action, hex: frame.toString('hex'), label: String(label).slice(0, 120) });
  if (FRAMES.length > 600) FRAMES.splice(0, FRAMES.length - 600);
  dumpFrames();
  socket.write(frame);
  log('→', label || ('controller ' + controller + ' action ' + action),
    frame.length + 'B', hex(frame));
}

// Readable log line for objects that carry typed wrappers and byte arrays.
function describe(value) {
  if (value === null || value === undefined) return String(value);
  if (Buffer.isBuffer(value)) return '<' + value.length + 'B ' + value.toString('hex') + '>';
  if (typeof value === 'object' && typeof value.constructor === 'function' &&
      ['Short', 'Byte', 'Int', 'Long', 'Float', 'Double'].includes(value.constructor.name)) {
    return value.constructor.name.toLowerCase() + '(' + value.value + ')';
  }
  if (Array.isArray(value)) return '[' + value.map(describe).join(', ') + ']';
  if (typeof value === 'object') {
    return '{' + Object.entries(value).map(([k, v]) => JSON.stringify(k) + ': ' + describe(v)).join(', ') + '}';
  }
  return JSON.stringify(value);
}

function sendObject(socket, controller, action, obj, label) {
  const body = new Writer().root(obj);
  log('   reply body:', describe(obj));
  send(socket, controller, action, body, label);
}

/** An encrypted reply: plaintext SFSObject -> {d,n,c} envelope, tagged. */
function sendEncrypted(socket, controller, action, obj, label) {
  const plain = new Writer().root(obj);
  if (REPLY_MODE === 'plain') {
    // Identity crypto: the client copies "d" straight through to the payload.
    const envelope = { c: 0, d: plain, n: Buffer.alloc(12) };
    log('   ' + label + ' plaintext (goes in "d" as-is):', plain.toString('hex'), '|', describe(obj));
    sendObject(socket, controller, action, ENVELOPE_FLAT ? envelope : { p: envelope }, label + ' (plain)');
    return true;
  }
  if (!PACKET_KEY) {
    log('   \u26a0', label + ': cannot answer yet - no packet key (SANALIKA_PACKET_KEY unset).');
    log('   ' + label + ' prepared plaintext:', plain.toString('hex'), '|', describe(obj));
    return false;
  }
  const nonce = crypto.randomBytes(12);
  const d = seal(PACKET_KEY, nonce, plain);
  const envelope = { c: MSG_COUNTER++, d, n: nonce };
  log('   ' + label + ' plaintext:', plain.toString('hex'));
  log('   ' + label + ' nonce:', nonce.toString('hex'), '| counter:', PACKET_COUNTER,
    '| sealed:', d.toString('hex'));
  sendObject(socket, controller, action, ENVELOPE_FLAT ? envelope : { p: envelope }, label);
  return true;
}

// Room list. The field names here are the ones the request side uses; the
// capture's own reply is what settles them, and the decompile agent has 125
// captured payloads to read them from. Nothing depends on them yet.
function roomListReply() {
  return {
    zn: ZONE,
    rl: streets.list().map((s) => ({
      id: s.id,
      n: s.name,
      w: s.width,
      h: s.height,
      max: 50,
      usr: [],
    })),
  };
}

// Join reply: the street, its size and the spawn the server chose. The walk
// grid travels with it once the capture shows how the client wants it.
function joinReply(street, spawn) {
  return {
    id: street.id,
    n: street.name,
    w: street.width,
    h: street.height,
    x: spawn.x,
    y: spawn.y,
    d: 1,
    cols: street.cols,
    rows: street.rows,
    grid: street.grid.join(''),
  };
}

function decodeBody(frame) {
  let body = frame.body;
  if (frame.deflated) {
    body = zlib.inflateSync(body);
    log('   body was zlib-deflated:', frame.body.length, '→', body.length, 'bytes');
  }
  if (body.length === 0) return {};
  return new Reader(body).root();
}

// Every live connection, so chat can fan a message out to the room and a
// whisper can find its target by user id.
const CONNS = new Set();

function roomOfState(state) {
  if (!state) return 13417;
  if (state.roomUid) return state.roomUid;
  if (state.user && state.user.streetId) return state.user.streetId;
  return 13417;
}

const chat = createChat({
  send: (sock, obj, label) => sealAndSend(sock, 1, 0, obj, label),
  log,
  roomOf: roomOfState,
  socketsInRoom: (room) => Array.from(CONNS)
    .filter((c) => !c.socket.destroyed && roomOfState(c.state) === room)
    .map((c) => c.socket),
  isBanned: (user) => Boolean(user && user.chatBanned),
  Text,
  Int,
});
chat.bindRegistry(() => {
  const byId = {};
  for (const c of CONNS) {
    if (c.state && c.state.user) byId[c.state.user.id] = c.socket;
  }
  return byId;
});

function handleConnection(socket) {
  const peer = socket.remoteAddress + ':' + socket.remotePort;
  log('client connected:', peer, '(connection #' + (connectionCount + 1) + ')');
  connectionCount += 1;
  let buffer = Buffer.alloc(0);
  let framesInConnection = 0;
  let lastFrameDesc = '(none)';
  const state = { user: null };
  const entry = { socket, state };
  CONNS.add(entry);

  socket.on('close', (code, reason) => {
    CONNS.delete(entry);
    log('client closed:', peer, 'code', code, 'reason', reason ? reason.toString() : '(none)',
      '| frames in this connection:', framesInConnection, '| last frame:', lastFrameDesc);
  });
  socket.on('error', (err) => {
    log('client socket error:', peer, err.message, '| frames in this connection:', framesInConnection);
  });
  socket.on('data', (chunk) => {
    buffer = Buffer.concat([buffer, chunk]);
    const { frames, rest } = parseFrames(buffer);
    buffer = rest;
    for (const frame of frames) {
      let body;
      try {
        body = decodeBody(frame);
      } catch (err) {
        log('✗ could not decode frame from', peer + ':', err.message);
        log('   raw:', hex(frame.body));
        continue;
      }
      framesInConnection += 1;
      lastFrameDesc = 'ctrl ' + frame.controller + ' action ' + frame.action + ' ' + frame.body.length + 'B';
      log('←', 'FRAME ' + framesInConnection + ' | sock ' + socket.remotePort + ' | controller ' + frame.controller + ' action ' + frame.action,
        frame.body.length + 'B', hex(frame.body));
      log('   decoded:', JSON.stringify(body));
      {
        let rn = null;
        try { rn = requestName(body, state); } catch (e) { rn = null; }
        FRAMES.push({
          t: Date.now(), dir: 'in', c: frame.controller, a: frame.action,
          hex: Buffer.concat([Buffer.from([frame.controller, 0, frame.action]), frame.body]).toString('hex').slice(0, 400),
          decoded: Object.keys(body || {}).length ? body : null,
          sn: rn && rn.sn ? rn.sn : null,
          rid: rn && rn.rid !== undefined ? rn.rid : null,
        });
        if (FRAMES.length > 600) FRAMES.splice(0, FRAMES.length - 600);
        dumpFrames();
      }
      if (body.p && typeof body.p === 'object' && body.p.d) {
        log('   request carries an encrypted payload: c =', body.p.c,
          '| n =', Buffer.isBuffer(body.p.n) ? body.p.n.toString('hex') : String(body.p.n),
          '| d =', Buffer.isBuffer(body.p.d) ? body.p.d.toString('hex') : String(body.p.d),
          '(' + (Buffer.isBuffer(body.p.d) ? body.p.d.length : 0) + ' bytes)');
        const d = body.p.d;
        if (Buffer.isBuffer(d) && state.sessionKey) {
          const counter = Number(body.p.c) || 0;
          const nonce = outgoingNonce(state.sessionKey, counter);
          log('   decrypt attempts with the class_216 key, nonce', nonce.toString('hex'),
            '(session key bytes 0-7 + LE32 counter', counter + ')');
          const tries = [
            ['aead (tag, data from block 1)', open(OUTGOING_KEY, nonce, d)],
            ['bare chacha20 from block 0', chacha20(OUTGOING_KEY, nonce, 0, d)],
            ['bare chacha20 from block 1', chacha20(OUTGOING_KEY, nonce, 1, d)],
            ['bare chacha20 from block c', chacha20(OUTGOING_KEY, nonce, counter, d)],
          ];
          for (const [label, plain] of tries) {
            if (!plain) { log('   ', label, '-> tag mismatch'); continue; }
            const hit = plain.length >= 6 && plain.subarray(0, 6).toString('hex') === '12000402736e';
            log('   ', label, '->', plain.subarray(0, 24).toString('hex'), hit ? '<-- SFS object with first key "sn"' : '');
            if (hit) {
              try { log('   decrypted object:', JSON.stringify(new Reader(plain).root())); }
              catch (err) { log('   could not parse the decrypted payload:', err.message); }
            }
          }
        }
      }
      try {
        dispatch(socket, state, frame, body);
      } catch (err) {
        log('✗ handler error for action ' + frame.action + ':', err.stack || err.message);
      }
    }
  });

  socket.on('error', (err) => log('socket error from', peer + ':', err.message));
  socket.on('close', () => log('client disconnected:', peer));
}

function pushRoomRecord(socket, state, frame) {
  // The room record follows immediately: their server pushes it right after
  // this stage. Outer envelope {c, d, u, n} with no "p"; payload {r, ul}.
  try {
    if (!state.roomUid) state.roomUid = 13417;
    const T = (x) => new Text(String(x));
    // Exact tags from the captured frame: ints 0x04, shorts 0x03, bytes 0x02,
    // names as short strings 0x13, values carry their own declared type.
    const rArr = [
      new Int(1360),
      'w1#street01',
      'OUTDOOR',
      false, false, false,
      new Short(19),
      new Short(800),
      [
    ['width', new Byte(4), new Int(800), true, false],
    ['roomKey', new Byte(8), T('street01'), true, false],
    ['height', new Byte(4), new Int(515), true, false],
      ],
      false,
    ];
    const props0 = [
      ['gender', new Byte(8), T('m'), false],
      ['mood', new Byte(4), new Int(17), false],
      ['roles', new Byte(8), T('ACA='), false],
      ['universeKey', new Byte(8), T('w1'), false],
      ['canTalk', new Byte(1), true, false],
      ['direction', new Byte(4), new Int(3), false],
      ['clothes', new Byte(8), T('["C_2","B_2","A_2","33_7"]'), false],
      ['avatarName', new Byte(8), T('Mazen'), false],
      ['position', new Byte(8), T('32,13'), false],
      ['visitor', new Byte(1), false, false],
      ['status', new Byte(8), T('i'), false],
    ];
    const ulArr = [[new Int(13312), '101082899', new Short(1), new Short(0), props0]];
    for (let i = 1; i < 19; i++) ulArr.push([new Int(13312 + i), '1010829' + (i < 10 ? '0' + i : String(i)), new Short(1), new Short(0), []]);
    const plain = new Writer().root({ r: rArr, ul: ulArr });
    const c = MSG_COUNTER++;
    const n = crypto.randomBytes(12);
    const d = chacha20(S2C_KEY, n, c, plain);
    const body = new Writer().root({ c: c, d: d, u: new Int(state.roomUid), n: n });
    const fr = encodeFrame({ controller: 1, action: frame.action, body: body });
    socket.write(fr);
    FRAMES.push({ t: Date.now(), dir: 'out', c: 1, a: frame.action, hex: fr.toString('hex').slice(0, 400), label: 'room record PUSH' });
    dumpFrames();
    log('   room record PUSHED after Nv:', fr.length, 'bytes | c', c, '| u', state.roomUid);
  } catch (e) { log('   room push failed:', e.message); }
}

function dispatch(socket, state, frame, body) {
  // Extension call: controller 1, action 0. The command name is in `c`.
  if (frame.controller === 1) {
    // The outer "c" is the envelope name ("d") in this build; the REQUEST name
    // lives inside the sealed payload. Route on that, never on the envelope.
    const sealed = requestName(body, state);
    const sealedName = sealed && sealed.sn ? sealed.sn : null;
    const command = sealedName || body.c || body.cmd || '';
    if (sealedName === 'N') {
      // Their capture has the room record BEFORE the HzW frame (record at 121109,
      // HzW at 121113), so push first and then answer.
      try { pushRoomRecord(socket, state, frame); } catch (e) { log('   room push failed:', e.message); }
      // "N" is this build's rename of the old HzW. Values come from the capture
      // we hold (data/hzw-capture.json); only the names change.
      let cap = {};
      try { cap = JSON.parse(fs.readFileSync(require('path').join(__dirname, 'data', 'hzw-capture.json'), 'utf8')); }
      catch (e) { log('   !! hzw-capture.json missing:', e.message); }
      const replyN = {
        rsn: new Text('N'),
        rid: new Int(1),
        I9Q: new Int(Math.floor(Date.now() / 1000)),
        CAZ: new Text(String(cap.ElI || '1797642820621')),
        ARE: new Text(String(cap.FK || '1797642820621')),
        MN: new Text('https://' + WEB_HOST + '/egypt'),
        SHM: cap.CCG || [],
        UU4: cap.Qe || {},
        Wl: cap.Pgi || [],
        ZS: cap.NO3 || [],
        MKM: cap.CgZ || [],
        Ie: new Text(cap.WQt || ''),
        A7Y: true,
        AP: new Int(cap.Zr || 0),
        Tcr: new Int(0),
        JLN: cap.H || {},
        Ed: cap.Cte || [],
        ZOS: cap.YSN || { XIB: [] },
      };
      sealAndSend(socket, 1, frame.action, replyN, 'reply N (HzW, this build)');
      log('   N reply sent: 17 fields, no errorCode');
      // Then the rest of their burst, in their order: each captured payload
      // resealed with this build's key inside a push envelope {c, d, u, n}.
      try {
        if (!state.roomUid) state.roomUid = 13417;
        const list = JSON.parse(fs.readFileSync(require('path').join(__dirname, 'data', 'burst-payloads.json'), 'utf8'));
        let delay = 0;
        list.forEach((item, idx) => {
          if (idx === 0) return; // frame 313 is the enter-stage frame, already sent
          delay += 15;
          setTimeout(() => {
            if (socket.destroyed) return;
            try {
              const plain = Buffer.from(item.pt, 'hex');
              const c = MSG_COUNTER++;
              const n = crypto.randomBytes(12);
              const d = chacha20(S2C_KEY, n, c, plain);
              // Named frames (rsn present) must go in the NAMED envelope; the
              // unnamed {u, vl} ones go in the push envelope.
              let named = false;
              try { const o = new Reader(plain).root(); named = Boolean(o && o.rsn); } catch (e) {}
              const body = named
                ? new Writer().root({ c: 'cmd', p: { c: c, d: d, n: n } })
                : new Writer().root({ c: c, d: d, u: new Int(state.roomUid), n: n });
              const fr = encodeFrame({ controller: 1, action: frame.action, body: body });
              socket.write(fr);
              FRAMES.push({ t: Date.now(), dir: 'out', c: 1, a: frame.action, hex: fr.toString('hex').slice(0, 300), label: (named ? 'burst NAMED f' : 'burst push f') + item.frame });
              dumpFrames();
              log('   burst ' + (named ? 'NAMED' : 'push') + ' f' + item.frame, fr.length + 'B');
            } catch (e) { log('   burst push f' + item.frame + ' failed:', e.message); }
          }, delay);
        });
      } catch (e) { log('   burst replay failed:', e.message); }
      return;
    }
    if (sealedName === 'Nv') {
      sealAndSend(socket, 1, frame.action, { rsn: new Text('Nv'), rid: new Int(2) }, 'reply Nv (empty payload)');
      log('   Nv reply sent: empty object, rid 2');
      return;
    }
    if (sealedName === 'SE0') {
      sealAndSend(socket, 1, frame.action, { rsn: new Text('SE0'), rid: new Int(1) }, 'reply SE0 (success, no errorCode)');
      log('   SE0 reply sent: success, no errorCode field');
      return;
    }
    // Chat, whisper and bubble colour. Matched on the request name when the
    // build's name is known, on the payload shape when it is not, so a wrong
    // name degrades to "still handled" instead of "silently dropped".
    if (chat.route(socket, state, frame, sealed)) return;
    if (sealedName && sealedName !== 'Ea') {
      {
        log('   >>> UNKNOWN REQUEST ' + JSON.stringify(sealedName) + ' (rid ' + sealed.rid + ') - no reply sent.');
        log('       params:', JSON.stringify(sealed.obj && sealed.obj.data ? sealed.obj.data : null));
      }
      return;
    }
    // "d" is the command the live client actually sends after login (the enter
    // request); ENTER_COMMAND is the name an earlier capture carried. Both are
    // treated as the enter request.
    const isEnter = sealedName === 'Ea' || (!sealedName && (command === 'd' || command === ENTER_COMMAND)) ||
      (typeof command === 'string' && Array.from(command).length === 3 && command.codePointAt(0) === 0x00a7) ||
      command === '';
    log('   extension call:', JSON.stringify(command),
      typeof command === 'string' && command ? '(' + codePoints(command) + ')' : '',
      isEnter ? '-> treated as the enter request' : '-> unknown command');
    log('   extension params:', JSON.stringify(body.p || body.params || body));
    if (isEnter) {
      // The reply has to be encrypted (class_566.method_2700 has no guard), so
      // it goes out through sendEncrypted the moment a key is configured. Until
      // then the empty object below keeps the client's callback resolved and the
      // prepared plaintext is logged for comparison with the capture.
      if (command === STREET_COMMAND) {
        log('   STREET REQUEST: sn matches the capture (c2a7e6b3abc2a7)');
        sendStreetBurst(socket, frame.action);
        return;
      }
      if (body && body.p && typeof body.p.c === 'number') LAST_REQ_C = body.p.c;
      if (ENTER_REPLY_MODE === 'eanew') {
        // This build's enter reply, built field by field to the decompiled spec.
        // One reply, nothing behind it: no burst, no room record.
        const cfg = {
          rsn: new Text('Ea'),
          rid: new Int(0),
          BtL: WEB_HOST,
          ZR9: [1],
          QgX: 'data/ifile.2171',
          Lb: 'data/vf.489',
          Guy: 'locale/ar_AR.766',
          MPI: 'ar',
          Op: [3],
          Chz: [54],
          Kl: [31],
          HDS: [9],
          ErN: { Knm: 14400 },
          B4H: 10,
          FqU: 12,
          AE: null,
          MRz: chat.balloonList(),   // chatBaloons: the bubble list the UI shows
        };
        const VARIANT = process.env.EANEW_VARIANT || 'full';
        let outCfg = cfg;
        if (VARIANT === 'norsn') { outCfg = Object.assign({}, cfg); delete outCfg.rsn; }
        else if (VARIANT === 'rsnd') { outCfg = Object.assign({}, cfg, { rsn: new Text('d') }); }
        else if (VARIANT === 'rsnQ') { outCfg = Object.assign({}, cfg, { rsn: new Text('Q') }); }
        else if (VARIANT === 'rsnE') { outCfg = Object.assign({}, cfg, { rsn: new Text('E') }); }
        else if (VARIANT === 'empty') { outCfg = {}; }
        else if (VARIANT === 'newnames') {
          outCfg = Object.assign({}, cfg, {
            NLp: 'data/ifile.2171', Y6p: 'data/vf.489', YBE: 'locale/ar_AR.766',
            S0o: 'ar', GkD: process.env.SANALIKA_PUBLIC_HOST || '', OV: [process.env.SANALIKA_PUBLIC_HOST || ''],
            rid: new Int(1360),
          });
          delete outCfg.QgX; delete outCfg.Lb; delete outCfg.Guy; delete outCfg.MPI; delete outCfg.BtL;
        }
        else if (VARIANT === 'ridonly') { outCfg = { rsn: new Text('Ea'), rid: new Int(0) }; }
        log('   eanew variant:', VARIANT);
        if (VARIANT === 'sweep') {
          const names = ['Ea','E','Q','d','N','Nv','SE0','I','Ib','I8','HnN','KCk','Y','CBz','ODO','HzW','Ean'];
          names.forEach((nm, i) => {
            setTimeout(() => {
              if (socket.destroyed) return;
              const c = Object.assign({}, outCfg, { rsn: new Text(nm) });
              log('   sweep: sending settings with rsn', nm);
              sealAndSend(socket, 1, frame.action, c, 'sweep rsn ' + nm);
            }, 300 * i);
          });
        } else if (VARIANT === 'rawenv') {
          const plain = new Writer().root(outCfg);
          const counter = MSG_COUNTER++;
          const nonce = crypto.randomBytes(12);
          const d = chacha20(S2C_KEY, nonce, counter, plain);
          log('   enter reply RAW envelope: plaintext', plain.length, 'bytes, counter', counter);
          sendObject(socket, 1, frame.action, { c: counter, d, u: -1, n: nonce }, 'enter reply (RAW envelope)');
        } else if (VARIANT === 'flat') {
          sendObject(socket, 1, frame.action, { p: outCfg, c: 'cmd' }, 'enter reply (Ea, FLAT unsealed)');
        } else {
          sealAndSend(socket, 1, frame.action, outCfg, 'enter reply (Ea, this build, ' + VARIANT + ')');
        }
        if (process.env.EANEW_BURST === 'new') {
          setTimeout(() => {
            if (socket.destroyed) return;
            log('   eanew: pushing the NEW-BUILD guest burst after the enter reply');
            sendNewGuestBurst(socket, state);
          }, Number(process.env.EANEW_BURST_DELAY || 900));
        }
        // Their server does not wait to be asked for the room: it pushes the
        // room record about half a second after the enter exchange, and the
        // client's loader needs that record to leave its loading screen.
        if (process.env.SANALIKA_EANEW_ROOM_PUSH !== '0' && process.env.EANEW_BURST !== 'new') {
          setTimeout(() => {
            if (socket.destroyed) return;
            log('   Ea room record + burst PUSHED after the enter reply, sock', socket.remotePort);
            const req = requestName(body, state);
            sendRoomReply(socket, frame.action, req.sn || body.sn || command,
              req.rid !== undefined ? req.rid : body.rid, state,
              Buffer.isBuffer(body.p && body.p.d) ? body.p.d.length : 0);
          }, Number(process.env.SANALIKA_EANEW_ROOM_DELAY || 800));
        }
        log('   Ea reply sent, room record push scheduled');
        return;
      }
      if (ENTER_REPLY_MODE === 'verbatim') {
        // The capture's own inflated payload, controller/action and all: real
        // counter, real nonce, real ciphertext. Nothing of ours in it.
        const f = path.join(__dirname, 'data', 'enter-reply-frame.bin');
        if (fs.existsSync(f)) {
          const infl = fs.readFileSync(f);
          const z = zlib.deflateSync(infl);
          const first = ((z.length >> 16) & 0xff) | 0x80;
          const frameBytes = Buffer.concat([Buffer.from([first, (z.length >> 8) & 0xff, z.length & 0xff]), z]);
          socket.write(frameBytes);
          log('-> enter reply (verbatim capture, deflated)', frameBytes.length + 'B', hex(frameBytes, 32));
        } else {
          log('   verbatim enter reply file missing:', f);
        }
      } else if (ENTER_REPLY_MODE === 'real' || ENTER_REPLY_MODE === 'realplain' || ENTER_REPLY_MODE === 'realflat' || ENTER_REPLY_MODE === 'garbage' || ENTER_REPLY_MODE === 'garbageascii') {
        if (process.env.SANALIKA_ACK_FIRST === '1') {
          // An empty ack on the request's own action and counter, then the settings on the next
          // counter (and, when SANALIKA_SETTINGS_ACTION is set, on a different action).
          try {
            sendObject(socket, 1, frame.action, { c: LAST_REQ_C }, 'empty ack before the settings');
            log('   ACK sent on action', frame.action, 'with c', LAST_REQ_C);
          } catch (err) { log('   ack failed:', err.message); }
          setTimeout(() => {
            if (socket.destroyed) return;
            sendRealEnterReply(socket, frame.action, state, LAST_REQ_C + 1);
          }, Number(process.env.SANALIKA_ACK_GAP || 400));
          return;
        }
        const replyDelay = Number(process.env.SANALIKA_REAL_REPLY_DELAY || 0);
        if (replyDelay > 0) {
          // The real server does not answer the enter call instantly; a delay also rules out a
          // race where the client is not ready to handle the settings yet.
          log('   real enter reply: delayed by', replyDelay, 'ms');
          setTimeout(() => { if (!socket.destroyed) sendRealEnterReply(socket, frame.action, state); }, replyDelay);
        } else {
          sendRealEnterReply(socket, frame.action, state);
        }
        if (process.env.SANALIKA_REAL_REPEAT === '1') {
          setTimeout(() => {
            if (socket.destroyed) return;
            log('   real enter reply: sending the settings a SECOND time, next counter');
            sendRealEnterReply(socket, frame.action, state, LAST_REQ_C + 1);
          }, Number(process.env.SANALIKA_REAL_REPEAT_DELAY || 2500));
        }
        if (process.env.SANALIKA_ROOMLIST_AFTER === '1') {
          // Muse's sequence: settings -> room list (controller 0 action 12) -> join.
          // The client may only fetch its data files once it has a room list to show.
          setTimeout(() => {
            if (socket.destroyed) return;
            log('   real enter reply: pushing the ROOM LIST after the settings');
            try {
              const payload = roomListReply();
              if (!sendEncrypted(socket, 0, ACTION.ROOM_LIST, payload, 'room list after settings')) {
                sendObject(socket, 0, ACTION.ROOM_LIST, payload, 'room list after settings (plain)');
              }
            } catch (err) { log('   room list push failed:', err.message); }
          }, Number(process.env.SANALIKA_REAL_ROOMLIST_DELAY || 600));
        }
        if (process.env.SANALIKA_REAL_BURST === '1') {
          // After the settings reply the real server's client fetches its data files and then
          // re-sends the enter request; ours does not, so push the captured room/world frames
          // ourselves and see whether that is what the loading caption is waiting for.
          const delay = Number(process.env.SANALIKA_REAL_BURST_DELAY || 1500);
          setTimeout(() => {
            if (socket.destroyed) return;
            log('   real enter reply: pushing the NEW-BUILD room burst after', delay, 'ms');
            sendNewGuestBurst(socket, state);
            if (process.env.SANALIKA_REAL_ROOM_PUSH === '1') {
              setTimeout(() => {
                if (socket.destroyed) return;
                log('   real enter reply: pushing the room/join record too');
                try {
                  sendRoomReply(socket, 1, 'd', 1360, state, 0);
                } catch (err) { log('   room push failed:', err.message); }
              }, Number(process.env.SANALIKA_REAL_ROOM_DELAY || 1200));
            }
          }, delay);
        }
      } else if (ENTER_REPLY_MODE === 'room') {
        const req = requestName(body, state);
        LAST_REQ_C = (body && body.p && typeof body.p.c === 'number') ? body.p.c : 0;
        if (req.sn) log('   request name:', JSON.stringify(req.sn), '| rid', req.rid, '| c', LAST_REQ_C);
        sendRoomReply(socket, frame.action, req.sn || body.sn || command, req.rid !== undefined ? req.rid : body.rid, state,
          Buffer.isBuffer(body.p && body.p.d) ? body.p.d.length : 0);
      } else if (ENTER_REPLY_MODE === 'none') {
        log('   enter reply suppressed (SANALIKA_ENTER_REPLY=none) - logging only, sn:', command,
          '| rid:', body.rid);
      } else if (ENTER_REPLY_MODE === 'patched') {
        sendObject(socket, 1, frame.action, enterReplyPatchedBody(),
          'enter reply (patched client: cmd + p{d plain})');
      } else if (!sendEncrypted(socket, 1, frame.action, enterReply(), 'enter reply')) {
        sendObject(socket, 1, frame.action, {}, 'extension reply (empty placeholder: no key for the encrypted path)');
      }
    } else {
      // Unknown command: answer with an empty object so the client's callback
      // resolves instead of hanging, and log the body above for the next step.
      sendObject(socket, 1, frame.action, {}, 'extension reply (empty)');
    }
    return;
  }

  switch (frame.action) {
    case ACTION.HANDSHAKE: {
      // The client identifies itself here: cl = "Flash", api = "3.1.0".
      log('   handshake:', body.cl || '(no cl)', 'api', body.api || '(no api)');
      sendObject(socket, 0, ACTION.HANDSHAKE, handshakeReply(), 'handshake reply');
      // Their client never resumes: every connection is a fresh handshake, a
      // login with an empty user and password, and a new guest id. A token in
      // "rt" is ignored so we answer the same way they do.
      if (typeof body.rt === 'string' && body.rt) {
        log('   resume token present but ignored (their client always starts fresh):', body.rt);
      }
      break;
    }

    case ACTION.LOGIN: {
      if (process.env.SANALIKA_LOGIN_REFUSE === '1') {
        log('   LOGIN REFUSED (test mode): sending an error reply instead of logging in');
        sendObject(socket, 0, ACTION.LOGIN, { errorCode: 1, errorMessage: 'invalid' }, 'login refused (test)');
        break;
      }
      if (typeof body.zn === 'string' && body.zn) ZONE = body.zn;
      const user = body.un || body.n || body.user || 'guest';
      state.user = {
        id: nextUserId++,
        name: user,
        zone: ZONE,
        roles: [],                       // filled from the account's roles on a real login
        chatBalloon: DEFAULT_BALLOON,    // the user variable the client reads; it never writes it
        recent: [],                      // flood window
        mutedUntil: 0,
        chatBanned: false,
      };
      log('   login for user:', JSON.stringify(user), '(password field present:',
        Boolean(body.pw || body.p), ')');
      // The client sends csk (a 32-character string) and agent (a byte array).
      // Both are logged plainly so we can see whether csk is random or fixed
      // across connections.
      if (body.csk !== undefined) {
        const csk = String(body.csk);
        const seen = cskSeen;
        const isNew = !seen.has(csk);
        if (isNew) seen.set(csk, seen.size + 1);
        log('   csk:', csk, '(', isNew ? 'new, ' : '', 'distinct values so far:', seen.size + ')');
      }
      if (body.agent !== undefined) {
        log('   agent:', Buffer.isBuffer(body.agent) ? body.agent.toString('hex') : JSON.stringify(body.agent),
          Buffer.isBuffer(body.agent) ? '(' + body.agent.length + ' bytes)' : '');
      }
      // Mirrors the capture's login reply field for field:
      //   {id, un, pi, rs, rl, zn, p:{ts}}
      // No "data" wrapper. pi 0 and rs 60 are the capture's values for an
      // ordinary user. ts is the capture's own unit, seconds: the capture had
      // 1797608520, which is a 2026 date in seconds, not milliseconds.
      if (LOGIN_REPLAY) {
        log('   login replay: sending the real server\'s captured reply verbatim,',
          REPLAY_LOGIN_BODY.length, 'bytes of body');
        send(socket, 0, ACTION.LOGIN, REPLAY_LOGIN_BODY, 'login reply (replayed from the capture)');
        break;
      }
      const sessionKey = FIXED_SESSION_KEY || crypto.randomBytes(SESSION_KEY_BYTES);
      state.sessionKey = sessionKey;
      const cand = nextCandidate();
      state.candidate = cand;
      // The new build seals this sub-block with the same server-to-client key as
      // every other message; the old build used the class_219 login key.
      const envKey = NEW_BUILD && PACKET_KEY ? PACKET_KEY : cand.key;
      const env = sessionEnvelope(envKey, cand.counter, sessionKey);
      MSG_COUNTER = cand.counter + 1; // every later message continues from here
      log('   envelope with candidate ' + cand.index + ' of ' + cand.total +
        ': key index ' + cand.keyIndex + ' (' + cand.key.toString('hex').slice(0, 8) + '…), ' +
        cand.variant);
      log('   session key (' + sessionKey.length + ' bytes, goes inside the envelope):', sessionKey.toString('hex'));
      log('   envelope counter:', env.counter, '| nonce:', env.nonce.toString('hex'),
        '| aead:', LOGIN_AEAD);
      log('   envelope plain:', env.plain.toString('hex'), '(', env.plain.length, 'bytes )');
      log('   envelope cipher:', env.d.toString('hex'), '(', env.d.length, 'bytes, tag on the end )');
      // class_129.method_735 reads "ts" and exactly one "n" object out of p, then
      // opens p.n.d with the class_219 key using p.n.n as the nonce and p.n.c as
      // the counter. Any second "n" overwrites the first in the client's
      // StringMap and makes getByteArray("d") throw inside a swallowing
      // try/catch, so the envelope goes in once, under a single "n".
      // Mirrors the real server's login reply field for field: order p, rs, zn,
      // un, pi, rl, id; p carries $NEW_LOGIN_NAME first, then the envelope under
      // "n", then ts; un is a type-08 string like theirs.
      // The client accepts the reply only when $NEW_LOGIN_NAME is the name it
      // already believes it has. The known-good capture from the real server
      // carries "guest" here; a generated numeric name made the client stop
      // right after the login reply (no enter request). Default to "guest",
      // overridable with SANALIKA_LOGIN_NAME.
      const loginName = process.env.SANALIKA_LOGIN_NAME
        || (state.user.name && state.user.name !== 'guest' ? state.user.name : 'guest');
      state.user.loginName = loginName;
      const reply = {
        p: { ts: Math.floor(Date.now() / 1000) },
        rs: new Short(60),
        zn: ZONE,
        un: loginName,
        pi: new Short(0),
        rl: [],
        id: 8187,
      };
      if (ENVELOPE_ENABLED) {
        reply.p = {
          '$NEW_LOGIN_NAME': new Text(loginName),
          n: env.payload,
          ts: Math.floor(Date.now() / 1000),
        };
        log('   login envelope: ON - p is $NEW_LOGIN_NAME, n, ts; envelope c =', env.counter,
          '| s =', sessionKey.length, 'bytes');
      } else {
        log('   login envelope: OFF - p carries ts only, so the client reaches the enter request',
          '(set SANALIKA_LOGIN_ENVELOPE=1 to send p.n)');
      }
      sendObject(socket, 0, ACTION.LOGIN, reply, 'login reply');
      // Experiment: the client can only open sealed payloads if it received the
      // session key inside the login envelope. Push the room record + street
      // burst a moment after the login reply, without waiting for the enter
      // request, so the frames land while the client still has its key.
      if (process.env.SANALIKA_LOGIN_PUSH !== '0') {
        setTimeout(() => {
          if (socket.destroyed) return;
          if (process.env.SANALIKA_LOGIN_PUSH_MODE === 'settings') {
            // Push the SETTINGS themselves right after the login reply, before the client asks
            // for anything: the client may expect its config on arrival, not as an answer.
            log('   login push: SETTINGS after the login reply (c 0)');
            sendRealEnterReply(socket, 1, state, Number(process.env.SANALIKA_LOGIN_PUSH_C || 0));
            return;
          }
          log('   login push: room record + burst after login reply');
          const req = requestName(body, state);
          sendRoomReply(socket, 1, req.sn || body.sn || 'Ea',
            req.rid !== undefined ? req.rid : body.rid, state,
            Buffer.isBuffer(body.p && body.p.d) ? body.p.d.length : 0);
        }, Number(process.env.SANALIKA_LOGIN_PUSH_DELAY || 1500));
      }
      break;
    }

    case ACTION.LOGOUT: {
      log('   logout:', JSON.stringify(body.zn || ''));
      sendObject(socket, 0, ACTION.LOGOUT, { zn: ZONE }, 'logout ack');
      break;
    }

    case ACTION.JOIN_ROOM: {
      // Sequence from the decompiled client: enter reply -> room list
      // (controller 0 action 12) -> join (controller 0 action 4), and the street
      // itself travels inside the join reply's encrypted payload.
      log('   JOIN request (controller 0 action 4), whole body:', JSON.stringify(body));
      // The client names the street in one of these fields; nothing documents
      // which, so try them in turn and log the raw body either way.
      const wanted = body.rn || body.r || body.room || body.street || body.name || body.n;
      const street = streets.find(wanted) || streets.find(String(wanted || '').replace(/\.swf$/, ''));
      if (!street) {
        log('   join request for an unknown street:', JSON.stringify(wanted), '- known:', streets.list().map((s) => s.id).join(', '));
        sendObject(socket, 0, ACTION.JOIN_ROOM, { zn: ZONE, ok: false, err: 'no such street' }, 'join refused');
        break;
      }
      const spawn = street.spawn();
      state.user.street = street.id;
      state.user.pos = spawn;
      log('   join:', street.id, '(' + street.name + ')', 'spawn', JSON.stringify(spawn),
        'bots', street.bots.length, 'boxes', street.boxes.length);
      const payload = joinReply(street, spawn);
      // Encrypted once the key is settled; the plain ack stays as the fallback
      // so the frame log keeps a shape to compare against the capture.
      if (!sendEncrypted(socket, 0, ACTION.JOIN_ROOM, payload, 'join reply')) {
        sendObject(socket, 0, ACTION.JOIN_ROOM, {
          zn: ZONE,
          ok: true,
          rid: street.id,
          rn: street.name,
          w: street.width,
          h: street.height,
          x: spawn.x,
          y: spawn.y,
        }, 'join ack (plain, not decryptable by the client)');
      }
      break;
    }

    case ACTION.ROOM_LIST: {
      log('   ROOM LIST request (controller 0 action 12), whole body:', JSON.stringify(body));
      const payload = roomListReply();
      if (!sendEncrypted(socket, 0, ACTION.ROOM_LIST, payload, 'room list reply')) {
        sendObject(socket, 0, ACTION.ROOM_LIST, payload, 'room list (plain, not decryptable by the client)');
      }
      break;
    }

    case ACTION.KEEPALIVE: {
      KEEPALIVE_COUNT++;
      if (KEEPALIVE_COUNT % 30 === 0) log('   keepalive x' + KEEPALIVE_COUNT + ' (echo ' + (process.env.SANALIKA_KEEPALIVE_REPLY === '1' ? 'ON' : 'OFF') + ')');
      // Their server answers every keepalive with the identical nine-byte frame:
      // 00 00 06 | 00 | 00 | 1d | 12 00 00. Counts in their sessions are 1:1.
      if (process.env.SANALIKA_KEEPALIVE_REPLY === '1') {
        const KA_MODE = process.env.SANALIKA_KEEPALIVE_MODE || 'echo';
        const reply = KA_MODE === 'empty'
          ? encodeFrame({ controller: 0, action: ACTION.KEEPALIVE, body: Buffer.alloc(0) })
          : KA_MODE === 'zero'
            ? Buffer.from('00 00 03 00 00 1d', 'hex')
            : encodeFrame({ controller: 0, action: ACTION.KEEPALIVE, body: frame.body });
        if (KEEPALIVE_COUNT <= 3 || KEEPALIVE_COUNT % 30 === 0) {
          log('    keepalive echo', reply.length + 'B', reply.toString('hex').replace(/(..)/g, '$1 ').trim(),
            '| client sent', frame.body.toString('hex').replace(/(..)/g, '$1 ').trim());
        }
        socket.write(reply);
      }
      break;
    }

    default: {
      log('   unhandled action', frame.action, '- body logged above, no reply');
    }
  }
}

const server = net.createServer(handleConnection);

server.listen(PORT, HOST, () => {
  log('Sanalika Node server listening on', HOST + ':' + PORT);
  log('zone:', ZONE, '| plain mode (no packet encryption)');
  log('login keys (' + LOGIN_KEYS.length + '):');
  LOGIN_KEYS.forEach((k, i) => log('  [' + i + ']', k.toString('hex')));
  log('candidate rotation (one per connection):');
  CANDIDATES.forEach((c, i) => log('  [' + i + '] key ' + c.keyIndex + ', ' + c.variant));
  log('candidates:', CANDIDATES.length, '| session key:', FIXED_SESSION_KEY ? FIXED_SESSION_KEY.toString('hex') : 'random per connection',
    '| nonce:', FIXED_NONCE ? FIXED_NONCE.toString('hex') : 'random per connection');
  log('streets:', streets.list().map((s) => s.id + ' (' + s.name + ')').join(', ') || '(none loaded)');
  streets.list().forEach((s) => {
    const st = streets.get(s.id);
    log('  street', s.id, '(' + s.name + ')', st.width + 'x' + st.height,
      st.cols + 'x' + st.rows + ' cells', 'spawn', JSON.stringify(st.spawn()),
      'boxes', st.boxes.length, 'bots', st.bots.length);
  });
  log('login replay:', LOGIN_REPLAY, '| enter reply mode:', ENTER_REPLY_MODE, '| reply mode:', REPLY_MODE, '| packet key:', PACKET_KEY ? PACKET_KEY.toString('hex').slice(0, 8) + '... (' + PACKET_KEY.length + ' bytes)' : '(unset - encrypted replies are prepared but not sent)',
    '| counter:', PACKET_COUNTER, '| envelope:', ENVELOPE_FLAT ? 'flat' : 'params.p');

  log('enter reply file:', path.basename(REAL_ENTER_REPLY_PATH), REAL_ENTER_REPLY_RAW ? REAL_ENTER_REPLY_RAW.length + 'B' : '(missing)',
    '| host patch:', REAL_ENTER_REPLY_PATCH.patched.length ? REAL_ENTER_REPLY_PATCH.patched.map((p) => p.from + ' -> ' + p.to).join(', ') + ' | now ' + REAL_ENTER_REPLY.length + 'B' : 'none',
    '| env SANALIKA_REPLY_HOST_PATCH:', process.env.SANALIKA_REPLY_HOST_PATCH || '(default on)');});

process.on('uncaughtException', (err) => {
  log('UNCAUGHT EXCEPTION:', err && err.stack ? String(err.stack).split('\n').slice(0, 5).join(' | ') : String(err));
});
process.on('unhandledRejection', (err) => {
  log('UNHANDLED REJECTION:', err && err.stack ? String(err.stack).split('\n').slice(0, 5).join(' | ') : String(err));
});

process.on('SIGINT', () => {
  log('shutting down');
  server.close(() => process.exit(0));
});
