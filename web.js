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

const http = require('http');
const fs = require('fs');
const path = require('path');
const net = require('net');
const crypto = require('crypto');
const { spawn } = require('child_process');
const zlib = require('zlib');

const PORT = parseInt(process.env.PORT || '8080', 10);
const PUB = path.join(__dirname, 'public');
const GAME_PORT = parseInt(process.env.GAME_PORT || '9933', 10);

const LOG = [];
function log(msg) {
  const line = '[' + new Date().toISOString() + '] ' + msg;
  LOG.push(line); if (LOG.length > 20000) LOG.shift();
  console.log(line);
}
const REQS = [];
const CLIENTLOG = [];
function logReq(p, s, ms) {
  REQS.push({ t: Date.now(), p, s, ms }); if (REQS.length > 500) REQS.shift();
}

const TYPES = {
  '.html': 'text/html; charset=utf-8', '.js': 'application/javascript; charset=utf-8',
  '.wasm': 'application/wasm', '.json': 'application/json', '.png': 'image/png',
  '.jpg': 'image/jpeg', '.gif': 'image/gif', '.css': 'text/css', '.swf': 'application/x-shockwave-flash',
  '.mo': 'application/octet-stream', '.ttf': 'font/ttf', '.woff': 'font/woff', '.woff2': 'font/woff2',
  '.mp3': 'audio/mpeg', '.ogg': 'audio/ogg', '.svg': 'image/svg+xml', '.ico': 'image/x-icon',
};

const gzCache = new Map();
function serveStatic(req, res, urlPath) {
  let p = decodeURIComponent(urlPath.split('?')[0]);
  if (p === '/') p = '/index.html';
  const file = path.join(PUB, p);
  if (!file.startsWith(PUB)) { res.writeHead(403); return res.end('forbidden'); }
  fs.stat(file, (err, st) => {
    if (err || !st.isFile()) { res.writeHead(404, {'content-type':'text/plain'}); return res.end('Not found'); }
    const type = (file === path.join(PUB, 'play')) ? 'text/html; charset=utf-8'
      : (TYPES[path.extname(file).toLowerCase()] || 'application/octet-stream');
    const ext = path.extname(file).toLowerCase();
    const gz = (ext === '.wasm' || ext === '.js' || ext === '.json' || ext === '.mo' || ext === '.ttf' || ext === '.css');
    const accepts = process.env.NO_GZIP !== '1' && String(req.headers['accept-encoding'] || '').includes('gzip');
    if (gz && accepts && st.size > 1024) {
      const key = file + ':' + st.mtimeMs + ':' + st.size;
      let buf = gzCache.get(key);
      if (!buf) { buf = zlib.gzipSync(fs.readFileSync(file), { level: 6 }); gzCache.set(key, buf); if (gzCache.size > 40) gzCache.delete(gzCache.keys().next().value); }
      res.writeHead(200, { 'content-type': type, 'content-encoding': 'gzip', 'content-length': buf.length, 'cache-control': 'no-store' });
      return res.end(buf);
    }
    res.writeHead(200, { 'content-type': type, 'content-length': st.size, 'cache-control': 'no-store' });
    fs.createReadStream(file).pipe(res);
  });
}

const server = http.createServer((req, res) => {
  const t0 = Date.now();
  const u = req.url || '/';
  const p = u.split('?')[0];
  res.on('finish', () => logReq(u, res.statusCode, Date.now() - t0));
  if (p === '/api/health') {
    const body = JSON.stringify({ ok: true, uptime: process.uptime(), gamePort: GAME_PORT, online: 0 });
    res.writeHead(200, { 'content-type': 'application/json' }); return res.end(body);
  }
  if (p === '/envdump') {
    // Non-secret diagnostic: which flags the game process actually runs with. Never includes keys.
    const out = {};
    for (const k of Object.keys(process.env).sort()) {
      if (!k.startsWith('SANALIKA_')) continue;
      if (/KEY|TOKEN|SECRET|PASS/i.test(k)) { out[k] = '(hidden)'; continue; }
      out[k] = String(process.env[k]);
    }
    res.writeHead(200, { 'content-type': 'application/json', 'cache-control': 'no-store' });
    return res.end(JSON.stringify(out));
  }
  if (p === '/gamelog') {
    const n = parseInt((u.split('n=')[1] || '200').split('&')[0], 10) || 200;
    res.writeHead(200, { 'content-type': 'application/json', 'cache-control': 'no-store' });
    return res.end(JSON.stringify({ log: LOG.slice(-n).join('\n') }));
  }
  if (p === '/reqs') {
    const n = parseInt((u.split('n=')[1] || '100').split('&')[0], 10) || 100;
    // ?bad=1 returns only the requests that failed, so a missing file cannot hide behind
    // hundreds of clientlog posts.
    const onlyBad = /[?&]bad=1/.test(u);
    const src = onlyBad ? REQS.filter((r) => r.s >= 400) : REQS;
    res.writeHead(200, { 'content-type': 'application/json', 'cache-control': 'no-store' });
    return res.end(JSON.stringify({ count: src.length, all: src.slice(-n) }));
  }
  if (p === '/clientlog') {
    let b = ''; req.on('data', c => b += c);
    req.on('end', () => {
      const d = (u.split('d=')[1] || '').split('&')[0];
      let msg = d ? decodeURIComponent(d.replace(/\+/g, ' ')) : b;
      CLIENTLOG.push(msg.slice(0, 300)); if (CLIENTLOG.length > 400) CLIENTLOG.shift();
      res.writeHead(204); res.end();
    });
    return;
  }
  serveStatic(req, res, u);
});

// ---- WebSocket (RFC6455) server side, no dependencies ----
const GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';
function wsAccept(key) { return crypto.createHash('sha1').update(key + GUID).digest('base64'); }
function encodeWs(payload, opcode) {
  const len = payload.length;
  let head;
  if (len < 126) { head = Buffer.alloc(2); head[1] = len; }
  else if (len < 65536) { head = Buffer.alloc(4); head[1] = 126; head.writeUInt16BE(len, 2); }
  else { head = Buffer.alloc(10); head[1] = 127; head.writeUInt32BE(0, 2); head.writeUInt32BE(len, 6); }
  head[0] = 0x80 | (opcode || 2);
  return Buffer.concat([head, payload]);
}

server.on('upgrade', (req, socket, head) => {
  const key = req.headers['sec-websocket-key'];
  if (!key) { socket.destroy(); return; }
  socket.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ' + wsAccept(key) + '\r\n\r\n');
  log('ws open ' + req.url + ' from ' + req.socket.remoteAddress);
  const tcp = net.connect(GAME_PORT, '127.0.0.1');
  let buf = Buffer.alloc(0);
  let tcpBuf = Buffer.alloc(0);

  tcp.on('connect', () => log('ws->tcp connected'));
  tcp.on('error', (e) => { log('tcp error ' + e.message); try { socket.destroy(); } catch (_) {} });
  tcp.on('close', () => { log('tcp closed'); try { socket.end(encodeWs(Buffer.alloc(0), 8)); } catch (_) {} });
  tcp.on('data', (d) => { log('tcp->ws ' + d.length + 'B ' + d.subarray(0, 16).toString('hex')); try { socket.write(encodeWs(d, 2)); } catch (_) {} });

  socket.on('data', (chunk) => {
    buf = Buffer.concat([buf, chunk]);
    while (buf.length >= 2) {
      const b0 = buf[0], b1 = buf[1];
      const opcode = b0 & 0x0f;
      const masked = (b1 & 0x80) !== 0;
      let len = b1 & 0x7f, off = 2;
      if (len === 126) { if (buf.length < 4) return; len = buf.readUInt16BE(2); off = 4; }
      else if (len === 127) { if (buf.length < 10) return; len = Number(buf.readBigUInt64BE(2)); off = 10; }
      const maskLen = masked ? 4 : 0;
      if (buf.length < off + maskLen + len) return;
      const mask = masked ? buf.subarray(off, off + 4) : null;
      const payload = Buffer.from(buf.subarray(off + maskLen, off + maskLen + len));
      if (mask) for (let i = 0; i < payload.length; i++) payload[i] ^= mask[i & 3];
      buf = buf.subarray(off + maskLen + len);
      if (opcode === 8) { log('ws close frame'); try { tcp.end(); } catch (_) {} socket.end(); return; }
      if (opcode === 9) { try { socket.write(encodeWs(payload, 10)); } catch (_) {} continue; }
      if (opcode === 1 || opcode === 2 || opcode === 0) {
        log('ws->tcp ' + payload.length + 'B ' + payload.subarray(0, 16).toString('hex'));
        try { tcp.write(payload); } catch (e) { log('tcp write failed ' + e.message); }
      }
    }
  });
  socket.on('close', () => { log('ws closed'); try { tcp.destroy(); } catch (_) {} });
  socket.on('error', (e) => { log('ws error ' + e.message); try { tcp.destroy(); } catch (_) {} });
});

// ---- game server child ----
const game = spawn(process.execPath, [path.join(__dirname, 'game.js'), '--port', String(GAME_PORT)], {
  env: process.env, stdio: ['ignore', 'pipe', 'pipe'],
});
game.stdout.on('data', d => { d.toString().split('\n').filter(Boolean).forEach(l => log('game| ' + l)); });
game.stderr.on('data', d => { d.toString().split('\n').filter(Boolean).forEach(l => log('game! ' + l)); });
game.on('exit', (c) => log('game exited ' + c));

server.listen(PORT, '0.0.0.0', () => log('web listening on ' + PORT + ', game on ' + GAME_PORT));
