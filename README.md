# Sanalika private server — protocol notes and server implementation

A Node implementation of the Sanalika (sanalika.com, "Egypt" zone) game protocol, plus the web
layer that serves the game's own HTML5 client from our origin and proxies its WebSocket to the
game server. No dependencies: Node's standard library only.

Status: the server answers the client end to end with zero errors in the client's wasm. The one
open item is the settings reply — the client receives it but never starts loading the data files
it needs (`data/ifile.2171`, `data/vf.489`, `locale/*.mo`), so it stays on its own loading screen.

```
node web.js          # starts the web layer and the game server as a child process
PORT=8080            # web port
GAME_PORT=9933       # internal game server port (plain TCP)
```

Endpoints: `/play` (client), `/api/health`, `/gamelog` (server frame log), `/reqs` (every request
the page made), `/clientlog` (console messages posted by the page), `/WebServices/websocket`
(WebSocket → TCP proxy).

## Files

| file | what it is |
|---|---|
| `web.js` | HTTP static server, RFC6455 WebSocket server, WS↔TCP proxy, diagnostics endpoints |
| `game.js` | the game server: handshake, login, enter/config, room, street, chat, keepalive |
| `compact.js` | the wire codec (SFS-style compact object encoder/decoder) |
| `chacha20.js` | ChaCha20 / ChaCha20-Poly1305 as the client uses them |
| `streets.js`, `data/streets/*.json` | street maps (walk grid, objects, NPCs) |
| `chat.js` | chat balloons and flood control |
| `data/` | captured payloads and burst frames used while the protocol was being mapped |
| `public/` | the game's own client files, served from our origin (see Provenance) |

## Wire format

Frame: 3-byte header, then one type byte, one controller byte, one action byte, then the object.

```
80 0c 43 | 01 | 00 | 00 | <zlib stream>
 ^ len    type ctrl action
```

* Length is 3 bytes; the high bit of the first length byte means the rest of the frame is
  zlib-deflated as a whole (controller and action included).
* Object encoding: `0x12` + 2-byte entry count, then entries of 1-byte key length + key +
  type byte + value. Types: 0 null, 1 bool, 2 byte, 3 short, 4 int, 5 long, 6 float, 7 double,
  8 string (2-byte length), 10 byte array (4-byte length), 17 array (2-byte count), 18 object,
  19 short string (1-byte length), 20 long string (4-byte length).
* Controller 0 actions: 0 handshake, 1 login, 2 logout, 4 join room, 12 room list / user
  variables, 29 keepalive. Controller 1 action 0 is an extension call whose name is inside the
  payload (`c`).

## Session flow we implement

1. Client connects to `/WebServices/websocket`; we proxy to the game server over TCP.
2. Handshake (`api`, `cl`, `rt`) → reply with `ct`, `ase`, `ms`, `tk`, `aph`, `ut`.
3. Login (`zn`, `un`, `pw`, `csk`, `agent`) → reply with `p` (envelope), `rs`, `zn`, `un`, `pi`,
   `rl`, `id`.
4. Client sends its enter request (controller 1, action 0, payload `{"c":"d","p":{}}`).
5. We reply with the settings object; the client should then fetch `data/ifile.2171`,
   `data/vf.489`, `locale/ar_AR.766.mo`, and re-send its enter request, which is answered with the
   room/world frames (room list, join, user variables, the big state message carrying the street
   map blob, then the quest/clothes frames).
6. Keepalive (`controller 0 action 29`) is echoed 1:1, as the real server does.

Server→client frames are ChaCha20 sealed with the build's server→client key; the counter and
nonce travel in the envelope (`p.c`, `p.n`) or at the top level for raw pushes (`c`, `d`, `u`,
`n`). Client→server frames are ChaCha20-Poly1305 with the client→server key, nonce = session key
(8 bytes) + LE32(counter).

## Current state

Working:
* handshake, login, keepalive, the enter request is received and answered;
* the world frames (captured from a real guest session) are accepted by the client with zero
  exceptions, and the street background plus the frames' occupants render;
* the street maps (1. Cadde, 6. Cadde) are modelled server-side: 55×60 / 69×50 walk grids,
  objects, NPCs, spawn points;
* a complete, deterministic dev loop: `/gamelog` shows every frame both ways, `/reqs` shows every
  page request, and the page posts its console into `/clientlog`.

Open (the one blocker):
* the client does not treat our settings reply as settings: after receiving it, it never requests
  `data/ifile.2171`, `data/vf.489` or the locale, so it stays on its loading screen. The reply is
  delivered (the client does not throw), and the same client accepts the world frames we send
  afterwards — so the problem is in the settings object's field names/types, not in the framing.
* Next step: read the client's own settings parser out of the wasm and use its exact field names
  instead of guessing, then confirm with `/reqs` that the three data files are requested.

## Provenance

`public/` contains the game's own published client files (HTML5 build: `Sanalika.js`,
`Sanalika.wasm`, assets, locale, data files), mirrored so the client can be served from our own
origin while its protocol is answered by our server. They are here because this project is a
private reconstruction of the game's own environment for its owner; they are not ours to license.
