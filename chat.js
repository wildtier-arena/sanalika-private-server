'use strict';
/**
 * Chat and whisper for the Sanalika build we serve.
 *
 * What the client does (from the client's own behaviour and the AS3 decompile):
 *
 *   Room chat
 *     sends   : a request carrying the text, the room id and a unix timestamp
 *     listens : an incoming message carrying sender, message, room and data.ts
 *
 *   Whisper
 *     sends   : a request carrying the text and the target user id
 *     listens : an incoming message carrying message, senderId, type and ts,
 *               flagged as a whisper
 *
 *   Bubble colour
 *     reads a user variable named chatBalloon, falls back to "Default", and
 *     never writes it. The init config carries the list of available balloons
 *     ("chatBaloons") that the UI shows in a picker.
 *
 * The client already enforces its own limits: two characters minimum, no < or >,
 * no eight identical characters in a row, and incoming text truncated to 100
 * characters. A server that trusts the client for those is a server anyone can
 * flood, so every one of them is checked again here.
 *
 * NAMES. This build renames every command, so the wire names below are the one
 * thing that still has to be confirmed against the build. They are in one table
 * at the top, they can be overridden by environment variable, and the router
 * also accepts a request by its SHAPE (a payload with text + room + ts is a
 * room chat, text + target is a whisper) so a wrong name degrades to "still
 * works" instead of "silently dropped". When the real names are read off a live
 * session, add them to the arrays here and nothing else changes.
 */

const BALLOONS = [
  // The bubble art the client ships in assets/bubble/. Default is the fallback
  // the client uses when chatBalloon is missing or unknown.
  { name: 'Default', asset: 'default_bg' },
  { name: 'Blue', asset: 'blue_bg' },
  { name: 'Black', asset: 'black_bg' },
  { name: 'Green', asset: 'green_bg' },
  { name: 'Grey', asset: 'grey_bg' },
  { name: 'Pink', asset: 'pink_bg' },
  { name: 'Red', asset: 'red_bg' },
  { name: 'Yellow', asset: 'yellow_bg' },
  { name: 'Silver', asset: 'silver_bg' },
  { name: 'Diamond Club', asset: 'diamondClub_bg' },
  { name: 'SanalikaX', asset: 'sanalikax_bg' },
  { name: 'Guitar', asset: 'guitar_bg' },
  { name: 'Whisper', asset: 'whisper_bg' },
  { name: 'Dialog', asset: 'dialog_option' },
];

const BALLOON_NAMES = BALLOONS.map((b) => b.name);
const DEFAULT_BALLOON = 'Default';

// Roles come from the build's own masterRoles table: WHISPER is id 6.
const ROLE_WHISPER = 6;

const NAMES = {
  // Reply names the client listens for. UNVERIFIED until read off the wire:
  chatReply: process.env.SANALIKA_CHAT_REPLY || 'CHAT',
  whisperReply: process.env.SANALIKA_WHISPER_REPLY || 'WHISPER',
  systemReply: process.env.SANALIKA_SYSTEM_REPLY || 'SYSTEM',
  // Request names the client sends. UNVERIFIED for the same reason.
  chatRequests: (process.env.SANALIKA_CHAT_REQ || 'CHAT,SAY,CS').split(','),
  whisperRequests: (process.env.SANALIKA_WHISPER_REQ || 'WHISPER,WS').split(','),
  balloonRequests: (process.env.SANALIKA_BALLOON_REQ || 'BALLOON,SETBALLOON').split(','),
  // The error name the client swallows when a whisper is refused.
  roleErrorWhisper: 'ROLE_ERROR_WHISPER',
};

// Server-side limits. The client's own limits are below these, so an honest
// client never notices them.
const LIMITS = {
  maxLength: 100,          // the client truncates incoming text at 100 anyway
  minLength: 2,
  maxIdenticalRun: 8,      // "aaaaaaaa" is refused
  floodWindowMs: 4000,     // sliding window
  floodMax: 5,             // messages per window
  muteMs: 30000,           // how long a flooder is silenced
  whisperFloodMax: 10,     // whispers per window are cheaper
};

function nowSeconds() {
  return Math.floor(Date.now() / 1000);
}

/** Trim, strip control characters, refuse the client's own forbidden forms. */
function cleanText(raw) {
  if (typeof raw !== 'string') return { ok: false, reason: 'not a string' };
  const text = raw.replace(/[\u0000-\u001f\u007f]/g, ' ').trim();
  if (text.length < LIMITS.minLength) return { ok: false, reason: 'too short' };
  if (text.length > LIMITS.maxLength) return { ok: false, reason: 'too long' };
  if (text.includes('<') || text.includes('>')) return { ok: false, reason: 'angle brackets' };
  // Eight identical characters in a row, the same rule the client applies.
  if (new RegExp('(.)\\1{' + (LIMITS.maxIdenticalRun - 1) + ',}').test(text)) {
    return { ok: false, reason: 'repeated characters' };
  }
  return { ok: true, text };
}

function pickNumber(obj, keys) {
  for (const k of keys) {
    const v = obj && obj[k];
    if (typeof v === 'number' && Number.isFinite(v)) return v;
  }
  return undefined;
}

function pickString(obj, keys) {
  for (const k of keys) {
    const v = obj && obj[k];
    if (typeof v === 'string' && v.length) return v;
  }
  return undefined;
}

/**
 * The chat subsystem. `send(socket, obj, label)` is the server's existing
 * sealed-reply helper, `log` its logger, `roomOf(state)` returns the room id a
 * connection is standing in, and `socketsInRoom(roomId)` the peers to fan out
 * to. Nothing here knows about the wire format, which keeps it testable.
 */
function createChat({ send, log, roomOf, socketsInRoom, isBanned, Text, Int }) {
  function balloonList() {
    // The init config field ("chatBaloons") the UI lists.
    return BALLOONS.map((b) => b.name);
  }

  function systemLine(socket, text, label) {
    send(socket, {
      rsn: new Text(NAMES.systemReply),
      rid: new Int(0),
      m: new Text(text),
      t: new Text('system'),
      ts: new Int(nowSeconds()),
    }, label || 'system chat line');
  }

  function isMuted(user) {
    return Boolean(user && user.mutedUntil && user.mutedUntil > Date.now());
  }

  function noteMessage(user, bucket) {
    if (!user) return true;
    const now = Date.now();
    user.recent = (user.recent || []).filter((t) => now - t < LIMITS.floodWindowMs);
    const max = bucket === 'whisper' ? LIMITS.whisperFloodMax : LIMITS.floodMax;
    if (user.recent.length >= max) {
      user.mutedUntil = now + LIMITS.muteMs;
      return false;
    }
    user.recent.push(now);
    return true;
  }

  /** Room chat: text + room + ts in, a message with sender/message/room/data.ts out. */
  function handleChat(socket, state, req) {
    const user = state && state.user;
    if (!user) return false;
    const parsed = cleanText(pickString(req, ['t', 'm', 'text', 'msg', 'message']));
    if (!parsed.ok) {
      log('   chat refused:', parsed.reason);
      return true;
    }
    if (isBanned && isBanned(user)) {
      systemLine(socket, 'You are banned from chat.', 'chat: banned');
      return true;
    }
    if (isMuted(user)) {
      systemLine(socket, 'You are sending messages too fast. Wait a moment.', 'chat: muted');
      return true;
    }
    if (!noteMessage(user, 'chat')) {
      systemLine(socket, 'You are sending messages too fast. Wait a moment.', 'chat: flood mute');
      return true;
    }
    const room = pickNumber(req, ['r', 'room', 'roomId', 'rid']) || roomOf(state);
    const ts = pickNumber(req, ['ts', 'data.ts', 'time']) || nowSeconds();
    const out = {
      rsn: new Text(NAMES.chatReply),
      rid: new Int(0),
      u: new Int(user.id),
      n: new Text(user.name || 'guest'),
      m: new Text(parsed.text),
      r: new Int(room),
      data: { ts: new Int(ts) },
    };
    let sent = 0;
    for (const peer of socketsInRoom(room)) {
      try { send(peer, out, 'chat room ' + room + ' from ' + user.name); sent++; } catch (e) { /* peer gone */ }
    }
    log('   chat room', room, 'from', user.name + ':', JSON.stringify(parsed.text), '->', sent, 'peers');
    return true;
  }

  /** Whisper: text + target in, a flagged message out. VIP gate with a visible refusal. */
  function handleWhisper(socket, state, req) {
    const user = state && state.user;
    if (!user) return false;
    const parsed = cleanText(pickString(req, ['t', 'm', 'text', 'msg', 'message']));
    if (!parsed.ok) { log('   whisper refused:', parsed.reason); return true; }
    const targetId = pickNumber(req, ['to', 'u', 'uid', 'target', 'targetUserId', 'userId']);
    if (!targetId) { log('   whisper with no target dropped'); return true; }

    const roles = Array.isArray(user.roles) ? user.roles : [];
    const isVip = roles.includes(ROLE_WHISPER) || roles.includes('WHISPER');
    if (!isVip) {
      // The client swallows ROLE_ERROR_WHISPER without showing anything, so the
      // error alone would look like a broken button. Send both: the error the
      // client expects, and a chat line the player actually sees.
      send(socket, {
        rsn: new Text(NAMES.whisperReply),
        rid: new Int(0),
        errorCode: new Text(NAMES.roleErrorWhisper),
      }, 'whisper refused (ROLE_ERROR_WHISPER)');
      systemLine(socket, 'Whisper is a VIP feature.', 'whisper gate: visible refusal');
      log('   whisper refused for', user.name, '- no WHISPER role');
      return true;
    }
    if (isMuted(user)) { systemLine(socket, 'You are sending messages too fast.', 'whisper: muted'); return true; }
    if (!noteMessage(user, 'whisper')) {
      systemLine(socket, 'You are sending messages too fast.', 'whisper: flood mute');
      return true;
    }

    const target = peersById()[targetId];
    const ts = nowSeconds();
    const out = {
      rsn: new Text(NAMES.whisperReply),
      rid: new Int(0),
      m: new Text(parsed.text),
      s: new Int(user.id),
      t: new Text('whisper'),
      ts: new Int(ts),
      w: true,
    };
    if (target) {
      try { send(target, out, 'whisper to ' + targetId); } catch (e) { /* gone */ }
    }
    // The sender gets the same frame back so their own window shows what they sent.
    try { send(socket, out, 'whisper echo'); } catch (e) { /* gone */ }
    log('   whisper', user.name, '->', targetId, JSON.stringify(parsed.text), target ? '(delivered)' : '(target offline)');
    return true;
  }

  /** Bubble colour: set on join, changeable on request, never trusted blind. */
  function handleBalloon(socket, state, req) {
    const user = state && state.user;
    if (!user) return false;
    const wanted = pickString(req, ['b', 'balloon', 'chatBalloon', 'colour', 'color']);
    if (!wanted) return false;
    if (!BALLOON_NAMES.includes(wanted)) {
      systemLine(socket, 'Unknown balloon: ' + wanted.slice(0, 20), 'balloon refused');
      return true;
    }
    user.chatBalloon = wanted;
    log('   chatBalloon for', user.name, 'set to', wanted);
    // Echo it as a user variable so every client in the room redraws the bubble.
    const room = roomOf(state);
    for (const peer of socketsInRoom(room)) {
      try {
        send(peer, {
          rsn: new Text(NAMES.chatReply),
          rid: new Int(0),
          u: new Int(user.id),
          v: { chatBalloon: new Text(wanted) },
        }, 'chatBalloon update');
      } catch (e) { /* gone */ }
    }
    return true;
  }

  // The connection registry lives in server.js; this hook is filled in there.
  let peersById = () => ({});
  function bindRegistry(fn) { peersById = fn; }

  /**
   * The router. Called for every extension request whose name the server does
   * not already handle. Returns true when it consumed the request.
   *
   * It matches on the name first (so a confirmed name is exact), and on the
   * payload shape second (so an unconfirmed name still reaches the handler).
   */
  function route(socket, state, frame, sealed) {
    if (!sealed) return false;
    const name = sealed.sn || '';
    const obj = (sealed.obj && (sealed.obj.data || sealed.obj)) || {};
    const params = obj && typeof obj === 'object' ? obj : {};

    const named = (list) => list.some((n) => n && n === name);
    const hasText = Boolean(pickString(params, ['t', 'm', 'text', 'msg', 'message']));
    const hasTarget = Boolean(pickNumber(params, ['to', 'u', 'uid', 'target', 'targetUserId', 'userId']));
    const hasBalloon = Boolean(pickString(params, ['b', 'balloon', 'chatBalloon', 'colour', 'color']));

    if (named(NAMES.balloonRequests) || (hasBalloon && !hasText)) {
      return handleBalloon(socket, state, params);
    }
    if (named(NAMES.whisperRequests) || (hasText && hasTarget)) {
      return handleWhisper(socket, state, params);
    }
    if (named(NAMES.chatRequests) || (hasText && !hasTarget)) {
      return handleChat(socket, state, params);
    }
    return false;
  }

  return {
    BALLOONS, BALLOON_NAMES, DEFAULT_BALLOON, NAMES, LIMITS, ROLE_WHISPER,
    balloonList, handleChat, handleWhisper, handleBalloon, route, bindRegistry,
    systemLine, cleanText,
  };
}

module.exports = { createChat, BALLOONS, BALLOON_NAMES, DEFAULT_BALLOON, NAMES, LIMITS, ROLE_WHISPER, cleanText };
