// Rewrites any request for a sanalika.com host to our own origin, so nothing
// leaves for their infrastructure. Scope is the whole origin.
var HOST = self.location.host;
var PROTO = self.location.protocol;

self.addEventListener('install', function (e) {
  self.skipWaiting();
});

self.addEventListener('activate', function (e) {
  e.waitUntil(self.clients.claim());
});

self.addEventListener('fetch', function (event) {
  var url = event.request.url;
  if (url.indexOf('sanalika.com') === -1 && url.indexOf('oyunstudyosu.com') === -1) return;
  var target;
  try {
    var u = new URL(url);
    if (!/(^|\.)(sanalika|oyunstudyosu)\.com$/i.test(u.hostname)) return;
    target = PROTO + '//' + HOST + u.pathname + u.search;
  } catch (err) {
    return;
  }
  event.respondWith((async function () {
    try {
      const cache = await caches.open('sanalika-mirror-v1');
      const hit = await cache.match(target);
      if (hit) return hit;
      const res = await fetch(target, { credentials: 'omit' });
      if (res && res.ok) cache.put(target, res.clone());
      return res;
    } catch (e) {
      return fetch(target, { credentials: 'omit' });
    }
  })());
});
