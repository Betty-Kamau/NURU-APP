/* Nuru offline helper: always tries the internet first, and uses the last saved copy when offline.
   The server's /api is never cached. The saved Bible (cache "nuru-bible") is kept across updates.
   Updates are automatic, like WhatsApp: the phone checks this file by itself. When a new version is uploaded,
   the new helper takes over at once and reloads any open Nuru page with the new files. Nobody taps "Update". */
const CACHE = 'nuru-b119', KEEP = ['nuru-bible', 'nuru-votd'];
self.addEventListener('install', e => { self.skipWaiting(); e.waitUntil(caches.open(CACHE).then(c => c.addAll([new Request('/', {cache:'no-store'}), '/manifest.webmanifest', '/icon-192.png'])).catch(() => {})); });
self.addEventListener('activate', e => {
  const ready = (async () => {
    let old = false;
    for (const k of await caches.keys()) if (k !== CACHE && !KEEP.includes(k)) { old = true; await caches.delete(k); }
    await self.clients.claim();
    return old;
  })();
  e.waitUntil(ready);
  /* an update: once this helper is fully running, open pages reload with the new version */
  ready.then(old => { if (old) setTimeout(() => self.clients.matchAll({type:'window'}).then(cs => cs.forEach(c => c.navigate(c.url).catch(() => {}))), 300); });
});
self.addEventListener('fetch', e => {
  const r = e.request, u = new URL(r.url);
  if (r.method !== 'GET' || u.origin !== location.origin || u.pathname.startsWith('/api/') || u.pathname.startsWith('/bible/')) return;
  const nav = r.mode === 'navigate', key = nav ? '/' : r;
  const get = nav ? fetch(r.url, {cache:'no-store', credentials:'same-origin'}) : fetch(r, u.pathname === '/version.txt' ? {cache:'no-store'} : undefined);
  e.respondWith(get.then(res => { if (res.ok && (res.type === 'basic' || res.type === 'default')) { const c = res.clone(); caches.open(CACHE).then(x => x.put(key, c)); } return res; })
    .catch(() => caches.match(key).then(m => m || Response.error())));
});

/* the daily verse reminder: the app keeps the next two weeks of verses here, so the reminder can show today's verse */
self.addEventListener('push', e => e.waitUntil((async () => {
  let v = null;
  try { const r = await (await caches.open('nuru-votd')).match('/votd.json'); if (r) { const d = new Date(), k = d.getFullYear() + '-' + String(d.getMonth() + 1).padStart(2, '0') + '-' + String(d.getDate()).padStart(2, '0'); v = (await r.json())[k]; } } catch (err) {}
  await self.registration.showNotification(v ? '🌅 Verse of the day · ' + v.ref : '🌅 Your verse for today', {
    body:v ? v.text.slice(0, 140) + (v.text.length > 140 ? '…' : '') + '\nTap to listen' : 'Open Nuru and tap to listen',
    icon:'/icon-192.png', badge:'/icon-192.png', tag:'nuru-votd', renotify:true, data:{url:'/?votd=1'}});
})()));
self.addEventListener('notificationclick', e => { e.notification.close(); e.waitUntil((async () => {
  const url = (e.notification.data && e.notification.data.url) || '/';
  for (const c of await self.clients.matchAll({type:'window', includeUncontrolled:true})) { if ('focus' in c) { try { c.postMessage({nuru:'votd'}); await c.focus(); return; } catch (err) {} } }
  await self.clients.openWindow(url);
})()); });
