/* Nuru offline helper: always tries the internet first, and uses the last saved copy when offline.
   The server's /api is never cached. The saved Bible (cache "nuru-bible") is kept across updates.
   Updates are automatic, like WhatsApp: the phone checks this file by itself. When a new version is uploaded,
   the new helper takes over at once and reloads any open Nuru page with the new files. Nobody taps "Update". */
const CACHE = 'nuru-b123', KEEP = ['nuru-bible', 'nuru-votd'];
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

/* reminders. The server's message is empty; this decides what to show:
   first an event reminder that is due (the day before an event you have a ticket for), otherwise today's verse.
   The app keeps both lists here: /votd.json (two weeks of verses) and /events.json (your tickets). */
const dayKey = d => d.getFullYear() + '-' + String(d.getMonth() + 1).padStart(2, '0') + '-' + String(d.getDate()).padStart(2, '0');
async function readJ(c, k, d) { try { const r = await c.match(k); return r ? await r.json() : d; } catch (err) { return d; } }
self.addEventListener('push', e => e.waitUntil((async () => {
  const c = await caches.open('nuru-votd'), now = Date.now(), shown = await readJ(c, '/shown.json', {ev:{}, votd:''});
  const evs = await readJ(c, '/events.json', []);
  const due = evs.filter(x => x.at <= now + 20 * 6e4 && x.start > now && !shown.ev[x.rid]).sort((a, b) => a.start - b.start)[0];
  const jr = await readJ(c, '/journey.json', null), today = dayKey(new Date()), d0 = new Date(), mins = d0.getHours() * 60 + d0.getMinutes();
  const jAt = jr && jr.on ? (+String(jr.at).slice(0, 2)) * 60 + (+String(jr.at).slice(3, 5)) : 9999;
  const jDue = !due && jr && jr.on && jr.doneDay !== today && shown.jr !== today && mins >= jAt - 20;
  let title, body, url, tag;
  if (jDue) {
    const lines = ['Your Bible Journey is waiting for you today', 'A few minutes with God’s Word will make your day', 'Pick up where you left off', 'Today’s reading is ready for you'];
    shown.jr = today; title = '📖 Day ' + jr.day + ' of your Bible Journey';
    body = lines[new Date().getDate() % lines.length] + (jr.streak > 0 ? ' · keep your 🔥 ' + jr.streak + '-day streak going' : '') + '\nTap to continue'; url = '/?journey=1'; tag = 'nuru-journey';
  } else if (due) {
    shown.ev[due.rid] = now; title = '📅 Tomorrow: ' + due.title; body = [due.when, due.where].filter(Boolean).join(' · ') + '\nTap to see your ticket'; url = '/?event=' + encodeURIComponent(due.eid); tag = 'nuru-ev-' + due.rid;
  } else {
    const v = (await readJ(c, '/votd.json', {}))[dayKey(new Date())];
    shown.votd = dayKey(new Date()); title = v ? '🌅 Verse of the day · ' + v.ref : '🌅 Your verse for today';
    body = v ? v.text.slice(0, 140) + (v.text.length > 140 ? '…' : '') + '\nTap to listen' : 'Open Nuru and tap to listen'; url = '/?votd=1'; tag = 'nuru-votd';
  }
  for (const k of Object.keys(shown.ev)) if (now - shown.ev[k] > 30 * 864e5) delete shown.ev[k];
  await c.put('/shown.json', new Response(JSON.stringify(shown), {headers:{'content-type':'application/json'}}));
  await self.registration.showNotification(title, {body, icon:'/icon-192.png', badge:'/icon-192.png', tag, renotify:true, data:{url}});
})()));
self.addEventListener('notificationclick', e => { e.notification.close(); e.waitUntil((async () => {
  const url = (e.notification.data && e.notification.data.url) || '/';
  for (const c of await self.clients.matchAll({type:'window', includeUncontrolled:true})) { if ('focus' in c) { try { c.postMessage({nuru:url.includes('event=') ? 'event' : url.includes('journey=') ? 'journey' : 'votd', url}); await c.focus(); return; } catch (err) {} } }
  await self.clients.openWindow(url);
})()); });
