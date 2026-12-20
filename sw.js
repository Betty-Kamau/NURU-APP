/* Nuru offline helper.
   Updates work like WhatsApp: an update never interrupts you while Nuru is open. New versions are fetched in the background,
   and you get them the next time Nuru starts. Opening Nuru uses the copy saved on the phone, so it opens at once;
   only when a newer version has been uploaded does it load the new one instead (once, straight away, with no second reload).
   The server's /api is never cached. The saved Bible ("nuru-bible") and reminders ("nuru-votd") are kept across updates. */
const CACHE = 'nuru-b165', KEEP = ['nuru-bible', 'nuru-votd'];
const buildOf = t => ((String(t || '').match(/build\s+(\d+)/i) || [])[1]) || '';
const timeout = (p, ms) => Promise.race([p, new Promise((_, no) => setTimeout(() => no(new Error('slow')), ms))]);
async function latestBuild(ms) { const r = await timeout(fetch('/version.txt?sw=' + Date.now(), {cache:'no-store'}), ms); return r.ok ? buildOf(await r.text()) : ''; }
async function freshPage(c) {                       // download the newest app and remember which build it is
  const [res, b] = await Promise.all([fetch('/', {cache:'no-store', credentials:'same-origin'}), latestBuild(8000).catch(() => '')]);
  if (res.ok && (res.type === 'basic' || res.type === 'default')) { await c.put('/', res.clone()); if (b) await c.put('/__build', new Response(b)); }
  return res;
}
self.addEventListener('install', e => { self.skipWaiting(); e.waitUntil(caches.open(CACHE).then(c => Promise.all([freshPage(c), c.addAll(['/manifest.webmanifest', '/icon-192.png'])])).catch(() => {})); });
self.addEventListener('activate', e => e.waitUntil((async () => {
  for (const k of await caches.keys()) if (k !== CACHE && !KEEP.includes(k)) await caches.delete(k);
  await self.clients.claim();                       // no reload of open pages: they keep the version they started with
})()));
async function openPage(req) {
  const c = await caches.open(CACHE), saved = await c.match('/'), have = saved ? await (await c.match('/__build'))?.text() : '';
  if (saved && have) {
    let now = '';
    try { now = await latestBuild(2500); } catch (err) {}              // a tiny file; if the internet is slow or off, open the saved copy
    if (!now || now === have) return saved;
  }
  try { return await freshPage(c); } catch (err) { return saved || Response.error(); }
}
self.addEventListener('message', e => { if (e.data && e.data.nuru === 'prefetch') e.waitUntil(caches.open(CACHE).then(freshPage).catch(() => {})); });
self.addEventListener('fetch', e => {
  const r = e.request, u = new URL(r.url);
  if (r.method !== 'GET' || u.origin !== location.origin || u.pathname.startsWith('/api/') || u.pathname.startsWith('/bible/')) return;
  if (r.mode === 'navigate' && (u.pathname === '/' || u.pathname === '/index.html')) return e.respondWith(openPage(r));
  const get = fetch(r, u.pathname === '/version.txt' ? {cache:'no-store'} : undefined);
  e.respondWith(get.then(res => { if (res.ok && (res.type === 'basic' || res.type === 'default') && u.pathname !== '/version.txt') { const c = res.clone(); caches.open(CACHE).then(x => x.put(r, c)); } return res; })
    .catch(() => caches.match(r).then(m => m || Response.error())));
});

/* reminders. The server's message is empty; this decides what to show:
   first an event reminder that is due (the day before an event you have a ticket for), otherwise today's verse.
   The app keeps both lists here: /votd.json (two weeks of verses) and /events.json (your tickets). */
const dayKey = d => d.getFullYear() + '-' + String(d.getMonth() + 1).padStart(2, '0') + '-' + String(d.getDate()).padStart(2, '0');
async function readJ(c, k, d) { try { const r = await c.match(k); return r ? await r.json() : d; } catch (err) { return d; } }
/* an event that Nuru is marketing near you: the server keeps it, the helper asks for it with this phone's address */
async function mkNext() {
  try { const sub = await self.registration.pushManager.getSubscription(); if (!sub) return null;
    const r = await timeout(fetch('/api/mk/q?ep=' + encodeURIComponent(sub.endpoint), {cache:'no-store'}), 4000); if (!r.ok) return null;
    const j = await r.json(); return j && j.id ? {...j, ep:sub.endpoint} : null; } catch (err) { return null; }
}
self.addEventListener('push', e => e.waitUntil((async () => {
  const mk = await mkNext();
  if (mk) return self.registration.showNotification(String(mk.title || 'Event near you'), {body:String(mk.body || ''), icon:'/icon-192.png', badge:'/icon-192.png', tag:'nuru-mk-' + mk.id, renotify:true,
    data:{url:'/?event=' + encodeURIComponent(mk.eid) + '&mk=' + encodeURIComponent(mk.id), mk:mk.id, ep:mk.ep}});
  const c = await caches.open('nuru-votd'), now = Date.now(), shown = await readJ(c, '/shown.json', {ev:{}, votd:''});
  const evs = await readJ(c, '/events.json', []);
  const due = evs.filter(x => x.at <= now + 20 * 6e4 && x.start > now && !shown.ev[x.rid]).sort((a, b) => a.start - b.start)[0];
  const jr = await readJ(c, '/journey.json', null), today = dayKey(new Date()), d0 = new Date(), mins = d0.getHours() * 60 + d0.getMinutes();
  const jAt = jr && jr.on ? (+String(jr.at).slice(0, 2)) * 60 + (+String(jr.at).slice(3, 5)) : 9999;
  const jDue = !due && jr && jr.on && jr.doneDay !== today && shown.jr !== today && mins >= jAt - 20;
  const wc = await readJ(c, '/wc.json', null), wd = d0.getDay() || 7, wAt = wc && wc.on ? (+String(wc.at).slice(0, 2)) * 60 + (+String(wc.at).slice(3, 5)) : 9999;
  const wcN = shown.wcd === today ? (shown.wcn || 0) : 0;   /* friendly nudges shown today, up to three */
  const wcDue = !due && wc && wc.on && (wd <= 5 || wc.weekend) && wcN < 3 && !(wc.played || []).includes(wd) && mins >= wAt - 20 && wc.week === Math.floor((Date.now() - Date.UTC(2024, 0, 1)) / 6048e5);
  let title, body, url, tag, quiet = false;
  if (wcDue) {
    const t = (wc.days || [])[wd - 1] || {};
    shown.wc = today; shown.wcd = today; shown.wcn = wcN + 1;
    if (wd === 6) { title = ['📖 Saturday · Look back', '🌻 A quiet moment for you', '🌙 Before the day ends'][wcN]; body = ['Take a moment for yourself: what are you grateful for, and what did you learn?', 'Three short questions about your week. It only takes a few minutes.', 'Look back on your week with God before you sleep.'][wcN] + '\nTap to reflect'; }
    else if (wd === 7) { title = ['🕯️ Sunday · Rest and prepare', '🙏 Get ready for a new week', '🌙 One last thing for this week'][wcN]; body = ['Set your intentions for the week ahead and bring it to God in prayer.', 'Three questions and a prayer for the week ahead.', 'A short prayer to surrender the coming week to God.'][wcN] + '\nTap to reflect'; }
    else { const tp = t.topic ? ': ' + t.topic : '';
      title = [(t.icon || '🏆') + ' Day ' + wd + tp, '🔥 Your challenge is still waiting', '🌙 Still time for today’s challenge'][wcN];
      body = ['Today’s story is ready, then a fun challenge. About 5 minutes.', 'A short story and 5 fun questions. Keep your streak going!', 'Finish today’s challenge before midnight and keep your place on the board.'][wcN] + '\nTap to play'; }
    url = '/?wc=1'; tag = 'nuru-wc';
  } else if (jDue) {
    const lines = ['Your Bible Journey is waiting for you today', 'A few minutes with God’s Word will make your day', 'Pick up where you left off', 'Today’s reading is ready for you'];
    shown.jr = today; title = '📖 Day ' + jr.day + ' of your Bible Journey';
    body = lines[new Date().getDate() % lines.length] + (jr.streak > 0 ? ' · keep your 🔥 ' + jr.streak + '-day streak going' : '') + '\nTap to continue'; url = '/?journey=1'; tag = 'nuru-journey';
  } else if (due) {
    shown.ev[due.rid] = now; title = '📅 Tomorrow: ' + due.title; body = [due.when, due.where].filter(Boolean).join(' · ') + '\nTap to see your ticket'; url = '/?event=' + encodeURIComponent(due.eid); tag = 'nuru-ev-' + due.rid;
  } else {
    const v = (await readJ(c, '/votd.json', {}))[dayKey(new Date())]; quiet = shown.votd === dayKey(new Date());   /* already shown today: refresh it silently, no second ring */
    shown.votd = dayKey(new Date()); title = v ? '🌅 Verse of the day · ' + v.ref : '🌅 Your verse for today';
    body = v ? v.text.slice(0, 140) + (v.text.length > 140 ? '…' : '') + '\nTap to listen' : 'Open Nuru and tap to listen'; url = '/?votd=1'; tag = 'nuru-votd';
  }
  for (const k of Object.keys(shown.ev)) if (now - shown.ev[k] > 30 * 864e5) delete shown.ev[k];
  await c.put('/shown.json', new Response(JSON.stringify(shown), {headers:{'content-type':'application/json'}}));
  await self.registration.showNotification(title, {body, icon:'/icon-192.png', badge:'/icon-192.png', tag, renotify:!quiet, silent:quiet, requireInteraction:tag === 'nuru-votd', data:{url}});   /* the verse stays until opened or swiped away */
})()));
self.addEventListener('notificationclick', e => { e.notification.close(); e.waitUntil((async () => {
  const url = (e.notification.data && e.notification.data.url) || '/', d = e.notification.data || {};
  if (d.mk) { try { await timeout(fetch('/api/mk/open', {method:'POST', headers:{'content-type':'application/json'}, body:JSON.stringify({ep:d.ep, id:d.mk})}), 3000); } catch (err) {} }
  /* v142: open in the installed app, not a browser tab. The app tells this helper which open windows are the installed app;
     those come first. A plain browser tab is used only when Nuru was never opened as an installed app on this phone. */
  const md = await readJ(await caches.open('nuru-votd'), '/modes.json', {apps:[], installed:false});
  const kind = url.includes('event=') ? 'event' : url.includes('journey=') ? 'journey' : url.includes('wc=') ? 'wc' : 'votd';
  const all = (await self.clients.matchAll({type:'window', includeUncontrolled:true})).filter(c => 'focus' in c);
  const apps = all.filter(c => md.apps.includes(c.id)), tabs = all.filter(c => !md.apps.includes(c.id));
  for (const c of [...apps, ...(md.installed ? [] : tabs)]) { try { c.postMessage({nuru:kind, url}); await c.focus(); return; } catch (err) {} }
  const abs = new URL(url, self.registration.scope).href;
  try { const w = await self.clients.openWindow(abs); if (w) return; } catch (err) {}
  for (const c of tabs) { try { c.postMessage({nuru:kind, url}); await c.focus(); return; } catch (err) {} }
})()); });
/* the app says whether this window is the installed app */
self.addEventListener('message', e => { const d = e.data || {}; if (d.nuru !== 'mode' || !e.source) return;
  e.waitUntil((async () => { const c = await caches.open('nuru-votd'), md = await readJ(c, '/modes.json', {apps:[], installed:false});
    const live = new Set((await self.clients.matchAll({type:'window', includeUncontrolled:true})).map(x => x.id));
    md.apps = md.apps.filter(id => live.has(id) && id !== e.source.id); if (d.standalone) { md.apps.push(e.source.id); md.installed = true; }
    await c.put('/modes.json', new Response(JSON.stringify(md), {headers:{'content-type':'application/json'}})); })()); });
