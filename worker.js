/* Nuru server on Cloudflare
   - Serves the website (index.html, privacy.html, terms.html) from the same Worker.
   - /api/... : sign-in with Google (or an emailed code when RESEND_API_KEY is set), each person's saved data,
     the shared community (posts, replies, likes, groups, group chat, shop listings, events, registrations, shop chats,
     profiles and follows) and photos.
   Storage: D1 database "DB" for accounts, shared items, photos and each person's saved app data. If an R2 bucket is bound
   as "MEDIA", photos and saved data go there instead (R2 needs a payment method on the Cloudflare account; D1 does not).
   Settings (wrangler.jsonc "vars"): GOOGLE_CLIENT_ID, ADMIN_EMAILS. Optional secrets: RESEND_API_KEY, MAIL_FROM. */

const MAX_ITEM = 300 * 1024, MAX_STATE = 1900 * 1024, MAX_PHOTO = 1900 * 1024, PAGE = 300;   // D1 keeps up to 2 MB in one row
const COLS = new Set(['post', 'listing', 'event', 'group', 'gmsg', 'reg', 'dm', 'profile', 'pay', 'report', 'site']);
const OWNER_FIELD = {post:'by', listing:'by', event:'by', group:'owner', gmsg:'by', reg:'user', dm:'from', profile:'handle', pay:'payer', report:'by', site:'by'};
const SESSION_DAYS = 60;

export default {
  async scheduled(event, env, ctx) { ctx.waitUntil((async () => { await schema(env); try { await pushDue(env); } catch (e) {} await maybeSweep(env); })()); },   // every 15 minutes: daily verse reminders; the tidy-up at most hourly
  async fetch(req, env, ctx) {
    const url = new URL(req.url);
    if (url.pathname === '/manifest.webmanifest') return manifest(req, env);
    if (!url.pathname.startsWith('/api/')) return env.ASSETS.fetch(req);
    if (req.method === 'OPTIONS') return new Response(null, {status:204, headers:cors(req)});
    try {
      if (!env.DB) return json({error:'not_configured'}, 503, req);
      await schema(env);
      if (ctx && ctx.waitUntil) ctx.waitUntil(maybeSweep(env).catch(() => {}));
      const res = await route(req, env, url, ctx);
      for (const [k, v] of Object.entries(cors(req))) res.headers.set(k, v);
      return res;
    } catch (e) {
      if (e instanceof Http) return json(e.body, e.status, req);
      console.error(e && e.stack || e);
      return json({error:'server_error'}, 500, req);
    }
  }
};

/* Samsung Internet puts a white box around a "maskable" icon on the opening screen. For Samsung Internet only,
   send the manifest without it: the opening screen then shows the logo on the same dark blue, as one piece. */
async function manifest(req, env) {
  const res = await env.ASSETS.fetch(req), ua = req.headers.get('user-agent') || '';
  if (!res.ok) return res;
  try {
    const m = await res.json(), origin = new URL(req.url).origin;
    m.related_applications = [{platform:'webapp', url:origin + '/manifest.webmanifest'}];   // lets Chrome tell Nuru it is already installed
    m.prefer_related_applications = false;
    m.scope ??= '/';                                                                   // v142: notifications and Nuru links open in the installed app
    m.display ??= 'standalone';
    m.launch_handler = {client_mode:['navigate-existing', 'auto']};
    m.handle_links = 'preferred';
    if (/SamsungBrowser/i.test(ua)) m.icons = (m.icons || []).filter(i => !/maskable/.test(i.purpose || ''));
    return new Response(JSON.stringify(m), {headers:{'content-type':'application/manifest+json', 'cache-control':'no-cache', 'vary':'user-agent'}});
  } catch (e) { return env.ASSETS.fetch(req); }
}
class Http { constructor(status, body) { this.status = status; this.body = typeof body === 'string' ? {error:body} : body; } }
const fail = (status, error) => { throw new Http(status, error); };
function cors(req) {
  const o = req.headers.get('origin');
  return o ? {'access-control-allow-origin':o, 'access-control-allow-headers':'authorization, content-type, x-nuru-admin', 'access-control-allow-methods':'GET, POST, PUT, DELETE, OPTIONS', 'vary':'origin'} : {};
}
const json = (o, status = 200) => new Response(JSON.stringify(o), {status, headers:{'content-type':'application/json; charset=utf-8', 'cache-control':'no-store'}});
const now = () => Date.now();
const rid = (n = 24) => { const b = crypto.getRandomValues(new Uint8Array(n)); return [...b].map(x => x.toString(36).padStart(2, '0')).join('').slice(0, n * 1.5 | 0); };
async function sha(s) { const d = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s)); return [...new Uint8Array(d)].map(x => x.toString(16).padStart(2, '0')).join(''); }
async function body(req, max = MAX_STATE) {
  const t = await req.text(); if (t.length > max) fail(413, 'too_large');
  try { return t ? JSON.parse(t) : {}; } catch (e) { fail(400, 'bad_json'); }
}
const clean = (s, n) => String(s ?? '').replace(/[\u0000-\u001f]/g, ' ').trim().slice(0, n);
const admins = env => String(env.ADMIN_EMAILS || '').toLowerCase().split(/[\s,]+/).filter(Boolean);   // the owners (super admins), set in wrangler.jsonc
async function roleOf(env, email, verified) {                            // 'owner' | 'admin' | null. Admins must have proven their email (Google)
  if (verified !== 1) return null; email = String(email || '').toLowerCase();
  if (admins(env).includes(email)) return 'owner';
  return (await env.DB.prepare(`SELECT 1 FROM admins WHERE email = ?`).bind(email).first()) ? 'admin' : null;
}
let REQ_IP = '';
async function audit(env, actor, action, target = '', detail = '') {
  try { await env.DB.prepare(`INSERT INTO audit (ts, actor, action, target, detail, ip) VALUES (?, ?, ?, ?, ?, ?)`)
    .bind(now(), String(actor || '').slice(0, 200), action, String(target || '').slice(0, 300), typeof detail === 'string' ? detail.slice(0, 1000) : JSON.stringify(detail).slice(0, 1000), REQ_IP).run(); } catch (e) {}
}

/* ---------- database ---------- */
let ready = false;
async function schema(env) {
  if (ready) return;
  await env.DB.batch([
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS users (id TEXT PRIMARY KEY, email TEXT UNIQUE NOT NULL, name TEXT, handle TEXT UNIQUE, dob TEXT, under13 INTEGER DEFAULT 0, created INTEGER, state_version INTEGER DEFAULT 0, banned INTEGER DEFAULT 0)`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS sessions (token TEXT PRIMARY KEY, user_id TEXT NOT NULL, expires INTEGER)`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS codes (email TEXT PRIMARY KEY, hash TEXT, expires INTEGER, tries INTEGER DEFAULT 0, name TEXT, dob TEXT, sent INTEGER)`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS items (col TEXT NOT NULL, id TEXT NOT NULL, owner TEXT NOT NULL, data TEXT, seq INTEGER NOT NULL, deleted INTEGER DEFAULT 0, vis TEXT DEFAULT 'public', party TEXT, scope TEXT, created INTEGER, PRIMARY KEY (col, id))`),
    env.DB.prepare(`CREATE INDEX IF NOT EXISTS items_seq ON items (seq)`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS reactions (col TEXT, id TEXT, handle TEXT, kind TEXT, PRIMARY KEY (col, id, handle, kind))`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS members (gid TEXT, handle TEXT, PRIMARY KEY (gid, handle))`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v INTEGER)`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS hits (k TEXT PRIMARY KEY, n INTEGER, until INTEGER)`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS blobs (k TEXT PRIMARY KEY, type TEXT, data BLOB, created INTEGER)`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS admins (email TEXT PRIMARY KEY, added_by TEXT, added_at INTEGER)`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS admin_pw (email TEXT PRIMARY KEY, hash TEXT, set_at INTEGER)`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS admin_keys (key TEXT PRIMARY KEY, user_id TEXT, expires INTEGER)`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS audit (id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER, actor TEXT, action TEXT, target TEXT, detail TEXT, ip TEXT)`),
    env.DB.prepare(`CREATE INDEX IF NOT EXISTS audit_ts ON audit (ts)`),
    env.DB.prepare(`INSERT OR IGNORE INTO meta (k, v) VALUES ('seq', 0)`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT)`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS push_subs (endpoint TEXT PRIMARY KEY, user_id TEXT, sub TEXT, at TEXT, tz TEXT, last_day TEXT, created INTEGER)`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS push_ev (endpoint TEXT, rid TEXT, user_id TEXT, at INTEGER, sent INTEGER DEFAULT 0, PRIMARY KEY (endpoint, rid))`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS push_jr (endpoint TEXT PRIMARY KEY, user_id TEXT, at TEXT, tz TEXT, done_day TEXT, sent_day TEXT)`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS wc_scores (week INTEGER, user_id TEXT, day INTEGER, score INTEGER, correct INTEGER, total INTEGER, at INTEGER, PRIMARY KEY (week, user_id, day))`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS push_wc (endpoint TEXT PRIMARY KEY, user_id TEXT, at TEXT, tz TEXT, sent_day TEXT)`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS wc_plan (week INTEGER PRIMARY KEY, data TEXT, by TEXT, updated INTEGER)`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS wc_awards (week INTEGER, user_id TEXT, rank INTEGER, sparks INTEGER, PRIMARY KEY (week, user_id))`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS wc_spend (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id TEXT, item TEXT, sparks INTEGER, at INTEGER)`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS push_loc (endpoint TEXT PRIMARY KEY, user_id TEXT, county TEXT, lat REAL, lng REAL, country TEXT, tz TEXT, mk_day TEXT, updated INTEGER)`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS mk_blast (id TEXT PRIMARY KEY, eid TEXT, n INTEGER, at INTEGER, title TEXT, body TEXT, county TEXT, lat REAL, lng REAL, online INTEGER, ends INTEGER, owner TEXT, state INTEGER DEFAULT 0, queued INTEGER DEFAULT 0, created INTEGER)`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS mk_q (endpoint TEXT, bid TEXT, pushed INTEGER DEFAULT 0, got INTEGER, opened INTEGER, PRIMARY KEY (endpoint, bid))`)
  ]);
  try { await env.DB.prepare(`ALTER TABLE push_wc ADD COLUMN weekend INTEGER DEFAULT 1`).run(); } catch (e) {}
  try { await env.DB.prepare(`ALTER TABLE push_wc ADD COLUMN sent_n INTEGER DEFAULT 0`).run(); } catch (e) {}
  if (!(await env.DB.prepare(`SELECT 1 FROM kv WHERE k = 'wcpts2'`).first().catch(() => null))) {   // the challenge's new points: recount this week's games once
    try { await env.DB.batch([env.DB.prepare(`UPDATE wc_scores SET score = 10 + 2 * correct WHERE week = ? AND day BETWEEN 1 AND 5`).bind(wcWeek(Date.now())), env.DB.prepare(`INSERT OR IGNORE INTO kv (k, v) VALUES ('wcpts2', '1')`)]); } catch (e) {} }
  for (const c of ['pw TEXT', 'verified INTEGER', 'handle_set INTEGER', 'handle_changed INTEGER', 'deleted_at INTEGER']) { try { await env.DB.prepare(`ALTER TABLE users ADD COLUMN ${c}`).run(); } catch (e) {} }   // email + password accounts
  await env.DB.prepare(`UPDATE users SET verified = 1 WHERE verified IS NULL AND pw IS NULL`).run();   // accounts made with Google or an email code
  ready = true;
}
async function nextSeq(env) { const r = await env.DB.prepare(`UPDATE meta SET v = v + 1 WHERE k = 'seq' RETURNING v`).first(); return r.v; }
async function limit(env, key, n, windowMs) {
  const t = now(), r = await env.DB.prepare(`SELECT n, until FROM hits WHERE k = ?`).bind(key).first();
  if (!r || r.until < t) { await env.DB.prepare(`INSERT OR REPLACE INTO hits (k, n, until) VALUES (?, 1, ?)`).bind(key, t + windowMs).run(); return; }
  if (r.n >= n) fail(429, 'too_many');
  await env.DB.prepare(`UPDATE hits SET n = n + 1 WHERE k = ?`).bind(key).run();
}

/* ---------- accounts ---------- */
function ageOf(dob) {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(dob || ''); if (!m) return null;
  const d = new Date(Date.UTC(+m[1], +m[2] - 1, +m[3])); if (isNaN(d) || d.getUTCDate() !== +m[3]) return null;
  const t = new Date(); let a = t.getUTCFullYear() - d.getUTCFullYear();
  if (t.getUTCMonth() < d.getUTCMonth() || (t.getUTCMonth() === d.getUTCMonth() && t.getUTCDate() < d.getUTCDate())) a--;
  return a;
}
const userOut = u => ({id:u.id, email:u.email, name:u.name, handle:u.handle, dob:u.under13 ? null : u.dob, under13:!!u.under13, handleSet:!!u.handle_set, handleChanged:u.handle_changed || 0});
async function freeHandle(env, base) {
  let h = (base || 'friend').toLowerCase().normalize('NFKD').replace(/[^a-z0-9_]/g, '').slice(0, 14) || 'friend';
  if (h.length < 3) h = (h + 'friend').slice(0, 8);
  for (let i = 0; i < 30; i++) {
    const c = i ? h + '_' + Math.floor(Math.random() * (i < 10 ? 1000 : 100000)) : h;
    if (!(await env.DB.prepare(`SELECT 1 FROM users WHERE handle = ?`).bind(c).first())) return c;
  }
  return h + '_' + rid(4);
}
/* ---------- usernames, like TikTok: unique, checked live, with Christian suggestions ---------- */
const HANDLE_RESERVED = new Set(['admin', 'admins', 'administrator', 'nuru', 'nuruapp', 'nuruofficial', 'support', 'help', 'helpdesk', 'moderator', 'mod', 'mods', 'official', 'team', 'staff', 'system', 'root', 'security',
  'jesus', 'christ', 'jesuschrist', 'god', 'yahweh', 'jehovah', 'holyspirit', 'thelord', 'lord', 'pope', 'bible', 'null', 'undefined', 'api', 'www', 'settings', 'login', 'signup', 'everyone']);
const HANDLE_BAD = /(fuck|shit|bitch|sexy|porn|xxx|nude|satan|devil|666|lucifer|witchcraft|nigg|whore|slut|pussy|bhang|cocaine|betting|casino|bastard|idiot|stupid)/i;
function handleRule(h) {
  if (h.length < 3) return 'Use at least 3 characters';
  if (h.length > 24) return 'Use 24 characters or fewer';
  if (!/^[a-z0-9._]+$/.test(h)) return 'Use only letters, numbers, underscores (_) and full stops (.)';
  if (!/^[a-z_]/.test(h)) return 'Start your username with a letter or _';
  if ((h.match(/[a-z]/g) || []).length < 3) return 'Use at least 3 letters, not only numbers';
  if (/\.\./.test(h) || h.endsWith('.')) return 'A full stop cannot be doubled or come last';
  if (HANDLE_RESERVED.has(h.replace(/[._\d]/g, ''))) return 'This username is reserved. Try another one';
  if (HANDLE_BAD.test(h)) return 'This username is not allowed on Nuru. Try another one';
  return '';
}
const CH_ADJ = ['blessed', 'faithful', 'joyful', 'humble', 'grateful', 'chosen', 'redeemed', 'graceful', 'hopeful', 'beloved', 'prayerful', 'anointed'];
const CH_NOUN = ['servant', 'disciple', 'pilgrim', 'lamb', 'light', 'vessel', 'shepherd', 'psalmist', 'worshipper', 'saint', 'olive', 'dove'];
const CH_TAG = ['psalm23', 'john316', 'prov35', 'isaiah4031', 'jer2911', 'phil413', 'rom828', 'josh19', 'matt514', 'gal522'];
async function suggestHandles(env, base, n = 6) {
  const pick = a => a[Math.floor(Math.random() * a.length)];
  const exact = String(base || '').trim().toLowerCase().replace(/^@/, '');
  if (/^[a-z0-9._]{3,18}$/.test(exact) && !/\s/.test(exact)) {                 // ideas built on exactly what the person typed
    const tries = new Set([`${exact}.${pick(CH_ADJ)}`, `${pick(CH_ADJ)}.${exact.replace(/^[._]+/, '')}`, `${exact}_${pick(CH_TAG)}`, `${exact}4christ`, `${exact}.${pick(CH_NOUN)}`, `${exact}_${Math.floor(Math.random() * 90 + 10)}`, `${exact}.ke`, `the.${exact.replace(/^[._]+/, '')}`]);
    const free = [];
    for (const h of tries) { if (free.length >= n) break; if (handleRule(h)) continue; if (!(await env.DB.prepare(`SELECT 1 FROM users WHERE handle = ?`).bind(h).first())) free.push(h); }
    if (free.length >= 3) return free;
  }
  let b = String(base || '').trim().split(/\s+/)[0].toLowerCase().normalize('NFKD').replace(/[^a-z]/g, '').slice(0, 12);
  if (b.length < 3) b = '';
  const out = new Set();
  for (let i = 0; i < 40 && out.size < n * 3; i++) {
    const r = Math.random(), a = pick(CH_ADJ), o = pick(CH_NOUN), t = pick(CH_TAG);
    out.add(b ? (r < .2 ? `${b}.${a}` : r < .4 ? `${a}.${b}` : r < .55 ? `${b}_${t}` : r < .7 ? `${b}4christ` : r < .85 ? `${b}.${o}` : `${a}_${b}`)
              : (r < .5 ? `${a}.${o}` : r < .8 ? `${a}_${o}${Math.floor(Math.random() * 90 + 10)}` : `${o}.${t}`));
  }
  const L = [...out].filter(h => !handleRule(h)), free = [];
  for (const h of L) { if (free.length >= n) break; if (!(await env.DB.prepare(`SELECT 1 FROM users WHERE handle = ?`).bind(h).first())) free.push(h); }
  return free;
}
/* a new username: everything the person owns moves with it */
const HANDLE_KEYS = new Set(['by', 'from', 'to', 'owner', 'user', 'handle', 'payer', 'members', 'admins', 'requests', 'with', 'h']);
async function moveHandle(env, from, to) {
  const swap = (v, k) => {
    if (typeof v === 'string') return HANDLE_KEYS.has(k) && v === from ? [to, true] : [v, false];
    if (Array.isArray(v)) { let ch = false; const a = v.map(x => { const [y, c] = swap(x, HANDLE_KEYS.has(k) ? k : ''); ch ||= c; return y; }); return [a, ch]; }
    if (v && typeof v === 'object') { let ch = false; const o = {}; for (const [kk, vv] of Object.entries(v)) { const [y, c] = swap(vv, kk); o[kk] = y; ch ||= c; } return [o, ch]; }
    return [v, false];
  };
  const rows = (await env.DB.prepare(`SELECT col, id, owner, data, created FROM items WHERE deleted = 0 AND (owner = ?1 OR data LIKE ?2)`).bind(from, `%"${from}"%`).all()).results;
  for (const r of rows) {
    let d; try { d = JSON.parse(r.data); } catch (e) { continue; }
    const [nd, ch] = swap(d, ''); if (!ch && r.owner !== from) continue;
    await writeItem(env, r.col, r.id, r.owner === from ? to : r.owner, nd, r.created);
  }
  await env.DB.batch([
    env.DB.prepare(`UPDATE OR IGNORE reactions SET handle = ? WHERE handle = ?`).bind(to, from),
    env.DB.prepare(`UPDATE OR IGNORE reactions SET id = ? WHERE col = 'profile' AND id = ?`).bind(to, from),
    env.DB.prepare(`UPDATE OR IGNORE members SET handle = ? WHERE handle = ?`).bind(to, from),
    env.DB.prepare(`UPDATE items SET owner = ? WHERE owner = ? AND deleted = 1`).bind(to, from)]);
}
/* passwords: PBKDF2-SHA256, 100,000 rounds, a random salt per account */
const b64 = a => btoa(String.fromCharCode(...new Uint8Array(a))), unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
async function pwHash(pw, salt = crypto.getRandomValues(new Uint8Array(16)), n = 100000) {
  const k = await crypto.subtle.importKey('raw', new TextEncoder().encode(pw), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({name:'PBKDF2', hash:'SHA-256', salt, iterations:n}, k, 256);
  return `pbkdf2$${n}$${b64(salt)}$${b64(bits)}`;
}
async function pwCheck(pw, stored) {
  const [, n, salt] = String(stored || '').split('$'); if (!n || !salt) return false;
  const a = await pwHash(pw, unb64(salt), +n); if (a.length !== stored.length) return false;
  let d = 0; for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ stored.charCodeAt(i); return d === 0;
}
const pwOk = pw => typeof pw === 'string' && pw.length >= 8 && pw.length <= 128 && /[A-Za-z]/.test(pw) && /\d/.test(pw);
const emailOk = e => /^[^@\s]+@[^@\s]+\.[^@\s]{2,}$/.test(e) && e.length <= 200;
async function newSession(env, u) {
  const token = rid(32);
  await env.DB.prepare(`INSERT INTO sessions (token, user_id, expires) VALUES (?, ?, ?)`).bind(await sha(token), u.id, now() + SESSION_DAYS * 864e5).run();
  return {token, user:userOut(u), admin:!!(await roleOf(env, u.email, u.verified)), role:await roleOf(env, u.email, u.verified)};
}
async function createUser(env, email, name, dob, extra = {}) {
  const age = ageOf(dob);
  if (age === null || age > 120) fail(400, 'invalid_dob');
  if (age < 5) fail(400, 'dob_too_young');
  const u = {id:'u' + rid(12), email, name:clean(name || email.split('@')[0], 60), handle:await freeHandle(env, name || email.split('@')[0]), dob:age < 13 ? null : dob, under13:age < 13 ? 1 : 0, created:now(), pw:extra.pw || null, verified:extra.verified ? 1 : 0};
  await env.DB.prepare(`INSERT INTO users (id, email, name, handle, dob, under13, created, pw, verified) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`).bind(u.id, u.email, u.name, u.handle, u.dob, u.under13, u.created, u.pw, u.verified).run();
  await putProfile(env, u);
  return u;
}
/* ---------- deleting an account, and changing your mind ----------
   Deleting hides everything at once. For 30 days, signing in with the same email asks:
   bring my account back, or start fresh as a new member. After 30 days it is erased for good. */
const UNDO_MS = 30 * 864e5;
async function purgeUser(env, u) {                                       // erase for good
  const h = u.handle;
  for (const r of (await env.DB.prepare(`SELECT col, id FROM items WHERE owner = ? AND col != 'pay' AND (deleted = 0 OR data IS NOT NULL)`).bind(h).all()).results)
    await env.DB.prepare(`UPDATE items SET data = NULL, deleted = 1, seq = ? WHERE col = ? AND id = ?`).bind(await nextSeq(env), r.col, r.id).run();
  await env.DB.batch([
    env.DB.prepare(`DELETE FROM reactions WHERE handle = ? OR (col = 'profile' AND id = ?)`).bind(h, h),
    env.DB.prepare(`DELETE FROM members WHERE handle = ?`).bind(h),
    env.DB.prepare(`DELETE FROM sessions WHERE user_id = ?`).bind(u.id),
    env.DB.prepare(`DELETE FROM users WHERE id = ?`).bind(u.id)
  ]);
  await store.delPrefix(env, `p/${u.id}/`); await store.delPrefix(env, `v/${u.id}/`); await store.delPrefix(env, `state/${u.id}.json`); await store.delPrefix(env, `state/${u.id}.bak`);
}
async function softDelete(env, u) {                                      // hidden now, kept 30 days in case they change their mind
  await env.DB.prepare(`UPDATE users SET deleted_at = ? WHERE id = ?`).bind(now(), u.id).run();
  await env.DB.prepare(`DELETE FROM sessions WHERE user_id = ?`).bind(u.id).run();
  for (const r of (await env.DB.prepare(`SELECT col, id FROM items WHERE owner = ? AND deleted = 0 AND col != 'pay'`).bind(u.handle).all()).results)
    await env.DB.prepare(`UPDATE items SET deleted = 1, seq = ? WHERE col = ? AND id = ?`).bind(await nextSeq(env), r.col, r.id).run();
}
async function restoreUser(env, u) {
  await env.DB.prepare(`UPDATE users SET deleted_at = NULL WHERE id = ?`).bind(u.id).run();
  for (const r of (await env.DB.prepare(`SELECT col, id FROM items WHERE owner = ? AND deleted = 1 AND data IS NOT NULL`).bind(u.handle).all()).results)
    await env.DB.prepare(`UPDATE items SET deleted = 0, seq = ? WHERE col = ? AND id = ?`).bind(await nextSeq(env), r.col, r.id).run();
  await audit(env, u.email, 'account_restored', '@' + u.handle, '');
}
/* signing in to an email whose account was deleted: ask first (409 account_deleted), then do what they chose */
async function deletedChoice(env, email, choice) {
  const u = await env.DB.prepare(`SELECT * FROM users WHERE email = ?`).bind(email).first();
  if (!u || !u.deleted_at) return null;
  if (now() - u.deleted_at > UNDO_MS) { await purgeUser(env, u); return {fresh:true, name:u.name, dob:u.dob, pw:u.pw}; }
  if (choice === 'restore') { await restoreUser(env, u); return null; }
  if (choice === 'fresh') { await purgeUser(env, u); await audit(env, email, 'account_started_fresh', email, ''); return {fresh:true, name:u.name, dob:u.dob, pw:u.pw}; }
  throw new Http(409, {error:'account_deleted', name:u.name, deleted_at:u.deleted_at, until:u.deleted_at + UNDO_MS});
}
async function purgeOld(env) { for (const u of (await env.DB.prepare(`SELECT * FROM users WHERE deleted_at IS NOT NULL AND deleted_at < ?`).bind(now() - UNDO_MS).all()).results) await purgeUser(env, u); }
/* Google or an emailed code: the email is proven. Find or create the account, then open a session.
   A password someone set on this email without proving it stops working here, so nobody keeps a way into it. */
async function signIn(env, email, name, dob, choice) {
  email = String(email).toLowerCase().trim();
  const was = await deletedChoice(env, email, choice); if (was?.fresh && !dob) dob = was.dob || '';
  let u = await env.DB.prepare(`SELECT * FROM users WHERE email = ?`).bind(email).first();
  if (u && u.verified !== 1) {
    await env.DB.batch([env.DB.prepare(`UPDATE users SET verified = 1, pw = NULL WHERE id = ?`).bind(u.id), env.DB.prepare(`DELETE FROM sessions WHERE user_id = ?`).bind(u.id)]);
    u.verified = 1; u.pw = null;
  }
  if (!u) {
    if (!dob) throw new Http(428, {error:'need_birthday', name:clean(name, 60)});   // new account: the app asks "When's your birthday?" then tries again
    u = await createUser(env, email, name, dob, {verified:true});
    await audit(env, email, 'sign_up', email, 'Google or email code');
  } else await audit(env, email, 'sign_in', email, 'Google or email code');
  if (u.banned) { await audit(env, email, 'sign_in_blocked', email, 'banned'); fail(403, 'banned'); }
  return newSession(env, u);
}
async function auth(req, env) {
  const t = (req.headers.get('authorization') || '').replace(/^Bearer\s+/i, '');
  if (!t) fail(401, 'signed_out');
  const r = await env.DB.prepare(`SELECT u.* FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token = ? AND s.expires > ? AND u.deleted_at IS NULL`).bind(await sha(t), now()).first();
  if (!r) fail(401, 'signed_out');
  if (r.banned) fail(403, 'banned');
  r.role = await roleOf(env, r.email, r.verified);
  r.admin = false;                                                       // admin powers need the role AND an unlocked admin password (30 minutes, renewed while used)
  const k = req.headers.get('x-nuru-admin');
  if (r.role && k) {
    const hk = await sha(k), a = await env.DB.prepare(`SELECT expires FROM admin_keys WHERE key = ? AND user_id = ?`).bind(hk, r.id).first();
    if (a && a.expires > now()) { r.admin = true; if (a.expires - now() < 25 * 6e4) await env.DB.prepare(`UPDATE admin_keys SET expires = ? WHERE key = ?`).bind(now() + 30 * 6e4, hk).run(); }
  }
  r.actor = r.email;
  return r;
}

/* Google: the app sends the access token Google gave it; we check it was issued to Nuru and read the verified email */
async function google(env, token) {
  const get = async (u, o) => { try { return await (await fetch(u, o)).json(); } catch (e) { fail(502, 'google_unreachable'); } };
  const ti = await get('https://oauth2.googleapis.com/tokeninfo?access_token=' + encodeURIComponent(token));
  const want = String(env.GOOGLE_CLIENT_ID || '');
  if (!ti || ti.error || !want || (ti.aud !== want && ti.azp !== want)) fail(401, 'google_failed');
  const ui = await get('https://openidconnect.googleapis.com/v1/userinfo', {headers:{authorization:'Bearer ' + token}});
  if (!ui || !ui.email) fail(401, 'google_failed');
  if (ui.email_verified === false || ui.email_verified === 'false') fail(401, 'email_unverified');
  return ui;
}

/* emailed 6-digit codes (only when an email service is set up) */
async function sendCode(env, email, code) {
  const r = await fetch('https://api.resend.com/emails', {method:'POST', headers:{authorization:'Bearer ' + env.RESEND_API_KEY, 'content-type':'application/json'},
    body:JSON.stringify({from:env.MAIL_FROM || 'Nuru <onboarding@resend.dev>', to:[email], subject:`${code} is your Nuru sign-in code`,
      text:`Your Nuru sign-in code is ${code}. It works for 10 minutes. If you did not ask for it, you can ignore this email.`,
      html:`<div style="font-family:system-ui,sans-serif;font-size:16px;color:#221C35"><p>Your Nuru sign-in code is</p><p style="font-size:32px;font-weight:800;letter-spacing:6px">${code}</p><p>It works for 10 minutes. If you did not ask for it, you can ignore this email.</p></div>`})});
  if (!r.ok) fail(502, 'email_failed');
}

/* ---------- photos and saved data: R2 when bound, otherwise D1 ---------- */
const store = {
  async put(env, k, data, type) {
    if (env.MEDIA) return env.MEDIA.put(k, data, {httpMetadata:{contentType:type, cacheControl:type.startsWith('image/') ? 'public, max-age=31536000, immutable' : 'no-store'}});
    const bytes = typeof data === 'string' ? new TextEncoder().encode(data) : new Uint8Array(data);
    await env.DB.prepare(`INSERT OR REPLACE INTO blobs (k, type, data, created) VALUES (?, ?, ?, ?)`).bind(k, type, bytes, now()).run();
  },
  async get(env, k) {                                       // -> {type, bytes} | null
    if (env.MEDIA) { const o = await env.MEDIA.get(k); return o ? {type:o.httpMetadata?.contentType || '', bytes:new Uint8Array(await o.arrayBuffer())} : null; }
    const r = await env.DB.prepare(`SELECT type, data FROM blobs WHERE k = ?`).bind(k).first();
    return r ? {type:r.type, bytes:new Uint8Array(r.data)} : null;
  },
  async text(env, k) { const o = await this.get(env, k); return o ? new TextDecoder().decode(o.bytes) : null; },
  async delPrefix(env, prefix) {
    if (env.MEDIA) { let c; do { const l = await env.MEDIA.list({prefix, cursor:c}); if (l.objects.length) await env.MEDIA.delete(l.objects.map(o => o.key)); c = l.truncated ? l.cursor : null; } while (c); return; }
    await env.DB.prepare(`DELETE FROM blobs WHERE k LIKE ?`).bind(prefix.replace(/[%_]/g, '') + '%').run();
  }
};
const IMG = {'image/jpeg':'jpg', 'image/png':'png', 'image/webp':'webp', 'image/gif':'gif'};
async function upload(req, env, u) {
  await limit(env, 'up:' + u.id, 120, 36e5);
  const type = (req.headers.get('content-type') || '').split(';')[0].trim().toLowerCase();
  if (!IMG[type]) fail(415, 'not_an_image');
  const buf = await req.arrayBuffer(); if (!buf.byteLength) fail(400, 'empty'); if (buf.byteLength > MAX_PHOTO) fail(413, 'too_large');
  const key = `p/${u.id}/${rid(16)}.${IMG[type]}`;
  await store.put(env, key, buf, type);
  return json({url:new URL(req.url).origin + '/api/media/' + key});
}
/* videos in community posts: sent in pieces of up to 1.5 MB (one database row each), joined again when watched.
   Up to 20 MB per video. Seeking works (the phone asks for parts of the video). */
const VID = {'video/mp4':'mp4', 'video/webm':'webm', 'video/quicktime':'mov', 'video/3gpp':'3gp'}, VCHUNK = 1536 * 1024, VMAX = 20 * 1024 * 1024;
async function uploadVideo(req, env, u, url) {
  const id = url.searchParams.get('id') || '', i = +url.searchParams.get('i'), n = +url.searchParams.get('n'), size = +url.searchParams.get('size');
  const type = (url.searchParams.get('type') || '').toLowerCase(), ext = VID[type];
  if (!/^[\w-]{8,40}$/.test(id) || !ext || !(n >= 1 && n <= Math.ceil(VMAX / VCHUNK)) || !(i >= 0 && i < n) || !(size > 0 && size <= VMAX)) fail(400, 'bad_video');
  if (i === 0) await limit(env, 'vu:' + u.id, 30, 864e5);
  const buf = await req.arrayBuffer(); if (!buf.byteLength || buf.byteLength > VCHUNK) fail(413, 'too_large');
  const key = `v/${u.id}/${id}.${ext}`;
  await store.put(env, `${key}.${i}`, buf, 'application/octet-stream');
  if (i < n - 1) return json({ok:true});
  for (let j = 0; j < n - 1; j++) if (!(await env.DB.prepare(`SELECT 1 FROM blobs WHERE k = ?`).bind(`${key}.${j}`).first()) && !env.MEDIA) fail(409, 'missing_part');
  await store.put(env, key, JSON.stringify({n, size, type}), 'application/json');
  return json({url:new URL(req.url).origin + '/api/media/' + key});
}
async function videoOut(env, key, req) {
  const meta = await store.text(env, key); if (!meta) fail(404, 'not_found');
  const {n, size, type} = JSON.parse(meta), rg = /bytes=(\d*)-(\d*)/.exec(req.headers.get('range') || '');
  let a = 0, b = size - 1;
  if (rg) { if (rg[1] === '' && rg[2] !== '') { a = Math.max(0, size - +rg[2]); } else { a = +rg[1] || 0; if (rg[2] !== '') b = Math.min(size - 1, +rg[2]); } }
  if (rg && rg[2] === '') b = Math.min(size - 1, a + 4 * VCHUNK - 1);                // open-ended: send a few pieces at a time
  if (a > b || a >= size) return new Response(null, {status:416, headers:{'content-range':`bytes */${size}`}});
  const out = new Uint8Array(b - a + 1);
  for (let j = Math.floor(a / VCHUNK); j <= Math.min(n - 1, Math.floor(b / VCHUNK)); j++) {
    const o = await store.get(env, `${key}.${j}`); if (!o) fail(404, 'not_found');
    const s0 = j * VCHUNK, from = Math.max(a, s0) - s0, to = Math.min(b, s0 + o.bytes.length - 1) - s0;
    out.set(o.bytes.subarray(from, to + 1), Math.max(a, s0) - a);
  }
  return new Response(out, {status:rg ? 206 : 200, headers:{'content-type':type, 'accept-ranges':'bytes', 'content-length':String(out.length), ...(rg ? {'content-range':`bytes ${a}-${b}/${size}`} : {}), 'cache-control':'public, max-age=31536000, immutable', 'x-content-type-options':'nosniff'}});
}
async function media(env, key, req) {
  if (/^v\/[\w-]+\/[\w-]+\.(mp4|webm|mov|3gp)$/.test(key)) return videoOut(env, key, req);
  if (!/^p\/[\w-]+\/[\w-]+\.(jpg|png|webp|gif)$/.test(key)) fail(404, 'not_found');
  const o = await store.get(env, key); if (!o) fail(404, 'not_found');
  return new Response(o.bytes, {headers:{'content-type':o.type || 'image/jpeg', 'cache-control':'public, max-age=31536000, immutable', 'x-content-type-options':'nosniff'}});
}

/* ---------- shared items ---------- */
function visOf(col, d, owner) {                     // who can see an item: [vis, party, scope]
  if (col === 'pay' || col === 'report') return ['review', null, null];   // M-Pesa payments and reports: the person and admins only
  if (col === 'site') return ['public', null, null];                 // Admin Studio settings everyone's app follows
  if (col === 'listing') return [['live', 'sold', 'active'].includes(d.status) ? 'public' : 'review', null, null];
  if (col === 'event') return [d.status === 'draft' || d.visibility === 'private' ? 'private' : 'public', null, null];
  if (col === 'gmsg') return ['group', null, String(d.gid || '')];
  if (col === 'post' && d.groupId) return ['group', null, String(d.groupId)];
  if (col === 'dm') return ['private', String(d.to || ''), null];
  if (col === 'reg') return ['private', String(d.host || ''), null];
  return ['public', null, null];
}
async function getItem(env, col, id) {
  const r = await env.DB.prepare(`SELECT * FROM items WHERE col = ? AND id = ?`).bind(col, id).first();
  if (r && r.data) r.d = JSON.parse(r.data); return r;
}
async function writeItem(env, col, id, owner, d, created) {
  const [vis, party, scope] = visOf(col, d, owner), seq = await nextSeq(env);
  if (col === 'post' && d.groupId) {               // posts in a public group stay public
    const g = await getItem(env, 'group', String(d.groupId)); if (!g || !g.d || g.d.privacy !== 'private') { await env.DB.prepare(`INSERT INTO items (col, id, owner, data, seq, deleted, vis, party, scope, created) VALUES (?, ?, ?, ?, ?, 0, 'public', NULL, NULL, ?) ON CONFLICT (col, id) DO UPDATE SET owner = excluded.owner, data = excluded.data, seq = excluded.seq, deleted = 0, vis = 'public', party = NULL, scope = NULL`).bind(col, id, owner, JSON.stringify(d), seq, created || now()).run(); return seq; }
  }
  await env.DB.prepare(`INSERT INTO items (col, id, owner, data, seq, deleted, vis, party, scope, created) VALUES (?, ?, ?, ?, ?, 0, ?, ?, ?, ?)
    ON CONFLICT (col, id) DO UPDATE SET owner = excluded.owner, data = excluded.data, seq = excluded.seq, deleted = 0, vis = excluded.vis, party = excluded.party, scope = excluded.scope`)
    .bind(col, id, owner, JSON.stringify(d), seq, vis, party, scope, created || now()).run();
  return seq;
}
async function bump(env, col, id, d) { await env.DB.prepare(`UPDATE items SET data = ?, seq = ? WHERE col = ? AND id = ?`).bind(JSON.stringify(d), await nextSeq(env), col, id).run(); }
async function putProfile(env, u, extra) {
  const old = await getItem(env, 'profile', u.id), d = {...(old?.d || {}), ...(extra || {}), handle:u.handle, name:u.name};
  d.followers = (await env.DB.prepare(`SELECT COUNT(*) n FROM reactions WHERE col = 'profile' AND id = ? AND kind = 'follow'`).bind(u.handle).first()).n;
  d.following = (await env.DB.prepare(`SELECT COUNT(*) n FROM reactions WHERE col = 'profile' AND handle = ? AND kind = 'follow'`).bind(u.handle).first()).n;
  await writeItem(env, 'profile', u.id, u.handle, d);
}
async function isGroupAdmin(env, gid, h) { const g = await getItem(env, 'group', gid); return !!(g && g.d && (g.d.owner === h || (g.d.admins || []).includes(h))); }
async function syncMembers(env, gid, list) {
  await env.DB.prepare(`DELETE FROM members WHERE gid = ?`).bind(gid).run();
  const L = [...new Set((list || []).map(String))].slice(0, 5000);
  for (let i = 0; i < L.length; i += 50) await env.DB.batch(L.slice(i, i + 50).map(h => env.DB.prepare(`INSERT OR IGNORE INTO members (gid, handle) VALUES (?, ?)`).bind(gid, h)));
}
const hasBigImage = o => { let bad = false; const walk = v => { if (bad || !v) return; if (typeof v === 'string') { if (v.startsWith('data:') && v.length > 200000) bad = true; } else if (typeof v === 'object') for (const k in v) walk(v[k]); }; walk(o); return bad; };
const paidOrSupport = d => !!((d.tickets || []).some(t => +t.price > 0) || (d.support && d.support.on) || d.regType === 'paid');

async function putSite(env, u, data) {
  if (!u.admin) fail(403, 'not_admin');
  const old = await getItem(env, 'site', 'mod'), was = old?.d || {}, d = {...data, by:'site'};
  const before = new Set(was.banned || []), after = new Set(d.banned || []);
  for (const h of after) if (!before.has(h)) { const t = await env.DB.prepare(`SELECT id FROM users WHERE handle = ?`).bind(h).first();
    if (t) await env.DB.batch([env.DB.prepare(`UPDATE users SET banned = 1 WHERE id = ?`).bind(t.id), env.DB.prepare(`DELETE FROM sessions WHERE user_id = ?`).bind(t.id)]);
    await audit(env, u.actor, 'ban', '@' + h); }
  for (const h of before) if (!after.has(h)) { await env.DB.prepare(`UPDATE users SET banned = 0 WHERE handle = ?`).bind(h).run(); await audit(env, u.actor, 'unban', '@' + h); }
  const changed = Object.keys({...was, ...d}).filter(k => !['banned', 'by', 'id'].includes(k) && JSON.stringify(was[k]) !== JSON.stringify(d[k]));
  if (changed.length) await audit(env, u.actor, 'studio_settings', changed.join(', '));
  await writeItem(env, 'site', 'mod', 'site', d, old?.created);
}
/* ---------- automatic listing review ----------
   Every listing is checked the moment it is saved. Clean listings go live at once;
   anything that breaks the shop rules is rejected with a reason the seller can fix;
   only unclear cases wait for a person. */
const LISTING_BANNED = [
  [/\b(guns?|pistols?|rifles?|firearms?|ammunition|ammo|bullets?|grenades?|explosives?|machetes? for sale|tasers?|pepper spray)\b/i, 'Weapons are not allowed on Nuru'],
  [/\b(weed|bhang|marijuana|cannabis|cocaine|heroin|meth|mira+a|khat|muguka|kush|edibles|psychedelics?|shrooms|lsd|ecstasy|mdma|codeine syrup|tramadol)\b/i, 'Drugs are not allowed on Nuru'],
  [/\b(beers?|wines?|whisk(e)?y|vodka|gin|brandy|liquor|alcohol|chang'?aa|busaa|spirits? drink|cigarettes?|cigars?|tobacco|shisha|hookah|vapes?|e-?cig(arette)?s?)\b/i, 'Alcohol and tobacco are not allowed on Nuru'],
  [/\b(betting|bet slips?|sure ?bets?|jackpot tips|casino|gambling|lottery tickets?|fixed matches)\b/i, 'Betting and gambling are not allowed on Nuru'],
  [/\b(porn|xxx|nude|nudes|sex ?toys?|adult toys?|escort|hookup|onlyfans|lingerie models?)\b/i, 'Adult content is not allowed on Nuru'],
  [/\b(tarot|horoscopes?|astrology|ouija|witchcraft|charms? for luck|love portions?|love potions?|spell ?casters?|occult|black magic|juju|uganga|mganga)\b/i, 'Occult items are not allowed on Nuru'],
  [/\b(replica|fake (id|ids|passport|certificates?|money|notes)|counterfeit|first copy|clone (phone|watch|bag))\b/i, 'Counterfeit or fake items are not allowed on Nuru'],
  [/\b(get rich quick|double your money|investment scheme|forex signals|pyramid|ponzi|crypto doubling|loans? without)\b/i, 'Money schemes are not allowed on Nuru'],
];
const LISTING_HOLD = [
  [/https?:\/\/|www\.|\.(com|net|org|co\.ke|ly)\b/i, 'Links in a listing are checked by a person first'],
  [/\b(deposit first|send (money|cash) first|pay before (viewing|delivery)|advance payment)\b/i, 'Asking for money before delivery is checked by a person first'],
];
/* listing fees: a seller's first listing is free for its first 14 days. After that, a listing pass ($0.5, about KSh 65)
   lets them list as many items as they like for 14 days. Passes paid back to back add up. Older per-item fees still count. */
const PASS_DAYS = 14, PASS_MS = PASS_DAYS * 864e5, PASS_MIN_KES = 50;
async function passEnd(env, h) {
  const rows = (await env.DB.prepare(`SELECT created FROM items WHERE col = 'pay' AND owner = ? AND deleted = 0 AND COALESCE(json_extract(data, '$.status'), 'pending') <> 'rejected'
    AND json_extract(data, '$.plan.kind') = 'pass14' AND COALESCE(json_extract(data, '$.amount'), 0) >= ? ORDER BY created ASC`).bind(h, PASS_MIN_KES).all()).results;
  let end = 0; for (const r of rows) end = Math.max(r.created, end) + PASS_MS;
  return end;
}
/* v101 seller plans: Individual (1 listing, free for 14 days), Business Starter $1.99 (up to 50 listings), Growth $7.99 (up to 250),
   Enterprise $19.99 (unlimited), each for 30 days. Without a plan, each extra item costs $0.5 for 14 days. Older passes still count. */
const USD_KES = 129, PLAN_MS = 30 * 864e5;
const PLAN101 = {starter:{usd:1.99, limit:50}, growth:{usd:7.99, limit:250}, enterprise:{usd:19.99, limit:Infinity}};
const ITEM_USD = 0.5, PROMO101 = {listing:{7:1, 30:3}, shop:{30:5}, event:{7:2, 30:3}};
const minKes = usd => Math.floor(usd * USD_KES * 0.95);
async function paysOf(env, h, kind) {
  const rows = (await env.DB.prepare(`SELECT created, data FROM items WHERE col = 'pay' AND owner = ? AND deleted = 0
    AND COALESCE(json_extract(data, '$.status'), 'pending') NOT IN ('rejected', 'duplicate', 'awaiting', 'failed') AND json_extract(data, '$.plan.kind') = ? ORDER BY created ASC, rowid ASC`).bind(h, kind).all()).results;
  const out = []; for (const r of rows) { try { out.push({created:r.created, d:JSON.parse(r.data)}); } catch (e) {} } return out;
}
async function planNow(env, h) {
  let end = 0, tier = null;
  for (const x of await paysOf(env, h, 'plan101')) { const t = PLAN101[x.d.plan?.tier]; if (!t || (+x.d.amount || 0) < minKes(t.usd)) continue; end = Math.max(x.created, end) + PLAN_MS; tier = x.d.plan.tier; }
  return end > now() && tier ? {tier, end, limit:PLAN101[tier].limit} : null;
}
/* everything that decides whether a seller's listings may show, worked out once */
async function coverage(env, h) {
  const t = now();
  const first = await env.DB.prepare(`SELECT id, created FROM items WHERE col = 'listing' AND owner = ? ORDER BY created ASC, rowid ASC LIMIT 1`).bind(h).first();
  const pass = await passEnd(env, h);
  const q = `SELECT 1 FROM items WHERE col = 'pay' AND owner = ? AND deleted = 0 AND COALESCE(json_extract(data, '$.status'), 'pending') NOT IN ('rejected', 'duplicate', 'awaiting', 'failed')`;
  const tier = !!(await env.DB.prepare(q + ` AND json_extract(data, '$.plan.kind') = 'tier' AND created > ?`).bind(h, t - 30 * 864e5).first());
  const plan = await planNow(env, h);
  const rows = (await env.DB.prepare(`SELECT id, created FROM items WHERE col = 'listing' AND owner = ? AND deleted = 0 ORDER BY created ASC, rowid ASC`).bind(h).all()).results;
  const live = rows.map(r => r.id);
  const items = {}, credits = [];
  for (const x of await paysOf(env, h, 'item101')) { if ((+x.d.amount || 0) < minKes(ITEM_USD)) continue;
    if (x.d.plan?.credit) { credits.push(x.created); continue; }                         // paid before posting: covers the next new item
    const id = String(x.d.plan?.listingId || ''); if (id) items[id] = Math.max(x.created, items[id] || 0) + PASS_MS; }
  for (const x of await paysOf(env, h, 'extra_listing')) { const id = String(x.d.plan?.listingId || ''); if (id && x.created > t - PASS_MS) items[id] = Math.max(items[id] || 0, x.created + PASS_MS); }
  const base = id => {
    if (!first || (first.id === id && t < first.created + PASS_MS)) return true;           // the first listing: free for 14 days
    if (t < pass || tier) return true;                                                     // older passes and plans
    if (plan) { let i = live.indexOf(id); if (i < 0) i = live.length; if (i < plan.limit) return true; }   // inside the plan's limit
    return t < (items[id] || 0);                                                           // the item's own 14-day fee
  };
  /* each prepaid fee goes to the first new item posted after it (10 minutes' leeway for clocks), and lasts 14 days from then */
  const viaCredit = {}, used = new Set(); let spare = 0;
  for (const c of credits) {
    const r = rows.find(r => !used.has(r.id) && !base(r.id) && r.created >= c - 6e5);
    if (r) { used.add(r.id); viaCredit[r.id] = Math.max(c, r.created) + PASS_MS; } else if (t < c + PASS_MS) spare++;
  }
  return id => {
    if (base(id)) return true;
    if (viaCredit[id]) return t < viaCredit[id];
    return !live.includes(id) && spare > 0;                                               // a new item, paid for in advance
  };
}
async function listingPaid(env, h, id) { return (await coverage(env, h))(id); }
/* paid promotions: how long each listing, the whole shop, or an event is featured */
/* event marketing packages (v133): days and default price in USD; admins can change the prices in the app (site settings) */
const MK_DEF = {spot:[7, 3], reach:[14, 10], full:[30, 25]}, MK_IDX = {spot:0, reach:1, full:2}, MK_RANK = {spot:1, reach:2, full:3};
function codeUsd(site, usd, promo, scope){
  if (promo) { const k = (site.codes || []).find(c => String(c.code).toUpperCase() === String(promo).toUpperCase() && c.active !== false && (!c.scope || c.scope === 'all' || c.scope === scope));
    if (k) usd = k.price != null && k.price !== '' ? Math.min(usd, +k.price) : Math.max(0, usd * (1 - (+k.pct || 0) / 100)); }
  return usd;
}
function mkUsd(site, pl){
  const p = site.prices?.mk, i = MK_IDX[pl.pkg]; const usd = p && p[i] != null && p[i] !== '' && +p[i] >= 0 ? +p[i] : MK_DEF[pl.pkg][1];
  return codeUsd(site, usd, pl.promo, 'mk');
}
/* Church Pro (v139): a monthly or yearly plan for churches and ministries. Its windows come from the payments, like the other plans;
   the ✔ Verified badge needs a payment an admin has confirmed. */
const PRO_DEF = {month:[30, 10], year:[365, 100]};
async function proNow(env, h){
  let site = null, end = 0; const wins = [];
  for (const x of await paysOf(env, h, 'pro139')) {
    const pl = x.d.plan || {}, D = PRO_DEF[pl.cycle]; if (!D || +pl.days !== D[0]) continue;
    site ||= (await getItem(env, 'site', 'mod'))?.d || {};
    const p = site.prices?.pro, i = pl.cycle === 'year' ? 1 : 0, base = p && p[i] != null && p[i] !== '' && +p[i] >= 0 ? +p[i] : D[1];
    if ((+x.d.amount || 0) < minKes(codeUsd(site, base, pl.promo, 'pro'))) continue;
    const st = Math.max(x.created, end); end = st + D[0] * 864e5; wins.push({s:st, e:end, ok:x.d.status === 'confirmed'});
  }
  const t = now(), cur = wins.filter(w => w.s <= t && w.e > t);
  return {end:end > t ? end : 0, ok:end > t && (cur.some(w => w.ok) || wins.some(w => w.ok && w.e > t - 864e5)), wins};
}
const proSet = (d, pr) => { if (pr.end) { d.proUntil = pr.end; d.proOk = !!pr.ok; } else { delete d.proUntil; delete d.proOk; } };
async function promoEnds(env, h) {
  const ends = {}, wins = {}, freeUsed = []; let site = null, pro = null;
  for (const x of await paysOf(env, h, 'promo101')) {
    const pl = x.d.plan || {}; let ok = false;
    if (pl.target === 'event' && pl.pkg === 'spot' && pl.pro) {               // Church Pro: one free 7-day Spotlight in each 30 days of the plan
      pro ||= await proNow(env, h); ok = !!pl.id && +pl.days === 7 && pro.wins.some(w => w.s <= x.created && w.e > x.created) && !freeUsed.some(t0 => x.created - t0 < 30 * 864e5);
      if (ok) freeUsed.push(x.created); }
    else if (pl.target === 'event' && MK_DEF[pl.pkg]) { site ||= (await getItem(env, 'site', 'mod'))?.d || {}; ok = !!pl.id && +pl.days === MK_DEF[pl.pkg][0] && (+x.d.amount || 0) >= minKes(mkUsd(site, pl)); }
    else { const price = (PROMO101[pl.target] || {})[pl.days]; ok = !!price && !!pl.id && (+x.d.amount || 0) >= minKes(price); }
    if (!ok) continue;
    const k = pl.target + ':' + pl.id, st = Math.max(x.created, ends[k] || 0); ends[k] = st + pl.days * 864e5;
    (wins[k] ||= []).push({s:st, e:ends[k], pk:MK_DEF[pl.pkg] ? pl.pkg : 'spot'});
  }
  const t = now(), mk = {};
  for (const [k, L] of Object.entries(wins)) { const act = L.filter(w => w.e > t); if (!act.length) continue;
    const cur = act.filter(w => w.s <= t); mk[k] = {pkg:(cur.length ? cur : act).reduce((a, w) => MK_RANK[w.pk] > MK_RANK[a] ? w.pk : a, 'spot'), start:Math.min(...act.map(w => w.s))}; }
  Object.defineProperty(ends, 'mk', {value:mk, enumerable:false});
  return ends;
}
const mkSet = (d, until, m) => { if (until > now()) { d.featUntil = until; d.mkUntil = until; d.mkPkg = m?.pkg || 'spot'; d.mkStart = m?.start || now(); } else { delete d.mkUntil; delete d.mkPkg; delete d.mkStart; } };
async function applyPromos(env, h) {
  const ends = await promoEnds(env, h), shop = ends['shop:' + h] || 0, pr = await proNow(env, h);
  try { const usr = await env.DB.prepare(`SELECT id, handle, name FROM users WHERE handle = ?`).bind(h).first();
    if (usr) { const old = (await getItem(env, 'profile', usr.id))?.d || {}; if ((old.proUntil || 0) !== (pr.end || 0) || !!old.proOk !== !!pr.ok) await putProfile(env, usr, {proUntil:pr.end || 0, proOk:!!pr.ok}); } } catch (e) {}
  for (const col of ['listing', 'event']) {
    const rows = (await env.DB.prepare(`SELECT id, owner, data, created FROM items WHERE col = ? AND owner = ? AND deleted = 0`).bind(col, h).all()).results;
    for (const r of rows) { let d; try { d = JSON.parse(r.data); } catch (e) { continue; }
      const k = col === 'listing' ? 'promoUntil' : 'featUntil', want = col === 'listing' ? Math.max(ends['listing:' + r.id] || 0, shop) : (ends['event:' + r.id] || 0);
      if (col === 'event') { const before = JSON.stringify([d.featUntil, d.mkUntil, d.mkPkg, d.mkStart, d.proUntil, d.proOk]); if (want) d.featUntil = want; else delete d.featUntil; mkSet(d, want, ends.mk['event:' + r.id]); proSet(d, pr);
        if (JSON.stringify([d.featUntil, d.mkUntil, d.mkPkg, d.mkStart, d.proUntil, d.proOk]) !== before) await writeItem(env, col, r.id, r.owner, d, r.created); continue; }
      if ((d[k] || 0) === want || (!want && !d[k])) continue;
      if (want) d[k] = want; else delete d[k];
      if (col === 'listing') delete d.boost;
      await writeItem(env, col, r.id, r.owner, d, r.created); }
  }
}
const FEE_REASON = 'Your free listing is used. Pay KSh 65 to show this item for 14 days, or choose a Business plan';
/* put a seller's listings in line with what they have paid: live when covered, hidden (unpaid) when not */
async function sweepSeller(env, h) {
  if (await isAdminHandle(env, h)) return;
  const rows = (await env.DB.prepare(`SELECT id, owner, data, created FROM items WHERE col = 'listing' AND owner = ? AND deleted = 0`).bind(h).all()).results;
  const covered = await coverage(env, h);
  for (const r of rows) {
    let d; try { d = JSON.parse(r.data); } catch (e) { continue; }
    const paid = covered(r.id);
    if (!paid && ['live', 'pending'].includes(d.status)) { d.status = 'unpaid'; d.reason = FEE_REASON; await writeItem(env, 'listing', r.id, r.owner, d, r.created); }
    else if (paid && d.status === 'unpaid') { const ld = {...d, status:'live'}; await reviewListing(env, ld, d); if (ld.status === 'live' || ld.status === 'pending') { delete ld.autoNote; await writeItem(env, 'listing', r.id, r.owner, ld, r.created); } }
  }
}
async function isAdminHandle(env, h) {
  const u = await env.DB.prepare(`SELECT email FROM users WHERE handle = ?`).bind(h).first(); if (!u) return false;
  const owners = String(env.ADMIN_EMAILS || '').toLowerCase().split(/[,\s]+/).filter(Boolean);
  if (owners.includes(String(u.email).toLowerCase())) return true;
  try { return !!(await env.DB.prepare(`SELECT 1 FROM admins WHERE email = ?`).bind(String(u.email).toLowerCase()).first()); } catch (e) { return false; }
}
/* the same check also runs, at most once an hour, when someone uses the app (in case the hourly timer is off) */
async function maybeSweep(env) {
  const t = now();
  await env.DB.prepare(`INSERT OR IGNORE INTO meta (k, v) VALUES ('sweep', 0)`).run();
  const r = await env.DB.prepare(`UPDATE meta SET v = ? WHERE k = 'sweep' AND v < ?`).bind(t, t - 3600e3).run();
  if (r.meta && r.meta.changes) { await sweepAll(env); try { await purgeOld(env); } catch (e) {} }
}
/* every hour: hide the listings of sellers whose free time or pass has ended */
async function sweepAll(env) {
  const sellers = (await env.DB.prepare(`SELECT DISTINCT owner FROM items WHERE col = 'listing' AND deleted = 0 AND json_extract(data, '$.status') IN ('live', 'pending', 'unpaid')`).all()).results;
  for (const r of sellers) { try { await sweepSeller(env, r.owner); } catch (e) {} }
}
async function reviewListing(env, d, was) {
  const st = String(d.status || 'pending');
  delete d.autoNote;
  if (['sold', 'paused', 'draft'].includes(st)) return;
  if (st === 'unpaid') d.status = 'live';                         // the seller can always pause, finish or mark sold
  if (was && was.reviewedBy === 'admin' && ['rejected', 'removed'].includes(was.status)) {   // an admin's decision: the fix goes to a person
    const same = ['name', 'desc', 'cat', 'price', 'img', 'details'].every(k => JSON.stringify(was[k]) === JSON.stringify(d[k]));
    if (same) { d.status = was.status; d.reason = was.reason; d.reviewedBy = 'admin'; return; }
    d.status = 'pending'; d.reason = 'Sent back to the admin for a second look'; delete d.reviewedBy; d.autoNote = 1; return;
  }
  delete d.reviewedBy;
  const reject = r => { d.status = 'rejected'; d.reason = r; d.autoNote = 1; d.reviewed = Date.now(); };
  const name = String(d.name || '').trim(), price = Math.round(+d.price), was0 = Math.round(+d.was || 0);
  if (name.length < 3) return reject('Give the item a clear name (at least 3 letters)');
  if (!(price > 0) || price > 10000000) return reject('Enter a price between KSh 1 and KSh 10,000,000');
  if (was0 && was0 > price) {                                                   // a discount must be believable
    if (Math.round((1 - price / was0) * 100) > 90) return reject('A discount can be at most 90% off');
  } else delete d.was;
  if (d.stock != null && d.stock !== '' && !(+d.stock >= 0 && +d.stock <= 100000)) return reject('Enter how many you have in stock');
  const text = [name, d.desc, d.cat, d.loc, ...Object.values(d.details || d.specs || {})].filter(v => typeof v === 'string').join(' \n ');
  for (const [re, why] of LISTING_BANNED) if (re.test(text)) return reject(why);
  const site = await getItem(env, 'site', 'mod'), words = (site?.d?.words || []).map(w => String(w).toLowerCase()).filter(Boolean);
  const low = text.toLowerCase(), hit = words.find(w => low.includes(w));
  if (hit) return reject('This listing uses words the shop rules do not allow');
  for (const [re, why] of LISTING_HOLD) if (re.test(text)) { d.status = 'pending'; d.reason = why; d.autoNote = 1; return; }
  d.status = 'live'; delete d.reason; d.reviewed = Date.now();
  if (!was || was.status !== 'live') d.autoNote = 1;
}
async function put(env, u, {col, id, data}) {
  if (!COLS.has(col) || col === 'profile') fail(400, 'bad_col');
  if (col === 'site') { if (!data || typeof data !== 'object' || JSON.stringify(data).length > MAX_ITEM) fail(400, 'bad_data'); return putSite(env, u, data); }
  id = String(id || ''); if (!id || id.length > 80) fail(400, 'bad_id');
  if (!data || typeof data !== 'object') fail(400, 'bad_data');
  const raw = JSON.stringify(data); if (raw.length > MAX_ITEM || hasBigImage(data)) fail(413, 'too_large');
  const h = u.handle, old = await getItem(env, col, id), live = old && !old.deleted && old.d;
  let d = {...data, id};
  if (live) {
    const ok = old.owner === h || u.admin || (col === 'group' && ((old.d.admins || []).includes(h) || old.d.owner === h))
      || (col === 'reg' && old.d.host === h) || (col === 'gmsg' && await isGroupAdmin(env, String(old.d.gid), h));
    if (!ok) fail(403, 'not_yours');
    d[OWNER_FIELD[col]] = old.d[OWNER_FIELD[col]];                       // nobody can take over an item
    if (col === 'post') { d.replies = old.d.replies || []; d.likes = old.d.likes || 0; d.reposts = old.d.reposts || 0; }
    if (col === 'reg') d.host = old.d.host;
  } else {
    if (String(data[OWNER_FIELD[col]]) !== h) fail(403, 'not_yours');
    if (u.under13 && !['reg', 'pay', 'report'].includes(col)) fail(403, 'under13');
    if (col === 'post') { d.replies = []; d.likes = 0; d.reposts = 0; }
    if (col === 'reg') { const e = await getItem(env, 'event', String(data.eventId || '')); if (!e || !e.d) fail(404, 'no_event'); d.host = e.d.by; }
    if (col === 'gmsg') { const g = await getItem(env, 'group', String(data.gid || '')); if (!g || !g.d) fail(404, 'no_group');
      if (!(g.d.members || []).includes(h) && g.d.owner !== h) fail(403, 'not_member'); }
    if (col === 'dm' && !data.to) fail(400, 'no_recipient');
  }
  if (col === 'event' && paidOrSupport(d) && (old?.owner || h) === h && (u.under13 || (ageOf(u.dob) ?? 0) < 18)) fail(422, 'adults_only');
  if (col === 'listing' && !u.admin) {                                    // checked automatically, like TikTok
    await reviewListing(env, d, live ? old.d : null);
    if (!u.role && ['live', 'pending', 'unpaid'].includes(d.status) && !(await listingPaid(env, live ? old.owner : h, id))) { d.status = 'unpaid'; d.reason = FEE_REASON; }
    const pe = await promoEnds(env, live ? old.owner : h), allow = Math.max(pe['listing:' + id] || 0, pe['shop:' + (live ? old.owner : h)] || 0);
    if (allow > now()) { if (!(d.promoUntil > now()) || d.promoUntil > allow) d.promoUntil = allow; delete d.boost; }   // a paid promotion
    else if (d.promoUntil > (live ? (old.d.promoUntil || 0) : 0)) delete d.promoUntil;                                  // nobody can promote without paying
  }
  if (col === 'event' && !u.admin) {
    const pe = await promoEnds(env, live ? old.owner : h), allow = pe['event:' + id] || 0;
    if (allow > now()) d.featUntil = allow; else if (d.featUntil > (live ? (old.d.featUntil || 0) : 0)) delete d.featUntil;
    mkSet(d, allow, pe.mk['event:' + id]);                                                                                 // the marketing package comes from the payments too
    proSet(d, await proNow(env, live ? old.owner : h));                                                                  // Church Pro: lower fee and the badge
    d.featured = live ? !!old.d.featured : false;                                                                       // the old flag is for admins
  }
  if (col === 'pay') {                                                  // only admins confirm or reject; each M-Pesa code counts once
    if (live && old.d.ps && !u.admin) return {id, skipped:true};          // payments made through Paystack are written by the server only
    if (!u.admin) d.status = live ? old.d.status : 'pending';
    d.code = String(d.code || '').toUpperCase().replace(/[^A-Z0-9]/g, '').slice(0, 20);
    if (!live && d.code && await env.DB.prepare(`SELECT 1 FROM items WHERE col = 'pay' AND id <> ? AND deleted = 0 AND json_extract(data, '$.code') = ?`).bind(id, d.code).first()) d.status = 'duplicate';
    d.payer = live ? old.d.payer : h; d.email = live ? old.d.email : u.email;
  }
  delete d.liked; delete d.reposted;
  if (live && old.owner !== h && u.admin) {                                   // record what admins change on other people's things
    if (col === 'pay' && old.d.status !== d.status) await audit(env, u.actor, d.status === 'confirmed' ? 'payment_confirmed' : d.status === 'rejected' ? 'payment_rejected' : 'payment_' + d.status, '@' + old.owner, `${d.code || ''} · KSh ${d.amount || ''} · ${d.what || ''}`);
    else if (col === 'listing' && old.d.status !== d.status) { d.reviewedBy = 'admin'; await audit(env, u.actor, 'listing_' + d.status, '@' + old.owner, d.name || id); }
    else await audit(env, u.actor, 'admin_edit', `${col} ${id} by @${old.owner}`, Object.keys(d).filter(k => JSON.stringify(d[k]) !== JSON.stringify(old.d[k])).join(', '));
  }
  await writeItem(env, col, id, live ? old.owner : h, d, old?.created);
  if (col === 'pay' && ['pass14', 'plan101', 'item101'].includes(d.plan?.kind)) await sweepSeller(env, live ? old.owner : h);
  else if (col === 'pay' && (d.plan?.kind === 'promo101' || d.plan?.kind === 'pro139')) await applyPromos(env, live ? old.owner : h);
  else if (col === 'pay' && d.plan?.kind === 'ticket140' && d.status === 'confirmed' && u.admin) await ticketPaid(env, d, live ? old.owner : h);
  else if (col === 'pay' && d.plan?.listingId) {
    const L = await getItem(env, 'listing', String(d.plan.listingId));
    if (L && !L.deleted && L.d && L.owner === (live ? old.owner : h)) {
      if (d.status === 'rejected' && ['live', 'pending', 'sold'].includes(L.d.status)) { L.d.status = 'unpaid'; L.d.reason = 'We could not find your M-Pesa payment for this listing'; await writeItem(env, 'listing', L.id || String(d.plan.listingId), L.owner, L.d, L.created); }
      else if (d.status !== 'rejected' && L.d.status === 'unpaid') { const ld = {...L.d, status:'live'}; await reviewListing(env, ld, L.d); if (ld.status === 'live' || ld.status === 'pending') await writeItem(env, 'listing', String(d.plan.listingId), L.owner, ld, L.created); }
    }
  }
  if (col === 'listing' && d.autoNote && (!live || old.d.status !== d.status)) await audit(env, 'auto-review', 'listing_auto_' + d.status, '@' + h, `${d.name || id}${d.reason ? ' · ' + d.reason : ''}`);
  if (col === 'group' && (!live || old.d.owner === h || (old.d.admins || []).includes(h) || u.admin)) await syncMembers(env, id, d.members);
}
async function del(env, u, {col, id}) {
  if (!COLS.has(col) || col === 'profile') fail(400, 'bad_col');
  const old = await getItem(env, col, String(id)); if (!old || old.deleted) return;
  if (col === 'pay' && !u.admin) fail(403, 'not_yours');                 // payment records stay
  if (col === 'site') fail(403, 'not_yours');
  const ok = old.owner === u.handle || u.admin || (col === 'gmsg' && await isGroupAdmin(env, String(old.d?.gid), u.handle)) || (col === 'post' && old.d?.groupId && await isGroupAdmin(env, String(old.d.groupId), u.handle));
  if (!ok) fail(403, 'not_yours');
  if (old.owner !== u.handle) await audit(env, u.actor, col === 'report' ? 'report_closed' : 'admin_delete', `${col} ${id} by @${old.owner}`, col === 'post' ? String(old.d?.text || '').slice(0, 160) : (old.d?.name || old.d?.title || ''));
  await env.DB.prepare(`UPDATE items SET data = NULL, deleted = 1, seq = ? WHERE col = ? AND id = ?`).bind(await nextSeq(env), col, String(id)).run();
  if (col === 'group') await env.DB.prepare(`DELETE FROM members WHERE gid = ?`).bind(String(id)).run();
}
async function op(env, u, {col, id, op, arg}) {
  const h = u.handle; id = String(id || '');
  if (col === 'profile' && (op === 'follow' || op === 'unfollow')) {
    if (id === h) return;
    const t = await env.DB.prepare(`SELECT * FROM users WHERE handle = ?`).bind(id).first(); if (!t) return;
    if (op === 'follow') await env.DB.prepare(`INSERT OR IGNORE INTO reactions (col, id, handle, kind) VALUES ('profile', ?, ?, 'follow')`).bind(id, h).run();
    else await env.DB.prepare(`DELETE FROM reactions WHERE col = 'profile' AND id = ? AND handle = ? AND kind = 'follow'`).bind(id, h).run();
    await putProfile(env, t); await putProfile(env, u); return;
  }
  const it = await getItem(env, col, id); if (!it || it.deleted || !it.d) return;
  const d = it.d;
  if (col === 'post' && ['like', 'unlike', 'repost', 'unrepost'].includes(op)) {
    const kind = op.replace('un', '');
    if (op.startsWith('un')) await env.DB.prepare(`DELETE FROM reactions WHERE col = 'post' AND id = ? AND handle = ? AND kind = ?`).bind(id, h, kind).run();
    else await env.DB.prepare(`INSERT OR IGNORE INTO reactions (col, id, handle, kind) VALUES ('post', ?, ?, ?)`).bind(id, h, kind).run();
    d[kind + 's'] = (await env.DB.prepare(`SELECT COUNT(*) n FROM reactions WHERE col = 'post' AND id = ? AND kind = ?`).bind(id, kind).first()).n;
    return bump(env, col, id, d);
  }
  if (col === 'post' && op === 'reply') {
    if (u.under13) fail(403, 'under13');
    const r = {...(arg || {}), by:h, text:clean(arg && arg.text, 4000), ts:+(arg && arg.ts) || now()}; if (!r.text) return;
    d.replies = (d.replies || []).filter(x => !(x.by === h && x.ts === r.ts)); d.replies.push(r); d.replies.sort((a, b) => a.ts - b.ts);
    if (d.replies.length > 2000) d.replies = d.replies.slice(-2000);
    return bump(env, col, id, d);
  }
  if (col === 'post' && op === 'unreply') {
    const by = String(arg && arg.by || h), ts = +(arg && arg.ts);
    if (by !== h && it.owner !== h && !u.admin) fail(403, 'not_yours');
    d.replies = (d.replies || []).filter(x => !(x.by === by && x.ts === ts)); return bump(env, col, id, d);
  }
  if (col === 'group' && ['join', 'leave', 'request', 'unrequest'].includes(op)) {
    if (op === 'join' && u.under13) fail(403, 'under13');
    const rm = a => (a || []).filter(x => x !== h);
    if (op === 'join') { if (d.privacy === 'private') { d.requests = [...rm(d.requests), h]; } else { d.members = [...rm(d.members), h]; d.requests = rm(d.requests); await env.DB.prepare(`INSERT OR IGNORE INTO members (gid, handle) VALUES (?, ?)`).bind(id, h).run(); } }
    if (op === 'request') d.requests = [...rm(d.requests), h];
    if (op === 'unrequest') d.requests = rm(d.requests);
    if (op === 'leave') { if (d.owner === h) return; d.members = rm(d.members); d.admins = rm(d.admins); d.requests = rm(d.requests); await env.DB.prepare(`DELETE FROM members WHERE gid = ? AND handle = ?`).bind(id, h).run(); }
    return bump(env, col, id, d);
  }
}

/* one call does it all: send my changes, get everything new since last time */
async function sync(req, env, u) {
  const b = await body(req, 4 * 1024 * 1024), res = {results:[], items:[]};
  const work = [...(b.puts || []).map(x => ['put', x]), ...(b.dels || []).map(x => ['del', x]), ...(b.ops || []).map(x => ['op', x])].slice(0, 400);
  if (work.length) await limit(env, 'w:' + u.id, 600, 6e4);
  for (const [k, x] of work) {
    try { if (k === 'put') await put(env, u, x); else if (k === 'del') await del(env, u, x); else await op(env, u, x); res.results.push({k, col:x.col, id:x.id, ok:true}); }
    catch (e) { if (!(e instanceof Http)) throw e; res.results.push({k, col:x.col, id:x.id, ok:false, error:e.body.error, status:e.status}); }
  }
  if (b.profile && typeof b.profile === 'object') {
    const p = b.profile, extra = {}; for (const f of ['bio', 'location', 'color', 'photo', 'avatar', 'joined', 'cover']) if (p[f] != null && !(typeof p[f] === 'string' && p[f].startsWith('data:'))) extra[f] = typeof p[f] === 'string' ? p[f].slice(0, 2000) : p[f];
    const old = await getItem(env, 'profile', u.id), want = JSON.stringify(extra), have = JSON.stringify(Object.fromEntries(Object.keys(extra).map(k => [k, old?.d?.[k]])));
    if (want !== have) await putProfile(env, u, extra);
  }
  const since = Math.max(0, +b.since || 0), h = u.handle;
  const rows = (await env.DB.prepare(`SELECT col, id, owner, data, seq, deleted FROM items WHERE seq > ?1 AND (
      deleted = 1 OR vis = 'public' OR owner = ?2 OR party = ?2 OR (vis = 'review' AND ?3 = 1)
      OR (vis = 'group' AND scope IN (SELECT gid FROM members WHERE handle = ?2)) OR (vis = 'group' AND ?3 = 1))
    ORDER BY seq LIMIT ?4`).bind(since, h, u.admin ? 1 : 0, PAGE + 1).all()).results;
  res.more = rows.length > PAGE; const page = rows.slice(0, PAGE);
  const postIds = page.filter(r => r.col === 'post' && !r.deleted).map(r => r.id), mine = new Set();
  for (let i = 0; i < postIds.length; i += 90) {
    const ids = postIds.slice(i, i + 90), q = await env.DB.prepare(`SELECT id, kind FROM reactions WHERE col = 'post' AND handle = ? AND id IN (${ids.map(() => '?').join(',')})`).bind(h, ...ids).all();
    q.results.forEach(r => mine.add(r.id + ':' + r.kind));
  }
  for (const r of page) {
    const o = {col:r.col, id:r.id, owner:r.owner, seq:r.seq};
    if (r.deleted) o.deleted = true; else { o.data = JSON.parse(r.data); if (r.col === 'post') { o.liked = mine.has(r.id + ':like'); o.reposted = mine.has(r.id + ':repost'); } }
    res.items.push(o);
  }
  res.seq = page.length ? page[page.length - 1].seq : since;
  res.following = (await env.DB.prepare(`SELECT id FROM reactions WHERE col = 'profile' AND handle = ? AND kind = 'follow'`).bind(h).all()).results.map(r => r.id);
  res.followers = (await env.DB.prepare(`SELECT handle FROM reactions WHERE col = 'profile' AND id = ? AND kind = 'follow'`).bind(h).all()).results.map(r => r.handle);
  return json(res);
}


/* ---------- Paystack: M-Pesa prompt (STK push), Visa/Mastercard; every payment is confirmed automatically ----------
   Switched on by the secret PAYSTACK_SECRET_KEY (Cloudflare → nuru-app → Settings → Variables and Secrets). */
const PS_API = 'https://api.paystack.co';
const PRICE_USD = {plan101:{starter:1.99, growth:7.99, enterprise:19.99}, item101:0.5, promo101:{listing:{7:1, 30:3}, shop:{30:5}, event:{7:2, 30:3}}};
function priceOf(plan, usd) {                                          // the server decides the price of what Nuru sells
  const k = plan && plan.kind;
  if (k === 'plan101') return PRICE_USD.plan101[plan.tier] || 0;
  if (k === 'item101') return PRICE_USD.item101;
  if (k === 'promo101') return ((PRICE_USD.promo101[plan.target] || {})[plan.days]) || 0;
  const v = Math.round((+usd || 0) * 100) / 100; return v >= 0.5 && v <= 1000 ? v : 0;   // gifts and other items: what the person chose
}
async function psCall(env, path, init) {
  const r = await fetch((env.PAYSTACK_API_TEST || PS_API) + path, {...init, headers:{authorization:'Bearer ' + env.PAYSTACK_SECRET_KEY, 'content-type':'application/json'}});
  let d = {}; try { d = await r.json(); } catch (e) {}
  if (!r.ok || d.status === false) fail(502, 'pay_provider: ' + (d.message || r.status));
  return d.data || {};
}
const kenyaPhone = v => { let p = String(v || '').replace(/\D/g, ''); if (/^0[17]\d{8}$/.test(p)) p = '254' + p.slice(1); else if (/^[17]\d{8}$/.test(p)) p = '254' + p; return /^254[17]\d{8}$/.test(p) ? '+' + p : ''; };
/* v140: what a ticket costs, worked out on the server from the event itself (KSh): the ticket price, less a guest promo code,
   plus Nuru's service fee when the organiser chose "guests pay it" (3% for Church Pro organisers, else 5%) */
async function ticketKes(env, plan) {
  const ev = await getItem(env, 'event', String(plan.eventId || '')); if (!ev || !ev.d || ev.deleted) fail(404, 'no_event');
  const e = ev.d, t = (e.tickets || []).find(x => x.id === plan.tid), qty = Math.max(1, Math.min(50, Math.floor(+plan.qty || 1)));
  if (!t || !(+t.price > 0)) fail(400, 'bad_ticket');
  let unit = +t.price;
  if (plan.promo) { const c = (e.codes || []).find(x => x && x.code === String(plan.promo).toUpperCase() && x.on !== false && (!x.tid || x.tid === 'all' || x.tid === t.id) && (!x.exp || new Date(x.exp + 'T23:59:59Z').getTime() > now() - 864e5));
    if (c) unit = c.pct ? Math.max(0, Math.round(unit * (1 - c.pct / 100))) : Math.max(0, unit - (+c.off || 0)); }
  if (e.feePay === 'guest' && unit > 0) { const site = (await getItem(env, 'site', 'mod'))?.d || {}, pct = e.proUntil > now() ? (site.prices?.proFee != null ? +site.prices.proFee : 3) : 5; unit += Math.round(unit * pct / 100); }
  return {kes:unit * qty, title:String(e.title || ''), host:e.by};
}
async function priceUsd(env, plan, usd) {                              // Nuru's own prices, including the ones admins change in the app
  if (plan.kind === 'pro139') { const D = PRO_DEF[plan.cycle]; if (!D || +plan.days !== D[0]) return 0; const site = (await getItem(env, 'site', 'mod'))?.d || {}, p = site.prices?.pro, i = plan.cycle === 'year' ? 1 : 0;
    return codeUsd(site, p && p[i] != null && p[i] !== '' && +p[i] >= 0 ? +p[i] : D[1], plan.promo, 'pro'); }
  if (plan.kind === 'promo101' && plan.target === 'event' && MK_DEF[plan.pkg]) { if (+plan.days !== MK_DEF[plan.pkg][0]) return 0; const site = (await getItem(env, 'site', 'mod'))?.d || {}; return mkUsd(site, plan); }
  return priceOf(plan, usd);
}
async function psStart(env, u, b, origin) {
  if (!env.PAYSTACK_SECRET_KEY) fail(400, 'pay_off');
  const plan = b.plan && typeof b.plan === 'object' ? {...b.plan} : {kind:'other'};
  let usd, kes;
  if (plan.kind === 'ticket140') { const tk = await ticketKes(env, plan); kes = tk.kes; usd = Math.round(kes / USD_KES * 100) / 100; plan.host = tk.host; }
  else { usd = await priceUsd(env, plan, b.usd); if (!(usd > 0)) fail(400, 'bad_amount'); kes = Math.ceil(usd * USD_KES); }
  if (!(kes > 0)) fail(400, 'bad_amount');
  const ref = 'nuru_' + crypto.randomUUID().replace(/-/g, '').slice(0, 20), way = b.way === 'card' ? 'card' : 'mpesa';
  const rec = {id:ref, payer:u.handle, name:u.name, email:u.email, code:ref, ps:true, method:way, amount:kes, usd, what:clean(b.what || '', 200), plan, status:'awaiting', ts:now()};
  if (way === 'mpesa') {
    const phone = kenyaPhone(b.phone); if (!phone) fail(400, 'bad_phone');
    rec.phone = phone;
    await writeItem(env, 'pay', ref, u.handle, rec);
    const d = await psCall(env, '/charge', {method:'POST', body:JSON.stringify({email:u.email, amount:kes * 100, currency:'KES', reference:ref, mobile_money:{phone, provider:'mpesa'}, metadata:{nuru:true, payer:u.handle}})});
    return {ref, status:d.status || 'pay_offline', text:d.display_text || ''};
  }
  await writeItem(env, 'pay', ref, u.handle, rec);
  const d = await psCall(env, '/transaction/initialize', {method:'POST', body:JSON.stringify({email:u.email, amount:kes * 100, currency:'KES', reference:ref, channels:['card'], callback_url:origin + '/?paid=' + ref, metadata:{nuru:true, payer:u.handle}})});
  return {ref, url:d.authorization_url};
}
/* ask Paystack how a payment went; when it succeeded, mark it paid and switch on what was bought */
/* a ticket payment went through (Paystack, or an admin confirmed the Paybill code): the guest's registration is confirmed */
async function ticketPaid(env, pay, owner) {
  const rid = String(pay.plan?.regId || ''); if (!rid) return;
  const r = await getItem(env, 'reg', rid); if (!r || !r.d || r.deleted || r.owner !== owner) return;
  if (r.d.status === 'confirmed') return;
  const d = {...r.d, status:'confirmed', paidRef:pay.id || pay.code || '', paidKes:+pay.amount || 0, paidAt:now()};
  await writeItem(env, 'reg', rid, r.owner, d, r.created);
}
async function psSettle(env, ref) {
  const it = await getItem(env, 'pay', ref); if (!it || it.deleted || !it.d.ps) return null;
  if (it.d.status === 'confirmed' || it.d.status === 'failed') return it.d;
  const t = await psCall(env, '/transaction/verify/' + encodeURIComponent(ref), {method:'GET'});
  const d = {...it.d};
  if (t.status === 'success' && +t.amount >= it.d.amount * 100 && String(t.currency || 'KES').toUpperCase() === 'KES') { d.status = 'confirmed'; d.paidAt = now(); d.channel = t.channel || d.method; }
  else if (['failed', 'abandoned', 'reversed'].includes(t.status) && now() - it.d.ts > 200e3) { d.status = 'failed'; d.reason = clean(t.gateway_response || t.message || '', 120); }
  else return {...d, providerStatus:t.status};
  await writeItem(env, 'pay', ref, it.owner, d, it.created);
  if (d.status === 'confirmed') {
    if (['pass14', 'plan101', 'item101'].includes(d.plan?.kind)) await sweepSeller(env, it.owner);
    else if (d.plan?.kind === 'promo101' || d.plan?.kind === 'pro139') await applyPromos(env, it.owner);
    else if (d.plan?.kind === 'ticket140') await ticketPaid(env, d, it.owner);
    await audit(env, 'paystack', 'payment_confirmed', '@' + it.owner, `${d.what} · KES ${d.amount}`);
  }
  return d;
}
async function psWebhook(req, env) {
  if (!env.PAYSTACK_SECRET_KEY) return json({ok:true});
  const raw = await req.text(), key = await crypto.subtle.importKey('raw', new TextEncoder().encode(env.PAYSTACK_SECRET_KEY), {name:'HMAC', hash:'SHA-512'}, false, ['sign']);
  const sig = [...new Uint8Array(await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(raw)))].map(x => x.toString(16).padStart(2, '0')).join('');
  if (sig !== (req.headers.get('x-paystack-signature') || '')) return json({ok:false}, 401);
  let ev = {}; try { ev = JSON.parse(raw); } catch (e) {}
  const ref = ev.data && ev.data.reference;
  if (ref && /^nuru_/.test(ref) && /^charge\./.test(ev.event || '')) { try { await psSettle(env, ref); } catch (e) {} }
  return json({ok:true});
}

/* ---------- daily verse reminders (Web Push) ----------
   Each person picks a time in their own time zone. Every 15 minutes the server sends a reminder to everyone whose time has come
   today. The message carries no content (nothing to encrypt): the phone's helper shows today's verse, which the app saved for it.
   The server makes its own signing keys (VAPID) the first time and keeps them in the database: nothing to set up. */
const b64u = buf => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
async function vapid(env) {
  const row = await env.DB.prepare(`SELECT v FROM kv WHERE k = 'vapid'`).first();
  if (row) return JSON.parse(row.v);
  const kp = await crypto.subtle.generateKey({name:'ECDSA', namedCurve:'P-256'}, true, ['sign', 'verify']);
  const v = {jwk:await crypto.subtle.exportKey('jwk', kp.privateKey), pub:b64u(await crypto.subtle.exportKey('raw', kp.publicKey))};
  await env.DB.prepare(`INSERT OR IGNORE INTO kv (k, v) VALUES ('vapid', ?)`).bind(JSON.stringify(v)).run();
  return JSON.parse((await env.DB.prepare(`SELECT v FROM kv WHERE k = 'vapid'`).first()).v);
}
async function pushSend(env, endpoint) {
  const v = await vapid(env), aud = new URL(endpoint).origin, enc = o => b64u(new TextEncoder().encode(JSON.stringify(o)));
  const unsigned = enc({typ:'JWT', alg:'ES256'}) + '.' + enc({aud, exp:Math.floor(now() / 1000) + 12 * 3600, sub:'mailto:' + (String(env.ADMIN_EMAILS || '').split(',')[0].trim() || 'support@nuru.app')});
  const key = await crypto.subtle.importKey('jwk', v.jwk, {name:'ECDSA', namedCurve:'P-256'}, false, ['sign']);
  const sig = await crypto.subtle.sign({name:'ECDSA', hash:'SHA-256'}, key, new TextEncoder().encode(unsigned));
  const r = await fetch(endpoint, {method:'POST', headers:{authorization:`vapid t=${unsigned}.${b64u(sig)}, k=${v.pub}`, ttl:'43200', urgency:'normal', 'content-length':'0'}});
  if (r.status === 404 || r.status === 410) await env.DB.batch([env.DB.prepare(`DELETE FROM push_subs WHERE endpoint = ?`).bind(endpoint), env.DB.prepare(`DELETE FROM push_ev WHERE endpoint = ?`).bind(endpoint), env.DB.prepare(`DELETE FROM push_jr WHERE endpoint = ?`).bind(endpoint), env.DB.prepare(`DELETE FROM push_wc WHERE endpoint = ?`).bind(endpoint), env.DB.prepare(`DELETE FROM push_loc WHERE endpoint = ?`).bind(endpoint), env.DB.prepare(`DELETE FROM mk_q WHERE endpoint = ? AND got IS NULL`).bind(endpoint)]);   // the phone unsubscribed
  return r.status;
}
const localNow = tz => { let p; try { p = Object.fromEntries(new Intl.DateTimeFormat('en-CA', {timeZone:tz, year:'numeric', month:'2-digit', day:'2-digit', hour:'2-digit', minute:'2-digit', hourCycle:'h23'}).formatToParts(new Date(now())).map(x => [x.type, x.value])); } catch (e) { return localNow('UTC'); } return {day:`${p.year}-${p.month}-${p.day}`, min:+p.hour * 60 + +p.minute}; };
/* ---------- event marketing (v133): organisers pay Nuru to market an event ----------
   Reach sends one notification, Full campaign two (an announcement and "3 days to go"), to members near the event who have
   "Events near me" on. Nothing is sent until an admin has confirmed the payment. Each phone gets at most one event
   notification a day, only between 8 AM and 8:30 PM its own time; what does not fit waits for the next day. */
const MK_KM = 50, mkNorm = c => String(c || '').toLowerCase().replace(/\s*county\s*$/, '').trim();
const mkKm = (a, b, c, d) => { const R = 6371, r = x => x * Math.PI / 180, x = Math.sin(r(c - a) / 2) ** 2 + Math.cos(r(a)) * Math.cos(r(c)) * Math.sin(r(d - b) / 2) ** 2; return 2 * R * Math.asin(Math.sqrt(x)); };
const mkNear = (b, l) => { if (b.online) return true;
  if (b.lat != null && l.lat != null && b.lat !== '' && l.lat !== '') return mkKm(+b.lat, +b.lng, +l.lat, +l.lng) <= MK_KM || (!!b.county && mkNorm(b.county) === mkNorm(l.county));
  return !!b.county && mkNorm(b.county) === mkNorm(l.county); };
const mk9 = t => { const d = new Date(t + 3 * 36e5); d.setUTCHours(9, 0, 0, 0); let x = d.getTime() - 3 * 36e5; return x; };   // 9 AM East Africa time on that day
async function mkDue(env) {
  const t = now();
  for (const b of (await env.DB.prepare(`SELECT * FROM mk_blast WHERE state = 0 AND at <= ? LIMIT 5`).bind(t).all()).results) {
    if (b.ends && b.ends < t) { await env.DB.prepare(`UPDATE mk_blast SET state = 2 WHERE id = ?`).bind(b.id).run(); continue; }
    const owner = await env.DB.prepare(`SELECT id FROM users WHERE handle = ?`).bind(b.owner).first();
    const L = (await env.DB.prepare(`SELECT endpoint, user_id, county, lat, lng FROM push_loc`).all()).results.filter(l => l.user_id !== owner?.id && mkNear(b, l));
    const q = L.map(l => env.DB.prepare(`INSERT OR IGNORE INTO mk_q (endpoint, bid, pushed) VALUES (?, ?, 0)`).bind(l.endpoint, b.id));
    q.push(env.DB.prepare(`UPDATE mk_blast SET state = 1, queued = ? WHERE id = ?`).bind(L.length, b.id));
    for (let i = 0; i < q.length; i += 50) await env.DB.batch(q.slice(i, i + 50));
  }
  const rows = (await env.DB.prepare(`SELECT q.endpoint, q.bid, b.ends, l.tz, l.mk_day FROM mk_q q JOIN mk_blast b ON b.id = q.bid JOIN push_loc l ON l.endpoint = q.endpoint WHERE q.pushed = 0 ORDER BY b.at LIMIT 400`).all()).results;
  let sent = 0;
  for (const r of rows) {
    if (r.ends && r.ends < t) { await env.DB.prepare(`UPDATE mk_q SET pushed = 2 WHERE endpoint = ? AND bid = ?`).bind(r.endpoint, r.bid).run(); continue; }   // the event has started: too late
    const l = localNow(r.tz || 'Africa/Nairobi'); if (l.day === r.mk_day || l.min < 8 * 60 || l.min > 20 * 60 + 30) continue;
    await env.DB.batch([env.DB.prepare(`UPDATE mk_q SET pushed = 1 WHERE endpoint = ? AND bid = ?`).bind(r.endpoint, r.bid), env.DB.prepare(`UPDATE push_loc SET mk_day = ? WHERE endpoint = ?`).bind(l.day, r.endpoint)]);
    try { await pushSend(env, r.endpoint); } catch (e) {}
    if (++sent >= 250) break;
  }
}
async function pushDue(env) {
  try { await mkDue(env); } catch (e) {}
  /* event reminders: the day before, at the time each person chose (worked out on their phone, in their time zone) */
  const t = now();
  for (const r of (await env.DB.prepare(`SELECT endpoint, rid FROM push_ev WHERE sent = 0 AND at <= ? AND at > ? LIMIT 500`).bind(t, t - 6 * 36e5).all()).results) {
    await env.DB.prepare(`UPDATE push_ev SET sent = 1 WHERE endpoint = ? AND rid = ?`).bind(r.endpoint, r.rid).run();
    try { await pushSend(env, r.endpoint); } catch (e) {}
  }
  await env.DB.prepare(`DELETE FROM push_ev WHERE at < ?`).bind(t - 14 * 864e5).run();
  try { await wcAwardWeek(env, wcWeek(t) - 1); } catch (e) {}
  /* weekly challenge: Monday to Friday, for people who have started this week's challenge and have not played today */
  { const wk = wcWeek(t);
    for (const j of (await env.DB.prepare(`SELECT p.endpoint, p.user_id, p.at, p.tz, p.sent_day, p.sent_n, p.weekend FROM push_wc p`).all()   /* everyone who turned it on, new players too */).results) {
      const l = localNow(j.tz || 'UTC'), wd = new Date(l.day + 'T12:00:00Z').getUTCDay() || 7, [h, m] = String(j.at || '08:00').split(':').map(Number), at = (h || 0) * 60 + (m || 0);
      if (wd > 5 && !j.weekend) continue;                                        // Saturday and Sunday only if they asked
      /* up to three friendly nudges on a day not yet played: their time, about 1 PM and about 7 PM (never after 9 PM) */
      const s2 = Math.max(13 * 60, at + 180), s3 = Math.max(19 * 60, s2 + 180), slots = [at, s2, s3].filter((x, i) => i === 0 || x <= 21 * 60);
      let n = l.day === j.sent_day ? (+j.sent_n || 1) : 0;                       // nudges already sent today (an old row that has a day but no count sent one)
      while (n < slots.length && l.min > slots[n] + 120) n++;                    // a time that passed long ago is skipped, not sent late
      if (n >= slots.length || l.min < slots[n]) { if (n !== (l.day === j.sent_day ? +j.sent_n || 0 : 0)) await env.DB.prepare(`UPDATE push_wc SET sent_day = ?, sent_n = ? WHERE endpoint = ?`).bind(l.day, n, j.endpoint).run(); continue; }
      if (await env.DB.prepare(`SELECT 1 FROM wc_scores WHERE week = ? AND user_id = ? AND day = ?`).bind(wk, j.user_id, wd).first()) continue;   // played today: no more nudges
      await env.DB.prepare(`UPDATE push_wc SET sent_day = ?, sent_n = ? WHERE endpoint = ?`).bind(l.day, n + 1, j.endpoint).run();
      try { await pushSend(env, j.endpoint); } catch (e) {}
    } }
  /* Bible Journey: a nudge at each person's time, only on days they have not yet done a level */
  for (const j of (await env.DB.prepare(`SELECT endpoint, at, tz, done_day, sent_day FROM push_jr`).all()).results) {
    const l = localNow(j.tz || 'UTC'), [h, m] = String(j.at || '19:00').split(':').map(Number), at = (h || 0) * 60 + (m || 0);
    if (l.day === j.done_day || l.day === j.sent_day || l.min < at || l.min > at + 180) continue;
    await env.DB.prepare(`UPDATE push_jr SET sent_day = ? WHERE endpoint = ?`).bind(l.day, j.endpoint).run();
    try { await pushSend(env, j.endpoint); } catch (e) {}
  }
  for (const s of (await env.DB.prepare(`SELECT endpoint, at, tz, last_day FROM push_subs`).all()).results) {
    const l = localNow(s.tz || 'UTC'), [h, m] = String(s.at || '07:00').split(':').map(Number), at = (h || 0) * 60 + (m || 0);
    if (l.day === s.last_day || l.min < at || l.min > at + 180) continue;                // not yet, already sent today, or missed by 3 hours
    await env.DB.prepare(`UPDATE push_subs SET last_day = ? WHERE endpoint = ?`).bind(l.day, s.endpoint).run();
    try { await pushSend(env, s.endpoint); } catch (e) {}
  }
}

/* ---------- the weekly challenge: a new one every week, made by the app from its own Bible material ----------
   Weeks are counted from Monday 1 January 2024 (UTC). Each kind of points is a row, counted once:
   1–5 the day's game (10, plus 2 for each right answer, never more than 5 questions) · 11–15 what you learned that day (5)
   6 Saturday, looking back (10) · 7 Sunday, looking forward (5) · 8 the prayer for the coming week (10) · 9 all 5 days played (20, added here).
   On equal points, whoever got there first is ahead. */
const WC_EPOCH = Date.UTC(2024, 0, 1), WC_DAYMAX = 20;
const WC_PTS = {day:10, correct:2, note:5, sat:10, sun:5, prayer:10, perfect:20};
const wcPoints = (code, total, correct) => {
  if (code >= 1 && code <= 5) return total >= 1 && total <= 5 && correct >= 0 && correct <= total ? WC_PTS.day + WC_PTS.correct * correct : null;
  if (code >= 11 && code <= 15) return WC_PTS.note;
  return code === 6 ? WC_PTS.sat : code === 7 ? WC_PTS.sun : code === 8 ? WC_PTS.prayer : null; };
const wcWeek = t => Math.floor((t - WC_EPOCH) / (7 * 864e5));
async function wcBoard(env, week, me, upto = 5, all = false) {   // all: owners and admins see everyone, others the top 10
  const rows = (await env.DB.prepare(`SELECT s.user_id AS id, SUM(s.score) AS total, MAX(s.at) AS last, u.name, u.handle
      FROM wc_scores s JOIN users u ON u.id = s.user_id WHERE s.week = ? AND u.deleted_at IS NULL AND COALESCE(u.banned, 0) = 0
      GROUP BY s.user_id ORDER BY total DESC, last ASC LIMIT ?`).bind(week, all ? 2000 : 10).all()).results;
  const top = [];
  for (const [i, r] of rows.entries()) { const pr = i < 30 ? await getItem(env, 'profile', r.id).catch(() => null) : null, d = pr?.d || {};
    top.push({id:r.id, name:r.name || r.handle || 'Nuru friend', handle:r.handle || '', photo:typeof d.photo === 'string' && !d.photo.startsWith('data:') ? d.photo : '', color:d.color || '', avatar:d.avatar || '', total:r.total}); }
  let mine = null, ahead = null;
  if (me) { const m = await env.DB.prepare(`SELECT SUM(score) AS total, MAX(at) AS last FROM wc_scores WHERE week = ? AND user_id = ?`).bind(week, me).first();
    if (m && m.total != null) { const a = await env.DB.prepare(`SELECT COUNT(*) AS n FROM (SELECT user_id, SUM(score) AS t, MAX(at) AS l FROM wc_scores WHERE week = ?1 GROUP BY user_id) WHERE t > ?2 OR (t = ?2 AND l < ?3)`).bind(week, m.total, m.last).first();
      mine = {rank:(a?.n || 0) + 1, total:m.total};
      if (mine.rank > 1) { const x = await env.DB.prepare(`SELECT s.user_id AS id, SUM(s.score) AS t, MAX(s.at) AS l, u.name, u.handle FROM wc_scores s JOIN users u ON u.id = s.user_id WHERE s.week = ?1 GROUP BY s.user_id HAVING t > ?2 OR (t = ?2 AND l < ?3) ORDER BY t ASC, l DESC LIMIT 1`).bind(week, m.total, m.last).first();
        if (x) ahead = {name:x.name || x.handle || 'Nuru friend', total:x.t}; } } }
  const players = (await env.DB.prepare(`SELECT COUNT(DISTINCT user_id) AS n FROM wc_scores WHERE week = ?`).bind(week).first())?.n || 0;
  return {week, top, mine, ahead, players, all:!!all};
}

/* ---------- Sparks: the weekly challenge rewards ----------
   1 spark for every 5 points while playing; when a week ends, sparks by final place (everyone who played gets some).
   A theme costs 1,000 sparks. The count lives here on the server, so it cannot be changed on a phone. */
const WC_PRICES = {'nuru-sage':400, 'nuru-sky':500, 'ocean-peace':650, 'forest-grace':800, 'pink-blossom':1000, 'nuru-berry':1200, sunset:1500, midnight:1800, 'nuru-gold':2200, 'nuru-noir':3000};   // each theme its own price, like a game
const wcPrice = k => WC_PRICES[k] || 1000;
const WC_AWARD = rank => rank === 1 ? 300 : rank === 2 ? 200 : rank === 3 ? 150 : rank === 4 ? 100 : rank === 5 ? 80 : rank <= 10 ? 50 : 20, WC_THEME_SPARKS = 1000;
async function wcAwardWeek(env, week) {
  if (week < 0 || now() < WC_EPOCH + (week + 1) * 6048e5 + 14 * 36e5) return;      // after the week, and after Monday's grace hours for late time zones
  if (await env.DB.prepare(`SELECT 1 FROM kv WHERE k = ?`).bind('wcaw:' + week).first()) return;
  const rows = (await env.DB.prepare(`SELECT user_id, SUM(score) AS t, MAX(at) AS l FROM wc_scores WHERE week = ? GROUP BY user_id ORDER BY t DESC, l ASC`).bind(week).all()).results;
  const q = rows.map((r, i) => env.DB.prepare(`INSERT OR IGNORE INTO wc_awards (week, user_id, rank, sparks) VALUES (?, ?, ?, ?)`).bind(week, r.user_id, i + 1, WC_AWARD(i + 1)));
  q.push(env.DB.prepare(`INSERT OR IGNORE INTO kv (k, v) VALUES (?, ?)`).bind('wcaw:' + week, String(rows.length)));
  for (let i = 0; i < q.length; i += 50) await env.DB.batch(q.slice(i, i + 50));
}
async function wcSparks(env, uid) {
  const a = await env.DB.prepare(`SELECT COALESCE(SUM(score / 5), 0) AS n FROM wc_scores WHERE user_id = ?`).bind(uid).first();
  const b = await env.DB.prepare(`SELECT COALESCE(SUM(sparks), 0) AS n FROM wc_awards WHERE user_id = ?`).bind(uid).first();
  const c = await env.DB.prepare(`SELECT COALESCE(SUM(sparks), 0) AS n FROM wc_spend WHERE user_id = ?`).bind(uid).first();
  return (a?.n || 0) + (b?.n || 0) - (c?.n || 0);
}
const wcPlanOk = d => { if (!d || typeof d !== 'object') return null; const out = {};
  if (typeof d.theme === 'string' && d.theme.trim()) out.theme = d.theme.trim().slice(0, 120);
  out.days = {};
  for (const k of ['1', '2', '3', '4', '5']) { const x = d.days?.[k]; if (!x || !['suggest', 'create'].includes(x.mode)) continue;
    if (x.mode === 'suggest') { if (String(x.text || '').trim()) out.days[k] = {mode:'suggest', text:String(x.text).trim().slice(0, 120)}; continue; }
    const qs = (Array.isArray(x.qs) ? x.qs : []).slice(0, 5).map(q => ({q:String(q?.q || '').slice(0, 300), o:(Array.isArray(q?.o) ? q.o : []).slice(0, 4).map(o => String(o || '').slice(0, 160)), a:Math.max(0, Math.min(3, +q?.a || 0))}))
      .filter(q => q.q.trim() && q.o.length >= 2 && q.o.every(o => o.trim()) && q.a < q.o.length);
    if (!String(x.title || '').trim() || qs.length < 2) fail(400, 'day_' + k + '_incomplete');
    out.days[k] = {mode:'create', title:String(x.title).trim().slice(0, 100), ref:String(x.ref || '').trim().slice(0, 60), story:String(x.story || '').trim().slice(0, 1500), qs}; }
  return out; };
/* ---------- routes ---------- */
async function route(req, env, url, ctx) {
  const p = url.pathname.replace(/^\/api/, ''), m = req.method, ip = req.headers.get('cf-connecting-ip') || 'x';
  REQ_IP = ip;
  if (p === '/health') return json({ok:true, version:'109', build:168, paystack:!!env.PAYSTACK_SECRET_KEY, email:!!env.RESEND_API_KEY, password:true, google:!!env.GOOGLE_CLIENT_ID});
  if (m === 'GET' && p.startsWith('/media/')) return media(env, decodeURIComponent(p.slice(7)), req);
  if (m === 'GET' && p === '/push/key') return json({key:(await vapid(env)).pub});
  if (m === 'POST' && p === '/pay/webhook') return psWebhook(req, env);      // Paystack tells us a payment went through
  if (m === 'GET' && p === '/pay/config') return json({paystack:!!env.PAYSTACK_SECRET_KEY});

  if (m === 'POST' && p === '/auth/dev' && env.DEV_LOGIN === 'local-test-only' && ['localhost', '127.0.0.1'].includes(url.hostname)) {   // for testing on a computer only; never on the live site
    const b = await body(req, 10000); return json(await signIn(env, String(b.email || ''), String(b.name || ''), String(b.dob || ''), b.restore));
  }
  if (m === 'POST' && p === '/auth/google') {
    await limit(env, 'g:' + ip, 30, 6e5);
    const b = await body(req, 10000), g = await google(env, String(b.access_token || ''));
    return json(await signIn(env, g.email, g.name || g.given_name, String(b.dob || ''), b.restore));
  }
  /* email + password */
  if (m === 'POST' && p === '/auth/signup') {
    const b = await body(req, 10000), email = String(b.email || '').toLowerCase().trim(), pw = String(b.password || '');
    if (!emailOk(email)) fail(400, 'invalid_email');
    if (!pwOk(pw)) fail(400, 'weak_password');
    await limit(env, 'su:' + ip, 10, 36e5);
    const u = await env.DB.prepare(`SELECT pw FROM users WHERE email = ?`).bind(email).first();
    if (u) fail(409, u.pw ? 'email_taken' : 'use_google');
    if (!String(b.dob || '')) fail(400, 'invalid_dob');
    const nu = await createUser(env, email, String(b.name || ''), String(b.dob || ''), {pw:await pwHash(pw)});
    await audit(env, email, 'sign_up', email, 'email and password');
    return json(await newSession(env, nu));
  }
  if (m === 'POST' && p === '/auth/login') {
    const b = await body(req, 10000), email = String(b.email || '').toLowerCase().trim(), pw = String(b.password || '');
    if (!emailOk(email) || !pw) fail(400, 'wrong_password');
    await limit(env, 'li:' + ip, 30, 9e5); await limit(env, 'le:' + email, 10, 9e5);
    let u = await env.DB.prepare(`SELECT * FROM users WHERE email = ?`).bind(email).first();
    if (u && !u.pw) fail(400, 'use_google');
    if (!u || !(await pwCheck(pw, u.pw))) { await audit(env, email, 'sign_in_failed', email, 'wrong password'); fail(401, 'wrong_password'); }
    if (u.banned) { await audit(env, email, 'sign_in_blocked', email, 'banned'); fail(403, 'banned'); }
    const was = await deletedChoice(env, email, b.restore);                   // a deleted account: restore it, or start fresh with the same email and password
    if (was?.fresh) { if (!was.dob) fail(428, 'need_birthday'); u = await createUser(env, email, was.name, was.dob, {pw:was.pw}); await audit(env, email, 'sign_up', email, 'fresh start after deleting'); }
    await audit(env, email, 'sign_in', email, 'email and password');
    return json(await newSession(env, u));
  }
  if (m === 'POST' && p === '/auth/forgot') {
    if (!env.RESEND_API_KEY) fail(503, 'email_not_configured');
    const b = await body(req, 10000), email = String(b.email || '').toLowerCase().trim();
    if (!emailOk(email)) fail(400, 'invalid_email');
    await limit(env, 'fp:' + ip, 10, 36e5); await limit(env, 'fe:' + email, 4, 36e5);
    const u = await env.DB.prepare(`SELECT id FROM users WHERE email = ?`).bind(email).first();
    if (u) { const code = String(crypto.getRandomValues(new Uint32Array(1))[0] % 1e6).padStart(6, '0');
      await env.DB.prepare(`INSERT OR REPLACE INTO codes (email, hash, expires, tries, name, dob, sent) VALUES (?, ?, ?, 0, 'reset', '', ?)`).bind(email, await sha(email + ':reset:' + code), now() + 6e5, now()).run();
      await sendCode(env, email, code); }
    return json({ok:true});                                                   // same answer whether or not the email has an account
  }
  if (m === 'POST' && p === '/auth/reset') {
    const b = await body(req, 10000), email = String(b.email || '').toLowerCase().trim(), code = String(b.code || '').replace(/\D/g, ''), pw = String(b.password || '');
    if (!pwOk(pw)) fail(400, 'weak_password');
    const c = await env.DB.prepare(`SELECT * FROM codes WHERE email = ? AND name = 'reset'`).bind(email).first();
    if (!c || c.expires < now()) fail(400, 'code_expired'); if (c.tries >= 5) fail(429, 'too_many');
    if (c.hash !== await sha(email + ':reset:' + code)) { await env.DB.prepare(`UPDATE codes SET tries = tries + 1 WHERE email = ?`).bind(email).run(); fail(400, 'wrong_code'); }
    const u = await env.DB.prepare(`SELECT * FROM users WHERE email = ?`).bind(email).first(); if (!u) fail(400, 'code_expired');
    await env.DB.batch([env.DB.prepare(`UPDATE users SET pw = ?, verified = 1 WHERE id = ?`).bind(await pwHash(pw), u.id), env.DB.prepare(`DELETE FROM sessions WHERE user_id = ?`).bind(u.id), env.DB.prepare(`DELETE FROM codes WHERE email = ?`).bind(email)]);
    u.verified = 1; await audit(env, email, 'password_reset', email, 'email code'); return json(await newSession(env, u));
  }
  if (m === 'POST' && p === '/auth/start') {
    if (!env.RESEND_API_KEY) fail(503, 'email_not_configured');
    const b = await body(req, 10000), email = String(b.email || '').toLowerCase().trim();
    if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email) || email.length > 200) fail(400, 'invalid_email');
    await limit(env, 's:' + ip, 20, 36e5); await limit(env, 'se:' + email, 5, 36e5);
    const exists = await env.DB.prepare(`SELECT 1 FROM users WHERE email = ?`).bind(email).first();
    if (!exists) { const a = ageOf(String(b.dob || '')); if (a === null || a > 120) fail(400, 'invalid_dob'); if (a < 5) fail(400, 'dob_too_young'); }
    const code = String(crypto.getRandomValues(new Uint32Array(1))[0] % 1e6).padStart(6, '0');
    await env.DB.prepare(`INSERT OR REPLACE INTO codes (email, hash, expires, tries, name, dob, sent) VALUES (?, ?, ?, 0, ?, ?, ?)`).bind(email, await sha(email + ':' + code), now() + 6e5, clean(b.name, 60), String(b.dob || ''), now()).run();
    await sendCode(env, email, code);
    return json({ok:true});
  }
  if (m === 'POST' && p === '/auth/verify') {
    const b = await body(req, 10000), email = String(b.email || '').toLowerCase().trim(), code = String(b.code || '').replace(/\D/g, '');
    const c = await env.DB.prepare(`SELECT * FROM codes WHERE email = ?`).bind(email).first();
    if (!c) fail(400, 'code_expired');
    if (c.expires < now()) fail(400, 'code_expired');
    if (c.tries >= 5) fail(429, 'too_many');
    if (c.hash !== await sha(email + ':' + code)) { await env.DB.prepare(`UPDATE codes SET tries = tries + 1 WHERE email = ?`).bind(email).run(); fail(400, 'wrong_code'); }
    const gone = await env.DB.prepare(`SELECT deleted_at FROM users WHERE email = ?`).bind(email).first();
    if (gone?.deleted_at && now() - gone.deleted_at <= UNDO_MS && !['restore', 'fresh'].includes(b.restore)) await deletedChoice(env, email, null);   // asks first; the code stays valid for the answer
    await env.DB.prepare(`DELETE FROM codes WHERE email = ?`).bind(email).run();
    return json(await signIn(env, email, c.name, c.dob, b.restore));
  }

  if (m === 'GET' && p === '/mk/q') {                                    // the phone's helper asks which event notification it was woken for
    const ep = String(url.searchParams.get('ep') || ''); if (!ep || ep.length > 1000) return json({});
    const r = await env.DB.prepare(`SELECT q.bid, b.eid, b.title, b.body FROM mk_q q JOIN mk_blast b ON b.id = q.bid WHERE q.endpoint = ? AND q.pushed = 1 AND q.got IS NULL ORDER BY b.at LIMIT 1`).bind(ep).first();
    if (!r) return json({});
    await env.DB.prepare(`UPDATE mk_q SET got = ? WHERE endpoint = ? AND bid = ?`).bind(now(), ep, r.bid).run();
    return json({id:r.bid, eid:r.eid, title:r.title, body:r.body});
  }
  if (m === 'POST' && p === '/mk/open') { const b = await body(req, 3000); await env.DB.prepare(`UPDATE mk_q SET opened = ? WHERE endpoint = ? AND bid = ? AND opened IS NULL`).bind(now(), String(b.ep || ''), String(b.id || '')).run(); return json({ok:true}); }

  const u = await auth(req, env);
  if (m === 'POST' && p === '/auth/logout') { await env.DB.prepare(`DELETE FROM sessions WHERE token = ?`).bind(await sha((req.headers.get('authorization') || '').replace(/^Bearer\s+/i, ''))).run(); return json({ok:true}); }
  if (m === 'GET' && p === '/handle') {
    await limit(env, 'hcheck:' + u.id, 120, 60e3);
    const h = String(url.searchParams.get('u') || '').trim().toLowerCase().replace(/^@/, ''), base = clean(url.searchParams.get('base') || u.name, 40);
    if (!h) return json({ok:false, message:'', suggestions:await suggestHandles(env, base)});
    if (h === u.handle) return json({ok:true, mine:true, message:'This is your username'});
    const why = handleRule(h); if (why) return json({ok:false, message:why});
    if (await env.DB.prepare(`SELECT 1 FROM users WHERE handle = ?`).bind(h).first()) return json({ok:false, taken:true, message:`@${h} is already taken. Try another one`, suggestions:await suggestHandles(env, h)});
    return json({ok:true, message:'Available'});
  }
  if (m === 'GET' && p === '/me') return json({user:userOut(u), admin:!!u.role, role:u.role, unlocked:u.admin});
  if (m === 'PUT' && p === '/me') {
    const b = await body(req, 10000), name = clean(b.name, 40), handle = String(b.handle || '').trim().toLowerCase().replace(/^@/, '');
    if (!name) fail(400, 'invalid');
    const old = u.handle, change = handle !== old;
    if (change) {
      const why = handleRule(handle); if (why) return json({error:'invalid_handle', message:why}, 400);
      if (await env.DB.prepare(`SELECT 1 FROM users WHERE handle = ?`).bind(handle).first()) return json({error:'taken', message:'This username is already taken. Try another one', suggestions:await suggestHandles(env, name)}, 409);
      const wait = u.handle_set && u.handle_changed ? u.handle_changed + 30 * 864e5 - now() : 0;
      if (wait > 0) return json({error:'handle_wait', message:`You can change your username again in ${Math.ceil(wait / 864e5)} days`}, 429);
      await limit(env, 'handle:' + u.id, 5, 3600e3);
    }
    await env.DB.prepare(`UPDATE users SET name = ?, handle = ?, handle_set = 1, handle_changed = ? WHERE id = ?`).bind(name, handle, change && u.handle_set ? now() : (u.handle_changed || 0), u.id).run();
    if (change) { await moveHandle(env, old, handle); await audit(env, '@' + handle, 'username_changed', '@' + old, '@' + handle); }
    if (change && u.handle_set) u.handle_changed = now();
    u.name = name; u.handle = handle; u.handle_set = 1; await putProfile(env, u);
    return json({user:userOut(u)});
  }
  if (m === 'GET' && p === '/state') {
    const t = await store.text(env, `state/${u.id}.json`);
    return json({version:u.state_version || 0, data:t ? JSON.parse(t) : null});
  }
  if (m === 'PUT' && p === '/state') {
    const b = await body(req, MAX_STATE);
    if ((+b.base_version || 0) !== (u.state_version || 0)) { const t = await store.text(env, `state/${u.id}.json`); return json({version:u.state_version, data:t ? JSON.parse(t) : null}, 409); }
    if (!b.data || typeof b.data !== 'object') fail(400, 'bad_data');
    const adult = !u.under13 && (ageOf(u.dob) ?? 0) >= 18;
    if (!adult && (b.data.events || []).some(e => e && e.by === u.handle && e.status !== 'draft' && paidOrSupport(e))) fail(422, 'adults_only');
    const v = (u.state_version || 0) + 1;
    /* never lose data: before saving, the copy being replaced is kept as a daily backup (the last 4 days) */
    const before = await store.text(env, `state/${u.id}.json`);
    if (before) for (const [n, len, ring] of [['bak', 864e5, 4], ['bakh', 36e5, 6]]) {         // one copy a day for 4 days, one an hour for 6 hours
      const day = Math.floor(now() / len), slot = `state/${u.id}.${n}${day % ring}.json`, have = await store.text(env, slot);
      let stale = true; try { stale = !have || JSON.parse(have).day !== day; } catch (e) {}
      if (stale) await store.put(env, slot, JSON.stringify({day, ts:now(), data:JSON.parse(before)}), 'application/json'); }
    await store.put(env, `state/${u.id}.json`, JSON.stringify(b.data), 'application/json');
    await env.DB.prepare(`UPDATE users SET state_version = ? WHERE id = ?`).bind(v, u.id).run();
    return json({version:v});
  }
  if (m === 'GET' && p === '/state/backups') {                           // the daily copies a person can bring back
    const out = [];
    for (const slot of ['bak0', 'bak1', 'bak2', 'bak3', 'bakh0', 'bakh1', 'bakh2', 'bakh3', 'bakh4', 'bakh5']) { const t = await store.text(env, `state/${u.id}.${slot}.json`); if (!t) continue; try { const o = JSON.parse(t); out.push({slot, ts:o.ts, size:t.length}); } catch (e) {} }
    return json({backups:out.sort((a, b) => b.ts - a.ts)});
  }
  if (m === 'GET' && p === '/state/backup') {
    const slot = String(url.searchParams.get('slot') || ''); if (!/^bakh?[0-5]$/.test(slot)) fail(400, 'bad_slot');
    const t = await store.text(env, `state/${u.id}.${slot}.json`);
    if (!t) fail(404, 'not_found'); const o = JSON.parse(t); return json({ts:o.ts, data:o.data});
  }
  if (m === 'POST' && p === '/me/password') {                           // set or change your password (Google accounts can add one too)
    const b = await body(req, 10000), pw = String(b.password || '');
    if (!pwOk(pw)) fail(400, 'weak_password');
    if (u.pw && !(await pwCheck(String(b.old || ''), u.pw))) fail(401, 'wrong_password');
    await env.DB.prepare(`UPDATE users SET pw = ? WHERE id = ?`).bind(await pwHash(pw), u.id).run();
    await audit(env, u.actor, 'password_changed', u.email); return json({ok:true});
  }
  if (m === 'GET' && p === '/me/password') return json({has:!!u.pw});
  /* ----- the Admin Studio: admin password, admins list, audit log ----- */
  if (m === 'GET' && p === '/admin/status') {
    if (!u.role) fail(403, 'not_admin');
    return json({role:u.role, unlocked:u.admin, hasPassword:!!(await env.DB.prepare(`SELECT 1 FROM admin_pw WHERE email = ?`).bind(u.email).first())});
  }
  if (m === 'POST' && p === '/admin/unlock') {
    if (!u.role) fail(403, 'not_admin');
    await limit(env, 'au:' + u.id, 6, 9e5);
    const b = await body(req, 10000), pw = String(b.password || ''), row = await env.DB.prepare(`SELECT hash FROM admin_pw WHERE email = ?`).bind(u.email).first();
    if (!row) {                                                              // first time: this sets the admin password
      if (!pwOk(pw)) fail(400, 'weak_password');
      if (u.pw && await pwCheck(pw, u.pw)) fail(400, 'same_as_login');
      await env.DB.prepare(`INSERT INTO admin_pw (email, hash, set_at) VALUES (?, ?, ?)`).bind(u.email, await pwHash(pw), now()).run();
      await audit(env, u.actor, 'admin_password_set', u.email);
    } else if (!(await pwCheck(pw, row.hash))) { await audit(env, u.actor, 'admin_unlock_failed', u.email); fail(401, 'wrong_password'); }
    const key = rid(32);
    await env.DB.prepare(`INSERT INTO admin_keys (key, user_id, expires) VALUES (?, ?, ?)`).bind(await sha(key), u.id, now() + 30 * 6e4).run();
    await audit(env, u.actor, 'admin_unlock', u.email);
    return json({key, minutes:30, role:u.role});
  }
  if (m === 'POST' && p === '/admin/lock') {
    const k = req.headers.get('x-nuru-admin'); if (k) await env.DB.prepare(`DELETE FROM admin_keys WHERE key = ?`).bind(await sha(k)).run();
    return json({ok:true});
  }
  if (m === 'GET' && p === '/admin/admins') {
    if (!u.admin) fail(403, 'admin_locked');
    const extra = (await env.DB.prepare(`SELECT a.email, a.added_by, a.added_at, u.name, u.handle FROM admins a LEFT JOIN users u ON u.email = a.email ORDER BY a.added_at`).all()).results;
    const owners = [];
    for (const e of admins(env)) { const x = await env.DB.prepare(`SELECT name, handle FROM users WHERE email = ?`).bind(e).first(); owners.push({email:e, name:x?.name || '', handle:x?.handle || '', role:'owner'}); }
    return json({owners, admins:extra.map(x => ({...x, role:'admin'}))});
  }
  if (m === 'POST' && p === '/admin/admins') {                            // owners add or remove admins
    if (!u.admin) fail(403, 'admin_locked'); if (u.role !== 'owner') fail(403, 'owners_only');
    const b = await body(req, 10000), email = String(b.email || '').toLowerCase().trim();
    if (!emailOk(email)) fail(400, 'invalid_email');
    if (b.remove) {
      if (admins(env).includes(email)) fail(400, 'cannot_remove_owner');
      const t = await env.DB.prepare(`SELECT id FROM users WHERE email = ?`).bind(email).first();
      await env.DB.batch([env.DB.prepare(`DELETE FROM admins WHERE email = ?`).bind(email), env.DB.prepare(`DELETE FROM admin_pw WHERE email = ?`).bind(email),
        env.DB.prepare(`DELETE FROM admin_keys WHERE user_id = ?`).bind(t?.id || '-')]);
      await audit(env, u.actor, 'admin_removed', email); return json({ok:true});
    }
    if (admins(env).includes(email)) fail(400, 'already_admin');
    await env.DB.prepare(`INSERT OR IGNORE INTO admins (email, added_by, added_at) VALUES (?, ?, ?)`).bind(email, u.email, now()).run();
    await audit(env, u.actor, 'admin_added', email); return json({ok:true});
  }
  if (m === 'POST' && p === '/admin/admin-password-reset') {             // owners: an admin forgot their admin password
    if (!u.admin) fail(403, 'admin_locked'); if (u.role !== 'owner') fail(403, 'owners_only');
    const b = await body(req, 10000), email = String(b.email || '').toLowerCase().trim();
    if (email === u.email) fail(400, 'not_yourself');
    const t = await env.DB.prepare(`SELECT id FROM users WHERE email = ?`).bind(email).first();
    await env.DB.batch([env.DB.prepare(`DELETE FROM admin_pw WHERE email = ?`).bind(email), env.DB.prepare(`DELETE FROM admin_keys WHERE user_id = ?`).bind(t?.id || '-')]);
    await audit(env, u.actor, 'admin_password_cleared', email); return json({ok:true});
  }
  if (m === 'GET' && p === '/admin/audit') {
    if (!u.admin) fail(403, 'admin_locked');
    const before = +url.searchParams.get('before') || 9e15, kind = url.searchParams.get('kind') || 'all';
    const W = {all:'1 = 1', admin:`action NOT IN ('sign_in', 'sign_up', 'sign_in_failed', 'sign_in_blocked', 'password_reset')`, signin:`action IN ('sign_in', 'sign_up', 'sign_in_failed', 'sign_in_blocked', 'password_reset', 'admin_unlock', 'admin_unlock_failed')`, pay:`action LIKE 'payment_%'`}[kind] || '1 = 1';
    const rows = (await env.DB.prepare(`SELECT * FROM audit WHERE id < ? AND ${W} ORDER BY id DESC LIMIT 100`).bind(before).all()).results;
    return json({rows});
  }
  if (m === 'POST' && p === '/admin/password') {                        // admins: give someone a temporary password after checking who they are
    if (!u.admin) fail(403, 'admin_locked');
    const b = await body(req, 10000), email = String(b.email || '').toLowerCase().trim();
    const t = await env.DB.prepare(`SELECT id FROM users WHERE email = ?`).bind(email).first(); if (!t) fail(404, 'no_account');
    const temp = 'Nuru' + String(crypto.getRandomValues(new Uint32Array(1))[0] % 1e6).padStart(6, '0') + rid(2);
    await env.DB.batch([env.DB.prepare(`UPDATE users SET pw = ? WHERE id = ?`).bind(await pwHash(temp), t.id), env.DB.prepare(`DELETE FROM sessions WHERE user_id = ?`).bind(t.id)]);
    await audit(env, u.actor, 'user_password_reset', email); return json({temp});
  }
  if (m === 'POST' && p === '/pay/start') { await limit(env, 'pay:' + u.id, 20, 6e5); return json(await psStart(env, u, await body(req, 20000), url.origin)); }
  if (m === 'GET' && p === '/pay/status') {
    const ref = String(url.searchParams.get('ref') || ''), it = await getItem(env, 'pay', ref);
    if (!it || it.owner !== u.handle) fail(404, 'not_found');
    return json(await psSettle(env, ref) || it.d);
  }
  if (m === 'POST' && p === '/push/sub') {                              // turn on (or change) the daily verse reminder on this phone
    const b = await body(req, 5000), sub = b.sub || {}, ep = String(sub.endpoint || '');
    if (!(/^https:\/\/[^\s]+$/.test(ep) || (env.PUSH_TEST_HTTP === '1' && /^http:\/\/127\.0\.0\.1:\d+\//.test(ep))) || ep.length > 1000) fail(400, 'bad_subscription');
    const at = /^\d{2}:\d{2}$/.test(b.at || '') ? b.at : '07:00', tz = String(b.tz || 'UTC').slice(0, 64);
    await env.DB.prepare(`INSERT INTO push_subs (endpoint, user_id, sub, at, tz, last_day, created) VALUES (?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(endpoint) DO UPDATE SET user_id = excluded.user_id, sub = excluded.sub, at = excluded.at, tz = excluded.tz, last_day = CASE WHEN push_subs.at = excluded.at THEN push_subs.last_day ELSE NULL END`)
      .bind(ep, u.id, JSON.stringify(sub).slice(0, 2000), at, tz, localNow(tz).min > (+at.slice(0, 2) * 60 + +at.slice(3)) ? localNow(tz).day : null, now()).run();
    return json({ok:true, at, tz});
  }
  if (m === 'POST' && p === '/push/events') {                           // the reminders for this phone's tickets (the whole list each time)
    const b = await body(req, 20000), ep = String(b.endpoint || ''), items = (Array.isArray(b.items) ? b.items : []).slice(0, 100)
      .filter(x => /^[\w-]{1,60}$/.test(String(x.rid || '')) && Number.isFinite(+x.at)).map(x => ({rid:String(x.rid), at:Math.round(+x.at)}));
    if (!(/^https:\/\/[^\s]+$/.test(ep) || (env.PUSH_TEST_HTTP === '1' && /^http:\/\/127\.0\.0\.1:\d+\//.test(ep))) || ep.length > 1000) fail(400, 'bad_subscription');
    const keep = new Set(items.map(x => x.rid)), old = (await env.DB.prepare(`SELECT rid, at, sent FROM push_ev WHERE endpoint = ?`).bind(ep).all()).results;
    const q = old.filter(o => !keep.has(o.rid)).map(o => env.DB.prepare(`DELETE FROM push_ev WHERE endpoint = ? AND rid = ?`).bind(ep, o.rid));
    for (const x of items) { const o = old.find(o => o.rid === x.rid); if (o && o.at === x.at) continue;
      q.push(env.DB.prepare(`INSERT OR REPLACE INTO push_ev (endpoint, rid, user_id, at, sent) VALUES (?, ?, ?, ?, 0)`).bind(ep, x.rid, u.id, x.at)); }
    if (q.length) await env.DB.batch(q);
    return json({ok:true, n:items.length});
  }
  if (m === 'POST' && p === '/push/journey') {                          // turn the daily Bible Journey reminder on, off, or change its time
    const b = await body(req, 3000), ep = String(b.endpoint || '');
    if (!(/^https:\/\/[^\s]+$/.test(ep) || (env.PUSH_TEST_HTTP === '1' && /^http:\/\/127\.0\.0\.1:\d+\//.test(ep))) || ep.length > 1000) fail(400, 'bad_subscription');
    if (!b.on) { await env.DB.prepare(`DELETE FROM push_jr WHERE endpoint = ?`).bind(ep).run(); return json({ok:true, on:false}); }
    const at = /^\d{2}:\d{2}$/.test(b.at || '') ? b.at : '19:00', tz = String(b.tz || 'UTC').slice(0, 64), done = b.doneToday ? localNow(tz).day : null;
    await env.DB.prepare(`INSERT INTO push_jr (endpoint, user_id, at, tz, done_day, sent_day) VALUES (?, ?, ?, ?, ?, NULL)
      ON CONFLICT(endpoint) DO UPDATE SET user_id = excluded.user_id, at = excluded.at, tz = excluded.tz, done_day = COALESCE(excluded.done_day, push_jr.done_day)`).bind(ep, u.id, at, tz, done).run();
    return json({ok:true, on:true, at, tz});
  }
  if (m === 'POST' && p === '/push/journey/done') {                     // a level was done today: no reminder today, on any of this person's phones
    const rows = (await env.DB.prepare(`SELECT endpoint, tz FROM push_jr WHERE user_id = ?`).bind(u.id).all()).results;
    if (rows.length) await env.DB.batch(rows.map(r => env.DB.prepare(`UPDATE push_jr SET done_day = ? WHERE endpoint = ?`).bind(localNow(r.tz || 'UTC').day, r.endpoint)));
    return json({ok:true});
  }
  if (m === 'GET' && p === '/wc/board') { const w = url.searchParams.has('week') ? +url.searchParams.get('week') : wcWeek(now()); return json(await wcBoard(env, w, u.id, url.searchParams.get('upto'), u.admin && url.searchParams.get('all') === '1')); }
  if (m === 'GET' && p === '/wc/plan') { const w = +url.searchParams.get('week'); const r = await env.DB.prepare(`SELECT data, updated FROM wc_plan WHERE week = ?`).bind(w).first(); return json({week:w, plan:r ? JSON.parse(r.data) : null, updated:r?.updated || 0}); }
  if (m === 'PUT' && p === '/wc/plan') {                                // owners and admins plan a week
    if (!u.admin) fail(403, 'not_admin');
    const b = await body(req, 60000), w = +b.week, cur = wcWeek(now()), utcDay = new Date(now()).getUTCDay() || 7, plan = wcPlanOk(b.plan || {});
    if (!(w >= cur && w <= cur + 8)) fail(400, 'week_not_open');
    const old = await env.DB.prepare(`SELECT data FROM wc_plan WHERE week = ?`).bind(w).first(), was = old ? JSON.parse(old.data) : {days:{}};
    if (w === cur) { for (const k of ['1', '2', '3', '4', '5']) if (+k <= Math.min(5, utcDay + 1) && JSON.stringify(plan.days[k] || null) !== JSON.stringify(was.days?.[k] || null)) fail(400, 'day_started');
      if ((plan.theme || '') !== (was.theme || '')) fail(400, 'week_started'); }
    await env.DB.prepare(`INSERT OR REPLACE INTO wc_plan (week, data, by, updated) VALUES (?, ?, ?, ?)`).bind(w, JSON.stringify(plan), u.id, now()).run();
    try { await audit(env, u.email, 'weekly_challenge_planned', 'week ' + w, plan.theme ? 'theme: ' + plan.theme : Object.keys(plan.days).length + ' day(s) set'); } catch (e) {}
    return json({ok:true, week:w, plan});
  }
  if (m === 'GET' && p === '/wc/sparks') {
    const cur = wcWeek(now()); for (const w of [cur - 1, cur - 2]) await wcAwardWeek(env, w);
    const last = await env.DB.prepare(`SELECT week, rank, sparks FROM wc_awards WHERE user_id = ? ORDER BY week DESC LIMIT 1`).bind(u.id).first();
    const week = await env.DB.prepare(`SELECT COALESCE(SUM(score / 5), 0) AS n FROM wc_scores WHERE user_id = ? AND week = ?`).bind(u.id, cur).first();
    const winners = (await env.DB.prepare(`SELECT a.rank, a.sparks, u.name FROM wc_awards a JOIN users u ON u.id = a.user_id WHERE a.week = ? AND a.rank <= 3 ORDER BY a.rank`).bind(cur - 1).all()).results;
    return json({balance:await wcSparks(env, u.id), thisWeek:week?.n || 0, last:last || null, winners, prices:WC_PRICES});
  }
  if (m === 'POST' && p === '/wc/unlock') fail(410, 'themes_are_bought');   // themes are bought, not won (sparks are points only)
  if (false) {
    const b = await body(req, 1000), item = String(b.theme || '').replace(/[^\w-]/g, '').slice(0, 40); if (!item) fail(400, 'bad_theme');
    await limit(env, 'wcu:' + u.id, 20, 36e5);
    if (await env.DB.prepare(`SELECT 1 FROM wc_spend WHERE user_id = ? AND item = ?`).bind(u.id, 'theme:' + item).first()) return json({ok:true, already:true, balance:await wcSparks(env, u.id)});
    const bal = await wcSparks(env, u.id), cost = wcPrice(item); if (bal < cost) fail(400, 'not_enough_sparks');
    await env.DB.prepare(`INSERT INTO wc_spend (user_id, item, sparks, at) VALUES (?, ?, ?, ?)`).bind(u.id, 'theme:' + item, cost, now()).run();
    return json({ok:true, balance:bal - cost, cost});
  }
  if (m === 'POST' && p === '/wc/score') {                               // weekly challenge points, each kind once
    await limit(env, 'wc:' + u.id, 60, 36e5);
    const b = await body(req, 2000), week = +b.week, day = +b.day, total = +b.total || 1, correct = +b.correct || 0, cur = wcWeek(now());
    const utcDay = new Date(now()).getUTCDay() || 7, utcH = new Date(now()).getUTCHours();   // 1 = Monday … 7 = Sunday
    const early = week === cur + 1 && utcDay === 7 && utcH >= 9;                  // east of UTC, Monday starts while it is still Sunday in UTC
    const late = week === cur - 1 && utcDay === 1 && utcH < 14;                   // west of UTC, Sunday goes on into Monday UTC
    if (week !== cur && !early && !late) fail(400, 'week_over');
    const pts = wcPoints(day, total, correct); if (pts == null) fail(400, 'bad_score');
    const g = day > 10 ? day - 10 : day;                                          // the weekday a note belongs to
    if (day <= 5 || day > 10) { if (late || (early ? g > 1 : g > utcDay + 1 || (utcDay === 7 && utcH >= 12))) fail(400, 'not_yet'); }   // a day's game closes when the weekend comes
    else if (early || (week === cur && utcDay < 5)) fail(400, 'not_yet');          // Saturday and Sunday open after Friday
    const r = await env.DB.prepare(`INSERT OR IGNORE INTO wc_scores (week, user_id, day, score, correct, total, at) VALUES (?, ?, ?, ?, ?, ?, ?)`).bind(week, u.id, day, pts, day <= 5 ? correct : 0, day <= 5 ? total : 1, now()).run();
    if (day <= 5 && r.meta?.changes) { const n = await env.DB.prepare(`SELECT COUNT(*) AS n FROM wc_scores WHERE week = ? AND user_id = ? AND day BETWEEN 1 AND 5`).bind(week, u.id).first();
      if ((n?.n || 0) >= 5) await env.DB.prepare(`INSERT OR IGNORE INTO wc_scores (week, user_id, day, score, correct, total, at) VALUES (?, ?, 9, ?, 0, 1, ?)`).bind(week, u.id, WC_PTS.perfect, now()).run(); }
    return json({ok:true, counted:!!r.meta?.changes, score:pts});
  }
  if (m === 'POST' && p === '/push/loc') {                               // where this phone is, for "Events near me" (county or a rough point)
    const b = await body(req, 3000), ep = String(b.endpoint || '');
    if (!(/^https:\/\/[^\s]+$/.test(ep) || (env.PUSH_TEST_HTTP === '1' && /^http:\/\/127\.0\.0\.1:\d+\//.test(ep))) || ep.length > 1000) fail(400, 'bad_subscription');
    if (!b.on) { await env.DB.prepare(`DELETE FROM push_loc WHERE endpoint = ?`).bind(ep).run(); return json({ok:true, on:false}); }
    const n = v => v === '' || v == null || isNaN(+v) ? null : Math.round(+v * 100) / 100;
    await env.DB.prepare(`INSERT INTO push_loc (endpoint, user_id, county, lat, lng, country, tz, updated) VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(endpoint) DO UPDATE SET user_id = excluded.user_id, county = excluded.county, lat = excluded.lat, lng = excluded.lng, country = excluded.country, tz = excluded.tz, updated = excluded.updated`)
      .bind(ep, u.id, String(b.county || '').slice(0, 60), n(b.lat), n(b.lng), String(b.country || '').slice(0, 4), String(b.tz || 'Africa/Nairobi').slice(0, 64), now()).run();
    return json({ok:true, on:true});
  }
  if (m === 'POST' && p === '/mk/approve') {                             // an admin confirmed a marketing payment: plan the notifications
    if (!u.admin) fail(403, 'not_admin');
    const b = await body(req, 3000), eid = String(b.eid || ''), pkg = String(b.pkg || ''), pay = String(b.pay || '').slice(0, 60), it = await getItem(env, 'event', eid);
    if (!it || !it.d || it.deleted) fail(404, 'not_found'); if (!['reach', 'full'].includes(pkg) || !pay) fail(400, 'bad_package');
    const pi = await getItem(env, 'pay', pay); if (!pi || !pi.d || pi.d.plan?.id !== eid || pi.d.plan?.pkg !== pkg || pi.d.status !== 'confirmed') fail(400, 'payment_not_confirmed');
    const e = it.d, t = now(), start = +e.start || 0, ends = start || t + 30 * 864e5;
    if (start && start < t) fail(400, 'event_started');
    const when = new Date(start + 3 * 36e5), wd = when.toLocaleDateString('en-GB', {weekday:'short', day:'numeric', month:'short', timeZone:'UTC'}), place = e.format === 'online' ? 'Online' : (e.town || e.venue || e.county || '');
    const code = (e.codes || []).find(c => c && c.on !== false && (+c.pct > 0) && (!c.exp || new Date(c.exp + 'T23:59:59Z').getTime() > t));
    const tail = code ? ` Use code ${String(code.code).slice(0, 20)} for ${+code.pct}% off.` : '';
    const title = String(e.title || 'An event near you').slice(0, 80), base = [wd, place].filter(Boolean).join(' · ');
    const shots = [{n:1, at:Math.max(t, (() => { const l = localNow('Africa/Nairobi'); return l.min >= 8 * 60 && l.min <= 19 * 60 ? t : mk9(l.min > 19 * 60 ? t + 864e5 : t); })()), title:'📣 Event near you: ' + title, body:base + '.' + tail + '\nTap to see the event'}];
    if (pkg === 'full' && start) { const at3 = mk9(start - 3 * 864e5); if (at3 > shots[0].at + 864e5) shots.push({n:2, at:at3, title:'⏳ 3 days to go: ' + title, body:base + '. Get your place before it fills up.' + tail + '\nTap to see the event'}); }
    await env.DB.batch(shots.map(x => env.DB.prepare(`INSERT OR IGNORE INTO mk_blast (id, eid, n, at, title, body, county, lat, lng, online, ends, owner, state, created) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)`)
      .bind(pay + ':' + x.n, eid, x.n, x.at, x.title.slice(0, 120), x.body.slice(0, 300), String(e.county || ''), e.lat ?? null, e.lng ?? null, e.format === 'online' ? 1 : 0, ends, it.owner, t)));
    await audit(env, u.actor, 'event_marketing', eid + ' ' + pkg);
    return json({ok:true, shots:shots.map(x => ({n:x.n, at:x.at}))});
  }
  if (m === 'GET' && p === '/mk/stats') {                                // the organiser (or an admin) sees how the notifications went
    const eid = String(url.searchParams.get('eid') || ''), it = await getItem(env, 'event', eid);
    if (!it || (it.owner !== u.handle && !u.admin)) fail(404, 'not_found');
    const L = (await env.DB.prepare(`SELECT b.id, b.n, b.at, b.state, b.queued, (SELECT COUNT(*) FROM mk_q q WHERE q.bid = b.id AND q.pushed = 1) AS sent, (SELECT COUNT(*) FROM mk_q q WHERE q.bid = b.id AND q.got IS NOT NULL) AS got, (SELECT COUNT(*) FROM mk_q q WHERE q.bid = b.id AND q.opened IS NOT NULL) AS opened FROM mk_blast b WHERE b.eid = ? ORDER BY b.at`).bind(eid).all()).results;
    return json({blasts:L});
  }
  if (m === 'POST' && p === '/push/wc') {                                // the weekly challenge reminder (Monday to Friday, on days not yet played)
    const b = await body(req, 3000), ep = String(b.endpoint || '');
    if (!(/^https:\/\/[^\s]+$/.test(ep) || (env.PUSH_TEST_HTTP === '1' && /^http:\/\/127\.0\.0\.1:\d+\//.test(ep))) || ep.length > 1000) fail(400, 'bad_subscription');
    if (!b.on) { await env.DB.prepare(`DELETE FROM push_wc WHERE endpoint = ?`).bind(ep).run(); return json({ok:true, on:false}); }
    const at = /^\d{2}:\d{2}$/.test(b.at || '') ? b.at : '08:00', tz = String(b.tz || 'UTC').slice(0, 64);
    await env.DB.prepare(`INSERT INTO push_wc (endpoint, user_id, at, tz, sent_day, weekend) VALUES (?, ?, ?, ?, NULL, ?) ON CONFLICT(endpoint) DO UPDATE SET user_id = excluded.user_id, at = excluded.at, tz = excluded.tz, weekend = excluded.weekend`).bind(ep, u.id, at, tz, b.weekend === false ? 0 : 1).run();
    return json({ok:true, on:true, at, tz, weekend:b.weekend !== false});
  }
  if (m === 'POST' && p === '/push/off') { const b = await body(req, 3000); await env.DB.prepare(`DELETE FROM push_subs WHERE endpoint = ? AND user_id = ?`).bind(String(b.endpoint || ''), u.id).run(); return json({ok:true}); }
  if (m === 'POST' && p === '/push/test') {
    await limit(env, 'pt:' + u.id, 5, 36e5);
    const b = await body(req, 3000), row = await env.DB.prepare(`SELECT endpoint FROM push_subs WHERE endpoint = ? AND user_id = ?`).bind(String(b.endpoint || ''), u.id).first();
    if (!row) fail(404, 'not_found'); return json({status:await pushSend(env, row.endpoint)});
  }
  if (m === 'POST' && p === '/upload/video') return uploadVideo(req, env, u, url);
  if (m === 'POST' && p === '/upload') return upload(req, env, u);
  if (m === 'POST' && p === '/sync') return sync(req, env, u);
  if (m === 'POST' && p === '/me/delete') {
    const b = await body(req, 1000); if (b.confirm !== true) fail(400, 'confirm');
    await audit(env, u.actor, 'account_deleted', '@' + u.handle, 'can be restored for 30 days');
    await softDelete(env, u);
    return json({ok:true, until:now() + UNDO_MS});
  }
  fail(404, 'not_found');
}
