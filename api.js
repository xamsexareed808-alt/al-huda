// Sign-in, data and files over HTTPS. Nothing here decides who may see what: the server does.
'use strict';
const API = (() => {
  const { url, key } = window.ALHUDA, SK = 'alhuda:s';
  let s = null, keep = false, refreshing = null;
  const read = st => { try { return JSON.parse(st.getItem(SK)); } catch (e) { return null; } };
  s = read(sessionStorage);
  if (!s) { s = read(localStorage); keep = !!s; }
  const store = v => {
    s = v;
    try {
      sessionStorage.removeItem(SK); localStorage.removeItem(SK);
      if (v) (keep ? localStorage : sessionStorage).setItem(SK, JSON.stringify(v));
    } catch (e) { /* private mode: stay signed in for this page only */ }
  };
  class ApiError extends Error {
    constructor(status, message, code) { super(message); this.status = status; this.code = code; }
  }
  const NET = 'Internetka ma shaqaynayo. Hubi, kadibna isku day mar kale.';
  async function http(path, opt = {}) {
    let r;
    try { r = await fetch(url + path, { signal: path.startsWith('/auth/') ? AbortSignal.timeout(20000) : undefined, ...opt, headers: { apikey: key, ...(opt.headers || {}) }, cache: 'no-store' }); }
    catch (e) { throw new ApiError(0, NET); }
    if (opt.raw && r.ok) return r;
    const t = await r.text(); let j = null; try { j = t ? JSON.parse(t) : null; } catch (e) { /* not JSON */ }
    if (!r.ok) throw new ApiError(r.status, (j && (j.message || j.msg || j.error_description)) || '', j && (j.error_code || j.code));
    return j;
  }
  const auth = (path, body, method = 'POST', headers = {}) =>
    http('/auth/v1/' + path, { method, headers: { 'Content-Type': 'application/json', ...headers }, body: body && JSON.stringify(body) });
  const take = j => store({ a: j.access_token, r: j.refresh_token, x: Date.now() + j.expires_in * 1000 });
  async function token() {
    if (!s) throw new ApiError(401, 'signed_out');
    if (Date.now() < s.x - 60000) return s.a;
    refreshing = refreshing || (async () => {
      const go = async () => {
        if (keep) { const o = read(localStorage); if (o && o.x > s.x) { s = o; if (Date.now() < s.x - 60000) return; } }
        try { take(await auth('token?grant_type=refresh_token', { refresh_token: s.r })); }
        catch (e) { if (e.status >= 400 && e.status < 500 && e.status !== 429) { store(null); throw new ApiError(401, 'signed_out'); } throw e; }
      };
      try { await (keep && navigator.locks ? navigator.locks.request('alhuda-refresh', go) : go()); } finally { refreshing = null; }
    })();
    await refreshing;
    return s.a;
  }
  const authed = async (path, opt = {}) => http(path, { ...opt, headers: { ...(opt.headers || {}), Authorization: 'Bearer ' + await token() } });
  const json = body => ({ method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
  // Same label as in supabase/functions/accounts.
  const mail = u => 'u' + [...new TextEncoder().encode(u)].map(b => b.toString(16).padStart(2, '0')).join('') + '@alhuda.invalid';
  const obj = n => n.split('/').map(encodeURIComponent).join('/');
  return {
    ApiError,
    signedIn: () => !!s,
    uid: () => JSON.parse(atob(s.a.split('.')[1].replace(/-/g, '+').replace(/_/g, '/'))).sub,
    async signIn(u, password, remember) { const j = await auth('token?grant_type=password', { email: mail(u), password }); keep = remember; take(j); },
    async signOut() { const a = s && s.a; store(null); if (a) auth('logout?scope=local', null, 'POST', { Authorization: 'Bearer ' + a }).catch(() => {}); },
    async changePassword(u, old, password) {
      await auth('token?grant_type=password', { email: mail(u), password: old });
      await auth('user', { password }, 'PUT', { Authorization: 'Bearer ' + await token() });
    },
    rpc: (fn, body = {}) => authed('/rest/v1/rpc/' + fn, json(body)),
    accounts: body => authed('/functions/v1/accounts', json(body)),
    setup: body => http('/functions/v1/accounts', json({ ...body, action: 'setup' })),
    async upload(blob, ext) {
      const name = this.uid() + '/' + crypto.randomUUID() + '.' + ext;
      await authed('/storage/v1/object/files/' + obj(name), { method: 'POST', headers: { 'Content-Type': blob.type, 'x-upsert': 'false' }, body: blob });
      return name;
    },
    removeFile: name => authed('/storage/v1/object/files', { method: 'DELETE', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ prefixes: [name] }) }),
    async file(name) { return (await authed('/storage/v1/object/authenticated/files/' + obj(name), { raw: true })).blob(); },
  };
})();
