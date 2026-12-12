// bookin26 — private trip bookings for bookin26.listedin.org
// App Designer: MohdRiduan
// All booking data + screenshots live in KV (binding: KV). Nothing private is stored in this repo.
// Admin emails come from the ADMIN_EMAILS secret (comma-separated), set in Cloudflare.

const SESSION_TTL = 60 * 60 * 24 * 14; // 14 days
const MAX_FAILS = 6;
const PBKDF2_ITER = 100000; // Workers maximum

const admins = (env) =>
  String(env.ADMIN_EMAILS || "").split(",").map((s) => s.trim().toLowerCase()).filter(Boolean);

export default {
  async fetch(req, env) {
    try {
      return await route(req, env);
    } catch (e) {
      return json({ error: "Server error" }, 500);
    }
  },
};

async function route(req, env) {
  const url = new URL(req.url);
  const p = url.pathname;
  const m = req.method;

  if (m !== "GET" && m !== "HEAD") {
    const origin = req.headers.get("Origin");
    if (origin && origin !== url.origin) return json({ error: "Bad origin" }, 403);
  }

  const me = await getSession(req, env);

  if (p === "/" && m === "GET") return page(me ? APP_HTML : NOPE_HTML);
  if (p === "/login" && m === "GET") return me ? redirect("/") : page(LOGIN_HTML);
  if (p === "/robots.txt") return new Response("User-agent: *\nDisallow: /\n", { headers: { "content-type": "text/plain" } });

  if (p === "/api/login" && m === "POST") return login(req, env);

  if (p.startsWith("/api/")) {
    if (!me) return json({ error: "Not logged in" }, 401);
    if (p === "/api/me" && m === "GET") return json({ email: me.email, admins: admins(env) });
    if (p === "/api/logout" && m === "POST") {
      await env.KV.delete("sess:" + me.token);
      return json({ ok: true }, 200, { "Set-Cookie": cookie("", 0) });
    }
    if (p === "/api/password" && m === "POST") return changePassword(req, env, me);
    if (p === "/api/reset-other" && m === "POST") return resetOther(req, env, me);
    if (p === "/api/data" && m === "GET") {
      const d = await env.KV.get("data", "json");
      return json(d || { rev: 0, empty: true, trip: {}, hotels: [], trains: [] });
    }
    if (p === "/api/data" && m === "PUT") return saveData(req, env, me);
    if (p === "/api/import" && m === "POST") return importBundle(req, env, me);
    if (p === "/api/img" && m === "POST") return uploadImg(req, env);
    const im = p.match(/^\/api\/img\/([a-z0-9-]{1,64})$/);
    if (im && m === "GET") {
      const { value, metadata } = await env.KV.getWithMetadata("img:" + im[1], "arrayBuffer");
      if (!value) return new Response("Not found", { status: 404 });
      return new Response(value, {
        headers: { "content-type": (metadata && metadata.type) || "image/jpeg", "cache-control": "private, max-age=86400", "x-content-type-options": "nosniff" },
      });
    }
    if (im && m === "DELETE") {
      await env.KV.delete("img:" + im[1]);
      return json({ ok: true });
    }
    return json({ error: "Not found" }, 404);
  }
  return me ? redirect("/") : page(NOPE_HTML, 404);
}

/* ---------------- auth ---------------- */

async function login(req, env) {
  const b = await safeJson(req);
  const email = String(b.email || "").trim().toLowerCase();
  const generic = json({ error: "Invalid login" }, 401);
  if (!admins(env).includes(email)) {
    await sleep(400);
    return generic;
  }
  const failKey = "fail:" + email;
  const fails = parseInt((await env.KV.get(failKey)) || "0", 10);
  if (fails >= MAX_FAILS) return json({ error: "Too many attempts. Try again in 15 minutes." }, 429);

  const user = await env.KV.get("user:" + email, "json");

  // First access: no password yet -> must set one using the SETUP_CODE secret
  if (!user) {
    if (!b.setupCode) return json({ need: "setup" });
    if (!env.SETUP_CODE) return json({ error: "Setup is disabled: SETUP_CODE secret not set in Cloudflare." }, 403);
    if (!timingSafeEq(String(b.setupCode), String(env.SETUP_CODE))) {
      await env.KV.put(failKey, String(fails + 1), { expirationTtl: 900 });
      return json({ error: "Wrong setup code" }, 401);
    }
    const err = pwRule(b.newPassword);
    if (err) return json({ error: err }, 400);
    await env.KV.put("user:" + email, JSON.stringify(await makeHash(b.newPassword)));
    return newSession(env, email);
  }

  if (!(await checkHash(String(b.password || ""), user))) {
    await env.KV.put(failKey, String(fails + 1), { expirationTtl: 900 });
    return generic;
  }
  await env.KV.delete(failKey);
  return newSession(env, email);
}

async function changePassword(req, env, me) {
  const b = await safeJson(req);
  const user = await env.KV.get("user:" + me.email, "json");
  if (!user || !(await checkHash(String(b.current || ""), user))) return json({ error: "Current password is wrong" }, 401);
  const err = pwRule(b.newPassword);
  if (err) return json({ error: err }, 400);
  await env.KV.put("user:" + me.email, JSON.stringify(await makeHash(b.newPassword)));
  return json({ ok: true });
}

// Either admin can reset the OTHER admin -> that person sets a new password with the setup code
async function resetOther(req, env, me) {
  const b = await safeJson(req);
  const email = String(b.email || "").toLowerCase();
  if (!admins(env).includes(email) || email === me.email) return json({ error: "Pick the other admin" }, 400);
  await env.KV.delete("user:" + email);
  await env.KV.delete("fail:" + email);
  return json({ ok: true });
}

function pwRule(pw) {
  pw = String(pw || "");
  if (pw.length < 10) return "Password must be at least 10 characters";
  if (pw.length > 200) return "Password too long";
  return null;
}

async function newSession(env, email) {
  const token = b64url(crypto.getRandomValues(new Uint8Array(32)));
  await env.KV.put("sess:" + token, JSON.stringify({ email, at: Date.now() }), { expirationTtl: SESSION_TTL });
  return json({ ok: true }, 200, { "Set-Cookie": cookie(token, SESSION_TTL) });
}

async function getSession(req, env) {
  const c = req.headers.get("Cookie") || "";
  const mm = c.match(/(?:^|;\s*)__Host-b26=([A-Za-z0-9_-]{20,})/);
  if (!mm) return null;
  const s = await env.KV.get("sess:" + mm[1], "json");
  if (!s || !admins(env).includes(s.email)) return null;
  return { email: s.email, token: mm[1] };
}

function cookie(v, age) {
  return `__Host-b26=${v}; Path=/; Max-Age=${age}; HttpOnly; Secure; SameSite=Strict`;
}

async function makeHash(pw) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const hash = await pbkdf2(pw, salt, PBKDF2_ITER);
  return { salt: b64url(salt), hash: b64url(hash), iter: PBKDF2_ITER, at: Date.now() };
}
async function checkHash(pw, u) {
  const h = await pbkdf2(pw, unb64url(u.salt), u.iter || PBKDF2_ITER);
  return timingSafeEq(b64url(h), u.hash);
}
async function pbkdf2(pw, salt, iter) {
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(pw), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt, iterations: iter }, key, 256);
  return new Uint8Array(bits);
}
function timingSafeEq(a, b) {
  const x = new TextEncoder().encode(a), y = new TextEncoder().encode(b);
  let d = x.length ^ y.length;
  for (let i = 0; i < Math.max(x.length, y.length); i++) d |= (x[i] || 0) ^ (y[i] || 0);
  return d === 0;
}

/* ---------------- data ---------------- */

async function saveData(req, env, me) {
  const b = await safeJson(req);
  if (!b || !b.data || !Array.isArray(b.data.hotels) || !Array.isArray(b.data.trains)) return json({ error: "Bad data" }, 400);
  const cur = (await env.KV.get("data", "json")) || { rev: 0 };
  if ((b.baseRev || 0) !== (cur.rev || 0)) return json({ error: "conflict", current: cur }, 409);
  const d = b.data;
  delete d.empty;
  d.rev = (cur.rev || 0) + 1;
  d.updatedAt = new Date().toISOString();
  d.updatedBy = me.email;
  const s = JSON.stringify(d);
  if (s.length > 2_000_000) return json({ error: "Data too large" }, 413);
  await env.KV.put("data", s);
  return json(d);
}

async function importBundle(req, env, me) {
  const b = await safeJson(req);
  if (!b || !b.data || !Array.isArray(b.data.hotels)) return json({ error: "Not a bookin26 seed file" }, 400);
  let n = 0;
  for (const [id, b64] of Object.entries(b.images || {})) {
    if (!/^[a-z0-9-]{1,64}$/.test(id)) continue;
    await env.KV.put("img:" + id, unb64(b64), { metadata: { type: "image/jpeg" } });
    n++;
  }
  const cur = (await env.KV.get("data", "json")) || { rev: 0 };
  const d = b.data;
  delete d.empty;
  d.rev = (cur.rev || 0) + 1;
  d.updatedAt = new Date().toISOString();
  d.updatedBy = me.email;
  await env.KV.put("data", JSON.stringify(d));
  return json({ ok: true, images: n, rev: d.rev });
}

async function uploadImg(req, env) {
  const type = req.headers.get("content-type") || "";
  if (!/^image\/(jpeg|png|webp)$/.test(type)) return json({ error: "JPEG/PNG/WebP only" }, 415);
  const buf = await req.arrayBuffer();
  if (buf.byteLength > 8 * 1024 * 1024) return json({ error: "Max 8 MB" }, 413);
  const rnd = Array.from(crypto.getRandomValues(new Uint8Array(4)), (x) => x.toString(16).padStart(2, "0")).join("");
  const id = "u-" + Date.now().toString(36) + "-" + rnd;
  await env.KV.put("img:" + id, buf, { metadata: { type } });
  return json({ id });
}

/* ---------------- helpers ---------------- */

function secHeaders(nonce) {
  return {
    "content-type": "text/html; charset=utf-8",
    "cache-control": "no-store",
    "x-robots-tag": "noindex, nofollow",
    "x-frame-options": "DENY",
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
    "permissions-policy": "geolocation=(), camera=(), microphone=()",
    "strict-transport-security": "max-age=31536000",
    "content-security-policy": `default-src 'self'; script-src 'nonce-${nonce}'; style-src 'self' 'unsafe-inline'; img-src 'self' blob: data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'`,
  };
}
function page(html, status = 200) {
  const nonce = b64url(crypto.getRandomValues(new Uint8Array(16)));
  return new Response(html.replaceAll("__NONCE__", nonce), { status, headers: secHeaders(nonce) });
}
function json(o, status = 200, extra = {}) {
  return new Response(JSON.stringify(o), { status, headers: { "content-type": "application/json", "cache-control": "no-store", ...extra } });
}
function redirect(to) {
  return new Response(null, { status: 302, headers: { Location: to } });
}
async function safeJson(req) {
  try { return await req.json(); } catch { return {}; }
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
function b64url(u8) {
  let s = ""; for (const c of u8) s += String.fromCharCode(c);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function unb64url(s) { return unb64(s.replace(/-/g, "+").replace(/_/g, "/")); }
function unb64(s) {
  const bin = atob(s); const u = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) u[i] = bin.charCodeAt(i);
  return u;
}

/* ---------------- pages ---------------- */

const BASE_CSS = `
:root{--bg:#160d08;--bg2:#1f130c;--card:#2a1910;--card2:#341f13;--line:#4d2f1c;--or:#f28c28;--am:#ffb35c;--tx:#f6e7d9;--mu:#b8987f;--red:#ff6a4d;--grn:#9ccf6a}
*{box-sizing:border-box}html,body{margin:0;background:var(--bg);color:var(--tx);font:15px/1.45 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
a{color:var(--am)}button,input,select,textarea{font:inherit;color:inherit}
.btn{background:var(--or);color:#1a0e06;border:0;border-radius:10px;padding:10px 14px;font-weight:700;cursor:pointer;text-decoration:none;display:inline-block}
.btn.ghost{background:transparent;color:var(--am);border:1px solid var(--line)}
.btn.sm{padding:6px 10px;font-size:13px;border-radius:8px}
.btn.danger{background:var(--red);color:#fff}
input,select,textarea{width:100%;background:var(--bg2);border:1px solid var(--line);border-radius:10px;padding:10px 12px;outline:none}
input:focus,textarea:focus,select:focus{border-color:var(--or)}
label{display:block;font-size:12px;color:var(--mu);margin:10px 0 4px;text-transform:uppercase;letter-spacing:.04em}
`;

const NOPE_HTML = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex"><title>Nothing to see here</title>
<style>${BASE_CSS}
body{min-height:100vh;display:grid;place-items:center;text-align:center;background:radial-gradient(circle at 50% 30%,#3a200f,#160d08 70%)}
.eye{font-size:72px;animation:look 3s infinite}@keyframes look{0%,40%,100%{transform:translateX(0)}50%,70%{transform:translateX(-12px)}80%,90%{transform:translateX(12px)}}
h1{font-size:28px;margin:12px 0 6px;color:var(--am)}p{color:var(--mu);margin:0}
</style></head><body><main><div class="eye">👀</div><h1>Nothing to see here ;)</h1><p>Move along, traveller. This page is private.</p></main></body></html>`;

const LOGIN_HTML = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex"><title>bookin26 · sign in</title>
<style>${BASE_CSS}
body{min-height:100vh;display:grid;place-items:center;padding:20px;background:radial-gradient(circle at 50% 0%,#3a200f,#160d08 65%)}
.box{width:100%;max-width:380px;background:var(--card);border:1px solid var(--line);border-radius:18px;padding:24px}
h1{margin:0 0 4px;color:var(--or);font-size:26px}.sub{color:var(--mu);margin:0 0 10px}
.err{color:var(--red);min-height:20px;margin-top:10px;font-size:14px}.hide{display:none}.btn{width:100%;margin-top:16px}
.note{font-size:13px;color:var(--mu);background:var(--bg2);border-radius:10px;padding:10px;margin-top:10px}
</style></head><body><form class="box" id="f" autocomplete="on">
<h1>✈ bookin26</h1><p class="sub">Admins only.</p>
<label for="em">Email</label><input id="em" type="email" autocomplete="username" required>
<div id="pwrow"><label for="pw">Password</label><input id="pw" type="password" autocomplete="current-password"></div>
<div id="setup" class="hide"><div class="note">First access: set your password. Enter the setup code (the SETUP_CODE secret in Cloudflare).</div>
<label for="sc">Setup code</label><input id="sc" type="password" autocomplete="off">
<label for="np">New password (min 10)</label><input id="np" type="password" autocomplete="new-password">
<label for="np2">Confirm new password</label><input id="np2" type="password" autocomplete="new-password"></div>
<button class="btn" id="go">Sign in</button><div class="err" id="err"></div></form>
<script nonce="__NONCE__">
const $=id=>document.getElementById(id);let setup=false;
$('f').onsubmit=async e=>{e.preventDefault();$('err').textContent='';
 const body={email:$('em').value.trim()};
 if(setup){if($('np').value!==$('np2').value){$('err').textContent='Passwords do not match';return}body.setupCode=$('sc').value;body.newPassword=$('np').value}
 else body.password=$('pw').value;
 $('go').disabled=true;
 try{const r=await fetch('/api/login',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(body)});const j=await r.json();
  if(j.need==='setup'){setup=true;$('setup').classList.remove('hide');$('pwrow').classList.add('hide');$('go').textContent='Set password & enter';}
  else if(j.ok)location.href='/';else $('err').textContent=j.error||'Login failed';}
 catch(x){$('err').textContent='Network error'}
 $('go').disabled=false;};
</script></body></html>`;

const APP_HTML = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover"><meta name="robots" content="noindex"><meta name="theme-color" content="#160d08"><title>bookin26</title>
<style>${BASE_CSS}
header{position:sticky;top:0;z-index:5;background:#160d08;padding:14px 16px 0;border-bottom:1px solid var(--line)}
.top{display:flex;align-items:center;gap:10px}.logo{font-weight:800;font-size:22px;color:var(--or);letter-spacing:-.02em}.logo span{color:var(--am);font-weight:500;font-size:13px;margin-left:6px}
.icon{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:7px 10px;cursor:pointer}
nav{display:flex;gap:4px;margin-top:12px}nav button{flex:1;background:none;border:0;border-bottom:3px solid transparent;padding:10px 4px;color:var(--mu);font-weight:700;cursor:pointer}
nav button.on{color:var(--am);border-color:var(--or)}
main{max-width:760px;margin:0 auto;padding:14px 14px 90px}
.card{background:var(--card);border:1px solid var(--line);border-radius:16px;padding:14px;margin:12px 0}
.k{color:var(--mu);font-size:12px;text-transform:uppercase;letter-spacing:.05em}
.row{display:flex;gap:10px;align-items:center;flex-wrap:wrap}.sp{flex:1}
h2{font-size:18px;margin:0}h3{font-size:16px;margin:0}
.pill{display:inline-block;border-radius:999px;padding:3px 9px;font-size:12px;font-weight:700;background:var(--card2);color:var(--am);border:1px solid var(--line)}
.pill.or{background:var(--or);color:#1a0e06;border:0}.pill.grn{background:#22301a;color:var(--grn);border-color:#34501f}
.stats{display:grid;grid-template-columns:repeat(3,1fr);gap:8px}.stat{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:10px;text-align:center}.stat b{display:block;font-size:20px;color:var(--am)}.stat small{color:var(--mu)}
.day{border-left:3px solid var(--line);margin-left:6px;padding-left:14px;position:relative;margin-top:18px}
.day:before{content:"";position:absolute;left:-8px;top:4px;width:13px;height:13px;border-radius:50%;background:var(--line)}
.day.today{border-color:var(--or)}.day.today:before{background:var(--or);box-shadow:0 0 0 4px #f28c2833}
.dh{display:flex;gap:8px;align-items:baseline;flex-wrap:wrap}.dh b{font-size:16px}.dh span{color:var(--mu);font-size:13px}
.ev{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:10px 12px;margin:8px 0;display:flex;gap:10px;cursor:pointer}
.ev .ic{font-size:20px;line-height:1.2}.ev .t{color:var(--am);font-weight:700;font-size:13px}.ev small{color:var(--mu)}
.ev.gap{border:1px dashed var(--red);background:#2a120b}
.sleep{font-size:13px;color:var(--mu);margin:6px 0 0}
.route{display:grid;grid-template-columns:1fr auto 1fr;gap:8px;align-items:center;margin:10px 0}
.route .st b{display:block;font-size:20px;color:var(--am)}.route .st small{color:var(--mu)}.route .ar{color:var(--or);font-size:20px}.route .st.r{text-align:right}
.refs{display:flex;flex-wrap:wrap;gap:6px;margin:8px 0}.ref{background:var(--bg2);border:1px solid var(--line);border-radius:8px;padding:5px 8px;font-size:13px;cursor:pointer}.ref b{color:var(--am);font-family:ui-monospace,Menlo,monospace}
ul.gt{margin:6px 0 0;padding-left:18px}ul.gt li{margin:4px 0}
details{margin-top:10px}summary{cursor:pointer;color:var(--am);font-weight:700}
.thumbs{display:flex;gap:8px;overflow-x:auto;margin-top:10px}.thumbs img{height:90px;border-radius:8px;border:1px solid var(--line);cursor:pointer}
.gapbox{border:1px dashed var(--red);background:#2a120b;border-radius:14px;padding:12px;margin:12px 0}.gapbox li{margin:6px 0}
.next{background:linear-gradient(135deg,#5a2a0c,#2a1910);border:1px solid var(--or)}
.toast{position:fixed;left:50%;bottom:24px;transform:translateX(-50%);background:var(--or);color:#1a0e06;padding:10px 16px;border-radius:999px;font-weight:700;opacity:0;transition:.25s;pointer-events:none;z-index:50}.toast.on{opacity:1}
.ov{position:fixed;inset:0;background:#000d;z-index:30;display:none;flex-direction:column}.ov.on{display:flex}
.ovbar{display:flex;gap:8px;align-items:center;padding:10px;background:#160d08}.ovbody{flex:1;overflow:auto;text-align:center}.ovbody img{max-width:100%}.ovbody.zoom img{max-width:none;width:200%}
.modal{position:fixed;inset:0;background:#000b;z-index:40;display:none;align-items:flex-end;justify-content:center}.modal.on{display:flex}
.sheet{background:var(--card);width:100%;max-width:640px;max-height:92vh;overflow:auto;border-radius:18px 18px 0 0;padding:16px;border:1px solid var(--line)}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:0 10px}
.empty{text-align:center;color:var(--mu);padding:30px 10px}
footer{text-align:center;color:var(--mu);font-size:12px;margin-top:30px}
.fab{position:fixed;right:16px;bottom:20px;z-index:6;border-radius:999px;padding:12px 16px;box-shadow:0 6px 20px #0008}
</style></head><body>
<header><div class="top"><div class="logo">✈ bookin26<span id="tripname"></span></div><div class="sp"></div><button class="icon" id="menuBtn" aria-label="Menu">⚙︎</button></div>
<nav><button data-tab="timeline" class="on">Timeline</button><button data-tab="hotels">Rooms</button><button data-tab="trains">Trains</button></nav></header>
<main id="main"></main>
<button class="btn fab" id="fab">＋ Add</button>
<div class="ov" id="ov"><div class="ovbar"><button class="btn sm ghost" id="ovClose">✕ Close</button><span class="sp" id="ovTitle" style="color:var(--mu);font-size:13px"></span><button class="btn sm ghost" id="ovPrev">‹</button><button class="btn sm ghost" id="ovNext">›</button><button class="btn sm ghost" id="ovZoom">🔍</button></div><div class="ovbody" id="ovBody"></div></div>
<div class="modal" id="modal"><div class="sheet" id="sheet"></div></div>
<div class="toast" id="toast"></div>
<script nonce="__NONCE__">
const S={data:null,me:null,tab:'timeline',gaps:[]};
const $=s=>document.querySelector(s);
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const DOW=['Sun','Mon','Tue','Wed','Thu','Fri','Sat'],MON=['Jan','Feb','Mar','Apr','May','Jun','Jul','Aug','Sep','Oct','Nov','Dec'];
const pd=s=>{const[y,m,d]=String(s).split('-').map(Number);return new Date(Date.UTC(y,m-1,d))};
const fd=s=>{if(!s)return'—';const d=pd(s);return DOW[d.getUTCDay()]+' '+d.getUTCDate()+' '+MON[d.getUTCMonth()]};
const iso=d=>d.toISOString().slice(0,10);
const addD=(s,n)=>{const d=pd(s);d.setUTCDate(d.getUTCDate()+n);return iso(d)};
const nights=h=>h.checkIn&&h.checkOut?Math.round((pd(h.checkOut)-pd(h.checkIn))/864e5):0;
const todayIso=()=>{const n=new Date();return n.getFullYear()+'-'+String(n.getMonth()+1).padStart(2,'0')+'-'+String(n.getDate()).padStart(2,'0')};
const lines=a=>(Array.isArray(a)?a:[]).filter(Boolean);
const num=v=>v===''||v==null||isNaN(+v)?null:+v;
const ALIAS={'köln':'cologne',koln:'cologne',cologne:'cologne',bruxelles:'brussels',brussel:'brussels',frankfurt:'frankfurt',amsterdam:'amsterdam',schiphol:'amsterdam',utrecht:'utrecht',groningen:'groningen'};
const ck=s=>{s=String(s||'').toLowerCase();for(const k in ALIAS)if(s.includes(k))return ALIAS[k];return s.trim()};
const mapUrl=a=>'https://www.google.com/maps/dir/?api=1&travelmode=transit&destination='+encodeURIComponent(a||'');
const splitRef=x=>{const i=x.indexOf(':');return i>0?[x.slice(0,i),x.slice(i+1).trim()]:['Ref',x]};
function toast(t){const e=$('#toast');e.textContent=t;e.classList.add('on');setTimeout(()=>e.classList.remove('on'),1600)}
async function api(path,opt={}){const r=await fetch(path,{...opt,headers:{'content-type':'application/json',...(opt.headers||{})}});if(r.status===401){location.href='/login';throw new Error('auth')}const j=await r.json().catch(()=>({}));if(!r.ok)throw Object.assign(new Error(j.error||'Error'),{status:r.status,body:j});return j}

/* ---------- gap detection ---------- */
function analyse(d){
 const hs=[...(d.hotels||[])].filter(h=>h.checkIn).sort((a,b)=>a.checkIn.localeCompare(b.checkIn));
 const ts=d.trains||[];const gaps=[],infos=[];const trip=d.trip||{};
 const find=(from,to,lo,hi)=>ts.find(t=>t.date>=lo&&t.date<=hi&&ck(t.fromCity)===ck(from)&&ck(t.toCity)===ck(to));
 if(hs.length){const f=hs[0];const lo=trip.start||addD(f.checkIn,-2);
  if(!ts.some(t=>t.date>=lo&&t.date<=f.checkIn&&ck(t.toCity)===ck(f.city)))gaps.push({date:f.checkIn,from:trip.home||'Home',to:f.city,kind:'Arrival',text:(trip.home||'Home')+' → '+f.city+' (flight / arrival) not added yet'});}
 for(let i=0;i<hs.length-1;i++){const a=hs[i],b=hs[i+1];
  if(b.checkIn>a.checkOut)gaps.push({date:a.checkOut,kind:'Night',text:'No stay booked for the night of '+fd(a.checkOut)});
  if(b.checkIn<a.checkOut)infos.push({date:b.checkIn,text:'Overlap: '+a.name+' and '+b.name+' both booked on '+fd(b.checkIn)});
  if(ck(a.city)!==ck(b.city)){const t=find(a.city,b.city,a.checkOut,b.checkIn);
   if(!t)gaps.push({date:a.checkOut,from:a.city,to:b.city,kind:'Transfer',text:a.city+' → '+b.city+' not added yet'});
   else{const tp=num(t.pax),bp=num(b.pax),ap=num(a.pax);
    if(tp&&ap&&tp!==ap)infos.push({date:t.date,text:'Group size changes: '+ap+' pax at '+a.name+' → '+tp+' pax on '+(t.trainNo||'the transfer')});
    if(tp&&bp&&tp!==bp)infos.push({date:t.date,text:(t.trainNo||'Transfer')+' has '+tp+' pax but '+b.name+' is for '+bp+' pax'});}}
  else if(a.checkOut===b.checkIn&&a.name!==b.name)infos.push({date:a.checkOut,text:'Hotel change in '+a.city+': '+a.name+' → '+b.name+' (local transfer)'});}
 if(hs.length){const l=hs[hs.length-1];
  if(!ts.some(t=>t.date>=l.checkOut&&ck(t.fromCity)===ck(l.city)))gaps.push({date:l.checkOut,from:l.city,to:trip.home||'Home',kind:'Departure',text:l.city+' → '+(trip.home||'Home')+' (train / flight home) not added yet'});
  const flyHome=ts.some(t=>t.date===l.checkOut&&t.mode==='Flight'&&ck(t.fromCity)===ck(l.city));
  if(trip.end&&l.checkOut<trip.end&&!flyHome)gaps.push({date:l.checkOut,kind:'Night',text:'No stay booked after '+fd(l.checkOut)+' (trip ends '+fd(trip.end)+')'});}
 hs.forEach(h=>{if(num(h.pax)==null||num(h.rooms)==null||num(h.priceSGD)==null)infos.push({date:h.checkIn,text:h.name+': rooms / pax / price still blank',hid:h.id})});
 return{hs,gaps,infos};
}

/* ---------- render ---------- */
function render(){
 const d=S.data;$('#tripname').textContent=d.trip&&d.trip.name?d.trip.name:'';
 document.querySelectorAll('nav button').forEach(b=>b.classList.toggle('on',b.dataset.tab===S.tab));
 if(d.empty){$('#main').innerHTML='<div class="card empty"><h2>No bookings yet</h2><p>Open ⚙︎ → <b>Import seed file</b> to load your bookings and screenshots, or tap ＋ Add.</p></div>';return}
 $('#main').innerHTML=S.tab==='timeline'?vTimeline():S.tab==='hotels'?vHotels():vTrains();
 $('#main').insertAdjacentHTML('beforeend','<footer>App Designer: MohdRiduan · rev '+(d.rev||0)+(d.updatedBy?' · last edit by '+esc(d.updatedBy.split('@')[0]):'')+'</footer>');
}
function gapList(gaps,infos){
 if(!gaps.length&&!infos.length)return'<div class="card"><span class="pill grn">✓ All transfers covered</span></div>';
 let h='<div class="gapbox">';
 if(gaps.length)h+='<b style="color:#ffb3a3">⚠ Still to sort out ('+gaps.length+')</b><ul>'+gaps.map(g=>'<li><b>'+fd(g.date)+'</b> · '+esc(g.text)+(g.from?' <button class="btn sm ghost" data-addgap="'+S.gaps.indexOf(g)+'">＋ Add</button>':'')+'</li>').join('')+'</ul>';
 else h+='<span class="pill grn">✓ All transfers covered</span>';
 if(infos.length)h+='<details><summary>Things to double-check ('+infos.length+')</summary><ul>'+infos.map(x=>'<li><b>'+fd(x.date)+'</b> · '+esc(x.text)+'</li>').join('')+'</ul></details>';
 return h+'</div>';
}
function vTimeline(){
 const d=S.data,{hs,gaps,infos}=analyse(d);S.gaps=gaps;
 const dates=[...hs.flatMap(h=>[h.checkIn,h.checkOut]),...d.trains.map(t=>t.date),...gaps.map(g=>g.date)].filter(Boolean);
 if(d.trip&&d.trip.start)dates.push(d.trip.start);if(d.trip&&d.trip.end)dates.push(d.trip.end);
 if(!dates.length)return'<div class="empty">Nothing yet</div>';
 dates.sort();const start=dates[0],end=dates[dates.length-1],today=todayIso();
 let html='';
 const up=[...d.trains.map(t=>({date:t.date,time:t.depTime||'',label:(t.mode==='Flight'?'✈️ ':'🚆 ')+(t.trainNo||'')+' '+t.fromCity+' → '+t.toCity,open:'t:'+t.id})),...hs.map(h=>({date:h.checkIn,time:'99',label:'🏨 Check in · '+h.name,open:'h:'+h.id}))].filter(x=>x.date>=today).sort((a,b)=>(a.date+a.time).localeCompare(b.date+b.time))[0];
 if(up){const dd=Math.round((pd(up.date)-pd(today))/864e5);html+='<div class="card next ev" data-open="'+esc(up.open)+'" style="display:block"><div class="k">Next up · '+(dd===0?'today':dd===1?'tomorrow':'in '+dd+' days')+'</div><h3 style="margin-top:4px">'+esc(up.label)+'</h3><small>'+fd(up.date)+(up.time&&up.time!=='99'?' · '+esc(up.time):'')+'</small></div>'}
 html+=gapList(gaps,infos);
 for(let day=start;day<=end;day=addD(day,1)){
  const ev=[];
  hs.filter(h=>h.checkOut===day).forEach(h=>ev.push({s:'0',h:'<div class="ev" data-open="h:'+esc(h.id)+'"><div class="ic">🧳</div><div><div class="t">Check out · '+esc(h.checkOutTime||'')+'</div>'+esc(h.name)+'</div></div>'}));
  d.trains.filter(t=>t.date===day).forEach(t=>ev.push({s:'1'+(t.depTime||''),h:'<div class="ev" data-open="t:'+esc(t.id)+'"><div class="ic">'+(t.mode==='Flight'?'✈️':t.mode==='Bus'?'🚌':'🚆')+'</div><div><div class="t">'+esc(t.depTime||'')+(t.arrTime?' → '+esc(t.arrTime):'')+' · '+esc(t.trainNo||t.mode||'')+'</div>'+esc(t.fromStation||t.fromCity)+' → '+esc(t.toStation||t.toCity)+'<br><small>'+[t.status==='planned'?'planned · no ticket':'',t.pax?esc(t.pax)+' pax':'',t.depPlatform?'Platform '+esc(t.depPlatform):''].filter(Boolean).join(' · ')+'</small></div></div>'}));
  hs.filter(h=>h.checkIn===day).forEach(h=>ev.push({s:'2',h:'<div class="ev" data-open="h:'+esc(h.id)+'"><div class="ic">🏨</div><div><div class="t">Check in · '+esc(h.checkInTime||'')+'</div>'+esc(h.name)+'<br><small>'+[num(h.rooms)!=null?h.rooms+' room'+(h.rooms>1?'s':''):'',num(h.pax)!=null?h.pax+' pax':'',nights(h)+' night'+(nights(h)>1?'s':'')].filter(Boolean).join(' · ')+'</small></div></div>'}));
  gaps.forEach((g,i)=>{if(g.date===day)ev.push({s:g.kind==='Night'?'3':'1z',h:'<div class="ev gap" '+(g.from?'data-addgap="'+i+'"':'')+'><div class="ic">⚠️</div><div><div class="t" style="color:#ffb3a3">'+esc(g.kind)+' missing</div>'+esc(g.text)+(g.from?'<br><small>Tap to add</small>':'')+'</div></div>'})});
  ev.sort((a,b)=>a.s.localeCompare(b.s));
  const sleep=hs.find(h=>h.checkIn<=day&&h.checkOut>day);
  const city=sleep?sleep.city:(hs.find(h=>h.checkOut===day)||{}).city||'';
  const tripDay=d.trip&&(day===d.trip.start||day===d.trip.end);
  if(!ev.length&&!sleep&&!tripDay)continue;
  html+='<div class="day'+(day===today?' today':'')+'"><div class="dh"><b>'+fd(day)+'</b><span>'+esc(city)+(day===today?' · TODAY':'')+(d.trip&&day===d.trip.start?' · trip starts':'')+(d.trip&&day===d.trip.end?' · trip ends':'')+'</span></div>'+ev.map(e=>e.h).join('')+(sleep?'<div class="sleep">🌙 Sleeping at <b>'+esc(sleep.name)+'</b></div>':'')+'</div>';
 }
 return html;
}
function refsHtml(pairs){return'<div class="refs">'+pairs.filter(p=>p[1]).map(p=>'<span class="ref" data-copy="'+esc(p[1])+'">'+esc(p[0])+' <b>'+esc(p[1])+'</b> ⧉</span>').join('')+'</div>'}
function thumbs(imgs,title){const l=lines(imgs);return l.length?'<div class="thumbs">'+l.map((id,i)=>'<img loading="lazy" src="/api/img/'+esc(id)+'" data-view="'+esc(l.join(','))+'" data-i="'+i+'" data-title="'+esc(title)+'" alt="booking">').join('')+'</div>':'<div class="sleep">No screenshot yet – Edit → add one</div>'}
function vHotels(){
 const {hs}=analyse(S.data);const tn=hs.reduce((a,h)=>a+nights(h),0),sgd=hs.reduce((a,h)=>a+(num(h.priceSGD)||0),0);
 let html='<div class="stats"><div class="stat"><b>'+hs.length+'</b><small>stays</small></div><div class="stat"><b>'+tn+'</b><small>nights</small></div><div class="stat"><b>S$'+Math.round(sgd).toLocaleString()+'</b><small>known total</small></div></div>';
 html+=hs.map(h=>'<div class="card" id="h-'+esc(h.id)+'"><div class="row"><span class="pill or">'+esc(h.city)+'</span><span class="pill">'+fd(h.checkIn)+' → '+fd(h.checkOut)+'</span><span class="pill">'+nights(h)+'N</span></div>'+
  '<div class="row" style="margin-top:10px;flex-wrap:nowrap"><h2 style="flex:1">'+esc(h.name)+'</h2><button class="btn sm ghost" data-edit="h:'+esc(h.id)+'">Edit</button></div>'+
  '<div class="row" style="margin-top:6px;color:var(--mu);font-size:14px">'+[num(h.rooms)!=null?'🛏 '+esc(h.rooms)+' room'+(h.rooms>1?'s':''):'🛏 rooms ?',num(h.pax)!=null?'👥 '+esc(h.pax)+' pax':'👥 pax ?',h.meal?'🍽 '+esc(h.meal):''].filter(Boolean).join(' · ')+'</div>'+
  '<div class="row" style="margin-top:6px;font-size:14px"><span>In <b>'+esc(h.checkInTime||'')+'</b></span><span>Out <b>'+esc(h.checkOutTime||'')+'</b></span><span class="sp"></span><b style="color:var(--am)">'+(num(h.priceSGD)!=null?'S$'+(+h.priceSGD).toFixed(2):'S$ ?')+'</b>'+(num(h.priceEUR)!=null?'<small style="color:var(--mu)">€'+(+h.priceEUR).toFixed(2)+'</small>':'')+'</div>'+
  refsHtml([['Conf',h.confirmation],['PIN',h.pin],...lines(h.extraRefs).map(splitRef)])+
  (lines(h.roomTypes).length?'<ul class="gt">'+lines(h.roomTypes).map(x=>'<li>'+esc(x)+'</li>').join('')+'</ul>':'')+
  '<div class="row" style="margin-top:10px"><a class="btn sm" target="_blank" rel="noopener" href="'+esc(mapUrl(h.address))+'">🧭 Directions</a>'+(h.phone?'<a class="btn sm ghost" href="tel:'+esc(String(h.phone).replace(/\\s/g,''))+'">📞 Call</a>':'')+'<span class="ref" data-copy="'+esc(h.address)+'">📍 Copy address</span></div>'+
  (lines(h.getThere).length?'<details open><summary>🚶 How to get there</summary><ul class="gt">'+lines(h.getThere).map(x=>'<li>'+esc(x)+'</li>').join('')+'</ul></details>':'')+
  ((lines(h.notes).length||h.policy)?'<details><summary>📌 Notes &amp; policy</summary><ul class="gt">'+lines(h.notes).map(x=>'<li>'+esc(x)+'</li>').join('')+(h.policy?'<li><b>Policy:</b> '+esc(h.policy)+'</li>':'')+'</ul></details>':'')+
  thumbs(h.images,h.name)+'</div>').join('');
 return html;
}
function vTrains(){
 const d=S.data,{gaps,infos}=analyse(d);S.gaps=gaps;const ts=[...d.trains].sort((a,b)=>(a.date+(a.depTime||'')).localeCompare(b.date+(b.depTime||'')));
 const eur=ts.reduce((a,t)=>a+(num(t.priceEUR)||0),0);const miss=gaps.filter(g=>g.from);
 let html='<div class="stats"><div class="stat"><b>'+ts.length+'</b><small>booked</small></div><div class="stat"><b style="color:'+(miss.length?'var(--red)':'var(--grn)')+'">'+miss.length+'</b><small>missing</small></div><div class="stat"><b>€'+Math.round(eur)+'</b><small>known total</small></div></div>';
 html+=gapList(miss,infos.filter(x=>!x.hid));
 html+=ts.map(t=>'<div class="card" id="t-'+esc(t.id)+'"><div class="row"><span class="pill or">'+fd(t.date)+'</span><span class="pill">'+esc(t.mode||'Train')+'</span>'+(t.trainNo?'<span class="pill">'+esc(t.trainNo)+'</span>':'')+(t.status==='planned'?'<span class="pill grn">Planned · no ticket</span>':'')+'<div class="sp"></div><button class="btn sm ghost" data-edit="t:'+esc(t.id)+'">Edit</button></div>'+
  '<div class="route"><div class="st"><b>'+esc(t.depTime||'--:--')+'</b>'+esc(t.fromStation||t.fromCity)+'<br><small>'+(t.depPlatform?'Platform '+esc(t.depPlatform):'')+'</small></div><div class="ar">→</div><div class="st r"><b>'+esc(t.arrTime||'--:--')+'</b>'+esc(t.toStation||t.toCity)+'<br><small>'+(t.arrPlatform?'Platform '+esc(t.arrPlatform):'')+'</small></div></div>'+
  '<div class="row" style="color:var(--mu);font-size:14px">👥 '+esc(t.pax||'?')+' pax'+(t.paxDetail?' · '+esc(t.paxDetail):'')+'<span class="sp"></span><b style="color:var(--am)">'+(num(t.priceEUR)!=null?'€'+(+t.priceEUR).toFixed(2):'')+'</b></div>'+
  '<div style="font-size:13px;color:var(--mu);margin-top:4px">'+esc([t.operator,t.travelClass,t.fare].filter(Boolean).join(' · '))+'</div>'+
  refsHtml(lines(t.refs).map(splitRef))+
  (lines(t.travellers).length?'<details><summary>👤 Travellers ('+lines(t.travellers).length+')</summary><ul class="gt">'+lines(t.travellers).map(x=>'<li>'+esc(x)+'</li>').join('')+'</ul></details>':'')+
  (lines(t.tips).length?'<details open><summary>🚶 Tips</summary><ul class="gt">'+lines(t.tips).map(x=>'<li>'+esc(x)+'</li>').join('')+'</ul></details>':'')+
  (lines(t.notes).length?'<details><summary>📌 Ticket rules</summary><ul class="gt">'+lines(t.notes).map(x=>'<li>'+esc(x)+'</li>').join('')+'</ul></details>':'')+
  thumbs(t.images,(t.trainNo||'')+' '+t.fromCity+' → '+t.toCity)+'</div>').join('');
 return html;
}

/* ---------- viewer ---------- */
let V={ids:[],i:0,title:''};
function openViewer(ids,i,title){V={ids,i,title};$('#ov').classList.add('on');showV()}
function showV(){$('#ovBody').innerHTML='<img src="/api/img/'+encodeURIComponent(V.ids[V.i])+'" alt="booking">';$('#ovTitle').textContent=(V.title||'')+' · '+(V.i+1)+'/'+V.ids.length;$('#ovBody').scrollTop=0}
$('#ovClose').onclick=()=>{$('#ov').classList.remove('on');$('#ovBody').classList.remove('zoom')};
$('#ovPrev').onclick=()=>{V.i=(V.i-1+V.ids.length)%V.ids.length;showV()};
$('#ovNext').onclick=()=>{V.i=(V.i+1)%V.ids.length;showV()};
$('#ovZoom').onclick=()=>$('#ovBody').classList.toggle('zoom');

/* ---------- editing ---------- */
const HF=[['name','Hotel name'],['city','City'],['country','Country'],['address','Address'],['phone','Phone'],['checkIn','Check-in date','date'],['checkInTime','Check-in time'],['checkOut','Check-out date','date'],['checkOutTime','Check-out time'],['rooms','Rooms','number'],['pax','Pax','number'],['meal','Meal plan'],['priceSGD','Price S$','number'],['priceEUR','Price €','number'],['confirmation','Confirmation no.'],['pin','PIN'],['extraRefs','Other refs (one per line, "Label: value")','lines'],['roomTypes','Room types (one per line)','lines'],['policy','Cancellation policy'],['getThere','How to get there (one per line)','lines'],['notes','Notes (one per line)','lines']];
const TF=[['date','Date','date'],['mode','Mode','select:Train,Flight,Bus,Car/Taxi,Other'],['status','Status','select:booked,planned'],['operator','Operator'],['trainNo','Train / flight no.'],['fromStation','From station'],['fromCity','From city'],['depTime','Depart time'],['depPlatform','Depart platform'],['toStation','To station'],['toCity','To city'],['arrTime','Arrive time'],['arrPlatform','Arrive platform'],['pax','Pax','number'],['paxDetail','Pax detail'],['travelClass','Class'],['fare','Fare type'],['priceEUR','Price €','number'],['refs','Refs (one per line, "Label: value")','lines'],['travellers','Travellers (one per line)','lines'],['tips','Tips (one per line)','lines'],['notes','Ticket rules / notes (one per line)','lines']];
const FULL=['name','address','policy','fromStation','toStation','operator','paxDetail','fare'];
let E=null;
function openEdit(kind,id,prefill){
 const list=kind==='h'?S.data.hotels:S.data.trains;const src=id?list.find(x=>x.id===id):null;
 const o=JSON.parse(JSON.stringify(src||Object.assign({id:kind+'-'+Date.now().toString(36),status:'booked',images:[]},prefill||{})));
 E={kind,isNew:!src,o};const F=kind==='h'?HF:TF;
 let h='<div class="row"><h2>'+(src?'Edit ':'Add ')+(kind==='h'?'room / stay':'train / transfer')+'</h2><div class="sp"></div><button class="btn sm ghost" id="eClose">✕</button></div><div class="grid2">';
 F.forEach(([k,l,t])=>{const v=o[k];const full=t==='lines'||FULL.includes(k);
  h+='<div style="'+(full?'grid-column:1/-1':'')+'"><label>'+esc(l)+'</label>';
  if(t==='lines')h+='<textarea rows="3" data-f="'+k+'" data-t="lines">'+esc(lines(v).join('\\n'))+'</textarea>';
  else if(t&&t.startsWith('select:'))h+='<select data-f="'+k+'">'+t.slice(7).split(',').map(x=>'<option'+(x===(v||(k==='status'?'booked':'Train'))?' selected':'')+'>'+x+'</option>').join('')+'</select>';
  else h+='<input data-f="'+k+'" type="'+(t||'text')+'" '+(t==='number'?'step="any" inputmode="decimal"':'')+' value="'+esc(v??'')+'">';
  h+='</div>'});
 h+='</div><label>Booking screenshots</label><div class="thumbs" id="eImgs"></div><input type="file" id="eFile" accept="image/*" multiple style="margin-top:8px">'+
  '<div class="row" style="margin-top:16px">'+(src?'<button class="btn danger sm" id="eDel">Delete</button>':'')+'<div class="sp"></div><button class="btn ghost" id="eCancel">Cancel</button><button class="btn" id="eSave">Save</button></div>';
 $('#sheet').innerHTML=h;$('#modal').classList.add('on');$('#sheet').scrollTop=0;drawEImgs();
 $('#eClose').onclick=closeModal;$('#eCancel').onclick=closeModal;
 $('#eSave').onclick=saveEdit;if(src)$('#eDel').onclick=delEdit;
 $('#eFile').onchange=async ev=>{for(const f of ev.target.files){try{toast('Uploading…');const nid=await uploadFile(f);E.o.images=[...lines(E.o.images),nid];drawEImgs();toast('Added – remember to Save')}catch(x){toast(x.message||'Upload failed')}}ev.target.value=''};
}
function drawEImgs(){$('#eImgs').innerHTML=lines(E.o.images).map((id,i)=>'<div style="position:relative;flex:none"><img src="/api/img/'+esc(id)+'" alt=""><button class="btn sm danger" data-rmimg="'+i+'" style="position:absolute;top:2px;right:2px;padding:2px 7px">✕</button></div>').join('')||'<small style="color:var(--mu)">None</small>'}
async function uploadFile(f){
 const bmp=await createImageBitmap(f);const sc=Math.min(1,1400/bmp.width);const c=document.createElement('canvas');c.width=Math.round(bmp.width*sc);c.height=Math.round(bmp.height*sc);c.getContext('2d').drawImage(bmp,0,0,c.width,c.height);
 const blob=await new Promise(r=>c.toBlob(r,'image/jpeg',.8));
 const r=await fetch('/api/img',{method:'POST',headers:{'content-type':'image/jpeg'},body:blob});const j=await r.json();if(!r.ok)throw new Error(j.error||'Upload failed');return j.id}
function closeModal(){$('#modal').classList.remove('on');E=null}
async function commit(mut){
 const d=JSON.parse(JSON.stringify(S.data));mut(d);
 try{S.data=await api('/api/data',{method:'PUT',body:JSON.stringify({baseRev:S.data.rev||0,data:d})});render();return true}
 catch(x){if(x.status===409){alert('The other admin just saved changes. Loading their version – please redo your edit.');S.data=x.body.current;render()}else alert(x.message);return false}}
async function saveEdit(){
 document.querySelectorAll('#sheet [data-f]').forEach(el=>{const k=el.dataset.f;let v=el.value;if(el.dataset.t==='lines')v=v.split('\\n').map(s=>s.trim()).filter(Boolean);else if(el.type==='number')v=v===''?'':+v;E.o[k]=v});
 if(E.kind==='h'&&(!E.o.name||!E.o.checkIn||!E.o.checkOut)){alert('Name, check-in and check-out are needed');return}
 if(E.kind==='t'&&(!E.o.date||!E.o.fromCity||!E.o.toCity)){alert('Date, from city and to city are needed');return}
 const {kind,o,isNew}=E;const key=kind==='h'?'hotels':'trains';
 if(await commit(d=>{if(isNew)d[key].push(o);else d[key]=d[key].map(x=>x.id===o.id?o:x)})){closeModal();toast('Saved')}}
async function delEdit(){if(!confirm('Delete this booking from the app?'))return;const {kind,o}=E;const key=kind==='h'?'hotels':'trains';
 if(await commit(d=>{d[key]=d[key].filter(x=>x.id!==o.id)})){closeModal();toast('Deleted')}}

/* ---------- settings ---------- */
function openMenu(){
 const other=(S.me.admins||[]).find(a=>a!==S.me.email)||'';const tr=S.data.trip||{};
 $('#sheet').innerHTML='<div class="row"><h2>Settings</h2><div class="sp"></div><button class="btn sm ghost" id="mClose">✕</button></div><p style="color:var(--mu)">Signed in as <b>'+esc(S.me.email)+'</b></p>'+
 '<div class="card"><h3>Change my password</h3><label>Current</label><input type="password" id="pC" autocomplete="current-password"><label>New (min 10)</label><input type="password" id="pN" autocomplete="new-password"><button class="btn" id="pGo" style="margin-top:12px">Update password</button></div>'+
 (other?'<div class="card"><h3>Reset other admin</h3><p style="color:var(--mu);font-size:14px">Clears the password of <b>'+esc(other)+'</b>. They set a new one at /login with the setup code.</p><button class="btn ghost" id="rGo">Reset '+esc(other)+'</button></div>':'')+
 '<div class="card"><h3>Trip</h3><div class="grid2"><div style="grid-column:1/-1"><label>Trip name</label><input id="tN" value="'+esc(tr.name||'')+'"></div><div><label>Start</label><input type="date" id="tS" value="'+esc(tr.start||'')+'"></div><div><label>End</label><input type="date" id="tE" value="'+esc(tr.end||'')+'"></div><div style="grid-column:1/-1"><label>Home</label><input id="tH" value="'+esc(tr.home||'')+'"></div></div><button class="btn" id="tGo" style="margin-top:12px">Save trip</button></div>'+
 '<div class="card"><h3>Backup &amp; import</h3><div class="row" style="margin-top:8px"><button class="btn ghost" id="xGo">⬇ Export data</button><label class="btn ghost" style="margin:0;text-transform:none;letter-spacing:0;font-size:15px;color:var(--am)">⬆ Import seed file<input type="file" id="iFile" accept=".json,application/json" style="display:none"></label></div><p style="color:var(--mu);font-size:13px">Import replaces all bookings with the file and loads its screenshots.</p></div>'+
 '<button class="btn danger" id="oGo" style="width:100%">Log out</button>';
 $('#modal').classList.add('on');$('#sheet').scrollTop=0;
 $('#mClose').onclick=closeModal;
 $('#pGo').onclick=async()=>{try{await api('/api/password',{method:'POST',body:JSON.stringify({current:$('#pC').value,newPassword:$('#pN').value})});toast('Password updated');closeModal()}catch(x){alert(x.message)}};
 if(other)$('#rGo').onclick=async()=>{if(!confirm('Reset '+other+'?'))return;try{await api('/api/reset-other',{method:'POST',body:JSON.stringify({email:other})});toast('Reset done')}catch(x){alert(x.message)}};
 $('#tGo').onclick=async()=>{if(await commit(d=>{d.trip={name:$('#tN').value,start:$('#tS').value,end:$('#tE').value,home:$('#tH').value}})){closeModal();toast('Saved')}};
 $('#xGo').onclick=()=>{const a=document.createElement('a');a.href=URL.createObjectURL(new Blob([JSON.stringify(S.data,null,2)],{type:'application/json'}));a.download='bookin26-backup.json';a.click()};
 $('#iFile').onchange=async ev=>{const f=ev.target.files[0];if(!f)return;if(!confirm('Replace all bookings with '+f.name+'?'))return;toast('Importing…');
  try{const r=await fetch('/api/import',{method:'POST',headers:{'content-type':'application/json'},body:await f.text()});const j=await r.json();if(!r.ok)throw new Error(j.error);S.data=await api('/api/data');closeModal();render();toast('Imported '+j.images+' screenshots')}catch(x){alert(x.message||'Import failed')}};
 $('#oGo').onclick=async()=>{await api('/api/logout',{method:'POST'}).catch(()=>{});location.href='/login'};
}

/* ---------- events ---------- */
document.addEventListener('click',e=>{
 const t=e.target.closest('[data-tab],[data-open],[data-edit],[data-copy],[data-view],[data-addgap],[data-rmimg]');if(!t)return;
 if(t.dataset.tab){S.tab=t.dataset.tab;render();scrollTo(0,0)}
 else if(t.dataset.addgap!==undefined){e.stopPropagation();const g=S.gaps[+t.dataset.addgap];if(!g)return;openEdit('t',null,{date:g.date,fromCity:g.from,toCity:g.to,mode:g.kind==='Arrival'||g.kind==='Departure'?'Flight':'Train'})}
 else if(t.dataset.rmimg!==undefined){E.o.images=lines(E.o.images).filter((_,i)=>i!==+t.dataset.rmimg);drawEImgs()}
 else if(t.dataset.view){openViewer(t.dataset.view.split(','),+t.dataset.i,t.dataset.title)}
 else if(t.dataset.copy){navigator.clipboard.writeText(t.dataset.copy).then(()=>toast('Copied'),()=>toast(t.dataset.copy))}
 else if(t.dataset.edit){const[k,id]=t.dataset.edit.split(':');openEdit(k,id)}
 else if(t.dataset.open){const[k,id]=t.dataset.open.split(':');S.tab=k==='h'?'hotels':'trains';render();const el=document.getElementById(k+'-'+id);if(el){el.scrollIntoView({block:'start'});scrollBy(0,-110);el.style.outline='2px solid var(--or)';setTimeout(()=>el.style.outline='',1500)}}
});
$('#menuBtn').onclick=openMenu;
$('#fab').onclick=()=>openEdit(S.tab==='trains'?'t':'h',null);
$('#modal').onclick=e=>{if(e.target.id==='modal')closeModal()};
(async()=>{try{S.me=await api('/api/me');S.data=await api('/api/data');render()}catch(x){}})();
</script></body></html>`;
