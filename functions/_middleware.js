const COOKIE_NAME = '__Host-ltx_site_access';
const SESSION_SECONDS = 7 * 24 * 60 * 60;
const MAX_FORM_BYTES = 4096;
const LOGIN_PATH = '/_site-access/login';
const LOGOUT_PATH = '/_site-access/logout';
const encoder = new TextEncoder();

function privateHeaders(extra = {}) {
  return new Headers({
    'Cache-Control': 'private, no-store, max-age=0',
    Pragma: 'no-cache',
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'same-origin',
    ...extra,
  });
}

function jsonResponse(request, status, error, extra = {}) {
  return new Response(request.method === 'HEAD' ? null : JSON.stringify({ error }), {
    status,
    headers: privateHeaders({ 'Content-Type': 'application/json; charset=utf-8', ...extra }),
  });
}

function localRedirect(value, origin) {
  if (typeof value !== 'string' || !value.startsWith('/') || value.startsWith('//') || /[\\\u0000-\u0020\u007f]/.test(value)) return '/';
  try {
    const parsed = new URL(value, origin);
    if (parsed.origin !== origin || parsed.pathname.startsWith('/_site-access/')) return '/';
    return parsed.pathname + parsed.search;
  } catch {
    return '/';
  }
}

function escapeHtml(value) {
  return value.replace(/[&<>"']/g, (character) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[character]);
}

function loginPage(request, redirect, error = '') {
  const body = `<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex,nofollow"><title>请输入访问密码</title><style>html{color-scheme:dark}body{margin:0;min-height:100vh;display:grid;place-items:center;background:#0c0c0e;color:#eee;font:16px system-ui,sans-serif}main{width:min(340px,calc(100vw - 64px));padding:32px;background:#17171b;border:1px solid #303038;border-radius:16px}h1{margin:0 0 12px;font-size:23px}p{color:#b3b3bf;line-height:1.6}input,button{box-sizing:border-box;width:100%;font:inherit;padding:13px 14px;border-radius:9px}input{background:#0c0c0e;color:#fff;border:1px solid #454550;margin:12px 0}input:focus{outline:2px solid #e83e8c}button{border:0;background:#d9337d;color:#fff;cursor:pointer}.error{color:#ff9ab8;margin-bottom:0}</style></head><body><main><h1>请输入访问密码</h1><p>验证后即可访问资源库，有效期为 7 天。</p><form action="${LOGIN_PATH}" method="post"><input type="hidden" name="redirect" value="${escapeHtml(redirect)}"><label for="password">访问密码</label><input id="password" type="password" name="password" autocomplete="current-password" maxlength="256" required autofocus><button type="submit">进入网站</button>${error ? `<p class="error" role="alert">${error}</p>` : ''}</form></main></body></html>`;
  return new Response(request.method === 'HEAD' ? null : body, {
    status: 401,
    headers: privateHeaders({
      'Content-Type': 'text/html; charset=utf-8',
      'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
      'X-Frame-Options': 'DENY',
      'X-Robots-Tag': 'noindex, nofollow',
    }),
  });
}

function sameOriginPost(request, origin) {
  const suppliedOrigin = request.headers.get('Origin');
  return (!suppliedOrigin || suppliedOrigin === origin) && request.headers.get('Sec-Fetch-Site') !== 'cross-site';
}

async function readForm(request) {
  if (!/^application\/x-www-form-urlencoded(?:\s*;|$)/i.test(request.headers.get('Content-Type') || '')) {
    return { status: 415, error: 'unsupported_media_type' };
  }
  const length = request.headers.get('Content-Length');
  if (length !== null && (!/^\d+$/.test(length) || Number(length) > MAX_FORM_BYTES)) {
    return { status: 413, error: 'request_too_large' };
  }
  if (!request.body) return { form: new URLSearchParams() };
  const reader = request.body.getReader();
  const chunks = [];
  let size = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > MAX_FORM_BYTES) {
        await reader.cancel();
        return { status: 413, error: 'request_too_large' };
      }
      chunks.push(value);
    }
    const bytes = new Uint8Array(size);
    let offset = 0;
    for (const chunk of chunks) {
      bytes.set(chunk, offset);
      offset += chunk.byteLength;
    }
    return { form: new URLSearchParams(new TextDecoder('utf-8', { fatal: true }).decode(bytes)) };
  } catch {
    return { status: 400, error: 'invalid_request' };
  } finally {
    reader.releaseLock();
  }
}

async function samePassword(supplied, expected) {
  const [left, right] = await Promise.all([
    crypto.subtle.digest('SHA-256', encoder.encode(supplied)),
    crypto.subtle.digest('SHA-256', encoder.encode(expected)),
  ]);
  const a = new Uint8Array(left);
  const b = new Uint8Array(right);
  let difference = 0;
  for (let index = 0; index < a.length; index++) difference |= a[index] ^ b[index];
  return difference === 0;
}

function base64Url(bytes) {
  return btoa(String.fromCharCode(...bytes)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function signingData(origin, expires, password) {
  return encoder.encode(JSON.stringify(['ltx-site-access-v1', origin, expires, password]));
}

async function signingKey(secret) {
  return crypto.subtle.importKey('raw', encoder.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']);
}

async function validSession(request, origin, password, secret) {
  const entry = (request.headers.get('Cookie') || '').split(';').map((part) => part.trim()).find((part) => part.startsWith(COOKIE_NAME + '='));
  if (!entry) return false;
  const token = entry.slice(COOKIE_NAME.length + 1);
  const match = /^v1\.(\d{1,12})\.([A-Za-z0-9_-]{43})$/.exec(token);
  if (!match) return false;
  const expires = Number(match[1]);
  const now = Math.floor(Date.now() / 1000);
  if (!Number.isSafeInteger(expires) || expires <= now || expires > now + SESSION_SECONDS + 60) return false;
  try {
    const signature = Uint8Array.from(atob(match[2].replace(/-/g, '+').replace(/_/g, '/') + '='), (character) => character.charCodeAt(0));
    return await crypto.subtle.verify('HMAC', await signingKey(secret), signature, signingData(origin, expires, password));
  } catch {
    return false;
  }
}

function sessionCookie(value, seconds) {
  return `${COOKIE_NAME}=${value}; Max-Age=${seconds}; Path=/; Secure; HttpOnly; SameSite=Lax`;
}

export async function onRequest(context) {
  const { request, env } = context;
  const password = env.SITE_ACCESS_PASSWORD;
  const secret = env.SITE_ACCESS_SECRET;
  if (typeof password !== 'string' || !password || typeof secret !== 'string' || !secret) {
    return jsonResponse(request, 503, 'site_access_not_configured');
  }
  const url = new URL(request.url);
  if (url.pathname === LOGIN_PATH || url.pathname === LOGOUT_PATH) {
    if (request.method !== 'POST') return jsonResponse(request, 405, 'method_not_allowed', { Allow: 'POST' });
    if (!sameOriginPost(request, url.origin)) return jsonResponse(request, 403, 'invalid_origin');
    if (url.pathname === LOGOUT_PATH) {
      return new Response(null, { status: 303, headers: privateHeaders({ Location: '/', 'Set-Cookie': sessionCookie('', 0) }) });
    }
    const result = await readForm(request);
    if (!result.form) return jsonResponse(request, result.status, result.error);
    const redirect = localRedirect(result.form.get('redirect'), url.origin);
    const supplied = result.form.get('password') || '';
    if (encoder.encode(supplied).byteLength > 1024 || !await samePassword(supplied, password)) {
      return loginPage(request, redirect, '密码不正确，请重新输入。');
    }
    const expires = Math.floor(Date.now() / 1000) + SESSION_SECONDS;
    const signature = new Uint8Array(await crypto.subtle.sign('HMAC', await signingKey(secret), signingData(url.origin, expires, password)));
    const token = `v1.${expires}.${base64Url(signature)}`;
    return new Response(null, { status: 303, headers: privateHeaders({ Location: redirect, 'Set-Cookie': sessionCookie(token, SESSION_SECONDS) }) });
  }
  if (!await validSession(request, url.origin, password, secret)) {
    if (!['GET', 'HEAD'].includes(request.method) || /^\/api(?:\/|$)/.test(url.pathname)) {
      return jsonResponse(request, 401, 'site_access_required');
    }
    return loginPage(request, localRedirect(url.pathname + url.search, url.origin));
  }
  const response = await context.next();
  const headers = new Headers(response.headers);
  headers.set('Cache-Control', 'private, no-store, max-age=0');
  headers.set('Pragma', 'no-cache');
  headers.delete('CDN-Cache-Control');
  headers.delete('Cloudflare-CDN-Cache-Control');
  return new Response(request.method === 'HEAD' ? null : response.body, { status: response.status, statusText: response.statusText, headers });
}
