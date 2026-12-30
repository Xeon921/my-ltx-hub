/* LTX 资源库离线壳 Service Worker
 *
 * 仅缓存允许公共缓存的页面外壳与 xd_plus 静态资源。
 * 私有或 no-store 响应不写入离线缓存；认证失败必须直接返回网络结果。
 * 不缓存：/api/*（评论/图片代理/同步）与 /data/*（数据由主程序的分片加载 +
 * IndexedDB 缓存负责，SW 不应插入一套旧版本的分片/清单）。
 *
 * 发布新版本时如有需要可改 VERSION；sw.js 内容变化本身也会触发浏览器重新安装。
 */
'use strict';

const VERSION = 'ltx-shell-2026-12-30-v8-access';
const SHELL = '/';
const ASSETS = ['/xd_plus.js?v=1', '/xd_plus.css?v=1'];
const ASSET_RE = /^\/xd_plus\.(?:js|css)$/;

function cacheAllowed(response) {
  return response && response.ok && !/(?:^|,)\s*(?:private|no-store|no-cache)(?:\s*(?:,|=|$))/i.test(response.headers.get('Cache-Control') || '');
}

async function discardCached(cache, request) {
  try { await cache.delete(request, { ignoreSearch: true }); } catch (err) {}
  try { if (new URL(request.url).pathname === '/') await cache.delete(SHELL); } catch (err) {}
}

self.addEventListener('install', (event) => {
  event.waitUntil((async () => {
    const cache = await caches.open(VERSION);
    const urls = [SHELL].concat(ASSETS);
    await Promise.all(urls.map(async (u) => {
      try {
        const request = new Request(u, { cache: 'no-store' });
        const response = await fetch(request);
        if (cacheAllowed(response)) await cache.put(request, response);
      } catch (err) {}
    }));
    await self.skipWaiting();
  })());
});

self.addEventListener('activate', (event) => {
  event.waitUntil((async () => {
    const keys = await caches.keys();
    await Promise.all(keys.filter((k) => k.indexOf('ltx-shell-') === 0 && k !== VERSION).map((k) => caches.delete(k)));
    await self.clients.claim();
  })());
});

function cacheHtml(cache, request, response) {
  if (!cacheAllowed(response)) return;
  try {
    try { if (new URL(request.url).pathname === '/') cache.put(SHELL, response.clone()).catch(() => {}); } catch (err) {}
    if (request) cache.put(request, response.clone()).catch(() => {});
  } catch (err) {}
}

async function handleNavigation(request) {
  const cache = await caches.open(VERSION);
  let cached = (await cache.match(request, { ignoreSearch: true })) || (new URL(request.url).pathname === '/' ? await cache.match(SHELL) : undefined);
  if (cached && !cacheAllowed(cached)) {
    await discardCached(cache, request);
    cached = undefined;
  }
  let res = null;

  const net = fetch(request, { cache: 'no-store' }).then(async (r) => {
    if (r && !cacheAllowed(r)) await discardCached(cache, request);
    if (cacheAllowed(r) && ((r.headers.get('content-type') || '').indexOf('text/html') >= 0)) {
      cacheHtml(cache, request, r);
    }
    return r;
  });

  try {
    res = await net;
  } catch (err) {
    res = null;
  }
  if (res) return res;
  if (cached) return cached;
  return new Response(
    '<!doctype html><html lang="zh"><meta charset="utf-8"><title>暂时无法连接</title>' +
    '<body style="font:16px/1.8 system-ui;padding:32px"><h2>暂时无法连接</h2>' +
    '<p>现在没有网络，也还没有离线缓存。请联网后再打开一次这个页面。</p></body></html>',
    { status: 503, headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'private, no-store' } }
  );
}

async function handleAsset(request) {
  const cache = await caches.open(VERSION);
  let hit = await cache.match(request, { ignoreSearch: true });
  if (hit && !cacheAllowed(hit)) {
    await discardCached(cache, request);
    hit = undefined;
  }
  const net = fetch(request, { cache: 'no-store' }).then(async (r) => {
    if (cacheAllowed(r)) cache.put(request, r.clone()).catch(() => {});
    else if (r) await discardCached(cache, request);
    return r;
  }).catch(() => null);
  const res = await net;
  if (res) return res;
  if (hit) return hit;
  return new Response('/* offline: asset not cached */', { status: 504, headers: { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'private, no-store' } });
}

self.addEventListener('fetch', (event) => {
  const request = event.request;
  if (request.method !== 'GET') return;
  let url;
  try { url = new URL(request.url); } catch (err) { return; }
  if (url.origin !== self.location.origin) return;
  if (url.pathname === '/sw.js') return;
  if (url.pathname.indexOf('/api/') === 0 || url.pathname.indexOf('/data/') === 0) return;
  // 根路径现在是 200 → /v2 重写；必须交给网络，不能被旧首页离线壳冒充。
  if (url.pathname === '/' || url.pathname === '/index.html') return;
  // 预览页 /v2 必须实时取最新 HTML，不能被离线壳用 ignoreSearch 匹配到旧缓存。
  if (url.pathname === '/v2' || url.pathname === '/v2.html' || url.pathname === '/v2playlist' || url.pathname === '/v2playlist.html' || url.pathname === '/playlist') return;
  // 详情页 /movie/:code 是动态路由，必须每次走网络；否则旧版详情页/旧脚本会被离线壳缓存后反复命中。
  if (url.pathname === '/movie' || url.pathname.indexOf('/movie/') === 0) return;
  if (request.mode === 'navigate') { event.respondWith(handleNavigation(request)); return; }
  if (ASSET_RE.test(url.pathname)) { event.respondWith(handleAsset(request)); return; }
});
