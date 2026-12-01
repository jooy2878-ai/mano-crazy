const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const root = path.resolve(__dirname);
const adminOrigin = (() => {
  try {
    const url = new URL(process.env.ADMIN_ORIGIN || '');
    const isLocalHttp = url.protocol === 'http:' && ['localhost', '127.0.0.1'].includes(url.hostname) && process.env.NODE_ENV !== 'production';
    if (url.username || url.password || url.pathname !== '/' || url.search || url.hash || (url.protocol !== 'https:' && !isLocalHttp)) return null;
    return url;
  } catch { return null; }
})();
const adminUser = process.env.ADMIN_USER || '';
const adminPassword = process.env.ADMIN_PASSWORD || '';
const loginAttempts = new Map();
const loginWindowMs = 15 * 60 * 1000;
const maxLoginAttempts = 8;
const mime = {
  '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8', '.png': 'image/png', '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg',
  '.svg': 'image/svg+xml', '.woff': 'font/woff', '.woff2': 'font/woff2', '.ico': 'image/x-icon', '.webp': 'image/webp'
};

function send(res, status, message, headers = {}) {
  res.writeHead(status, { 'Content-Type': 'text/plain; charset=utf-8', ...headers });
  res.end(message);
}

function setSecurityHeaders(res, isHttps) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  res.setHeader('Content-Security-Policy', "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob: https://images.unsplash.com; font-src 'self' data:; connect-src 'self' https://*.supabase.co wss://*.supabase.co; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'");
  if (isHttps) res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
}

function sameSecret(left, right) {
  const a = Buffer.from(left);
  const b = Buffer.from(right);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

function hasValidCredentials(req) {
  const header = req.headers.authorization || '';
  if (!header.startsWith('Basic ')) return false;
  let decoded;
  try { decoded = Buffer.from(header.slice(6), 'base64').toString('utf8'); }
  catch { return false; }
  const separator = decoded.indexOf(':');
  if (separator < 0) return false;
  return sameSecret(decoded.slice(0, separator), adminUser) && sameSecret(decoded.slice(separator + 1), adminPassword);
}

function requestAuthority(req) {
  try { return new URL(`http://${req.headers.host || 'localhost'}`).host.toLowerCase(); }
  catch { return ''; }
}

http.createServer((req, res) => {
  const forwardedHttps = process.env.TRUST_PROXY === 'true' && req.headers['x-forwarded-proto'] === 'https';
  const isHttps = Boolean(req.socket.encrypted || forwardedHttps);
  setSecurityHeaders(res, isHttps);

  if (!['GET', 'HEAD'].includes(req.method)) { send(res, 405, 'Method not allowed', { Allow: 'GET, HEAD' }); return; }

  let requestUrl;
  try { requestUrl = new URL(req.url, 'http://localhost'); }
  catch { send(res, 400, 'Bad request'); return; }

  const authority = requestAuthority(req);
  const isAdminHost = Boolean(adminOrigin && authority === adminOrigin.host.toLowerCase());
  if (requestUrl.searchParams.get('admin') === 'menu' && !isAdminHost) {
    if (!adminOrigin) { send(res, 503, 'Admin portal is not configured'); return; }
    res.writeHead(302, { Location: new URL('/?admin=menu', adminOrigin).toString(), 'Cache-Control': 'no-store' });
    res.end();
    return;
  }

  if (isAdminHost) {
    if (process.env.NODE_ENV === 'production' && !isHttps) {
      res.writeHead(308, { Location: new URL(req.url, adminOrigin).toString(), 'Cache-Control': 'no-store' });
      res.end();
      return;
    }
    if (!adminUser || adminPassword.length < 20) { send(res, 503, 'Admin credentials are not configured securely'); return; }

    const client = req.socket.remoteAddress || 'unknown';
    const now = Date.now();
    let attempts = loginAttempts.get(client);
    if (!attempts || now - attempts.startedAt > loginWindowMs) attempts = { startedAt: now, count: 0 };
    if (attempts.count >= maxLoginAttempts) {
      send(res, 429, 'Too many login attempts', { 'Retry-After': String(Math.ceil((loginWindowMs - (now - attempts.startedAt)) / 1000)) });
      return;
    }
    if (!hasValidCredentials(req)) {
      attempts.count += 1;
      loginAttempts.set(client, attempts);
      send(res, 401, 'Authentication required', { 'WWW-Authenticate': 'Basic realm="JOO Admin", charset="UTF-8"', 'Cache-Control': 'no-store' });
      return;
    }
    loginAttempts.delete(client);
    if (loginAttempts.size > 10000) {
      for (const [ip, entry] of loginAttempts) if (now - entry.startedAt > loginWindowMs) loginAttempts.delete(ip);
    }
    if (requestUrl.pathname === '/' && requestUrl.searchParams.get('admin') !== 'menu') {
      res.writeHead(302, { Location: '/?admin=menu', 'Cache-Control': 'no-store' });
      res.end();
      return;
    }
  }

  let pathname;
  try { pathname = decodeURIComponent(requestUrl.pathname); }
  catch { send(res, 400, 'Bad request'); return; }
  if (pathname.includes('\0')) { send(res, 400, 'Bad request'); return; }
  if (pathname === '/' || !path.extname(pathname)) pathname = '/index.html';

  const file = path.resolve(root, `.${pathname}`);
  const relative = path.relative(root, file);
  if (relative === '..' || relative.startsWith(`..${path.sep}`) || path.isAbsolute(relative)) { send(res, 403, 'Forbidden'); return; }
  const topLevel = relative.split(path.sep)[0];
  if (!['index.html', 'menu-overrides.css', 'assets', 'menu-images', 'favicon.svg'].includes(topLevel)) { send(res, 404, 'Not found'); return; }

  fs.readFile(file, (error, data) => {
    if (error) { send(res, 404, 'Not found'); return; }
    const cacheControl = ['.html', '.css'].includes(path.extname(file).toLowerCase()) ? 'no-cache' : 'public, max-age=3600';
    res.writeHead(200, { 'Content-Type': mime[path.extname(file).toLowerCase()] || 'application/octet-stream', 'Cache-Control': cacheControl });
    res.end(req.method === 'HEAD' ? undefined : data);
  });
}).listen(Number(process.env.PORT) || 4180, '0.0.0.0', () => {
  console.log(`JOO Menu: http://localhost:${Number(process.env.PORT) || 4180}/?public=menu`);
  console.log('Admin portal: configure ADMIN_ORIGIN, ADMIN_USER, and a 20+ character ADMIN_PASSWORD');
});
