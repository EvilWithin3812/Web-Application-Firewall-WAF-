const assert = require('assert');
const fs = require('fs');
const http = require('http');
const os = require('os');
const path = require('path');
const test = require('node:test');

const AUTH = 'Basic ' + Buffer.from('admin:admin').toString('base64');
let appServer;
let targetServer;
let baseUrl;

function request(method, urlPath, options = {}) {
  const url = new URL(urlPath, baseUrl);
  const body = options.body || null;
  const headers = {
    ...(options.auth === false ? {} : { Authorization: AUTH }),
    ...(options.headers || {})
  };

  if (body && !headers['Content-Length']) {
    headers['Content-Length'] = Buffer.byteLength(body);
  }

  return new Promise((resolve, reject) => {
    const req = http.request(url, { method, headers }, (res) => {
      let data = '';
      res.setEncoding('utf8');
      res.on('data', (chunk) => {
        data += chunk;
      });
      res.on('end', () => {
        let json = null;
        try {
          json = JSON.parse(data);
        } catch {
          json = null;
        }
        resolve({ status: res.statusCode, headers: res.headers, text: data, json });
      });
    });
    req.on('error', reject);
    if (body) req.write(body);
    req.end();
  });
}

test.before(async () => {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'waf-test-'));

  targetServer = http.createServer((req, res) => {
    res.setHeader('Content-Type', 'application/json');
    res.end(JSON.stringify({ ok: true, path: req.url, method: req.method }));
  });

  await new Promise((resolve) => targetServer.listen(0, resolve));
  const targetPort = targetServer.address().port;

  process.env.WAF_DATA_DIR = dataDir;
  process.env.TARGET = `http://127.0.0.1:${targetPort}`;
  process.env.DASHBOARD_USER = 'admin';
  process.env.DASHBOARD_PASS = 'admin';

  const app = require('../server');
  appServer = app.listen(0);
  await new Promise((resolve) => appServer.once('listening', resolve));
  baseUrl = `http://127.0.0.1:${appServer.address().port}`;
});

test.after(async () => {
  await new Promise((resolve) => appServer.close(resolve));
  await new Promise((resolve) => targetServer.close(resolve));
});

test('dashboard APIs require authentication', async () => {
  const response = await request('GET', '/api/logs', { auth: false });
  assert.strictEqual(response.status, 401);
});

test('blocks and logs SQL injection, XSS, scanner UA, and CSRF', async () => {
  await request('POST', '/api/clear-logs');
  await request('PATCH', '/api/rules', {
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ rateLimit: { enabled: true, max: 100, windowMs: 60000 } })
  });

  const sqli = await request('GET', '/search?q=%27%20OR%201%3D1%20--');
  assert.strictEqual(sqli.status, 403);
  assert.strictEqual(sqli.json.reason, 'sql-in-query');

  const xss = await request('POST', '/submit', {
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ name: '<script>alert(1)</script>' })
  });
  assert.strictEqual(xss.status, 403);
  assert.strictEqual(xss.json.reason, 'xss-in-body');

  const ua = await request('GET', '/info', {
    headers: { 'User-Agent': 'sqlmap' }
  });
  assert.strictEqual(ua.status, 403);
  assert.strictEqual(ua.json.reason, 'suspicious-user-agent');

  const csrf = await request('POST', '/submit', {
    headers: {
      Origin: 'http://evil.test',
      'Content-Type': 'application/x-www-form-urlencoded'
    },
    body: 'name=test'
  });
  assert.strictEqual(csrf.status, 403);
  assert.strictEqual(csrf.json.reason, 'csrf-origin-mismatch');

  const logs = await request('GET', '/api/logs');
  assert.strictEqual(logs.status, 200);
  const reasons = logs.json.logs.map((log) => log.reason);
  assert.ok(reasons.includes('sql-in-query'));
  assert.ok(reasons.includes('xss-in-body'));
  assert.ok(reasons.includes('suspicious-user-agent'));
  assert.ok(reasons.includes('csrf-origin-mismatch'));
  assert.ok(logs.json.logs.every((log) => log.severity && log.category));
});

test('blocks advanced attack signatures', async () => {
  await request('POST', '/api/clear-logs');
  await request('PATCH', '/api/rules', {
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      advancedAttacks: true,
      rateLimit: { enabled: true, max: 100, windowMs: 60000 }
    })
  });

  const cases = [
    ['/download?file=..%2F..%2F..%2Fetc%2Fpasswd', 'path-traversal'],
    ['/diagnostics?host=localhost%3B%20whoami', 'command-injection'],
    ['/fetch?url=http%3A%2F%2F169.254.169.254%2Flatest%2Fmeta-data', 'ssrf-attempt'],
    ['/preview?name=%7B%7B7*7%7D%7D', 'template-injection'],
    ['/login?next=https%3A%2F%2Fevil.test%2Fcallback', 'open-redirect'],
    ['/users?filter=%7B%22password%22%3A%7B%22%24ne%22%3A%22%22%7D%7D', 'nosql-injection']
  ];

  for (const [urlPath, reason] of cases) {
    const response = await request('GET', urlPath);
    assert.strictEqual(response.status, 403, urlPath);
    assert.strictEqual(response.json.reason, reason);
  }

  const xxe = await request('POST', '/xml', {
    headers: { 'Content-Type': 'application/xml' },
    body: '<?xml version="1.0"?><!DOCTYPE root [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><root>&xxe;</root>'
  });
  assert.strictEqual(xxe.status, 403);
  assert.strictEqual(xxe.json.reason, 'xxe-attempt');
});

test('can disable and re-enable a rule from the API', async () => {
  await request('PATCH', '/api/rules', {
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ sqli: false })
  });

  const clean = await request('GET', '/search?q=%27%20OR%201%3D1%20--');
  assert.strictEqual(clean.status, 200);

  await request('PATCH', '/api/rules', {
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ sqli: true })
  });
});

test('rate limiting blocks after configured threshold', async () => {
  await request('POST', '/api/clear-logs');
  await request('PATCH', '/api/rules', {
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ rateLimit: { enabled: true, max: 2, windowMs: 60000 } })
  });

  assert.strictEqual((await request('GET', '/info?a=1')).status, 200);
  assert.strictEqual((await request('GET', '/info?a=2')).status, 200);
  const blocked = await request('GET', '/info?a=3');
  assert.strictEqual(blocked.status, 403);
  assert.strictEqual(blocked.json.reason, 'rate-limit-exceeded');

  await request('PATCH', '/api/rules', {
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ rateLimit: { enabled: true, max: 100, windowMs: 60000 } })
  });
});

test('exports logs as JSON and CSV', async () => {
  const jsonExport = await request('GET', '/api/export?format=json');
  assert.strictEqual(jsonExport.status, 200);
  assert.ok(Array.isArray(jsonExport.json.logs));

  const csvExport = await request('GET', '/api/export?format=csv');
  assert.strictEqual(csvExport.status, 200);
  assert.match(csvExport.text, /id,time,ip,method,url,severity,category,reason/);
});
