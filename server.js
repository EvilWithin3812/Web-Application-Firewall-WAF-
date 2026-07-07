// server.js
const express = require('express');
const { createProxyMiddleware, fixRequestBody } = require('http-proxy-middleware');
const morgan = require('morgan');
const cors = require('cors');
const path = require('path');
const waf = require('./waf');

const app = express();
const PORT = Number(process.env.PORT) || 8080;
const TARGET = process.env.TARGET || 'http://localhost:9000'; // the real backend
const DASHBOARD_USER = process.env.DASHBOARD_USER || 'admin';
const DASHBOARD_PASS = process.env.DASHBOARD_PASS || 'admin';
const DISABLE_AUTH = process.env.DISABLE_AUTH === 'true';

app.set('trust proxy', true);

function shouldInspect(req) {
  return !req.path.startsWith('/api/');
}

function isDashboardRequest(req) {
  return req.path === '/' || req.path === '/dashboard.html';
}

function requireAuth(req, res, next) {
  if (DISABLE_AUTH) return next();

  const header = req.get('authorization') || '';
  const [scheme, token] = header.split(' ');
  if (scheme !== 'Basic' || !token) {
    res.set('WWW-Authenticate', 'Basic realm="WAF Dashboard"');
    return res.status(401).send('Authentication required');
  }

  const decoded = Buffer.from(token, 'base64').toString('utf8');
  const separator = decoded.indexOf(':');
  const username = decoded.slice(0, separator);
  const password = decoded.slice(separator + 1);

  if (username !== DASHBOARD_USER || password !== DASHBOARD_PASS) {
    res.set('WWW-Authenticate', 'Basic realm="WAF Dashboard"');
    return res.status(401).send('Invalid credentials');
  }

  next();
}

function blockedResponse(res, blocked) {
  return res.status(403).json({
    status: 'blocked',
    reason: blocked.reason,
    severity: blocked.severity,
    category: blocked.category,
    time: blocked.time,
    id: blocked.id
  });
}

// middlewares
app.use(morgan('dev'));
app.use(cors());

app.use((req, res, next) => {
  if (!shouldInspect(req) || isDashboardRequest(req)) return next();

  const rateLimited = waf.inspectRateLimit(req);
  if (rateLimited) return blockedResponse(res, rateLimited);

  const blocked = waf.inspectRequest(req);
  if (blocked) return blockedResponse(res, blocked);

  next();
});

app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(express.text({ type: ['application/xml', 'text/xml', 'text/plain'] }));

app.use('/api', (req, res, next) => {
  res.set('Cache-Control', 'no-store');
  next();
});

app.use('/api', requireAuth);

app.get('/api/health', (req, res) => {
  res.json({
    ok: true,
    service: 'waf-proxy',
    target: TARGET,
    port: PORT,
    auth: DISABLE_AUTH ? 'disabled' : 'basic',
    storage: process.env.WAF_DATA_DIR || 'data',
    uptimeSeconds: Math.round(process.uptime()),
    now: new Date().toISOString()
  });
});

// API: logs for dashboard
app.get('/api/logs', (req, res) => {
  const logs = waf.getLogs();
  res.json({ logs, count: logs.length });
});

app.get('/api/stats', (req, res) => {
  res.json(waf.getStats());
});

app.get('/api/rules', (req, res) => {
  res.json({ rules: waf.getRules() });
});

app.patch('/api/rules', (req, res) => {
  res.json({ rules: waf.updateRules(req.body) });
});

app.get('/api/export', (req, res) => {
  const logs = waf.getLogs();
  const format = String(req.query.format || 'json').toLowerCase();

  if (format === 'csv') {
    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="waf-blocked-requests.csv"');
    return res.send(waf.toCsv(logs));
  }

  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Content-Disposition', 'attachment; filename="waf-blocked-requests.json"');
  res.json({ logs, count: logs.length, exportedAt: new Date().toISOString() });
});

app.get('/api/events', (req, res) => {
  res.setHeader('Content-Type', 'text/event-stream');
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('Connection', 'keep-alive');
  res.flushHeaders?.();

  const send = (event, payload) => {
    res.write(`event: ${event}\n`);
    res.write(`data: ${JSON.stringify(payload)}\n\n`);
  };

  send('ready', { ok: true, now: new Date().toISOString() });
  const offBlocked = waf.on('blocked', (entry) => send('blocked', entry));
  const offCleared = waf.on('cleared', () => send('cleared', { ok: true }));
  const offRules = waf.on('rules', (rules) => send('rules', { rules }));

  req.on('close', () => {
    offBlocked();
    offCleared();
    offRules();
  });
});

app.post('/api/clear-logs', (req, res) => {
  waf.clearLogs();
  res.json({ ok: true });
});

app.get('/', requireAuth, (req, res) => {
  res.redirect('/dashboard.html');
});

// serve static dashboard
app.use('/dashboard.html', requireAuth);
app.use('/', express.static(path.join(__dirname, 'public')));

// WAF middleware - runs before proxying
app.use((req, res, next) => {
  if (!shouldInspect(req) || isDashboardRequest(req)) return next();

  const blocked = waf.inspectRequest(req);
  if (blocked) return blockedResponse(res, blocked);

  next();
});

// Proxy all other requests to TARGET
app.use('/', createProxyMiddleware({
  target: TARGET,
  changeOrigin: true,
  selfHandleResponse: false,
  logLevel: 'warn',
  onProxyReq: (proxyReq, req, res) => {
    fixRequestBody(proxyReq, req, res);
    // add proxy header for tracing (optional)
    proxyReq.setHeader('x-waf-proxy', 'simple-waf/1.0');
  }
}));

app.use((err, req, res, next) => {
  if (err && err.type === 'entity.parse.failed') {
    return res.status(400).json({
      status: 'bad-request',
      reason: 'invalid-json',
      message: 'Request body could not be parsed as JSON'
    });
  }
  next(err);
});

if (require.main === module) {
  app.listen(PORT, () => {
    console.log(`WAF-proxy listening on http://localhost:${PORT} -> ${TARGET}`);
    console.log(`Dashboard: http://localhost:${PORT}/dashboard.html`);
    if (!DISABLE_AUTH) {
      console.log(`Dashboard login: ${DASHBOARD_USER} / ${DASHBOARD_PASS}`);
    }
  });
}

module.exports = app;
