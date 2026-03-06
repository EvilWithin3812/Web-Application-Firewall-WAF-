// server.js
const express = require('express');
const { createProxyMiddleware } = require('http-proxy-middleware');
const bodyParser = require('body-parser');
const morgan = require('morgan');
const cors = require('cors');
const path = require('path');
const waf = require('./waf');

const app = express();
const PORT = 8080;
const TARGET = process.env.TARGET || 'http://localhost:9000'; // the real backend

app.set('trust proxy', true);

// middlewares
app.use(morgan('dev'));
app.use(cors());
app.use(express.json());
app.use(express.urlencoded({ extended: true }));


// serve static dashboard
app.use('/', express.static(path.join(__dirname, 'public')));

// API: logs for dashboard
app.get('/api/logs', (req, res) => {
  res.json({ logs: waf.getLogs(), count: waf.getLogs().length });
});

app.post('/api/clear-logs', (req, res) => {
  waf.clearLogs();
  res.json({ ok: true });
});

// WAF middleware - runs before proxying
app.use((req, res, next) => {
  const blocked = waf.inspectRequest(req);
  if (blocked) {
    return res.status(403).json({
      status: 'blocked',
      reason: blocked.reason,
      time: blocked.time,
      id: blocked.id
    });
  }
  next();
});

// Proxy all other requests to TARGET
app.use('/', createProxyMiddleware({
  target: TARGET,
  changeOrigin: true,
  selfHandleResponse: false,
  logLevel: 'warn',
  onProxyReq: (proxyReq, req, res) => {
    // add proxy header for tracing (optional)
    proxyReq.setHeader('x-waf-proxy', 'simple-waf/1.0');
  }
}));

app.listen(PORT, () => {
  console.log(`WAF-proxy listening on http://localhost:${PORT} -> ${TARGET}`);
  console.log(`Dashboard: http://localhost:${PORT}/dashboard.html`);
});
