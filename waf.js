// waf.js
const LOGS = []; // in-memory; for production use persistent store

function now() {
  return new Date().toISOString();
}

function logBlocked(details) {
  const entry = {
    id: LOGS.length + 1,
    time: now(),
    ...details
  };
  LOGS.unshift(entry); // newest first
  // keep only last 1000 entries
  if (LOGS.length > 1000) LOGS.length = 1000;
  console.warn(`[WAF BLOCK] ${entry.time} ${entry.ip} ${entry.reason} ${entry.summary || ''}`);
  return entry;
}

// Simple SQLi patterns (not perfect, examples)
const sqliRegexes = [
  /(\bor\b|\band\b).*(=|like)/i,
  /union(\s+all)?\s+select/i,
  /select\s+.+\s+from/i,
  /--|#|\/\*/i,
  /sleep\(\s*\d+\s*\)/i,
  /benchmark\(/i,
  /;.*(drop|alter|insert|update|delete)\b/i
];

// Common XSS patterns
const xssRegexes = [
  /<\s*script[\s>]/i,
  /on\w+\s*=/i, // onclick= onerror= etc
  /javascript:\s*/i,
  /<\s*img[^>]+src/i,
  /%3Cscript%3E/i
];

// suspicious user agents
const suspiciousUA = [
  /sqlmap/i,
  /nikto/i,
  /acunetix/i,
  /masscan/i,
  /fuzzy/i
];

function checkSQLi(input) {
  if (!input) return false;
  return sqliRegexes.some(r => r.test(input));
}

function checkXSS(input) {
  if (!input) return false;
  return xssRegexes.some(r => r.test(input));
}

function checkSuspiciousUA(ua) {
  if (!ua) return false;
  return suspiciousUA.some(r => r.test(ua));
}

// CSRF heuristic: absent Referer/Origin on stateful methods or missing custom header
function checkCSRF(req) {
  const method = req.method.toUpperCase();
  if (!['POST','PUT','DELETE','PATCH'].includes(method))
    return false;

  const origin = req.get('origin');
  const referer = req.get('referer');
  const host = req.get('host');

  const csrfToken = req.get('x-csrf-token') || (req.body && req.body.csrf_token);

  // 1. If CSRF token exists → request allowed
  if (csrfToken) return false;

  // 2. If Origin header exists → MUST match host
  if (origin && !origin.includes(host)) {
    return { reason: 'csrf-origin-mismatch', summary: `Origin ${origin} != host ${host}` };
  }

  // 3. If Referer exists → MUST match host
  if (referer && !referer.includes(host)) {
    return { reason: 'csrf-referer-mismatch', summary: `Referer ${referer} != host ${host}` };
  }

  // 4. If BOTH Origin and Referer are missing → ALLOW (browser sometimes hides referer)
  return false;
}


// Suspicious headers: weird content-length, weird headers
function checkSuspiciousHeaders(req) {
  const ua = req.get('user-agent') || '';
  if (checkSuspiciousUA(ua)) return { reason: 'suspicious-user-agent', summary: ua };

  // Block requests that declare multiple conflicting headers or weird encoding
  const ct = req.get('content-type') || '';
  if (/multipart\/form-data;.*boundary=.*--/.test(ct)) {
    // weird double boundary pattern -> suspicious
    return { reason: 'weird-content-type', summary: ct };
  }

  // Example: block HTTP header injection attempts in Host header
  const host = req.get('host') || '';
  if (/[\r\n].*:/.test(host)) {
    return { reason: 'host-header-injection', summary: host };
  }

  const hostRaw = req.get('host') || '';
  if (/%0d|%0a/i.test(hostRaw)) {
    return { reason: 'encoded-crlf-in-host', summary: hostRaw };
  }

  return false;
}

// Main inspect function
function inspectRequest(req) {
  const ip = req.ip || req.connection && req.connection.remoteAddress || 'unknown';
  const summaryCtx = {
    ip,
    method: req.method,
    url: req.originalUrl,
    ua: req.get('user-agent') || ''
  };

  // Check query string
  const queryString = Object.entries(req.query || {}).map(([k,v]) => `${k}=${v}`).join('&');
  if (checkSQLi(queryString)) {
    return logBlocked({ ...summaryCtx, reason: 'sql-in-query', summary: queryString });
  }
  if (checkXSS(queryString)) {
    return logBlocked({ ...summaryCtx, reason: 'xss-in-query', summary: queryString });
  }

  // Check URL path
  if (checkSQLi(req.originalUrl)) {
    return logBlocked({ ...summaryCtx, reason: 'sql-in-url', summary: req.originalUrl });
  }
  if (checkXSS(req.originalUrl)) {
    return logBlocked({ ...summaryCtx, reason: 'xss-in-url', summary: req.originalUrl });
  }

  // Check headers (UA etc)
  const suspiciousHeader = checkSuspiciousHeaders(req);
  if (suspiciousHeader) {
    return logBlocked({ ...summaryCtx, reason: suspiciousHeader.reason, summary: suspiciousHeader.summary });
  }

  // Check body for SQLi/XSS (req.body may be object or string)
  let bodyRaw = '';
  try {
    if (typeof req.body === 'string') bodyRaw = req.body;
    else if (req.body && Object.keys(req.body).length) bodyRaw = JSON.stringify(req.body);
  } catch (e) {
    bodyRaw = '';
  }
  if (bodyRaw && checkSQLi(bodyRaw)) {
    return logBlocked({ ...summaryCtx, reason: 'sql-in-body', summary: bodyRaw.slice(0,200) });
  }
  if (bodyRaw && checkXSS(bodyRaw)) {
    return logBlocked({ ...summaryCtx, reason: 'xss-in-body', summary: bodyRaw.slice(0,200) });
  }

  // CSRF heuristic
  const csrf = checkCSRF(req);
  if (csrf) {
    return logBlocked({ ...summaryCtx, reason: csrf.reason, summary: csrf.summary });
  }

  // nothing triggered
  return false;
}

function getLogs() {
  return LOGS;
}

function getStats() {
  const byReason = {};
  const byMethod = {};
  const byIp = {};

  for (const log of LOGS) {
    byReason[log.reason] = (byReason[log.reason] || 0) + 1;
    byMethod[log.method] = (byMethod[log.method] || 0) + 1;
    byIp[log.ip] = (byIp[log.ip] || 0) + 1;
  }

  return {
    totalBlocked: LOGS.length,
    lastBlockedAt: LOGS[0] ? LOGS[0].time : null,
    byReason,
    byMethod,
    byIp
  };
}

function clearLogs() {
  LOGS.length = 0;
}

module.exports = {
  inspectRequest,
  getLogs,
  getStats,
  clearLogs
};

module.exports = require('./lib/waf-engine');
