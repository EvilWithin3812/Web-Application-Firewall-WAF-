const EventEmitter = require('events');
const fs = require('fs');
const path = require('path');

const DATA_DIR = process.env.WAF_DATA_DIR || path.join(__dirname, '..', 'data');
const LOG_FILE = process.env.WAF_LOG_FILE || path.join(DATA_DIR, 'blocked-requests.jsonl');
const RULE_FILE = process.env.WAF_RULE_FILE || path.join(DATA_DIR, 'rules.json');
const MAX_LOGS = Number(process.env.WAF_MAX_LOGS) || 1000;

const events = new EventEmitter();
const LOGS = [];
const RATE_BUCKETS = new Map();

const DEFAULT_RULES = {
  sqli: true,
  xss: true,
  csrf: true,
  advancedAttacks: true,
  suspiciousUserAgent: true,
  suspiciousHeaders: true,
  rateLimit: {
    enabled: true,
    max: 100,
    windowMs: 60000
  }
};

const REASON_META = {
  'sql-in-query': { category: 'SQL Injection', severity: 'high' },
  'sql-in-url': { category: 'SQL Injection', severity: 'high' },
  'sql-in-body': { category: 'SQL Injection', severity: 'high' },
  'xss-in-query': { category: 'Cross-site scripting', severity: 'high' },
  'xss-in-url': { category: 'Cross-site scripting', severity: 'high' },
  'xss-in-body': { category: 'Cross-site scripting', severity: 'high' },
  'suspicious-user-agent': { category: 'Scanner detection', severity: 'medium' },
  'weird-content-type': { category: 'Malformed header', severity: 'medium' },
  'host-header-injection': { category: 'Header injection', severity: 'critical' },
  'encoded-crlf-in-host': { category: 'Header injection', severity: 'critical' },
  'csrf-origin-mismatch': { category: 'CSRF', severity: 'high' },
  'csrf-referer-mismatch': { category: 'CSRF', severity: 'high' },
  'path-traversal': { category: 'Path traversal / LFI', severity: 'critical' },
  'command-injection': { category: 'Command injection', severity: 'critical' },
  'ssrf-attempt': { category: 'SSRF', severity: 'critical' },
  'template-injection': { category: 'Template injection', severity: 'high' },
  'xxe-attempt': { category: 'XML / XXE', severity: 'critical' },
  'open-redirect': { category: 'Open redirect', severity: 'medium' },
  'jwt-tampering': { category: 'JWT tampering', severity: 'high' },
  'nosql-injection': { category: 'NoSQL injection', severity: 'high' },
  'rate-limit-exceeded': { category: 'Rate limiting', severity: 'medium' }
};

const sqliRegexes = [
  /(\bor\b|\band\b).*(=|like)/i,
  /union(\s+all)?\s+select/i,
  /select\s+.+\s+from/i,
  /--|#|\/\*/i,
  /sleep\(\s*\d+\s*\)/i,
  /benchmark\(/i,
  /;.*(drop|alter|insert|update|delete)\b/i
];

const xssRegexes = [
  /<\s*script[\s>]/i,
  /on\w+\s*=/i,
  /javascript:\s*/i,
  /<\s*img[^>]+src/i,
  /%3cscript%3e/i
];

const suspiciousUA = [
  /sqlmap/i,
  /nikto/i,
  /acunetix/i,
  /masscan/i,
  /fuzzy/i
];

const advancedAttackGroups = [
  {
    reason: 'xxe-attempt',
    regexes: [
      /<!doctype\s+[^>]+\[/i,
      /<!entity\s+[^>]+system\s+["']/i,
      /<\?xml\b/i
    ]
  },
  {
    reason: 'path-traversal',
    regexes: [
      /(?:^|[/?=&])(?:\.\.\/|\.\.\\)+/i,
      /(?:%2e%2e%2f|%2e%2e%5c)+/i,
      /(?:\/|\\)(?:etc\/passwd|windows\/win\.ini|boot\.ini)\b/i
    ]
  },
  {
    reason: 'command-injection',
    regexes: [
      /(?:;|\|\||&&|\|)\s*(?:cat|id|whoami|uname|curl|wget|powershell|cmd|bash|sh)\b/i,
      /`[^`]*(?:whoami|id|uname|cat)[^`]*`/i,
      /\$\([^)]*(?:whoami|id|uname|cat)[^)]*\)/i
    ]
  },
  {
    reason: 'ssrf-attempt',
    regexes: [
      /\bhttps?:\/\/(?:169\.254\.169\.254|127\.0\.0\.1|localhost|0\.0\.0\.0|10\.\d+\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[0-1])\.\d+\.\d+|192\.168\.\d+\.\d+)/i,
      /\bfile:\/\/\//i,
      /\bgopher:\/\//i
    ]
  },
  {
    reason: 'template-injection',
    regexes: [
      /\{\{\s*[^}]*\s*\}\}/i,
      /\$\{\s*[^}]*\s*\}/i,
      /<%=?\s*[^%]*%>/i
    ]
  },
  {
    reason: 'open-redirect',
    regexes: [
      /(?:redirect|return|next|url|continue|dest|destination)=https?:\/\/(?!localhost|127\.0\.0\.1)/i,
      /(?:redirect|return|next|url|continue|dest|destination)=\/\/[^/]/i
    ]
  },
  {
    reason: 'jwt-tampering',
    regexes: [
      /eyJ[^.]+\.(?:eyJ[^.]+)\./i,
      /"alg"\s*:\s*"none"/i
    ]
  },
  {
    reason: 'nosql-injection',
    regexes: [
      /"?\$(?:ne|gt|gte|lt|lte|regex|where)"?\s*:/i,
      /\$(?:ne|gt|gte|lt|lte|regex|where)\b/i,
      /(?:\btrue\b|\bfalse\b)\s*,\s*\$(?:ne|regex|where)\b/i
    ]
  }
];

let rules = loadRules();
let nextId = 1;
loadLogs();

function ensureDataDir() {
  fs.mkdirSync(DATA_DIR, { recursive: true });
}

function now() {
  return new Date().toISOString();
}

function loadJson(file, fallback) {
  try {
    return JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch {
    return fallback;
  }
}

function loadRules() {
  ensureDataDir();
  const loaded = loadJson(RULE_FILE, {});
  return mergeRules(DEFAULT_RULES, loaded);
}

function mergeRules(base, incoming) {
  return {
    ...base,
    ...incoming,
    rateLimit: {
      ...base.rateLimit,
      ...(incoming.rateLimit || {})
    }
  };
}

function saveRules() {
  ensureDataDir();
  fs.writeFileSync(RULE_FILE, JSON.stringify(rules, null, 2));
}

function loadLogs() {
  ensureDataDir();
  if (!fs.existsSync(LOG_FILE)) return;

  const entries = fs.readFileSync(LOG_FILE, 'utf8')
    .split(/\r?\n/)
    .filter(Boolean)
    .map((line) => {
      try {
        return JSON.parse(line);
      } catch {
        return null;
      }
    })
    .filter(Boolean);

  entries.sort((a, b) => new Date(b.time) - new Date(a.time));
  LOGS.splice(0, LOGS.length, ...entries.slice(0, MAX_LOGS));
  nextId = entries.reduce((max, entry) => Math.max(max, Number(entry.id) || 0), 0) + 1;
}

function persistLog(entry) {
  ensureDataDir();
  fs.appendFileSync(LOG_FILE, JSON.stringify(entry) + '\n');
}

function safeHeaders(req) {
  const redacted = {};
  for (const [key, value] of Object.entries(req.headers || {})) {
    if (/authorization|cookie|token|secret|password/i.test(key)) {
      redacted[key] = '[redacted]';
    } else {
      redacted[key] = Array.isArray(value) ? value.join(', ') : String(value);
    }
  }
  return redacted;
}

function getIp(req) {
  return req.ip || (req.connection && req.connection.remoteAddress) || 'unknown';
}

function bodySnippet(req) {
  try {
    if (typeof req.body === 'string') return req.body.slice(0, 500);
    if (req.body && Object.keys(req.body).length) return JSON.stringify(req.body).slice(0, 500);
  } catch {
    return '';
  }
  return '';
}

function summaryContext(req) {
  return {
    ip: getIp(req),
    method: req.method,
    url: req.originalUrl,
    ua: req.get('user-agent') || '',
    headers: safeHeaders(req),
    body: bodySnippet(req)
  };
}

function addMeta(entry) {
  const meta = REASON_META[entry.reason] || { category: 'Unknown', severity: 'low' };
  return {
    ...entry,
    category: meta.category,
    severity: meta.severity
  };
}

function logBlocked(details) {
  const entry = addMeta({
    id: nextId++,
    time: now(),
    ...details
  });

  LOGS.unshift(entry);
  if (LOGS.length > MAX_LOGS) LOGS.length = MAX_LOGS;
  persistLog(entry);
  events.emit('blocked', entry);
  console.warn(`[WAF BLOCK] ${entry.time} ${entry.ip} ${entry.severity} ${entry.reason} ${entry.summary || ''}`);
  return entry;
}

function htmlDecode(input) {
  return input
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"')
    .replace(/&#x27;|&#39;/gi, "'")
    .replace(/&amp;/gi, '&')
    .replace(/&#(\d+);/g, (_, code) => String.fromCharCode(Number(code)))
    .replace(/&#x([0-9a-f]+);/gi, (_, code) => String.fromCharCode(parseInt(code, 16)));
}

function normalizeInput(input) {
  if (!input) return '';
  let value = String(input);

  for (let i = 0; i < 3; i += 1) {
    try {
      const decoded = decodeURIComponent(value.replace(/\+/g, ' '));
      if (decoded === value) break;
      value = decoded;
    } catch {
      break;
    }
  }

  return htmlDecode(value)
    .replace(/\/\*!?\d*/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

function firstMatch(input, regexes) {
  const original = String(input || '');
  const normalized = normalizeInput(original);
  const candidates = [original, normalized];

  for (const candidate of candidates) {
    for (const regex of regexes) {
      if (regex.test(candidate)) {
        return {
          matched: true,
          pattern: regex.toString(),
          normalized
        };
      }
    }
  }

  return { matched: false, normalized };
}

function checkSQLi(input) {
  return firstMatch(input, sqliRegexes);
}

function checkXSS(input) {
  return firstMatch(input, xssRegexes);
}

function checkSuspiciousUA(ua) {
  return firstMatch(ua, suspiciousUA);
}

function checkAdvancedAttacks(input) {
  if (!rules.advancedAttacks) return false;

  for (const group of advancedAttackGroups) {
    const match = firstMatch(input, group.regexes);
    if (match.matched) {
      return {
        reason: group.reason,
        matchedPattern: match.pattern,
        normalized: match.normalized
      };
    }
  }

  return false;
}

function logAdvancedAttack(req, source, input, summaryCtx) {
  const match = checkAdvancedAttacks(input);
  if (!match) return false;

  return logBlocked({
    ...summaryCtx,
    reason: match.reason,
    summary: `${source}: ${String(input || '').slice(0, 300)}`,
    matchedPattern: match.matchedPattern,
    normalized: match.normalized
  });
}

function checkCSRF(req) {
  if (!rules.csrf) return false;

  const method = req.method.toUpperCase();
  if (!['POST', 'PUT', 'DELETE', 'PATCH'].includes(method)) return false;

  const origin = req.get('origin');
  const referer = req.get('referer');
  const host = req.get('host');
  const csrfToken = req.get('x-csrf-token') || (req.body && req.body.csrf_token);

  if (csrfToken) return false;

  if (origin && !origin.includes(host)) {
    return { reason: 'csrf-origin-mismatch', summary: `Origin ${origin} != host ${host}` };
  }

  if (referer && !referer.includes(host)) {
    return { reason: 'csrf-referer-mismatch', summary: `Referer ${referer} != host ${host}` };
  }

  return false;
}

function checkSuspiciousHeaders(req) {
  if (rules.suspiciousUserAgent) {
    const ua = req.get('user-agent') || '';
    const match = checkSuspiciousUA(ua);
    if (match.matched) {
      return {
        reason: 'suspicious-user-agent',
        summary: ua,
        matchedPattern: match.pattern
      };
    }
  }

  if (!rules.suspiciousHeaders) return false;

  const ct = req.get('content-type') || '';
  if (/multipart\/form-data;.*boundary=.*--/.test(ct)) {
    return { reason: 'weird-content-type', summary: ct, matchedPattern: 'multipart boundary anomaly' };
  }

  const host = req.get('host') || '';
  if (/[\r\n].*:/.test(host)) {
    return { reason: 'host-header-injection', summary: host, matchedPattern: 'raw newline in host' };
  }

  if (/%0d|%0a/i.test(host)) {
    return { reason: 'encoded-crlf-in-host', summary: host, matchedPattern: 'encoded CRLF in host' };
  }

  return false;
}

function inspectRateLimit(req) {
  if (!rules.rateLimit || !rules.rateLimit.enabled) return false;

  const ip = getIp(req);
  const nowMs = Date.now();
  const windowMs = Math.max(1000, Number(rules.rateLimit.windowMs) || 60000);
  const max = Math.max(1, Number(rules.rateLimit.max) || 100);
  const bucket = RATE_BUCKETS.get(ip) || { count: 0, resetAt: nowMs + windowMs };

  if (nowMs > bucket.resetAt) {
    bucket.count = 0;
    bucket.resetAt = nowMs + windowMs;
  }

  bucket.count += 1;
  RATE_BUCKETS.set(ip, bucket);

  if (bucket.count > max) {
    return logBlocked({
      ...summaryContext(req),
      reason: 'rate-limit-exceeded',
      summary: `${bucket.count} requests in ${windowMs}ms window`,
      matchedPattern: `max=${max}, windowMs=${windowMs}`
    });
  }

  return false;
}

function inspectRequest(req) {
  const summaryCtx = summaryContext(req);

  const queryString = Object.entries(req.query || {}).map(([key, value]) => `${key}=${value}`).join('&');
  if (rules.sqli) {
    const querySqli = checkSQLi(queryString);
    if (querySqli.matched) {
      return logBlocked({
        ...summaryCtx,
        reason: 'sql-in-query',
        summary: queryString,
        matchedPattern: querySqli.pattern,
        normalized: querySqli.normalized
      });
    }
  }

  if (rules.xss) {
    const queryXss = checkXSS(queryString);
    if (queryXss.matched) {
      return logBlocked({
        ...summaryCtx,
        reason: 'xss-in-query',
        summary: queryString,
        matchedPattern: queryXss.pattern,
        normalized: queryXss.normalized
      });
    }
  }

  const advancedQuery = logAdvancedAttack(req, 'query', queryString, summaryCtx);
  if (advancedQuery) return advancedQuery;

  if (rules.sqli) {
    const urlSqli = checkSQLi(req.originalUrl);
    if (urlSqli.matched) {
      return logBlocked({
        ...summaryCtx,
        reason: 'sql-in-url',
        summary: req.originalUrl,
        matchedPattern: urlSqli.pattern,
        normalized: urlSqli.normalized
      });
    }
  }

  if (rules.xss) {
    const urlXss = checkXSS(req.originalUrl);
    if (urlXss.matched) {
      return logBlocked({
        ...summaryCtx,
        reason: 'xss-in-url',
        summary: req.originalUrl,
        matchedPattern: urlXss.pattern,
        normalized: urlXss.normalized
      });
    }
  }

  const advancedUrl = logAdvancedAttack(req, 'url', req.originalUrl, summaryCtx);
  if (advancedUrl) return advancedUrl;

  const suspiciousHeader = checkSuspiciousHeaders(req);
  if (suspiciousHeader) {
    return logBlocked({ ...summaryCtx, ...suspiciousHeader });
  }

  const headerSignals = [
    req.get('x-forwarded-host'),
    req.get('x-original-url'),
    req.get('x-rewrite-url'),
    req.get('referer')
  ].filter(Boolean).join('&');
  const advancedHeader = logAdvancedAttack(req, 'headers', headerSignals, summaryCtx);
  if (advancedHeader) return advancedHeader;

  const bodyRaw = bodySnippet(req);
  if (bodyRaw && rules.sqli) {
    const bodySqli = checkSQLi(bodyRaw);
    if (bodySqli.matched) {
      return logBlocked({
        ...summaryCtx,
        reason: 'sql-in-body',
        summary: bodyRaw,
        matchedPattern: bodySqli.pattern,
        normalized: bodySqli.normalized
      });
    }
  }

  if (bodyRaw && rules.xss) {
    const bodyXss = checkXSS(bodyRaw);
    if (bodyXss.matched) {
      return logBlocked({
        ...summaryCtx,
        reason: 'xss-in-body',
        summary: bodyRaw,
        matchedPattern: bodyXss.pattern,
        normalized: bodyXss.normalized
      });
    }
  }

  const advancedBody = logAdvancedAttack(req, 'body', bodyRaw, summaryCtx);
  if (advancedBody) return advancedBody;

  const csrf = checkCSRF(req);
  if (csrf) {
    return logBlocked({ ...summaryCtx, ...csrf });
  }

  return false;
}

function getLogs(limit = MAX_LOGS) {
  return LOGS.slice(0, limit);
}

function getStats() {
  const byReason = {};
  const byMethod = {};
  const byIp = {};
  const bySeverity = {};
  const byCategory = {};

  for (const log of LOGS) {
    byReason[log.reason] = (byReason[log.reason] || 0) + 1;
    byMethod[log.method] = (byMethod[log.method] || 0) + 1;
    byIp[log.ip] = (byIp[log.ip] || 0) + 1;
    bySeverity[log.severity] = (bySeverity[log.severity] || 0) + 1;
    byCategory[log.category] = (byCategory[log.category] || 0) + 1;
  }

  return {
    totalBlocked: LOGS.length,
    lastBlockedAt: LOGS[0] ? LOGS[0].time : null,
    byReason,
    byMethod,
    byIp,
    bySeverity,
    byCategory
  };
}

function clearLogs() {
  LOGS.length = 0;
  nextId = 1;
  ensureDataDir();
  fs.writeFileSync(LOG_FILE, '');
  events.emit('cleared');
}

function getRules() {
  return JSON.parse(JSON.stringify(rules));
}

function updateRules(patch) {
  rules = mergeRules(rules, patch || {});
  if (patch && Object.prototype.hasOwnProperty.call(patch, 'rateLimit')) {
    RATE_BUCKETS.clear();
  }
  saveRules();
  events.emit('rules', rules);
  return getRules();
}

function toCsv(logs = LOGS) {
  const fields = ['id', 'time', 'ip', 'method', 'url', 'severity', 'category', 'reason', 'summary', 'matchedPattern'];
  const escape = (value) => {
    const stringValue = value == null ? '' : String(value);
    return `"${stringValue.replace(/"/g, '""')}"`;
  };

  return [
    fields.join(','),
    ...logs.map((log) => fields.map((field) => escape(log[field])).join(','))
  ].join('\n');
}

function on(eventName, listener) {
  events.on(eventName, listener);
  return () => events.off(eventName, listener);
}

module.exports = {
  inspectRequest,
  inspectRateLimit,
  getLogs,
  getStats,
  clearLogs,
  getRules,
  updateRules,
  toCsv,
  on,
  normalizeInput,
  REASON_META
};
