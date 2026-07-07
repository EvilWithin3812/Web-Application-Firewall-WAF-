# Web Application Firewall (WAF) Dashboard

Lightweight Node.js reverse-proxy WAF with a local dashboard for blocked request visibility, rule control, exports, and security testing.

## What It Does

- Proxies clean traffic to a target backend.
- Blocks common SQL injection, XSS, suspicious user-agent, malformed header, cross-origin CSRF attempts, rate-limit bursts, and advanced web attack signatures.
- Detects demo signatures for path traversal/LFI, command injection, SSRF, template injection, XML/XXE, open redirect, JWT tampering, and NoSQL injection.
- Normalizes encoded input before matching common attack signatures.
- Stores blocked requests persistently in JSONL under `data/`.
- Adds severity and category metadata to every blocked request.
- Exposes protected dashboard APIs for logs, stats, rules, exports, and proxy health.
- Lets you enable or disable WAF rules from the dashboard.
- Streams live dashboard updates with server-sent events.
- Exports blocked logs as JSON or CSV.
- Ships with a no-build responsive frontend in `public/dashboard.html`.

## How It Works

```text
Client request
     |
     v
Express WAF proxy on :8080
     |
     |-- rate limit check
     |-- query, URL, header, and body inspection
     |-- rule severity/category assignment
     |-- persistent blocked-request logging
     |
     | clean request
     v
Target backend on :9000
```

The WAF runs as a reverse proxy. Requests first pass through `server.js`, where dashboard routes and protected APIs are handled. Application traffic is inspected by `lib/waf-engine.js`. If a rule matches, the request is blocked with `403 Forbidden`, logged to persistent JSONL storage, and pushed to the dashboard through server-sent events. If no rule matches, the request is proxied to the configured `TARGET`.

## Project Structure

```text
.
|-- server.js              # Express server, dashboard APIs, static files, reverse proxy
|-- waf.js                 # WAF entrypoint
|-- lib/waf-engine.js      # Detection rules, persistent logs, rule config, rate limiting
|-- target.js              # Small demo backend used as the protected target
|-- public/
|   `-- dashboard.html     # WAF dashboard UI
|-- test/
|   `-- waf.integration.test.js
|-- Dockerfile
|-- docker-compose.yml
|-- package.json
`-- README.md
```

## Requirements

- Node.js 18 or newer
- npm
- PowerShell or another terminal
- Docker Desktop, optional for `docker compose`

## Install

```powershell
npm install
```

## Run Locally

Open two terminals.

Terminal 1, start the demo backend:

```powershell
npm run start:target
```

Terminal 2, start the WAF proxy:

```powershell
npm start
```

Then open:

```text
http://localhost:8080/dashboard.html
```

Default dashboard login:

```text
Username: admin
Password: admin
```

The dashboard and `/api/*` endpoints use Basic Auth. Change the default password before showing or deploying the project.

## Configuration

The WAF uses these environment variables:

```powershell
$env:PORT="8080"
$env:TARGET="http://localhost:9000"
$env:DASHBOARD_USER="admin"
$env:DASHBOARD_PASS="change-me"
$env:WAF_DATA_DIR="data"
npm start
```

Defaults:

- `PORT`: `8080`
- `TARGET`: `http://localhost:9000`
- `DASHBOARD_USER`: `admin`
- `DASHBOARD_PASS`: `admin`
- `WAF_DATA_DIR`: `data`

Set `DISABLE_AUTH=true` only for local automated testing.

## Dashboard Features

- Live blocked-request table with search, reason filter, and severity filter.
- Attack mix chart grouped by detection reason.
- Rule controls for SQLi, XSS, CSRF, advanced signatures, suspicious user-agents, suspicious headers, and rate limiting.
- Built-in request lab buttons for safe local attack demos.
- Clickable log rows with full details: IP, method, URL, headers, body snippet, matched pattern, normalized input, severity, and category.
- JSON and CSV export buttons.

## API Endpoints

- `GET /api/health` - proxy health and target details
- `GET /api/logs` - blocked request log
- `GET /api/stats` - aggregate dashboard stats
- `GET /api/rules` - current rule configuration
- `PATCH /api/rules` - update enabled rules and rate-limit settings
- `GET /api/export?format=json` - export logs as JSON
- `GET /api/export?format=csv` - export logs as CSV
- `GET /api/events` - live dashboard event stream
- `POST /api/clear-logs` - clear persistent logs

All `/api/*` endpoints require Basic Auth unless `DISABLE_AUTH=true`.

Example authenticated API call:

```powershell
curl.exe -u admin:admin "http://localhost:8080/api/logs"
```

All other non-dashboard requests pass through the WAF and are proxied to `TARGET` when clean.

## Detection Coverage

| Category | Example reason | Default severity |
| --- | --- | --- |
| SQL injection | `sql-in-query`, `sql-in-body` | high |
| Cross-site scripting | `xss-in-query`, `xss-in-body` | high |
| CSRF | `csrf-origin-mismatch` | high |
| Scanner detection | `suspicious-user-agent` | medium |
| Header injection | `host-header-injection` | critical |
| Path traversal / LFI | `path-traversal` | critical |
| Command injection | `command-injection` | critical |
| SSRF | `ssrf-attempt` | critical |
| Template injection | `template-injection` | high |
| XML / XXE | `xxe-attempt` | critical |
| Open redirect | `open-redirect` | medium |
| JWT tampering | `jwt-tampering` | high |
| NoSQL injection | `nosql-injection` | high |
| Rate limiting | `rate-limit-exceeded` | medium |

## Test Requests

Clean request:

```powershell
curl.exe -i "http://localhost:8080/info"
```

SQL injection block:

```powershell
curl.exe -i "http://localhost:8080/search?q=%27%20OR%201%3D1%20--"
```

XSS block:

```powershell
curl.exe -i -X POST "http://localhost:8080/submit" -H "Content-Type: application/x-www-form-urlencoded" --data-urlencode "name=<script>alert(1)</script>"
```

Suspicious user-agent block:

```powershell
curl.exe -i "http://localhost:8080/info" -H "User-Agent: sqlmap"
```

CSRF origin mismatch block:

```powershell
curl.exe -i -X POST "http://localhost:8080/submit" -H "Origin: http://evil.test" -H "Content-Type: application/x-www-form-urlencoded" --data-urlencode "name=test"
```

Path traversal/LFI block:

```powershell
curl.exe -i "http://localhost:8080/download?file=..%2F..%2F..%2Fetc%2Fpasswd"
```

Command injection block:

```powershell
curl.exe -i "http://localhost:8080/diagnostics?host=localhost%3B%20whoami"
```

SSRF-style metadata block:

```powershell
curl.exe -i "http://localhost:8080/fetch?url=http%3A%2F%2F169.254.169.254%2Flatest%2Fmeta-data"
```

Template injection block:

```powershell
curl.exe -i "http://localhost:8080/preview?name=%7B%7B7*7%7D%7D"
```

XML/XXE signature block:

```powershell
curl.exe -i -X POST "http://localhost:8080/xml" -H "Content-Type: application/xml" -d "<?xml version='1.0'?><!DOCTYPE root [<!ENTITY xxe SYSTEM 'file:///etc/passwd'>]><root>&xxe;</root>"
```

Open redirect block:

```powershell
curl.exe -i "http://localhost:8080/login?next=https%3A%2F%2Fevil.test%2Fcallback"
```

NoSQL injection block:

```powershell
curl.exe -i "http://localhost:8080/users?filter=%7B%22password%22%3A%7B%22%24ne%22%3A%22%22%7D%7D"
```

Blocked events appear on the dashboard within a few seconds.

Logs can also be checked from PowerShell:

```powershell
curl.exe -u admin:admin "http://localhost:8080/api/logs"
```

## Tests

```powershell
npm test
```

The integration tests boot a temporary target backend and WAF instance, then verify auth, SQLi, XSS, CSRF, suspicious user-agent, advanced signatures, rate limiting, rule toggles, and exports.

## Docker

```powershell
docker compose up --build
```

Then open:

```text
http://localhost:8080/dashboard.html
```

Docker Compose starts both services:

- `target`: demo backend on port `9000`
- `waf`: WAF proxy and dashboard on port `8080`

The Docker dashboard login defaults to `admin / admin`; change `DASHBOARD_PASS` in `docker-compose.yml` for a stronger demo password.

## Storage

Blocked requests are persisted under `data/` by default:

- `data/blocked-requests.jsonl` - one blocked request per line
- `data/rules.json` - saved dashboard rule configuration

The `data/` folder is ignored by Git so local attack logs are not committed.

## Notes

This is still a learning/demo WAF. Before production use, add TLS, stronger session-based authentication, distributed rate-limit storage, request size limits, structured audit logging, and a reviewed rule set.
