# Web Application Firewall (WAF) + Attack Detection Dashboard

## Overview
This project implements a lightweight Web Application Firewall (WAF) built using Node.js and Express.  
It acts as a reverse proxy that inspects incoming HTTP requests and blocks malicious patterns such as:
- SQL Injection (SQLi)
- Cross-Site Scripting (XSS)
- Cross-Site Request Forgery (CSRF)
- Suspicious Headers / User Agents

It also includes a **real-time Attack Dashboard** that shows:
- Blocked attack attempts
- IP addresses
- Attack type
- Evidence/payload
- Timestamp

---

## Features
### 🔥 WAF Detection Capabilities
- Detects SQL injection payloads using regex signatures
- Detects XSS attack payloads (script tags, JS URLs, event handlers)
- Detects CSRF attacks using referrer/origin validation
- Detects suspicious user agents and malformed headers
- Blocks malicious requests with HTTP `403 Forbidden`

### 📊 Dashboard
- Built using HTML, JS, and Server-Sent Events (SSE)
- Shows live attack logs in real time
- Displays IP, attack type, evidence, request method, URL

### 🔄 Reverse Proxy
All clean requests are forwarded to an upstream server:
```
localhost:3000  →  UPSTREAM server
```

---

## Project Structure
```
waf-dashboard/
├─ app.js                # Main server + reverse proxy + WAF middleware
├─ rules.js              # Detection rules (SQLi, XSS, CSRF, Headers)
├─ eventsStore.js        # In‑memory event storage + SSE client handling
├─ public/
│  ├─ index.html         # Dashboard UI
│  └─ client.js
├─ package.json
└─ README.md             # Documentation
```

---

## Installation

### 1. Install Node.js
Download from  
https://nodejs.org/

### 2. Install Dependencies
Open VS Code terminal:
```powershell
npm install
```

---

## Running the WAF (Windows PowerShell)

### 1. Set environment variables
```powershell
$env:UPSTREAM="http://httpbin.org"
$env:PORT="3000"
```

### 2. Start the server
```powershell
npm start
```

Expected output:
```
WAF proxy running on http://localhost:8080 -> http://httpbin.org
Open http://localhost:8080/ to view dashboard
```

---

## Viewing the Dashboard
Open browser:
```
http://localhost:8080/index.html
```

---

## Testing Attacks

### ⚪ Normal Request
```powershell
curl.exe -i "http://localhost:8080/get?hello=world"
```

### 🟥 SQL Injection Test
```powershell
curl.exe -i "http://localhost:3000/search?q=' OR 1=1 --"
```

### 🟧 XSS Payload Test
```powershell
curl.exe -i -X POST "http://localhost:3000/post" -H "Content-Type: application/json" -d "{"name":"<script>alert(1)</script>"}"
```

### 🟦 CSRF Test
```powershell
curl.exe -i -X POST "http://localhost:3000/post" -d "a=1"
```

Blocked events appear **live** on the dashboard.

---

## How the WAF Works (Internals)

### 1. WAF Middleware
Each incoming request goes through custom detection logic:
```js
checkSQLi(req)
checkXSS(req)
checkCSRF(req)
checkSuspiciousHeaders(req)
```

If malicious →  
- Save event
- Send to dashboard via SSE
- Respond `403 Forbidden`

If clean → forwarded to upstream.

---

## SSE (Server-Sent Events)
The dashboard listens to:
```
/events
```
The server pushes new attack logs in real time:
```
data: { JSON payload }
```

---

## FAQ

### ❓ Why do I get 503?
Because httpbin.org sometimes becomes unavailable.  
Fix by changing UPSTREAM:

```
$env:UPSTREAM="http://localhost:5000"
```

### ❓ Why does curl not work on PowerShell?
PowerShell uses `Invoke-WebRequest`.  
Use:
```
curl.exe
```

---

## Future Improvements
- Add persistent database (MongoDB, PostgreSQL)
- Add user login for the dashboard
- Add charts for analytics
- Add IP rate limiting & automatic blocking
- Add ML-based anomaly detection

---



