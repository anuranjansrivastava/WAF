# Python Web Application Firewall

A lightweight Flask-based Web Application Firewall (WAF) that sits in front of an existing HTTP backend. It provides IP filtering, rate limiting, SQL injection detection, XSS protection, request validation, security headers, and proxy routing.

## Features

- IP allowlist and blocklist management
- Per-route rate limiting
- SQL injection and XSS request scanning
- URL, method, header, body, and host validation
- Security response headers
- Backend proxying with hop-by-hop headers removed
- Health and runtime statistics endpoints

## Requirements

- Python 3.10 or newer
- A backend HTTP service

## Setup

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
Copy-Item .env.example .env
```

Update `.env` as needed, then start the backend and WAF in separate terminals:

```powershell
python test_backend.py
python server.py
```

The demo backend runs on `http://localhost:8080`, the WAF on `http://localhost:3000`, and the browser demo is available by opening `demo.html`.

## Configuration

| Variable | Default | Purpose |
| --- | ---: | --- |
| `WAF_PORT` | `3000` | WAF server port |
| `FLASK_ENV` | `development` | Flask environment |
| `BACKEND_URL` | `http://localhost:8080` | Protected backend URL |
| `BACKEND_TIMEOUT` | `30` | Backend timeout in seconds |
| `RATE_LIMIT_WINDOW` | `900` | Default rate-limit window in seconds |
| `RATE_LIMIT_MAX` | `100` | Default general request limit |
| `ENABLE_IP_FILTER` | `true` | Enables IP list filtering |
| `ENABLE_SQL_INJECTION` | `true` | Enables SQL injection checks |
| `ENABLE_XSS` | `true` | Enables XSS checks |
| `MAX_URL_LENGTH` | `2048` | Maximum accepted URL length |
| `MAX_HEADER_SIZE` | `8192` | Maximum aggregate header size |
| `MAX_BODY_SIZE` | `10485760` | Maximum request body size |
| `LOG_LEVEL` | `INFO` | Loguru log level |

## API

| Endpoint | Method | Description |
| --- | --- | --- |
| `/waf/health` | `GET` | Health check |
| `/waf/stats` | `GET` | Runtime request and threat statistics |
| `/waf/stats/reset` | `POST` | Reset runtime statistics |
| `/waf/blocklist` | `GET`, `POST` | List or add blocked IP addresses |
| `/waf/blocklist/<ip>` | `DELETE` | Remove an IP from the blocklist |
| `/waf/whitelist` | `GET`, `POST` | List or add allowed IP addresses |
| `/waf/whitelist/<ip>` | `DELETE` | Remove an IP from the whitelist |
| `/test` | `GET` | Test a payload through the WAF |

Runtime state is stored under `data/`, and logs are written under `logs/`. These paths are ignored by Git because they may contain machine-specific state.

## Development

Run the test backend and WAF, then use `demo.html` to exercise the security rules.

The project is intended as an educational and demonstrative WAF. Deploying it to production requires a threat-model review, authentication for management endpoints, centralized persistent state, TLS termination, and additional security hardening.

## Deploy to Render

The repository includes a Render Blueprint that starts the demo backend locally and exposes the WAF as a public web service.

1. Open the Render Blueprint URL below.
2. Sign in to Render and create the `python-waf-demo` service.
3. Wait for the first deployment to finish.
4. Open the service URL and use `/waf/health` or `/api/users`.

[Deploy the WAF demo on Render](https://render.com/deploy?repo=https://github.com/anuranjansrivastava/WAF)
