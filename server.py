import os
import time
import httpx
from flask import Flask, request, jsonify, Response
from flask_talisman import Talisman
from flask_cors import CORS

from config.config import config
from utils.logger import logger 
from utils import stats as stats_module
from middleware.ip_filter import ip_filter
from middleware.rate_limit import rate_limit_check
from middleware.sql_injection import sql_injection_check
from middleware.xss_protection import xss_check
from middleware.request_validator import request_validator, add_security_headers

app = Flask(__name__)

CORS(app, origins="*")

# Security headers via Talisman (CSP, HSTS, etc.)
Talisman(
    app,
    force_https=False,          # Set True in production with HTTPS
    content_security_policy=False  # We manage CSP manually if needed
)

# ─── Middleware Chain (order matters) ────────────────────────────────────────

@app.before_request
def waf_middleware():
    # Skip WAF checks for CORS preflight requests
    if request.method == "OPTIONS":
        return None
    
    stats_module.increment_request()

    # 1. IP Filter
    result = ip_filter()
    if result:
        return result

    # 2. Rate Limiting
    result = rate_limit_check()
    if result:
        return result

    # 3. SQL Injection Detection
    result = sql_injection_check()
    if result:
        return result

    # 4. XSS Protection
    result = xss_check()
    if result:
        return result

    # 5. Request Validation
    result = request_validator()
    if result:
        return result

    stats_module.increment_allowed()


@app.after_request
def after_request(response):
    return add_security_headers(response)


# ─── WAF Management Endpoints ────────────────────────────────────────────────

@app.route("/test", methods=["OPTIONS"])
def test_options():
    """Handle CORS preflight requests"""
    return "", 204

@app.get("/test")
def test_payload():
    """Demo endpoint: test payloads against WAF security checks"""
    payload = request.args.get('payload', '')
    
    logger.info(f"Demo test request with payload: {payload[:100]}")
    
    # The payload has already passed through waf_middleware
    # If we reach here, the request was allowed
    return jsonify({
        "message": "Request allowed - no threats detected",
        "payload": payload,
        "blocked": False
    }), 200


@app.get("/waf/health")
def health():
    return jsonify({
        "status": "healthy",
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "uptime_seconds": time.process_time()
    })


@app.get("/waf/stats")
def get_stats():
    return jsonify(stats_module.get_stats())


@app.post("/waf/stats/reset")
def reset_stats():
    stats_module.reset_stats()
    return jsonify({"message": "Stats reset successfully"})


@app.get("/waf/blocklist")
def get_blocklist():
    from middleware.ip_filter import ip_manager
    return jsonify({"ips": ip_manager.get_blocklist()})


@app.post("/waf/blocklist")
def add_to_blocklist():
    from middleware.ip_filter import ip_manager
    data = request.get_json(silent=True) or {}
    ip = data.get("ip")
    if not ip:
        return jsonify({"error": "IP address required"}), 400
    ip_manager.add_to_blocklist(ip)
    return jsonify({"message": f"IP {ip} added to blocklist"})


@app.delete("/waf/blocklist/<ip>")
def remove_from_blocklist(ip: str):
    from middleware.ip_filter import ip_manager
    ip_manager.remove_from_blocklist(ip)
    return jsonify({"message": f"IP {ip} removed from blocklist"})


@app.get("/waf/whitelist")
def get_whitelist():
    from middleware.ip_filter import ip_manager
    return jsonify({"ips": ip_manager.get_whitelist()})


@app.post("/waf/whitelist")
def add_to_whitelist():
    from middleware.ip_filter import ip_manager
    data = request.get_json(silent=True) or {}
    ip = data.get("ip")
    if not ip:
        return jsonify({"error": "IP address required"}), 400
    ip_manager.add_to_whitelist(ip)
    return jsonify({"message": f"IP {ip} added to whitelist"})


@app.delete("/waf/whitelist/<ip>")
def remove_from_whitelist(ip: str):
    from middleware.ip_filter import ip_manager
    ip_manager.remove_from_whitelist(ip)
    return jsonify({"message": f"IP {ip} removed from whitelist"})


# ─── Proxy to Backend ────────────────────────────────────────────────────────

BACKEND_URL = config["backend"]["url"]
BACKEND_TIMEOUT = config["backend"]["timeout"]

# Hop-by-hop headers not forwarded
HOP_BY_HOP = {
    "connection", "keep-alive", "proxy-authenticate",
    "proxy-authorization", "te", "trailers",
    "transfer-encoding", "upgrade"
}


@app.route("/", defaults={"path": ""}, methods=["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"])
@app.route("/<path:path>", methods=["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"])
def proxy(path: str):
    # Skip WAF-internal paths
    if path.startswith("waf/"):
        return jsonify({"error": "Not Found"}), 404

    target_url = f"{BACKEND_URL}/{path}"
    if request.query_string:
        target_url += f"?{request.query_string.decode()}"

    # Forward headers (strip hop-by-hop)
    forward_headers = {
        k: v for k, v in request.headers.items()
        if k.lower() not in HOP_BY_HOP
    }
    forward_headers["X-Forwarded-For"] = request.remote_addr
    forward_headers["X-Real-IP"] = request.remote_addr

    try:
        logger.info(f"Proxying {request.method} {request.path} -> {target_url}")

        resp = httpx.request(
            method=request.method,
            url=target_url,
            headers=forward_headers,
            content=request.get_data(),
            timeout=BACKEND_TIMEOUT,
            follow_redirects=True
        )

        logger.info(f"Backend responded with {resp.status_code}")

        # Build response, strip hop-by-hop
        response_headers = {
            k: v for k, v in resp.headers.items()
            if k.lower() not in HOP_BY_HOP
        }

        return Response(
            response=resp.content,
            status=resp.status_code,
            headers=response_headers
        )

    except httpx.ConnectError:
        logger.error(f"Cannot connect to backend at {BACKEND_URL}")
        return jsonify({
            "error": "Bad Gateway",
            "message": "Backend service unavailable"
        }), 502
    except httpx.TimeoutException:
        logger.error(f"Backend request timed out for {request.path}")
        return jsonify({
            "error": "Gateway Timeout",
            "message": "Backend service timed out"
        }), 504
    except Exception as e:
        logger.error(f"Proxy error: {e}")
        return jsonify({
            "error": "Internal Server Error",
            "message": str(e)
        }), 500


# ─── Error Handlers ──────────────────────────────────────────────────────────

@app.errorhandler(404)
def not_found(e):
    return jsonify({"error": "Not Found"}), 404


@app.errorhandler(500)
def internal_error(e):
    logger.error(f"Internal error: {e}")
    return jsonify({"error": "Internal Server Error"}), 500


# ─── Entry Point ─────────────────────────────────────────────────────────────

if __name__ == "__main__":
    port = config["waf"]["port"]
    env = config["waf"]["env"]

    logger.info(f"WAF starting on port {port}")
    logger.info(f"Protecting backend at {BACKEND_URL}")
    print(f"WAF Server started on http://localhost:{port}")

    app.run(
        host="0.0.0.0",
        port=port,
        debug=(env == "development")
    )
