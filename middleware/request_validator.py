import re
import json
from flask import request, jsonify, g
from utils.logger import logger
from utils import stats as stats_module

MAX_URL_LENGTH = 2048
MAX_HEADER_SIZE = 8192
MAX_BODY_SIZE = 10 * 1024 * 1024  # 10MB

ALLOWED_METHODS = {"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"}

SUSPICIOUS_USER_AGENTS = [
    re.compile(r"sqlmap", re.IGNORECASE),
    re.compile(r"nikto", re.IGNORECASE),
    re.compile(r"nmap", re.IGNORECASE),
    re.compile(r"masscan", re.IGNORECASE),
    re.compile(r"nessus", re.IGNORECASE),
    re.compile(r"openvas", re.IGNORECASE),
    re.compile(r"metasploit", re.IGNORECASE),
    re.compile(r"burpsuite", re.IGNORECASE),
    re.compile(r"havij", re.IGNORECASE),
    re.compile(r"acunetix", re.IGNORECASE),
    re.compile(r"appscan", re.IGNORECASE),
    re.compile(r"w3af", re.IGNORECASE),
    re.compile(r"dirbuster", re.IGNORECASE),
    re.compile(r"\bzap\b", re.IGNORECASE),
]

# Rough FQDN pattern
FQDN_RE = re.compile(
    r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$"
)


def _is_valid_host(host: str) -> bool:
    host = host.split(":")[0]
    if host in ("localhost",):
        return True
    return bool(FQDN_RE.match(host))


def _check_path_traversal(data: str) -> bool:
    """Check if data contains path traversal patterns."""
    if not data:
        return False
    return ("../" in data or "..\\" in data or 
            "%2e%2e/" in data.lower() or "%2e%2e\\" in data.lower() or
            "..%2f" in data.lower() or "..%5c" in data.lower())


def _get_all_request_data() -> str:
    """Collect all user input from request (path, query, body)."""
    data_parts = [request.path, request.query_string.decode("utf-8", errors="ignore")]
    
    # Add body data for POST/PUT/PATCH
    if request.method in ("POST", "PUT", "PATCH"):
        try:
            body = request.get_data(as_text=True)
            if body:
                data_parts.append(body)
        except:
            pass
    
    return " ".join(data_parts)


def validate_request() -> list:
    errors = []

    # URL length
    if len(request.url) > MAX_URL_LENGTH:
        errors.append(f"URL too long ({len(request.url)} > {MAX_URL_LENGTH})")

    # Null bytes in URL
    if "\x00" in request.url or "%00" in request.url:
        errors.append("Null byte detected in URL")

    # HTTP method
    if request.method not in ALLOWED_METHODS:
        errors.append(f"Invalid HTTP method: {request.method}")

    # Suspicious user agents
    user_agent = request.headers.get("User-Agent", "")
    for pattern in SUSPICIOUS_USER_AGENTS:
        if pattern.search(user_agent):
            errors.append(f"Suspicious user agent detected: {user_agent}")
            break

    # Content-Type for body requests
    if request.method in ("POST", "PUT", "PATCH"):
        if not request.content_type:
            errors.append("Missing Content-Type header for POST/PUT/PATCH request")

    # Header size
    header_size = len(json.dumps(dict(request.headers)))
    if header_size > MAX_HEADER_SIZE:
        errors.append(f"Headers too large ({header_size} > {MAX_HEADER_SIZE})")

    # Host header validation
    host = request.headers.get("Host", "")
    if host and not _is_valid_host(host):
        errors.append(f"Invalid Host header: {host}")

    # Path traversal - check ALL user input (path, query, body)
    all_input = _get_all_request_data()
    if _check_path_traversal(all_input):
        errors.append("Path traversal attempt detected")

    # Double encoding
    if "%25" in request.url:
        errors.append("Double encoding detected in URL")

    return errors


def request_validator():
    """Flask before_request middleware for request validation."""
    try:
        errors = validate_request()

        if errors:
            stats_module.increment_threat("invalid_request")
            logger.warning(
                f"Invalid request | IP: {request.remote_addr} | "
                f"{request.method} {request.url} | Errors: {errors} | "
                f"UA: {request.headers.get('User-Agent', '')}"
            )
            return jsonify({
                "error": "Bad Request",
                "message": "Request validation failed",
                "details": errors,
                "blocked": True
            }), 400

    except Exception as e:
        logger.error(f"Error in request validator middleware: {e}")

    return None  # Allow


def add_security_headers(response):
    """Flask after_request hook for security response headers."""
    # Add CORS headers
    response.headers["Access-Control-Allow-Origin"] = "*"
    response.headers["Access-Control-Allow-Methods"] = "GET, POST, PUT, DELETE, PATCH, HEAD, OPTIONS"
    response.headers["Access-Control-Allow-Headers"] = "Content-Type, Authorization, X-Requested-With"
    response.headers["Access-Control-Max-Age"] = "3600"
    
    # Add security headers
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-XSS-Protection"] = "1; mode=block"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    response.headers["X-Powered-By"] = "Python-WAF"
    return response
