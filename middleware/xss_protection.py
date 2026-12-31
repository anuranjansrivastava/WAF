import re
from urllib.parse import unquote
from flask import request, jsonify
from utils.logger import logger
from utils import stats as stats_module

# XSS patterns to detect
XSS_PATTERNS = [
    re.compile(r"<script[^>]*>.*?</script>", re.IGNORECASE | re.DOTALL),
    re.compile(r"<iframe[^>]*>.*?</iframe>", re.IGNORECASE | re.DOTALL),
    re.compile(r"<object[^>]*>.*?</object>", re.IGNORECASE | re.DOTALL),
    re.compile(r"<embed[^>]*>", re.IGNORECASE),
    re.compile(r"<img[^>]*onerror[^>]*>", re.IGNORECASE),
    re.compile(r"<img[^>]*onload[^>]*>", re.IGNORECASE),
    re.compile(r"javascript:", re.IGNORECASE),
    re.compile(r"on\w+\s*=", re.IGNORECASE),
    re.compile(r"<svg[^>]*onload[^>]*>", re.IGNORECASE),
    re.compile(r"eval\s*\(", re.IGNORECASE),
    re.compile(r"expression\s*\(", re.IGNORECASE),
    re.compile(r"vbscript:", re.IGNORECASE),
    re.compile(r"data:text/html", re.IGNORECASE),
    re.compile(r"<link[^>]*href[^>]*javascript:", re.IGNORECASE),
    re.compile(r"<style[^>]*>.*?</style>", re.IGNORECASE | re.DOTALL),
    re.compile(r"<meta[^>]*http-equiv", re.IGNORECASE),
]


def detect_xss(value: str) -> bool:
    if not isinstance(value, str):
        return False
    try:
        decoded = unquote(value)
    except Exception:
        decoded = value

    for pattern in XSS_PATTERNS:
        if pattern.search(decoded):
            return True

    # Check with decoded HTML entities
    html_decoded = (
        decoded
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", '"')
        .replace("&#x27;", "'")
        .replace("&#x2F;", "/")
    )
    for pattern in XSS_PATTERNS:
        if pattern.search(html_decoded):
            return True

    return False


def sanitize_string(value: str) -> str:
    return (
        value
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
        .replace("'", "&#x27;")
        .replace("/", "&#x2F;")
    )


def scan_and_sanitize(obj: dict, path: str = "") -> dict:
    """Recursively scan a dict for XSS."""
    for key, value in obj.items():
        current_path = f"{path}.{key}" if path else key
        if isinstance(value, str):
            if detect_xss(value):
                return {"detected": True, "path": current_path, "value": value}
        elif isinstance(value, dict):
            result = scan_and_sanitize(value, current_path)
            if result["detected"]:
                return result
    return {"detected": False}


def xss_check():
    """Flask before_request middleware for XSS detection."""
    try:
        # Check URL
        if detect_xss(request.url):
            stats_module.increment_threat("xss")
            logger.warning(
                f"XSS attempt in URL | IP: {request.remote_addr} | "
                f"{request.method} {request.url}"
            )
            return jsonify({
                "error": "Forbidden",
                "message": "Cross-site scripting attempt detected",
                "blocked": True
            }), 403

        # Check query parameters
        query_check = scan_and_sanitize(dict(request.args))
        if query_check["detected"]:
            stats_module.increment_threat("xss")
            logger.warning(
                f"XSS in query param '{query_check['path']}' | "
                f"IP: {request.remote_addr}"
            )
            return jsonify({
                "error": "Forbidden",
                "message": "Cross-site scripting attempt detected",
                "blocked": True
            }), 403

        # Check request body
        body = request.get_json(silent=True, force=True)
        if body and isinstance(body, dict):
            body_check = scan_and_sanitize(body)
            if body_check["detected"]:
                stats_module.increment_threat("xss")
                logger.warning(
                    f"XSS in body field '{body_check['path']}' | "
                    f"IP: {request.remote_addr}"
                )
                return jsonify({
                    "error": "Forbidden",
                    "message": "Cross-site scripting attempt detected",
                    "blocked": True
                }), 403

        # Check specific headers
        for header in ["User-Agent", "Referer"]:
            val = request.headers.get(header, "")
            if val and detect_xss(val):
                stats_module.increment_threat("xss")
                logger.warning(
                    f"XSS in header '{header}' | IP: {request.remote_addr}"
                )
                return jsonify({
                    "error": "Forbidden",
                    "message": "Cross-site scripting attempt detected",
                    "blocked": True
                }), 403

    except Exception as e:
        logger.error(f"Error in XSS protection middleware: {e}")

    return None  # Allow
