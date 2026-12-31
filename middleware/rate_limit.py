import re
import json
import time
import threading
from collections import defaultdict
from flask import request, jsonify
from utils.logger import logger
from utils import stats as stats_module

# In-memory rate limit store: {ip: [(window_start, count), ...]}
_store: dict = defaultdict(list)
_lock = threading.Lock()

# Rate limit rules: (max_requests, window_seconds)
LIMITS = {
    "auth":    (5,    15 * 60),   # 5 req / 15 min
    "account": (3,    60 * 60),   # 3 req / hour
    "api":     (1000, 60 * 60),   # 1000 req / hour
    "general": (100,  15 * 60),   # 100 req / 15 min
}


def _get_limit_type(path: str) -> str:
    path_lower = path.lower()
    if any(k in path_lower for k in ["/login", "/signin", "/auth"]):
        return "auth"
    if any(k in path_lower for k in ["/register", "/signup"]):
        return "account"
    if path_lower.startswith("/api"):
        return "api"
    return "general"


def _check_rate_limit(ip: str, limit_type: str) -> bool:
    """Returns True if the request should be allowed, False if rate limited."""
    max_requests, window_seconds = LIMITS[limit_type]
    now = time.time()

    with _lock:
        # Filter to only requests within the current window
        window_start = now - window_seconds
        _store[ip] = [ts for ts in _store[ip] if ts > window_start]

        if len(_store[ip]) >= max_requests:
            return False  # Rate limited

        _store[ip].append(now)
        return True  # Allowed


def rate_limit_check():
    """Flask before_request middleware for rate limiting."""
    try:
        client_ip = (request.remote_addr or "").replace("::ffff:", "")
        limit_type = _get_limit_type(request.path)

        if not _check_rate_limit(client_ip, limit_type):
            stats_module.increment_threat("rate_limit")
            logger.warning(
                f"Rate limit exceeded | IP: {client_ip} | "
                f"Type: {limit_type} | {request.method} {request.path}"
            )
            return jsonify({
                "error": "Too Many Requests",
                "message": "Rate limit exceeded. Please try again later.",
                "retryAfter": f"{LIMITS[limit_type][1]} seconds",
                "blocked": True
            }), 429

    except Exception as e:
        logger.error(f"Error in rate limit middleware: {e}")

    return None  # Allow
