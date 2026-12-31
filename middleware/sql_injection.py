import re
from flask import request, jsonify
from utils.logger import logger
from utils.stats import increment_threat

SQL_PATTERNS = [
    re.compile(r"(%27)|(')|(--)|(%23)|(#)", re.IGNORECASE),
    re.compile(r"union(\s+all)?\s+select", re.IGNORECASE),
    re.compile(r"select\s+.+\s+from\s+.+\s+where", re.IGNORECASE),
    re.compile(r"drop\s+(table|database)", re.IGNORECASE),
    re.compile(r"insert\s+into\s+.+\s+values", re.IGNORECASE),
    re.compile(r"update\s+.+\s+set\s+.+\s+where", re.IGNORECASE),
    re.compile(r"delete\s+from\s+.+\s+where", re.IGNORECASE),
    re.compile(r"exec(ute)?\s*\(", re.IGNORECASE),
    re.compile(r"or\s+1\s*=\s*1", re.IGNORECASE),
    re.compile(r"(\bor\b|\band\b)\s+\d+=\d+", re.IGNORECASE),
    re.compile(r";\s*(drop|select|insert|update|delete)", re.IGNORECASE),
    re.compile(r"(xp_|sp_)\w+", re.IGNORECASE),
    re.compile(r"--\s*$", re.IGNORECASE),
    re.compile(r"/\*.*?\*/", re.IGNORECASE),
]


def detect_sql_injection(value: str) -> bool:
    if not isinstance(value, str):
        return False
    from urllib.parse import unquote
    decoded = unquote(value)
    for pattern in SQL_PATTERNS:
        if pattern.search(decoded):
            return True
    return False


def sql_injection_check():
    # Check URL
    if detect_sql_injection(request.url):
        increment_threat("sql_injection")
        logger.warning(f"[SQL Injection] URL attack from {request.remote_addr} | URL: {request.url}")
        return jsonify({
            "error": "Forbidden",
            "message": "SQL injection attempt detected",
            "blocked": True
        }), 403

    # Check query parameters
    for key, value in request.args.items():
        if detect_sql_injection(value):
            increment_threat("sql_injection")
            logger.warning(f"[SQL Injection] Query param '{key}' from {request.remote_addr}")
            return jsonify({
                "error": "Forbidden",
                "message": "SQL injection attempt detected",
                "blocked": True
            }), 403

    # Check JSON body
    data = request.get_json(silent=True) or {}
    if isinstance(data, dict):
        for key, value in data.items():
            if isinstance(value, str) and detect_sql_injection(value):
                increment_threat("sql_injection")
                logger.warning(f"[SQL Injection] Body field '{key}' from {request.remote_addr}")
                return jsonify({
                    "error": "Forbidden",
                    "message": "SQL injection attempt detected",
                    "blocked": True
                }), 403

    # Check raw body (form data)
    for key, value in request.form.items():
        if detect_sql_injection(value):
            increment_threat("sql_injection")
            logger.warning(f"[SQL Injection] Form field '{key}' from {request.remote_addr}")
            return jsonify({
                "error": "Forbidden",
                "message": "SQL injection attempt detected",
                "blocked": True
            }), 403

    return None
