import os
from dotenv import load_dotenv

load_dotenv()

config = {
    "waf": {
        "port": int(os.getenv("PORT", os.getenv("WAF_PORT", 3000))),
        "env": os.getenv("FLASK_ENV", "development")
    },
    "backend": {
        "url": os.getenv("BACKEND_URL", "http://localhost:8080"),
        "timeout": int(os.getenv("BACKEND_TIMEOUT", 30))
    },
    "security": {
        "rate_limit": {
            "window_seconds": int(os.getenv("RATE_LIMIT_WINDOW", 900)),   # 15 minutes
            "max_requests": int(os.getenv("RATE_LIMIT_MAX", 100))
        },
        "enable_ip_filter": os.getenv("ENABLE_IP_FILTER", "true").lower() != "false",
        "max_url_length": int(os.getenv("MAX_URL_LENGTH", 2048)),
        "max_header_size": int(os.getenv("MAX_HEADER_SIZE", 8192)),
        "max_body_size": int(os.getenv("MAX_BODY_SIZE", 10 * 1024 * 1024)),  # 10MB
        "enable_sql_injection_protection": os.getenv("ENABLE_SQL_INJECTION", "true").lower() != "false",
        "enable_xss_protection": os.getenv("ENABLE_XSS", "true").lower() != "false",
        "log_level": os.getenv("LOG_LEVEL", "INFO")
    }
}
