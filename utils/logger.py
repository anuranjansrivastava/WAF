import os
import sys
from loguru import logger

# Ensure logs directory exists
log_dir = os.path.join(os.path.dirname(__file__), "../logs")
os.makedirs(log_dir, exist_ok=True)

# Remove default logger
logger.remove()

log_level = os.getenv("LOG_LEVEL", "INFO").upper()

# Console logger (development only)
if os.getenv("FLASK_ENV", "development") != "production":
    logger.add(
        sys.stdout,
        level=log_level,
        format="<green>{time:YYYY-MM-DD HH:mm:ss}</green> [<level>{level}</level>]: {message}",
        colorize=True
    )

# Combined log (all levels)
logger.add(
    os.path.join(log_dir, "combined.log"),
    level="DEBUG",
    format="{time:YYYY-MM-DD HH:mm:ss} [{level}] {message} {extra}",
    rotation="10 MB",
    retention=5,
    serialize=False
)

# Error log
logger.add(
    os.path.join(log_dir, "error.log"),
    level="ERROR",
    format="{time:YYYY-MM-DD HH:mm:ss} [{level}] {message} {extra}",
    rotation="10 MB",
    retention=5
)

# Security log (warnings and above - threat events)
logger.add(
    os.path.join(log_dir, "security.log"),
    level="WARNING",
    format="{time:YYYY-MM-DD HH:mm:ss} [{level}] {message} {extra}",
    rotation="10 MB",
    retention=10
)
