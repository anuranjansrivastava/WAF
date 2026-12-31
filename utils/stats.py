import os
import json
import threading
from datetime import datetime, timezone

DATA_DIR = os.path.join(os.path.dirname(__file__), "../data")
STATS_FILE = os.path.join(DATA_DIR, "stats.json")

_lock = threading.Lock()

_data = {
    "requests": {
        "total": 0,
        "blocked": 0,
        "allowed": 0
    },
    "threats": {
        "sql_injection": 0,
        "xss": 0,
        "rate_limit": 0,
        "blocked_ip": 0,
        "invalid_request": 0
    },
    "startTime": datetime.now(timezone.utc).isoformat()
}


def _load_stats():
    global _data
    os.makedirs(DATA_DIR, exist_ok=True)
    try:
        if os.path.exists(STATS_FILE):
            with open(STATS_FILE, "r") as f:
                saved = json.load(f)
                _data.update(saved)
    except Exception as e:
        print(f"Error loading stats: {e}")


def _save_stats():
    try:
        os.makedirs(DATA_DIR, exist_ok=True)
        with _lock:
            _data["lastUpdated"] = datetime.now(timezone.utc).isoformat()
            with open(STATS_FILE, "w") as f:
                json.dump(_data, f, indent=2)
    except Exception as e:
        print(f"Error saving stats: {e}")


def _auto_save():
    """Auto-save stats every 5 minutes."""
    import time
    while True:
        time.sleep(300)
        _save_stats()


def increment_request():
    with _lock:
        _data["requests"]["total"] += 1


def increment_blocked():
    with _lock:
        _data["requests"]["blocked"] += 1


def increment_allowed():
    with _lock:
        _data["requests"]["allowed"] += 1


def increment_threat(threat_type: str):
    with _lock:
        if threat_type in _data["threats"]:
            _data["threats"][threat_type] += 1
            _data["requests"]["blocked"] += 1


def get_stats() -> dict:
    with _lock:
        start = datetime.fromisoformat(_data["startTime"].replace("Z", "+00:00"))
        now = datetime.now(timezone.utc)
        uptime_ms = int((now - start).total_seconds() * 1000)

        total = _data["requests"]["total"]
        blocked = _data["requests"]["blocked"]
        threat_pct = round((blocked / total * 100), 2) if total > 0 else 0

        return {
            **_data,
            "uptime": {
                "milliseconds": uptime_ms,
                "seconds": uptime_ms // 1000,
                "minutes": uptime_ms // 60000,
                "hours": uptime_ms // 3600000
            },
            "threatPercentage": threat_pct
        }


def reset_stats():
    global _data
    with _lock:
        _data = {
            "requests": {"total": 0, "blocked": 0, "allowed": 0},
            "threats": {
                "sql_injection": 0,
                "xss": 0,
                "rate_limit": 0,
                "blocked_ip": 0,
                "invalid_request": 0
            },
            "startTime": datetime.now(timezone.utc).isoformat()
        }
    _save_stats()


# Load on import and start background saver
_load_stats()

_saver_thread = threading.Thread(target=_auto_save, daemon=True)
_saver_thread.start()
