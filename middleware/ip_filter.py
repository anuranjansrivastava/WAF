import json
import os
from datetime import datetime, timezone
from flask import request, jsonify
from utils.logger import logger
from utils import stats as stats_module

DATA_DIR = os.path.join(os.path.dirname(__file__), "../data")
BLOCKLIST_FILE = os.path.join(DATA_DIR, "ip-blocklist.json")
WHITELIST_FILE = os.path.join(DATA_DIR, "ip-whitelist.json")


class IPManager:
    def __init__(self):
        self.blocklist: set = set()
        self.whitelist: set = set()
        self.load_lists()

    def load_lists(self):
        os.makedirs(DATA_DIR, exist_ok=True)
        try:
            if os.path.exists(BLOCKLIST_FILE):
                with open(BLOCKLIST_FILE) as f:
                    data = json.load(f)
                    self.blocklist = set(data.get("ips", []))
                logger.info(f"Loaded {len(self.blocklist)} IPs from blocklist")
            else:
                self.save_lists()

            if os.path.exists(WHITELIST_FILE):
                with open(WHITELIST_FILE) as f:
                    data = json.load(f)
                    self.whitelist = set(data.get("ips", []))
                logger.info(f"Loaded {len(self.whitelist)} IPs from whitelist")
            else:
                self.save_lists()
        except Exception as e:
            logger.error(f"Error loading IP lists: {e}")

    def save_lists(self):
        try:
            os.makedirs(DATA_DIR, exist_ok=True)
            with open(BLOCKLIST_FILE, "w") as f:
                json.dump({
                    "ips": list(self.blocklist),
                    "lastUpdated": datetime.now(timezone.utc).isoformat()
                }, f, indent=2)
            with open(WHITELIST_FILE, "w") as f:
                json.dump({
                    "ips": list(self.whitelist),
                    "lastUpdated": datetime.now(timezone.utc).isoformat()
                }, f, indent=2)
        except Exception as e:
            logger.error(f"Error saving IP lists: {e}")

    def is_whitelisted(self, ip: str) -> bool:
        return ip in self.whitelist

    def is_blocked(self, ip: str) -> bool:
        return ip in self.blocklist

    def add_to_blocklist(self, ip: str):
        self.blocklist.add(ip)
        self.save_lists()
        logger.info(f"IP added to blocklist: {ip}")

    def remove_from_blocklist(self, ip: str):
        self.blocklist.discard(ip)
        self.save_lists()
        logger.info(f"IP removed from blocklist: {ip}")

    def add_to_whitelist(self, ip: str):
        self.whitelist.add(ip)
        self.save_lists()
        logger.info(f"IP added to whitelist: {ip}")

    def remove_from_whitelist(self, ip: str):
        self.whitelist.discard(ip)
        self.save_lists()
        logger.info(f"IP removed from whitelist: {ip}")

    def get_blocklist(self) -> list:
        return list(self.blocklist)

    def get_whitelist(self) -> list:
        return list(self.whitelist)


ip_manager = IPManager()


def ip_filter():
    """Flask before_request middleware for IP filtering."""
    try:
        client_ip = request.remote_addr or ""
        # Strip IPv4-mapped IPv6 prefix
        clean_ip = client_ip.replace("::ffff:", "")

        # Whitelist overrides everything
        if ip_manager.is_whitelisted(clean_ip):
            logger.debug(f"Request from whitelisted IP: {clean_ip}")
            return None  # Allow

        # Check blocklist
        if ip_manager.is_blocked(clean_ip):
            stats_module.increment_threat("blocked_ip")
            logger.warning(
                f"Request from blocked IP: {clean_ip} | {request.method} {request.url} | "
                f"UA: {request.headers.get('User-Agent', '')}"
            )
            return jsonify({
                "error": "Forbidden",
                "message": "Your IP address has been blocked",
                "blocked": True
            }), 403

    except Exception as e:
        logger.error(f"Error in IP filter middleware: {e}")

    return None  # Allow by default
