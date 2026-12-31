"""
Simple backend server for testing the Python WAF.
Run this first, then start the WAF (server.py).

Usage:
    python test_backend.py
"""

from flask import Flask, request, jsonify

app = Flask(__name__)


@app.get("/")
def index():
    return jsonify({"message": "Backend is running", "path": "/"})


@app.get("/api/users")
def get_users():
    return jsonify({"users": [
        {"id": 1, "name": "Alice"},
        {"id": 2, "name": "Bob"}
    ]})


@app.get("/api/users/<int:user_id>")
def get_user(user_id: int):
    return jsonify({"id": user_id, "name": f"User {user_id}"})


@app.post("/api/data")
def post_data():
    data = request.get_json(silent=True) or {}
    return jsonify({"received": data, "status": "ok"})


@app.post("/login")
def login():
    data = request.get_json(silent=True) or {}
    return jsonify({"message": "Login endpoint reached", "body": data})


@app.get("/waf/health")
def health():
    return jsonify({"status": "backend healthy"})


if __name__ == "__main__":
    print("Backend test server running on http://localhost:8080")
    app.run(host="0.0.0.0", port=8080, debug=False)
