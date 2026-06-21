#!/usr/bin/env python3
"""
Vulnerable Session Management Server v1.0
Deliberately insecure Flask app for testing session_bypass.py.

Vulnerabilities:
  - Session fixation (accepts pre-set session IDs, no regeneration on login)
  - Weak token entropy (base64 of user_id + sequential counter + timestamp)
  - No idle/absolute timeout
  - Sessions survive logout (only client-side cookie deletion)
  - Missing Secure/HttpOnly/SameSite flags
  - No IP/User-Agent binding
  - Unlimited concurrent sessions
  - No session invalidation on password change

Start:
  python3 vuln_session_server.py            # port 5003
  python3 vuln_session_server.py --port 8080
"""

import argparse
import base64
import json
import time
import sys

try:
    from flask import Flask, request, jsonify, redirect, make_response
except ImportError:
    print("[!] Flask not installed. Run: apt install python3-flask")
    sys.exit(1)

app = Flask(__name__)

# ── In-Memory State ──────────────────────────────────────────────
USERS = {
    "user1": {"password": "pass1", "role": "user"},
    "user2": {"password": "pass2", "role": "user"},
    "admin": {"password": "adminpass", "role": "admin"},
}

# session_id -> { user, role, created, last_access }
SESSIONS = {}
SESSION_COUNTER = 0


def generate_weak_token(username):
    """Intentionally weak: base64(user:counter:timestamp) — predictable."""
    global SESSION_COUNTER
    SESSION_COUNTER += 1
    raw = f"{username}:{SESSION_COUNTER}:{int(time.time())}"
    return base64.b64encode(raw.encode()).decode()


def get_session_from_request():
    """Check cookie, then query param, then header for session_id."""
    sid = request.cookies.get("session_id")
    if not sid:
        sid = request.args.get("session_id")
    if not sid:
        sid = request.headers.get("X-Session-ID")
    return sid


def require_session(f):
    """Decorator: require valid session."""
    from functools import wraps

    @wraps(f)
    def wrapper(*args, **kwargs):
        sid = get_session_from_request()
        if not sid or sid not in SESSIONS:
            return jsonify({"error": "unauthorized", "message": "Valid session required"}), 401
        SESSIONS[sid]["last_access"] = time.time()
        return f(sid, *args, **kwargs)

    return wrapper


# ── Routes ───────────────────────────────────────────────────────

@app.route("/")
def index():
    return jsonify({
        "app": "Vulnerable Session Server",
        "version": "1.0",
        "endpoints": ["/login", "/dashboard", "/admin", "/logout",
                       "/api/data", "/change-password"],
    })


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return jsonify({"message": "POST username & password to login"}), 200

    data = request.get_json(force=True, silent=True)
    if not data:
        data = request.form.to_dict()

    username = data.get("username", "")
    password = data.get("password", "")

    user = USERS.get(username)
    if not user or user["password"] != password:
        return jsonify({"error": "invalid_credentials", "message": "Invalid username or password"}), 401

    # VULN: Session fixation — accept pre-set session_id if present
    existing_sid = request.cookies.get("session_id") or request.args.get("session_id")
    if existing_sid:
        sid = existing_sid  # fixation! no regeneration
    else:
        sid = generate_weak_token(username)

    SESSIONS[sid] = {
        "user": username,
        "role": user["role"],
        "created": time.time(),
        "last_access": time.time(),
    }

    resp = make_response(jsonify({
        "status": "success",
        "message": f"Welcome {username}",
        "session_id": sid,
        "role": user["role"],
    }))

    # VULN: Missing Secure, HttpOnly, SameSite flags
    resp.set_cookie("session_id", sid, path="/")
    # Extra insecure cookies for cookiecheck testing
    resp.set_cookie("user_prefs", f"theme=dark;lang=en", path="/")
    resp.set_cookie("tracking_id", f"trk_{int(time.time())}", domain="localhost")
    return resp


@app.route("/dashboard")
@require_session
def dashboard(sid):
    session = SESSIONS[sid]
    return jsonify({
        "status": "success",
        "message": f"Welcome to dashboard, {session['user']}",
        "user": session["user"],
        "role": session["role"],
        "session_created": session["created"],
    })


@app.route("/admin")
@require_session
def admin(sid):
    session = SESSIONS[sid]
    if session["role"] != "admin":
        return jsonify({"error": "forbidden", "message": "Admin access required"}), 403
    return jsonify({
        "status": "success",
        "message": "Admin panel",
        "active_sessions": len(SESSIONS),
        "users": list(USERS.keys()),
    })


@app.route("/logout", methods=["POST", "GET"])
@require_session
def logout(sid):
    # VULN: Only deletes cookie client-side, session stays in SESSIONS dict
    resp = make_response(jsonify({
        "status": "success",
        "message": "Logged out successfully",
    }))
    resp.delete_cookie("session_id")
    # NOTE: We intentionally do NOT remove sid from SESSIONS
    return resp


@app.route("/api/data")
@require_session
def api_data(sid):
    session = SESSIONS[sid]
    return jsonify({
        "status": "success",
        "data": [
            {"id": 1, "item": "secret_document_1", "classification": "confidential"},
            {"id": 2, "item": "secret_document_2", "classification": "top_secret"},
        ],
        "user": session["user"],
    })


@app.route("/change-password", methods=["POST"])
@require_session
def change_password(sid):
    session = SESSIONS[sid]
    data = request.get_json(force=True, silent=True) or request.form.to_dict()
    new_password = data.get("new_password", "")
    if not new_password:
        return jsonify({"error": "missing_password", "message": "new_password required"}), 400

    username = session["user"]
    USERS[username]["password"] = new_password

    # VULN: Does NOT invalidate other sessions for this user
    return jsonify({
        "status": "success",
        "message": f"Password changed for {username}. Other sessions remain active.",
    })


@app.route("/debug/sessions")
def debug_sessions():
    """Debug endpoint — list all active sessions."""
    return jsonify({
        "active_sessions": {
            sid: {
                "user": info["user"],
                "role": info["role"],
                "created": info["created"],
                "last_access": info["last_access"],
            }
            for sid, info in SESSIONS.items()
        },
        "counter": SESSION_COUNTER,
    })


# ── Main ─────────────────────────────────────────────────────────

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Vulnerable Session Server")
    parser.add_argument("--port", type=int, default=5003)
    parser.add_argument("--host", default="127.0.0.1")
    args = parser.parse_args()

    print(f"[*] Starting Vulnerable Session Server on {args.host}:{args.port}")
    print("[*] Credentials: user1/pass1, user2/pass2, admin/adminpass")
    print("[!] This server is intentionally insecure. Do NOT expose to networks.")
    app.run(host=args.host, port=args.port, debug=False)
