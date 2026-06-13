"""
S2G - Session Security Gateway
Adaptive Browser Session Protection Framework Against Cookie Hijacking Attacks
Author: Madhukar N
"""

from flask import Flask, request, session, jsonify, render_template, redirect, url_for, make_response
from functools import wraps
import hashlib
import json
import time
import uuid
import os
import hmac
import base64
from datetime import datetime, timedelta
from cryptography.fernet import Fernet
import secrets

app = Flask(__name__)
app.secret_key = secrets.token_hex(32)

# ─── Encryption Key (in production, store in env var / vault) ───
FERNET_KEY = Fernet.generate_key()
cipher = Fernet(FERNET_KEY)

# ─── In-memory session store (use Redis in production) ───
active_sessions = {}
threat_log = []
blocked_sessions = set()

SESSION_TIMEOUT = 300  # 5 minutes of inactivity


# ═══════════════════════════════════════════════
#  CORE SECURITY FUNCTIONS
# ═══════════════════════════════════════════════

def generate_device_fingerprint(request):
    """Create a unique fingerprint for the device/browser making the request."""
    components = {
        "ip": request.remote_addr or "unknown",
        "user_agent": request.headers.get("User-Agent", ""),
        "accept_language": request.headers.get("Accept-Language", ""),
        "accept_encoding": request.headers.get("Accept-Encoding", ""),
        "platform": request.headers.get("Sec-Ch-Ua-Platform", ""),
    }
    raw = json.dumps(components, sort_keys=True)
    fingerprint = hashlib.sha256(raw.encode()).hexdigest()
    return fingerprint, components


def encrypt_session_token(data: dict) -> str:
    """Encrypt session data using Fernet symmetric encryption."""
    raw = json.dumps(data).encode()
    return cipher.encrypt(raw).decode()


def decrypt_session_token(token: str) -> dict:
    """Decrypt and verify session token."""
    try:
        raw = cipher.decrypt(token.encode())
        return json.loads(raw)
    except Exception:
        return None


def compute_risk_score(session_data, current_fp, current_ip):
    """
    Compute a risk score (0–100) based on anomalies detected.
    Higher = more suspicious.
    """
    score = 0
    reasons = []

    # Fingerprint mismatch
    if current_fp != session_data.get("fingerprint"):
        score += 50
        reasons.append("Device fingerprint mismatch — possible cookie theft")

    # IP change
    if current_ip != session_data.get("ip"):
        score += 30
        reasons.append(f"IP address changed: {session_data.get('ip')} → {current_ip}")

    # Session age
    created_at = session_data.get("created_at", time.time())
    age_minutes = (time.time() - created_at) / 60
    if age_minutes > 30:
        score += 10
        reasons.append(f"Session age {age_minutes:.0f} min — exceeds 30 min limit")

    # Inactivity timeout
    last_seen = session_data.get("last_seen", time.time())
    idle_seconds = time.time() - last_seen
    if idle_seconds > SESSION_TIMEOUT:
        score += 40
        reasons.append(f"Session idle for {idle_seconds:.0f}s — timeout exceeded")

    return min(score, 100), reasons


def log_event(event_type, username, details, risk_score=0, blocked=False):
    """Add an event to the threat log."""
    threat_log.append({
        "id": str(uuid.uuid4())[:8],
        "timestamp": datetime.now().strftime("%H:%M:%S"),
        "date": datetime.now().strftime("%Y-%m-%d"),
        "event": event_type,
        "user": username,
        "details": details,
        "risk_score": risk_score,
        "blocked": blocked,
        "ip": request.remote_addr,
    })
    # Keep only last 50 events
    if len(threat_log) > 50:
        threat_log.pop(0)


def require_secure_session(f):
    """Decorator that validates session integrity on every protected route."""
    @wraps(f)
    def decorated(*args, **kwargs):
        token = request.cookies.get("secure_session")
        if not token:
            return jsonify({"error": "No session found. Please login.", "code": "NO_SESSION"}), 401

        session_data = decrypt_session_token(token)
        if not session_data:
            return jsonify({"error": "Invalid or tampered session token.", "code": "INVALID_TOKEN"}), 401

        session_id = session_data.get("session_id")
        if session_id in blocked_sessions:
            return jsonify({"error": "Session has been terminated due to suspicious activity.", "code": "BLOCKED"}), 403

        current_fp, _ = generate_device_fingerprint(request)
        current_ip = request.remote_addr

        risk_score, reasons = compute_risk_score(session_data, current_fp, current_ip)

        if risk_score >= 50:
            blocked_sessions.add(session_id)
            log_event("🚨 SESSION HIJACK DETECTED", session_data.get("username", "?"),
                      " | ".join(reasons), risk_score, blocked=True)
            return jsonify({
                "error": "Session terminated — hijacking attempt detected.",
                "reasons": reasons,
                "risk_score": risk_score,
                "code": "HIJACK_DETECTED"
            }), 403

        if risk_score > 0:
            log_event("⚠️ SUSPICIOUS ACTIVITY", session_data.get("username", "?"),
                      " | ".join(reasons), risk_score, blocked=False)

        # Update last seen
        if session_id in active_sessions:
            active_sessions[session_id]["last_seen"] = time.time()
            active_sessions[session_id]["risk_score"] = risk_score

        return f(session_data, *args, **kwargs)
    return decorated


# ═══════════════════════════════════════════════
#  ROUTES
# ═══════════════════════════════════════════════

@app.route("/")
def index():
    return render_template("index.html")


@app.route("/login", methods=["POST"])
def login():
    data = request.get_json()
    username = data.get("username", "").strip()
    password = data.get("password", "").strip()

    # Demo credentials (in production: hash with Argon2)
    users = {"madhukar": "pass123", "anagha": "secure456", "demo": "demo"}
    if username not in users or users[username] != password:
        log_event("❌ FAILED LOGIN", username or "unknown", "Wrong credentials")
        return jsonify({"error": "Invalid credentials"}), 401

    fingerprint, fp_components = generate_device_fingerprint(request)
    session_id = str(uuid.uuid4())

    session_payload = {
        "session_id": session_id,
        "username": username,
        "fingerprint": fingerprint,
        "ip": request.remote_addr,
        "created_at": time.time(),
        "last_seen": time.time(),
    }

    encrypted_token = encrypt_session_token(session_payload)

    # Store in server-side store
    active_sessions[session_id] = {
        **session_payload,
        "fp_components": fp_components,
        "risk_score": 0,
    }

    log_event("✅ LOGIN SUCCESS", username, f"Fingerprint: {fingerprint[:16]}...")

    resp = make_response(jsonify({
        "message": f"Welcome, {username}!",
        "session_id": session_id[:8] + "...",
        "fingerprint": fingerprint[:16] + "...",
    }))

    # Secure cookie: HttpOnly + SameSite (Secure requires HTTPS)
    resp.set_cookie(
        "secure_session",
        encrypted_token,
        httponly=True,       # JS cannot access
        samesite="Strict",   # CSRF protection
        max_age=1800,        # 30 min expiry
        # secure=True        # Enable in production with HTTPS
    )
    return resp


@app.route("/dashboard")
def dashboard():
    return render_template("dashboard.html")


@app.route("/api/profile")
@require_secure_session
def profile(session_data):
    return jsonify({
        "username": session_data["username"],
        "session_id": session_data["session_id"][:8] + "...",
        "ip": session_data["ip"],
        "created_at": datetime.fromtimestamp(session_data["created_at"]).strftime("%H:%M:%S"),
        "fingerprint": session_data["fingerprint"][:20] + "...",
        "status": "Secure ✓"
    })


@app.route("/api/simulate-hijack", methods=["POST"])
def simulate_hijack():
    """
    Demo endpoint: takes a real session cookie but spoofs the fingerprint/IP.
    Simulates what an attacker would do after stealing a cookie.
    """
    token = request.cookies.get("secure_session")
    if not token:
        return jsonify({"error": "No session to hijack"}), 400

    session_data = decrypt_session_token(token)
    if not session_data:
        return jsonify({"error": "Could not read session"}), 400

    # Simulate attacker's different device
    attacker_fp = hashlib.sha256(b"attacker-device-different").hexdigest()
    risk_score, reasons = compute_risk_score(session_data, attacker_fp, "10.0.0.99")

    log_event("🔴 HIJACK SIMULATION", session_data.get("username", "?"),
              "Simulated attack from different device", risk_score, blocked=(risk_score >= 50))

    return jsonify({
        "simulated": True,
        "risk_score": risk_score,
        "reasons": reasons,
        "blocked": risk_score >= 50,
        "message": "Attack detected and blocked!" if risk_score >= 50 else "Low risk session"
    })


@app.route("/api/threat-log")
def get_threat_log():
    return jsonify(list(reversed(threat_log[-20:])))


@app.route("/api/active-sessions")
def get_active_sessions():
    sessions = []
    for sid, s in active_sessions.items():
        if sid not in blocked_sessions:
            sessions.append({
                "session_id": sid[:8] + "...",
                "username": s["username"],
                "ip": s["ip"],
                "risk_score": s.get("risk_score", 0),
                "age_min": round((time.time() - s["created_at"]) / 60, 1),
            })
    return jsonify(sessions)


@app.route("/logout", methods=["POST"])
@require_secure_session
def logout(session_data):
    sid = session_data.get("session_id")
    active_sessions.pop(sid, None)
    log_event("👋 LOGOUT", session_data["username"], "User logged out cleanly")
    resp = make_response(jsonify({"message": "Logged out"}))
    resp.delete_cookie("secure_session")
    return resp


if __name__ == "__main__":
    print("\n" + "="*55)
    print("  S2G — Session Security Gateway")
    print("  Adaptive Browser Session Protection Framework")
    print("="*55)
    print("\n  Demo Users:")
    print("    madhukar / pass123")
    print("    anagha   / secure456")
    print("    demo     / demo")
    print("\n  Running at: http://127.0.0.1:5000\n")
    app.run(debug=True, port=5000)
