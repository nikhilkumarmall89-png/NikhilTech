
from flask import Flask, render_template, request, jsonify
from datetime import datetime, timedelta
from urllib.parse import urlparse
import re
import secrets

app = Flask(__name__)

# Demo security statistics
stats = {
    "total_events": 125,
    "high_alerts": 8,
    "failed_logins": 27,
    "active_threats": 3
}

security_logs = []
otp_sessions = {}

def add_log(event, severity):
    security_logs.insert(0, {
        "time": datetime.now().strftime("%H:%M:%S"),
        "event": event,
        "severity": severity
    })

# Dashboard
@app.route("/")
def dashboard():
    return render_template(
        "index.html",
        stats=stats,
        logs=security_logs[:10]
    )

# Email Security Scanner
@app.route("/scan-email", methods=["POST"])
def scan_email():
    data = request.get_json() or {}

    sender = data.get("sender", "")
    subject = data.get("subject", "")
    body = data.get("body", "")

    if not all(isinstance(x, str) for x in [sender, subject, body]):
        return jsonify({"error": "Invalid input"}), 400

    if len(sender) > 254 or len(subject) > 500 or len(body) > 10000:
        return jsonify({"error": "Input too long"}), 400

    text = (subject + " " + body).lower()
    score = 0
    findings = []

    suspicious_words = [
        "verify your account",
        "urgent action",
        "click here",
        "confirm password",
        "account suspended",
        "free reward",
        "share otp",
        "password expired"
    ]

    for word in suspicious_words:
        if word in text:
            score += 15
            findings.append("Suspicious phrase: " + word)

    if re.search(r"https?://", text):
        score += 15
        findings.append("Email contains a web link")

    if re.search(r"bit\.ly|tinyurl\.com|t\.co", text):
        score += 25
        findings.append("Shortened URL detected")

    if sender and not re.search(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", sender):
        score += 15
        findings.append("Sender email format looks invalid")

    score = min(score, 100)

    if score >= 60:
        result = "HIGH RISK"
        severity = "HIGH"
    elif score >= 30:
        result = "SUSPICIOUS"
        severity = "MEDIUM"
    else:
        result = "LOW RISK"
        severity = "LOW"

    add_log("Email scan: " + result, severity)

    stats["total_events"] += 1
    if severity == "HIGH":
        stats["high_alerts"] += 1

    return jsonify({
        "score": score,
        "result": result,
        "findings": findings or ["No obvious suspicious indicators found"],
        "note": "This is a basic heuristic scanner, not proof that an email is safe."
    })

# OTP Security Lab: local demonstration only
@app.route("/otp/create", methods=["POST"])
def create_otp():
    token = secrets.token_urlsafe(16)
    otp = str(secrets.randbelow(900000) + 100000)

    otp_sessions[token] = {
        "otp": otp,
        "expires": datetime.now() + timedelta(minutes=2),
        "used": False,
        "attempts": 0
    }

    add_log("Demo OTP created", "LOW")

    return jsonify({
        "token": token,
        "demo_otp": otp,
        "message": "Demo OTP created. Valid for 2 minutes."
    })

@app.route("/otp/verify", methods=["POST"])
def verify_otp():
    data = request.get_json() or {}
    token = data.get("token", "")
    entered = data.get("otp", "")

    session = otp_sessions.get(token)

    if not session:
        return jsonify({"success": False, "message": "Invalid session"})

    if session["used"]:
        add_log("OTP reuse attempt blocked", "MEDIUM")
        return jsonify({"success": False, "message": "OTP already used"})

    if datetime.now() > session["expires"]:
        add_log("Expired OTP attempt blocked", "MEDIUM")
        return jsonify({"success": False, "message": "OTP expired"})

    if session["attempts"] >= 5:
        add_log("OTP attempt limit reached", "HIGH")
        return jsonify({"success": False, "message": "Attempt limit reached"})

    session["attempts"] += 1

    if not isinstance(entered, str) or not re.fullmatch(r"\d{6}", entered):
        return jsonify({"success": False, "message": "Enter a six-digit OTP"})

    if secrets.compare_digest(session["otp"], entered):
        session["used"] = True
        add_log("Demo OTP verified", "LOW")
        return jsonify({"success": True, "message": "OTP verified successfully"})

    add_log("Incorrect OTP attempt", "MEDIUM")
    return jsonify({"success": False, "message": "Incorrect OTP"})

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
