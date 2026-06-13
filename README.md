# S2G — Session Security Gateway
### Adaptive Browser Session Protection Framework Against Cookie Hijacking Attacks

**By Madhukar N | Dayananda Sagar University | Cyber Security**

---

## What This Project Does

This project demonstrates and **prevents** session hijacking attacks — where an attacker steals your browser cookie and replays it from their own device to gain unauthorized access.

### Attack Scenario
1. User logs in → server issues session cookie
2. Attacker intercepts cookie (via XSS, MITM, malware)
3. Attacker replays cookie from their device
4. **Without this framework:** attacker gets full access
5. **With S2G:** fingerprint mismatch is detected → session killed → event logged

---

## Security Features Implemented

| Feature | How It Works |
|---|---|
| **Device Fingerprinting** | Binds session to browser + OS + IP hash |
| **Fernet Encryption** | AES-128 encrypts the entire session cookie |
| **HttpOnly Cookies** | JavaScript cannot read the cookie (blocks XSS theft) |
| **SameSite=Strict** | Cookie never sent on cross-site requests (blocks CSRF) |
| **Risk Score Engine** | Every request scored 0–100; ≥50 = instant block |
| **IP Change Detection** | Sudden IP switch raises risk score by 30 |
| **Session Timeout** | 5-minute inactivity auto-expires session |
| **Server-Side Validation** | Token validated server-side on every request |
| **Threat Event Log** | All attacks logged with timestamp, IP, and details |

---

## How to Run

```bash
# 1. Install dependencies
pip install -r requirements.txt

# 2. Run the server
python app.py

# 3. Open browser
http://127.0.0.1:5000
```

### Demo Users
| Username | Password |
|---|---|
| madhukar | pass123 |
| anagha | secure456 |
| demo | demo |

---

## Project Structure

```
session_hijack_project/
├── app.py              ← Flask backend (all security logic)
├── requirements.txt    ← Dependencies
├── README.md
└── templates/
    ├── index.html      ← Login page
    └── dashboard.html  ← Security monitoring dashboard
```

---

## Key Functions in app.py

### `generate_device_fingerprint(request)`
Creates SHA-256 hash from: IP + User-Agent + Accept-Language + Accept-Encoding + Platform

### `encrypt_session_token(data)`
Encrypts session dict using Fernet (AES-128-CBC with HMAC-SHA256)

### `compute_risk_score(session_data, current_fp, current_ip)`
Returns score 0–100:
- +50 if fingerprint mismatches (cookie stolen to different device)
- +30 if IP changes (MITM / relay attack)
- +10 if session older than 30 min
- +40 if idle > 5 min

### `require_secure_session` (decorator)
Applied to every protected route — validates token, runs risk engine, blocks if score ≥ 50

---

## API Endpoints

| Endpoint | Method | Description |
|---|---|---|
| `/login` | POST | Authenticate and issue encrypted session cookie |
| `/api/profile` | GET | Get current user's session info (protected) |
| `/api/simulate-hijack` | POST | Demo: simulate cookie theft from different device |
| `/api/threat-log` | GET | Get last 20 security events |
| `/api/active-sessions` | GET | List all active sessions |
| `/logout` | POST | Terminate session and delete cookie |

---

## Resume Description

> *Developed S2G (Session Security Gateway), an adaptive browser session protection framework to prevent cookie hijacking and unauthorized session replay attacks. Implemented Fernet-encrypted session tokens, SHA-256 device fingerprinting, IP change detection, and a risk scoring engine (0–100) that automatically terminates suspicious sessions. Built with Flask, Python cryptography library, and a real-time security monitoring dashboard.*

**Tech Stack:** Python · Flask · Fernet/AES Encryption · SHA-256 Hashing · HTML/CSS/JavaScript

---

## Interview Questions You Can Answer

- **How does session hijacking work?** Attacker steals cookie via XSS/MITM and replays it.
- **Why HttpOnly cookies?** Prevents JavaScript from reading the cookie — blocks XSS theft.
- **What is device fingerprinting?** Hashing browser attributes to create a unique device ID; session is invalidated if the fingerprint changes.
- **How does the risk score work?** Each anomaly (IP change, fingerprint mismatch, timeout) adds points. ≥50 = block.
- **Difference between JWT and this?** JWTs are signed but not encrypted by default and don't do fingerprint validation. This adds both encryption + device binding.
