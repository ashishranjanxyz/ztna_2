 # Zero Trust Network Access Simulator

A fully functional Zero Trust Network Access (ZTNA) simulator built with FastAPI and vanilla JavaScript. Demonstrates core Zero Trust principles including continuous authentication, role-based access control, device trust scoring, and time-based policies.

---

## What is Zero Trust?

Zero Trust is a security model based on the principle of **"never trust, always verify"**. Unlike traditional network security, Zero Trust does not grant implicit trust to any user or device — even after successful login. Every access request is continuously verified against multiple security policies.

---

## Features

- **JWT Authentication** — Stateless token-based login system
- **Role-Based Access Control** — Three roles (Admin, User, Guest) with distinct permissions
- **Device Fingerprinting** — Browser-based fingerprint analysis with risk scoring
- **Biometric Simulation** — Fingerprint verification required for Admin access
- **Time-Based Policy** — Sensitive resources restricted to office hours (9AM – 6PM)
- **Continuous Auth Checks** — Every resource request evaluated against all policies simultaneously
- **Real-Time Access Logs** — Complete audit trail of all access attempts
- **Access Tester** — Interactive panel to simulate and visualize access decisions

---

## Tech Stack

| Layer | Technology |
|---|---|
| Backend | Python, FastAPI |
| Auth | JWT (python-jose), Passlib |
| Frontend | HTML, CSS, Vanilla JavaScript |
| Server | Uvicorn (ASGI) |

---

## Project Structure

```
ztna/
├── backend/
│   └── main.py         # FastAPI server, auth logic, policy engine
├── frontend/
│   └── index.html      # Single-file dashboard UI
├── requirements.txt
└── README.md
```

---

## Setup

**1. Install dependencies**
```bash
pip install -r requirements.txt
```

**2. Start the server**
```bash
python backend/main.py
```

**3. Open in browser**
```
http://localhost:8000
```

---

## Demo Credentials

| Username | Password | Role  | Biometric Required |
|----------|----------|-------|--------------------|
| admin    | admin123 | Admin | Yes                |
| user     | user123  | User  | No                 |
| guest    | guest123 | Guest | No                 |

---

## How the Policy Engine Works

Every access request is evaluated against four checks simultaneously:

```
Request Received
       |
       v
[1] Role Permission     — Does this role have access to this resource?
[2] Time-Based Policy   — Is it within office hours for sensitive resources?
[3] Device Trust        — Is the device risk level acceptable?
[4] Biometric Check     — Has the admin verified via biometric?
       |
       v
  ALL PASS → ACCESS GRANTED
  ANY FAIL → ACCESS DENIED
```

---

## Role Permissions

| Resource  | Admin | User | Guest |
|-----------|-------|------|-------|
| Dashboard | Yes   | Yes  | Yes   |
| Reports   | Yes   | Yes  | No    |
| Network   | Yes   | Yes  | No    |
| Logs      | Yes   | No   | No    |
| Users     | Yes   | No   | No    |
| Settings  | Yes   | No   | No    |

---

## Made by

**Ashish Ranjan**
