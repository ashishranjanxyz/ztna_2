from fastapi import FastAPI, HTTPException, Depends, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from jose import jwt, JWTError
from passlib.context import CryptContext
from datetime import datetime, timedelta
from typing import Optional
import time
import hashlib
import os

# ─────────────────────────────────────────────
# Config
# ─────────────────────────────────────────────
SECRET_KEY = "ztna-super-secret-key-2024"
ALGORITHM = "HS256"
TOKEN_EXPIRE_MINUTES = 30

OFFICE_HOURS_START = 9   # 9 AM
OFFICE_HOURS_END   = 18  # 6 PM

pwd_context = CryptContext(schemes=["sha256_crypt"], deprecated="auto")

# ─────────────────────────────────────────────
# Users Database (in-memory)
# ─────────────────────────────────────────────
USERS_DB = {
    "admin": {
        "username": "admin",
        "password": pwd_context.hash("admin123"),
        "role": "admin",
        "display_name": "Administrator",
        "mfa_enabled": True,
    },
    "user": {
        "username": "user",
        "password": pwd_context.hash("user123"),
        "role": "user",
        "display_name": "Regular User",
        "mfa_enabled": False,
    },
    "guest": {
        "username": "guest",
        "password": pwd_context.hash("guest123"),
        "role": "guest",
        "display_name": "Guest",
        "mfa_enabled": False,
    },
}

# Role Permissions
ROLE_PERMISSIONS = {
    "admin":  ["dashboard", "logs", "users", "settings", "reports", "network"],
    "user":   ["dashboard", "reports", "network"],
    "guest":  ["dashboard"],
}

# Access Log
access_log = []

# ─────────────────────────────────────────────
# FastAPI App
# ─────────────────────────────────────────────
app = FastAPI(title="ZTNA Simulator")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# ─────────────────────────────────────────────
# Models
# ─────────────────────────────────────────────
class LoginRequest(BaseModel):
    username: str
    password: str
    device_fingerprint: Optional[str] = None
    biometric_verified: Optional[bool] = False

class AccessRequest(BaseModel):
    resource: str
    token: str

# ─────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────
def create_token(data: dict):
    payload = data.copy()
    payload["exp"] = datetime.utcnow() + timedelta(minutes=TOKEN_EXPIRE_MINUTES)
    payload["iat"] = datetime.utcnow()
    return jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)

def verify_token(token: str):
    try:
        return jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
    except JWTError:
        return None

def get_device_risk(fingerprint: str) -> dict:
    if not fingerprint:
        return {"score": 80, "level": "HIGH", "reason": "No device fingerprint"}
    h = int(hashlib.md5(fingerprint.encode()).hexdigest(), 16)
    score = h % 40  # 0-39 = low risk for known devices
    if score < 15:
        return {"score": score, "level": "LOW", "reason": "Trusted device"}
    elif score < 30:
        return {"score": score, "level": "MEDIUM", "reason": "Unverified device"}
    else:
        return {"score": score, "level": "HIGH", "reason": "Unknown device"}

def is_office_hours() -> bool:
    hour = datetime.now().hour
    return OFFICE_HOURS_START <= hour < OFFICE_HOURS_END

def log_event(username: str, resource: str, action: str, result: str, reason: str = ""):
    access_log.insert(0, {
        "timestamp": datetime.now().strftime("%H:%M:%S"),
        "username": username,
        "resource": resource,
        "action": action,
        "result": result,
        "reason": reason,
    })
    if len(access_log) > 50:
        access_log.pop()

# ─────────────────────────────────────────────
# Routes
# ─────────────────────────────────────────────
@app.post("/api/auth/login")
async def login(req: LoginRequest, request: Request):
    user = USERS_DB.get(req.username)

    if not user or not pwd_context.verify(req.password, user["password"]):
        log_event(req.username, "AUTH", "LOGIN", "DENIED", "Invalid credentials")
        raise HTTPException(status_code=401, detail="Invalid credentials")

    # Device risk check
    device_risk = get_device_risk(req.device_fingerprint or "")

    # Build token payload
    token_data = {
        "sub": user["username"],
        "role": user["role"],
        "display_name": user["display_name"],
        "device_risk": device_risk["level"],
        "biometric": req.biometric_verified,
        "ip": request.client.host,
    }

    token = create_token(token_data)
    log_event(req.username, "AUTH", "LOGIN", "ALLOWED", f"Device risk: {device_risk['level']}")

    return {
        "token": token,
        "user": {
            "username": user["username"],
            "role": user["role"],
            "display_name": user["display_name"],
            "permissions": ROLE_PERMISSIONS[user["role"]],
            "mfa_enabled": user["mfa_enabled"],
        },
        "device_risk": device_risk,
        "session_expires_in": TOKEN_EXPIRE_MINUTES * 60,
        "office_hours": is_office_hours(),
    }


@app.post("/api/access/check")
async def check_access(req: AccessRequest):
    payload = verify_token(req.token)
    if not payload:
        raise HTTPException(status_code=401, detail="Invalid or expired token")

    username = payload["sub"]
    role = payload["role"]
    resource = req.resource
    permissions = ROLE_PERMISSIONS.get(role, [])

    # Continuous auth checks
    checks = []
    allowed = True
    deny_reason = ""

    # Check 1: Role permission
    has_permission = resource in permissions
    checks.append({
        "name": "Role Permission",
        "passed": has_permission,
        "detail": f"Role '{role}' {'has' if has_permission else 'lacks'} access to '{resource}'"
    })
    if not has_permission:
        allowed = False
        deny_reason = f"Role '{role}' cannot access '{resource}'"

    # Check 2: Office hours (for sensitive resources)
    sensitive = resource in ["settings", "users", "logs"]
    in_hours = is_office_hours()
    hours_check = not sensitive or in_hours
    checks.append({
        "name": "Time-Based Policy",
        "passed": hours_check,
        "detail": f"{'Sensitive resource — ' if sensitive else 'Non-sensitive — '}{'Within office hours' if in_hours else 'Outside office hours (9AM-6PM)'}"
    })
    if not hours_check:
        allowed = False
        deny_reason = "Access denied outside office hours"

    # Check 3: Device risk
    risk = payload.get("device_risk", "HIGH")
    risk_ok = risk != "HIGH" or role == "admin"
    checks.append({
        "name": "Device Trust",
        "passed": risk_ok,
        "detail": f"Device risk level: {risk}"
    })
    if not risk_ok:
        allowed = False
        deny_reason = "High-risk device blocked"

    # Check 4: Biometric for admin
    bio = payload.get("biometric", False)
    bio_check = role != "admin" or bio
    checks.append({
        "name": "Biometric Verification",
        "passed": bio_check,
        "detail": f"{'Verified' if bio else 'Not verified'} — {'Required for admin' if role == 'admin' else 'Not required'}"
    })
    if not bio_check:
        allowed = False
        deny_reason = "Admin requires biometric verification"

    result = "ALLOWED" if allowed else "DENIED"
    log_event(username, resource, "ACCESS", result, deny_reason)

    return {
        "allowed": allowed,
        "resource": resource,
        "username": username,
        "role": role,
        "checks": checks,
        "deny_reason": deny_reason if not allowed else None,
    }


@app.get("/api/logs")
async def get_logs():
    return {"logs": access_log}


@app.get("/api/status")
async def get_status():
    return {
        "office_hours": is_office_hours(),
        "current_time": datetime.now().strftime("%H:%M"),
        "active_policies": 4,
        "total_users": len(USERS_DB),
    }


# Serve frontend
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FRONTEND_DIR = os.path.join(BASE_DIR, "frontend")


@app.get("/")
async def serve_frontend():
    return FileResponse(os.path.join(FRONTEND_DIR, "index.html"))


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=True)
