from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
import struct
import time
from datetime import datetime, timedelta, timezone
from typing import Any

from .core import audit, db, now

SESSION_TTL_HOURS = 12


def hash_password(password: str, salt: bytes | None = None) -> str:
    salt = salt or os.urandom(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 120_000)
    return f"{salt.hex()}:{dk.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        salt_hex, dk_hex = stored.split(":", 1)
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), 120_000)
        return hmac.compare_digest(dk.hex(), dk_hex)
    except Exception:
        return False


def generate_totp_secret() -> str:
    return base64.b32encode(os.urandom(20)).decode("ascii").rstrip("=")


def _totp_at(secret: str, counter: int) -> str:
    padded = secret.upper() + "=" * ((8 - len(secret) % 8) % 8)
    key = base64.b32decode(padded, casefold=True)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % 1_000_000
    return f"{code:06d}"


def current_totp(secret: str) -> str:
    return _totp_at(secret, int(time.time() // 30))


def verify_totp(secret: str, code: str, window: int = 1) -> bool:
    clean = (code or "").strip().replace(" ", "")
    if len(clean) != 6 or not clean.isdigit() or not secret:
        return False
    now_step = int(time.time() // 30)
    return any(hmac.compare_digest(_totp_at(secret, now_step + delta), clean) for delta in range(-window, window + 1))


def ensure_default_admin() -> None:
    """Ensure an initial admin account exists only when explicitly needed or on user bootstrap."""
    with db() as con:
        cnt = con.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        if cnt == 0:
            default_pw = os.getenv("PURPLELAB_INITIAL_ADMIN_PASS", "PurpleLab!2026")
            con.execute(
                "INSERT INTO users(username,password_hash,role,mfa_enabled,mfa_secret,is_active,created_at) VALUES(?,?,?,0,'',1,?)",
                ("admin", hash_password(default_pw), "admin", now()),
            )


def create_user(username: str, password: str, role: str = "analyst", actor: str = "admin") -> dict[str, Any]:
    uname = username.strip().lower()
    if len(uname) < 3 or len(password) < 8:
        raise ValueError("Username must be >= 3 chars and password >= 8 chars.")
    if role not in ("admin", "analyst", "viewer"):
        raise ValueError("Role must be admin, analyst, or viewer.")
    with db() as con:
        if con.execute("SELECT 1 FROM users WHERE username=?", (uname,)).fetchone():
            raise ValueError("Username already exists.")
        cur = con.execute(
            "INSERT INTO users(username,password_hash,role,mfa_enabled,mfa_secret,is_active,created_at) VALUES(?,?,?,0,'',1,?)",
            (uname, hash_password(password), role, now()),
        )
        uid = int(cur.lastrowid)
    audit("user.create", f"{uname} role={role}", actor=actor)
    return {"id": uid, "username": uname, "role": role, "mfa_enabled": False}


def setup_user_mfa(user_id: int) -> dict[str, str]:
    secret = generate_totp_secret()
    with db() as con:
        row = con.execute("SELECT username FROM users WHERE id=?", (user_id,)).fetchone()
        if not row:
            raise ValueError("User not found.")
        con.execute("UPDATE users SET mfa_secret=? WHERE id=?", (secret, user_id))
        uname = row["username"]
    uri = f"otpauth://totp/PURPLELAB:{uname}?secret={secret}&issuer=PURPLELAB"
    return {"secret": secret, "otpauth_uri": uri, "demo_current_code": current_totp(secret)}


def enable_user_mfa(user_id: int, code: str) -> bool:
    with db() as con:
        row = con.execute("SELECT username, mfa_secret FROM users WHERE id=?", (user_id,)).fetchone()
        if not row or not row["mfa_secret"]:
            raise ValueError("Run MFA setup first.")
        if not verify_totp(row["mfa_secret"], code):
            raise ValueError("Invalid TOTP verification code.")
        con.execute("UPDATE users SET mfa_enabled=1 WHERE id=?", (user_id,))
        uname = row["username"]
    audit("user.mfa_enabled", f"{uname} enabled TOTP MFA", actor=uname)
    return True


def authenticate_user(username: str, password: str, otp_code: str = "") -> dict[str, Any]:
    ensure_default_admin()
    uname = username.strip().lower()
    with db() as con:
        user = con.execute("SELECT * FROM users WHERE username=? AND is_active=1", (uname,)).fetchone()
        if not user or not verify_password(password, user["password_hash"]):
            raise PermissionError("Invalid username or password.")
        if user["mfa_enabled"]:
            if not verify_totp(user["mfa_secret"], otp_code):
                raise ValueError("MFA_REQUIRED" if not otp_code else "Invalid MFA TOTP code.")
        raw_token = "plu_" + secrets.token_urlsafe(32)
        tok_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        exp = (datetime.now(timezone.utc) + timedelta(hours=SESSION_TTL_HOURS)).isoformat()
        con.execute(
            "INSERT INTO user_sessions(token_hash,user_id,expires_at,created_at) VALUES(?,?,?,?)",
            (tok_hash, user["id"], exp, now()),
        )
    audit("user.login", f"{uname} (role={user['role']}, mfa={bool(user['mfa_enabled'])})", actor=uname)
    return {
        "token": raw_token,
        "user": {"id": user["id"], "username": user["username"], "role": user["role"], "mfa_enabled": bool(user["mfa_enabled"])},
        "expires_at": exp,
    }


def resolve_session_token(raw_token: str) -> dict[str, Any] | None:
    if not raw_token or not raw_token.startswith("plu_"):
        return None
    tok_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
    with db() as con:
        row = con.execute(
            """SELECT u.id, u.username, u.role, u.mfa_enabled, s.expires_at
               FROM user_sessions s JOIN users u ON u.id=s.user_id
               WHERE s.token_hash=? AND u.is_active=1""",
            (tok_hash,),
        ).fetchone()
        if not row:
            return None
        try:
            exp = datetime.fromisoformat(row["expires_at"])
            if exp < datetime.now(timezone.utc):
                con.execute("DELETE FROM user_sessions WHERE token_hash=?", (tok_hash,))
                return None
        except ValueError:
            return None
        return dict(row)
