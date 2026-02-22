#!/usr/bin/env python3
"""
RxShield - User Authentication Module

Handles user authentication, password hashing (PBKDF2), account lockout,
password reset (OTP-based), and role-based access control.

Author: Pawan Kumar Sah (https://github.com/Pawansah584)
License: MIT
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

ROLE_ADMIN = "admin"
ROLE_DOCTOR = "doctor"
ROLE_PHARMACIST = "pharmacist"

DEFAULT_PBKDF2_ITERATIONS = 310_000  # NIST SP 800-132 minimum for PBKDF2-HMAC-SHA-256; matches vault.py VAULT_ITERATIONS
SALT_BYTES = 16
OTP_EXPIRY_SECONDS = 60  # 1 minute


@dataclass(frozen=True)
class AuthSession:
    username: str
    role: str
    issued_at_epoch: int


class UserStore:
    """
    JSON-backed user store compatible with existing RxShield users.json.

    Record format:
      {
        "role": "admin|doctor|pharmacist",
        "salt": "<base64>",
        "hash": "<base64>",
        "iterations": 310000,
        "fail_count": 0,
        "locked_until": 0,
        "must_change_password": false
      }
    """

    def __init__(
        self,
        path: Path,
        *,
        lockout_threshold: int = 5,
        lockout_seconds: int = 300,
        default_iterations: int = DEFAULT_PBKDF2_ITERATIONS,
    ) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.lockout_threshold = int(lockout_threshold)
        self.lockout_seconds = int(lockout_seconds)
        self.default_iterations = int(default_iterations)
        self._audit_callbacks: List[Callable[[str, str, str, Optional[str]], None]] = []
        if not self.path.exists():
            self._save({})

    def register_audit_callback(
        self, callback: Callable[[str, str, str, Optional[str]], None]
    ) -> None:
        """
        Register a callback for authentication audit logging.
        Callback signature: (operation, status, username, details)
        """
        if callback not in self._audit_callbacks:
            self._audit_callbacks.append(callback)

    def _log_auth_event(
        self, operation: str, status: str, username: str, details: Optional[str] = None
    ) -> None:
        """Dispatch authentication event to registered audit callbacks."""
        for callback in self._audit_callbacks:
            try:
                callback(operation, status, username, details)
            except Exception:
                pass  # Never let audit failures break auth flow

    def _load(self) -> Dict[str, Any]:
        return json.loads(self.path.read_text(encoding="utf-8"))

    def _load_safe(self) -> Dict[str, Any]:
        try:
            return self._load()
        except Exception:
            return {}

    def _save(self, data: Dict[str, Any]) -> None:
        tmp = self.path.with_suffix(self.path.suffix + ".tmp")
        tmp.write_text(json.dumps(data, indent=2, sort_keys=True), encoding="utf-8")
        os.replace(tmp, self.path)

    @staticmethod
    def validate_username(username: str) -> Tuple[bool, str]:
        u = (username or "").strip()
        if not (3 <= len(u) <= 32):
            return False, "Username must be 3–32 characters."
        if not re.fullmatch(r"[A-Za-z0-9_.-]+", u):
            return False, "Username may contain only letters, digits, underscore, dot, hyphen."
        return True, "OK"

    @staticmethod
    def validate_password_strength(password: str) -> Tuple[bool, str]:
        if len(password) < 8:
            return False, "Password must be at least 8 characters."
        if not re.search(r"[A-Z]", password):
            return False, "Password must include an uppercase letter."
        if not re.search(r"[a-z]", password):
            return False, "Password must include a lowercase letter."
        if not re.search(r"\d", password):
            return False, "Password must include a digit."
        if not re.search(r"[^A-Za-z0-9]", password):
            return False, "Password must include a special character."
        return True, "OK"

    @staticmethod
    def _pbkdf2(password: str, salt: bytes, iterations: int) -> bytes:
        return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, int(iterations))

    @staticmethod
    def _b64e(b: bytes) -> str:
        return base64.b64encode(b).decode("ascii")

    @staticmethod
    def _b64d(s: str) -> bytes:
        return base64.b64decode(s.encode("ascii"))

    def list_users(self) -> list[str]:
        return sorted(self._load_safe().keys())

    def get_role(self, username: str) -> Optional[str]:
        u = self._load_safe().get(username)
        if not isinstance(u, dict):
            return None
        role = str(u.get("role", "")).strip().lower()
        return role or None

    def requires_password_change(self, username: str) -> bool:
        u = self._load_safe().get(username)
        if not isinstance(u, dict):
            return False
        return bool(u.get("must_change_password", False))

    def is_locked(self, username: str) -> Tuple[bool, int]:
        """Check if account is locked. Returns (is_locked, seconds_remaining).
        -1 seconds means permanently locked (requires admin unlock)."""
        u = self._load_safe().get(username)
        if not isinstance(u, dict):
            return False, 0
        locked_until = int(float(u.get("locked_until", 0) or 0))
        now = int(time.time())
        # -1 means permanently locked
        if locked_until == -1:
            return True, -1
        if locked_until > now:
            return True, locked_until - now
        return False, 0

    def create_user(
        self,
        *,
        username: str,
        password: str,
        role: str,
        must_change_password: bool = True,
    ) -> None:
        ok_u, msg_u = self.validate_username(username)
        if not ok_u:
            raise ValueError(msg_u)
        role = (role or "").strip().lower()
        if role not in {ROLE_ADMIN, ROLE_DOCTOR, ROLE_PHARMACIST}:
            raise ValueError("Invalid role (admin/doctor/pharmacist).")
        ok_p, msg_p = self.validate_password_strength(password)
        if not ok_p:
            raise ValueError(msg_p)

        data = self._load_safe()
        if username in data:
            raise ValueError("User already exists.")
        self.set_password(
            username=username,
            password=password,
            role=role,
            must_change_password=must_change_password,
            reset_lock=True,
        )

    def delete_user(self, username: str) -> None:
        """Delete a user from the store. Cannot delete admin."""
        if username.lower() == ROLE_ADMIN:
            raise ValueError("Cannot delete the admin user.")
        data = self._load_safe()
        if username not in data:
            raise ValueError("User not found.")
        del data[username]
        self._save(data)

    def rename_user(self, old_username: str, new_username: str) -> None:
        """Rename a user key in the store, preserving all record data."""
        ok_u, msg_u = self.validate_username(new_username)
        if not ok_u:
            raise ValueError(msg_u)
        data = self._load_safe()
        if old_username not in data:
            raise ValueError("User not found.")
        if new_username in data:
            raise ValueError("Username already taken.")
        data[new_username] = data.pop(old_username)
        self._save(data)

    # ── Email & OTP recovery ──────────────────────────────────────

    def set_email(self, username: str, email: str) -> None:
        """Register or update the recovery email for a user."""
        data = self._load_safe()
        if username not in data:
            raise ValueError("User not found.")
        data[username]["email"] = email.strip().lower()
        self._save(data)

    def get_email(self, username: str) -> Optional[str]:
        rec = self._load_safe().get(username)
        if not isinstance(rec, dict):
            return None
        return rec.get("email") or None

    def set_otp(self, username: str, code: str) -> None:
        """Store a hashed OTP with a 3-minute expiry."""
        data = self._load_safe()
        if username not in data:
            raise ValueError("User not found.")
        data[username]["otp_code"] = code
        data[username]["otp_expires"] = int(time.time()) + OTP_EXPIRY_SECONDS
        self._save(data)

    def verify_otp(self, username: str, code: str) -> Tuple[bool, str]:
        """Verify OTP; clears it on success."""
        data = self._load_safe()
        rec = data.get(username)
        if not isinstance(rec, dict):
            return False, "User not found."
        stored = rec.get("otp_code", "")
        expires = int(rec.get("otp_expires", 0) or 0)
        if not stored:
            return False, "No OTP has been issued."
        if int(time.time()) > expires:
            return False, "OTP has expired. Please request a new one."
        if not hmac.compare_digest(code.strip(), stored.strip()):
            return False, "Invalid OTP."
        # Clear after successful use
        data[username]["otp_code"] = ""
        data[username]["otp_expires"] = 0
        self._save(data)
        return True, "OK"

    def set_password(
        self,
        *,
        username: str,
        password: str,
        role: Optional[str] = None,
        must_change_password: bool = False,
        reset_lock: bool = True,
    ) -> None:
        ok_u, msg_u = self.validate_username(username)
        if not ok_u:
            raise ValueError(msg_u)
        ok_p, msg_p = self.validate_password_strength(password)
        if not ok_p:
            raise ValueError(msg_p)

        data = self._load_safe()
        existing = data.get(username, {}) if isinstance(data.get(username), dict) else {}
        eff_role = (role or existing.get("role") or ROLE_DOCTOR).strip().lower()
        if eff_role not in {ROLE_ADMIN, ROLE_DOCTOR, ROLE_PHARMACIST}:
            raise ValueError("Invalid role.")

        # Always re-hash with the current default iterations so every password
        # change automatically upgrades to the latest work-factor setting.
        iterations = self.default_iterations
        salt = os.urandom(SALT_BYTES)
        dk = self._pbkdf2(password, salt, iterations)

        rec: Dict[str, Any] = {
            "algorithm": "pbkdf2-hmac-sha256",
            "role": eff_role,
            "salt": self._b64e(salt),
            "hash": self._b64e(dk),
            "iterations": iterations,
            "must_change_password": bool(must_change_password),
            "fail_count": 0,
            "locked_until": 0,
            "lockout_count": int(existing.get("lockout_count", 0) or 0),
        }
        if not reset_lock:
            rec["fail_count"] = int(existing.get("fail_count", 0) or 0)
            rec["locked_until"] = int(float(existing.get("locked_until", 0) or 0))

        # Preserve existing fields like email and requires_new_cert
        if existing.get("email"):
            rec["email"] = existing["email"]
        if existing.get("requires_new_cert"):
            rec["requires_new_cert"] = existing["requires_new_cert"]

        data[username] = rec
        self._save(data)

    def set_must_change_password(self, *, username: str, must_change: bool) -> None:
        data = self._load_safe()
        if username not in data or not isinstance(data[username], dict):
            raise ValueError("User not found.")
        data[username]["must_change_password"] = bool(must_change)
        self._save(data)

    def set_requires_new_cert(self, username: str, requires: bool = True) -> None:
        """Flag user account for certificate re-issuance (e.g., after OTP password reset)."""
        data = self._load_safe()
        if username not in data or not isinstance(data[username], dict):
            raise ValueError("User not found.")
        data[username]["requires_new_cert"] = bool(requires)
        self._save(data)

    def requires_new_cert(self, username: str) -> bool:
        """Check if user needs a new certificate issued (vault lost due to OTP reset)."""
        rec = self._load_safe().get(username)
        if not isinstance(rec, dict):
            return False
        return bool(rec.get("requires_new_cert", False))

    def update_credentials(
        self,
        *,
        username: str,
        old_password: str,
        new_password: str,
        role: Optional[str] = None,
    ) -> Tuple[bool, str]:
        """
        Update user password WITH verification of old password.
        Used for normal password changes (not OTP reset).
        Returns (success, message).
        """
        # Verify old password first
        ok, role_or_msg = self.verify(username, old_password)
        if not ok:
            return False, "Current password is incorrect."

        # Validate new password
        ok_p, msg_p = self.validate_password_strength(new_password)
        if not ok_p:
            return False, msg_p

        # Set new password
        eff_role = role if role else role_or_msg
        self.set_password(
            username=username,
            password=new_password,
            role=eff_role,
            must_change_password=False,
            reset_lock=True,
        )
        return True, "Password updated successfully."

    def unlock_user(self, *, username: str) -> None:
        """Admin unlock: resets fail_count, lockout_count, and locked_until."""
        data = self._load_safe()
        if username not in data or not isinstance(data[username], dict):
            raise ValueError("User not found.")
        data[username]["fail_count"] = 0
        data[username]["lockout_count"] = 0
        data[username]["locked_until"] = 0
        self._save(data)

    def verify(self, username: str, password: str) -> Tuple[bool, str]:
        data = self._load_safe()
        rec = data.get(username)
        if not isinstance(rec, dict):
            self._log_auth_event("LOGIN_ATTEMPT", "FAIL", username, "User not found")
            return False, "Invalid username or password."

        locked_until = int(float(rec.get("locked_until", 0) or 0))
        now = int(time.time())
        
        # Check for permanent lockout (-1)
        if locked_until == -1:
            self._log_auth_event("LOGIN_ATTEMPT", "FAIL", username, "Account permanently locked - requires admin unlock")
            return False, "Account permanently locked. Contact an administrator."
        
        if locked_until > now:
            self._log_auth_event("LOGIN_ATTEMPT", "FAIL", username, f"Account locked for {locked_until - now}s")
            return False, f"Account locked. Try again in {locked_until - now}s."

        try:
            salt = self._b64d(str(rec["salt"]))
            expected = self._b64d(str(rec["hash"]))
            iters = int(rec.get("iterations", self.default_iterations))
        except Exception:
            self._log_auth_event("LOGIN_ATTEMPT", "FAIL", username, "Corrupt user record")
            return False, "Corrupt user record."

        computed = self._pbkdf2(password, salt, iters)
        if hmac.compare_digest(computed, expected):
            # Successful login: reset fail_count and lockout_count
            rec["fail_count"] = 0
            rec["lockout_count"] = 0
            rec["locked_until"] = 0
            data[username] = rec
            self._save(data)
            role = str(rec.get("role", "")).strip().lower()
            self._log_auth_event("LOGIN_SUCCESS", "SUCCESS", username, f"Role: {role}")
            return True, role

        # Failed attempt - implement progressive lockout
        fail_count = int(rec.get("fail_count", 0) or 0) + 1
        lockout_count = int(rec.get("lockout_count", 0) or 0)
        rec["fail_count"] = fail_count
        
        # Progressive lockout thresholds
        # Tier 1: 5 fails = 5 minutes (300s)
        # Tier 2: 10 fails = 15 minutes (900s)
        # Tier 3: 15 fails = permanent lock (requires admin)
        if fail_count >= 15:
            rec["locked_until"] = -1  # Permanent lockout
            rec["lockout_count"] = lockout_count + 1
            data[username] = rec
            self._save(data)
            self._log_auth_event("ACCOUNT_LOCKED", "FAIL", username, "PERMANENT LOCKOUT after 15 failed attempts - requires admin unlock")
            return False, "Account permanently locked after 15 failed attempts. Contact an administrator."
        
        if fail_count >= 10:
            lockout_seconds = 900  # 15 minutes
            rec["locked_until"] = now + lockout_seconds
            rec["lockout_count"] = lockout_count + 1
            data[username] = rec
            self._save(data)
            self._log_auth_event("ACCOUNT_LOCKED", "FAIL", username, f"Tier 2 lockout: {lockout_seconds}s (15 min) after {fail_count} failed attempts")
            return False, f"Too many failed attempts. Locked for 15 minutes. ({fail_count}/15 before permanent lock)"
        
        if fail_count >= 5:
            lockout_seconds = 300  # 5 minutes
            rec["locked_until"] = now + lockout_seconds
            rec["lockout_count"] = lockout_count + 1
            data[username] = rec
            self._save(data)
            self._log_auth_event("ACCOUNT_LOCKED", "FAIL", username, f"Tier 1 lockout: {lockout_seconds}s (5 min) after {fail_count} failed attempts")
            return False, f"Too many failed attempts. Locked for 5 minutes. ({fail_count}/15 before permanent lock)"

        data[username] = rec
        self._save(data)
        self._log_auth_event("LOGIN_ATTEMPT", "FAIL", username, f"Wrong password (attempt {fail_count}/5 before lockout)")
        return False, "Invalid username or password."


def start_session(username: str, role: str) -> AuthSession:
    return AuthSession(username=username, role=role, issued_at_epoch=int(time.time()))
