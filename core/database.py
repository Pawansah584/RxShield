#!/usr/bin/env python3
"""
RxShield - Database Module

Manages SQLite persistence for audit logs, nonce registry, certificate revocation,
prescription metadata, and OTP rate limiting. Includes encrypted audit log storage
with hash chain for tamper detection.

Author: Pawan Kumar Sah (https://github.com/Pawansah584)
License: MIT
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Generator, List, Optional

# Cryptography imports for secure audit logging
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding as asy_padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .exceptions import DatabaseError
from .models import PrescriptionMetadata

DEFAULT_DB_PATH = Path("data/storage.db")
ROOT_CERT_PATH = Path("certs/root_ca.crt")


def utc_iso_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _b64e(b: bytes) -> str:
    return base64.b64encode(b).decode("utf-8")


class DatabaseManager:
    """
    Unified SQLite persistence for RxShield.
    Includes Hybrid Encrypted & Tamper-Evident Audit Logging,
    along with Ephemeral Session Callbacks for the UI.
    """

    def __init__(self, db_path: Path | str = DEFAULT_DB_PATH) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()
        # NEW: List to hold UI callback functions for ephemeral logging
        self._audit_callbacks: List[Callable[[Dict[str, Any]], None]] = []

    def register_audit_callback(self, callback: Callable[[Dict[str, Any]], None]) -> None:
        """
        Registers a function to receive a plaintext copy of audit logs in real-time.
        Used strictly for ephemeral session UI display; not persisted in plaintext.
        """
        if callback not in self._audit_callbacks:
            self._audit_callbacks.append(callback)

    @contextmanager
    def connect(self) -> Generator[sqlite3.Connection, None, None]:
        con: sqlite3.Connection
        try:
            con = sqlite3.connect(self.db_path.as_posix())
            con.row_factory = sqlite3.Row
            con.execute("PRAGMA foreign_keys = ON;")
            con.execute("PRAGMA journal_mode = WAL;")
            con.execute("PRAGMA synchronous = NORMAL;")
            yield con
            con.commit()
        except sqlite3.Error as exc:
            raise DatabaseError(str(exc)) from exc
        finally:
            try:
                con.close()
            except Exception:
                pass

    def _init_db(self) -> None:
        with self.connect() as con:
            # Audit logs schema uses an encrypted payload and a hash chain.
            con.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    operation TEXT NOT NULL,
                    status TEXT NOT NULL,
                    encrypted_payload TEXT NOT NULL,
                    wrapped_aes_key TEXT NOT NULL,
                    aes_iv TEXT NOT NULL,
                    previous_hash TEXT NOT NULL,
                    current_hash TEXT NOT NULL
                );
                """
            )
            con.execute("CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_logs(timestamp);")
            con.execute("CREATE INDEX IF NOT EXISTS idx_audit_op ON audit_logs(operation);")

            # Prescriptions metadata
            con.execute(
                """
                CREATE TABLE IF NOT EXISTS prescriptions (
                    prescription_uuid TEXT PRIMARY KEY,
                    doctor_id INTEGER,
                    issued_at TEXT NOT NULL,
                    nonce TEXT NOT NULL,
                    status TEXT NOT NULL,
                    file_path TEXT NOT NULL,
                    sha256_hash TEXT NOT NULL,
                    last_verification_reason TEXT
                );
                """
            )
            con.execute("CREATE INDEX IF NOT EXISTS idx_presc_nonce ON prescriptions(nonce);")

            # Replay defense
            con.execute(
                """
                CREATE TABLE IF NOT EXISTS used_nonces (
                    nonce TEXT PRIMARY KEY,
                    rx_uuid TEXT NOT NULL,
                    first_seen_at TEXT NOT NULL
                );
                """
            )

            # Revocation list
            con.execute(
                """
                CREATE TABLE IF NOT EXISTS revoked_certs (
                    cert_serial TEXT PRIMARY KEY,
                    revoked_at TEXT NOT NULL,
                    reason TEXT
                );
                """
            )

            # OTP Redemptions
            con.execute(
                """
                CREATE TABLE IF NOT EXISTS otp_redemptions (
                    prescription_uuid TEXT PRIMARY KEY,
                    redeemed_at TEXT NOT NULL,
                    actor_role TEXT NOT NULL,
                    result TEXT NOT NULL,
                    details TEXT
                );
                """
            )

            # OTP Failed Attempts (Rate Limiting)
            con.execute(
                """
                CREATE TABLE IF NOT EXISTS otp_failed_attempts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    prescription_uuid TEXT NOT NULL,
                    attempted_at TEXT NOT NULL,
                    ip_address TEXT,
                    actor_role TEXT
                );
                """
            )
            con.execute("CREATE INDEX IF NOT EXISTS idx_otp_attempts_uuid ON otp_failed_attempts(prescription_uuid);")
            con.execute("CREATE INDEX IF NOT EXISTS idx_otp_attempts_time ON otp_failed_attempts(attempted_at);")

    # ---------------- audit ----------------

    def log_audit(
        self,
        *,
        actor_role: str,
        operation: str,
        status: str,
        details: Optional[str] = None,
        prescription_uuid: Optional[str] = None,
        cert_serial: Optional[str] = None,
    ) -> None:
        """
        Transparently intercepts the plaintext audit log, broadcasts it to active UI sessions,
        encrypts the sensitive components, and links it in a hash chain.
        """
        timestamp = utc_iso_now()

        # 1. NEW: Ephemeral Session Broadcast
        # Send a plaintext copy of the log to any active, registered UI tabs BEFORE encryption.
        plaintext_log = {
            "timestamp": timestamp,
            "actor_role": actor_role,
            "operation": operation,
            "status": status,
            "details": details,
            "prescription_uuid": prescription_uuid,
            "cert_serial": cert_serial,
        }
        
        for callback in self._audit_callbacks:
            try:
                callback(plaintext_log)
            except Exception:
                pass  # UI failures must never interrupt the secure logging process

        # 2. Prepare the sensitive data payload for SQLite
        sensitive_payload = json.dumps({
            "actor_role": actor_role,
            "prescription_uuid": prescription_uuid,
            "cert_serial": cert_serial,
            "details": details
        }).encode("utf-8")

        # 3. Encrypt the payload (Hybrid Encryption)
        if ROOT_CERT_PATH.exists():
            cert_pem = ROOT_CERT_PATH.read_bytes()
            cert = x509.load_pem_x509_certificate(cert_pem)
            public_key = cert.public_key()

            # Generate AES-256-GCM Session Key & IV
            aes_key = os.urandom(32)
            iv = os.urandom(12)
            aesgcm = AESGCM(aes_key)
            
            ciphertext = aesgcm.encrypt(iv, sensitive_payload, None)
            
            # Wrap the AES key with RSA-OAEP
            wrapped_key = public_key.encrypt(
                aes_key,
                asy_padding.OAEP(
                    mgf=asy_padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None
                )
            )

            enc_payload_b64 = _b64e(ciphertext)
            wrapped_key_b64 = _b64e(wrapped_key)
            aes_iv_b64 = _b64e(iv)
        else:
            enc_payload_b64 = "UNENCRYPTED:" + _b64e(sensitive_payload)
            wrapped_key_b64 = "NONE"
            aes_iv_b64 = "NONE"

        with self.connect() as con:
            # 4. Fetch previous hash to maintain the tamper-evident chain
            row = con.execute("SELECT current_hash FROM audit_logs ORDER BY id DESC LIMIT 1").fetchone()
            previous_hash = row["current_hash"] if row else ("0" * 64)

            # 5. Calculate current hash (Integrity lock)
            h = hashlib.sha256()
            h.update(timestamp.encode("utf-8"))
            h.update(operation.encode("utf-8"))
            h.update(status.encode("utf-8"))
            h.update(enc_payload_b64.encode("utf-8"))
            h.update(previous_hash.encode("utf-8"))
            current_hash = h.hexdigest()

            # 6. Insert secure record
            con.execute(
                """
                INSERT INTO audit_logs (
                    timestamp, operation, status, 
                    encrypted_payload, wrapped_aes_key, aes_iv, 
                    previous_hash, current_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    timestamp,
                    operation,
                    status,
                    enc_payload_b64,
                    wrapped_key_b64,
                    aes_iv_b64,
                    previous_hash,
                    current_hash,
                ),
            )

    # ---------------- helpers ----------------

    @staticmethod
    def sha256_file(path: Path) -> str:
        h = hashlib.sha256()
        with Path(path).open("rb") as f:
            for chunk in iter(lambda: f.read(8192), b""):
                h.update(chunk)
        return h.hexdigest()

    # ---------------- revocation ----------------

    def revoke_cert(self, *, cert_serial: str, reason: Optional[str] = None) -> None:
        if not cert_serial or not cert_serial.strip():
            raise DatabaseError("cert_serial is required.")
        serial = cert_serial.strip().lower()
        with self.connect() as con:
            con.execute(
                """
                INSERT INTO revoked_certs (cert_serial, revoked_at, reason)
                VALUES (?, ?, ?)
                ON CONFLICT(cert_serial) DO UPDATE SET
                    revoked_at=excluded.revoked_at,
                    reason=excluded.reason;
                """,
                (serial, utc_iso_now(), reason),
            )

    def is_cert_revoked(self, cert_serial: str) -> bool:
        if not cert_serial:
            return False
        serial = cert_serial.strip().lower()
        with self.connect() as con:
            row = con.execute(
                "SELECT 1 FROM revoked_certs WHERE cert_serial = ? LIMIT 1;",
                (serial,),
            ).fetchone()
            return row is not None

    # ---------------- prescriptions metadata ----------------

    def upsert_prescription_metadata(self, meta: PrescriptionMetadata) -> None:
        with self.connect() as con:
            con.execute(
                """
                INSERT INTO prescriptions (
                    prescription_uuid, doctor_id, issued_at, nonce,
                    status, file_path, sha256_hash, last_verification_reason
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(prescription_uuid) DO UPDATE SET
                    doctor_id=excluded.doctor_id,
                    issued_at=excluded.issued_at,
                    nonce=excluded.nonce,
                    status=excluded.status,
                    file_path=excluded.file_path,
                    sha256_hash=excluded.sha256_hash,
                    last_verification_reason=excluded.last_verification_reason;
                """,
                (
                    meta.prescription_uuid,
                    meta.doctor_id,
                    meta.issued_at,
                    meta.nonce,
                    meta.status,
                    meta.file_path,
                    meta.sha256_hash,
                    meta.last_verification_reason,
                ),
            )

    def get_prescription_metadata(self, prescription_uuid: str) -> Optional[PrescriptionMetadata]:
        if not prescription_uuid:
            return None
        with self.connect() as con:
            row = con.execute(
                "SELECT * FROM prescriptions WHERE prescription_uuid = ? LIMIT 1;",
                (prescription_uuid,),
            ).fetchone()
            if row is None:
                return None
            return PrescriptionMetadata(
                prescription_uuid=row["prescription_uuid"],
                doctor_id=row["doctor_id"],
                issued_at=row["issued_at"],
                nonce=row["nonce"],
                file_path=row["file_path"],
                sha256_hash=row["sha256_hash"],
                status=row["status"],
                last_verification_reason=row["last_verification_reason"],
            )

    # ---------------- replay defense ----------------

    def is_nonce_used(self, nonce: str) -> bool:
        if not nonce:
            return False
        with self.connect() as con:
            row = con.execute(
                "SELECT 1 FROM used_nonces WHERE nonce = ? LIMIT 1;",
                (nonce,),
            ).fetchone()
            return row is not None

    def register_nonce(self, nonce: str, prescription_uuid: str) -> None:
        if not nonce:
            raise DatabaseError("nonce is required.")
        if not prescription_uuid:
            raise DatabaseError("prescription_uuid is required.")
        with self.connect() as con:
            try:
                con.execute(
                    """
                    INSERT INTO used_nonces (nonce, rx_uuid, first_seen_at)
                    VALUES (?, ?, ?);
                    """,
                    (nonce, prescription_uuid, utc_iso_now()),
                )
            except sqlite3.IntegrityError as exc:
                raise DatabaseError("Nonce already registered (replay).") from exc

    # ---------------- redemption (extension) ----------------

    def is_already_redeemed(self, prescription_uuid: str) -> bool:
        if not prescription_uuid:
            return False
        with self.connect() as con:
            row = con.execute(
                """
                SELECT result FROM otp_redemptions
                WHERE prescription_uuid = ?
                LIMIT 1;
                """,
                (prescription_uuid,),
            ).fetchone()
            if row is None:
                return False
            return str(row["result"]).upper() == "SUCCESS"

    def log_failed_otp_attempt(self, prescription_uuid: str, actor_role: str = "Unknown", ip_address: str = None) -> None:
        """Log a failed OTP verification attempt for rate limiting."""
        if not prescription_uuid:
            return
        with self.connect() as con:
            con.execute(
                """
                INSERT INTO otp_failed_attempts (prescription_uuid, attempted_at, ip_address, actor_role)
                VALUES (?, ?, ?, ?);
                """,
                (prescription_uuid, utc_iso_now(), ip_address, actor_role),
            )

    def count_failed_otp_attempts(self, prescription_uuid: str, minutes: int = 60) -> int:
        """Count failed OTP attempts within the last N minutes."""
        if not prescription_uuid:
            return 0
        with self.connect() as con:
            from datetime import timedelta
            threshold = (datetime.now(timezone.utc) - timedelta(minutes=minutes)).isoformat()
            row = con.execute(
                """
                SELECT COUNT(*) as count FROM otp_failed_attempts
                WHERE prescription_uuid = ? AND attempted_at >= ?;
                """,
                (prescription_uuid, threshold),
            ).fetchone()
            return int(row["count"]) if row else 0

    def clear_failed_otp_attempts(self, prescription_uuid: str) -> None:
        """Clear failed OTP attempts after successful verification."""
        if not prescription_uuid:
            return
        with self.connect() as con:
            con.execute(
                "DELETE FROM otp_failed_attempts WHERE prescription_uuid = ?;",
                (prescription_uuid,),
            )

    def mark_otp_redeemed(
        self,
        *,
        prescription_uuid: str,
        actor_role: str,
        result: str = "SUCCESS",
        details: Optional[str] = None,
    ) -> None:
        if not prescription_uuid:
            raise DatabaseError("prescription_uuid is required.")
        actor = actor_role or "System"
        res = result or "SUCCESS"

        with self.connect() as con:
            existing = con.execute(
                "SELECT result FROM otp_redemptions WHERE prescription_uuid = ?;",
                (prescription_uuid,),
            ).fetchone()

            if existing is not None and str(existing["result"]).upper() == "SUCCESS":
                return

            con.execute(
                """
                INSERT INTO otp_redemptions (
                    prescription_uuid, redeemed_at, actor_role, result, details
                ) VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(prescription_uuid) DO UPDATE SET
                    redeemed_at=excluded.redeemed_at,
                    actor_role=excluded.actor_role,
                    result=excluded.result,
                    details=excluded.details;
                """,
                (prescription_uuid, utc_iso_now(), actor, res, details),
            )