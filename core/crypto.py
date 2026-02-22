#!/usr/bin/env python3
"""
RxShield - Cryptographic Operations Module

Handles hybrid encryption (AES-256-GCM + RSA-OAEP), digital signatures (RSA-PSS),
OTP verification (PBKDF2), and prescription package (.rxp) creation/validation.

Author: Pawan Kumar Sah (https://github.com/Pawansah584)
License: MIT
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import uuid
import hmac
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding as asy_padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from .database import DatabaseManager
from .exceptions import (
    CryptoError,
    NonceReplayError,
    OTPVerificationError,
    SignatureVerificationError,
    TimestampSkewError,
)
from .models import OTPBinding, PrescriptionPackage, dict_to_package, package_to_dict

# Backward-friendly alias for UI code
RxPackage = PrescriptionPackage


def _b64e(b: bytes) -> str:
    return base64.b64encode(b).decode("utf-8")


def _b64d(s: str) -> bytes:
    return base64.b64decode(s.encode("utf-8"))


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, separators=(",", ":"), sort_keys=True, ensure_ascii=False).encode("utf-8")


def _parse_iso8601(ts: str) -> datetime:
    try:
        dt = datetime.fromisoformat(ts)
        if dt.tzinfo is None:
            raise ValueError("timestamp missing timezone")
        return dt.astimezone(timezone.utc)
    except Exception as exc:
        raise CryptoError(f"Invalid issued_at timestamp: {exc}") from exc


def _derive_otp_verifier(*, otp: str, salt: bytes, iterations: int) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=int(iterations),
    )
    return kdf.derive(otp.encode("utf-8"))


def _signature_payload(pkg: PrescriptionPackage) -> bytes:
    """
    REQUIRED (ST6051CEM): signature MUST cover:
      nonce + issued_at + wrapped_aes_key + iv + ciphertext + prescription_uuid

    HARDENING (Option B OTP binding): also include OTP binding fields so an attacker
    cannot re-bind a new OTP (swap otp_binding) without breaking the signature.
    """
    otp_part = {
        "otp_salt_b64": pkg.otp_binding.otp_salt_b64,
        "otp_iterations": int(pkg.otp_binding.otp_iterations),
        "otp_hash_b64": pkg.otp_binding.otp_hash_b64,
    }

    to_sign = {
        "prescription_uuid": pkg.prescription_uuid,
        "issued_at": pkg.issued_at,
        "nonce": pkg.nonce,
        "wrapped_aes_key_b64": pkg.wrapped_aes_key_b64,
        "aes_gcm_iv_b64": pkg.aes_gcm_iv_b64,
        "ciphertext_b64": pkg.ciphertext_b64,
        "otp_binding": otp_part,  # PATCH: include OTP binding in signed payload
    }
    return _canonical_json(to_sign)


class CryptoService:
    """Hybrid crypto + signatures for RxShield (.rxp Option B)."""

    def __init__(self, db: Optional[DatabaseManager] = None) -> None:
        self.db = db or DatabaseManager()

    # ---------------- package IO ----------------

    def save_package_to_file(self, pkg: PrescriptionPackage, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(path.suffix + ".tmp")
        tmp.write_text(json.dumps(package_to_dict(pkg), indent=2, sort_keys=True), encoding="utf-8")
        os.replace(tmp, path)

    def load_package_from_file(self, path: Path, *, actor_role: str = "System") -> PrescriptionPackage:
        try:
            obj = json.loads(Path(path).read_text(encoding="utf-8"))
            pkg = dict_to_package(obj)
            self.db.log_audit(
                actor_role=actor_role,
                operation="LOAD",
                status="SUCCESS",
                prescription_uuid=pkg.prescription_uuid,
                details=f"Loaded package from {Path(path).as_posix()}",
            )
            return pkg
        except Exception as exc:
            self.db.log_audit(actor_role=actor_role, operation="LOAD", status="FAIL", details=str(exc))
            raise CryptoError(str(exc)) from exc

    # ---------------- utilities ----------------

    @staticmethod
    def extract_doctor_cert_pem(pkg: PrescriptionPackage) -> bytes:
        return _b64d(pkg.doctor_cert_b64)

    # ---------------- encrypted audit log operations ----------------

    def decrypt_audit_log(
        self,
        *,
        encrypted_payload_b64: str,
        wrapped_aes_key_b64: str,
        aes_iv_b64: str,
        admin_private_key: rsa.RSAPrivateKey
    ) -> Dict[str, Any]:
        """
        Decrypts a single encrypted audit log entry utilizing the Admin's RSA private key.
        """
        # Handle the unencrypted fallback generated during initial Root CA creation failure
        if encrypted_payload_b64.startswith("UNENCRYPTED:"):
            raw_b64 = encrypted_payload_b64.split(":", 1)[1]
            return json.loads(_b64d(raw_b64).decode("utf-8"))

        try:
            wrapped_key = _b64d(wrapped_aes_key_b64)
            iv = _b64d(aes_iv_b64)
            ciphertext = _b64d(encrypted_payload_b64)

            # Unwrap the AES Session Key
            aes_key = admin_private_key.decrypt(
                wrapped_key,
                asy_padding.OAEP(
                    mgf=asy_padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None,
                ),
            )

            # Decrypt the Payload
            aesgcm = AESGCM(aes_key)
            plaintext = aesgcm.decrypt(iv, ciphertext, None)
            
            return json.loads(plaintext.decode("utf-8"))
            
        except Exception as exc:
            raise CryptoError(f"Failed to decrypt audit log payload: {exc}") from exc

    def verify_audit_chain(self) -> None:
        """
        Iterates through the entire audit log database to verify the SHA-256 hash chain.
        Raises CryptoError immediately if any tampering or log deletion is detected.
        """
        with self.db.connect() as con:
            rows = con.execute("SELECT * FROM audit_logs ORDER BY id ASC").fetchall()

        expected_previous = "0" * 64

        for row in rows:
            row_id = row["id"]
            timestamp = row["timestamp"]
            operation = row["operation"]
            status = row["status"]
            enc_payload = row["encrypted_payload"]
            prev_hash = row["previous_hash"]
            curr_hash = row["current_hash"]

            # 1. Verify chain link to the previous row
            if prev_hash != expected_previous:
                raise CryptoError(
                    f"Audit chain broken at row ID {row_id}. "
                    f"Expected prev_hash {expected_previous}, got {prev_hash}."
                )

            # 2. Recompute current row hash to detect internal value tampering
            h = hashlib.sha256()
            h.update(timestamp.encode("utf-8"))
            h.update(operation.encode("utf-8"))
            h.update(status.encode("utf-8"))
            h.update(enc_payload.encode("utf-8"))
            h.update(prev_hash.encode("utf-8"))
            recomputed_hash = h.hexdigest()

            if recomputed_hash != curr_hash:
                raise CryptoError(
                    f"Audit record tampering detected at row ID {row_id}. "
                    "Data payload or status has been altered."
                )

            expected_previous = curr_hash

    # ---------------- core rx package operations ----------------

    def create_and_encrypt_package(
        self,
        *,
        doctor_private_key: rsa.RSAPrivateKey,
        doctor_cert_pem: bytes,
        pharmacist_public_key: rsa.RSAPublicKey,
        prescription_payload: Dict[str, Any],
        otp_plaintext: str,
        actor_role: str = "Doctor",
        out_dir: Path | str = "prescriptions",
        otp_iterations: int = 310_000,  # Balanced security and performance
    ) -> Tuple[PrescriptionPackage, Path]:
        try:
            if not isinstance(doctor_private_key, rsa.RSAPrivateKey):
                raise CryptoError("doctor_private_key must be RSA private key.")
            if not isinstance(pharmacist_public_key, rsa.RSAPublicKey):
                raise CryptoError("pharmacist_public_key must be RSA public key.")

            prescription_uuid = str(uuid.uuid4())
            issued_at = _utc_now().isoformat()
            nonce = str(uuid.uuid4())

            plaintext = _canonical_json(prescription_payload)

            # Hybrid encryption (AES-256-GCM)
            aes_key = os.urandom(32)
            iv = os.urandom(12)

            aad = _canonical_json(
                {"prescription_uuid": prescription_uuid, "issued_at": issued_at, "nonce": nonce}
            )

            aesgcm = AESGCM(aes_key)
            ciphertext = aesgcm.encrypt(iv, plaintext, aad)

            self.db.log_audit(
                actor_role=actor_role,
                operation="ENCRYPT",
                status="SUCCESS",
                prescription_uuid=prescription_uuid,
                details="AES-256-GCM encryption completed.",
            )

            # Wrap AES key (RSA-OAEP SHA-256)
            wrapped = pharmacist_public_key.encrypt(
                aes_key,
                asy_padding.OAEP(
                    mgf=asy_padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None,
                ),
            )

            # OTP binding (PBKDF2HMAC SHA-256)
            otp_salt = os.urandom(16)
            otp_verifier = _derive_otp_verifier(otp=otp_plaintext, salt=otp_salt, iterations=int(otp_iterations))

            pkg_wo_sig = PrescriptionPackage(
                version=1,
                prescription_uuid=prescription_uuid,
                issued_at=issued_at,
                nonce=nonce,
                doctor_cert_b64=_b64e(doctor_cert_pem),
                wrapped_aes_key_b64=_b64e(wrapped),
                aes_gcm_iv_b64=_b64e(iv),
                ciphertext_b64=_b64e(ciphertext),
                otp_binding=OTPBinding(
                    otp_salt_b64=_b64e(otp_salt),
                    otp_iterations=int(otp_iterations),
                    otp_hash_b64=_b64e(otp_verifier),
                ),
                signature_b64="",  # filled below
            )

            # Sign critical fields (RSA-PSS)
            sig_payload = _signature_payload(pkg_wo_sig)
            signature = doctor_private_key.sign(
                sig_payload,
                asy_padding.PSS(
                    mgf=asy_padding.MGF1(hashes.SHA256()),
                    salt_length=asy_padding.PSS.MAX_LENGTH,
                ),
                hashes.SHA256(),
            )

            pkg_dict = package_to_dict(pkg_wo_sig)
            pkg_dict["signature_b64"] = _b64e(signature)

            # Convert dict -> proper dataclasses (OTPBinding etc.)
            pkg = dict_to_package(pkg_dict)


            self.db.log_audit(
                actor_role=actor_role,
                operation="SIGN",
                status="SUCCESS",
                prescription_uuid=prescription_uuid,
                details="RSA-PSS signature created (includes OTP binding).",
            )

            out_dir_p = Path(out_dir)
            out_dir_p.mkdir(parents=True, exist_ok=True)
            out_path = out_dir_p / f"{prescription_uuid}.rxp"
            self.save_package_to_file(pkg, out_path)

            return pkg, out_path

        except Exception as exc:
            self.db.log_audit(actor_role=actor_role, operation="SIGN_ENCRYPT", status="FAIL", details=str(exc))
            raise CryptoError(str(exc)) from exc

    def verify_package(
        self,
        *,
        pkg: PrescriptionPackage,
        doctor_public_key: rsa.RSAPublicKey,
        provided_otp: Optional[str],
        actor_role: str = "Pharmacist",
        max_age_seconds: int = 86400,
        allowed_future_skew_seconds: int = 300,
        enforce_nonce_registry: bool = True,
        enforce_single_redemption: bool = False,
        consume_nonce: bool = True,
    ) -> None:
        rx_uuid = pkg.prescription_uuid
        try:
            if enforce_single_redemption and self.db.is_already_redeemed(rx_uuid):
                raise OTPVerificationError("Prescription already redeemed.")

            # OTP required
            if provided_otp is None or str(provided_otp).strip() == "":
                raise OTPVerificationError("OTP is required for verification.")
            otp = str(provided_otp).strip()

            # Rate limiting: Check for excessive failed attempts
            failed_attempts = self.db.count_failed_otp_attempts(rx_uuid, minutes=60)
            if failed_attempts >= 5:
                self.db.log_audit(
                    actor_role=actor_role,
                    operation="OTP_RATE_LIMIT",
                    status="BLOCKED",
                    details=f"Prescription {rx_uuid} locked after {failed_attempts} failed attempts",
                    prescription_uuid=rx_uuid,
                )
                raise OTPVerificationError("Prescription locked due to excessive failed OTP attempts. Contact administrator.")

            # Verify OTP binding
            salt = _b64d(pkg.otp_binding.otp_salt_b64)
            iters = int(pkg.otp_binding.otp_iterations)
            expected = _b64d(pkg.otp_binding.otp_hash_b64)
            computed = _derive_otp_verifier(otp=otp, salt=salt, iterations=iters)
            if not hmac.compare_digest(computed, expected):
                # Log failed attempt
                self.db.log_failed_otp_attempt(rx_uuid, actor_role)
                raise OTPVerificationError("Invalid OTP.")

            # Timestamp window
            issued = _parse_iso8601(pkg.issued_at)
            now = _utc_now()
            age = (now - issued).total_seconds()
            if age < -int(allowed_future_skew_seconds):
                raise TimestampSkewError("issued_at is in the future (beyond allowed skew).")
            if age > int(max_age_seconds):
                raise TimestampSkewError("Prescription is too old (expired by policy).")

            # Replay defense
            if enforce_nonce_registry and self.db.is_nonce_used(pkg.nonce):
                raise NonceReplayError("Nonce already used (replay detected).")

            # Signature verification (now also binds OTP binding)
            sig = _b64d(pkg.signature_b64)
            sig_payload = _signature_payload(pkg)

            try:
                doctor_public_key.verify(
                    sig,
                    sig_payload,
                    asy_padding.PSS(
                        mgf=asy_padding.MGF1(hashes.SHA256()),
                        salt_length=asy_padding.PSS.MAX_LENGTH,
                    ),
                    hashes.SHA256(),
                )
            except InvalidSignature as exc:
                raise SignatureVerificationError("Signature verification failed.") from exc

            # Register (consume) nonce when enforcement is enabled
            if enforce_nonce_registry and consume_nonce:
                self.db.register_nonce(pkg.nonce, rx_uuid)

            # Clear failed OTP attempts after successful verification
            self.db.clear_failed_otp_attempts(rx_uuid)

            self.db.log_audit(
                actor_role=actor_role,
                operation="VERIFY",
                status="SUCCESS",
                prescription_uuid=rx_uuid,
                details="Verified OTP, timestamp, nonce, and signature (OTP binding signed).",
            )

        except Exception as exc:
            self.db.log_audit(
                actor_role=actor_role,
                operation="VERIFY",
                status="FAIL",
                prescription_uuid=rx_uuid,
                details=str(exc),
            )
            raise

    def decrypt_package_payload(
        self,
        *,
        pkg: PrescriptionPackage,
        pharmacist_private_key: rsa.RSAPrivateKey,
        actor_role: str = "Pharmacist",
    ) -> Dict[str, Any]:
        rx_uuid = pkg.prescription_uuid
        try:
            wrapped = _b64d(pkg.wrapped_aes_key_b64)
            iv = _b64d(pkg.aes_gcm_iv_b64)
            ciphertext = _b64d(pkg.ciphertext_b64)

            aes_key = pharmacist_private_key.decrypt(
                wrapped,
                asy_padding.OAEP(
                    mgf=asy_padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None,
                ),
            )

            aad = _canonical_json(
                {"prescription_uuid": pkg.prescription_uuid, "issued_at": pkg.issued_at, "nonce": pkg.nonce}
            )
            aesgcm = AESGCM(aes_key)
            plaintext = aesgcm.decrypt(iv, ciphertext, aad)

            payload = json.loads(plaintext.decode("utf-8"))

            self.db.log_audit(
                actor_role=actor_role,
                operation="DECRYPT",
                status="SUCCESS",
                prescription_uuid=rx_uuid,
                details="Decrypted payload successfully.",
            )
            return payload

        except Exception as exc:
            self.db.log_audit(
                actor_role=actor_role,
                operation="DECRYPT",
                status="FAIL",
                prescription_uuid=rx_uuid,
                details=str(exc),
            )
            raise CryptoError(str(exc)) from exc