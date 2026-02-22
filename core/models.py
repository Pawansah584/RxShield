#!/usr/bin/env python3
"""
RxShield - Data Models Module

Defines dataclasses for prescription packages, OTP bindings, and other
structured data used throughout the system.

Author: Pawan Kumar Sah (https://github.com/Pawansah584)
License: MIT
"""
from __future__ import annotations
from dataclasses import dataclass
from typing import Any, Dict, Optional
from pathlib import Path
from .exceptions import CryptoError

@dataclass(frozen=True)
class OTPBinding:
    otp_salt_b64: str
    otp_iterations: int
    otp_hash_b64: str

@dataclass(frozen=True)
class PrescriptionPackage:
    version: int
    prescription_uuid: str
    issued_at: str
    nonce: str
    doctor_cert_b64: str
    wrapped_aes_key_b64: str
    aes_gcm_iv_b64: str
    ciphertext_b64: str
    otp_binding: OTPBinding
    signature_b64: str

@dataclass(frozen=True)
class PatientExport:
    """Return type for doctor_export_for_patient.

    rxp_copy_path  – path to the exported file (.rxp copy or .pdf)
    export_format  – "rxp" | "pdf"
    """
    prescription_uuid: str
    rxp_copy_path: Path       # output file (rxp copy or generated pdf)
    export_dir: Path
    timestamp: str
    export_format: str = "rxp"

@dataclass(frozen=True)
class PrescriptionMetadata:
    """
    DB metadata only (privacy-by-design): no patient plaintext stored here.
    """
    prescription_uuid: str
    doctor_id: Optional[int]
    issued_at: str
    nonce: str
    file_path: str
    sha256_hash: str
    status: str
    last_verification_reason: Optional[str]


def package_to_dict(pkg: PrescriptionPackage) -> Dict[str, Any]:
    """Convert PrescriptionPackage to JSON-ready dict."""
    return {
        "version": pkg.version,
        "prescription_uuid": pkg.prescription_uuid,
        "issued_at": pkg.issued_at,
        "nonce": pkg.nonce,
        "doctor_cert_b64": pkg.doctor_cert_b64,
        "wrapped_aes_key_b64": pkg.wrapped_aes_key_b64,
        "aes_gcm_iv_b64": pkg.aes_gcm_iv_b64,
        "ciphertext_b64": pkg.ciphertext_b64,
        "otp_binding": {
            "otp_salt_b64": pkg.otp_binding.otp_salt_b64,
            "otp_iterations": int(pkg.otp_binding.otp_iterations),
            "otp_hash_b64": pkg.otp_binding.otp_hash_b64,
        },
        "signature_b64": pkg.signature_b64,
    }


def dict_to_package(obj: Dict[str, Any]) -> PrescriptionPackage:
    """Parse dict -> PrescriptionPackage (strict, raises CryptoError on schema issues)."""
    try:
        version = int(obj.get("version", 0))
        if version != 1:
            raise CryptoError(f"Unsupported package version: {version}")

        otp = obj.get("otp_binding")
        if not isinstance(otp, dict):
            raise CryptoError("Missing or invalid otp_binding in package.")

        for k in ("otp_salt_b64", "otp_iterations", "otp_hash_b64"):
            if k not in otp:
                raise CryptoError(f"otp_binding missing required field: {k}")

        otp_binding = OTPBinding(
            otp_salt_b64=str(otp["otp_salt_b64"]),
            otp_iterations=int(otp["otp_iterations"]),
            otp_hash_b64=str(otp["otp_hash_b64"]),
        )

        required = (
            "prescription_uuid",
            "issued_at",
            "nonce",
            "doctor_cert_b64",
            "wrapped_aes_key_b64",
            "aes_gcm_iv_b64",
            "ciphertext_b64",
            "signature_b64",
        )
        for k in required:
            if k not in obj:
                raise CryptoError(f"Package missing required field: {k}")

        return PrescriptionPackage(
            version=version,
            prescription_uuid=str(obj["prescription_uuid"]),
            issued_at=str(obj["issued_at"]),
            nonce=str(obj["nonce"]),
            doctor_cert_b64=str(obj["doctor_cert_b64"]),
            wrapped_aes_key_b64=str(obj["wrapped_aes_key_b64"]),
            aes_gcm_iv_b64=str(obj["aes_gcm_iv_b64"]),
            ciphertext_b64=str(obj["ciphertext_b64"]),
            otp_binding=otp_binding,
            signature_b64=str(obj["signature_b64"]),
        )

    except CryptoError:
        raise
    except Exception as exc:
        raise CryptoError(f"Invalid .rxp format: {exc}") from exc
