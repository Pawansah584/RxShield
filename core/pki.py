#!/usr/bin/env python3
"""
RxShield - Public Key Infrastructure (PKI) Module

Handles Root CA initialization, X.509 certificate issuance for doctors/pharmacists,
certificate validation, chain verification, and certificate revocation.

Author: Pawan Kumar Sah (https://github.com/Pawansah584)
License: MIT
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional, Tuple, Union

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding as asy_padding, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from .database import DatabaseManager
from .exceptions import (
    CertificateValidationError,
    KeyUsageValidationError,
    PKIError,
    RevokedCertificateError,
)
from .vault import Vault

CERTS_DIR = Path("certs")
ROOT_CERT_PATH = CERTS_DIR / "root_ca.crt"

DOCTORS_CERT_DIR = CERTS_DIR / "doctors"
PHARMACISTS_CERT_DIR = CERTS_DIR / "pharmacists"

VAULT_DIR = Path("vault")
ROOT_KEY_ENC_PATH = VAULT_DIR / "root_ca.key.enc"
DOCTORS_KEY_DIR = VAULT_DIR / "doctors"
PHARMACISTS_KEY_DIR = VAULT_DIR / "pharmacists"


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def serial_to_str(serial: int) -> str:
    """Represent cert serial as hex string (stable for DB keys)."""
    return hex(serial).lower()


def ensure_dirs() -> None:
    CERTS_DIR.mkdir(parents=True, exist_ok=True)
    DOCTORS_CERT_DIR.mkdir(parents=True, exist_ok=True)
    PHARMACISTS_CERT_DIR.mkdir(parents=True, exist_ok=True)

    VAULT_DIR.mkdir(parents=True, exist_ok=True)
    DOCTORS_KEY_DIR.mkdir(parents=True, exist_ok=True)
    PHARMACISTS_KEY_DIR.mkdir(parents=True, exist_ok=True)


@dataclass(frozen=True)
class SubjectInfo:
    """X.509 Subject fields for certificates."""
    common_name: str
    organization: str = "RxShield"
    organizational_unit: str = "Healthcare"
    country: str = "NP"

class PKIManager:   
    """PKI service for Root CA + end-entity certificates."""

    def __init__(self, db: Optional[DatabaseManager] = None, vault: Optional[Vault] = None) -> None:
        ensure_dirs()
        self.db = db or DatabaseManager()
        self.vault = vault or Vault(db=self.db)

    # ------------------------- helpers -------------------------

    @staticmethod
    def _build_name(subject: SubjectInfo) -> x509.Name:
        return x509.Name(
            [
                x509.NameAttribute(NameOID.COUNTRY_NAME, subject.country),
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, subject.organization),
                x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, subject.organizational_unit),
                x509.NameAttribute(NameOID.COMMON_NAME, subject.common_name),
            ]
        )

    @staticmethod
    def _write_pem(path: Path, pem: bytes) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(path.suffix + ".tmp")
        tmp.write_bytes(pem)
        os.replace(tmp, path)

    @staticmethod
    def _load_cert(path: Path) -> x509.Certificate:
        if not path.exists():
            raise PKIError(f"Certificate not found: {path.as_posix()}")
        try:
            return x509.load_pem_x509_certificate(path.read_bytes())
        except Exception as exc:
            raise PKIError(f"Failed to parse certificate PEM: {exc}") from exc

    @staticmethod
    def _cert_validity_utc(cert: x509.Certificate) -> Tuple[datetime, datetime]:
        """
        Returns (not_before_utc, not_after_utc) as timezone-aware UTC datetimes.
        Compatible across cryptography versions.
        """
        nb = getattr(cert, "not_valid_before_utc", None)
        na = getattr(cert, "not_valid_after_utc", None)
        if isinstance(nb, datetime) and isinstance(na, datetime):
            return nb, na

        nb2 = cert.not_valid_before
        na2 = cert.not_valid_after
        if nb2.tzinfo is None:
            nb2 = nb2.replace(tzinfo=timezone.utc)
        if na2.tzinfo is None:
            na2 = na2.replace(tzinfo=timezone.utc)
        return nb2.astimezone(timezone.utc), na2.astimezone(timezone.utc)

    @staticmethod
    def _get_key_usage(cert: x509.Certificate) -> Optional[x509.KeyUsage]:
        try:
            return cert.extensions.get_extension_for_class(x509.KeyUsage).value
        except Exception:
            return None

    @staticmethod
    def _get_eku(cert: x509.Certificate) -> Optional[x509.ExtendedKeyUsage]:
        try:
            return cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        except Exception:
            return None

    # ------------------------- Root CA -------------------------

    def init_root_ca(
        self,
        *,
        ca_subject: SubjectInfo,
        ca_key_passphrase: str,
        validity_days: int = 3650,
        actor_role: str = "Admin",
    ) -> Tuple[Path, Path]:
        """Create Root CA RSA-4096 keypair (vault-encrypted) and self-signed certificate."""
        op = "INIT_CA"
        try:
            if ROOT_CERT_PATH.exists() or ROOT_KEY_ENC_PATH.exists():
                raise PKIError("Root CA already initialized (root_ca.crt or root_ca.key.enc exists).")

            ca_key = rsa.generate_private_key(public_exponent=65537, key_size=4096)
            subject = self._build_name(ca_subject)
            issuer = subject

            now = utc_now()
            builder = (
                x509.CertificateBuilder()
                .subject_name(subject)
                .issuer_name(issuer)
                .public_key(ca_key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - timedelta(minutes=5))
                .not_valid_after(now + timedelta(days=int(validity_days)))
                .add_extension(x509.BasicConstraints(ca=True, path_length=1), critical=True)
                .add_extension(
                    x509.KeyUsage(
                        digital_signature=True,
                        content_commitment=False,
                        key_encipherment=False,
                        data_encipherment=False,
                        key_agreement=False,
                        key_cert_sign=True,
                        crl_sign=True,
                        encipher_only=False,
                        decipher_only=False,
                    ),
                    critical=True,
                )
                .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
            )
            ca_cert = builder.sign(private_key=ca_key, algorithm=hashes.SHA256())

            ca_key_pem = ca_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
            self.vault.encrypt_private_key_pem_to_file(
                private_key_pem=ca_key_pem,
                out_path=ROOT_KEY_ENC_PATH,
                passphrase=ca_key_passphrase,
                actor_role=actor_role,
                operation="VAULT_ENCRYPT_KEY",
                cert_serial=serial_to_str(ca_cert.serial_number),
            )
            self._write_pem(ROOT_CERT_PATH, ca_cert.public_bytes(serialization.Encoding.PEM))

            self.db.log_audit(
                actor_role=actor_role,
                operation=op,
                status="SUCCESS",
                cert_serial=serial_to_str(ca_cert.serial_number),
                details=f"Root CA initialized. Cert={ROOT_CERT_PATH.as_posix()} Key={ROOT_KEY_ENC_PATH.as_posix()}",
            )
            return ROOT_CERT_PATH, ROOT_KEY_ENC_PATH

        except Exception as exc:
            self.db.log_audit(actor_role=actor_role, operation=op, status="FAIL", details=str(exc))
            raise PKIError(str(exc)) from exc

    def load_root_ca(
        self,
        *,
        ca_key_passphrase: str,
        actor_role: str = "System",
    ) -> Tuple[x509.Certificate, rsa.RSAPrivateKey]:
        """Load Root CA cert and decrypted private key object (in-memory)."""
        # Use VALIDATE_CERT for audit taxonomy consistency (internal security operation).
        op = "VALIDATE_CERT"
        try:
            if not ROOT_CERT_PATH.exists() or not ROOT_KEY_ENC_PATH.exists():
                raise PKIError("Root CA not initialized. Run Admin init-ca first.")

            ca_cert = self._load_cert(ROOT_CERT_PATH)
            ca_key = self.vault.load_private_key_object(
                enc_path=ROOT_KEY_ENC_PATH,
                passphrase=ca_key_passphrase,
                actor_role=actor_role,
                operation="VAULT_LOAD_KEYOBJ",
                cert_serial=serial_to_str(ca_cert.serial_number),
            )
            if not isinstance(ca_key, rsa.RSAPrivateKey):
                raise PKIError("Root CA key is not RSA private key.")

            self.db.log_audit(
                actor_role=actor_role,
                operation=op,
                status="SUCCESS",
                cert_serial=serial_to_str(ca_cert.serial_number),
                details="Loaded Root CA cert + decrypted private key object (in-memory).",
            )
            return ca_cert, ca_key

        except Exception as exc:
            self.db.log_audit(actor_role=actor_role, operation=op, status="FAIL", details=str(exc))
            raise PKIError(str(exc)) from exc

    # ------------------------- Issuance -------------------------

    def issue_doctor_certificate(
        self,
        *,
        doctor_subject: SubjectInfo,
        ca_key_passphrase: str,
        doctor_key_passphrase: str,
        validity_days: int = 825,
        actor_role: str = "Admin",
    ) -> Tuple[Path, Path, str]:
        """Issue a Doctor certificate (RSA-4096) for signing prescriptions."""
        op = "ISSUE_CERT"
        try:
            ca_cert, ca_key = self.load_root_ca(ca_key_passphrase=ca_key_passphrase, actor_role=actor_role)

            doctor_key = rsa.generate_private_key(public_exponent=65537, key_size=4096)
            now = utc_now()

            subject = self._build_name(doctor_subject)
            issuer = ca_cert.subject

            builder = (
                x509.CertificateBuilder()
                .subject_name(subject)
                .issuer_name(issuer)
                .public_key(doctor_key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - timedelta(minutes=5))
                .not_valid_after(now + timedelta(days=int(validity_days)))
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                .add_extension(
                    x509.KeyUsage(
                        digital_signature=True,
                        content_commitment=True,
                        key_encipherment=False,
                        data_encipherment=False,
                        key_agreement=False,
                        key_cert_sign=False,
                        crl_sign=False,
                        encipher_only=False,
                        decipher_only=False,
                    ),
                    critical=True,
                )
                .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CODE_SIGNING]), critical=False)
                .add_extension(x509.SubjectKeyIdentifier.from_public_key(doctor_key.public_key()), critical=False)
                .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
            )

            doctor_cert = builder.sign(private_key=ca_key, algorithm=hashes.SHA256())
            serial_str = serial_to_str(doctor_cert.serial_number)

            safe_cn = doctor_subject.common_name.replace(" ", "_")
            cert_path = DOCTORS_CERT_DIR / f"{safe_cn}.crt"
            key_path = DOCTORS_KEY_DIR / f"{safe_cn}.key.enc"

            self._write_pem(cert_path, doctor_cert.public_bytes(serialization.Encoding.PEM))

            doctor_key_pem = doctor_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
            self.vault.encrypt_private_key_pem_to_file(
                private_key_pem=doctor_key_pem,
                out_path=key_path,
                passphrase=doctor_key_passphrase,
                actor_role=actor_role,
                operation="VAULT_ENCRYPT_KEY",
                cert_serial=serial_str,
            )

            self.db.log_audit(
                actor_role=actor_role,
                operation=op,
                status="SUCCESS",
                cert_serial=serial_str,
                details=f"Issued Doctor cert CN={doctor_subject.common_name} -> {cert_path.as_posix()}",
            )
            return cert_path, key_path, serial_str

        except Exception as exc:
            self.db.log_audit(actor_role=actor_role, operation=op, status="FAIL", details=str(exc))
            raise PKIError(str(exc)) from exc

    def issue_pharmacist_certificate(
        self,
        *,
        pharmacist_subject: SubjectInfo,
        ca_key_passphrase: str,
        pharmacist_key_passphrase: str,
        validity_days: int = 825,
        actor_role: str = "Admin",
    ) -> Tuple[Path, Path, str]:
        """Issue a Pharmacist certificate (RSA-4096) intended for encryption/decryption."""
        op = "ISSUE_CERT"
        try:
            ca_cert, ca_key = self.load_root_ca(ca_key_passphrase=ca_key_passphrase, actor_role=actor_role)

            pharm_key = rsa.generate_private_key(public_exponent=65537, key_size=4096)
            now = utc_now()

            subject = self._build_name(pharmacist_subject)
            issuer = ca_cert.subject

            builder = (
                x509.CertificateBuilder()
                .subject_name(subject)
                .issuer_name(issuer)
                .public_key(pharm_key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - timedelta(minutes=5))
                .not_valid_after(now + timedelta(days=int(validity_days)))
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                .add_extension(
                    x509.KeyUsage(
                        digital_signature=False,
                        content_commitment=False,
                        key_encipherment=True,
                        data_encipherment=False,
                        key_agreement=False,
                        key_cert_sign=False,
                        crl_sign=False,
                        encipher_only=False,
                        decipher_only=False,
                    ),
                    critical=True,
                )
                .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.EMAIL_PROTECTION]), critical=False)
                .add_extension(x509.SubjectKeyIdentifier.from_public_key(pharm_key.public_key()), critical=False)
                .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
            )

            pharm_cert = builder.sign(private_key=ca_key, algorithm=hashes.SHA256())
            serial_str = serial_to_str(pharm_cert.serial_number)

            safe_cn = pharmacist_subject.common_name.replace(" ", "_")
            cert_path = PHARMACISTS_CERT_DIR / f"{safe_cn}.crt"
            key_path = PHARMACISTS_KEY_DIR / f"{safe_cn}.key.enc"

            self._write_pem(cert_path, pharm_cert.public_bytes(serialization.Encoding.PEM))

            pharm_key_pem = pharm_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
            self.vault.encrypt_private_key_pem_to_file(
                private_key_pem=pharm_key_pem,
                out_path=key_path,
                passphrase=pharmacist_key_passphrase,
                actor_role=actor_role,
                operation="VAULT_ENCRYPT_KEY",
                cert_serial=serial_str,
            )

            self.db.log_audit(
                actor_role=actor_role,
                operation=op,
                status="SUCCESS",
                cert_serial=serial_str,
                details=f"Issued Pharmacist cert CN={pharmacist_subject.common_name} -> {cert_path.as_posix()}",
            )
            return cert_path, key_path, serial_str

        except Exception as exc:
            self.db.log_audit(actor_role=actor_role, operation=op, status="FAIL", details=str(exc))
            raise PKIError(str(exc)) from exc

    # ------------------------- Validation -------------------------

    def validate_end_entity_certificate(
        self,
        *,
        cert_pem: Union[bytes, str],
        actor_role: str = "System",
        check_revocation: bool = True,
        expected_role: Optional[str] = None,  # "doctor" | "pharmacist" | None
    ) -> x509.Certificate:
        """
        Validate an end-entity certificate against Root CA.

        If expected_role is provided:
        - "doctor": require KeyUsage.digital_signature and (if EKU present) CODE_SIGNING
        - "pharmacist": require KeyUsage.key_encipherment (EKU optional)
        """
        op = "VALIDATE_CERT"
        cert: Optional[x509.Certificate] = None

        try:
            if not ROOT_CERT_PATH.exists():
                raise CertificateValidationError("Root CA certificate not found. Initialize CA first.")

            cert_bytes = cert_pem.encode("utf-8") if isinstance(cert_pem, str) else cert_pem
            cert = x509.load_pem_x509_certificate(cert_bytes)
            root = self._load_cert(ROOT_CERT_PATH)

            serial_str = serial_to_str(cert.serial_number)

            if check_revocation and self.db.is_cert_revoked(serial_str):
                raise RevokedCertificateError(f"Certificate revoked: serial={serial_str}")

            if cert.issuer != root.subject:
                raise CertificateValidationError("Certificate issuer does not match Root CA subject (untrusted).")

            now = utc_now()
            not_before, not_after = self._cert_validity_utc(cert)
            if now < not_before:
                raise CertificateValidationError("Certificate not yet valid.")
            if now > not_after:
                raise CertificateValidationError("Certificate expired.")

            # Root signature validation
            root_pub = root.public_key()
            root_pub.verify(
                signature=cert.signature,
                data=cert.tbs_certificate_bytes,
                padding=asy_padding.PKCS1v15(),
                algorithm=cert.signature_hash_algorithm,
            )

            # Optional role-based usage enforcement
            if expected_role is not None:
                role = expected_role.strip().lower()
                ku = self._get_key_usage(cert)
                eku = self._get_eku(cert)

                if ku is None:
                    raise KeyUsageValidationError("Certificate missing KeyUsage extension.")

                if role == "doctor":
                    if not ku.digital_signature:
                        raise KeyUsageValidationError("Doctor cert must allow digitalSignature.")
                    if eku is not None and ExtendedKeyUsageOID.CODE_SIGNING not in eku:
                        raise KeyUsageValidationError("Doctor cert EKU must include codeSigning.")
                elif role == "pharmacist":
                    if not ku.key_encipherment:
                        raise KeyUsageValidationError("Pharmacist cert must allow keyEncipherment.")
                else:
                    raise KeyUsageValidationError(f"Unknown expected_role: {expected_role}")

            self.db.log_audit(
                actor_role=actor_role,
                operation=op,
                status="SUCCESS",
                cert_serial=serial_str,
                details="Certificate validated (issuer, time, signature, revocation).",
            )
            return cert

        except (RevokedCertificateError, CertificateValidationError, KeyUsageValidationError) as exc:
            serial_str = None
            try:
                if cert is not None:
                    serial_str = serial_to_str(cert.serial_number)
            except Exception:
                serial_str = None

            self.db.log_audit(
                actor_role=actor_role,
                operation=op,
                status="FAIL",
                cert_serial=serial_str,
                details=str(exc),
            )
            raise

        except Exception as exc:
            self.db.log_audit(actor_role=actor_role, operation=op, status="FAIL", details=str(exc))
            raise CertificateValidationError(str(exc)) from exc

    # ------------------------- Revocation -------------------------

    def revoke_certificate(
        self,
        *,
        cert_serial: str,
        reason: Optional[str] = None,
        actor_role: str = "Admin",
    ) -> None:
        """Revoke a certificate by its serial string (hex)."""
        op = "REVOKE_CERT"
        try:
            self.db.revoke_cert(cert_serial=cert_serial, reason=reason)
            self.db.log_audit(
                actor_role=actor_role,
                operation=op,
                status="SUCCESS",
                cert_serial=cert_serial,
                details=f"Revoked cert serial={cert_serial}. Reason={reason or ''}".strip(),
            )
        except Exception as exc:
            self.db.log_audit(
                actor_role=actor_role,
                operation=op,
                status="FAIL",
                cert_serial=cert_serial,
                details=str(exc),
            )
            raise PKIError(str(exc)) from exc
        
# This creates a synonym so both names work perfectly
PKIService = PKIManager