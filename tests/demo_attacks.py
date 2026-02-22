from __future__ import annotations

import base64
import os
import shutil
import sys
import tempfile
from dataclasses import asdict
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Dict

# Allow running this file directly from either the repo root or the `tests/` folder.
_PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa as rsa_types
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.x509.oid import NameOID

from core.crypto import CryptoService
from core.database import DatabaseManager
from core.exceptions import (
    CertificateValidationError,
    NonceReplayError,
    OTPVerificationError,
    RevokedCertificateError,
    SignatureVerificationError,
)
from core.models import dict_to_package
from core.pki import PKIManager, SubjectInfo
from core.vault import Vault


def _temp_workdir() -> str:
    return tempfile.mkdtemp(prefix="rxshield_demo_")


def _b64e(b: bytes) -> str:
    return base64.b64encode(b).decode("utf-8")


def _derive_otp_verifier(*, otp: str, salt: bytes, iterations: int) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=int(iterations),
    )
    return kdf.derive(otp.encode("utf-8"))


def _tamper_ciphertext(pkg_obj: Any) -> Any:
    """
    Flip 1 char in ciphertext_b64 without changing other fields.
    This MUST break signature verification (tampering detection).
    """
    d = asdict(pkg_obj)
    ct = d["ciphertext_b64"]
    d["ciphertext_b64"] = ct[:-1] + ("A" if ct[-1] != "A" else "B")
    return dict_to_package(d)


def _rebind_otp_binding(pkg_obj: Any, *, attacker_otp: str, iterations: int = 200_000) -> Any:
    """
    OTP re-binding attack simulation:
    - Attacker replaces otp_binding fields (salt/iters/hash) to match an attacker-chosen OTP.
    - Without signing otp_binding, this could allow a new OTP to be accepted.
    - With your PATCH, this MUST break signature verification.
    """
    d = asdict(pkg_obj)

    new_salt = os.urandom(16)
    new_hash = _derive_otp_verifier(otp=attacker_otp, salt=new_salt, iterations=int(iterations))

    if "otp_binding" not in d or not isinstance(d["otp_binding"], dict):
        raise RuntimeError("Package missing otp_binding structure")

    d["otp_binding"]["otp_salt_b64"] = _b64e(new_salt)
    d["otp_binding"]["otp_iterations"] = int(iterations)
    d["otp_binding"]["otp_hash_b64"] = _b64e(new_hash)

    # IMPORTANT: signature remains the original one (attacker cannot re-sign)
    return dict_to_package(d)


def _make_self_signed_doctor_cert_and_key(common_name: str) -> tuple[bytes, rsa_types.RSAPrivateKey]:
    """
    Create a self-signed RSA cert (NOT issued by Root CA) to demo MITM/untrusted cert rejection.
    """
    key = rsa_types.generate_private_key(public_exponent=65537, key_size=4096)

    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "NP"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Fake Org"),
            x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "Attacker"),
            x509.NameAttribute(NameOID.COMMON_NAME, common_name),
        ]
    )

    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.utcnow() - timedelta(minutes=1))
        .not_valid_after(datetime.utcnow() + timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )

    return cert.public_bytes(serialization.Encoding.PEM), key


def run_demo() -> None:
    tmp = _temp_workdir()
    old = os.getcwd()
    os.chdir(tmp)

    try:
        db = DatabaseManager()
        pki = PKIManager(db=db)
        crypto = CryptoService(db=db)
        vault = Vault(db=db)

        # Init CA + issue doctor + pharmacist
        pki.init_root_ca(
            ca_subject=SubjectInfo(common_name="RxShield Root CA"),
            ca_key_passphrase="ca-pass",
            actor_role="Admin",
        )

        doc_cert_path, doc_key_path, doc_serial = pki.issue_doctor_certificate(
            doctor_subject=SubjectInfo(common_name="Dr Demo"),
            ca_key_passphrase="ca-pass",
            doctor_key_passphrase="doc-pass",
            actor_role="Admin",
        )

        ph_cert_path, ph_key_path, _ = pki.issue_pharmacist_certificate(
            pharmacist_subject=SubjectInfo(common_name="Demo Pharmacy"),
            ca_key_passphrase="ca-pass",
            pharmacist_key_passphrase="ph-pass",
            actor_role="Admin",
        )

        ph_cert = x509.load_pem_x509_certificate(ph_cert_path.read_bytes())
        pharmacist_public_key = ph_cert.public_key()
        assert isinstance(pharmacist_public_key, rsa_types.RSAPublicKey)

        doctor_private_key = vault.load_private_key_object(
            enc_path=doc_key_path,
            passphrase="doc-pass",
            actor_role="Doctor",
            operation="VAULT_LOAD_KEYOBJ",
        )
        pharmacist_private_key = vault.load_private_key_object(
            enc_path=ph_key_path,
            passphrase="ph-pass",
            actor_role="Pharmacist",
            operation="VAULT_LOAD_KEYOBJ",
        )

        payload: Dict[str, Any] = {
            "patient": {"full_name": "John Doe", "dob": "2000-01-01", "id": "P-0001"},
            "doctor": {"full_name": "Dr Demo", "license_no": "DOC-777"},
            "medications": [{"name": "Ibuprofen", "dose": "200mg", "frequency": "2/day", "duration": "3 days"}],
            "notes": "Take with water.",
        }
        otp = "123456"

        # Create a legitimate package
        _, pkg_path = crypto.create_and_encrypt_package(
            doctor_private_key=doctor_private_key,
            doctor_cert_pem=doc_cert_path.read_bytes(),
            pharmacist_public_key=pharmacist_public_key,
            prescription_payload=payload,
            otp_plaintext=otp,
            actor_role="Doctor",
            out_dir="prescriptions",
        )
        loaded = crypto.load_package_from_file(pkg_path)

        # Validate doctor cert -> doctor public key
        doctor_cert_pem = crypto.extract_doctor_cert_pem(loaded)
        doctor_cert = pki.validate_end_entity_certificate(
            cert_pem=doctor_cert_pem,
            actor_role="Pharmacist",
            check_revocation=True,
        )
        doctor_pub = doctor_cert.public_key()
        assert isinstance(doctor_pub, rsa_types.RSAPublicKey)

        print("\n[1] Tampering attack (ciphertext modified) -> signature MUST fail")
        tampered = _tamper_ciphertext(loaded)
        try:
            crypto.verify_package(
                pkg=tampered,
                doctor_public_key=doctor_pub,
                provided_otp=otp,
                actor_role="Pharmacist",
                enforce_nonce_registry=False,
            )
            raise RuntimeError("Expected SignatureVerificationError not raised")
        except SignatureVerificationError:
            print("  ✅ Detected: signature verification failed after tampering")

        print("\n[2] OTP re-binding attack (replace otp_binding + recompute verifier) -> signature MUST fail")
        # Use a fresh in-memory copy so replay registry doesn't interfere
        fresh_for_otp = crypto.load_package_from_file(pkg_path)
        attacker_otp = "888888"
        rebound = _rebind_otp_binding(fresh_for_otp, attacker_otp=attacker_otp, iterations=200_000)

        # NOTE: OTP verification should PASS for attacker_otp now (binding matches),
        # BUT signature MUST FAIL because otp_binding is signed.
        try:
            crypto.verify_package(
                pkg=rebound,
                doctor_public_key=doctor_pub,
                provided_otp=attacker_otp,
                actor_role="Pharmacist",
                enforce_nonce_registry=False,
            )
            raise RuntimeError("Expected SignatureVerificationError not raised")
        except SignatureVerificationError:
            print("  ✅ Detected: OTP re-binding blocked (signature failed due to otp_binding tamper)")

        print("\n[3] Replay attack (same nonce verified twice) -> MUST fail on second verify")
        # verify once with nonce registry ON
        legit1 = crypto.load_package_from_file(pkg_path)
        crypto.verify_package(
            pkg=legit1,
            doctor_public_key=doctor_pub,
            provided_otp=otp,
            actor_role="Pharmacist",
            enforce_nonce_registry=True,
        )
        # verify again should fail due to nonce replay
        legit2 = crypto.load_package_from_file(pkg_path)
        try:
            crypto.verify_package(
                pkg=legit2,
                doctor_public_key=doctor_pub,
                provided_otp=otp,
                actor_role="Pharmacist",
                enforce_nonce_registry=True,
            )
            raise RuntimeError("Expected NonceReplayError not raised")
        except NonceReplayError:
            print("  ✅ Detected: nonce replay blocked")

        print("\n[4] Wrong OTP -> MUST fail")
        legit3 = crypto.load_package_from_file(pkg_path)
        try:
            crypto.verify_package(
                pkg=legit3,
                doctor_public_key=doctor_pub,
                provided_otp="999999",
                actor_role="Pharmacist",
                enforce_nonce_registry=False,
            )
            raise RuntimeError("Expected OTPVerificationError not raised")
        except OTPVerificationError:
            print("  ✅ Detected: OTP verification failed")

        print("\n[5] Revoked cert -> pharmacist MUST reject doctor certificate")
        pki.revoke_certificate(cert_serial=doc_serial, reason="demo revoke", actor_role="Admin")
        try:
            pki.validate_end_entity_certificate(
                cert_pem=doctor_cert_pem,
                actor_role="Pharmacist",
                check_revocation=True,
            )
            raise RuntimeError("Expected RevokedCertificateError not raised")
        except RevokedCertificateError:
            print("  ✅ Detected: revoked certificate blocked")

        print("\n[6] MITM/untrusted cert -> MUST fail chain validation")
        fake_cert_pem, fake_key = _make_self_signed_doctor_cert_and_key("Dr Mallory")
        _, fake_path = crypto.create_and_encrypt_package(
            doctor_private_key=fake_key,
            doctor_cert_pem=fake_cert_pem,
            pharmacist_public_key=pharmacist_public_key,
            prescription_payload=payload,
            otp_plaintext=otp,
            actor_role="Doctor",
            out_dir="prescriptions",
        )
        fake_loaded = crypto.load_package_from_file(fake_path)
        try:
            pki.validate_end_entity_certificate(
                cert_pem=crypto.extract_doctor_cert_pem(fake_loaded),
                actor_role="Pharmacist",
                check_revocation=True,
            )
            raise RuntimeError("Expected CertificateValidationError not raised")
        except CertificateValidationError:
            print("  ✅ Detected: untrusted/self-signed doctor cert rejected")

        print("\n[7] Unauthorized signing (mismatched key + legit cert) -> signature MUST fail")
        # Sign with fake private key but embed the legit (CA-issued) doctor cert.
        _, bad_path = crypto.create_and_encrypt_package(
            doctor_private_key=fake_key,
            doctor_cert_pem=doc_cert_path.read_bytes(),
            pharmacist_public_key=pharmacist_public_key,
            prescription_payload=payload,
            otp_plaintext=otp,
            actor_role="Doctor",
            out_dir="prescriptions",
        )
        bad_loaded = crypto.load_package_from_file(bad_path)

        # Validate cert without revocation check (because we revoked in step 5)
        valid_cert = pki.validate_end_entity_certificate(
            cert_pem=crypto.extract_doctor_cert_pem(bad_loaded),
            actor_role="Pharmacist",
            check_revocation=False,
        )
        valid_pub = valid_cert.public_key()
        assert isinstance(valid_pub, rsa_types.RSAPublicKey)

        try:
            crypto.verify_package(
                pkg=bad_loaded,
                doctor_public_key=valid_pub,
                provided_otp=otp,
                actor_role="Pharmacist",
                enforce_nonce_registry=False,
            )
            raise RuntimeError("Expected SignatureVerificationError not raised")
        except SignatureVerificationError:
            print("  ✅ Detected: signature mismatch (private key not matching cert)")

        print("\n[8] Legit decrypt (sanity)")
        legit4 = crypto.load_package_from_file(pkg_path)
        crypto.verify_package(
            pkg=legit4,
            doctor_public_key=doctor_pub,
            provided_otp=otp,
            actor_role="Pharmacist",
            enforce_nonce_registry=False,
        )
        decrypted = crypto.decrypt_package_payload(
            pkg=legit4,
            pharmacist_private_key=pharmacist_private_key,
            actor_role="Pharmacist",
        )
        print("  ✅ Decrypted patient id:", decrypted["patient"]["id"])

        print("\nDemo attacks complete.\n")

    finally:
        os.chdir(old)
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    run_demo()
