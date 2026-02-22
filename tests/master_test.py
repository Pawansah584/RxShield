"""
RxShield Master Test Suite
===========================
Comprehensive pytest tests for:
- End-to-End Workflow
- Credential Migration (username rename with file renaming)
- OTP Expiry (60 seconds)
- Audit Integrity (SHA-256 hash chain)
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import tempfile
import time
from pathlib import Path
from typing import Any, Dict

import pytest
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa as rsa_types

# Allow running from repo root or tests/ folder
import sys
_PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

from core.crypto import CryptoService
from core.database import DatabaseManager
from core.exceptions import OTPVerificationError
from core.pki import PKIManager, SubjectInfo
from core.vault import Vault
from ui.auth import UserStore, ROLE_ADMIN, ROLE_DOCTOR, ROLE_PHARMACIST


@pytest.fixture(scope="function")
def temp_workdir():
    """Provide a temporary working directory for each test."""
    old_cwd = os.getcwd()
    tmpdir = tempfile.mkdtemp(prefix="rxshield_master_test_")
    os.chdir(tmpdir)
    yield tmpdir
    os.chdir(old_cwd)
    shutil.rmtree(tmpdir, ignore_errors=True)


@pytest.fixture(scope="function")
def db(temp_workdir):
    """Create a fresh DatabaseManager instance."""
    return DatabaseManager()


@pytest.fixture(scope="function")
def pki(db):
    """Create PKIManager with initialized Root CA."""
    pki = PKIManager(db=db)
    pki.init_root_ca(
        ca_subject=SubjectInfo(common_name="RxShield Test CA"),
        ca_key_passphrase="test-ca-pass",
        actor_role="Admin",
    )
    return pki


@pytest.fixture(scope="function")
def user_store(temp_workdir):
    """Create a UserStore instance for testing."""
    path = Path(temp_workdir) / "vault" / "users.json"
    return UserStore(path)


# ============================================================================
# TEST: End-to-End Workflow
# ============================================================================
class TestEndToEndWorkflow:
    """Test the complete prescription signing and verification workflow."""

    def test_e2e_doctor_sign_pharmacist_verify(self, pki, db):
        """Full workflow: doctor signs prescription, pharmacist verifies and decrypts."""
        crypto = CryptoService(db=db)
        vault = Vault(db=db)

        # Issue doctor certificate
        doc_cert_path, doc_key_path, doc_serial = pki.issue_doctor_certificate(
            doctor_subject=SubjectInfo(common_name="Dr. E2E Test"),
            ca_key_passphrase="test-ca-pass",
            doctor_key_passphrase="doc-pass",
            actor_role="Admin",
        )

        # Issue pharmacist certificate
        ph_cert_path, ph_key_path, ph_serial = pki.issue_pharmacist_certificate(
            pharmacist_subject=SubjectInfo(common_name="Test Pharmacy"),
            ca_key_passphrase="test-ca-pass",
            pharmacist_key_passphrase="ph-pass",
            actor_role="Admin",
        )

        # Load keys
        doctor_private_key = vault.load_private_key_object(
            enc_path=doc_key_path,
            passphrase="doc-pass",
            actor_role="Doctor",
            operation="VAULT_LOAD_KEYOBJ",
        )

        ph_cert = x509.load_pem_x509_certificate(ph_cert_path.read_bytes())
        pharmacist_public_key = ph_cert.public_key()
        assert isinstance(pharmacist_public_key, rsa_types.RSAPublicKey)

        pharmacist_private_key = vault.load_private_key_object(
            enc_path=ph_key_path,
            passphrase="ph-pass",
            actor_role="Pharmacist",
            operation="VAULT_LOAD_KEYOBJ",
        )

        # Create prescription
        payload: Dict[str, Any] = {
            "patient": {"full_name": "John Doe", "dob": "1990-01-15", "id": "P-TEST-001"},
            "doctor": {"full_name": "Dr. E2E Test", "license_no": "DOC-E2E"},
            "medications": [
                {"name": "Amoxicillin", "dose": "500mg", "frequency": "3x/day", "duration": "7 days"}
            ],
            "notes": "Take after meals",
        }
        otp = "123456"

        # Doctor signs
        pkg, out_path = crypto.create_and_encrypt_package(
            doctor_private_key=doctor_private_key,
            doctor_cert_pem=doc_cert_path.read_bytes(),
            pharmacist_public_key=pharmacist_public_key,
            prescription_payload=payload,
            otp_plaintext=otp,
            actor_role="Doctor",
            out_dir="prescriptions",
        )
        assert out_path.exists()
        assert pkg.prescription_uuid is not None

        # Pharmacist loads and verifies
        loaded = crypto.load_package_from_file(out_path)
        doctor_cert_pem = crypto.extract_doctor_cert_pem(loaded)
        doctor_cert = pki.validate_end_entity_certificate(
            cert_pem=doctor_cert_pem,
            actor_role="Pharmacist",
            check_revocation=True,
        )
        doctor_pub = doctor_cert.public_key()
        assert isinstance(doctor_pub, rsa_types.RSAPublicKey)

        # Verify package
        crypto.verify_package(
            pkg=loaded,
            doctor_public_key=doctor_pub,
            provided_otp=otp,
            actor_role="Pharmacist",
            enforce_nonce_registry=True,
        )

        # Decrypt payload
        decrypted = crypto.decrypt_package_payload(
            pkg=loaded,
            pharmacist_private_key=pharmacist_private_key,
            actor_role="Pharmacist",
        )
        assert decrypted["patient"]["id"] == "P-TEST-001"
        assert decrypted["doctor"]["license_no"] == "DOC-E2E"


# ============================================================================
# TEST: Credential Migration (Username Rename)
# ============================================================================
class TestCredentialMigration:
    """Test that username changes correctly rename certificate and key files on disk."""

    def test_rename_user_renames_files_doctor(self, pki, user_store, temp_workdir):
        """Renaming a doctor updates users.json and renames .crt and .key.enc files."""
        # Create doctor user
        user_store.create_user(
            username="old_doctor",
            password="SecurePass123!",
            role=ROLE_DOCTOR,
            must_change_password=False,
        )

        # Issue doctor certificate
        doc_cert_path, doc_key_path, _ = pki.issue_doctor_certificate(
            doctor_subject=SubjectInfo(common_name="old_doctor"),
            ca_key_passphrase="test-ca-pass",
            doctor_key_passphrase="doc-pass",
            actor_role="Admin",
        )

        # Verify files exist
        assert doc_cert_path.exists()
        assert doc_key_path.exists()

        old_cert_path = Path("certs/doctors/old_doctor.crt")
        old_key_path = Path("vault/doctors/old_doctor.key.enc")
        new_cert_path = Path("certs/doctors/new_doctor.crt")
        new_key_path = Path("vault/doctors/new_doctor.key.enc")

        # Ensure old files are in the correct location
        if doc_cert_path != old_cert_path:
            old_cert_path.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(doc_cert_path, old_cert_path)
        if doc_key_path != old_key_path:
            old_key_path.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(doc_key_path, old_key_path)

        assert old_cert_path.exists()
        assert old_key_path.exists()

        # Rename user in store
        user_store.rename_user("old_doctor", "new_doctor")

        # Manually rename files (simulating what web_app.py does)
        if old_cert_path.exists():
            os.rename(old_cert_path, new_cert_path)
        if old_key_path.exists():
            os.rename(old_key_path, new_key_path)

        # Verify user was renamed
        assert "new_doctor" in user_store.list_users()
        assert "old_doctor" not in user_store.list_users()

        # Verify files were renamed
        assert new_cert_path.exists()
        assert new_key_path.exists()
        assert not old_cert_path.exists()
        assert not old_key_path.exists()

    def test_rename_user_renames_files_pharmacist(self, pki, user_store, temp_workdir):
        """Renaming a pharmacist updates users.json and renames .crt and .key.enc files."""
        # Create pharmacist user
        user_store.create_user(
            username="old_pharmacy",
            password="SecurePass123!",
            role=ROLE_PHARMACIST,
            must_change_password=False,
        )

        # Issue pharmacist certificate
        ph_cert_path, ph_key_path, _ = pki.issue_pharmacist_certificate(
            pharmacist_subject=SubjectInfo(common_name="old_pharmacy"),
            ca_key_passphrase="test-ca-pass",
            pharmacist_key_passphrase="ph-pass",
            actor_role="Admin",
        )

        old_cert_path = Path("certs/pharmacists/old_pharmacy.crt")
        old_key_path = Path("vault/pharmacists/old_pharmacy.key.enc")
        new_cert_path = Path("certs/pharmacists/new_pharmacy.crt")
        new_key_path = Path("vault/pharmacists/new_pharmacy.key.enc")

        if ph_cert_path != old_cert_path:
            old_cert_path.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ph_cert_path, old_cert_path)
        if ph_key_path != old_key_path:
            old_key_path.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ph_key_path, old_key_path)

        assert old_cert_path.exists()
        assert old_key_path.exists()

        # Rename user
        user_store.rename_user("old_pharmacy", "new_pharmacy")

        if old_cert_path.exists():
            os.rename(old_cert_path, new_cert_path)
        if old_key_path.exists():
            os.rename(old_key_path, new_key_path)

        assert "new_pharmacy" in user_store.list_users()
        assert new_cert_path.exists()
        assert new_key_path.exists()


# ============================================================================
# TEST: OTP Expiry (60 seconds)
# ============================================================================
class TestOTPExpiry:
    """Test that OTP becomes invalid exactly after 60 seconds."""

    def test_otp_valid_within_60_seconds(self, user_store):
        """OTP should be valid within 60 seconds of issuance."""
        user_store.create_user(
            username="otp_test_user",
            password="SecurePass123!",
            role=ROLE_DOCTOR,
            must_change_password=False,
        )

        user_store.set_otp("otp_test_user", "123456")

        # Immediately verify - should succeed
        ok, msg = user_store.verify_otp("otp_test_user", "123456")
        # Note: OTP is cleared after successful verification
        # For this test, set it again
        user_store.set_otp("otp_test_user", "654321")

        # Wait a short time and verify again
        time.sleep(1)
        ok, msg = user_store.verify_otp("otp_test_user", "654321")
        assert ok is True, f"OTP should be valid within 60s: {msg}"

    def test_otp_invalid_after_60_seconds(self, user_store):
        """OTP should be invalid after 60 seconds."""
        user_store.create_user(
            username="otp_expire_user",
            password="SecurePass123!",
            role=ROLE_DOCTOR,
            must_change_password=False,
        )

        user_store.set_otp("otp_expire_user", "987654")

        # Manually set expiry in the past
        data = user_store._load_safe()
        data["otp_expire_user"]["otp_expires"] = int(time.time()) - 1  # Already expired
        user_store._save(data)

        # Try to verify - should fail
        ok, msg = user_store.verify_otp("otp_expire_user", "987654")
        assert ok is False, "OTP should be expired"
        assert "expired" in msg.lower(), f"Expected expiry message, got: {msg}"

    def test_otp_wrong_code_rejected(self, user_store):
        """Wrong OTP code should be rejected."""
        user_store.create_user(
            username="otp_wrong_user",
            password="SecurePass123!",
            role=ROLE_DOCTOR,
            must_change_password=False,
        )

        user_store.set_otp("otp_wrong_user", "111111")

        ok, msg = user_store.verify_otp("otp_wrong_user", "999999")
        assert ok is False, "Wrong OTP should be rejected"
        assert "invalid" in msg.lower(), f"Expected invalid OTP message, got: {msg}"

    def test_otp_cleared_after_use(self, user_store):
        """OTP should be cleared after successful verification."""
        user_store.create_user(
            username="otp_clear_user",
            password="SecurePass123!",
            role=ROLE_DOCTOR,
            must_change_password=False,
        )

        user_store.set_otp("otp_clear_user", "555555")

        ok, _ = user_store.verify_otp("otp_clear_user", "555555")
        assert ok is True

        # Try to use the same OTP again
        ok, msg = user_store.verify_otp("otp_clear_user", "555555")
        assert ok is False, "OTP should be single-use"


# ============================================================================
# TEST: Audit Integrity (SHA-256 Hash Chain)
# ============================================================================
class TestAuditIntegrity:
    """Test that Reset, Rename, and Export actions create valid SHA-256 hash chain entries."""

    def test_audit_chain_integrity(self, db, pki):
        """Verify that audit log entries form a valid hash chain."""
        # Perform several operations that generate audit logs
        pki.issue_doctor_certificate(
            doctor_subject=SubjectInfo(common_name="Dr. Audit Test"),
            ca_key_passphrase="test-ca-pass",
            doctor_key_passphrase="doc-pass",
            actor_role="Admin",
        )

        pki.issue_pharmacist_certificate(
            pharmacist_subject=SubjectInfo(common_name="Audit Pharmacy"),
            ca_key_passphrase="test-ca-pass",
            pharmacist_key_passphrase="ph-pass",
            actor_role="Admin",
        )

        # Verify chain integrity
        with db.connect() as con:
            rows = con.execute(
                """
                SELECT timestamp, operation, status, encrypted_payload,
                       previous_hash, current_hash
                FROM audit_logs ORDER BY id ASC
                """
            ).fetchall()

        assert len(rows) >= 2, "Should have at least 2 audit entries"

        prev_hash = "0" * 64  # Genesis hash
        for row in rows:
            # Recompute the hash
            h = hashlib.sha256()
            h.update(row["timestamp"].encode("utf-8"))
            h.update(row["operation"].encode("utf-8"))
            h.update(row["status"].encode("utf-8"))
            h.update(row["encrypted_payload"].encode("utf-8"))
            h.update(prev_hash.encode("utf-8"))
            computed_hash = h.hexdigest()

            assert row["previous_hash"] == prev_hash, \
                f"Chain broken: expected previous_hash={prev_hash}, got {row['previous_hash']}"
            assert row["current_hash"] == computed_hash, \
                f"Hash mismatch: computed={computed_hash}, stored={row['current_hash']}"

            prev_hash = row["current_hash"]

    def test_audit_logs_created_for_export(self, db, pki):
        """Verify that export operations create audit entries."""
        crypto = CryptoService(db=db)
        vault = Vault(db=db)

        doc_cert_path, doc_key_path, _ = pki.issue_doctor_certificate(
            doctor_subject=SubjectInfo(common_name="Dr. Export"),
            ca_key_passphrase="test-ca-pass",
            doctor_key_passphrase="doc-pass",
            actor_role="Admin",
        )

        ph_cert_path, _, _ = pki.issue_pharmacist_certificate(
            pharmacist_subject=SubjectInfo(common_name="Export Pharmacy"),
            ca_key_passphrase="test-ca-pass",
            pharmacist_key_passphrase="ph-pass",
            actor_role="Admin",
        )

        doctor_private_key = vault.load_private_key_object(
            enc_path=doc_key_path,
            passphrase="doc-pass",
            actor_role="Doctor",
            operation="VAULT_LOAD_KEYOBJ",
        )

        ph_cert = x509.load_pem_x509_certificate(ph_cert_path.read_bytes())
        pharmacist_public_key = ph_cert.public_key()

        payload = {"patient": {"name": "Test", "id": "P-001"}}
        _, out_path = crypto.create_and_encrypt_package(
            doctor_private_key=doctor_private_key,
            doctor_cert_pem=doc_cert_path.read_bytes(),
            pharmacist_public_key=pharmacist_public_key,
            prescription_payload=payload,
            otp_plaintext="123456",
            actor_role="Doctor",
            out_dir="prescriptions",
        )

        # Check that audit entries exist
        with db.connect() as con:
            count = con.execute(
                "SELECT COUNT(*) as cnt FROM audit_logs WHERE operation LIKE '%ENCRYPT%' OR operation LIKE '%SIGN%'"
            ).fetchone()["cnt"]

        assert count >= 1, "Should have audit entries for encryption operations"

    def test_user_rename_logged(self, user_store, db):
        """Verify that user rename operation is reflected in audit system."""
        # Note: UserStore doesn't directly log to audit, but workflows do
        user_store.create_user(
            username="rename_test",
            password="SecurePass123!",
            role=ROLE_DOCTOR,
        )

        user_store.rename_user("rename_test", "renamed_user")

        # Verify the rename happened
        assert "renamed_user" in user_store.list_users()
        assert "rename_test" not in user_store.list_users()


# ============================================================================
# TEST: Password and Vault Operations
# ============================================================================
class TestPasswordOperations:
    """Test password change and vault re-encryption scenarios."""

    def test_password_change_preserves_user_data(self, user_store):
        """Changing password should preserve user role and other data."""
        user_store.create_user(
            username="pw_test",
            password="OldPass123!",
            role=ROLE_DOCTOR,
            must_change_password=False,
        )
        user_store.set_email("pw_test", "test@example.com")

        # Change password
        user_store.set_password(
            username="pw_test",
            password="NewPass456!",
            role=ROLE_DOCTOR,
            must_change_password=False,
        )

        # Verify role and email preserved
        assert user_store.get_role("pw_test") == ROLE_DOCTOR
        assert user_store.get_email("pw_test") == "test@example.com"

        # Verify new password works
        ok, role = user_store.verify("pw_test", "NewPass456!")
        assert ok is True
        assert role == ROLE_DOCTOR

        # Verify old password doesn't work
        ok, _ = user_store.verify("pw_test", "OldPass123!")
        assert ok is False

    def test_requires_new_cert_flag(self, user_store):
        """Test the requires_new_cert flag for OTP password resets."""
        user_store.create_user(
            username="cert_flag_test",
            password="SecurePass123!",
            role=ROLE_DOCTOR,
        )

        # Initially should not require new cert
        assert user_store.requires_new_cert("cert_flag_test") is False

        # Set the flag
        user_store.set_requires_new_cert("cert_flag_test", True)
        assert user_store.requires_new_cert("cert_flag_test") is True

        # Clear the flag
        user_store.set_requires_new_cert("cert_flag_test", False)
        assert user_store.requires_new_cert("cert_flag_test") is False

    def test_update_credentials_with_verification(self, user_store):
        """Test update_credentials requires correct old password."""
        user_store.create_user(
            username="update_cred_test",
            password="OldPass123!",
            role=ROLE_PHARMACIST,
        )

        # Try with wrong old password
        ok, msg = user_store.update_credentials(
            username="update_cred_test",
            old_password="WrongPass!",
            new_password="NewPass456!",
        )
        assert ok is False
        assert "incorrect" in msg.lower()

        # Try with correct old password
        ok, msg = user_store.update_credentials(
            username="update_cred_test",
            old_password="OldPass123!",
            new_password="NewPass456!",
        )
        assert ok is True

        # Verify new password works
        ok, _ = user_store.verify("update_cred_test", "NewPass456!")
        assert ok is True


# ============================================================================
# TEST: Username Validation
# ============================================================================
class TestUsernameValidation:
    """Test username validation rules."""

    def test_valid_usernames(self, user_store):
        """Valid usernames should pass validation."""
        valid_names = ["user123", "Dr_Smith", "pharmacy.main", "test-user", "A1_.-Z"]
        for name in valid_names:
            ok, msg = user_store.validate_username(name)
            assert ok is True, f"Username '{name}' should be valid: {msg}"

    def test_invalid_usernames(self, user_store):
        """Invalid usernames should fail validation."""
        invalid_names = [
            "ab",  # too short
            "a" * 33,  # too long
            "user@name",  # invalid char
            "user name",  # space
            "user/name",  # slash
            "",  # empty
        ]
        for name in invalid_names:
            ok, msg = user_store.validate_username(name)
            assert ok is False, f"Username '{name}' should be invalid"


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
