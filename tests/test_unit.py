from __future__ import annotations

import os
import shutil
import tempfile
import unittest
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa as rsa_types

from core.database import DatabaseManager
from core.exceptions import DatabaseError, RevokedCertificateError, VaultError
from core.pki import PKIManager, SubjectInfo
from core.vault import Vault


class TempCWDTestCase(unittest.TestCase):
    """Runs each test in an isolated temp working directory."""

    def setUp(self) -> None:
        self._old_cwd = os.getcwd()
        self._tmpdir = tempfile.mkdtemp(prefix="rxshield_test_")
        os.chdir(self._tmpdir)

    def tearDown(self) -> None:
        os.chdir(self._old_cwd)
        shutil.rmtree(self._tmpdir, ignore_errors=True)


class TestVaultUnit(TempCWDTestCase):
    def test_vault_encrypt_decrypt_roundtrip(self) -> None:
        db = DatabaseManager()
        vault = Vault(db=db)

        pem = b"-----BEGIN PRIVATE KEY-----\nTESTKEY\n-----END PRIVATE KEY-----\n"
        out = Path("vault") / "test.key.enc"
        out.parent.mkdir(parents=True, exist_ok=True)  # FIX: vault.py does not mkdir itself

        vault.encrypt_private_key_pem_to_file(
            private_key_pem=pem,
            out_path=out,
            passphrase="secret-pass",
            actor_role="UnitTest",
            operation="VAULT_ENCRYPT_KEY",
        )

        recovered = vault.decrypt_private_key_pem_from_file(
            enc_path=out,
            passphrase="secret-pass",
            actor_role="UnitTest",
            operation="VAULT_DECRYPT_KEY",
        )
        self.assertEqual(recovered, pem)

    def test_vault_wrong_passphrase_fails(self) -> None:
        db = DatabaseManager()
        vault = Vault(db=db)

        pem = b"-----BEGIN PRIVATE KEY-----\nTESTKEY\n-----END PRIVATE KEY-----\n"
        out = Path("vault") / "test_wrong.key.enc"
        out.parent.mkdir(parents=True, exist_ok=True)

        vault.encrypt_private_key_pem_to_file(
            private_key_pem=pem,
            out_path=out,
            passphrase="right-pass",
            actor_role="UnitTest",
            operation="VAULT_ENCRYPT_KEY",
        )

        with self.assertRaises(VaultError):
            vault.decrypt_private_key_pem_from_file(
                enc_path=out,
                passphrase="wrong-pass",
                actor_role="UnitTest",
                operation="VAULT_DECRYPT_KEY",
            )


class TestDatabaseUnit(TempCWDTestCase):
    def test_nonce_registry(self) -> None:
        db = DatabaseManager()
        self.assertFalse(db.is_nonce_used("nonce123"))
        db.register_nonce("nonce123", "uuid-1")
        self.assertTrue(db.is_nonce_used("nonce123"))

    def test_nonce_duplicate_raises(self) -> None:
        db = DatabaseManager()
        db.register_nonce("nonce-dupe", "uuid-1")
        with self.assertRaises(DatabaseError):
            db.register_nonce("nonce-dupe", "uuid-2")


class TestPKIUnit(TempCWDTestCase):
    def test_pki_issue_and_validate_doctor_cert(self) -> None:
        db = DatabaseManager()
        pki = PKIManager(db=db)

        pki.init_root_ca(
            ca_subject=SubjectInfo(common_name="RxShield Root CA"),
            ca_key_passphrase="ca-pass",
            actor_role="Admin",
        )

        doc_cert_path, doc_key_path, doc_serial = pki.issue_doctor_certificate(
            doctor_subject=SubjectInfo(common_name="Dr Unit"),
            ca_key_passphrase="ca-pass",
            doctor_key_passphrase="doc-pass",
            actor_role="Admin",
        )

        self.assertTrue(doc_cert_path.exists())
        self.assertTrue(doc_key_path.exists())
        self.assertTrue(doc_serial.startswith("0x"))

        cert_obj = pki.validate_end_entity_certificate(
            cert_pem=doc_cert_path.read_bytes(),
            actor_role="UnitTest",
            check_revocation=True,
        )

        pub = cert_obj.public_key()
        self.assertIsInstance(pub, rsa_types.RSAPublicKey)
        self.assertEqual(pub.key_size, 4096)

    def test_pki_issue_pharmacist_cert_key_size(self) -> None:
        db = DatabaseManager()
        pki = PKIManager(db=db)

        pki.init_root_ca(
            ca_subject=SubjectInfo(common_name="RxShield Root CA"),
            ca_key_passphrase="ca-pass",
            actor_role="Admin",
        )

        ph_cert_path, _, _ = pki.issue_pharmacist_certificate(
            pharmacist_subject=SubjectInfo(common_name="City Pharmacy"),
            ca_key_passphrase="ca-pass",
            pharmacist_key_passphrase="ph-pass",
            actor_role="Admin",
        )

        cert_obj = x509.load_pem_x509_certificate(ph_cert_path.read_bytes())
        pub = cert_obj.public_key()
        self.assertIsInstance(pub, rsa_types.RSAPublicKey)
        self.assertEqual(pub.key_size, 4096)

    def test_pki_revoked_cert_rejected(self) -> None:
        db = DatabaseManager()
        pki = PKIManager(db=db)

        pki.init_root_ca(
            ca_subject=SubjectInfo(common_name="RxShield Root CA"),
            ca_key_passphrase="ca-pass",
            actor_role="Admin",
        )

        doc_cert_path, _, serial = pki.issue_doctor_certificate(
            doctor_subject=SubjectInfo(common_name="Dr Revoked"),
            ca_key_passphrase="ca-pass",
            doctor_key_passphrase="doc-pass",
            actor_role="Admin",
        )

        pki.revoke_certificate(cert_serial=serial, reason="test revoke", actor_role="Admin")

        with self.assertRaises(RevokedCertificateError):
            pki.validate_end_entity_certificate(
                cert_pem=doc_cert_path.read_bytes(),
                actor_role="UnitTest",
                check_revocation=True,
            )


if __name__ == "__main__":
    unittest.main(verbosity=2)
