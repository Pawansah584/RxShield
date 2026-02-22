from __future__ import annotations

import os
import shutil
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa as rsa_types

from core.crypto import CryptoService
from core.database import DatabaseManager
from core.exceptions import NonceReplayError, OTPVerificationError, RevokedCertificateError, SignatureVerificationError
from core.pki import PKIManager, SubjectInfo
from core.vault import Vault
from core.models import package_to_dict, dict_to_package


class TempCWDTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._old_cwd = os.getcwd()
        self._tmpdir = tempfile.mkdtemp(prefix="rxshield_it_")
        os.chdir(self._tmpdir)

    def tearDown(self) -> None:
        os.chdir(self._old_cwd)
        shutil.rmtree(self._tmpdir, ignore_errors=True)


class TestRxShieldIntegration(TempCWDTestCase):
    def setUp(self) -> None:
        super().setUp()

        self.db = DatabaseManager()
        self.pki = PKIManager(db=self.db)
        self.crypto = CryptoService(db=self.db)
        self.vault = Vault(db=self.db)

        # Init CA + issue certs
        self.pki.init_root_ca(
            ca_subject=SubjectInfo(common_name="RxShield Root CA"),
            ca_key_passphrase="ca-pass",
            actor_role="Admin",
        )

        self.doc_cert_path, self.doc_key_path, self.doc_serial = self.pki.issue_doctor_certificate(
            doctor_subject=SubjectInfo(common_name="Dr Integration"),
            ca_key_passphrase="ca-pass",
            doctor_key_passphrase="doc-pass",
            actor_role="Admin",
        )

        self.ph_cert_path, self.ph_key_path, self.ph_serial = self.pki.issue_pharmacist_certificate(
            pharmacist_subject=SubjectInfo(common_name="City Pharmacy"),
            ca_key_passphrase="ca-pass",
            pharmacist_key_passphrase="ph-pass",
            actor_role="Admin",
        )

        # Load pharmacist public key
        ph_cert = x509.load_pem_x509_certificate(self.ph_cert_path.read_bytes())
        ph_pub = ph_cert.public_key()
        if not isinstance(ph_pub, rsa_types.RSAPublicKey):
            raise RuntimeError("Pharmacist cert key must be RSA")
        self.pharmacist_public_key = ph_pub

        # Load doctor/pharmacist private keys
        self.doctor_private_key = self.vault.load_private_key_object(
            enc_path=self.doc_key_path,
            passphrase="doc-pass",
            actor_role="Doctor",
            operation="VAULT_LOAD_KEYOBJ",
        )
        self.pharmacist_private_key = self.vault.load_private_key_object(
            enc_path=self.ph_key_path,
            passphrase="ph-pass",
            actor_role="Pharmacist",
            operation="VAULT_LOAD_KEYOBJ",
        )

        # Sample payload
        self.payload: Dict[str, Any] = {
            "patient": {"full_name": "John Doe", "dob": "2000-01-01", "id": "P-0001"},
            "doctor": {"full_name": "Dr Integration", "license_no": "DOC-999"},
            "medications": [{"name": "Amoxicillin", "dose": "500mg", "frequency": "3/day", "duration": "5 days"}],
            "notes": "Take after meals.",
        }

    def _doctor_pubkey_from_pkg(self, pkg) -> rsa_types.RSAPublicKey:
        doctor_cert_pem = self.crypto.extract_doctor_cert_pem(pkg)
        doctor_cert = self.pki.validate_end_entity_certificate(
            cert_pem=doctor_cert_pem,
            actor_role="Pharmacist",
            check_revocation=True,
        )
        pub = doctor_cert.public_key()
        if not isinstance(pub, rsa_types.RSAPublicKey):
            raise RuntimeError("Doctor cert key must be RSA")
        return pub

    def test_e2e_happy_path_with_otp(self) -> None:
        otp = "123456"

        pkg, out_path = self.crypto.create_and_encrypt_package(
            doctor_private_key=self.doctor_private_key,
            doctor_cert_pem=self.doc_cert_path.read_bytes(),
            pharmacist_public_key=self.pharmacist_public_key,
            prescription_payload=self.payload,
            otp_plaintext=otp,
            actor_role="Doctor",
            out_dir="prescriptions",
        )
        self.assertTrue(out_path.exists())

        loaded = self.crypto.load_package_from_file(out_path)
        doctor_pub = self._doctor_pubkey_from_pkg(loaded)

        # Verify + registers nonce
        self.crypto.verify_package(
            pkg=loaded,
            doctor_public_key=doctor_pub,
            provided_otp=otp,
            actor_role="Pharmacist",
            max_age_seconds=86400,
            enforce_nonce_registry=True,
        )
        self.assertTrue(self.db.is_nonce_used(loaded.nonce))

        # Decrypt payload
        decrypted = self.crypto.decrypt_package_payload(
            pkg=loaded,
            pharmacist_private_key=self.pharmacist_private_key,
            actor_role="Pharmacist",
        )
        self.assertEqual(decrypted["patient"]["id"], self.payload["patient"]["id"])
        self.assertEqual(decrypted["doctor"]["license_no"], self.payload["doctor"]["license_no"])

    def test_wrong_otp_rejected(self) -> None:
        otp_real = "111111"
        otp_wrong = "999999"

        _, out_path = self.crypto.create_and_encrypt_package(
            doctor_private_key=self.doctor_private_key,
            doctor_cert_pem=self.doc_cert_path.read_bytes(),
            pharmacist_public_key=self.pharmacist_public_key,
            prescription_payload=self.payload,
            otp_plaintext=otp_real,
            actor_role="Doctor",
            out_dir="prescriptions",
        )

        loaded = self.crypto.load_package_from_file(out_path)
        doctor_pub = self._doctor_pubkey_from_pkg(loaded)

        with self.assertRaises(OTPVerificationError):
            self.crypto.verify_package(
                pkg=loaded,
                doctor_public_key=doctor_pub,
                provided_otp=otp_wrong,
                actor_role="Pharmacist",
                enforce_nonce_registry=False,  # focus on OTP failure
            )

    def test_replay_attack_rejected(self) -> None:
        otp = "222222"

        _, out_path = self.crypto.create_and_encrypt_package(
            doctor_private_key=self.doctor_private_key,
            doctor_cert_pem=self.doc_cert_path.read_bytes(),
            pharmacist_public_key=self.pharmacist_public_key,
            prescription_payload=self.payload,
            otp_plaintext=otp,
            actor_role="Doctor",
            out_dir="prescriptions",
        )

        loaded = self.crypto.load_package_from_file(out_path)
        doctor_pub = self._doctor_pubkey_from_pkg(loaded)

        # First verify registers nonce
        self.crypto.verify_package(
            pkg=loaded,
            doctor_public_key=doctor_pub,
            provided_otp=otp,
            actor_role="Pharmacist",
            enforce_nonce_registry=True,
        )

        # Second verify must fail
        with self.assertRaises(NonceReplayError):
            self.crypto.verify_package(
                pkg=loaded,
                doctor_public_key=doctor_pub,
                provided_otp=otp,
                actor_role="Pharmacist",
                enforce_nonce_registry=True,
            )

    def test_tampering_ciphertext_breaks_signature(self) -> None:
        otp = "333333"

        _, out_path = self.crypto.create_and_encrypt_package(
            doctor_private_key=self.doctor_private_key,
            doctor_cert_pem=self.doc_cert_path.read_bytes(),
            pharmacist_public_key=self.pharmacist_public_key,
            prescription_payload=self.payload,
            otp_plaintext=otp,
            actor_role="Doctor",
            out_dir="prescriptions",
        )

        loaded = self.crypto.load_package_from_file(out_path)
        doctor_pub = self._doctor_pubkey_from_pkg(loaded)

        # Tamper ciphertext_b64 (signature MUST fail)
        d = package_to_dict(loaded)
        ct = d["ciphertext_b64"]
        d["ciphertext_b64"] = ct[:-1] + ("A" if ct[-1] != "A" else "B")
        tampered = dict_to_package(d)

        with self.assertRaises(SignatureVerificationError):
            self.crypto.verify_package(
                pkg=tampered,
                doctor_public_key=doctor_pub,
                provided_otp=otp,
                actor_role="Pharmacist",
                enforce_nonce_registry=False,
            )

    def test_revoked_doctor_cert_rejected(self) -> None:
        otp = "444444"

        _, out_path = self.crypto.create_and_encrypt_package(
            doctor_private_key=self.doctor_private_key,
            doctor_cert_pem=self.doc_cert_path.read_bytes(),
            pharmacist_public_key=self.pharmacist_public_key,
            prescription_payload=self.payload,
            otp_plaintext=otp,
            actor_role="Doctor",
            out_dir="prescriptions",
        )

        # Revoke doctor cert serial
        self.pki.revoke_certificate(cert_serial=self.doc_serial, reason="revoked for test", actor_role="Admin")

        loaded = self.crypto.load_package_from_file(out_path)
        doctor_cert_pem = self.crypto.extract_doctor_cert_pem(loaded)

        with self.assertRaises(RevokedCertificateError):
            self.pki.validate_end_entity_certificate(
                cert_pem=doctor_cert_pem,
                actor_role="Pharmacist",
                check_revocation=True,
            )


if __name__ == "__main__":
    unittest.main(verbosity=2)
