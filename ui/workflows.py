#!/usr/bin/env python3
"""
RxShield - Workflow Orchestration Module

Bridges UI (CLI/Web) to core cryptographic operations. Handles business logic
for prescription signing, verification, decryption, redemption, and PKI workflows.

Author: Pawan Kumar Sah (https://github.com/Pawansah584)
License: MIT
"""
from __future__ import annotations

import json
import os
import random
import secrets
import smtplib
import string
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from core.pki import PKIManager, SubjectInfo
from core.vault import VaultManager, Vault
from core.crypto import CryptoService
from core.database import DatabaseManager
from core.models import PrescriptionPackage, PatientExport
from core.exceptions import CryptoError, PKIError

class Workflows:
    """Logic Orchestrator for RxShield with Live Web Auditing."""

    def __init__(self, base_path: Optional[Path] = None):
        self.base = base_path or Path(".")
        self.db = DatabaseManager(self.base / "vault/rxshield.db")
        self.pki = PKIManager(db=self.db)
        self.vault = VaultManager(db=self.db)
        self.crypto = CryptoService(db=self.db)
        
        # Ephemeral Session Log (matches gui.py _ephemeral_log_callback)
        self.live_logs: List[Dict[str, Any]] = []
        if hasattr(self.db, "register_audit_callback"):
            self.db.register_audit_callback(self._live_log_callback)

    def _live_log_callback(self, log_data: Dict[str, Any]) -> None:
        """Captures plaintext events for the live web dashboard."""
        self.live_logs.append(log_data)
        if len(self.live_logs) > 50: # Keep memory clean
            self.live_logs.pop(0)

    def get_live_logs(self) -> List[Dict[str, Any]]:
        return self.live_logs

    def init_root_ca(self, ca_common_name: str, ca_passphrase: str, validity_days: int = 3650, actor_role: str = "Admin") -> Tuple[Path, Path]:
        ca_subject = SubjectInfo(common_name=ca_common_name)
        cert_path, key_path = self.pki.init_root_ca(
            ca_subject=ca_subject,
            ca_key_passphrase=ca_passphrase,
            validity_days=validity_days,
            actor_role=actor_role
        )
        return cert_path, key_path

    def issue_doctor_cert(self, doctor_common_name: str, ca_passphrase: str, doctor_key_passphrase: str, actor_role: str = "Admin") -> Tuple[Path, Path, str]:
        doctor_subject = SubjectInfo(common_name=doctor_common_name)
        cert_path, key_path, serial = self.pki.issue_doctor_certificate(
            doctor_subject=doctor_subject,
            ca_key_passphrase=ca_passphrase,
            doctor_key_passphrase=doctor_key_passphrase,
            actor_role=actor_role
        )
        return cert_path, key_path, serial

    def issue_pharmacist_cert(self, pharmacist_common_name: str, ca_passphrase: str, pharmacist_key_passphrase: str, actor_role: str = "Admin") -> Tuple[Path, Path, str]:
        pharmacist_subject = SubjectInfo(common_name=pharmacist_common_name)
        cert_path, key_path, serial = self.pki.issue_pharmacist_certificate(
            pharmacist_subject=pharmacist_subject,
            ca_key_passphrase=ca_passphrase,
            pharmacist_key_passphrase=pharmacist_key_passphrase,
            actor_role=actor_role
        )
        return cert_path, key_path, serial

    def revoke_cert(self, cert_serial: str, reason: Optional[str] = None, actor_role: str = "Admin") -> None:
        self.pki.revoke_certificate(cert_serial=cert_serial, reason=reason, actor_role=actor_role)

    def admin_read_audit_logs(self, ca_passphrase: str, actor_role: str = "Admin") -> List[Dict[str, Any]]:
        # Verify chain integrity first
        self.crypto.verify_audit_chain()
        
        # Load CA private key for decryption
        _, ca_private_key = self.pki.load_root_ca(
            ca_key_passphrase=ca_passphrase,
            actor_role=actor_role
        )
        
        # Fetch all encrypted logs and decrypt them
        decrypted_logs: List[Dict[str, Any]] = []
        with self.db.connect() as con:
            rows = con.execute(
                "SELECT timestamp, operation, status, encrypted_payload, wrapped_aes_key, aes_iv FROM audit_logs ORDER BY id ASC"
            ).fetchall()
        
        for row in rows:
            decrypted_payload = self.crypto.decrypt_audit_log(
                encrypted_payload_b64=row["encrypted_payload"],
                wrapped_aes_key_b64=row["wrapped_aes_key"],
                aes_iv_b64=row["aes_iv"],
                admin_private_key=ca_private_key
            )
            decrypted_logs.append({
                "timestamp": row["timestamp"],
                "operation": row["operation"],
                "status": row["status"],
                **decrypted_payload
            })
        
        self.db.log_audit(
            actor_role=actor_role,
            operation="READ_AUDIT",
            status="SUCCESS",
            details=f"Decrypted {len(decrypted_logs)} audit log entries"
        )
        return decrypted_logs

    def generate_otp(self, length: int = 6) -> str:
        """Generate alphanumeric OTP excluding ambiguous characters (0O, 1Il).
        Uses 32 distinct characters for ~1 billion possibilities (32^6)."""
        # Exclude ambiguous: 0/O, 1/I/l for better human readability
        charset = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'
        return "".join(secrets.choice(charset) for _ in range(length))

    def payload_template(self) -> Dict[str, Any]:
        return {
            "patient": {"name": "", "dob": "YYYY-MM-DD", "id": ""},
            "medications": [{"name": "", "dosage": "", "instructions": ""}],
            "metadata": {"clinic": "RxShield Health", "notes": ""}
        }

    def doctor_sign_encrypt(self, payload: Dict[str, Any], doctor_cert_path: Path, doctor_key_enc_path: Path, doctor_key_passphrase: str, pharmacist_cert_path: Path, otp_code: str, actor_role: str = "Doctor", out_dir: str = "prescriptions") -> Tuple[PrescriptionPackage, Path]:
        # Load doctor's private key from vault
        doctor_private_key = self.pki.vault.load_private_key_object(
            enc_path=doctor_key_enc_path,
            passphrase=doctor_key_passphrase,
            actor_role=actor_role,
            operation="VAULT_LOAD_KEYOBJ"
        )
        
        # Load doctor's certificate PEM
        doctor_cert_pem = Path(doctor_cert_path).read_bytes()
        
        # Load pharmacist's public key from certificate
        pharmacist_cert = x509.load_pem_x509_certificate(Path(pharmacist_cert_path).read_bytes())
        pharmacist_public_key = pharmacist_cert.public_key()
        
        # Create and encrypt the prescription package
        pkg, out_path = self.crypto.create_and_encrypt_package(
            doctor_private_key=doctor_private_key,
            doctor_cert_pem=doctor_cert_pem,
            pharmacist_public_key=pharmacist_public_key,
            prescription_payload=payload,
            otp_plaintext=otp_code,
            actor_role=actor_role,
            out_dir=Path(out_dir)
        )
        return pkg, out_path

    def doctor_export_for_patient(
        self,
        rxp_path: Path,
        otp_code: str,
        actor_role: str = "Doctor",
        export_dir: str = "patient_exports",
        export_format: str = "rxp",
    ) -> PatientExport:
        """
        Export a prescription for hand-off to the patient.

        export_format:
            "rxp"  – copy the encrypted .rxp package file (default)
            "pdf"  – generate a printable dispatch-slip PDF with QR code
        """
        import shutil
        from datetime import datetime, timezone

        out_dir = Path(export_dir)
        out_dir.mkdir(parents=True, exist_ok=True)

        # Clean up files older than 30 minutes to avoid storing sensitive data
        self._purge_old_exports(out_dir, max_age_minutes=30)

        # Load the package metadata (no decryption – just parse the JSON envelope)
        pkg = self.crypto.load_package_from_file(rxp_path, actor_role=actor_role)

        timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        safe_uuid = pkg.prescription_uuid.replace("-", "")[:16]

        if export_format == "pdf":
            output_path = out_dir / f"RxShield_{safe_uuid}_{timestamp}.pdf"
            self._generate_prescription_pdf(pkg, output_path)
        else:
            output_path = out_dir / f"RxShield_{safe_uuid}_{timestamp}.rxp"
            shutil.copy2(rxp_path, output_path)

        self.db.log_audit(
            actor_role=actor_role,
            operation="PATIENT_EXPORT",
            status="SUCCESS",
            prescription_uuid=pkg.prescription_uuid,
            details=f"Format: {export_format}, File: {output_path.name}",
        )

        return PatientExport(
            prescription_uuid=pkg.prescription_uuid,
            rxp_copy_path=output_path,
            export_dir=out_dir,
            timestamp=timestamp,
            export_format=export_format,
        )

    # ─── PDF generation ──────────────────────────────────────────

    @staticmethod
    def _purge_old_exports(export_dir: Path, max_age_minutes: int = 30) -> None:
        """Delete exported files older than max_age_minutes from the export directory."""
        import time
        cutoff = time.time() - max_age_minutes * 60
        for f in export_dir.glob("RxShield_*"):
            try:
                if f.is_file() and f.stat().st_mtime < cutoff:
                    f.unlink()
            except Exception:
                pass

    @staticmethod
    def _generate_prescription_pdf(pkg, out_path: Path) -> None:
        """Generate a printable dispatch-slip PDF with QR code from a PrescriptionPackage."""
        try:
            import io
            import base64
            import qrcode
            from cryptography import x509 as cx509
            from reportlab.lib.pagesizes import A4
            from reportlab.lib.units import mm
            from reportlab.lib.colors import HexColor, black, white, Color
            from reportlab.platypus import (
                SimpleDocTemplate, Paragraph, Spacer,
                HRFlowable, Table, TableStyle, Image as RLImage,
            )
            from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
            from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_RIGHT
        except ImportError as exc:
            raise ImportError(
                "PDF export requires 'reportlab' and 'qrcode[pil]'. "
                f"Install with: pip install reportlab 'qrcode[pil]'  ({exc})"
            ) from exc

        # ── Colours & typography ──────────────────────────────────
        PRIMARY   = HexColor("#005eb8")
        ACCENT    = HexColor("#00a39b")
        DANGER    = HexColor("#dc2626")
        BG_LIGHT  = HexColor("#f1f5f9")
        BG_HEADER = HexColor("#0f172a")
        TEXT_MUTED= HexColor("#64748b")
        TEXT_BODY = HexColor("#1e293b")

        W, H = A4
        M = 20 * mm   # margin

        # ── Extract doctor info from embedded certificate ─────────
        try:
            cert_pem = base64.b64decode(pkg.doctor_cert_b64)
            cert = cx509.load_pem_x509_certificate(cert_pem)
            attrs = cert.subject.get_attributes_for_oid(cx509.NameOID.COMMON_NAME)
            doctor_cn = attrs[0].value if attrs else "Unknown"
            cert_serial = format(cert.serial_number, "X")[:24]
            not_after = cert.not_valid_after_utc.strftime("%Y-%m-%d")
        except Exception:
            doctor_cn  = "Unknown"
            cert_serial = "N/A"
            not_after   = "N/A"

        # ── QR code ───────────────────────────────────────────────
        qr_data = f"RXSHIELD|UUID:{pkg.prescription_uuid}|ISSUED:{pkg.issued_at}"
        qr = qrcode.QRCode(
            box_size=5, border=2,
            error_correction=qrcode.constants.ERROR_CORRECT_H,
        )
        qr.add_data(qr_data)
        qr.make(fit=True)
        qr_img = qr.make_image(fill_color="black", back_color="white")
        qr_buf = io.BytesIO()
        qr_img.save(qr_buf, format="PNG")
        qr_buf.seek(0)
        qr_rl = RLImage(qr_buf, width=48 * mm, height=48 * mm)

        # ── Styles ────────────────────────────────────────────────
        styles = getSampleStyleSheet()

        def _ps(name, **kw):
            return ParagraphStyle(name, **kw)

        s_title = _ps("title",
            fontName="Helvetica-Bold", fontSize=18,
            textColor=white, alignment=TA_CENTER, spaceAfter=2)
        s_sub = _ps("sub",
            fontName="Helvetica", fontSize=9,
            textColor=HexColor("#cbd5e1"), alignment=TA_CENTER, spaceAfter=0)
        s_section = _ps("section",
            fontName="Helvetica-Bold", fontSize=8,
            textColor=TEXT_MUTED, spaceBefore=4, spaceAfter=2,
            borderPadding=(0, 0, 2, 0))
        s_key = _ps("key",
            fontName="Helvetica-Bold", fontSize=9, textColor=TEXT_BODY)
        s_val = _ps("val",
            fontName="Helvetica", fontSize=9, textColor=TEXT_BODY)
        s_uuid = _ps("uuid",
            fontName="Courier-Bold", fontSize=9,
            textColor=PRIMARY, wordWrap="CJK")
        s_notice = _ps("notice",
            fontName="Helvetica", fontSize=7.5,
            textColor=TEXT_MUTED, alignment=TA_CENTER, leading=11)
        s_footer = _ps("footer",
            fontName="Helvetica", fontSize=7,
            textColor=TEXT_MUTED, alignment=TA_CENTER)

        # ── Build elements ────────────────────────────────────────
        story = []
        usable_w = W - 2 * M

        # — Header banner —
        hdr_data = [[
            Paragraph("RxShield", s_title),
            Paragraph("Secure Digital Prescription Dispatch Slip", s_sub),
        ]]
        hdr_table = Table(hdr_data, colWidths=[usable_w])
        hdr_table.setStyle(TableStyle([
            ("BACKGROUND",  (0, 0), (-1, -1), BG_HEADER),
            ("ROUNDEDCORNERS", [6]),
            ("TOPPADDING",  (0, 0), (-1, -1), 14),
            ("BOTTOMPADDING",(0, 0), (-1, -1), 14),
            ("LEFTPADDING",  (0, 0), (-1, -1), 18),
            ("RIGHTPADDING", (0, 0), (-1, -1), 18),
            ("SPAN",         (0, 0), (-1, -1)),
            ("ALIGN",        (0, 0), (-1, -1), "CENTER"),
        ]))
        story.append(hdr_table)
        story.append(Spacer(1, 6 * mm))

        # — Two-column layout: info left, QR right —
        issued_fmt = pkg.issued_at.replace("T", "  ").replace("+00:00", " UTC")

        info_paragraphs = [
            Paragraph("PRESCRIPTION DETAILS", s_section),
            Spacer(1, 1.5 * mm),
            Table(
                [
                    [Paragraph("Prescription UUID", s_key)],
                    [Paragraph(pkg.prescription_uuid, s_uuid)],
                    [Spacer(1, 2 * mm)],
                    [Paragraph("Issued", s_key),
                     Paragraph(issued_fmt, s_val)],
                    [Paragraph("Prescribing Doctor", s_key),
                     Paragraph(doctor_cn, s_val)],
                    [Paragraph("Cert Serial", s_key),
                     Paragraph(cert_serial, s_val)],
                    [Paragraph("Cert Valid Until", s_key),
                     Paragraph(not_after, s_val)],
                    [Spacer(1, 3 * mm)],
                    [Paragraph("SECURITY STATUS", s_section)],
                    [Paragraph("✔ RSA-4096 Signed", s_val),
                     Paragraph("✔ AES-256-GCM Encrypted", s_val)],
                    [Paragraph("✔ OTP-Bound (single-use)", s_val),
                     Paragraph("✔ Replay-Protected", s_val)],
                ],
                colWidths=[usable_w * 0.3, usable_w * 0.36],
            ),
        ]

        two_col = Table(
            [[info_paragraphs, qr_rl]],
            colWidths=[usable_w * 0.68, usable_w * 0.32],
        )
        two_col.setStyle(TableStyle([
            ("VALIGN",       (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING",  (0, 0), (-1, -1), 0),
            ("RIGHTPADDING", (0, 0), (-1, -1), 0),
            ("TOPPADDING",   (0, 0), (-1, -1), 0),
            ("BOTTOMPADDING",(0, 0), (-1, -1), 0),
        ]))
        story.append(two_col)
        story.append(Spacer(1, 5 * mm))
        story.append(HRFlowable(width="100%", thickness=0.5,
                                color=HexColor("#e2e8f0"), spaceAfter=4))

        # — Patient instructions —
        story.append(Paragraph(
            "PATIENT INSTRUCTIONS",
            s_section,
        ))
        story.append(Spacer(1, 1.5 * mm))

        instr_rows = [
            ["1.", "Present this document (or the QR code) to your pharmacist."],
            ["2.", "The pharmacist will scan or enter the Prescription UUID to retrieve your encrypted prescription."],
            ["3.", "Your prescription data is fully encrypted and can only be read by an authorised pharmacist."],
            ["4.", "This prescription is single-use — it will be marked as redeemed after dispensing."],
        ]
        instr_table = Table(instr_rows, colWidths=[6 * mm, usable_w - 6 * mm])
        instr_table.setStyle(TableStyle([
            ("FONTNAME",     (0, 0), (-1, -1), "Helvetica"),
            ("FONTSIZE",     (0, 0), (-1, -1), 8.5),
            ("TEXTCOLOR",    (0, 0), (-1, -1), TEXT_BODY),
            ("VALIGN",       (0, 0), (-1, -1), "TOP"),
            ("TOPPADDING",   (0, 0), (-1, -1), 2),
            ("BOTTOMPADDING",(0, 0), (-1, -1), 2),
            ("LEFTPADDING",  (0, 0), (0, -1), 0),
        ]))
        story.append(instr_table)
        story.append(Spacer(1, 4 * mm))

        # — Security notice box —
        notice_data = [[Paragraph(
            "⚠ CONFIDENTIAL MEDICAL DOCUMENT — This dispatch slip is for the named patient only. "
            "The QR code does not contain personal health information. "
            "Prescription details are encrypted and stored securely by RxShield.",
            s_notice,
        )]]
        notice_table = Table(notice_data, colWidths=[usable_w])
        notice_table.setStyle(TableStyle([
            ("BACKGROUND",   (0, 0), (-1, -1), BG_LIGHT),
            ("ROUNDEDCORNERS", [4]),
            ("TOPPADDING",   (0, 0), (-1, -1), 8),
            ("BOTTOMPADDING",(0, 0), (-1, -1), 8),
            ("LEFTPADDING",  (0, 0), (-1, -1), 12),
            ("RIGHTPADDING", (0, 0), (-1, -1), 12),
        ]))
        story.append(notice_table)
        story.append(Spacer(1, 5 * mm))
        story.append(HRFlowable(width="100%", thickness=0.5,
                                color=HexColor("#e2e8f0"), spaceAfter=4))
        story.append(Paragraph(
            f"Generated by RxShield Secure Healthcare Portal  •  {pkg.issued_at[:10]}  •  "
            "PBKDF2-SHA256 / RSA-4096 / AES-256-GCM",
            s_footer,
        ))

        # ── Render PDF ────────────────────────────────────────────
        doc = SimpleDocTemplate(
            str(out_path), pagesize=A4,
            rightMargin=M, leftMargin=M,
            topMargin=M, bottomMargin=M,
        )
        doc.build(story)

    def _load_and_verify(
        self,
        rxp_path: Path,
        otp_code: str,
        actor_role: str,
        max_age_seconds: int = 86400,
        enforce_nonce_registry: bool = True,
        enforce_single_redemption: bool = False,
        consume_nonce: bool = False,
    ) -> PrescriptionPackage:
        """Load a .rxp file and run all verification checks via CryptoService."""
        from cryptography import x509 as cx509

        pkg = self.crypto.load_package_from_file(rxp_path, actor_role=actor_role)
        cert_pem = self.crypto.extract_doctor_cert_pem(pkg)
        doctor_cert = cx509.load_pem_x509_certificate(cert_pem)
        doctor_pub_key = doctor_cert.public_key()

        self.crypto.verify_package(
            pkg=pkg,
            doctor_public_key=doctor_pub_key,
            provided_otp=otp_code,
            actor_role=actor_role,
            max_age_seconds=max_age_seconds,
            enforce_nonce_registry=enforce_nonce_registry,
            enforce_single_redemption=enforce_single_redemption,
            consume_nonce=consume_nonce,
        )
        return pkg

    def pharmacist_verify(
        self,
        rxp_path: Path,
        otp_code: str,
        actor_role: str = "Pharmacist",
        max_age_seconds: int = 86400,
        enforce_nonce_registry: bool = True,
        enforce_single_redemption: bool = False,
    ) -> PrescriptionPackage:
        """Verify a prescription package without consuming the nonce or decrypting."""
        return self._load_and_verify(
            rxp_path=rxp_path,
            otp_code=otp_code,
            actor_role=actor_role,
            max_age_seconds=max_age_seconds,
            enforce_nonce_registry=enforce_nonce_registry,
            enforce_single_redemption=enforce_single_redemption,
            consume_nonce=False,
        )

    def pharmacist_decrypt(
        self,
        rxp_path: Path,
        pharmacist_key_enc_path: Path,
        pharmacist_key_passphrase: str,
        otp_code: str,
        actor_role: str = "Pharmacist",
    ) -> Dict[str, Any]:
        """Verify and decrypt a prescription for viewing (does not mark as redeemed).
        
        Nonce registry is NOT enforced here — decrypt is a read-only inspection
        tool that must remain usable even after a redeem has occurred (e.g. to
        re-check dosage instructions). Only redeem enforces single-dispense.
        """
        pkg = self._load_and_verify(
            rxp_path=rxp_path,
            otp_code=otp_code,
            actor_role=actor_role,
            enforce_nonce_registry=False,   # view-only: not blocked by nonce registry
            enforce_single_redemption=False,
            consume_nonce=False,
        )
        pharm_key = self.vault.load_private_key_object(
            enc_path=pharmacist_key_enc_path,
            passphrase=pharmacist_key_passphrase,
            actor_role=actor_role,
        )
        return self.crypto.decrypt_package_payload(
            pkg=pkg,
            pharmacist_private_key=pharm_key,
            actor_role=actor_role,
        )

    def pharmacist_redeem(
        self,
        rxp_path: Path,
        pharmacist_key_enc_path: Path,
        pharmacist_key_passphrase: str,
        otp_code: str,
        actor_role: str = "Pharmacist",
    ) -> Dict[str, Any]:
        """Verify, decrypt and permanently mark a prescription as redeemed (single-dispense)."""
        pkg = self._load_and_verify(
            rxp_path=rxp_path,
            otp_code=otp_code,
            actor_role=actor_role,
            consume_nonce=True,
            enforce_single_redemption=True,
        )
        pharm_key = self.vault.load_private_key_object(
            enc_path=pharmacist_key_enc_path,
            passphrase=pharmacist_key_passphrase,
            actor_role=actor_role,
        )
        payload = self.crypto.decrypt_package_payload(
            pkg=pkg,
            pharmacist_private_key=pharm_key,
            actor_role=actor_role,
        )
        self.db.mark_otp_redeemed(
            prescription_uuid=pkg.prescription_uuid,
            actor_role=actor_role,
            result="SUCCESS",
            details="Prescription redeemed by pharmacist",
        )
        return payload

    # ── Email Recovery ───────────────────────────────────────────

    def send_recovery_email(self, to_email: str, code: str) -> None:
        """Send OTP recovery code via SMTP. Falls back to console in dev mode."""
        smtp_host = os.environ.get("RXSHIELD_SMTP_HOST", "smtp.gmail.com")
        smtp_port = int(os.environ.get("RXSHIELD_SMTP_PORT", "587"))
        smtp_user = os.environ.get("RXSHIELD_SMTP_USER", "").strip()
        # Google App Passwords are displayed with spaces — strip them so both forms work
        smtp_pass = os.environ.get("RXSHIELD_SMTP_PASS", "").replace(" ", "")
        from_addr = os.environ.get("RXSHIELD_SMTP_FROM", smtp_user or "noreply@rxshield.local").strip()

        msg = MIMEMultipart("alternative")
        msg["Subject"] = "RxShield — Password Recovery Code"
        msg["From"] = f"RxShield Security <{from_addr}>"
        msg["To"] = to_email

        text_body = (
            f"Your RxShield password recovery code is: {code}\n"
            "This code expires in 1 minute. Do not share it with anyone."
        )
        html_body = f"""
        <div style="font-family:Inter,sans-serif;max-width:480px;margin:auto;padding:32px;
                    background:#0f172a;border-radius:16px;color:#f8fafc;">
          <h2 style="color:#3b82f6;margin-bottom:8px;">RxShield Password Recovery</h2>
          <p style="color:#94a3b8;margin-bottom:20px;">
            Use the code below to reset your password.
            It expires in <strong style="color:#fbbf24;">1 minute</strong>.
          </p>
          <div style="background:#1e293b;border-radius:12px;padding:24px;text-align:center;
                      letter-spacing:0.35em;font-size:2.4rem;font-weight:900;
                      color:#fbbf24;font-family:monospace;">{code}</div>
          <p style="color:#64748b;font-size:0.78rem;margin-top:20px;">
            If you did not request this, you can safely ignore this email.
          </p>
        </div>"""

        msg.attach(MIMEText(text_body, "plain"))
        msg.attach(MIMEText(html_body, "html"))

        if not smtp_user or not smtp_pass:
            # Dev fallback — print to console so developers can test without SMTP
            print(f"\n[RxShield OTP - DEV MODE] To: {to_email} | Code: {code}\n")
            return

        with smtplib.SMTP(smtp_host, smtp_port) as server:
            server.ehlo()
            server.starttls()
            server.login(smtp_user, smtp_pass)
            server.sendmail(from_addr, to_email, msg.as_string())

    # ── Vault Re-encryption ──────────────────────────────────────

    def reencrypt_user_vault(
        self,
        username: str,
        role: str,
        old_passphrase: str,
        new_passphrase: str,
    ) -> bool:
        """
        Re-encrypt a user's private key vault with a new passphrase.
        Used when changing password with old password verification.
        Returns True if successful, raises exception otherwise.
        """
        from ui.auth import ROLE_DOCTOR, ROLE_PHARMACIST

        if role == ROLE_DOCTOR:
            key_path = Path(f"vault/doctors/{username}.key.enc")
        elif role == ROLE_PHARMACIST:
            key_path = Path(f"vault/pharmacists/{username}.key.enc")
        else:
            return False  # Admin or unknown roles don't have vault keys

        if not key_path.exists():
            return False

        # Decrypt with old passphrase
        key_pem = self.vault.decrypt_private_key_pem_from_file(
            enc_path=key_path,
            passphrase=old_passphrase,
            actor_role=role.capitalize(),
            operation="VAULT_REENCRYPT_DECRYPT",
        )

        # Re-encrypt with new passphrase
        self.vault.encrypt_private_key_pem_to_file(
            private_key_pem=key_pem,
            out_path=key_path,
            passphrase=new_passphrase,
            actor_role=role.capitalize(),
            operation="VAULT_REENCRYPT_ENCRYPT",
        )

        self.db.log_audit(
            actor_role=role.capitalize(),
            operation="VAULT_REENCRYPT",
            status="SUCCESS",
            details=f"Vault re-encrypted for user: {username}",
        )

        return True