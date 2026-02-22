# RxShield — Secure Digital Prescription System

[![MIT License](https://img.shields.io/badge/License-MIT-green.svg)](https://choosealicense.com/licenses/mit/)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10+-blue.svg)](https://www.python.org/downloads/)

**Author:** Pawan Kumar Sah ([@Pawansah584](https://github.com/Pawansah584))  
**Module:** ST6051CEM Practical Cryptography  
**Type:** PKI-backed secure prescription prototype (CLI + Web GUI)

RxShield is an open-source prototype demonstrating a **secure, end-to-end digital prescription workflow** using **Public Key Infrastructure (PKI)**, **digital signatures**, and **hybrid encryption**. It showcases authentication, integrity/non-repudiation, confidentiality, replay defense, certificate revocation, and audit logging.

---

## 🔐 Security Features

| Feature | Implementation |
|---------|----------------|
| **Authentication** | X.509 Certificates issued by Root CA |
| **Digital Signatures** | RSA-PSS with SHA-256 (4096-bit keys) |
| **Encryption** | AES-256-GCM (payload) + RSA-OAEP (key wrapping) |
| **OTP Verification** | PBKDF2-HMAC-SHA256 (310,000 iterations) |
| **Replay Protection** | Nonce registry + timestamp validation |
| **Certificate Revocation** | SQLite-based CRL with reason tracking |
| **Audit Logging** | Encrypted, tamper-evident hash chain |
| **Rate Limiting** | 5 failed OTP attempts per hour per prescription |

---

## 📁 Project Structure

```
RxShield/
├── core/
│   ├── crypto.py          # Hybrid encryption, signatures, .rxp packaging
│   ├── pki.py             # Root CA, certificate issuance/validation/revocation
│   ├── vault.py           # Encrypted key storage (PBKDF2 + AES)
│   ├── database.py        # SQLite: audit logs, nonce registry, revocation
│   ├── exceptions.py      # Custom security exceptions
│   └── models.py          # Data models (PrescriptionPackage, etc.)
├── ui/
│   ├── cli.py             # Role-based CLI (Admin/Doctor/Pharmacist)
│   ├── web_app.py         # FastAPI web application
│   ├── workflows.py       # Business logic orchestration
│   ├── auth.py            # User authentication store
│   └── templates/         # Jinja2 HTML templates
├── tests/
│   ├── test_unit.py       # Unit tests
│   ├── test_integration.py # Integration tests
│   ├── demo_attacks.py    # Security demonstration tests
│   └── master_test.py     # Comprehensive test suite
├── certs/                 # Generated certificates (gitignored)
├── vault/                 # Encrypted keys & user store (gitignored)
├── prescriptions/         # Generated .rxp files (gitignored)
├── data/                  # SQLite database (gitignored)
├── main.py                # Entry point
├── requirements.txt       # Python dependencies
├── Dockerfile             # Container build
└── docker-compose.yml     # Container orchestration
```

---

## 🚀 Quick Start

### Prerequisites

- Python **3.10+** (recommended: 3.11 or 3.12)
- pip (Python package manager)

### Installation

```bash
# Clone the repository
git clone https://github.com/Pawansah584/RxShield.git
cd RxShield

# Create virtual environment (recommended)
python -m venv venv
source venv/bin/activate  # Linux/macOS
# or
.\venv\Scripts\activate   # Windows

# Install dependencies
pip install -r requirements.txt
```

### Run Web GUI

```bash
python main.py --web
```

Open http://127.0.0.1:8000 in your browser.

**Default Credentials:**

| Role | Username | Password |
|------|----------|----------|
| Admin | Admin | AdminPass123! |

> For open testing, only the Admin account is enabled by default. To add more users, please contact the author.

### Run CLI

```bash
# Show help
python main.py --help

# List users (as admin)
python main.py --user Admin --password "AdminPass123!" user list
```

---

## 🔑 CLI Commands

### Admin Operations

```bash
# Initialize Root CA
python main.py --user Admin --password "AdminPass123!" admin init-ca --cn "RxShield Root CA"

# Issue Doctor Certificate
python main.py --user Admin --password "AdminPass123!" admin issue-doctor --cn "DrSmith"

# Issue Pharmacist Certificate
python main.py --user Admin --password "AdminPass123!" admin issue-pharmacist --cn "David"

# View Audit Logs (requires CA passphrase)
python main.py --user Admin --password "AdminPass123!" admin view-logs --ca-passphrase "Root@123#"

# Revoke Certificate
python main.py --user Admin --password "AdminPass123!" admin revoke --serial <SERIAL> --reason "Key compromise"
```

### Doctor Operations

```bash
# Sign and encrypt prescription
python main.py --user DrSmith --password "Smith@123#" doctor sign-encrypt \
    --payload payload.json \
    --doctor-cert certs/doctors/DrSmith.crt \
    --doctor-key vault/doctors/DrSmith.key.enc \
    --pharm-cert certs/pharmacists/David.crt
```

### Pharmacist Operations

```bash
# Verify prescription
python main.py --user David --password "David@123" pharmacist verify \
    --rxp prescriptions/<uuid>.rxp \
    --otp <OTP_CODE>

# Decrypt prescription
python main.py --user David --password "David@123" pharmacist decrypt \
    --rxp prescriptions/<uuid>.rxp \
    --otp <OTP_CODE> \
    --pharm-key vault/pharmacists/David.key.enc

# Redeem (dispense) prescription
python main.py --user David --password "David@123" pharmacist redeem \
    --rxp prescriptions/<uuid>.rxp \
    --otp <OTP_CODE> \
    --pharm-key vault/pharmacists/David.key.enc
```

---

## 🐳 Docker

```bash
# Build and run
docker compose build
docker compose up -d

# Execute commands inside container
docker compose exec rxshield python main.py --help
```

---

## 🧪 Testing

```bash
# Run all tests
python -m pytest -v

# Run specific test file
python -m pytest tests/test_unit.py -v

# Run security demonstrations
python -m pytest tests/demo_attacks.py -v
```

---

## 🔒 Security Model

### Cryptographic Specifications

| Component | Algorithm | Parameters |
|-----------|-----------|------------|
| Asymmetric Keys | RSA | 4096-bit |
| Digital Signature | RSA-PSS | SHA-256, MGF1 |
| Key Transport | RSA-OAEP | SHA-256, MGF1 |
| Payload Encryption | AES-256-GCM | 256-bit key, 96-bit IV |
| Password Hashing | PBKDF2-HMAC | SHA-256, 310,000 iterations |
| OTP Derivation | PBKDF2-HMAC | SHA-256, 310,000 iterations |

### Prescription Package (.rxp)

```json
{
  "prescription_uuid": "unique-identifier",
  "issued_at": "2026-02-23T12:00:00Z",
  "nonce": "replay-protection-token",
  "doctor_cert_b64": "base64-encoded-certificate",
  "signature_b64": "RSA-PSS-signature",
  "encrypted_payload_b64": "AES-256-GCM-ciphertext",
  "wrapped_key_b64": "RSA-OAEP-wrapped-AES-key",
  "iv_b64": "initialization-vector",
  "otp_binding": {
    "otp_verifier_b64": "PBKDF2-derived-verifier",
    "otp_salt_b64": "random-salt",
    "otp_iterations": 310000
  }
}
```

---

## 📋 Workflow Diagram

```
┌─────────────┐    ┌─────────────┐    ┌─────────────┐
│    ADMIN    │    │   DOCTOR    │    │ PHARMACIST  │
└──────┬──────┘    └──────┬──────┘    └──────┬──────┘
       │                  │                  │
       ▼                  │                  │
  Init Root CA            │                  │
       │                  │                  │
       ▼                  │                  │
  Issue Certs ───────────►│                  │
       │                  ▼                  │
       │           Sign + Encrypt            │
       │           (Generate OTP)            │
       │                  │                  │
       │                  ▼                  │
       │           Share OTP with            │
       │             Patient ─ ─ ─ ─ ─ ─ ─ ─►│
       │                  │                  │
       │                  ▼                  │
       │           Export .rxp ─────────────►│
       │                  │                  ▼
       │                  │           Verify + Decrypt
       │                  │           (Patient provides OTP)
       │                  │                  │
       │                  │                  ▼
       │                  │              Redeem
       │                  │           (One-time use)
       │                  │                  │
       ▼                  ▼                  ▼
  ┌─────────────────────────────────────────────┐
  │              AUDIT LOG (Encrypted)          │
  └─────────────────────────────────────────────┘
```

---

## 📋 Key Features Explained

### Two-Factor Authentication (2FA) for Prescriptions
- **Factor 1:** Prescription file (.rxp) - "Something you have"
- **Factor 2:** OTP code - "Something you know"
- Pharmacist requires both to dispense medication

### One-Time Redemption
- Each prescription can only be redeemed once
- Prevents prescription fraud and double-dispensing
- Audit trail tracks all redemption attempts

### Certificate Revocation
- Compromised or terminated staff certificates can be revoked
- Revoked certificates are immediately rejected
- Supports multiple revocation reasons (key compromise, affiliation change, etc.)

### Encrypted Audit Logs
- All operations are logged with encrypted sensitive data
- Hash chain ensures tamper detection
- Only Admin with CA passphrase can decrypt logs

---

## 🤝 Contributing

Contributions are welcome! Please:

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing-feature`)
3. Commit your changes (`git commit -m 'Add amazing feature'`)
4. Push to the branch (`git push origin feature/amazing-feature`)
5. Open a Pull Request

### Guidelines

- Write tests for new functionality
- Follow existing code style
- Never commit secrets (keys, passwords, certificates)
- Update documentation as needed

---

## 📄 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

---

## 🙏 Acknowledgments

- [cryptography](https://cryptography.io/) - Python cryptographic library
- [FastAPI](https://fastapi.tiangolo.com/) - Modern web framework
- [Rich](https://rich.readthedocs.io/) - Beautiful terminal output

---

## 🤝 Collaboration & Contact

If you want to collaborate, request access, or contribute, please contact me via GitHub:

- GitHub: [Pawan Kumar Sah](https://github.com/Pawansah584)

---

**© 2026 Pawan Kumar Sah** | [GitHub](https://github.com/Pawansah584)
