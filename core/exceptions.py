#!/usr/bin/env python3
"""
RxShield - Custom Exceptions Module

Defines security-specific exceptions for cryptographic operations, PKI,
vault management, and prescription verification.

Author: Pawan Kumar Sah (https://github.com/Pawansah584)
License: MIT
"""
from __future__ import annotations


class RxShieldError(Exception):
    """Base class for all RxShield errors."""


class DatabaseError(RxShieldError):
    """SQLite storage error."""


class VaultError(RxShieldError):
    """Vault encryption/decryption error."""


class PKIError(RxShieldError):
    """PKI-related error."""


class CertificateValidationError(PKIError):
    """Certificate is invalid, untrusted, expired, or malformed."""


class KeyUsageValidationError(CertificateValidationError):
    """Certificate does not satisfy required KeyUsage/EKU for the requested role."""


class RevokedCertificateError(PKIError):
    """Certificate has been revoked."""


class CryptoError(RxShieldError):
    """Generic cryptography operation failure."""


class SignatureVerificationError(CryptoError):
    """Signature verification failed."""


class NonceReplayError(CryptoError):
    """Nonce was already used (replay detected)."""


class TimestampSkewError(CryptoError):
    """Timestamp is too old or in the future (replay/time-skew)."""


class OTPVerificationError(CryptoError):
    """OTP binding failed (wrong OTP, missing OTP, or already redeemed)."""
