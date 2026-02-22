#!/usr/bin/env python3
"""
RxShield - Vault Module

Secure storage for encrypted private keys using PBKDF2-derived KEK and AES encryption.
Provides key encryption, decryption, and secure key management.

Author: Pawan Kumar Sah (https://github.com/Pawansah584)
License: MIT
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Optional, Union

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import padding as sym_padding

from .database import DatabaseManager
from .exceptions import VaultError

# SECURE CONSTANTS: These are no longer stored in the file to prevent metadata disclosure.
VAULT_VERSION = 4  # New binary version
VAULT_ITERATIONS = 310_000
VAULT_KDF = "PBKDF2HMAC-SHA256"
VAULT_CIPHER = "AES-256-CBC"


def _pkcs7_pad(data: bytes, block_size_bits: int = 128) -> bytes:
    padder = sym_padding.PKCS7(block_size_bits).padder()
    return padder.update(data) + padder.finalize()


def _pkcs7_unpad(padded: bytes, block_size_bits: int = 128) -> bytes:
    unpadder = sym_padding.PKCS7(block_size_bits).unpadder()
    return unpadder.update(padded) + unpadder.finalize()


@dataclass(frozen=True)
class EncryptedKeyFile:
    """
    Raw Binary Encrypted Private Key File.
    
    Format (Version 4):
    [1 Byte Version] + [16 Bytes Salt] + [16 Bytes IV] + [Variable Bytes Ciphertext]
    """
    version: int
    salt: bytes
    iv: bytes
    ciphertext: bytes

    def to_binary(self) -> bytes:
        """Serializes the key material into a raw binary blob without labels."""
        return bytes([self.version]) + self.salt + self.iv + self.ciphertext

    @staticmethod
    def from_binary(raw: bytes) -> "EncryptedKeyFile":
        """Deserializes raw binary based on fixed byte positions."""
        try:
            if len(raw) < 34:  # 1 (ver) + 16 (salt) + 16 (iv) + min 1 (ct)
                raise VaultError("Encrypted file is too small or corrupted.")

            version = int(raw[0])
            if version != VAULT_VERSION:
                raise VaultError(f"Unsupported binary vault version: {version}")

            salt = raw[1:17]
            iv = raw[17:33]
            ciphertext = raw[33:]

            return EncryptedKeyFile(
                version=version,
                salt=salt,
                iv=iv,
                ciphertext=ciphertext
            )
        except Exception as exc:
            raise VaultError(f"Failed to parse binary key material: {exc}") from exc


class Vault:
    """Vault for encrypting private keys at rest using raw binary blobs (v4)."""

    def __init__(self, db: Optional[DatabaseManager] = None) -> None:
        self.db = db or DatabaseManager()

    @staticmethod
    def derive_kek(passphrase: Union[str, bytes], salt: bytes) -> bytes:
        """Derive KEK using hardcoded iterations and KDF logic."""
        if isinstance(passphrase, str):
            pass_bytes = passphrase.encode("utf-8")
        else:
            pass_bytes = passphrase

        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=VAULT_ITERATIONS,
        )
        return kdf.derive(pass_bytes)

    def encrypt_private_key_pem_to_file(
        self,
        *,
        private_key_pem: bytes,
        out_path: Path,
        passphrase: str,
        actor_role: str = "System",
        operation: str = "VAULT_ENCRYPT_KEY",
        cert_serial: Optional[str] = None,
    ) -> None:
        """Encrypt PEM to a raw binary file (v4)."""
        try:
            salt = os.urandom(16)
            iv = os.urandom(16)
            kek = self.derive_kek(passphrase, salt)

            padded = _pkcs7_pad(private_key_pem, 128)
            cipher = Cipher(algorithms.AES(kek), modes.CBC(iv))
            encryptor = cipher.encryptor()
            ciphertext = encryptor.update(padded) + encryptor.finalize()

            ekf = EncryptedKeyFile(
                version=VAULT_VERSION,
                salt=salt,
                iv=iv,
                ciphertext=ciphertext
            )
            
            # Write raw binary to disk
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_bytes(ekf.to_binary())

            self.db.log_audit(
                actor_role=actor_role,
                operation=operation,
                status="SUCCESS",
                cert_serial=cert_serial,
                details=f"Secure binary keyfile written to {out_path.as_posix()}",
            )
        except Exception as exc:
            self.db.log_audit(
                actor_role=actor_role,
                operation=operation,
                status="FAIL",
                cert_serial=cert_serial,
                details=str(exc),
            )
            raise VaultError(str(exc)) from exc

    def decrypt_private_key_pem_from_file(
        self,
        *,
        enc_path: Path,
        passphrase: str,
        actor_role: str = "System",
        operation: str = "VAULT_DECRYPT_KEY",
        cert_serial: Optional[str] = None,
    ) -> bytes:
        """Decrypt private key PEM from raw binary file (v4)."""
        try:
            if not enc_path.exists():
                raise VaultError(f"Key file not found: {enc_path}")
            
            # Load raw binary
            ekf = EncryptedKeyFile.from_binary(enc_path.read_bytes())
            kek = self.derive_kek(passphrase, ekf.salt)

            try:
                cipher = Cipher(algorithms.AES(kek), modes.CBC(ekf.iv))
                decryptor = cipher.decryptor()
                padded = decryptor.update(ekf.ciphertext) + decryptor.finalize()
                pem = _pkcs7_unpad(padded, 128)
            except Exception:
                # Obfuscated error message to prevent padding oracle insight
                raise VaultError("Failed to decrypt key material (wrong passphrase or corrupted file).")

            self.db.log_audit(
                actor_role=actor_role,
                operation=operation,
                status="SUCCESS",
                cert_serial=cert_serial,
                details=f"Decrypted binary key from {enc_path.as_posix()}",
            )
            return pem
        except Exception as exc:
            self.db.log_audit(
                actor_role=actor_role,
                operation=operation,
                status="FAIL",
                cert_serial=cert_serial,
                details=str(exc),
            )
            raise VaultError(str(exc)) from exc

    def load_private_key_object(
        self,
        *,
        enc_path: Path,
        passphrase: str,
        actor_role: str = "System",
        operation: str = "VAULT_LOAD_KEYOBJ",
        cert_serial: Optional[str] = None,
    ):
        """Decrypt and load a cryptography private key object from binary storage."""
        try:
            pem = self.decrypt_private_key_pem_from_file(
                enc_path=enc_path,
                passphrase=passphrase,
                actor_role=actor_role,
                operation="VAULT_DECRYPT_KEY",
                cert_serial=cert_serial,
            )
            key = serialization.load_pem_private_key(pem, password=None)
            return key
        except Exception as exc:
            raise VaultError(str(exc)) from exc 
VaultManager = Vault