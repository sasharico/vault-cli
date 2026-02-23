from __future__ import annotations

"""
vault/crypto.py — Key derivation and symmetric encryption.

Security rationale
------------------
Problem: We cannot store passwords with the master password as the raw key.
         An attacker who obtains the vault file could brute-force the master
         password at GPU speeds (~billions of guesses/second for a raw hash).

Solution 1 — PBKDF2-HMAC-SHA256 (key derivation)
  • Derives a 256-bit Fernet key from (master_password + random 32-byte salt).
  • 600,000 iterations follows NIST SP 800-132 (2023) recommendation for
    PBKDF2-HMAC-SHA256, making each brute-force attempt take ~200 ms on
    commodity hardware — reducing a GPU attack from billions of guesses/sec
    to ~5/sec.
  • The salt is stored in plaintext in the vault; its purpose is to prevent
    pre-computation attacks (rainbow tables), not secrecy.

Solution 2 — Fernet symmetric encryption
  • Fernet = AES-128-CBC + HMAC-SHA256 (authenticated encryption).
  • Authenticated encryption means an attacker who modifies the ciphertext
    will get a cryptographic error, not silently corrupted data.
  • Every encrypt() call uses a fresh random IV; identical plaintexts produce
    different ciphertexts (IND-CPA security).

Attacks defended against
  • Offline brute-force of the vault file (PBKDF2 iteration cost)
  • Rainbow / pre-computation attacks (per-vault random KDF salt)
  • Ciphertext tampering / padding-oracle attacks (HMAC authentication)
  • IV-reuse / known-plaintext attacks (random IV per encryption)
"""

import os
import base64

from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

# NIST SP 800-132 (2023) recommended minimum for PBKDF2-HMAC-SHA256.
_PBKDF2_ITERATIONS = 600_000
_KEY_LENGTH = 32  # bytes → 256-bit key, base64-encoded to 44 bytes for Fernet


def generate_kdf_salt() -> bytes:
    """
    Generate a cryptographically random 32-byte salt for PBKDF2.

    Uses os.urandom() which reads from the OS CSPRNG (/dev/urandom on Unix,
    CryptGenRandom on Windows).  Never reuse this salt across vaults.
    """
    return os.urandom(_KEY_LENGTH)


def derive_fernet(master_password: str, salt: bytes) -> Fernet:
    """
    Derive a Fernet instance from the master password and KDF salt.

    Parameters
    ----------
    master_password : str
        The plaintext master password entered by the user.
    salt : bytes
        32 random bytes stored (in base64) inside the vault file.

    Returns
    -------
    Fernet
        Ready-to-use Fernet object for encrypt() / decrypt() calls.
    """
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=_KEY_LENGTH,
        salt=salt,
        iterations=_PBKDF2_ITERATIONS,
    )
    raw_key = kdf.derive(master_password.encode("utf-8"))
    # Fernet requires a URL-safe base64-encoded 32-byte key.
    fernet_key = base64.urlsafe_b64encode(raw_key)
    return Fernet(fernet_key)


def encrypt(fernet: Fernet, plaintext: str) -> str:
    """
    Encrypt a UTF-8 string and return a URL-safe base64 token string.

    Each call generates a fresh random 128-bit IV internally, so encrypting
    the same plaintext twice yields different ciphertexts.
    """
    token = fernet.encrypt(plaintext.encode("utf-8"))
    return token.decode("utf-8")


def decrypt(fernet: Fernet, token: str) -> str:
    """
    Decrypt a Fernet token and return the plaintext string.

    Raises
    ------
    cryptography.fernet.InvalidToken
        If the token is corrupted, tampered with, or the wrong key is used.
        Callers should catch this and treat it as an authentication failure.
    """
    plaintext = fernet.decrypt(token.encode("utf-8"))
    return plaintext.decode("utf-8")
