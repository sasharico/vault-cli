from __future__ import annotations

"""
vault/storage.py — Encrypted JSON vault with CRUD operations.

Security rationale
------------------
Data at rest
  • Only the username and password fields are encrypted (per-field Fernet).
  • Metadata (service name, timestamps) is stored in plaintext — it is not
    sensitive and keeping it readable avoids decrypting the entire file just
    to list services.
  • The vault file is created with mode 0o600 (owner read/write only) and
    lives in ~/.vaultcli/ which is created with mode 0o700.
  • The KDF salt is stored in plaintext in the vault.  Its purpose is
    uniqueness (prevents pre-computation), not secrecy.
  • The bcrypt master-hash is the only authentication credential stored;
    the master password itself never touches disk.

Atomicity
  • Saves are written to a temp file then os.replace()'d into place so a
    crash mid-write cannot produce a half-written (unreadable) vault.

Vault JSON schema
-----------------
{
  "master_hash": "<bcrypt string>",
  "kdf_salt":    "<base64-encoded 32 bytes>",
  "entries": {
    "<service>": {
      "username":   "<Fernet token>",
      "password":   "<Fernet token>",
      "created_at": "<ISO-8601 timestamp>",
      "updated_at": "<ISO-8601 timestamp>"
    }
  }
}
"""

import base64
import json
import os
from datetime import datetime, timezone
from typing import Optional

from cryptography.fernet import Fernet

from vault.auth import hash_master_password
from vault.crypto import decrypt, derive_fernet, encrypt, generate_kdf_salt

# --------------------------------------------------------------------------- #
# Paths                                                                        #
# --------------------------------------------------------------------------- #
_BASE_DIR = os.path.join(os.path.expanduser("~"), ".vaultcli")
DEFAULT_VAULT_PATH = os.path.join(_BASE_DIR, "vault.json")


def _ensure_base_dir() -> None:
    """Create ~/.vaultcli with restricted permissions if it does not exist."""
    os.makedirs(_BASE_DIR, mode=0o700, exist_ok=True)


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


# --------------------------------------------------------------------------- #
# VaultStorage                                                                 #
# --------------------------------------------------------------------------- #

class VaultStorage:
    """
    Manages the encrypted vault file.

    Typical lifecycle
    -----------------
    First run  : VaultStorage() → initialize(master_password)
    Later runs : VaultStorage() → load(master_password) → CRUD calls → _save()
    """

    def __init__(self, vault_path: str = DEFAULT_VAULT_PATH) -> None:
        self.vault_path = vault_path
        self._fernet: Optional[Fernet] = None
        self._data: Optional[dict] = None  # in-memory vault state

    # ------------------------------------------------------------------ #
    # Existence check                                                      #
    # ------------------------------------------------------------------ #

    @property
    def exists(self) -> bool:
        """True when a vault file is present on disk."""
        return os.path.isfile(self.vault_path)

    # ------------------------------------------------------------------ #
    # Initialisation (first run)                                          #
    # ------------------------------------------------------------------ #

    def initialize(self, master_password: str) -> None:
        """
        Create a new, empty vault protected by master_password.

        Generates a fresh KDF salt, hashes the master password with bcrypt,
        derives the Fernet key, and writes the vault file to disk.
        """
        _ensure_base_dir()
        salt = generate_kdf_salt()
        self._fernet = derive_fernet(master_password, salt)
        self._data = {
            "master_hash": hash_master_password(master_password),
            "kdf_salt": base64.b64encode(salt).decode("utf-8"),
            "entries": {},
        }
        self._save()

    # ------------------------------------------------------------------ #
    # Loading (subsequent runs)                                           #
    # ------------------------------------------------------------------ #

    def get_master_hash(self) -> str:
        """Read the bcrypt hash from the vault file without fully loading it."""
        with open(self.vault_path, "r") as fh:
            raw = json.load(fh)
        return raw["master_hash"]

    def load(self, master_password: str) -> None:
        """
        Unlock the vault with the verified master password.

        Derives the Fernet key from the stored KDF salt.  Should only be
        called after bcrypt verification succeeds (auth.verify_master_password).
        """
        with open(self.vault_path, "r") as fh:
            self._data = json.load(fh)
        salt = base64.b64decode(self._data["kdf_salt"])
        self._fernet = derive_fernet(master_password, salt)

    # ------------------------------------------------------------------ #
    # Persistence                                                          #
    # ------------------------------------------------------------------ #

    def _save(self) -> None:
        """
        Write vault state to disk atomically.

        Writes to a .tmp file first, then os.replace() to the real path so
        a crash cannot produce a half-written vault.
        """
        _ensure_base_dir()
        tmp_path = self.vault_path + ".tmp"
        with open(tmp_path, "w") as fh:
            json.dump(self._data, fh, indent=2)
        # Restrict to owner-only before moving into place.
        os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, self.vault_path)

    # ------------------------------------------------------------------ #
    # CRUD operations                                                      #
    # ------------------------------------------------------------------ #

    def add_entry(self, service: str, username: str, password: str) -> None:
        """Encrypt and store a new credential entry."""
        self._require_unlocked()
        now = _now_iso()
        self._data["entries"][service] = {
            "username": encrypt(self._fernet, username),
            "password": encrypt(self._fernet, password),
            "created_at": now,
            "updated_at": now,
        }
        self._save()

    def get_entry(self, service: str) -> Optional[dict]:
        """
        Decrypt and return one entry, or None if the service is not found.

        The returned dict contains plaintext username and password — handle
        carefully and never log it.
        """
        self._require_unlocked()
        entry = self._data["entries"].get(service)
        if entry is None:
            return None
        return {
            "service": service,
            "username": decrypt(self._fernet, entry["username"]),
            "password": decrypt(self._fernet, entry["password"]),
            "created_at": entry["created_at"],
            "updated_at": entry["updated_at"],
        }

    def update_entry(
        self,
        service: str,
        username: Optional[str] = None,
        password: Optional[str] = None,
    ) -> bool:
        """Update username and/or password for an existing entry."""
        self._require_unlocked()
        entry = self._data["entries"].get(service)
        if entry is None:
            return False
        if username is not None:
            entry["username"] = encrypt(self._fernet, username)
        if password is not None:
            entry["password"] = encrypt(self._fernet, password)
        entry["updated_at"] = _now_iso()
        self._save()
        return True

    def delete_entry(self, service: str) -> bool:
        """Remove an entry from the vault."""
        self._require_unlocked()
        if service not in self._data["entries"]:
            return False
        del self._data["entries"][service]
        self._save()
        return True

    def service_exists(self, service: str) -> bool:
        self._require_unlocked()
        return service in self._data["entries"]

    def list_services(self) -> list[str]:
        """Return all service names (plaintext — not sensitive)."""
        self._require_unlocked()
        return sorted(self._data["entries"].keys())

    def search_services(self, query: str) -> list[str]:
        """Case-insensitive substring search over service names."""
        self._require_unlocked()
        q = query.lower()
        return sorted(s for s in self._data["entries"] if q in s.lower())

    def entry_count(self) -> int:
        self._require_unlocked()
        return len(self._data["entries"])

    # ------------------------------------------------------------------ #
    # Internal helpers                                                     #
    # ------------------------------------------------------------------ #

    def _require_unlocked(self) -> None:
        if self._fernet is None or self._data is None:
            raise RuntimeError("Vault is not unlocked.  Call load() first.")
