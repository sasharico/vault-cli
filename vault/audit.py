from __future__ import annotations

"""
vault/audit.py — Append-only plain-text audit log.

Security rationale
------------------
Purpose of an audit log
  An audit log creates an accountability trail: it records *what* happened,
  *when*, and to *which resource* — without recording sensitive values.
  It enables:
    • Detection of unauthorised access (unusual login times, unknown services).
    • Forensic reconstruction after a suspected breach.
    • Self-auditing: users can see every action ever taken on their vault.

Why plaintext (not encrypted)?
  Audit logs must remain readable even if the vault master password is lost.
  Encrypting the log with the same key as the vault defeats this goal — a
  forgotten password would make the breach timeline unrecoverable.  The log
  contains no secrets (only action types, timestamps, and service *names*).

Why append-only?
  We open the file in append mode ('a') so each write adds a line without
  touching existing entries.  This makes accidental or malicious truncation
  of past entries harder (though not impossible without OS-level enforcement
  such as Linux's APPEND inode flag — which is out of scope for a CLI tool).

Log format
----------
Each entry is a single line:
  [YYYY-MM-DD HH:MM:SS UTC] ACTION | service=<name> | detail=<value>

Attacks / threats defended against
  • Silent unauthorised access  (every retrieval is logged)
  • Undetected brute-force      (every failed login attempt is logged)
  • Insider threat              (additions, updates, deletions are logged)
"""

import os
from datetime import datetime, timezone

_BASE_DIR = os.path.join(os.path.expanduser("~"), ".vaultcli")
DEFAULT_LOG_PATH = os.path.join(_BASE_DIR, "audit.log")


class AuditLog:
    """Append-only audit log backed by a plain-text file."""

    def __init__(self, log_path: str = DEFAULT_LOG_PATH) -> None:
        self.log_path = log_path

    # ------------------------------------------------------------------ #
    # Internal helpers                                                     #
    # ------------------------------------------------------------------ #

    def _write(
        self,
        action: str,
        service: str | None = None,
        detail: str | None = None,
    ) -> None:
        """Append a single log line."""
        os.makedirs(_BASE_DIR, mode=0o700, exist_ok=True)
        timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        parts = [f"[{timestamp}]", action]
        if service:
            parts.append(f"service={service!r}")
        if detail:
            parts.append(detail)
        line = " | ".join(parts) + "\n"
        with open(self.log_path, "a", encoding="utf-8") as fh:
            fh.write(line)

    # ------------------------------------------------------------------ #
    # Public log methods (one per auditable event)                        #
    # ------------------------------------------------------------------ #

    def log_vault_created(self) -> None:
        self._write("VAULT_CREATED")

    def log_login_success(self) -> None:
        self._write("LOGIN_SUCCESS")

    def log_login_failure(self, attempt_number: int) -> None:
        self._write("LOGIN_FAILURE", detail=f"attempt={attempt_number}")

    def log_lockout_triggered(self) -> None:
        self._write(
            "ACCOUNT_LOCKED",
            detail="Too many failed attempts — 30-second lockout started",
        )

    def log_lockout_blocked(self, seconds_remaining: int) -> None:
        self._write(
            "LOGIN_BLOCKED",
            detail=f"Vault locked — {seconds_remaining}s remaining",
        )

    def log_logout(self) -> None:
        self._write("LOGOUT")

    def log_password_added(self, service: str) -> None:
        self._write("PASSWORD_ADDED", service=service)

    def log_password_retrieved(self, service: str) -> None:
        self._write("PASSWORD_RETRIEVED", service=service)

    def log_password_revealed(self, service: str) -> None:
        self._write("PASSWORD_REVEALED", service=service)

    def log_password_copied(self, service: str) -> None:
        self._write("PASSWORD_COPIED", service=service)

    def log_password_updated(self, service: str) -> None:
        self._write("PASSWORD_UPDATED", service=service)

    def log_password_deleted(self, service: str) -> None:
        self._write("PASSWORD_DELETED", service=service)

    def log_password_generated(self, service: str | None = None) -> None:
        self._write("PASSWORD_GENERATED", service=service)

    def log_services_listed(self) -> None:
        self._write("SERVICES_LISTED")

    def log_audit_viewed(self) -> None:
        self._write("AUDIT_LOG_VIEWED")

    # ------------------------------------------------------------------ #
    # Reading                                                              #
    # ------------------------------------------------------------------ #

    def read_lines(self, last_n: int = 100) -> list[str]:
        """Return the last *last_n* lines of the audit log."""
        if not os.path.isfile(self.log_path):
            return []
        with open(self.log_path, "r", encoding="utf-8") as fh:
            lines = fh.readlines()
        return lines[-last_n:] if len(lines) > last_n else lines

    def total_lines(self) -> int:
        """Return the total number of log entries."""
        if not os.path.isfile(self.log_path):
            return 0
        with open(self.log_path, "r", encoding="utf-8") as fh:
            return sum(1 for _ in fh)
