from __future__ import annotations

"""
vault/auth.py — Master password hashing and brute-force rate limiting.

Security rationale
------------------
Problem 1 — Password storage
  Storing the master password in plaintext (or with a fast hash like MD5/SHA)
  means a single file-system breach exposes every stored credential.

Solution — bcrypt
  • bcrypt was designed specifically for password hashing.  It is adaptive:
    the 'rounds' parameter increases the work factor as hardware improves.
  • rounds=12 means 2^12 = 4,096 iterations of the internal Blowfish setup,
    taking ~250 ms on modern hardware — fast enough for interactive login,
    slow enough to make bulk offline cracking infeasible.
  • bcrypt automatically embeds a 128-bit random salt in the hash string,
    so even identical master passwords produce different hashes.
  • We never store or log the plaintext master password anywhere.

Problem 2 — Brute-force / credential stuffing
  Without rate limiting an attacker can run a dictionary attack locally
  (since the vault file is available offline) or hammer the CLI interactively.

Solution — Persistent rate limiting
  • After MAX_ATTEMPTS (5) consecutive failures the vault locks for
    LOCKOUT_DURATION (30 s).
  • State is written to a JSON file on disk so a process restart cannot
    bypass the lockout.  The file stores only a timestamp and a counter —
    no credentials.
  • Successful login resets the counter immediately.
  • Every failed attempt and every lockout event is written to the audit log.

Attacks defended against
  • Offline dictionary / brute-force attacks (bcrypt cost factor)
  • Rainbow table attacks (bcrypt per-hash embedded salt)
  • Interactive brute-force / credential stuffing (persistent rate limiting)
  • Process-restart lockout bypass (disk-persisted lockout state)
"""

import json
import os
import time

import bcrypt

# Configuration
MAX_ATTEMPTS: int = 5           # failed logins before lockout
LOCKOUT_DURATION: int = 30      # seconds the vault stays locked
BCRYPT_ROUNDS: int = 12         # cost factor (OWASP minimum recommendation)

# Located in the same hidden directory as the vault and audit log.
_BASE_DIR = os.path.join(os.path.expanduser("~"), ".vaultcli")
LOCKOUT_FILE = os.path.join(_BASE_DIR, "lockout.json")


# Password hashing

def hash_master_password(password: str) -> str:
    """
    Hash the master password with bcrypt and return the hash string.

    The returned string includes the algorithm, cost factor, and salt — it is
    self-contained and safe to store as a plain string.
    """
    salt = bcrypt.gensalt(rounds=BCRYPT_ROUNDS)
    hashed = bcrypt.hashpw(password.encode("utf-8"), salt)
    return hashed.decode("utf-8")


def verify_master_password(password: str, hashed: str) -> bool:
    """
    Verify a candidate password against a stored bcrypt hash.

    Uses a constant-time comparison internally to prevent timing attacks.
    Returns True only if the password matches.
    """
    try:
        return bcrypt.checkpw(password.encode("utf-8"), hashed.encode("utf-8"))
    except Exception:
        return False

 
# Rate limiting (persistent across process restarts) 

def _read_lockout_state() -> dict:
    """Load the lockout state from disk, returning defaults if missing."""
    if not os.path.exists(LOCKOUT_FILE):
        return {"attempts": 0, "lockout_until": None}
    try:
        with open(LOCKOUT_FILE, "r") as fh:
            return json.load(fh)
    except (json.JSONDecodeError, OSError):
        return {"attempts": 0, "lockout_until": None}


def _write_lockout_state(state: dict) -> None:
    """Persist the lockout state to disk atomically."""
    os.makedirs(_BASE_DIR, mode=0o700, exist_ok=True)
    tmp = LOCKOUT_FILE + ".tmp"
    with open(tmp, "w") as fh:
        json.dump(state, fh)
    os.replace(tmp, LOCKOUT_FILE)  # atomic on POSIX


def check_lockout() -> tuple[bool, int]:
    """
    Check whether the vault is currently locked out.

    Returns
    -------
    (is_locked, seconds_remaining)
        is_locked        : True if the vault is locked.
        seconds_remaining: How many seconds until the lockout expires (0 if not locked).
    """
    state = _read_lockout_state()
    lockout_until = state.get("lockout_until")
    if lockout_until is None:
        return False, 0
    remaining = int(lockout_until - time.time())
    if remaining > 0:
        return True, remaining
    # Lockout has expired — reset automatically.
    _write_lockout_state({"attempts": 0, "lockout_until": None})
    return False, 0


def record_failed_attempt() -> tuple[int, bool]:
    """
    Increment the failed-attempt counter.

    Returns
    -------
    (attempt_number, just_locked)
        attempt_number : The current consecutive failure count (1-based).
        just_locked    : True if this attempt triggered a new lockout.
    """
    state = _read_lockout_state()
    state["attempts"] = state.get("attempts", 0) + 1
    just_locked = False
    if state["attempts"] >= MAX_ATTEMPTS:
        state["lockout_until"] = time.time() + LOCKOUT_DURATION
        just_locked = True
    _write_lockout_state(state)
    return state["attempts"], just_locked


def reset_failed_attempts() -> None:
    """Clear the failure counter after a successful login."""
    _write_lockout_state({"attempts": 0, "lockout_until": None})
