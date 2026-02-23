#!/usr/bin/env python3
"""
VaultCLI — Secure command-line password manager.

Usage
-----
    python vaultcli.py

Data is stored in ~/.vaultcli/:
    vault.json    — encrypted credential store
    audit.log     — plaintext action log
    lockout.json  — brute-force rate-limit state
"""

import sys


def _check_dependencies() -> None:
    """Fail fast with a helpful message if required packages are missing."""
    missing: list[str] = []
    for pkg in ("bcrypt", "cryptography", "rich"):
        try:
            __import__(pkg)
        except ImportError:
            missing.append(pkg)
    if missing:
        print("Missing required packages:", ", ".join(missing))
        print("Install them with:  pip install -r requirements.txt")
        sys.exit(1)


def main() -> None:
    _check_dependencies()

    from vault.ui import VaultUI

    ui = VaultUI()
    try:
        ui.run()
    except KeyboardInterrupt:
        # Ctrl-C at any prompt — exit cleanly without a traceback.
        print("\n\nInterrupted.  Vault locked.")
        sys.exit(0)


if __name__ == "__main__":
    main()
