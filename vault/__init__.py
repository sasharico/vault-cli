"""
VaultCLI — secure command-line password manager.

Package layout
--------------
auth.py      bcrypt master-password hashing + brute-force rate limiting
crypto.py    PBKDF2 key derivation + Fernet symmetric encryption
storage.py   Encrypted JSON vault with CRUD helpers
generator.py Cryptographically secure password generator
strength.py  Password strength scorer
audit.py     Append-only plain-text audit log
ui.py        Rich terminal menu-driven interface
"""
