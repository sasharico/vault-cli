# VaultCLI

A secure, fully offline command-line password manager written in Python.
All credentials are encrypted at rest with authenticated symmetric encryption.
Access is gated by a bcrypt-hashed master password with brute-force rate
limiting.  No data ever leaves your machine.
---

## Table of Contents

1. [Features](#features)
2. [Security Architecture](#security-architecture)
3. [Attack Surface & Defences](#attack-surface--defences)
4. [Installation](#installation)
5. [Usage](#usage)
6. [Data Files](#data-files)
7. [Libraries & Why They Were Chosen](#libraries--why-they-were-chosen)
8. [Project Layout](#project-layout)

---

## Features

| Feature | Detail |
|---|---|
| Master password | bcrypt-hashed (rounds=12), never stored in plaintext |
| Credential encryption | Fernet (AES-128-CBC + HMAC-SHA256) |
| Storage | Local encrypted JSON file (`~/.vaultcli/vault.json`) |
| Add / Retrieve / Update / Delete | Full CRUD for service entries |
| List services | Shows names and timestamps — passwords always masked |
| Password generator | CSPRNG-backed, user-configurable length & character classes |
| Password strength checker | 4-level rating with specific issue explanations |
| Audit log | Plain-text append-only log at `~/.vaultcli/audit.log` |
| Brute-force rate limiting | Lock for 30 s after 5 consecutive failed logins |
| Clipboard copy | Copies password without displaying it |
| Reveal & clear | Password shown on request; terminal cleared afterwards |

---

## Security Architecture

### 1. Master Password — bcrypt

```
User types master password
        │
        ▼
bcrypt.hashpw(password, gensalt(rounds=12))
        │
        ▼
Hash string stored in vault.json
(master password never touches disk)
```

**Why bcrypt?**  bcrypt is purpose-built for password hashing.  It is
deliberately slow (2^12 ≈ 4,096 internal Blowfish iterations ≈ 250 ms per
verification on modern hardware) and automatically embeds a 128-bit random
salt in the hash string.  Unlike SHA-256 or MD5, bcrypt cannot be
accelerated proportionally with GPU hardware because its memory-access
pattern defeats parallelism.

The `rounds` parameter is stored inside the hash string, so future upgrades
to a higher cost factor require only re-hashing on next successful login
(not implemented in this version, but the architecture supports it).

### 2. Encryption Key Derivation — PBKDF2-HMAC-SHA256

```
Master password  +  Random 32-byte KDF salt (stored in vault.json)
        │
        ▼
PBKDF2-HMAC-SHA256 (600,000 iterations)  ← NIST SP 800-132 (2023)
        │
        ▼
256-bit derived key  →  base64url-encode  →  Fernet key
```

The encryption key is **never stored**.  It is re-derived from the master
password on every login and exists only in memory for the duration of the
session.  The KDF salt is public (stored in plaintext); its purpose is
uniqueness, not secrecy — it prevents pre-computed (rainbow table) attacks.

600,000 iterations means each brute-force guess against the vault file
costs ~200 ms on commodity hardware, reducing a GPU attack from billions
of guesses per second to roughly 5 per second.

### 3. Symmetric Encryption — Fernet

```
Plaintext credential (username or password)
        │
        ▼
Fernet.encrypt()
  ├── Fresh random 128-bit IV (per call)
  ├── AES-128-CBC encryption
  └── HMAC-SHA256 authentication tag
        │
        ▼
URL-safe base64 token stored in vault.json
```

Fernet is an **authenticated encryption** scheme.  This means:

- **Confidentiality**: AES-128-CBC prevents reading the plaintext.
- **Integrity**: The HMAC-SHA256 tag detects any modification to the
  ciphertext — an attacker who flips bits in the vault file will get a
  `InvalidToken` error, not silently corrupted data.
- **IND-CPA security**: A fresh random IV on every `encrypt()` call means
  encrypting the same password twice produces different ciphertexts,
  preventing an attacker from learning which entries share the same password.

### 4. Brute-Force Rate Limiting

```
Failed login attempt recorded in ~/.vaultcli/lockout.json
        │
        ├── attempts < 5  →  warn user, show remaining attempts
        └── attempts >= 5 →  set lockout_until = now + 30 s
                              log ACCOUNT_LOCKED in audit log
                              return immediately (no bcrypt call)
```

The lockout state is persisted to disk so **restarting the process does not
bypass the lockout**.  The check happens *before* bcrypt verification so
that even bcrypt's intentional 250 ms delay cannot be used to fingerprint
lockout state timing.

### 5. Audit Log

Every action is appended as a single plain-text line:

```
[2025-11-01 14:32:07 UTC] LOGIN_SUCCESS
[2025-11-01 14:33:21 UTC] PASSWORD_ADDED | service='github'
[2025-11-01 14:35:00 UTC] PASSWORD_RETRIEVED | service='github'
[2025-11-01 14:35:04 UTC] PASSWORD_COPIED | service='github'
[2025-11-01 15:01:00 UTC] LOGIN_FAILURE | attempt=1
[2025-11-01 15:01:05 UTC] LOGIN_FAILURE | attempt=2
[2025-11-01 15:01:10 UTC] ACCOUNT_LOCKED | Too many failed attempts — 30-second lockout started
```

The log is intentionally **not encrypted**.  Audit logs must remain readable
even if the master password is lost (e.g. during incident response).  The
log contains no credentials — only timestamps, action types, and service
names.

### 6. Password Generator — CSPRNG

The generator uses Python's `secrets` module, which reads from the OS
kernel's CSPRNG (`/dev/urandom` on Linux/macOS, `CryptGenRandom` on
Windows).  This is fundamentally different from `random.random()` or
`random.randint()`, which use a Mersenne Twister seeded from system time —
a predictable source that an attacker who knows the approximate generation
timestamp could reverse.

To guarantee at least one character from each selected class:
1. One character is picked from each class with `secrets.choice()`.
2. Remaining positions are filled from the combined charset.
3. The list is shuffled with `random.SystemRandom()` (also CSPRNG-backed)
   so required characters are not always at predictable positions.

### 7. Password Strength Checker

Passwords are scored 0–4 before storage:

| Score | Rating | Criteria |
|---|---|---|
| 0–1 | Weak | < 8 chars, or < 2 character classes |
| 2 | Fair | 8+ chars, 2–3 classes, no penalties |
| 3 | Strong | 12+ chars, 3+ classes |
| 4 | Very Strong | 16+ chars, all 4 classes |

Penalties are applied for: appearance in the common-password list, three or
more consecutive repeated characters, and sequential patterns (`abc`,
`1234`, etc.).

Weak or Fair passwords trigger a warning and require explicit confirmation
before being stored.  The user is always offered the generator as an
alternative.

### 8. Password Visibility Controls

- Passwords are **never printed** during normal retrieval — only copied to
  clipboard.
- If the user explicitly requests "Reveal password", it is shown in a
  bordered panel.
- After the user presses Enter, `os.system("clear")` clears the terminal,
  removing the password from scroll history.
- Every retrieval, copy, and reveal is logged separately in the audit log.

---

## Attack Surface & Defences

| Attack | Defence |
|---|---|
| Vault file stolen from disk | Fernet encryption (AES-128-CBC + HMAC-SHA256); key never stored |
| Master password brute-force (offline) | PBKDF2 (600k iterations) slows each guess to ~200 ms |
| Master password brute-force (interactive) | 5-attempt lockout, 30-second cooldown, persisted to disk |
| Pre-computation / rainbow tables | Random per-vault KDF salt; bcrypt per-hash embedded salt |
| Ciphertext tampering | HMAC-SHA256 tag on every Fernet token |
| Weak master password | Strength checker with explicit confirmation gate |
| Weak stored passwords | Per-entry strength check before save |
| Predictable generated passwords | `secrets` / `os.urandom` CSPRNG, not Mersenne Twister |
| Password visible in terminal history | `getpass` for all password input; `clear` after reveal |
| Credential stuffing with common passwords | Known-password list check in strength scorer |
| Silent data corruption | Fernet `InvalidToken` on tampered ciphertext |
| Lockout bypass via process restart | Lockout state persisted to `~/.vaultcli/lockout.json` |
| Undetected unauthorised access | Append-only audit log with every action timestamped |
| Half-written vault on crash | Atomic write: temp file → `os.replace()` |
| World-readable vault file | `~/.vaultcli/` created with mode `0700`; files with `0600` |

---

## Installation

### Prerequisites

- Python 3.9 or later
- `pip` (or `pip3`)

### Steps

```bash
# 1. Clone or download the project
git clone https://github.com/you/vaultcli.git
cd vaultcli

# 2. (Recommended) Create a virtual environment
python3 -m venv .venv
source .venv/bin/activate       # Windows: .venv\Scripts\activate

# 3. Install dependencies
pip install -r requirements.txt

# 4. Run
python vaultcli.py
```

**Linux clipboard support** requires `xclip` or `xsel`:

```bash
sudo apt install xclip     # Debian / Ubuntu
sudo dnf install xclip     # Fedora
```

If clipboard support is unavailable, VaultCLI degrades gracefully — all
other features continue to work.

---

## Usage

```
python vaultcli.py
```

On first run, VaultCLI creates `~/.vaultcli/` and prompts you to set a
master password.  On subsequent runs it prompts for your master password to
unlock the vault.

### Main Menu

```
[1]  Add new password
[2]  Retrieve / copy password
[3]  Update password
[4]  Delete password
[5]  List all services
[6]  Generate password
[7]  View audit log
─────────────────────────
[8]  Logout
[0]  Exit
```

### Common Workflows

**Store a password**
```
Select option: 1
Service name: github
Username / email: alice@example.com
Password (hidden):          ← typed, not echoed
  Strength: ████░░  Fair (2/4)
  Issues: No special characters
  → Consider using the built-in password generator
Proceed anyway? [y/N]: y
✓ Password for 'github' saved.
```

**Retrieve a password**
```
Select option: 2
Search service name: git
  Found: github

  Service : github
  Username: alice@example.com
  Password: ●●●●●●●●

✓ Password copied to clipboard.
⚠ Remember to clear your clipboard after use.

Reveal password on screen? [y/N]:
```

**Generate a strong password**
```
Select option: 6
Password length [16]:
Uppercase letters (A-Z) [Y/n]:
Lowercase letters (a-z) [Y/n]:
Numbers (0-9) [Y/n]:
Special characters [Y/n]:

╭──── Generated Password ────╮
│  qX#7mK!vL2@nP9wR          │
│  Length: 16  Entropy: ≈105 bits │
╰────────────────────────────╯

✓ Copied to clipboard.
Save this password as a new entry? [Y/n]:
```

---

## Data Files

All files are stored in `~/.vaultcli/` (created with mode `0700`).

| File | Mode | Contents |
|---|---|---|
| `vault.json` | `0600` | bcrypt hash, KDF salt, encrypted credentials |
| `audit.log` | default | Plaintext action log |
| `lockout.json` | default | Brute-force lockout state |

**Backup**: Copy `~/.vaultcli/vault.json` to a secure location.  Without
your master password the file cannot be decrypted.

**Migration / export**: Not yet implemented.  The JSON structure is
documented in `vault/storage.py` if you need to build a migration tool.

---

## Libraries & Why They Were Chosen

### `bcrypt` ≥ 4.0

**Purpose**: Master password hashing.

**Why not SHA-256 / SHA-512?** General-purpose hashes are designed to be
*fast*.  SHA-256 can be computed at billions of hashes per second on a GPU,
making offline dictionary attacks trivial.  bcrypt is deliberately slow,
memory-access-bound (resistant to GPU parallelism), and includes an
adjustable cost factor so the work can be increased as hardware improves.

### `cryptography` ≥ 41.0 (PyCA)

**Purpose**: Fernet encryption and PBKDF2-HMAC-SHA256 key derivation.

**Why not PyCryptodome / manual AES?** The PyCA `cryptography` library is
the de-facto standard for Python cryptography.  It uses OpenSSL under the
hood (FIPS-validated implementations), has an active security-focused
maintainer team, and makes it nearly impossible to misuse primitives —
e.g., Fernet handles IV generation, padding, and MAC verification
automatically, eliminating an entire class of implementation bugs
(padding-oracle attacks, IV reuse, MAC-then-encrypt ordering mistakes).

### `rich` ≥ 13.0

**Purpose**: Terminal UI (panels, tables, coloured output, prompts).

**Why**: Rich provides a polished, accessible interface without any
external system dependencies.  It renders correctly across macOS, Linux,
and Windows terminals and handles ANSI escape codes safely.

### `pyperclip` ≥ 1.8

**Purpose**: Cross-platform clipboard access.

**Why**: Copying a password to the clipboard avoids displaying it in the
terminal entirely.  `pyperclip` is a thin, widely-trusted wrapper around
platform clipboard APIs (`pbcopy`/`pbpaste` on macOS, `xclip`/`xsel` on
Linux, `win32clipboard` on Windows).  VaultCLI degrades gracefully if
`pyperclip` is not installed or no clipboard daemon is running.

### `secrets` (stdlib)

**Purpose**: Cryptographically secure password generation.

**Why not `random`?** Python's `random` module uses a Mersenne Twister PRNG
seeded from system time.  Its output is deterministic and predictable given
the seed.  `secrets` reads directly from the OS CSPRNG (`os.urandom`),
making it suitable for generating security tokens and passwords.

---

## Project Layout

```
password-manager/
├── vaultcli.py          Entry point — dependency check, launch UI
├── requirements.txt
├── README.md
└── vault/
    ├── __init__.py      Package docstring
    ├── auth.py          bcrypt hashing, rate-limit state machine
    ├── crypto.py        PBKDF2 key derivation, Fernet encrypt/decrypt
    ├── storage.py       Encrypted JSON vault, CRUD operations
    ├── generator.py     CSPRNG password generator, entropy estimate
    ├── strength.py      Heuristic strength scorer (4 levels)
    ├── audit.py         Append-only plain-text audit log
    └── ui.py            Rich terminal menus, all user interaction
```

---

## Limitations & Future Work

- **Single vault**: One vault file per user.  Multi-vault support would
  require a vault-selector at startup.
- **No master password change**: Changing the master password requires
  re-encrypting every entry with a new derived key.  This is architecturally
  straightforward but not yet implemented.
- **No sync**: VaultCLI is intentionally offline-only.  Cloud sync would
  require a separate encrypted transport layer.
- **Audit log not tamper-evident**: A privileged attacker could truncate the
  log.  Making it tamper-evident would require a hash chain or WORM storage,
  which is out of scope for a local CLI tool.
- **Common password list**: The bundled list is a curated sample.  For
  production use, replace it with the full HaveIBeenPwned SHA-1 hash list
  and use k-anonymity queries against the API.

---

## Licence

MIT — see `LICENSE` for details.
