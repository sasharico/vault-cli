from __future__ import annotations

"""
vault/generator.py — Cryptographically secure password generator.

Security rationale
------------------
Problem
  Passwords generated with a predictable PRNG (e.g. Python's random module,
  which uses a Mersenne Twister seeded from system time) can be reconstructed
  by an attacker who knows the approximate generation time, reducing the
  effective search space from 2^128 to seconds of Unix timestamps.

Solution — secrets module
  • secrets.choice() and secrets.token_bytes() use os.urandom(), which reads
    from the kernel CSPRNG (/dev/urandom on Linux/macOS, CryptGenRandom on
    Windows).  The entropy pool is seeded from hardware events (interrupt
    timing, thermal noise, etc.) and is considered cryptographically secure.
  • random.SystemRandom (used only for shuffling) also reads os.urandom()
    internally — it is safe for this purpose.

Guaranteed character-class inclusion
  Naively picking N characters from a combined charset may (with low
  probability) miss a required class.  To guarantee at least one character
  from every selected class we:
    1. Pick one character from each required class.
    2. Fill the remainder from the full combined charset.
    3. Shuffle with random.SystemRandom (os.urandom-backed) so required
       characters are not always at predictable positions.
  This avoids the bias introduced by rejection sampling (regenerate if
  requirements not met) which could, in theory, leak information about which
  positions hold required characters.

Attacks defended against
  • Predictable password generation (CSPRNG instead of Mersenne Twister)
  • Biased character positions (SystemRandom shuffle after construction)
"""

import random
import secrets
import string
from dataclasses import dataclass

# Special characters chosen to avoid shell-quoting headaches while still
# providing meaningful entropy.  Excludes: \ ` ' " (common escaping issues).
SPECIAL_CHARS = "!@#$%^&*()-_=+[]{}|;:,.<>?"

_sysrand = random.SystemRandom()  # os.urandom-backed shuffle source


@dataclass
class GeneratorOptions:
    """Options for the password generator."""
    length: int = 16
    uppercase: bool = True
    lowercase: bool = True
    numbers: bool = True
    special: bool = True


def generate_password(opts: GeneratorOptions) -> str:
    """
    Generate a cryptographically secure random password.

    Parameters
    ----------
    opts : GeneratorOptions
        Length and character-class flags.

    Returns
    -------
    str
        Random password of the requested length that contains at least one
        character from every enabled character class.

    Raises
    ------
    ValueError
        If no character class is selected or length < number of required classes.
    """
    charset_parts: list[str] = []
    required: list[str] = []

    if opts.uppercase:
        charset_parts.append(string.ascii_uppercase)
        required.append(secrets.choice(string.ascii_uppercase))
    if opts.lowercase:
        charset_parts.append(string.ascii_lowercase)
        required.append(secrets.choice(string.ascii_lowercase))
    if opts.numbers:
        charset_parts.append(string.digits)
        required.append(secrets.choice(string.digits))
    if opts.special:
        charset_parts.append(SPECIAL_CHARS)
        required.append(secrets.choice(SPECIAL_CHARS))

    if not charset_parts:
        raise ValueError("At least one character class must be selected.")

    if opts.length < len(required):
        raise ValueError(
            f"Password length ({opts.length}) must be at least {len(required)} "
            f"to accommodate all required character classes."
        )

    full_charset = "".join(charset_parts)
    remaining = opts.length - len(required)
    chars = required + [secrets.choice(full_charset) for _ in range(remaining)]

    # Shuffle to prevent required chars from being in predictable positions.
    _sysrand.shuffle(chars)
    return "".join(chars)


def estimate_entropy_bits(opts: GeneratorOptions) -> float:
    """
    Estimate the entropy (in bits) of a password generated with these options.

    Entropy = length × log2(charset_size).
    """
    import math
    size = 0
    if opts.uppercase:
        size += len(string.ascii_uppercase)
    if opts.lowercase:
        size += len(string.ascii_lowercase)
    if opts.numbers:
        size += len(string.digits)
    if opts.special:
        size += len(SPECIAL_CHARS)
    if size == 0:
        return 0.0
    return opts.length * math.log2(size)
