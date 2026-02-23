from __future__ import annotations

"""
vault/strength.py — Heuristic password strength scorer.

Security rationale
------------------
Storing a weak password is worse than no password at all because it provides
a false sense of security.  By evaluating passwords before storage we:

1. Inform users of specific weaknesses (short, no variety, common pattern).
2. Block (with override) passwords that are trivially guessable.
3. Guide users toward the built-in generator when a password is weak.

Scoring model
-------------
Points are accumulated and then mapped to a 4-level rating:

Source          Condition                Points
-----------     ----------------------   ------
Length          >= 8 chars               +1
                >= 12 chars              +1  (cumulative)
                >= 16 chars              +1  (cumulative)
Variety         >= 3 character classes   +1
                == 4 character classes   +1  (cumulative)
Penalties       In common-password list  -2
                3+ consecutive repeated  -1
                Sequential pattern       -1

Score  Rating
-----  ----------
0–1    Weak
2      Fair
3      Strong
4      Very Strong

Attacks defended against
  • Credential stuffing using known-breached passwords (common list check)
  • Brute force against short passwords (length warnings)
  • Class-restricted attacks (variety check)
"""

import re
from dataclasses import dataclass, field

# A minimal set of extremely common passwords from HaveIBeenPwned top-1000.
# In production you'd load from a full wordlist file.
COMMON_PASSWORDS: frozenset[str] = frozenset({
    "password", "123456", "12345678", "qwerty", "abc123", "monkey",
    "1234567", "letmein", "trustno1", "dragon", "baseball", "iloveyou",
    "master", "sunshine", "ashley", "bailey", "passw0rd", "shadow",
    "123123", "654321", "superman", "qazwsx", "michael", "football",
    "password1", "password123", "admin", "welcome", "login", "hello",
    "charlie", "donald", "password2", "qwerty123", "!qaz2wsx",
    "123456789", "1234567890", "000000", "111111", "1q2w3e4r",
    "1qaz2wsx", "zxcvbnm", "qwertyui", "p@ssword", "passw0rd1",
})

# Sequential runs to detect (lower-cased before matching).
_SEQUENTIAL_PATTERNS = re.compile(
    r"(0123|1234|2345|3456|4567|5678|6789|7890|"
    r"abcd|bcde|cdef|defg|efgh|fghi|ghij|hijk|ijkl|jklm|klmn|"
    r"lmno|mnop|nopq|opqr|pqrs|qrst|rstu|stuv|tuvw|uvwx|vwxy|wxyz)"
)


@dataclass
class StrengthResult:
    """Result of a strength check."""
    score: int                     # 0–4
    rating: str                    # Weak / Fair / Strong / Very Strong
    length: int
    has_uppercase: bool
    has_lowercase: bool
    has_digits: bool
    has_special: bool
    issues: list[str] = field(default_factory=list)
    suggestions: list[str] = field(default_factory=list)

    @property
    def is_acceptable(self) -> bool:
        """True if rating is Strong or Very Strong (score >= 3)."""
        return self.score >= 3

    @property
    def variety_count(self) -> int:
        return sum([self.has_uppercase, self.has_lowercase,
                    self.has_digits, self.has_special])


def check_strength(password: str) -> StrengthResult:
    """
    Score the strength of a password and return a StrengthResult.

    Does NOT raise exceptions; an empty string returns score 0.
    """
    issues: list[str] = []
    suggestions: list[str] = []
    score = 0

    # ------------------------------------------------------------------ #
    # Length scoring                                                       #
    # ------------------------------------------------------------------ #
    length = len(password)
    if length < 8:
        issues.append("Too short — minimum 8 characters required.")
    else:
        score += 1  # >= 8
    if length >= 12:
        score += 1
    if length >= 16:
        score += 1

    # ------------------------------------------------------------------ #
    # Character variety                                                    #
    # ------------------------------------------------------------------ #
    has_upper = bool(re.search(r"[A-Z]", password))
    has_lower = bool(re.search(r"[a-z]", password))
    has_digit = bool(re.search(r"\d", password))
    has_special = bool(re.search(r"[^A-Za-z0-9]", password))

    if not has_upper:
        issues.append("No uppercase letters.")
    if not has_lower:
        issues.append("No lowercase letters.")
    if not has_digit:
        issues.append("No digits.")
    if not has_special:
        issues.append("No special characters.")

    variety = sum([has_upper, has_lower, has_digit, has_special])
    if variety >= 3:
        score += 1
    if variety >= 4:
        score += 1

    # ------------------------------------------------------------------ #
    # Penalties                                                            #
    # ------------------------------------------------------------------ #
    if password.lower() in COMMON_PASSWORDS:
        issues.append("This is one of the most commonly used passwords.")
        score = max(0, score - 2)

    if re.search(r"(.)\1{2,}", password):
        issues.append("Contains 3 or more consecutive repeated characters.")
        score = max(0, score - 1)

    if _SEQUENTIAL_PATTERNS.search(password.lower()):
        issues.append("Contains a sequential character pattern (e.g. 'abc', '1234').")
        score = max(0, score - 1)

    # ------------------------------------------------------------------ #
    # Cap and map to rating                                                #
    # ------------------------------------------------------------------ #
    score = min(4, max(0, score))
    rating = {0: "Weak", 1: "Weak", 2: "Fair", 3: "Strong", 4: "Very Strong"}[score]

    # ------------------------------------------------------------------ #
    # Suggestions                                                          #
    # ------------------------------------------------------------------ #
    if score < 3:
        if length < 12:
            suggestions.append("Use at least 12 characters (16+ is ideal).")
        if variety < 3:
            suggestions.append(
                "Mix uppercase, lowercase, digits, and special characters."
            )
        suggestions.append(
            "Consider using VaultCLI's built-in password generator."
        )

    return StrengthResult(
        score=score,
        rating=rating,
        length=length,
        has_uppercase=has_upper,
        has_lowercase=has_lower,
        has_digits=has_digit,
        has_special=has_special,
        issues=issues,
        suggestions=suggestions,
    )
