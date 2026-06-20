"""
    Walker Yturbides
    CY5003 Spring 2026
    February 20, 2026

    password_policy.py | Standalone Password Strength Module
    =========================================================
    Designed to be imported by any program that needs password
    validation. Contains no UI logic — only pure policy functions.

    Assessment frameworks applied (two required by assignment):

      1. NIST SP 800-63B Rev. 4 (2025) — Digital Identity Guidelines
           § 5.1.1  Memorized Secret Authenticators:
           - SHALL be at least 8 characters (hard minimum).
           - SHOULD support up to 64+ characters (passphrases).
           - SHALL be checked against commonly-used / breached password
             lists and rejected if found.
           - SHOULD NOT impose composition rules (uppercase, symbols,
             etc.) as mandatory requirements — length is the primary
             strength driver.
           - SHALL check against context-specific words (personal info).

      2. OWASP Authentication Cheat Sheet (2021)
           - Minimum 8 characters; recommend 12+ for user accounts.
           - Encourage (but do not require) all four character classes:
             lowercase, uppercase, digits, special characters.
           - Character-class diversity used as a supplemental score
             bonus, NOT a hard requirement — consistent with NIST.
           - Reject passwords found in common/breached lists.

    Exported public API
    -------------------
        load_common_passwords(url, cache_file)  -> set[str]
        check_personal_info(password, context)  -> list[str]
        score_password(password, common_set, context) -> PasswordResult
        PasswordResult  (namedtuple)

    Usage example
    -------------
        from password_policy import load_common_passwords, score_password
        common = load_common_passwords()
        result = score_password("MyP@ssw0rd!", common, {"first": "John"})
        print(result.verdict, result.score)
"""

import sys
import string
import urllib.request
import urllib.error
from pathlib import Path
from typing import NamedTuple

# Public Constants (importable by the host program for display / reference)

# NIST SP 800-63B §5.1.1 — hard minimum
NIST_MIN_LENGTH: int = 8

# OWASP recommendation — earns a length bonus
OWASP_RECOMMENDED_LENGTH: int = 12

# CISA / NIST strongly preferred length for passphrases
NIST_EXCELLENT_LENGTH: int = 20

# Maximum length accepted (NIST §5.1.1 says at least 64 should be supported)
MAX_PASSWORD_LENGTH: int = 128

# Score thresholds (out of MAX_SCORE = 10)
MAX_SCORE: int = 10
STRONG_THRESHOLD: int = 6       # ≥6 → Strong
ACCEPTABLE_THRESHOLD: int = 4   # 4–5 → Acceptable

# Default URL for common passwords list (SecLists / Daniel Miessler)
DEFAULT_COMMON_PW_URL: str = (
    "https://raw.githubusercontent.com/danielmiessler/SecLists/master/"
    "Passwords/Common-Credentials/10-million-password-list-top-1000000.txt"
)

# Fallback hardcoded common passwords used when the download fails.
# NIST §5.1.1 requires checking against "commonly-used" passwords.
FALLBACK_COMMON_PASSWORDS: frozenset[str] = frozenset({
    "password", "password1", "123456", "12345678", "1234567890",
    "qwerty", "abc123", "letmein", "welcome", "monkey", "dragon",
    "master", "sunshine", "princess", "shadow", "superman",
    "iloveyou", "trustno1", "admin", "login", "passw0rd", "qwerty123",
    "password123", "111111", "1q2w3e4r", "000000", "baseball", "football",
    "charlie", "donald", "michael", "jessica", "batman", "access",
})

# Keyboard patterns penalised (rough heuristic)
_KEYBOARD_PATTERNS: tuple[str, ...] = (
    "qwerty", "asdfgh", "zxcvbn", "123456", "098765", "abcdef",
)


# Result Type

class PasswordResult(NamedTuple):
    """
    Return type for score_password().

    Fields
    ------
    acceptable      : bool       — Meets the NIST hard minimum (length + not breached).
    score           : int        — Heuristic score 0–MAX_SCORE (for user feedback only).
    verdict         : str        — Human-readable rating label.
    detail          : str        — One-line summary including length.
    passed          : list[str]  — Criteria the password satisfied.
    failed          : list[str]  — Criteria / suggestions the password missed.
    personal_hits   : list[str]  — Personal-info substrings found (NIST §5.1.1).
    """
    acceptable:    bool
    score:         int
    verdict:       str
    detail:        str
    passed:        list
    failed:        list
    personal_hits: list


# Common Password Loading

def load_common_passwords(
    url: str = DEFAULT_COMMON_PW_URL,
    cache_file: str = "common_pw_cache.txt",
) -> frozenset[str]:
    """
    Function -- load_common_passwords
        Attempts to download a large common-password list and cache it
        locally for future runs (NIST §5.1.1 blocklist requirement).
        Falls back to FALLBACK_COMMON_PASSWORDS if the download fails.
    Parameters:
        url        -- URL of the plaintext password list.
        cache_file -- Local filename used to cache the downloaded list.
    Returns:
        A frozenset of lowercase common/breached password strings.
    """
    cache = Path(cache_file)

    # Use cache if it already exists and is non-trivially large
    if cache.exists() and cache.stat().st_size > 200_000:
        print(f"[password_policy] Using cached common passwords ({cache}).",
              file=sys.stderr)
        with cache.open(encoding="utf-8", errors="ignore") as fh:
            return frozenset(line.strip().lower() for line in fh if line.strip())

    # Attempt download
    print("[password_policy] Fetching common passwords list (one-time download)...",
          file=sys.stderr)
    try:
        with urllib.request.urlopen(url, timeout=20) as resp:
            text = resp.read().decode("utf-8", errors="ignore")
        pw_set = frozenset(
            line.strip().lower() for line in text.splitlines() if line.strip()
        )
        # Persist to cache
        with cache.open("w", encoding="utf-8") as fh:
            fh.write("\n".join(sorted(pw_set)) + "\n")
        print(f"[password_policy] Downloaded and cached {len(pw_set):,} passwords.",
              file=sys.stderr)
        return pw_set

    except (urllib.error.URLError, OSError) as err:
        print(f"[password_policy] Download failed ({err}). "
              "Using built-in fallback list.", file=sys.stderr)
        return FALLBACK_COMMON_PASSWORDS


# Personal Information Check  (NIST §5.1.1)

def check_personal_info(password: str, context: dict[str, str]) -> list[str]:
    """
    Function -- check_personal_info
        NIST §5.1.1: Passwords SHALL be checked against context-specific
        words such as the user's name, username, and similar derivatives.
        Any context value that is 3+ characters and appears as a substring
        of the password (case-insensitive) is flagged.
    Parameters:
        password -- The candidate password.
        context  -- Dict mapping label -> value, e.g.
                    {"first": "Alice", "last": "Smith",
                     "username": "asmith", "birth_year": "1998"}.
    Returns:
        List of warning strings (empty if no personal info detected).
    """
    hits: list[str] = []
    pw_lower = password.lower()
    for label, value in context.items():
        fragment = value.lower().strip()
        if len(fragment) >= 3 and fragment in pw_lower:
            hits.append(
                f"Contains your {label} ('{fragment}') — NIST §5.1.1 violation."
            )
    return hits


# Core Scoring Engine

def score_password(
    password:   str,
    common_set: frozenset[str],
    context:    dict[str, str] | None = None,
) -> PasswordResult:
    """
    Function -- score_password
        Evaluates password strength using a hybrid NIST + OWASP model.
        NIST drives the hard pass/fail decision (length + blocklist).
        OWASP character-class diversity and length recommendations
        contribute supplemental score points for user feedback.

        Scoring breakdown (total MAX_SCORE = 10):
          NIST criteria  (hard requirements, 4 pts):
            +2  Length ≥ NIST_MIN_LENGTH (8)
            +2  Not in common/breached list
          NIST / OWASP length bonus (3 pts):
            +1  Length ≥ 12  (OWASP recommended)
            +1  Length ≥ 16  (CISA recommendation)
            +1  Length ≥ 20  (NIST excellent / passphrase tier)
          OWASP character-class diversity (4 pts, advisory):
            +1  Contains lowercase letter(s)
            +1  Contains uppercase letter(s)
            +1  Contains digit(s)
            +1  Contains special character(s)
          Penalty:
            -1  Contains obvious keyboard pattern

        Note: Character-class points are advisory only. A very long
        password with no complexity can still reach STRONG.

    Parameters:
        password   -- Validated password string.
        common_set -- frozenset of known-bad passwords (lowercase).
        context    -- Optional dict for personal-info check.
    Returns:
        PasswordResult namedtuple.
    """
    if context is None:
        context = {}

    score: int      = 0
    passed: list[str] = []
    failed: list[str] = []

    pw_lower = password.lower()
    pw_len   = len(password)

    # NIST §5.1.1 — Hard minimum length (2 points)
    if pw_len >= NIST_MIN_LENGTH:
        score += 2
        passed.append(f"Length ≥ {NIST_MIN_LENGTH} characters (NIST §5.1.1 minimum).")
    else:
        failed.append(
            f"Too short: {pw_len} chars. NIST §5.1.1 requires ≥ {NIST_MIN_LENGTH}."
        )

    # NIST §5.1.1 — Blocklist check (2 points)
    if pw_lower in common_set:
        failed.append(
            "Found in common/breached password list (NIST §5.1.1). Choose a unique password."
        )
    else:
        score += 2
        passed.append("Not found in common/breached password list (NIST §5.1.1).")

    # NIST / OWASP — Length bonuses (3 points)
    if pw_len >= NIST_EXCELLENT_LENGTH:          # ≥20
        score += 3
        passed.append(f"Length ≥ {NIST_EXCELLENT_LENGTH} chars — passphrase tier (NIST/CISA).")
    elif pw_len >= 16:                           # ≥16
        score += 2
        passed.append("Length ≥ 16 characters (CISA recommended).")
    elif pw_len >= OWASP_RECOMMENDED_LENGTH:     # ≥12
        score += 1
        passed.append(f"Length ≥ {OWASP_RECOMMENDED_LENGTH} characters (OWASP recommended).")
    else:
        failed.append(
            f"Consider ≥ {OWASP_RECOMMENDED_LENGTH} chars for stronger protection (OWASP)."
        )


    # OWASP — Character-class diversity (4 points, advisory)
    special_chars = set(string.punctuation)

    if any(c.islower() for c in password):
        score += 1
        passed.append("Contains lowercase letter(s) (OWASP diversity).")
    else:
        failed.append("Consider adding lowercase letters (OWASP advisory).")

    if any(c.isupper() for c in password):
        score += 1
        passed.append("Contains uppercase letter(s) (OWASP diversity).")
    else:
        failed.append("Consider adding uppercase letters (OWASP advisory).")

    if any(c.isdigit() for c in password):
        score += 1
        passed.append("Contains digit(s) (OWASP diversity).")
    else:
        failed.append("Consider adding digits (OWASP advisory).")

    if any(c in special_chars for c in password):
        score += 1
        passed.append("Contains special character(s) (OWASP diversity).")
    else:
        failed.append("Consider adding special characters, e.g. !, @, # (OWASP advisory).")

    # Keyboard-pattern penalty (heuristic)
    for pattern in _KEYBOARD_PATTERNS:
        if pattern in pw_lower:
            score = max(0, score - 1)
            failed.append(
                f"Contains obvious keyboard pattern '{pattern}' — reduces score."
            )
            break  # penalise once only

    # Personal information check (NIST §5.1.1)
    personal_hits = check_personal_info(password, context)

    # Final verdict
    score = min(MAX_SCORE, max(0, score))

    # Hard fail: must meet NIST minimum length AND not be on the blocklist
    nist_hard_pass = (pw_len >= NIST_MIN_LENGTH) and (pw_lower not in common_set)
    acceptable = nist_hard_pass and (len(personal_hits) == 0)

    if not nist_hard_pass:
        verdict = "UNACCEPTABLE — fails NIST hard requirements"
    elif personal_hits:
        verdict = "UNACCEPTABLE — contains personal information (NIST §5.1.1)"
    elif score >= STRONG_THRESHOLD:
        verdict = "STRONG"
    elif score >= ACCEPTABLE_THRESHOLD:
        verdict = "ACCEPTABLE"
    else:
        verdict = "WEAK"

    detail = f"{verdict}  |  Length: {pw_len}  |  Score: {score}/{MAX_SCORE}"

    return PasswordResult(
        acceptable=acceptable,
        score=score,
        verdict=verdict,
        detail=detail,
        passed=passed,
        failed=failed,
        personal_hits=personal_hits,
    )