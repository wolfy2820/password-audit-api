"""
auditor.py — Core password security auditing engine.

Performs entropy calculation, pattern detection, breach checking (k-anonymity),
crack time estimation, policy compliance, and secure generation.
"""

from __future__ import annotations

import hashlib
import math
import re
import secrets
import string
import unicodedata
from collections import Counter
from typing import Optional

import httpx

from common_patterns import (
    BASE_WORD_SET,
    COMMON_MMDD,
    COMMON_SUFFIXES,
    KEYBOARD_WALK_SET,
    KEYBOARD_WALKS,
    LEET_SINGLE,
    PATTERN_SET,
    SEQUENTIAL_PATTERNS,
    YEAR_SET,
)
from models import (
    AuditResponse,
    CharacterAnalysis,
    CrackMethod,
    CrackTimeEstimate,
    GeneratedPassword,
    Grade,
    PatternMatch,
    PolicyAuditResponse,
    PolicyRule,
    PolicyViolation,
)


# ── Constants ────────────────────────────────────────────────────────────────

HIBP_API = "https://api.pwnedpasswords.com/range/"
HIBP_TIMEOUT = 5.0

# Attack speeds (guesses per second) for crack time estimation
ATTACK_SPEEDS = {
    CrackMethod.BRUTE_FORCE: 10_000_000_000,    # 10B/s (modern GPU cluster)
    CrackMethod.DICTIONARY: 1_000_000_000,       # 1B/s (hashcat + rules)
    CrackMethod.RULE_BASED: 100_000_000,         # 100M/s (targeted mangling)
}

SPECIAL_CHARS = set(string.punctuation)
AMBIGUOUS_CHARS = set("0O1lI|`'\"")

DEFAULT_SPECIAL = string.punctuation
SAFE_SPECIAL = "!@#$%^&*()-_=+[]{}:;<>?/"


# ── Shannon Entropy ──────────────────────────────────────────────────────────

def shannon_entropy(password: str) -> float:
    """Calculate Shannon entropy in bits for the given password."""
    if not password:
        return 0.0
    length = len(password)
    freq = Counter(password)
    entropy = 0.0
    for count in freq.values():
        prob = count / length
        if prob > 0:
            entropy -= prob * math.log2(prob)
    return round(entropy * length, 2)


def charset_entropy(password: str) -> float:
    """Calculate entropy based on character set size (log2(charset^length))."""
    if not password:
        return 0.0
    charset_size = 0
    has_lower = has_upper = has_digit = has_special = has_unicode = False
    for ch in password:
        if ch.islower():
            has_lower = True
        elif ch.isupper():
            has_upper = True
        elif ch.isdigit():
            has_digit = True
        elif ch in SPECIAL_CHARS:
            has_special = True
        elif ord(ch) > 127:
            has_unicode = True
    if has_lower:
        charset_size += 26
    if has_upper:
        charset_size += 26
    if has_digit:
        charset_size += 10
    if has_special:
        charset_size += len(SPECIAL_CHARS)
    if has_unicode:
        charset_size += 128  # conservative estimate
    if charset_size == 0:
        return 0.0
    return round(len(password) * math.log2(charset_size), 2)


# ── Character Analysis ───────────────────────────────────────────────────────

def analyze_characters(password: str) -> CharacterAnalysis:
    """Break down the character composition of a password."""
    upper = lower = digits = special = unicode_count = 0
    for ch in password:
        if ch.isupper() and ord(ch) <= 127:
            upper += 1
        elif ch.islower() and ord(ch) <= 127:
            lower += 1
        elif ch.isdigit():
            digits += 1
        elif ord(ch) > 127:
            unicode_count += 1
        else:
            special += 1

    classes = sum(1 for c in [upper, lower, digits, special, unicode_count] if c > 0)
    return CharacterAnalysis(
        length=len(password),
        uppercase=upper,
        lowercase=lower,
        digits=digits,
        special=special,
        unicode=unicode_count,
        unique_chars=len(set(password)),
        char_classes_used=classes,
    )


# ── Leet Speak Reversal ─────────────────────────────────────────────────────

def reverse_leet(password: str) -> list[str]:
    """
    Reverse common leet-speak substitutions and return candidate plaintext
    versions. Returns a list because some chars map to multiple letters.
    """
    lower = password.lower()
    candidates = [""]
    for ch in lower:
        if ch in LEET_SINGLE:
            replacement = LEET_SINGLE[ch]
            # Branch: keep original or replace
            new_candidates = []
            for c in candidates:
                new_candidates.append(c + ch)
                new_candidates.append(c + replacement)
            candidates = new_candidates
        else:
            candidates = [c + ch for c in candidates]
        # Cap to avoid exponential blowup
        if len(candidates) > 256:
            candidates = candidates[:256]
    return list(set(candidates))


def is_leet_of_common_word(password: str) -> Optional[str]:
    """Check if password is a leet-speak variant of a common word."""
    candidates = reverse_leet(password)
    for candidate in candidates:
        stripped = candidate.lower().strip()
        if stripped in BASE_WORD_SET and stripped != password.lower():
            return stripped
    return None


# ── Pattern Detection ────────────────────────────────────────────────────────

def detect_keyboard_walks(password: str) -> list[PatternMatch]:
    """Detect keyboard walk patterns within the password."""
    matches = []
    lower = password.lower()
    for walk in KEYBOARD_WALKS:
        wl = walk.lower()
        idx = lower.find(wl)
        if idx != -1:
            matches.append(PatternMatch(
                pattern_type="keyboard_walk",
                matched=password[idx:idx + len(wl)],
                position=idx,
                description=f"Keyboard walk pattern '{wl}' detected",
            ))
    return matches


def detect_sequential(password: str) -> list[PatternMatch]:
    """Detect sequential character runs (abc, 123, etc.)."""
    matches = []
    lower = password.lower()
    for seq in SEQUENTIAL_PATTERNS:
        if len(seq) < 3:
            continue
        idx = lower.find(seq)
        if idx != -1:
            matches.append(PatternMatch(
                pattern_type="sequential",
                matched=password[idx:idx + len(seq)],
                position=idx,
                description=f"Sequential pattern '{seq}' detected",
            ))
    return matches


def detect_repeated(password: str, max_allowed: int = 2) -> list[PatternMatch]:
    """Detect runs of repeated characters (aaa, 111, etc.)."""
    matches = []
    if len(password) < 3:
        return matches
    i = 0
    while i < len(password):
        run_char = password[i]
        run_len = 1
        while i + run_len < len(password) and password[i + run_len] == run_char:
            run_len += 1
        if run_len > max_allowed:
            matches.append(PatternMatch(
                pattern_type="repeated",
                matched=run_char * run_len,
                position=i,
                description=f"Character '{run_char}' repeated {run_len} times",
            ))
        i += run_len
    return matches


def detect_date_patterns(password: str) -> list[PatternMatch]:
    """Detect date-like patterns (years, MMDD, full dates)."""
    matches = []

    # Full 4-digit years
    for m in re.finditer(r"(?:19|20)\d{2}", password):
        year = m.group()
        if year in YEAR_SET:
            matches.append(PatternMatch(
                pattern_type="date",
                matched=year,
                position=m.start(),
                description=f"Year pattern '{year}' detected",
            ))

    # MMDD patterns
    for m in re.finditer(r"\d{4}", password):
        chunk = m.group()
        if chunk in COMMON_MMDD:
            matches.append(PatternMatch(
                pattern_type="date",
                matched=chunk,
                position=m.start(),
                description=f"Date pattern (MMDD) '{chunk}' detected",
            ))

    # MM/DD, MM-DD, MM.DD
    for m in re.finditer(r"(\d{1,2})[/\-.](\d{1,2})", password):
        month, day = m.group(1), m.group(2)
        if 1 <= int(month) <= 12 and 1 <= int(day) <= 31:
            matches.append(PatternMatch(
                pattern_type="date",
                matched=m.group(),
                position=m.start(),
                description=f"Date pattern '{m.group()}' detected",
            ))

    return matches


def detect_common_words(password: str) -> list[PatternMatch]:
    """Detect common dictionary words embedded in the password."""
    matches = []
    lower = password.lower()

    # Direct match
    if lower in BASE_WORD_SET:
        matches.append(PatternMatch(
            pattern_type="common_word",
            matched=lower,
            position=0,
            description=f"Entire password is a common word",
        ))
        return matches

    # Substring search for words >= 4 chars
    for word in BASE_WORD_SET:
        if len(word) < 4:
            continue
        idx = lower.find(word)
        if idx != -1 and len(word) >= len(lower) * 0.5:
            matches.append(PatternMatch(
                pattern_type="common_word",
                matched=word,
                position=idx,
                description=f"Common word '{word}' found in password",
            ))

    # Leet speak reversal
    leet_match = is_leet_of_common_word(password)
    if leet_match:
        matches.append(PatternMatch(
            pattern_type="leet_variant",
            matched=leet_match,
            position=0,
            description=f"Leet-speak variant of common word '{leet_match}'",
        ))

    return matches


def detect_all_patterns(password: str) -> list[PatternMatch]:
    """Run all pattern detectors and return combined results."""
    patterns: list[PatternMatch] = []
    patterns.extend(detect_keyboard_walks(password))
    patterns.extend(detect_sequential(password))
    patterns.extend(detect_repeated(password))
    patterns.extend(detect_date_patterns(password))
    patterns.extend(detect_common_words(password))
    # Deduplicate by (pattern_type, matched, position)
    seen = set()
    unique = []
    for p in patterns:
        key = (p.pattern_type, p.matched, p.position)
        if key not in seen:
            seen.add(key)
            unique.append(p)
    return unique


# ── Breach Check (HIBP k-Anonymity) ─────────────────────────────────────────

async def check_breach(password: str) -> Optional[int]:
    """
    Check if password appears in HaveIBeenPwned breach database.
    Uses k-anonymity: only the first 5 characters of the SHA-1 hash are sent.
    Returns the number of times seen, or None on failure.
    """
    sha1 = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix = sha1[:5]
    suffix = sha1[5:]

    try:
        async with httpx.AsyncClient() as client:
            resp = await client.get(
                f"{HIBP_API}{prefix}",
                headers={"User-Agent": "PasswordAuditAPI/1.0", "Add-Padding": "true"},
                timeout=HIBP_TIMEOUT,
            )
            resp.raise_for_status()
    except (httpx.HTTPError, httpx.TimeoutException):
        return None

    for line in resp.text.splitlines():
        parts = line.strip().split(":")
        if len(parts) == 2 and parts[0] == suffix:
            return int(parts[1])
    return 0


# ── Crack Time Estimation ───────────────────────────────────────────────────

def _format_duration(seconds: float) -> str:
    """Format seconds into a human-readable duration string."""
    if seconds < 0.001:
        return "instant"
    if seconds < 1:
        return f"{seconds * 1000:.0f} milliseconds"
    if seconds < 60:
        return f"{seconds:.1f} seconds"
    if seconds < 3600:
        return f"{seconds / 60:.1f} minutes"
    if seconds < 86400:
        return f"{seconds / 3600:.1f} hours"
    if seconds < 86400 * 365:
        return f"{seconds / 86400:.0f} days"
    if seconds < 86400 * 365 * 1000:
        return f"{seconds / (86400 * 365):.1f} years"
    if seconds < 86400 * 365 * 1e6:
        return f"{seconds / (86400 * 365 * 1000):.0f} thousand years"
    if seconds < 86400 * 365 * 1e9:
        return f"{seconds / (86400 * 365 * 1e6):.0f} million years"
    if seconds < 86400 * 365 * 1e12:
        return f"{seconds / (86400 * 365 * 1e9):.0f} billion years"
    return f"{seconds / (86400 * 365 * 1e12):.0f} trillion years"


def estimate_crack_times(password: str, entropy_bits: float) -> list[CrackTimeEstimate]:
    """Estimate time to crack the password under different attack scenarios."""
    results = []
    for method, speed in ATTACK_SPEEDS.items():
        if method == CrackMethod.BRUTE_FORCE:
            # Full keyspace search
            keyspace = 2 ** entropy_bits
            seconds = keyspace / speed / 2  # average case
        elif method == CrackMethod.DICTIONARY:
            # Dictionary + common mutations: much smaller effective keyspace
            effective_bits = max(entropy_bits * 0.4, 10)
            keyspace = 2 ** effective_bits
            seconds = keyspace / speed / 2
        else:
            # Rule-based: targeted mangling of dictionary words
            effective_bits = max(entropy_bits * 0.3, 8)
            keyspace = 2 ** effective_bits
            seconds = keyspace / speed / 2

        results.append(CrackTimeEstimate(
            method=method,
            seconds=round(seconds, 4),
            display=_format_duration(seconds),
        ))
    return results


# ── Scoring ──────────────────────────────────────────────────────────────────

def calculate_score(
    password: str,
    entropy: float,
    char_analysis: CharacterAnalysis,
    patterns: list[PatternMatch],
    breach_count: Optional[int],
) -> int:
    """
    Calculate a 0-100 strength score based on multiple factors.
    Higher is stronger.
    """
    score = 0.0

    # Entropy contribution (0-40 points)
    score += min(entropy / 2.0, 40.0)

    # Length contribution (0-20 points)
    length = char_analysis.length
    if length >= 20:
        score += 20
    elif length >= 16:
        score += 16
    elif length >= 12:
        score += 12
    elif length >= 10:
        score += 8
    elif length >= 8:
        score += 4
    else:
        score += max(0, length - 4)

    # Character diversity (0-15 points)
    score += char_analysis.char_classes_used * 3

    # Unique character ratio (0-10 points)
    if length > 0:
        ratio = char_analysis.unique_chars / length
        score += ratio * 10

    # Bonus for unicode (0-5 points)
    if char_analysis.unicode > 0:
        score += 5

    # Pattern penalties
    for p in patterns:
        if p.pattern_type == "keyboard_walk":
            score -= 15
        elif p.pattern_type == "sequential":
            score -= 12
        elif p.pattern_type == "repeated":
            score -= 10
        elif p.pattern_type == "date":
            score -= 5
        elif p.pattern_type == "common_word":
            score -= 20
        elif p.pattern_type == "leet_variant":
            score -= 15

    # Breach penalty (devastating)
    if breach_count is not None and breach_count > 0:
        score -= 30
        if breach_count > 100:
            score -= 10
        if breach_count > 10000:
            score -= 10

    return max(0, min(100, round(score)))


def score_to_grade(score: int) -> Grade:
    """Convert numeric score to letter grade."""
    if score >= 80:
        return Grade.A
    if score >= 60:
        return Grade.B
    if score >= 40:
        return Grade.C
    if score >= 20:
        return Grade.D
    return Grade.F


# ── Suggestions ──────────────────────────────────────────────────────────────

def generate_suggestions(
    password: str,
    char_analysis: CharacterAnalysis,
    patterns: list[PatternMatch],
    breach_count: Optional[int],
    score: int,
) -> list[str]:
    """Generate actionable improvement suggestions based on audit findings."""
    suggestions: list[str] = []

    if breach_count is not None and breach_count > 0:
        suggestions.append(
            f"CRITICAL: This password appeared in {breach_count:,} data breaches. Change it immediately."
        )

    if char_analysis.length < 12:
        suggestions.append(
            f"Increase length to at least 12 characters (currently {char_analysis.length})."
        )
    if char_analysis.length < 16 and score < 80:
        suggestions.append("Consider using 16+ characters for high-security accounts.")

    if char_analysis.uppercase == 0:
        suggestions.append("Add uppercase letters to increase character diversity.")
    if char_analysis.lowercase == 0:
        suggestions.append("Add lowercase letters to increase character diversity.")
    if char_analysis.digits == 0:
        suggestions.append("Add numbers to expand the character set.")
    if char_analysis.special == 0:
        suggestions.append("Add special characters (!@#$%^&*) to strengthen the password.")

    unique_ratio = char_analysis.unique_chars / max(char_analysis.length, 1)
    if unique_ratio < 0.6:
        suggestions.append("Use more unique characters — too many repeated characters detected.")

    for p in patterns:
        if p.pattern_type == "keyboard_walk":
            suggestions.append(f"Avoid keyboard walk patterns like '{p.matched}'.")
        elif p.pattern_type == "sequential":
            suggestions.append(f"Avoid sequential patterns like '{p.matched}'.")
        elif p.pattern_type == "repeated":
            suggestions.append(f"Avoid repeating the same character ('{p.matched}').")
        elif p.pattern_type == "date":
            suggestions.append(
                f"Avoid date-like patterns ('{p.matched}') — easily guessed from personal info."
            )
        elif p.pattern_type == "common_word":
            suggestions.append(
                f"Avoid common dictionary words ('{p.matched}') — these appear in attack dictionaries."
            )
        elif p.pattern_type == "leet_variant":
            suggestions.append(
                f"Leet-speak substitutions of '{p.matched}' don't meaningfully improve security."
            )

    if not suggestions:
        suggestions.append("Password meets strong security standards.")

    if score < 60:
        suggestions.append(
            "Consider using a passphrase: 4+ random words joined together "
            "(e.g., 'correct-horse-battery-staple')."
        )

    return suggestions


def generate_summary(score: int, grade: Grade, breach_count: Optional[int]) -> str:
    """Generate a one-line summary of the audit result."""
    breach_str = ""
    if breach_count is not None and breach_count > 0:
        breach_str = f" Found in {breach_count:,} breaches."
    elif breach_count == 0:
        breach_str = " Not found in known breaches."

    grade_desc = {
        Grade.A: "Excellent",
        Grade.B: "Good",
        Grade.C: "Fair",
        Grade.D: "Weak",
        Grade.F: "Very weak",
    }
    return f"{grade_desc[grade]} ({score}/100, grade {grade.value}).{breach_str}"


# ── Full Audit ───────────────────────────────────────────────────────────────

async def audit_password(password: str, check_breach_db: bool = True) -> AuditResponse:
    """
    Perform a comprehensive password security audit.
    The password is NEVER logged or stored.
    """
    # Character analysis
    char_analysis = analyze_characters(password)

    # Entropy (use the higher of Shannon and charset entropy)
    s_entropy = shannon_entropy(password)
    c_entropy = charset_entropy(password)
    entropy = max(s_entropy, c_entropy)

    # Pattern detection
    patterns = detect_all_patterns(password)

    # Breach check
    breach_count: Optional[int] = None
    if check_breach_db:
        breach_count = await check_breach(password)

    # Crack time estimation
    crack_times = estimate_crack_times(password, entropy)

    # Scoring
    score = calculate_score(password, entropy, char_analysis, patterns, breach_count)
    grade = score_to_grade(score)

    # Suggestions
    suggestions = generate_suggestions(password, char_analysis, patterns, breach_count, score)

    # Summary
    summary = generate_summary(score, grade, breach_count)

    return AuditResponse(
        score=score,
        grade=grade,
        entropy=entropy,
        character_analysis=char_analysis,
        crack_times=crack_times,
        patterns_found=patterns,
        breach_count=breach_count,
        is_breached=breach_count > 0 if breach_count is not None else None,
        suggestions=suggestions,
        summary=summary,
    )


# ── Policy Compliance ────────────────────────────────────────────────────────

async def check_policy(password: str, policy: PolicyRule) -> PolicyAuditResponse:
    """Check a password against a custom policy and return violations."""
    audit = await audit_password(password, check_breach_db=policy.disallow_breached)
    violations: list[PolicyViolation] = []
    ca = audit.character_analysis

    if ca.length < policy.min_length:
        violations.append(PolicyViolation(
            rule="min_length",
            expected=f">= {policy.min_length}",
            actual=str(ca.length),
        ))

    if policy.max_length is not None and ca.length > policy.max_length:
        violations.append(PolicyViolation(
            rule="max_length",
            expected=f"<= {policy.max_length}",
            actual=str(ca.length),
        ))

    if policy.require_uppercase and ca.uppercase == 0:
        violations.append(PolicyViolation(
            rule="require_uppercase",
            expected="at least 1 uppercase letter",
            actual="0",
        ))

    if policy.require_lowercase and ca.lowercase == 0:
        violations.append(PolicyViolation(
            rule="require_lowercase",
            expected="at least 1 lowercase letter",
            actual="0",
        ))

    if policy.require_digit and ca.digits == 0:
        violations.append(PolicyViolation(
            rule="require_digit",
            expected="at least 1 digit",
            actual="0",
        ))

    if policy.require_special and ca.special == 0:
        violations.append(PolicyViolation(
            rule="require_special",
            expected="at least 1 special character",
            actual="0",
        ))

    if policy.require_unicode and ca.unicode == 0:
        violations.append(PolicyViolation(
            rule="require_unicode",
            expected="at least 1 unicode character",
            actual="0",
        ))

    if policy.min_entropy is not None and audit.entropy < policy.min_entropy:
        violations.append(PolicyViolation(
            rule="min_entropy",
            expected=f">= {policy.min_entropy} bits",
            actual=f"{audit.entropy} bits",
        ))

    if policy.min_score is not None and audit.score < policy.min_score:
        violations.append(PolicyViolation(
            rule="min_score",
            expected=f">= {policy.min_score}",
            actual=str(audit.score),
        ))

    if policy.max_repeated_chars is not None:
        repeated = detect_repeated(password, max_allowed=policy.max_repeated_chars)
        if repeated:
            violations.append(PolicyViolation(
                rule="max_repeated_chars",
                expected=f"<= {policy.max_repeated_chars} consecutive identical chars",
                actual=f"found runs: {', '.join(p.matched for p in repeated)}",
            ))

    if policy.max_sequential_chars is not None:
        for p in audit.patterns_found:
            if p.pattern_type == "sequential" and len(p.matched) > policy.max_sequential_chars:
                violations.append(PolicyViolation(
                    rule="max_sequential_chars",
                    expected=f"<= {policy.max_sequential_chars} sequential chars",
                    actual=f"found '{p.matched}' ({len(p.matched)} chars)",
                ))
                break

    if policy.disallow_common_patterns:
        common = [p for p in audit.patterns_found if p.pattern_type in ("common_word", "leet_variant")]
        if common:
            violations.append(PolicyViolation(
                rule="disallow_common_patterns",
                expected="no common patterns",
                actual=f"found: {', '.join(p.matched for p in common)}",
            ))

    if policy.disallow_breached and audit.is_breached:
        violations.append(PolicyViolation(
            rule="disallow_breached",
            expected="not found in breach databases",
            actual=f"found {audit.breach_count:,} times",
        ))

    return PolicyAuditResponse(
        compliant=len(violations) == 0,
        violations=violations,
        audit=audit,
    )


# ── Secure Password Generation ──────────────────────────────────────────────

def generate_password(
    length: int = 16,
    include_uppercase: bool = True,
    include_lowercase: bool = True,
    include_digits: bool = True,
    include_special: bool = True,
    exclude_ambiguous: bool = False,
    custom_special: Optional[str] = None,
) -> str:
    """Generate a cryptographically secure random password."""
    charset = ""
    required: list[str] = []

    if include_lowercase:
        pool = string.ascii_lowercase
        if exclude_ambiguous:
            pool = "".join(c for c in pool if c not in AMBIGUOUS_CHARS)
        charset += pool
        required.append(secrets.choice(pool))

    if include_uppercase:
        pool = string.ascii_uppercase
        if exclude_ambiguous:
            pool = "".join(c for c in pool if c not in AMBIGUOUS_CHARS)
        charset += pool
        required.append(secrets.choice(pool))

    if include_digits:
        pool = string.digits
        if exclude_ambiguous:
            pool = "".join(c for c in pool if c not in AMBIGUOUS_CHARS)
        charset += pool
        required.append(secrets.choice(pool))

    if include_special:
        pool = custom_special if custom_special else DEFAULT_SPECIAL
        if exclude_ambiguous:
            pool = "".join(c for c in pool if c not in AMBIGUOUS_CHARS)
        charset += pool
        required.append(secrets.choice(pool))

    if not charset:
        charset = string.ascii_letters + string.digits
        required = [secrets.choice(string.ascii_lowercase)]

    # Fill remaining length
    remaining = length - len(required)
    password_chars = required + [secrets.choice(charset) for _ in range(remaining)]

    # Shuffle using Fisher-Yates via secrets
    for i in range(len(password_chars) - 1, 0, -1):
        j = secrets.randbelow(i + 1)
        password_chars[i], password_chars[j] = password_chars[j], password_chars[i]

    return "".join(password_chars)


async def generate_passwords_with_audit(
    count: int = 1,
    length: int = 16,
    include_uppercase: bool = True,
    include_lowercase: bool = True,
    include_digits: bool = True,
    include_special: bool = True,
    exclude_ambiguous: bool = False,
    custom_special: Optional[str] = None,
) -> list[GeneratedPassword]:
    """Generate passwords and include their audit scores."""
    results: list[GeneratedPassword] = []
    for _ in range(count):
        pw = generate_password(
            length=length,
            include_uppercase=include_uppercase,
            include_lowercase=include_lowercase,
            include_digits=include_digits,
            include_special=include_special,
            exclude_ambiguous=exclude_ambiguous,
            custom_special=custom_special,
        )
        s_ent = shannon_entropy(pw)
        c_ent = charset_entropy(pw)
        entropy = max(s_ent, c_ent)
        char_a = analyze_characters(pw)
        patterns = detect_all_patterns(pw)
        score = calculate_score(pw, entropy, char_a, patterns, None)
        grade = score_to_grade(score)
        results.append(GeneratedPassword(
            password=pw,
            score=score,
            entropy=entropy,
            grade=grade,
        ))
    return results
