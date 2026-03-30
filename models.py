"""
models.py — Pydantic models for request/response validation.
"""

from __future__ import annotations

from enum import Enum
from typing import Optional

from pydantic import BaseModel, Field, SecretStr


# ── Enums ────────────────────────────────────────────────────────────────────

class Grade(str, Enum):
    A = "A"
    B = "B"
    C = "C"
    D = "D"
    F = "F"


class CrackMethod(str, Enum):
    BRUTE_FORCE = "brute_force"
    DICTIONARY = "dictionary"
    RULE_BASED = "rule_based"


# ── Request Models ───────────────────────────────────────────────────────────

class AuditRequest(BaseModel):
    password: SecretStr = Field(
        ...,
        description="Password to audit. Never logged or stored.",
        min_length=1,
        max_length=512,
    )
    check_breach: bool = Field(
        default=True,
        description="Check password against HaveIBeenPwned breach database via k-anonymity.",
    )


class PolicyRule(BaseModel):
    min_length: int = Field(default=8, ge=1, le=512)
    max_length: Optional[int] = Field(default=None, ge=1, le=512)
    require_uppercase: bool = Field(default=True)
    require_lowercase: bool = Field(default=True)
    require_digit: bool = Field(default=True)
    require_special: bool = Field(default=False)
    require_unicode: bool = Field(default=False)
    min_entropy: Optional[float] = Field(default=None, ge=0.0)
    min_score: Optional[int] = Field(default=None, ge=0, le=100)
    max_repeated_chars: Optional[int] = Field(default=None, ge=1)
    max_sequential_chars: Optional[int] = Field(default=None, ge=1)
    disallow_common_patterns: bool = Field(default=True)
    disallow_breached: bool = Field(default=True)


class PolicyAuditRequest(BaseModel):
    password: SecretStr = Field(
        ...,
        description="Password to check against policy.",
        min_length=1,
        max_length=512,
    )
    policy: PolicyRule = Field(default_factory=PolicyRule)


class GenerateRequest(BaseModel):
    length: int = Field(default=16, ge=8, le=128)
    count: int = Field(default=1, ge=1, le=50)
    include_uppercase: bool = Field(default=True)
    include_lowercase: bool = Field(default=True)
    include_digits: bool = Field(default=True)
    include_special: bool = Field(default=True)
    exclude_ambiguous: bool = Field(
        default=False,
        description="Exclude visually ambiguous characters (0O, 1lI, etc.)",
    )
    custom_special: Optional[str] = Field(
        default=None,
        description="Custom set of special characters to use instead of default.",
    )


# ── Response Models ──────────────────────────────────────────────────────────

class CharacterAnalysis(BaseModel):
    length: int
    uppercase: int
    lowercase: int
    digits: int
    special: int
    unicode: int
    unique_chars: int
    char_classes_used: int


class CrackTimeEstimate(BaseModel):
    method: CrackMethod
    seconds: float
    display: str


class PatternMatch(BaseModel):
    pattern_type: str = Field(description="Type: keyboard_walk, sequential, repeated, date, common_word, leet_variant")
    matched: str
    position: Optional[int] = None
    description: str


class AuditResponse(BaseModel):
    score: int = Field(ge=0, le=100, description="Overall strength score 0-100")
    grade: Grade
    entropy: float = Field(description="Shannon entropy in bits")
    character_analysis: CharacterAnalysis
    crack_times: list[CrackTimeEstimate]
    patterns_found: list[PatternMatch]
    breach_count: Optional[int] = Field(
        default=None,
        description="Number of times seen in breaches. None if check skipped.",
    )
    is_breached: Optional[bool] = None
    suggestions: list[str]
    summary: str


class PolicyViolation(BaseModel):
    rule: str
    expected: str
    actual: str


class PolicyAuditResponse(BaseModel):
    compliant: bool
    violations: list[PolicyViolation]
    audit: AuditResponse


class GeneratedPassword(BaseModel):
    password: str
    score: int
    entropy: float
    grade: Grade


class GenerateResponse(BaseModel):
    passwords: list[GeneratedPassword]


class HealthResponse(BaseModel):
    status: str = "ok"
    version: str
    service: str = "password-audit-api"
