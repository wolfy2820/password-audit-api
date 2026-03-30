"""
app.py — FastAPI application for the Password Security Auditing API.

Provides endpoints for password strength auditing, policy compliance checking,
and secure password generation. Passwords are NEVER logged or stored.
"""

from __future__ import annotations

import logging
import time
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from auditor import audit_password, check_policy, generate_passwords_with_audit
from models import (
    AuditRequest,
    AuditResponse,
    GenerateRequest,
    GenerateResponse,
    HealthResponse,
    PolicyAuditRequest,
    PolicyAuditResponse,
)

# ── Logging (NEVER log passwords) ───────────────────────────────────────────

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s — %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger("password-audit-api")

# Filter out any accidental password logging
class PasswordFilter(logging.Filter):
    REDACT_KEYS = {"password", "passwd", "secret", "token"}

    def filter(self, record: logging.LogRecord) -> bool:
        msg = str(record.getMessage()).lower()
        for key in self.REDACT_KEYS:
            if key in msg:
                record.msg = "[REDACTED — password data filtered]"
                record.args = ()
                break
        return True

for handler in logging.root.handlers:
    handler.addFilter(PasswordFilter())

# ── App Configuration ────────────────────────────────────────────────────────

VERSION = "1.0.0"


@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info(f"Password Audit API v{VERSION} starting up")
    yield
    logger.info("Password Audit API shutting down")


app = FastAPI(
    title="Password Security Audit API",
    description=(
        "Production-grade password security auditing service. "
        "Checks passwords against breaches (k-anonymity), scores strength, "
        "detects patterns, estimates crack times, and generates secure passwords. "
        "Passwords are **never** logged or stored."
    ),
    version=VERSION,
    docs_url="/docs",
    redoc_url="/redoc",
    lifespan=lifespan,
)

# CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ── Middleware ───────────────────────────────────────────────────────────────

@app.middleware("http")
async def timing_middleware(request: Request, call_next):
    start = time.perf_counter()
    response = await call_next(request)
    elapsed = time.perf_counter() - start
    response.headers["X-Process-Time"] = f"{elapsed:.4f}"
    logger.info(f"{request.method} {request.url.path} — {response.status_code} ({elapsed:.3f}s)")
    return response


# ── Routes ───────────────────────────────────────────────────────────────────

@app.post(
    "/v1/audit",
    response_model=AuditResponse,
    summary="Audit a single password",
    description=(
        "Performs a comprehensive security audit on the provided password. "
        "Calculates entropy, detects patterns, checks breach databases "
        "(via k-anonymity — only SHA-1 prefix sent), estimates crack times, "
        "and provides actionable suggestions. The password is NEVER logged."
    ),
    tags=["Audit"],
)
async def audit_endpoint(req: AuditRequest) -> AuditResponse:
    password = req.password.get_secret_value()
    result = await audit_password(password, check_breach_db=req.check_breach)
    return result


@app.post(
    "/v1/audit/policy",
    response_model=PolicyAuditResponse,
    summary="Check password against custom policy",
    description=(
        "Validates a password against a custom security policy with configurable "
        "rules for length, character classes, entropy, patterns, and breach status."
    ),
    tags=["Audit"],
)
async def policy_endpoint(req: PolicyAuditRequest) -> PolicyAuditResponse:
    password = req.password.get_secret_value()
    result = await check_policy(password, req.policy)
    return result


@app.post(
    "/v1/generate",
    response_model=GenerateResponse,
    summary="Generate secure passwords",
    description=(
        "Generates cryptographically secure random passwords with configurable "
        "constraints. Each password includes its strength score and entropy."
    ),
    tags=["Generate"],
)
async def generate_endpoint(req: GenerateRequest) -> GenerateResponse:
    passwords = await generate_passwords_with_audit(
        count=req.count,
        length=req.length,
        include_uppercase=req.include_uppercase,
        include_lowercase=req.include_lowercase,
        include_digits=req.include_digits,
        include_special=req.include_special,
        exclude_ambiguous=req.exclude_ambiguous,
        custom_special=req.custom_special,
    )
    return GenerateResponse(passwords=passwords)


@app.get(
    "/v1/health",
    response_model=HealthResponse,
    summary="Health check",
    tags=["System"],
)
async def health_endpoint() -> HealthResponse:
    return HealthResponse(version=VERSION)


# ── Error Handlers ───────────────────────────────────────────────────────────

@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    logger.error(f"Unhandled exception on {request.url.path}: {type(exc).__name__}")
    return JSONResponse(
        status_code=500,
        content={"detail": "Internal server error"},
    )
