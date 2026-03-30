# Password Security Audit API

[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Python 3.12+](https://img.shields.io/badge/python-3.12+-blue.svg)](https://www.python.org/downloads/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115-009688.svg)](https://fastapi.tiangolo.com)
[![Docker](https://img.shields.io/badge/Docker-ready-2496ED.svg)](Dockerfile)

Production-grade password security auditing service. Checks passwords against breach databases, scores strength, detects patterns, estimates crack times, enforces custom policies, and generates secure passwords.

**Passwords are never logged or stored.**

---

## Features

- **Breach Detection** — Checks HaveIBeenPwned via k-anonymity (only the first 5 chars of SHA-1 are sent, your password never leaves the server)
- **Strength Scoring** — 0-100 score with A-F grade based on entropy, length, diversity, and pattern analysis
- **Crack Time Estimation** — Brute force, dictionary, and rule-based attack scenarios with human-readable time estimates
- **Pattern Detection** — Keyboard walks (qwerty, 1qaz2wsx), sequential runs, repeated characters, date patterns, common words, leet-speak variants
- **500+ Common Patterns** — Extensive dictionary of weak passwords, keyboard walks, base words, and suffix patterns
- **Policy Engine** — Validate passwords against custom enterprise policies (min length, required classes, max repeats, entropy floor, breach ban)
- **Password Generator** — Cryptographically secure generation with configurable constraints and instant audit scores
- **Privacy First** — k-anonymity for breach checks, zero logging of password values, `SecretStr` throughout

---

## Quick Start

### Local

```bash
pip install -r requirements.txt
uvicorn app:app --reload
```

### Docker

```bash
docker compose up --build
```

API available at `http://localhost:8000`. Interactive docs at `/docs`.

---

## API Endpoints

### `POST /v1/audit` — Audit a Password

```bash
curl -X POST http://localhost:8000/v1/audit \
  -H "Content-Type: application/json" \
  -d '{"password": "MyP@ssw0rd123!", "check_breach": true}'
```

**Response:**

```json
{
  "score": 62,
  "grade": "B",
  "entropy": 72.54,
  "character_analysis": {
    "length": 14,
    "uppercase": 2,
    "lowercase": 6,
    "digits": 3,
    "special": 2,
    "unicode": 0,
    "unique_chars": 13,
    "char_classes_used": 4
  },
  "crack_times": [
    {"method": "brute_force", "seconds": 2.3e+08, "display": "7.3 years"},
    {"method": "dictionary", "seconds": 0.0524, "display": "52 milliseconds"},
    {"method": "rule_based", "seconds": 0.0013, "display": "1 milliseconds"}
  ],
  "patterns_found": [...],
  "breach_count": 0,
  "is_breached": false,
  "suggestions": ["Consider using 16+ characters for high-security accounts."],
  "summary": "Good (62/100, grade B). Not found in known breaches."
}
```

### `POST /v1/audit/policy` — Policy Compliance Check

```bash
curl -X POST http://localhost:8000/v1/audit/policy \
  -H "Content-Type: application/json" \
  -d '{
    "password": "short",
    "policy": {
      "min_length": 12,
      "require_uppercase": true,
      "require_digit": true,
      "require_special": true,
      "disallow_breached": true
    }
  }'
```

### `POST /v1/generate` — Generate Secure Passwords

```bash
curl -X POST http://localhost:8000/v1/generate \
  -H "Content-Type: application/json" \
  -d '{"length": 20, "count": 5, "exclude_ambiguous": true}'
```

### `GET /v1/health` — Health Check

```bash
curl http://localhost:8000/v1/health
```

---

## Pricing

| Plan | Rate Limit | Price |
|------|-----------|-------|
| **Free** | 100 requests/day | $0 |
| **Pro** | 10,000 requests/day | $7/mo |
| **Enterprise** | Unlimited | Contact us |

All plans include full API access. Pro and Enterprise include priority support and SLA guarantees.

---

## Configuration

Copy `.env.example` to `.env` and configure:

| Variable | Default | Description |
|----------|---------|-------------|
| `HOST` | `0.0.0.0` | Bind address |
| `PORT` | `8000` | Bind port |
| `LOG_LEVEL` | `info` | Logging level |
| `CORS_ORIGINS` | `*` | Allowed CORS origins |
| `HIBP_TIMEOUT` | `5.0` | HIBP API timeout (seconds) |

---

## Architecture

```
app.py              — FastAPI routes, middleware, CORS
auditor.py          — Core audit engine (entropy, patterns, breach check, scoring)
common_patterns.py  — 500+ weak patterns, keyboard walks, base words
models.py           — Pydantic request/response models
```

---

## Security Notes

- Passwords are accepted via `SecretStr` and never appear in logs, error messages, or responses
- Breach checks use HIBP k-anonymity: only the first 5 characters of the SHA-1 hash leave your infrastructure
- Password generation uses `secrets` module (CSPRNG)
- No passwords are stored at any point in the pipeline

---

## License

MIT License. Copyright (c) 2024 Gavin Lamb. See [LICENSE](LICENSE).
