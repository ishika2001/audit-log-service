# Tamper-Evident Audit Log Service

Append-only audit log with a SHA-256 hash chain. Built with Python, FastAPI and PostgreSQL.

## Prerequisites
- Python 3.10+
- Docker (with Docker Compose) for PostgreSQL

## Setup
```bash
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt
docker compose up -d --wait        # starts PostgreSQL (databases: audit and audit_test)
```

## Run
```bash
uvicorn app.main:create_app --factory --reload
# http://127.0.0.1:8000/health   and   http://127.0.0.1:8000/docs
```
Defaults match `docker-compose.yml`. Override with the variables in `.env.example`.

## Test
```bash
python -m pytest -q
```
Tests use the separate `audit_test` database and clear it before each test.

## Status
Work in progress. API, verification, retention, redaction, export and reporting sections are added as features land.

## Planned scope
- Scenario A: write/query API, hash chain, `GET /audit/verify`
- Scenario B: retention, structured redaction, signed export bundle
- Scenario C: compliance reporting for client account access

## Docs
- `docs/REQUIREMENTS_ANALYSIS.md` - how the requirements were interpreted
- `docs/AI_USAGE_LOG.md` - AI usage traceability