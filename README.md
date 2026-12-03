# Tamper-Evident Audit Log Service

Append-only audit log with a SHA-256 hash chain, chain verification, retention, structured redaction,
signed export bundles and an account-access compliance report. Python, FastAPI, PostgreSQL.

## Prerequisites
Python 3.10+ and Docker (with Docker Compose).

## Setup
```bash
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements-dev.txt
docker compose up -d --wait        # PostgreSQL with databases `audit` and `audit_test`
```
Defaults match `docker-compose.yml`; override via the variables in `.env.example`
(`AUDIT_DATABASE_URL`, `AUDIT_RETENTION_DAYS`, `AUDIT_SIGNING_KEY_PATH`).

## Run
```bash
uvicorn app.main:create_app --factory --reload     # http://127.0.0.1:8000/docs
```

## Test and quality gates (run from the project root)
```bash
python -m pytest -q
ruff check .
pip-audit -r requirements.txt
```

## API
| Endpoint | Purpose |
|---|---|
| `POST /audit/events` | Append an event (timestamp is server-assigned) |
| `GET /audit/events` | Query: `actorId, resourceType, resourceId, eventType, from, to, includeArchived, limit, cursor` |
| `GET /audit/verify` | Walk the full chain; intact or first violation with its type |
| `POST /audit/retention/run` | Archive (soft-delete) records older than the retention window |
| `POST /audit/events/{eventId}/redact` | Redact declared sensitive fields without breaking the chain |
| `GET /audit/export?actorId=..&resourceId=..` | Signed, verifiable bundle |
| `GET /audit/signing-key` | Public key for bundle verification |
| `GET /audit/reports/account-access?resourceId=..` | Compliance report (Scenario C) |
| `GET /health` | Service and database status |
Events have no update or delete operation.

## End-to-end demo
```bash
curl -X POST localhost:8000/audit/events -H 'Content-Type: application/json' -d \
 '{"eventType":"USER_LOGIN","actorId":"alice","resourceType":"SESSION","resourceId":"s1","payload":{"ip":"1.1.1.1"}}'
# repeat once more with a different eventType, then:
curl localhost:8000/audit/verify          # "intact": true
python scripts/tamper.py modify 1         # edits PostgreSQL directly, bypassing the API
curl localhost:8000/audit/verify          # "intact": false, firstViolation.seq = 1, CONTENT_HASH_MISMATCH
```
Redaction: write with `"sensitiveFields": ["accountNumber"]`, then
`POST /audit/events/{eventId}/redact` with `{"fields": ["accountNumber"]}`; `/audit/verify` stays intact.

Export and independent verification:
```bash
curl "localhost:8000/audit/export?resourceId=s1" > bundle.json
curl localhost:8000/audit/signing-key                       # copy publicKey
python scripts/verify_bundle.py bundle.json --public-key <publicKey>
```

## Documentation
- `docs/REQUIREMENTS_ANALYSIS.md` - interpretation of the requirements
- `docs/ARCHITECTURE.md` - components, data model, API, decisions, redaction design, trade-offs
- `docs/SCENARIOS.md` - decomposition and validation for A, B, C
- `docs/CLARIFIED_REQUIREMENT.md` - Scenario C
- `docs/TESTING.md` - testing approach and limits
- `docs/AI_USAGE_LOG.md` - AI usage traceability
- `docs/ENGINEERING_SUMMARY.md` - plan, risks, assumptions, limitations
