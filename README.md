# Tamper-Evident Audit Log Service

Append-only audit log with a SHA-256 hash chain. Built with Python, FastAPI and PostgreSQL.

## Status
Work in progress. Setup, API and testing sections are completed as features are added.

## Planned scope
- Scenario A: write/query API, hash chain, `GET /audit/verify`
- Scenario B: retention, structured redaction, signed export bundle
- Scenario C: compliance reporting for client account access

## Docs
- `docs/REQUIREMENTS_ANALYSIS.md` - how the requirements were interpreted
- `docs/AI_USAGE_LOG.md` - AI usage traceability