# Testing approach
Run from the project root with PostgreSQL up (`docker compose up -d --wait`): `python -m pytest -q`.
Tests use the separate `audit_test` database, truncated before each test. The API is exercised through FastAPI's
TestClient; tampering is done with raw SQL against PostgreSQL, bypassing the API.

Covered: hashing rules; write validation; append-only routes; 30 concurrent appends forming one chain; every query
filter, combinations, time range and pagination; every violation type including a forger who recomputes hashes;
retention with verify; redaction (chain valid, value and salt gone, edits detected); export bundle (valid, altered,
forged, wrong key) via the standalone script; compliance report including a broken-chain flag.

Not covered, and why: load/performance testing (verify is O(n) by design); authN/authZ (out of scope);
tail-truncation detection (inherent limit, documented); failure of the database mid-request.

Quality gates: `ruff check .` (lint), `pip-audit -r requirements.txt` (dependency vulnerabilities), pytest.
