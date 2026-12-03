# AI Usage Log

Tool: Claude. Secure use: no real client data or secrets are put into prompts.

| # | Date | Task | Prompt summary | Decision (accepted / modified / rejected) | Reason | Commit |
|---|------|------|----------------|-------------------------------------------|--------|--------|
| 1 | 2026-12-03 | Requirement analysis and commit plan | Gave Claude the assignment text; asked for a requirement breakdown, a solution outline plan | Accepted: server-assigned timestamp, SHA-256, soft-delete retention, salted-commitment redaction. Modified: switched storage from SQLite to PostgreSQL. | Postgres is production-like and not forbidden by the brief | commit 1 |