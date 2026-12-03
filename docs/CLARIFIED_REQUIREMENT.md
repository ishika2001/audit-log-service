# Scenario C - Clarified Requirement

**Product statement:** "Regulators need to be able to audit access to client account data."

## Ambiguities identified
| # | Question | Assumption used (if no answer) |
|---|---|---|
| 1 | What is "client account data"? | A resource with `resourceType = CLIENT_ACCOUNT`; `resourceId` is the account id |
| 2 | What counts as "access"? | Any audit event recorded against that account (views, exports, updates); narrowable with `eventType` |
| 3 | Is reading the audit log itself also "access"? | Out of scope; not logged |
| 4 | Who is the regulator and how do they authenticate? | Out of scope (no authN/authZ in the prototype) |
| 5 | Output format and period? | JSON; optional `from`/`to`; whole history if omitted |
| 6 | Include archived (retention) records? | Yes: regulators need history |
| 7 | Must the report prove it is trustworthy? | Yes: it embeds the chain verification result and chain head |
| 8 | Who writes the access events? | Upstream systems call `POST /audit/events`; not enforced |
| 9 | Retention periods per regulation? | One global configurable window |

Questions I would ask Product before production: which systems emit access events, required retention per
regulation, report format (CSV/PDF), who may request reports, and whether report generation must itself be audited.

## Clarified requirement (worked from)
> Given a client account id and an optional time period, the system returns who (actor) accessed that account,
> how many times, what kind of events, and when, covering all stored records including archived ones,
> together with proof of whether the audit chain is intact.

## Design decisions it produced
- No new storage: the report is a read model over the existing chain (`GET /audit/reports/account-access`).
- Response: totals, per-actor summary (count, first/last timestamp, event types), event list with record hashes, `integrity` block.
- Reuses `verify()`, so every report states chain health at generation time; record hashes allow cross-checking against an export bundle.

## Implemented vs scoped out
Implemented: report endpoint and tests.
Scoped out: authentication/authorization, report pagination (all matching events are returned), PDF/CSV output,
scheduled reports, auditing of report generation, per-regulation retention rules.
