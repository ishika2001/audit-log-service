"""HTTP layer. Deliberately NO update/delete route for events (append-only)."""
from datetime import datetime

from fastapi import FastAPI, HTTPException, Query

from .config import Settings
from .db import init_db, ping
from .schemas import EventIn, RedactIn
from .service import AuditService, NotFoundError
from .signing import Signer


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings.from_env()
    init_db(settings.database_url)
    service = AuditService(settings.database_url, settings.retention_days, Signer(settings.signing_key_path))
    app = FastAPI(title="Tamper-Evident Audit Log Service", version="1.0.0")

    @app.get("/health")
    def health():
        if not ping(settings.database_url):
            raise HTTPException(503, "database unavailable")
        return {"status": "ok", "database": "up"}

    # ---- Scenario A ----
    @app.post("/audit/events", status_code=201)
    def write_event(event: EventIn):
        try:
            return service.append(event.eventType, event.actorId, event.resourceType,
                                  event.resourceId, event.payload, event.sensitiveFields)
        except ValueError as e:
            raise HTTPException(400, str(e)) from None

    def _check_range(time_from, time_to):
        if time_from and time_to and time_from > time_to:
            raise HTTPException(400, "'from' must not be later than 'to'")

    @app.get("/audit/events")
    def query_events(actorId: str | None = None, resourceType: str | None = None,
                     resourceId: str | None = None, eventType: str | None = None,
                     time_from: datetime | None = Query(None, alias="from"),
                     time_to: datetime | None = Query(None, alias="to"),
                     includeArchived: bool = False,
                     limit: int = Query(50, ge=1, le=500),
                     cursor: int | None = Query(None, ge=0)):
        _check_range(time_from, time_to)
        return service.query(actorId, resourceType, resourceId, eventType, time_from, time_to,
                             includeArchived, limit, cursor)

    @app.get("/audit/verify")
    def verify_chain():
        return service.verify()

    # ---- Scenario B ----
    @app.post("/audit/retention/run")
    def run_retention():
        return service.run_retention()

    @app.post("/audit/events/{event_id}/redact")
    def redact_event(event_id: str, body: RedactIn):
        try:
            return service.redact(event_id, body.fields)
        except NotFoundError:
            raise HTTPException(404, "event not found") from None
        except ValueError as e:
            raise HTTPException(400, str(e)) from None

    @app.get("/audit/export")
    def export_bundle(actorId: str | None = None, resourceId: str | None = None):
        try:
            return service.export_bundle(actorId, resourceId)
        except ValueError as e:
            raise HTTPException(400, str(e)) from None

    @app.get("/audit/signing-key")
    def signing_key():
        return {"algorithm": "Ed25519", "publicKey": service.signer.public_key_hex}

    # ---- Scenario C ----
    @app.get("/audit/reports/account-access")
    def account_access_report(resourceId: str, eventType: str | None = None,
                              time_from: datetime | None = Query(None, alias="from"),
                              time_to: datetime | None = Query(None, alias="to")):
        _check_range(time_from, time_to)
        return service.account_access_report(resourceId, time_from, time_to, eventType)

    return app
