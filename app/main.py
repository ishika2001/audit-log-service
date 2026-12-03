"""HTTP layer. Deliberately NO update/delete route for events (append-only)."""

from fastapi import FastAPI, HTTPException

from .config import Settings
from .db import init_db, ping
from .schemas import EventIn
from .service import AuditService


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings.from_env()
    init_db(settings.database_url)
    service = AuditService(settings.database_url, settings.retention_days)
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
                                  event.resourceId, event.payload)
        except ValueError as e:
            raise HTTPException(400, str(e)) from None

    return app
