"""HTTP layer. Event routes are added in later commits (append-only: no update/delete routes)."""
from fastapi import FastAPI, HTTPException

from .config import Settings
from .db import init_db, ping


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings.from_env()
    init_db(settings.database_url)
    app = FastAPI(title="Tamper-Evident Audit Log Service", version="1.0.0")

    @app.get("/health")
    def health():
        if not ping(settings.database_url):
            raise HTTPException(503, "database unavailable")
        return {"status": "ok", "database": "up"}

    return app