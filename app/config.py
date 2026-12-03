"""Runtime settings, read from environment variables (defaults match docker-compose.yml)."""
import os
from dataclasses import dataclass

DEFAULT_DATABASE_URL = "postgresql://audit:audit@localhost:5432/audit"


@dataclass(frozen=True)
class Settings:
    database_url: str = DEFAULT_DATABASE_URL
    retention_days: int = 365
    signing_key_path: str = "data/signing_key.pem"

    @classmethod
    def from_env(cls) -> "Settings":
        return cls(
            database_url=os.environ.get("AUDIT_DATABASE_URL", DEFAULT_DATABASE_URL),
            retention_days=int(os.environ.get("AUDIT_RETENTION_DAYS", "365")),
            signing_key_path=os.environ.get("AUDIT_SIGNING_KEY_PATH", "data/signing_key.pem"),
        )