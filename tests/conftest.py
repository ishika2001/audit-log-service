import os

import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.db import connect, init_db, ping
from app.main import create_app
from app.service import AuditService

TEST_DB_URL = os.environ.get("AUDIT_TEST_DATABASE_URL",
                             "postgresql://audit:audit@localhost:5432/audit_test")


@pytest.fixture
def settings(tmp_path):
    if not ping(TEST_DB_URL):
        pytest.fail("Test database not reachable. Start it with: docker compose up -d --wait")
    init_db(TEST_DB_URL)
    with connect(TEST_DB_URL) as conn:  # clean slate for every test
        conn.execute("TRUNCATE audit_records")
    return Settings(database_url=TEST_DB_URL, retention_days=30,
                    signing_key_path=str(tmp_path / "key.pem"))


@pytest.fixture
def client(settings):
    return TestClient(create_app(settings))


@pytest.fixture
def service(settings):
    """Direct access to the service (used to create records with old timestamps)."""
    return AuditService(settings.database_url, settings.retention_days)
