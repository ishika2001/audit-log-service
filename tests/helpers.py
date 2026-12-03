import psycopg


def make_event(**over):
    e = {"eventType": "USER_LOGIN", "actorId": "alice", "resourceType": "SESSION",
         "resourceId": "s-1", "payload": {"ip": "10.0.0.1"}}
    e.update(over)
    return e


def write(client, n=1, **over):
    """POST n events through the API and return the stored records."""
    return [client.post("/audit/events", json=make_event(**over)).json() for _ in range(n)]


def db_exec(settings, sql, params=()):
    """Change data directly in PostgreSQL, bypassing the API (simulates tampering)."""
    with psycopg.connect(settings.database_url) as conn:
        conn.execute(sql, params)
