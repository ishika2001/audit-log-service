#!/usr/bin/env python3
"""Demo helper: tamper with the database directly, bypassing the API.

  python scripts/tamper.py modify 2     # change event_type of record seq=2
  python scripts/tamper.py delete 2     # delete record seq=2
Uses AUDIT_DATABASE_URL (default: the docker-compose database).
"""
import os
import sys

import psycopg

URL = os.environ.get("AUDIT_DATABASE_URL", "postgresql://audit:audit@localhost:5432/audit")

if len(sys.argv) != 3 or sys.argv[1] not in ("modify", "delete"):
    sys.exit(__doc__)
mode, seq = sys.argv[1], int(sys.argv[2])
with psycopg.connect(URL) as conn:
    if mode == "modify":
        conn.execute("UPDATE audit_records SET event_type = 'TAMPERED' WHERE seq = %s", (seq,))
    else:
        conn.execute("DELETE FROM audit_records WHERE seq = %s", (seq,))
print(f"{mode} applied to seq {seq}")
