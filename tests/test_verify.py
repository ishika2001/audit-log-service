from app import hashing

from .helpers import db_exec, write


def _verify(client):
    return client.get("/audit/verify").json()


def test_empty_chain_is_intact(client):
    v = _verify(client)
    assert v["intact"] is True and v["recordsChecked"] == 0 and v["chainHead"] is None


def test_untouched_chain_is_intact(client):
    write(client, 5)
    v = _verify(client)
    assert v["intact"] and v["recordsChecked"] == 5
    assert v["chainHead"]["seq"] == 5 and v["firstViolation"] is None


def test_detects_modified_field(client, settings):
    write(client, 5)
    db_exec(settings, "UPDATE audit_records SET actor_id='mallory' WHERE seq=3")
    v = _verify(client)
    assert not v["intact"]
    assert v["firstViolation"]["seq"] == 3
    assert v["firstViolation"]["violationType"] == "CONTENT_HASH_MISMATCH"


def test_detects_modified_payload(client, settings):
    write(client, 3)
    db_exec(settings, """UPDATE audit_records SET payload='{"ip":"6.6.6.6"}' WHERE seq=2""")
    assert _verify(client)["firstViolation"]["seq"] == 2


def test_detects_deleted_record(client, settings):
    write(client, 5)
    db_exec(settings, "DELETE FROM audit_records WHERE seq=3")
    f = _verify(client)["firstViolation"]
    assert f["seq"] == 4 and f["violationType"] == "SEQUENCE_GAP"


def test_detects_altered_prev_hash(client, settings):
    write(client, 3)
    db_exec(settings, "UPDATE audit_records SET prev_hash=%s WHERE seq=2", ("f" * 64,))
    assert _verify(client)["firstViolation"]["violationType"] == "PREV_HASH_MISMATCH"


def test_detects_altered_record_hash(client, settings):
    write(client, 3)
    db_exec(settings, "UPDATE audit_records SET hash=%s WHERE seq=2", ("e" * 64,))
    f = _verify(client)["firstViolation"]
    assert f["seq"] == 2 and f["violationType"] == "RECORD_HASH_MISMATCH"


def test_forger_who_recomputes_hashes_is_caught_at_next_record(client, settings):
    """Attacker edits record 2 AND recomputes its hashes: record 3's link no longer matches."""
    r2 = write(client, 4)[1]
    content = hashing.content_fields(2, r2["eventId"], "FORGED", r2["actorId"], r2["resourceType"],
                                     r2["resourceId"], r2["timestamp"], r2["payload"], {})
    ch = hashing.content_hash(content)
    rh = hashing.record_hash(r2["prevHash"], ch)
    db_exec(settings, "UPDATE audit_records SET event_type='FORGED', content_hash=%s, hash=%s WHERE seq=2",
            (ch, rh))
    f = _verify(client)["firstViolation"]
    assert f["seq"] == 3 and f["violationType"] == "PREV_HASH_MISMATCH"


def test_reports_first_of_several_violations(client, settings):
    write(client, 6)
    db_exec(settings, "UPDATE audit_records SET actor_id='x' WHERE seq IN (5, 2)")
    assert _verify(client)["firstViolation"]["seq"] == 2
