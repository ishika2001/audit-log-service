import json
import subprocess
import sys
from datetime import timedelta

from app import hashing
from app.service import utcnow

from .helpers import make_event, write


def _bundle(client, **params):
    return client.get("/audit/export", params=params).json()


def _pubkey(client):
    return client.get("/audit/signing-key").json()["publicKey"]


def _run_verifier(tmp_path, bundle, pubkey):
    path = tmp_path / "bundle.json"
    path.write_text(json.dumps(bundle))
    return subprocess.run([sys.executable, "scripts/verify_bundle.py", str(path), "--public-key", pubkey],
                          capture_output=True, text=True)


def test_export_requires_a_filter(client):
    assert client.get("/audit/export").status_code == 400


def test_export_by_resource_contains_only_matching_records(client):
    write(client, resourceId="r1")
    write(client, resourceId="r2")
    write(client, resourceId="r1")
    b = _bundle(client, resourceId="r1")
    assert [r["seq"] for r in b["records"]] == [1, 3]
    assert b["chainHeadAtExport"]["seq"] == 3
    assert b["hashAlgorithm"] == "SHA-256" and b["genesisHash"] == hashing.GENESIS_HASH


def test_export_by_actor(client):
    write(client, actorId="zed")
    write(client, actorId="amy")
    assert len(_bundle(client, actorId="zed")["records"]) == 1


def test_export_includes_archived_and_redacted_records(client, service):
    service.append("OLD", "zed", "T", "r", {}, timestamp=utcnow() - timedelta(days=100))
    client.post("/audit/retention/run")
    sens = client.post("/audit/events", json=make_event(
        actorId="zed", payload={"acct": "123"}, sensitiveFields=["acct"])).json()
    client.post(f"/audit/events/{sens['eventId']}/redact", json={"fields": ["acct"]})
    records = _bundle(client, actorId="zed")["records"]
    assert len(records) == 2 and records[1]["payload"]["acct"] is None


def test_untouched_bundle_passes_standalone_verifier(client, tmp_path):
    write(client, resourceId="r1")
    sens = client.post("/audit/events", json=make_event(
        resourceId="r1", payload={"acct": "123"}, sensitiveFields=["acct"])).json()
    client.post(f"/audit/events/{sens['eventId']}/redact", json={"fields": ["acct"]})
    write(client, resourceId="r1")
    run = _run_verifier(tmp_path, _bundle(client, resourceId="r1"), _pubkey(client))
    assert run.returncode == 0, run.stdout + run.stderr


def test_altered_bundle_is_rejected(client, tmp_path):
    write(client)
    b = _bundle(client, actorId="alice")
    b["records"][0]["actorId"] = "mallory"
    assert _run_verifier(tmp_path, b, _pubkey(client)).returncode == 1


def test_forger_who_recomputes_hashes_cannot_forge_the_signature(client, tmp_path):
    write(client)
    b = _bundle(client, actorId="alice")
    r = b["records"][0]
    r["eventType"] = "FORGED"
    c = hashing.content_fields(r["seq"], r["eventId"], r["eventType"], r["actorId"], r["resourceType"],
                               r["resourceId"], r["timestamp"], r["payload"], r["commitments"])
    r["contentHash"] = hashing.content_hash(c)
    r["hash"] = hashing.record_hash(r["prevHash"], r["contentHash"])
    assert _run_verifier(tmp_path, b, _pubkey(client)).returncode == 1


def test_wrong_public_key_is_rejected(client, tmp_path):
    write(client)
    other_key = "00" * 32
    assert _run_verifier(tmp_path, _bundle(client, actorId="alice"), other_key).returncode == 1
