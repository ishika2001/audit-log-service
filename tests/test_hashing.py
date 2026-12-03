"""Pure unit tests: no database needed."""
from app import hashing as h


def _content(**over):
    base = dict(seq=1, event_id="e-1", event_type="USER_LOGIN", actor_id="alice",
                resource_type="SESSION", resource_id="s-1", timestamp="2026-01-01T00:00:00.000000Z",
                payload={"ip": "10.0.0.1"}, commitments={})
    base.update(over)
    return h.content_fields(**base)


def test_genesis_hash_is_64_zeros():
    assert h.GENESIS_HASH == "0" * 64


def test_sha256_known_vector():
    assert h.sha256_hex(b"abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"


def test_canonical_ignores_key_order_and_whitespace():
    a = h.canonical({"b": 1, "a": {"y": 2, "x": 3}})
    b = h.canonical({"a": {"x": 3, "y": 2}, "b": 1})
    assert a == b == b'{"a":{"x":3,"y":2},"b":1}'


def test_canonical_handles_unicode():
    assert h.canonical({"n": "Zoë"}) == '{"n":"Zoë"}'.encode("utf-8")


def test_content_hash_is_deterministic():
    assert h.content_hash(_content()) == h.content_hash(_content())


def test_any_field_change_changes_content_hash():
    base = h.content_hash(_content())
    for change in (dict(seq=2), dict(event_id="e-2"), dict(event_type="X"), dict(actor_id="bob"),
                   dict(resource_type="Y"), dict(resource_id="s-2"),
                   dict(timestamp="2026-01-01T00:00:00.000001Z"), dict(payload={"ip": "10.0.0.2"})):
        assert h.content_hash(_content(**change)) != base, change


def test_record_hash_depends_on_previous_hash():
    c = h.content_hash(_content())
    assert h.record_hash(h.GENESIS_HASH, c) != h.record_hash("a" * 64, c)


def test_chain_of_three_propagates_a_change():
    def chain(event_types):
        prev, hashes = h.GENESIS_HASH, []
        for i, et in enumerate(event_types, start=1):
            prev = h.record_hash(prev, h.content_hash(_content(seq=i, event_type=et)))
            hashes.append(prev)
        return hashes

    original = chain(["A", "B", "C"])
    tampered = chain(["A", "X", "C"])  # change only the 2nd record
    assert original[0] == tampered[0]
    assert original[1] != tampered[1]
    assert original[2] != tampered[2]  # the change propagates to every later hash


def test_commitment_hides_value_and_depends_on_salt():
    salt1, salt2 = "11" * 16, "22" * 16
    c1 = h.commit_value(salt1, "1234-5678")
    assert "1234" not in c1
    assert c1 == h.commit_value(salt1, "1234-5678")
    assert c1 != h.commit_value(salt2, "1234-5678")
    assert c1 != h.commit_value(salt1, "9999-0000")


def test_sensitive_value_is_replaced_by_commitment_in_hashed_payload():
    c = h.commit_value("11" * 16, "1234-5678")
    p = h.hashable_payload({"accountNumber": "1234-5678", "action": "VIEW"}, {"accountNumber": c})
    assert p == {"accountNumber": {"$commitment": c}, "action": "VIEW"}


def test_redacting_value_does_not_change_content_hash():
    c = h.commit_value("11" * 16, "1234-5678")
    before = _content(payload={"accountNumber": "1234-5678"}, commitments={"accountNumber": c})
    after = _content(payload={"accountNumber": None}, commitments={"accountNumber": c})
    assert h.content_hash(before) == h.content_hash(after)