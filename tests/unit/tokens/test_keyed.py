from dataclasses import replace

import pytest

from papilio_security.tokens import KeyedTokens, KeyedVerifier, Tokens


def test_key_rotation_reads_previous_records_but_always_issues_with_active_key() -> None:
    old_key = KeyedTokens.generate_key()
    old = KeyedTokens(old_key, purpose="api-key", key_id="old")
    issued = old.issue()
    active_key = KeyedTokens.generate_key()
    active = KeyedTokens(
        active_key, purpose="api-key", key_id="active", previous_keys={"old": old_key}
    )
    retired = KeyedTokens(active_key, purpose="api-key", key_id="active")

    saved = KeyedVerifier(issued.verifier.key_id, issued.verifier.digest)
    presented = active.parse(issued.token)
    assert presented is not None
    assert active.matches(presented, saved)
    assert not retired.matches(presented, saved)
    assert active.issue().verifier.key_id == "active"
    assert issued.token not in repr(issued)
    assert repr(saved.digest) not in repr(saved)


def test_keyed_verifier_is_bound_to_purpose_and_key_id() -> None:
    key = bytes(32)
    codec = KeyedTokens(key, purpose="api-key", key_id="write", previous_keys={"old": key})
    other = KeyedTokens(key, purpose="reset", key_id="write")
    issued = codec.issue()
    presented = codec.parse(issued.token)
    assert presented is not None

    altered_id = replace(issued.verifier, key_id="old")
    assert not codec.matches(presented, altered_id)
    assert not other.matches(presented, issued.verifier)
    assert not codec.matches(presented, replace(issued.verifier, digest=b""))


def test_legacy_and_keyed_tokens_coexist_without_fallback() -> None:
    old = Tokens(purpose="api-key")
    keyed = KeyedTokens(bytes(32), purpose="api-key", key_id="active")
    legacy = old.issue()
    issued = keyed.issue()

    assert old.parse(issued.token) is None
    assert keyed.parse(legacy.token) is None


def test_stored_keyed_verifier_is_compatible_across_processes() -> None:
    key = bytes(range(32))
    codec = KeyedTokens(key, purpose="api-key", key_id="active")
    raw = "pt2." + "A" * 22 + "." + "B" * 42 + "A"
    expected = bytes.fromhex("e022c581420f174846ef30c98c252b76dcdc1ac1beec6a5c21c7701d26c6748e")
    stored = KeyedVerifier("active", expected)
    presented = codec.parse(raw)

    assert presented is not None
    assert codec.matches(presented, stored)


def test_keyed_token_rejects_duplicate_key_ids_and_short_previous_keys() -> None:
    with pytest.raises(ValueError, match="active"):
        KeyedTokens(
            bytes(32), purpose="api-key", key_id="active", previous_keys={"active": bytes(32)}
        )
    with pytest.raises(ValueError, match="32 bytes"):
        KeyedTokens(bytes(32), purpose="api-key", key_id="active", previous_keys={"old": b"short"})
