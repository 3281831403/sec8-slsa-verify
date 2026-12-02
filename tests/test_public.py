"""Public contract tests for SLSA provenance verification."""

from __future__ import annotations

import hashlib
import hmac
import json

import pytest

from slsa import (
    advance_verify,
    check_policy,
    check_subjects,
    open_verify,
    parse_envelope,
    parse_statement,
    run_verify,
    sign_statement,
    verify_envelope,
)

KEY = "slsa-test-key"
BUILDER = "https://build.example.com/ci/runner"
BUILD_TYPE = "https://build.example.com/types/v1"
SOURCE = "https://src.example.com/repo"
ARTIFACT = "app.tar.gz"
DIGEST = "aa" * 32
SOURCE_DIGEST = "bb" * 32


def make_statement(**overrides):
    base = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": ARTIFACT, "digest": {"sha256": DIGEST}}],
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": {
            "buildDefinition": {
                "buildType": BUILD_TYPE,
                "resolvedDependencies": [{"uri": SOURCE, "digest": {"sha256": SOURCE_DIGEST}}],
            },
            "runDetails": {
                "builder": {"id": BUILDER},
                "metadata": {"invocationId": "run-0001"},
            },
        },
    }
    base.update(overrides)
    return base


def canonical(statement):
    return json.dumps(statement, sort_keys=True, separators=(",", ":"))


def make_signature(statement, key=KEY):
    return hmac.new(key.encode("utf-8"), canonical(statement).encode("utf-8"), hashlib.sha256).hexdigest()


def envelope(statement):
    return {
        "payloadType": "application/vnd.in-toto+json",
        "payload": statement,
        "signatures": [{"keyid": "builder-key-1", "sig": make_signature(statement)}],
    }


def test_statement_text() -> None:
    parsed = parse_statement(make_statement())
    assert parsed["subject"][0]["digest"]["sha256"] == DIGEST
    assert parsed["predicate"]["runDetails"]["builder"]["id"] == BUILDER
    with pytest.raises(ValueError):
        parse_statement(make_statement(_type="https://in-toto.io/Statement/v0.1"))
    for name in ("../etc/passwd", "/absolute/path", "bad name.tar.gz"):
        with pytest.raises(ValueError):
            parse_statement(make_statement(subject=[{"name": name, "digest": {"sha256": DIGEST}}]))
    with pytest.raises(ValueError):
        parse_statement(make_statement(subject=[{"name": ARTIFACT, "digest": {"sha256": "aa" * 31}}]))
    with pytest.raises(ValueError):
        parse_statement(make_statement(predicateType="https://slsa.dev/provenance/v0.2"))
    with pytest.raises(ValueError):
        parse_statement(
            make_statement(
                subject=[
                    {"name": ARTIFACT, "digest": {"sha256": DIGEST}},
                    {"name": ARTIFACT, "digest": {"sha256": DIGEST}},
                ]
            )
        )


def test_envelope_signature_and_canonical_form() -> None:
    statement = make_statement()
    env = envelope(statement)
    assert parse_envelope(env)["signatures"][0]["sig"] == make_signature(statement)
    assert verify_envelope(env, KEY) is True
    with pytest.raises(ValueError):
        verify_envelope(env, "another-key")
    with pytest.raises(ValueError):
        parse_envelope(dict(env, payloadType="application/json"))
    signed = sign_statement(statement, "builder-key-1", KEY)
    assert signed["signatures"][0]["sig"] == make_signature(statement)
    assert verify_envelope(signed, KEY) is True
    upper = envelope(statement)
    upper["signatures"][0]["sig"] = upper["signatures"][0]["sig"].upper()
    with pytest.raises(ValueError):
        parse_envelope(upper)


def test_subjects_must_match_exactly() -> None:
    statement = parse_statement(make_statement())
    assert check_subjects(statement, {ARTIFACT: DIGEST}) is True
    with pytest.raises(ValueError):
        check_subjects(statement, {ARTIFACT: DIGEST, "extra.tar.gz": "cc" * 32})
    with pytest.raises(ValueError):
        check_subjects(statement, {"other.tar.gz": DIGEST})
    with pytest.raises(ValueError):
        check_subjects(statement, {ARTIFACT: "dd" * 32})
    with pytest.raises(ValueError):
        check_subjects(statement, {})


def test_policy_builder_and_dependency_pins() -> None:
    statement = parse_statement(make_statement())
    policy = {"builders": [BUILDER], "dependencies": {SOURCE: SOURCE_DIGEST}}
    assert check_policy(statement, policy) is True
    with pytest.raises(ValueError):
        check_policy(statement, {"builders": [BUILDER], "dependencies": {}})
    with pytest.raises(ValueError):
        check_policy(statement, {"builders": ["https://other.example.com/ci"], "dependencies": {SOURCE: SOURCE_DIGEST}})
    with pytest.raises(ValueError):
        check_policy(statement, {"builders": [BUILDER], "dependencies": {SOURCE: "cc" * 32}})
    with pytest.raises(ValueError):
        check_policy(statement, {"builders": [], "dependencies": {SOURCE: SOURCE_DIGEST}})
    with pytest.raises(ValueError):
        check_policy(
            statement,
            {"builders": [BUILDER], "dependencies": {SOURCE: SOURCE_DIGEST, "https://src.example.com/extra": "dd" * 32}},
        )


def test_verification_pipeline_is_staged() -> None:
    env = envelope(make_statement())
    artifacts = {ARTIFACT: DIGEST}
    policy = {"builders": [BUILDER], "dependencies": {SOURCE: SOURCE_DIGEST}}
    result = run_verify(env, artifacts, policy, KEY)
    assert result == {"trusted": True, "builder": BUILDER, "subjects": 1, "dependencies": 1}
    session = open_verify(env, artifacts, policy, KEY)
    with pytest.raises(ValueError):
        advance_verify(session, "subject")
    parsed = advance_verify(session, "parsed")
    with pytest.raises(ValueError):
        advance_verify(parsed, "parsed")
    subject = advance_verify(parsed, "subject")
    policy_state = advance_verify(subject, "policy")
    signed = advance_verify(policy_state, "signed")
    trusted = advance_verify(signed, "trusted")
    assert trusted["trusted"] is True
    assert session["stage"] == "received"
    assert session["parsed"] is None
    with pytest.raises(ValueError):
        run_verify(env, artifacts, policy, "another-key")
    with pytest.raises(ValueError):
        run_verify(env, {ARTIFACT: "ee" * 32}, policy, KEY)