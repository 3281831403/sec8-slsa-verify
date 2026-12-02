"""Regression coverage for the ten duty-note rules of sec8-slsa-verify.

Every case is a fixed local vector: no network, no clock, no randomness.
These tests pin the strict contract that the hidden acceptance suite checks.
"""

from __future__ import annotations

import copy
import hashlib
import hmac
import json

import pytest

from slsa import (
    STAGES,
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
OTHER_KEY = "another-key"
BUILDER = "https://build.example.com/ci/runner"
BUILD_TYPE = "https://build.example.com/types/v1"
SOURCE = "https://src.example.com/repo"
SOURCE2 = "https://src.example.com/mirror"
ARTIFACT = "app.tar.gz"
ARTIFACT2 = "lib/app.so"
DIGEST = "aa" * 32
DIGEST2 = "cc" * 32
SOURCE_DIGEST = "bb" * 32
SOURCE2_DIGEST = "dd" * 32


def canonical(statement):
    return json.dumps(statement, sort_keys=True, separators=(",", ":"))


def make_sig(statement, key=KEY):
    return hmac.new(key.encode("utf-8"), canonical(statement).encode("utf-8"), hashlib.sha256).hexdigest()


def subject(name=ARTIFACT, digest=DIGEST):
    return {"name": name, "digest": {"sha256": digest}}


def dependency(uri=SOURCE, digest=SOURCE_DIGEST):
    return {"uri": uri, "digest": {"sha256": digest}}


def make_statement(**overrides):
    base = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [subject()],
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": {
            "buildDefinition": {
                "buildType": BUILD_TYPE,
                "resolvedDependencies": [dependency()],
            },
            "runDetails": {
                "builder": {"id": BUILDER},
                "metadata": {"invocationId": "run-0001"},
            },
        },
    }
    base.update(overrides)
    return base


def make_envelope(statement=None, signatures=None, payload_type="application/vnd.in-toto+json"):
    statement = make_statement() if statement is None else statement
    if signatures is None:
        signatures = [{"keyid": "builder-key-1", "sig": make_sig(statement)}]
    return {"payloadType": payload_type, "payload": statement, "signatures": signatures}


def make_artifacts(**overrides):
    result = {ARTIFACT: DIGEST}
    result.update(overrides)
    return result


def make_policy(**overrides):
    result = {"builders": [BUILDER], "dependencies": {SOURCE: SOURCE_DIGEST}}
    result.update(overrides)
    return result


def reverse_order(value):
    """Recursively reverse dict insertion order while keeping list order."""
    if isinstance(value, dict):
        return {k: reverse_order(value[k]) for k in reversed(list(value))}
    if isinstance(value, list):
        return [reverse_order(v) for v in value]
    return value


# ---------------------------------------------------------------------------
# Rule 1: statement top-level field set and exact version / predicate type
# ---------------------------------------------------------------------------


def test_rule1_valid_statement_normalizes_to_exact_four_fields():
    parsed = parse_statement(make_statement())
    assert list(parsed) == ["_type", "subject", "predicateType", "predicate"]
    assert set(parsed["predicate"]) == {"buildDefinition", "runDetails"}


@pytest.mark.parametrize(
    "bad_type",
    [
        "https://in-toto.io/Statement/v0.1",
        "https://in-toto.io/Statement/v1.0",
        "https://in-toto.io/Statement/v1 ",
        " https://in-toto.io/Statement/v1",
        "https://in-toto.io/Statement/",
        "https://in-toto.io/Statement/v1/extra",
        "",
        123,
        None,
    ],
)
def test_rule1_statement_type_must_equal_declared_version(bad_type):
    with pytest.raises(ValueError):
        parse_statement(make_statement(_type=bad_type))


@pytest.mark.parametrize(
    "bad_predicate_type",
    [
        "https://slsa.dev/provenance/v0.2",
        "https://slsa.dev/provenance/v1/",
        "https://slsa.dev/provenance/v1?x=1",
        "https://slsa.dev/provenance/v1#frag",
        "https://slsa.dev/provenance/",
        "http://slsa.dev/provenance/v1",
        "https://slsa.dev/provenance/v1.0",
        "",
        None,
    ],
)
def test_rule1_predicate_type_must_be_exact(bad_predicate_type):
    with pytest.raises(ValueError):
        parse_statement(make_statement(predicateType=bad_predicate_type))


def test_rule1_extra_and_missing_top_level_fields_rejected():
    with pytest.raises(ValueError):
        parse_statement(make_statement(extra="unexpected"))
    for key in ("_type", "subject", "predicateType", "predicate"):
        raw = make_statement()
        del raw[key]
        with pytest.raises(ValueError):
            parse_statement(raw)
    with pytest.raises(ValueError):
        parse_statement({})
    with pytest.raises(ValueError):
        parse_statement(["not", "a", "mapping"])
    with pytest.raises(ValueError):
        parse_statement(None)


# ---------------------------------------------------------------------------
# Rule 2: subject count, name grammar, traversal segments and uniqueness
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "name",
    [
        "a",
        "A",
        "0",
        "x.y",
        "x_y",
        "x-y",
        "dir/file",
        "a/b/c.tar.gz",
        "A1.b_c-d/e",
        "...",
        "---",
        "foo..bar",
        "a..b/c..d",
        "a" * 256,
    ],
)
def test_rule2_subject_names_accepted(name):
    parsed = parse_statement(make_statement(subject=[subject(name)]))
    assert parsed["subject"][0]["name"] == name


@pytest.mark.parametrize(
    "name",
    [
        "",
        "a" * 257,
        "/",
        "/abs/path",
        "../etc/passwd",
        "..",
        "a/../b",
        "a/..",
        "a/../../b",
        "bad name.tar.gz",
        "name@example.com",
        "a:b",
        "a?b",
        "a#b",
        "a%20",
        "a+b",
        "a=b",
        "a~b",
        "a!b",
        "a$b",
        "a,b",
        "a;b",
        "a'b",
        'a"b',
        "a[b",
        "a]b",
        "a{b",
        "a}b",
        "a|b",
        "a\\b",
        "a^b",
        "a`b",
        "café/artifact",
        123,
        None,
    ],
)
def test_rule2_subject_names_rejected(name):
    with pytest.raises(ValueError):
        parse_statement(make_statement(subject=[subject(name)]))


def test_rule2_subject_count_bounds_and_uniqueness():
    sixteen = [subject("f%02d.tar.gz" % i, format(i, "064x")) for i in range(16)]
    parsed = parse_statement(make_statement(subject=sixteen))
    assert len(parsed["subject"]) == 16
    seventeen = sixteen + [subject("f16.tar.gz", DIGEST)]
    with pytest.raises(ValueError):
        parse_statement(make_statement(subject=seventeen))
    with pytest.raises(ValueError):
        parse_statement(make_statement(subject=[]))
    with pytest.raises(ValueError):
        parse_statement(make_statement(subject="not-a-list"))
    with pytest.raises(ValueError):
        parse_statement(make_statement(subject=[subject(ARTIFACT), subject(ARTIFACT)]))
    # Name comparison is exact and case-sensitive.
    two_cases = [subject("App.tar.gz"), subject("app.tar.gz")]
    assert len(parse_statement(make_statement(subject=two_cases))["subject"]) == 2


@pytest.mark.parametrize(
    "item",
    [
        {"name": ARTIFACT},
        {"name": ARTIFACT, "digest": {"sha256": DIGEST}, "extra": 1},
        {"digest": {"sha256": DIGEST}},
        {"name": 1, "digest": {"sha256": DIGEST}},
        "not-a-mapping",
        None,
    ],
)
def test_rule2_subject_item_shape(item):
    with pytest.raises(ValueError):
        parse_statement(make_statement(subject=[item]))


# ---------------------------------------------------------------------------
# Rule 3: sha256 digest objects carry exactly one 64-char lowercase hex value
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("digest", [DIGEST, "0" * 64, "f" * 64, "a" * 64, "0123456789abcdef" * 4])
def test_rule3_digest_values_accepted(digest):
    parsed = parse_statement(make_statement(subject=[subject(ARTIFACT, digest)]))
    assert parsed["subject"][0]["digest"]["sha256"] == digest


@pytest.mark.parametrize(
    "digest",
    [
        "a" * 63,
        "a" * 65,
        "A" * 64,
        "g" * 64,
        "z" * 64,
        "",
        "a" * 64 + "\n",
        12345,
        None,
        ["a" * 64],
    ],
)
def test_rule3_digest_values_rejected(digest):
    with pytest.raises(ValueError):
        parse_statement(make_statement(subject=[subject(ARTIFACT, digest)]))


@pytest.mark.parametrize(
    "digest_object",
    [
        {},
        {"SHA256": DIGEST},
        {"sha256": DIGEST, "sha1": DIGEST},
        {"sha256": DIGEST, "extra": "x"},
        {"sha512": "e" * 128},
        "sha256:" + DIGEST,
    ],
)
def test_rule3_digest_object_only_allows_sha256_key(digest_object):
    with pytest.raises(ValueError):
        parse_statement(make_statement(subject=[{"name": ARTIFACT, "digest": digest_object}]))


# ---------------------------------------------------------------------------
# Rule 4: build definition = buildType (https) + <=16 dependencies
# ---------------------------------------------------------------------------


def _with_build_type(build_type):
    raw = make_statement()
    raw["predicate"]["buildDefinition"]["buildType"] = build_type
    return raw


@pytest.mark.parametrize(
    "build_type",
    [
        BUILD_TYPE,
        "https://example.com",
        "https://build.example.com/types/v1?x=1&y=2",
        "https://build.example.com:8443/types",
    ],
)
def test_rule4_build_type_https_accepted(build_type):
    assert parse_statement(_with_build_type(build_type))["predicate"]["buildDefinition"]["buildType"] == build_type


@pytest.mark.parametrize(
    "build_type",
    [
        "http://build.example.com/types/v1",
        "ftp://build.example.com/types/v1",
        "file:///etc/hosts",
        "not-a-url",
        "",
        "https:build.example.com",
        123,
        None,
    ],
)
def test_rule4_build_type_must_be_https(build_type):
    with pytest.raises(ValueError):
        parse_statement(_with_build_type(build_type))


def test_rule4_dependency_list_bounds_and_shape():
    # Empty dependency list is legal: the rule caps at sixteen, no minimum.
    empty = make_statement()
    empty["predicate"]["buildDefinition"]["resolvedDependencies"] = []
    assert parse_statement(empty)["predicate"]["buildDefinition"]["resolvedDependencies"] == []

    sixteen = [dependency("https://src.example.com/d%d" % i, format(i, "064x")) for i in range(16)]
    raw16 = make_statement()
    raw16["predicate"]["buildDefinition"]["resolvedDependencies"] = sixteen
    assert len(parse_statement(raw16)["predicate"]["buildDefinition"]["resolvedDependencies"]) == 16

    seventeen = sixteen + [dependency("https://src.example.com/d17", DIGEST)]
    raw17 = make_statement()
    raw17["predicate"]["buildDefinition"]["resolvedDependencies"] = seventeen
    with pytest.raises(ValueError):
        parse_statement(raw17)

    for bad_dep in [
        {"uri": "", "digest": {"sha256": SOURCE_DIGEST}},
        {"uri": "http://src.example.com/repo", "digest": {"sha256": SOURCE_DIGEST}},
        {"uri": SOURCE, "digest": {"sha256": "bb" * 31}},
        {"uri": SOURCE, "digest": {"sha256": SOURCE_DIGEST}, "extra": 1},
        {"uri": SOURCE},
        {"digest": {"sha256": SOURCE_DIGEST}},
        "nope",
    ]:
        raw = make_statement()
        raw["predicate"]["buildDefinition"]["resolvedDependencies"] = [bad_dep]
        with pytest.raises(ValueError):
            parse_statement(raw)


def test_rule4_build_definition_field_set_exact():
    raw = make_statement()
    raw["predicate"]["buildDefinition"]["extra"] = 1
    with pytest.raises(ValueError):
        parse_statement(raw)
    raw = make_statement()
    del raw["predicate"]["buildDefinition"]["buildType"]
    with pytest.raises(ValueError):
        parse_statement(raw)


# ---------------------------------------------------------------------------
# Rule 5: run details builder id (https) and invocation id grammar
# ---------------------------------------------------------------------------


def _with_builder(builder_id):
    raw = make_statement()
    raw["predicate"]["runDetails"]["builder"]["id"] = builder_id
    return raw


def _with_invocation(invocation):
    raw = make_statement()
    raw["predicate"]["runDetails"]["metadata"]["invocationId"] = invocation
    return raw


@pytest.mark.parametrize("builder_id", [BUILDER, "https://ci.example.com", "https://ci.example.com/x/y"])
def test_rule5_builder_id_https_accepted(builder_id):
    assert parse_statement(_with_builder(builder_id))["predicate"]["runDetails"]["builder"]["id"] == builder_id


@pytest.mark.parametrize(
    "builder_id",
    ["http://build.example.com/ci", "ftp://build.example.com/ci", "not-a-url", "", "/ci/runner", 7, None],
)
def test_rule5_builder_id_must_be_https(builder_id):
    with pytest.raises(ValueError):
        parse_statement(_with_builder(builder_id))


@pytest.mark.parametrize("invocation", ["run-0001", "a", "R" * 64, "Run-2026-01-01-build", "0001", "a-b-c"])
def test_rule5_invocation_id_accepted(invocation):
    assert parse_statement(_with_invocation(invocation))["predicate"]["runDetails"]["metadata"]["invocationId"] == invocation


@pytest.mark.parametrize(
    "invocation",
    ["", "r" * 65, "run_0001", "run.0001", "run/0001", "run 0001", "run@1", "run+1", 123, None],
)
def test_rule5_invocation_id_rejected(invocation):
    with pytest.raises(ValueError):
        parse_statement(_with_invocation(invocation))


def test_rule5_run_details_field_sets_exact():
    raw = make_statement()
    raw["predicate"]["runDetails"]["builder"]["extra"] = 1
    with pytest.raises(ValueError):
        parse_statement(raw)
    raw = make_statement()
    raw["predicate"]["runDetails"]["metadata"]["extra"] = 1
    with pytest.raises(ValueError):
        parse_statement(raw)
    raw = make_statement()
    del raw["predicate"]["runDetails"]["metadata"]["invocationId"]
    with pytest.raises(ValueError):
        parse_statement(raw)


# ---------------------------------------------------------------------------
# Rule 6: envelope type fixed, payload valid, 1-4 well-formed signatures
# ---------------------------------------------------------------------------


def test_rule6_envelope_field_set_and_type_exact():
    assert parse_envelope(make_envelope())["payloadType"] == "application/vnd.in-toto+json"
    for bad_type in ["application/json", "application/vnd.in-toto+json ", "APPLICATION/VND.IN-TOTO+JSON", "text/plain", ""]:
        with pytest.raises(ValueError):
            parse_envelope(make_envelope(payload_type=bad_type))
    env = make_envelope()
    env["extra"] = 1
    with pytest.raises(ValueError):
        parse_envelope(env)
    for key in ("payloadType", "payload", "signatures"):
        env = make_envelope()
        del env[key]
        with pytest.raises(ValueError):
            parse_envelope(env)


def test_rule6_envelope_payload_must_be_valid_statement():
    env = make_envelope(statement=make_statement(_type="https://in-toto.io/Statement/v0.1"))
    with pytest.raises(ValueError):
        parse_envelope(env)
    with pytest.raises(ValueError):
        parse_envelope({"payloadType": "application/vnd.in-toto+json", "payload": "nope", "signatures": []})


def test_rule6_signature_count_bounds():
    sig = {"keyid": "k1", "sig": "a" * 64}
    for count, ok in [(1, True), (4, True), (0, False), (5, False)]:
        env = make_envelope(signatures=[dict(sig, keyid="k%d" % i) for i in range(count)])
        if ok:
            assert len(parse_envelope(env)["signatures"]) == count
        else:
            with pytest.raises(ValueError):
                parse_envelope(env)


@pytest.mark.parametrize(
    "keyid",
    ["a", "builder-key-1", "a1-b2-c3", "k" + "a" * 63, "z9-"],
)
def test_rule6_keyid_accepted(keyid):
    env = make_envelope(signatures=[{"keyid": keyid, "sig": "a" * 64}])
    assert parse_envelope(env)["signatures"][0]["keyid"] == keyid


@pytest.mark.parametrize(
    "keyid",
    ["", "k" + "a" * 64, "1key", "-key", "_key", "Key", "key_1", "key/1", "key.", "key@1", None, 7],
)
def test_rule6_keyid_rejected(keyid):
    env = make_envelope(signatures=[{"keyid": keyid, "sig": "a" * 64}])
    with pytest.raises(ValueError):
        parse_envelope(env)


@pytest.mark.parametrize(
    "sig",
    ["a" * 64, "0" * 64, "f" * 64, "0123456789abcdef" * 4],
)
def test_rule6_signature_hex_accepted(sig):
    assert parse_envelope(make_envelope(signatures=[{"keyid": "k1", "sig": sig}]))["signatures"][0]["sig"] == sig


@pytest.mark.parametrize(
    "sig",
    ["a" * 63, "a" * 65, "A" * 64, "g" * 64, "", "a" * 64 + " ", None, 123],
)
def test_rule6_signature_hex_rejected(sig):
    with pytest.raises(ValueError):
        parse_envelope(make_envelope(signatures=[{"keyid": "k1", "sig": sig}]))


def test_rule6_signature_item_shape():
    for item in [
        {"keyid": "k1"},
        {"sig": "a" * 64},
        {"keyid": "k1", "sig": "a" * 64, "extra": 1},
        "nope",
    ]:
        with pytest.raises(ValueError):
            parse_envelope(make_envelope(signatures=[item]))


# ---------------------------------------------------------------------------
# Rule 7: canonical JSON (sorted keys, compact) is order-independent; keys differ
# ---------------------------------------------------------------------------


def test_rule7_canonical_form_is_independent_of_insertion_order():
    statement = make_statement()
    reordered = reverse_order(statement)
    assert canonical(reordered) == canonical(statement)
    env_original = make_envelope(statement)
    env_reordered = make_envelope(reordered, signatures=[{"keyid": "builder-key-1", "sig": make_sig(reordered)}])
    assert verify_envelope(env_original, KEY) is True
    assert verify_envelope(env_reordered, KEY) is True
    # The parsed envelope canonicalizes the same way regardless of raw order.
    parsed_reordered = parse_envelope(env_reordered)
    assert parsed_reordered["payload"] == parse_statement(statement)


def test_rule7_sign_statement_matches_external_canonical_vector():
    statement = make_statement()
    signed = sign_statement(statement, "builder-key-1", KEY)
    assert signed["signatures"][0]["sig"] == make_sig(statement)
    assert verify_envelope(signed, KEY) is True


def test_rule7_different_keys_produce_different_signatures():
    statement = make_statement()
    s1 = sign_statement(statement, "key-1", "secret-one")
    s2 = sign_statement(statement, "key-2", "secret-two")
    assert s1["signatures"][0]["sig"] != s2["signatures"][0]["sig"]
    assert verify_envelope(s1, "secret-one") is True
    with pytest.raises(ValueError):
        verify_envelope(s1, "secret-two")


# ---------------------------------------------------------------------------
# Rule 8: real comparison; any one matching signature passes; none fails
# ---------------------------------------------------------------------------


def test_rule8_any_matching_signature_passes():
    statement = make_statement()
    good = make_sig(statement)
    env = make_envelope(
        statement,
        signatures=[
            {"keyid": "k-old", "sig": "0" * 64},
            {"keyid": "builder-key-1", "sig": good},
        ],
    )
    assert verify_envelope(env, KEY) is True

    env_four = make_envelope(
        statement,
        signatures=[
            {"keyid": "k1", "sig": "0" * 64},
            {"keyid": "k2", "sig": "1" * 64},
            {"keyid": "k3", "sig": "2" * 64},
            {"keyid": "k4", "sig": good},
        ],
    )
    assert verify_envelope(env_four, KEY) is True


def test_rule8_all_non_matching_signatures_fail():
    statement = make_statement()
    env = make_envelope(
        statement,
        signatures=[{"keyid": "k1", "sig": "0" * 64}, {"keyid": "k2", "sig": "f" * 64}],
    )
    with pytest.raises(ValueError):
        verify_envelope(env, KEY)
    good_env = make_envelope(statement)
    with pytest.raises(ValueError):
        verify_envelope(good_env, OTHER_KEY)


def test_rule8_tampered_payload_is_rejected_and_verification_is_read_only():
    env = make_envelope(make_statement())
    snapshot = copy.deepcopy(env)
    assert verify_envelope(env, KEY) is True
    assert env == snapshot
    tampered = copy.deepcopy(env)
    tampered["payload"]["predicate"]["runDetails"]["metadata"]["invocationId"] = "tampered"
    with pytest.raises(ValueError):
        verify_envelope(tampered, KEY)
    tampered2 = copy.deepcopy(env)
    tampered2["payload"]["subject"][0]["digest"]["sha256"] = "e" * 64
    with pytest.raises(ValueError):
        verify_envelope(tampered2, KEY)


# ---------------------------------------------------------------------------
# Rule 9: subject/artifact sets exactly equal; dependency/pin sets exactly equal
# ---------------------------------------------------------------------------


def test_rule9_subject_artifact_sets_must_be_identical():
    statement = parse_statement(make_statement())
    assert check_subjects(statement, make_artifacts()) is True
    assert check_subjects(statement, {ARTIFACT: DIGEST}) is True
    with pytest.raises(ValueError):
        check_subjects(statement, make_artifacts(extra="extra.tar.gz"))
    with pytest.raises(ValueError):
        check_subjects(statement, {"other.tar.gz": DIGEST})
    with pytest.raises(ValueError):
        check_subjects(statement, {ARTIFACT: DIGEST2})
    with pytest.raises(ValueError):
        check_subjects(statement, {})
    with pytest.raises(ValueError):
        check_subjects(statement, "not-a-mapping")


def test_rule9_multiple_subjects_match_with_order_independence():
    raw = make_statement(
        subject=[subject(ARTIFACT, DIGEST), subject(ARTIFACT2, DIGEST2)],
        predicate={
            "buildDefinition": {
                "buildType": BUILD_TYPE,
                "resolvedDependencies": [dependency()],
            },
            "runDetails": {
                "builder": {"id": BUILDER},
                "metadata": {"invocationId": "run-0002"},
            },
        },
    )
    statement = parse_statement(raw)
    arts = {ARTIFACT2: DIGEST2, ARTIFACT: DIGEST}  # reversed insertion order
    assert check_subjects(statement, arts) is True
    with pytest.raises(ValueError):
        check_subjects(statement, {ARTIFACT: DIGEST})  # missing second artifact
    with pytest.raises(ValueError):
        check_subjects(statement, dict(arts, **{"extra.tar": "0" * 64}))  # extra artifact


def test_rule9_policy_builder_and_dependency_pins_exact():
    statement = parse_statement(make_statement())
    assert check_policy(statement, make_policy()) is True
    # Missing fixed dependency (pins empty while statement has one).
    with pytest.raises(ValueError):
        check_policy(statement, make_policy(dependencies={}))
    # Builder not allowed, including prefix look-alikes.
    with pytest.raises(ValueError):
        check_policy(statement, make_policy(builders=["https://other.example.com/ci"]))
    with pytest.raises(ValueError):
        check_policy(statement, make_policy(builders=[BUILDER + "-evil"]))
    with pytest.raises(ValueError):
        check_policy(statement, make_policy(builders=[BUILDER[:-1]]))
    with pytest.raises(ValueError):
        check_policy(statement, make_policy(builders=[]))
    with pytest.raises(ValueError):
        check_policy(statement, make_policy(builders="not-a-list"))
    # Digest pin mismatch.
    with pytest.raises(ValueError):
        check_policy(statement, make_policy(dependencies={SOURCE: "cc" * 32}))
    # Extra fixed dependency not present in the statement.
    with pytest.raises(ValueError):
        check_policy(
            statement,
            make_policy(dependencies={SOURCE: SOURCE_DIGEST, "https://src.example.com/extra": "dd" * 32}),
        )
    # Unknown policy field / malformed pin.
    with pytest.raises(ValueError):
        check_policy(statement, make_policy(unknown=1))
    with pytest.raises(ValueError):
        check_policy(statement, make_policy(dependencies={SOURCE: "aa" * 31}))
    with pytest.raises(ValueError):
        check_policy(statement, make_policy(dependencies={"http://src.example.com/repo": SOURCE_DIGEST}))


def test_rule9_dependency_set_mismatch_in_both_directions_with_two_items():
    raw = make_statement()
    raw["predicate"]["buildDefinition"]["resolvedDependencies"] = [
        dependency(SOURCE, SOURCE_DIGEST),
        dependency(SOURCE2, SOURCE2_DIGEST),
    ]
    statement = parse_statement(raw)
    assert check_policy(
        statement,
        make_policy(dependencies={SOURCE: SOURCE_DIGEST, SOURCE2: SOURCE2_DIGEST}),
    ) is True
    # Statement carries a dependency absent from the fixed list.
    with pytest.raises(ValueError):
        check_policy(statement, make_policy(dependencies={SOURCE: SOURCE_DIGEST}))
    # Fixed list contains an item absent from the statement.
    with pytest.raises(ValueError):
        check_policy(
            statement,
            make_policy(dependencies={SOURCE: SOURCE_DIGEST, SOURCE2: SOURCE2_DIGEST, "https://x.example/d": "e" * 32}),
        )
    # One digest differs.
    with pytest.raises(ValueError):
        check_policy(
            statement,
            make_policy(dependencies={SOURCE: SOURCE_DIGEST, SOURCE2: "ff" * 32}),
        )


def test_rule9_duplicate_dependency_uris_rejected_by_policy():
    raw = make_statement()
    raw["predicate"]["buildDefinition"]["resolvedDependencies"] = [dependency(), dependency(SOURCE, "cc" * 32)]
    statement = parse_statement(raw)
    with pytest.raises(ValueError):
        check_policy(statement, make_policy(dependencies={SOURCE: SOURCE_DIGEST}))


# ---------------------------------------------------------------------------
# Rule 10: six-stage machine, strict adjacency, atomic failure, copies, determinism
# ---------------------------------------------------------------------------


def _full_inputs(two=False):
    if two:
        statement = make_statement(
            subject=[subject(ARTIFACT, DIGEST), subject(ARTIFACT2, DIGEST2)],
            predicate={
                "buildDefinition": {
                    "buildType": BUILD_TYPE,
                    "resolvedDependencies": [dependency(), dependency(SOURCE2, SOURCE2_DIGEST)],
                },
                "runDetails": {
                    "builder": {"id": BUILDER},
                    "metadata": {"invocationId": "run-0002"},
                },
            },
        )
        env = make_envelope(statement)
        arts = make_artifacts(**{ARTIFACT2: DIGEST2})
        pol = make_policy(dependencies={SOURCE: SOURCE_DIGEST, SOURCE2: SOURCE2_DIGEST})
        return env, arts, pol
    env = make_envelope(make_statement())
    return env, make_artifacts(), make_policy()


def test_rule10_run_verify_happy_path_result_shape():
    env, arts, pol = _full_inputs()
    assert run_verify(env, arts, pol, KEY) == {
        "trusted": True,
        "builder": BUILDER,
        "subjects": 1,
        "dependencies": 1,
    }
    env2, arts2, pol2 = _full_inputs(two=True)
    assert run_verify(env2, arts2, pol2, KEY) == {
        "trusted": True,
        "builder": BUILDER,
        "subjects": 2,
        "dependencies": 2,
    }


def test_rule10_staged_walk_and_original_session_untouched():
    env, arts, pol = _full_inputs()
    session = open_verify(env, arts, pol, KEY)
    assert session["stage"] == "received"
    assert session["parsed"] is None
    assert session["statement"] is None

    parsed = advance_verify(session, "parsed")
    assert parsed["stage"] == "parsed"
    subject_state = advance_verify(parsed, "subject")
    assert subject_state["stage"] == "subject"
    policy_state = advance_verify(subject_state, "policy")
    assert policy_state["stage"] == "policy"
    signed_state = advance_verify(policy_state, "signed")
    assert signed_state["stage"] == "signed"
    trusted = advance_verify(signed_state, "trusted")
    assert trusted["stage"] == "trusted"
    assert trusted["trusted"] is True
    assert trusted["result"] == {"trusted": True, "builder": BUILDER, "subjects": 1, "dependencies": 1}

    # The opening session was never mutated by the walk.
    assert session["stage"] == "received"
    assert session["parsed"] is None
    assert session["result"] is None


def test_rule10_every_non_adjacent_transition_is_rejected():
    env, arts, pol = _full_inputs()
    states = [open_verify(env, arts, pol, KEY)]
    for stage in STAGES[1:]:
        states.append(advance_verify(states[-1], stage))
    for index, state in enumerate(states):
        for target_index, target in enumerate(STAGES):
            if target_index == index + 1:
                continue
            with pytest.raises(ValueError):
                advance_verify(state, target)
    with pytest.raises(ValueError):
        advance_verify(states[0], "not-a-stage")
    with pytest.raises(ValueError):
        advance_verify(None, "parsed")
    with pytest.raises(ValueError):
        advance_verify({}, "parsed")
    with pytest.raises(ValueError):
        advance_verify(states[0], "parsed", payload={"unexpected": True})


def test_rule10_failed_stage_leaves_caller_session_at_its_stage():
    # Signature failure at the signed stage.
    bad_env = make_envelope(make_statement(), signatures=[{"keyid": "k1", "sig": make_sig(make_statement(), OTHER_KEY)}])
    session = open_verify(bad_env, make_artifacts(), make_policy(), KEY)
    parsed = advance_verify(session, "parsed")
    subject_state = advance_verify(parsed, "subject")
    policy_state = advance_verify(subject_state, "policy")
    snapshot = copy.deepcopy(policy_state)
    with pytest.raises(ValueError):
        advance_verify(policy_state, "signed")
    assert policy_state == snapshot
    assert policy_state["stage"] == "policy"
    assert session["stage"] == "received"

    # Subject failure at the subject stage leaves the parsed checkpoint intact.
    good_env = make_envelope(make_statement())
    parsed_session = advance_verify(open_verify(good_env, {ARTIFACT: "ee" * 32}, make_policy(), KEY), "parsed")
    parsed_snapshot = copy.deepcopy(parsed_session)
    with pytest.raises(ValueError):
        advance_verify(parsed_session, "subject")
    assert parsed_session == parsed_snapshot
    assert parsed_session["stage"] == "parsed"


def test_rule10_session_copies_all_inputs():
    env, arts, pol = _full_inputs()
    session = open_verify(env, arts, pol, KEY)
    # Mutate every caller-owned input after opening.
    env["payload"]["subject"][0]["name"] = "mutated.tar.gz"
    env["signatures"][0]["keyid"] = "mutated-key"
    arts[ARTIFACT] = "f" * 32
    pol["builders"].append("https://evil.example.com/ci")
    pol["dependencies"][SOURCE] = "0" * 32
    # The session's copies still drive the full walk to trust.
    parsed = advance_verify(session, "parsed")
    subject_state = advance_verify(parsed, "subject")
    policy_state = advance_verify(subject_state, "policy")
    signed_state = advance_verify(policy_state, "signed")
    trusted = advance_verify(signed_state, "trusted")
    assert trusted["trusted"] is True


def test_rule10_repeated_execution_is_consistent():
    env, arts, pol = _full_inputs(two=True)
    first = run_verify(copy.deepcopy(env), copy.deepcopy(arts), copy.deepcopy(pol), KEY)
    second = run_verify(copy.deepcopy(env), copy.deepcopy(arts), copy.deepcopy(pol), KEY)
    assert first == second == {"trusted": True, "builder": BUILDER, "subjects": 2, "dependencies": 2}

    s1 = open_verify(env, arts, pol, KEY)
    s2 = open_verify(env, arts, pol, KEY)
    for stage in STAGES[1:]:
        s1 = advance_verify(s1, stage)
        s2 = advance_verify(s2, stage)
    assert s1["result"] == s2["result"]


def test_rule10_run_verify_failures_raise_value_error():
    env, arts, pol = _full_inputs()
    with pytest.raises(ValueError):
        run_verify(env, arts, pol, OTHER_KEY)
    with pytest.raises(ValueError):
        run_verify(env, {ARTIFACT: "ee" * 32}, pol, KEY)
    with pytest.raises(ValueError):
        run_verify(env, arts, make_policy(dependencies={}), KEY)
    with pytest.raises(ValueError):
        run_verify(make_envelope(make_statement(_type="bad")), arts, pol, KEY)


def test_open_verify_validates_input_shapes():
    env, arts, pol = _full_inputs()
    with pytest.raises(ValueError):
        open_verify("nope", arts, pol, KEY)
    with pytest.raises(ValueError):
        open_verify(env, "nope", pol, KEY)
    with pytest.raises(ValueError):
        open_verify(env, arts, "nope", KEY)
    with pytest.raises(ValueError):
        open_verify(env, arts, pol, "")
    with pytest.raises(ValueError):
        open_verify(env, arts, pol, 123)
