"""SLSA provenance: in-toto statements, DSSE-like envelopes, subject and
dependency pinning, builder authorization and the verification stage machine.

A verification walks ``received -> parsed -> subject -> policy -> signed -> trusted``.
"""

from __future__ import annotations

import copy
import hashlib
import hmac
import json
import string

STAGES = ("received", "parsed", "subject", "policy", "signed", "trusted")
STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
PREDICATE_TYPE = "https://slsa.dev/provenance/v1"
ENVELOPE_TYPE = "application/vnd.in-toto+json"
MAX_SUBJECTS = 16
MAX_DEPENDENCIES = 16
MAX_SIGNATURES = 4

_HEX = set("0123456789abcdef")
_NAME = set(string.ascii_letters + string.digits + "._-")
_KEYID = set(string.ascii_lowercase + string.digits + "-")
_INVOCATION = set(string.ascii_letters + string.digits + "-")


def _digest(value):
    if not isinstance(value, str) or len(value) != 64:
        raise ValueError("digests must be thirty-two bytes of hex")
    if any(char not in _HEX for char in value):
        raise ValueError("digests must be lowercase hex")
    return value


def _subject_name(name):
    if not isinstance(name, str) or not 1 <= len(name) <= 256:
        raise ValueError("subject names must be short strings")
    if name.startswith("/"):
        raise ValueError("subject names must stay inside the artifact set")
    if ".." in name.split("/"):
        raise ValueError("subject names must not contain '..' path segments")
    if any(char not in _NAME and char != "/" for char in name):
        raise ValueError("subject name characters are not allowed")
    return name


def _https(value, what):
    if not isinstance(value, str) or not 8 <= len(value) <= 200:
        raise ValueError("%s must be a short https URI" % what)
    if not value.startswith("https://"):
        raise ValueError("%s must use https" % what)
    if any(char in value for char in " <>\"\t\n"):
        raise ValueError("%s must be a clean URI" % what)
    return value


def _keyid(value):
    if not isinstance(value, str) or not 1 <= len(value) <= 64:
        raise ValueError("key ids must be short strings")
    if value[0] not in set(string.ascii_lowercase):
        raise ValueError("key ids must start with a letter")
    if any(char not in _KEYID for char in value):
        raise ValueError("key id characters are not allowed")
    return value


def _dependencies(raw):
    if not isinstance(raw, (list, tuple)) or len(raw) > MAX_DEPENDENCIES:
        raise ValueError("resolved dependencies are out of range")
    checked = []
    for item in raw:
        if not isinstance(item, dict) or set(item) != {"uri", "digest"}:
            raise ValueError("dependencies need a uri and a digest")
        _https(item["uri"], "dependency uri")
        if not isinstance(item["digest"], dict) or set(item["digest"]) != {"sha256"}:
            raise ValueError("dependencies only carry sha256 digests")
        checked.append({"uri": item["uri"], "digest": {"sha256": _digest(item["digest"]["sha256"])}})
    return checked


def parse_statement(raw):
    """Validate an in-toto statement and normalize it."""
    if not isinstance(raw, dict):
        raise ValueError("statement must be a mapping")
    if set(raw) != {"_type", "subject", "predicateType", "predicate"}:
        raise ValueError("statement fields are incomplete or unknown")
    if raw["_type"] != STATEMENT_TYPE:
        raise ValueError("unsupported statement type")
    subjects_raw = raw.get("subject")
    if not isinstance(subjects_raw, (list, tuple)) or not 1 <= len(subjects_raw) <= MAX_SUBJECTS:
        raise ValueError("subjects must hold one to sixteen entries")
    subjects = []
    names = []
    for item in subjects_raw:
        if not isinstance(item, dict) or set(item) != {"name", "digest"}:
            raise ValueError("subjects need a name and a digest")
        name = _subject_name(item["name"])
        if name in names:
            raise ValueError("subject names must be unique")
        names.append(name)
        if not isinstance(item["digest"], dict) or set(item["digest"]) != {"sha256"}:
            raise ValueError("subjects only carry sha256 digests")
        subjects.append({"name": name, "digest": {"sha256": _digest(item["digest"]["sha256"])}})
    if raw.get("predicateType") != PREDICATE_TYPE:
        raise ValueError("unsupported predicate type")
    predicate = raw.get("predicate")
    if not isinstance(predicate, dict) or set(predicate) != {"buildDefinition", "runDetails"}:
        raise ValueError("predicate fields are incomplete or unknown")
    definition = predicate["buildDefinition"]
    if not isinstance(definition, dict) or set(definition) != {"buildType", "resolvedDependencies"}:
        raise ValueError("build definition fields are incomplete or unknown")
    build_type = _https(definition["buildType"], "build type")
    dependencies = _dependencies(definition["resolvedDependencies"])
    details = predicate["runDetails"]
    if not isinstance(details, dict) or set(details) != {"builder", "metadata"}:
        raise ValueError("run details fields are incomplete or unknown")
    builder = details["builder"]
    if not isinstance(builder, dict) or set(builder) != {"id"}:
        raise ValueError("the builder needs an id")
    builder_id = _https(builder["id"], "builder id")
    metadata = details["metadata"]
    if not isinstance(metadata, dict) or set(metadata) != {"invocationId"}:
        raise ValueError("run metadata fields are incomplete or unknown")
    invocation = metadata["invocationId"]
    if not isinstance(invocation, str) or not 1 <= len(invocation) <= 64:
        raise ValueError("invocation id must be a short string")
    if any(char not in _INVOCATION for char in invocation):
        raise ValueError("invocation id characters are not allowed")
    return {
        "_type": raw["_type"],
        "subject": subjects,
        "predicateType": raw["predicateType"],
        "predicate": {
            "buildDefinition": {"buildType": build_type, "resolvedDependencies": dependencies},
            "runDetails": {"builder": {"id": builder_id}, "metadata": {"invocationId": invocation}},
        },
    }


def _canonical(statement):
    return json.dumps(statement, sort_keys=True, separators=(",", ":"))


def _signature(statement, key):
    return hmac.new(key.encode("utf-8"), _canonical(statement).encode("utf-8"), hashlib.sha256).hexdigest()


def sign_statement(statement, keyid, key):
    """Wrap a statement in a signed envelope."""
    _keyid(keyid)
    if not isinstance(key, str) or not key:
        raise ValueError("signing key must be a non-empty string")
    parsed = parse_statement(statement)
    return {
        "payloadType": ENVELOPE_TYPE,
        "payload": parsed,
        "signatures": [{"keyid": keyid, "sig": _signature(parsed, key)}],
    }


def parse_envelope(raw):
    """Validate a signed envelope and its statement payload."""
    if not isinstance(raw, dict) or set(raw) != {"payloadType", "payload", "signatures"}:
        raise ValueError("envelope fields are incomplete or unknown")
    if raw.get("payloadType") != ENVELOPE_TYPE:
        raise ValueError("unsupported envelope payload type")
    payload = parse_statement(raw.get("payload"))
    signatures_raw = raw.get("signatures")
    if not isinstance(signatures_raw, (list, tuple)) or not 1 <= len(signatures_raw) <= MAX_SIGNATURES:
        raise ValueError("envelopes need one to four signatures")
    signatures = []
    for item in signatures_raw:
        if not isinstance(item, dict) or set(item) != {"keyid", "sig"}:
            raise ValueError("signatures need a key id and a signature")
        _keyid(item["keyid"])
        if not isinstance(item["sig"], str) or len(item["sig"]) != 64:
            raise ValueError("signatures must be thirty-two bytes of hex")
        if any(char not in _HEX for char in item["sig"]):
            raise ValueError("signatures must be lowercase hex")
        signatures.append({"keyid": item["keyid"], "sig": item["sig"]})
    return {"payloadType": ENVELOPE_TYPE, "payload": payload, "signatures": signatures}


def verify_envelope(envelope, key):
    """Verify that a signature in the envelope matches the key."""
    if not isinstance(key, str) or not key:
        raise ValueError("verification key must be a non-empty string")
    parsed = parse_envelope(envelope)
    expected = _signature(parsed["payload"], key)
    for signature in parsed["signatures"]:
        if hmac.compare_digest(signature["sig"], expected):
            return True
    raise ValueError("no signature matches the key")


def check_subjects(statement, artifacts):
    """Require the statement subjects to match the artifact digests exactly."""
    if not isinstance(artifacts, dict) or not artifacts:
        raise ValueError("artifacts must be a non-empty mapping")
    subjects = statement["subject"]
    names = [item["name"] for item in subjects]
    if len(set(names)) != len(names):
        raise ValueError("subject names must be unique")
    if set(names) != set(artifacts):
        raise ValueError("statement subjects do not match the artifacts")
    for item in subjects:
        if artifacts[item["name"]] != item["digest"]["sha256"]:
            raise ValueError("artifact digest does not match the subject")
    return True


def check_policy(statement, policy):
    """Check the builder against an allow list and the dependencies against pins."""
    if not isinstance(policy, dict) or set(policy) - {"builders", "dependencies"}:
        raise ValueError("policy has unknown fields")
    builders = policy.get("builders")
    if not isinstance(builders, (list, tuple)) or not builders:
        raise ValueError("the policy needs at least one builder")
    for builder in builders:
        _https(builder, "allowed builder")
    pins = policy.get("dependencies", {})
    if not isinstance(pins, dict):
        raise ValueError("dependency pins must be a mapping")
    for uri, digest in pins.items():
        _https(uri, "pinned dependency")
        _digest(digest)
    predicate = statement["predicate"]
    builder_id = predicate["runDetails"]["builder"]["id"]
    if builder_id not in builders:
        raise ValueError("the builder is not allowed by the policy")
    dependencies = predicate["buildDefinition"]["resolvedDependencies"]
    uris = [item["uri"] for item in dependencies]
    if len(set(uris)) != len(uris):
        raise ValueError("dependency uris must be unique")
    if set(uris) != set(pins):
        raise ValueError("dependencies do not match the pinned set")
    for item in dependencies:
        if pins[item["uri"]] != item["digest"]["sha256"]:
            raise ValueError("dependency digest does not match the pin")
    return True


def open_verify(envelope, artifacts, policy, key):
    """Open a verification session in the received stage."""
    if not isinstance(envelope, dict):
        raise ValueError("envelope must be a mapping")
    if not isinstance(artifacts, dict):
        raise ValueError("artifacts must be a mapping")
    if not isinstance(policy, dict):
        raise ValueError("policy must be a mapping")
    if not isinstance(key, str) or not key:
        raise ValueError("verification key must be a non-empty string")
    return {
        "stage": "received",
        "envelope": copy.deepcopy(envelope),
        "artifacts": copy.deepcopy(artifacts),
        "policy": copy.deepcopy(policy),
        "key": key,
        "parsed": None,
        "statement": None,
        "trusted": False,
        "result": None,
    }


def advance_verify(session, stage, payload=None):
    """Move a verification session exactly one stage forward."""
    if not isinstance(session, dict) or session.get("stage") not in STAGES:
        raise ValueError("session must be a live verification")
    if not isinstance(stage, str) or stage not in STAGES:
        raise ValueError("unknown stage")
    current = STAGES.index(session["stage"])
    target = STAGES.index(stage)
    if target != current + 1:
        raise ValueError("verification stages advance one step at a time")
    state = copy.deepcopy(session)
    if payload is not None:
        raise ValueError("verification stages take no payload")
    if stage == "parsed":
        state["parsed"] = parse_envelope(state["envelope"])
        state["statement"] = state["parsed"]["payload"]
    elif stage == "subject":
        check_subjects(state["statement"], state["artifacts"])
    elif stage == "policy":
        check_policy(state["statement"], state["policy"])
    elif stage == "signed":
        verify_envelope(state["parsed"], state["key"])
    else:
        predicate = state["statement"]["predicate"]
        state["trusted"] = True
        state["result"] = {
            "trusted": True,
            "builder": predicate["runDetails"]["builder"]["id"],
            "subjects": len(state["statement"]["subject"]),
            "dependencies": len(predicate["buildDefinition"]["resolvedDependencies"]),
        }
    state["stage"] = stage
    return state


def run_verify(envelope, artifacts, policy, key):
    """Parse, check subjects, check policy, verify and trust in one call."""
    session = open_verify(envelope, artifacts, policy, key)
    session = advance_verify(session, "parsed")
    session = advance_verify(session, "subject")
    session = advance_verify(session, "policy")
    session = advance_verify(session, "signed")
    session = advance_verify(session, "trusted")
    return dict(session["result"])