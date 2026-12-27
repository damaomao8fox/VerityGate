"""Minimal Observation/v1 metadata shared by trusted collectors and reviewers.

No I/O, no credentials, no target values and no verdicts. An observation's
source_kind is provenance, not evidence that a claimed state is correct.
Artifact/event validation is performed by the collecting adapter; this
module additionally checks exact scope/digest references before consumption.
"""
from __future__ import annotations

from hashlib import sha256
import json
import re
from typing import Any

SCHEMA = "shipready.observation/v1"
SCOPE_FIELDS = ("project_id", "revision", "run_id", "case_id", "case_version")
NULLABLE_FIELDS = ("event_id", "event_kind", "step_id", "assertion_id", "page_id",
                   "request_id", "operation_id", "seq", "clock_id", "evidence_id", "evidence_digest", "status")
SOURCE_KINDS = {"client_observed", "service_reported", "independent_service_read", "unknown"}
COMPLETENESS = {"COMPLETE", "PARTIAL", "MISSING"}
REASONS = {"NOT_APPLICABLE", "NOT_CAPTURED", "MISSING_EVIDENCE", "UNVERIFIED_EVIDENCE",
           "TRUNCATED", "UNCONFIRMED_REQUEST", "SERVICE_SELF_REPORT", "PRODUCER_CLOCK_UNKNOWN",
           "EXPIRED", "READER_UNAVAILABLE", "NOT_AUTHORIZED", "DISPLAY_LIMIT",
           "MISSING_OPERATION", "UNVERIFIED_PAGE", "UNBOUND_SCOPE"}
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z", re.ASCII)
_HASH = re.compile(r"[0-9a-f]{64}\Z", re.ASCII)
_PAGE = re.compile(r"pg_[0-9a-f]{32}\Z", re.ASCII)
_OPERATION = re.compile(r"op_[0-9a-f]{32}\Z", re.ASCII)
_STATUS = {"PASS", "FAIL", "BLOCKED", "UNVERIFIED", "OBSERVED", "CANCELLED", "TRUNCATED",
           "FINISHED", "STARTED", "ERROR", "MISSING", "INVALID", "RECEIVED", "INTERRUPTED", "ok", "error", "cancelled"}
_ALLOWED = {"schema", *SCOPE_FIELDS, *NULLABLE_FIELDS, "source_kind", "completeness",
            "null_reasons", "limitations", "evidence_refs"}


def identifier(value: Any) -> bool:
    return isinstance(value, str) and _ID.fullmatch(value) is not None


def digest_valid(value: Any) -> bool:
    return isinstance(value, str) and _HASH.fullmatch(value) is not None


def page_id_valid(value: Any) -> bool:
    return isinstance(value, str) and _PAGE.fullmatch(value) is not None


def operation_id_valid(value: Any) -> bool:
    return isinstance(value, str) and _OPERATION.fullmatch(value) is not None


def status_valid(value: Any) -> bool:
    return (type(value) is int and 100 <= value <= 599) or (isinstance(value, str) and value in _STATUS)


def canonical(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def digest(value: Any) -> str:
    return sha256(canonical(value)).hexdigest()


def validate_scope(scope: dict) -> bool:
    return isinstance(scope, dict) and all(identifier(scope.get(k)) for k in SCOPE_FIELDS[:-1]) and (
        type(scope.get("case_version")) is int and 1 <= scope["case_version"] <= 1_000_000)


def _reference(ref: Any) -> bool:
    return isinstance(ref, dict) and set(ref) == {"evidence_id", "evidence_digest"} and (
        identifier(ref["evidence_id"]) and digest_valid(ref["evidence_digest"]))


def validate_observation(row: dict) -> bool:
    """Schema only, emphatically not a verification of supplied evidence."""
    try:
        if (not isinstance(row, dict) or set(row) != _ALLOWED or row["schema"] != SCHEMA
                or not validate_scope(row) or row["source_kind"] not in SOURCE_KINDS
                or row["completeness"] not in COMPLETENESS):
            return False
        for field in NULLABLE_FIELDS:
            val = row[field]
            if val is None:
                continue
            if field == "seq":
                if type(val) is not int or not 0 < val <= 1_000_000:return False
            elif field == "evidence_digest":
                if not digest_valid(val):return False
            elif field == "page_id":
                if not page_id_valid(val):return False
            elif field == "operation_id":
                if not operation_id_valid(val):return False
            elif field == "status":
                if not status_valid(val):return False
            elif not identifier(val):
                return False
        missing = {k for k in NULLABLE_FIELDS if row[k] is None}
        null_reasons = row["null_reasons"]
        if not isinstance(null_reasons, dict) or set(null_reasons) != missing or any(v not in REASONS for v in null_reasons.values()):
            return False
        limits = row["limitations"]
        if not isinstance(limits, list) or len(limits) > len(REASONS) or len(limits) != len(set(limits)) or any(v not in REASONS for v in limits):
            return False
        refs = row["evidence_refs"]
        if not isinstance(refs, list) or len(refs) > 10 or any(not _reference(r) for r in refs):
            return False
        if len(refs) != len({r["evidence_id"] for r in refs}) or ("evidence_id" in missing) != ("evidence_digest" in missing):
            return False
        if not refs:
            if row["completeness"] != "MISSING" or row["source_kind"] != "unknown" or row["evidence_id"] is not None:
                return False
        else:
            if refs[0] != {"evidence_id": row["evidence_id"], "evidence_digest": row["evidence_digest"]} or row["completeness"] == "MISSING":
                return False
        if row["completeness"] == "COMPLETE":
            if (row["source_kind"] in {"unknown", "service_reported"} or limits
                    or any(v != "NOT_APPLICABLE" for v in null_reasons.values())):
                return False
        if row["source_kind"] == "independent_service_read":
            if row["operation_id"] is None or row["seq"] is None or row["clock_id"] is None:
                return False
        return True
    except (KeyError, TypeError, ValueError):
        return False


def make_observation(scope: dict, *, source_kind: str, completeness: str,
                     evidence_refs=(), null_reasons: dict | None = None, limitations=(), **fields) -> dict:
    """Construct bounded metadata, explicitly marking absent identities."""
    if not validate_scope(scope) or set(fields) - set(NULLABLE_FIELDS):
        raise ValueError("INVALID_OBSERVATION_SCOPE")
    refs = [dict(r) for r in evidence_refs]
    row = {"schema": SCHEMA, **{k: scope[k] for k in SCOPE_FIELDS},
           **{k: fields.get(k) for k in NULLABLE_FIELDS},
           "source_kind": source_kind, "completeness": completeness, "evidence_refs": refs,
           "limitations": sorted(set(limitations))}
    if refs:
        row["evidence_id"], row["evidence_digest"] = refs[0]["evidence_id"], refs[0]["evidence_digest"]
    reasons = null_reasons or {}
    row["null_reasons"] = {k: reasons.get(k, "NOT_CAPTURED") for k in NULLABLE_FIELDS if row[k] is None}
    if not validate_observation(row):
        raise ValueError("INVALID_OBSERVATION")
    return row


def references_match(row: dict, scope: dict, verified_evidence: dict) -> bool:
    """Check metadata against exact scope and *independently resolved* proofs.

    verified_evidence is provided by a trusted server/observer after byte
    readback and adapter-specific event validation, NOT request data.
    Each proof has SCOPE_FIELDS, sha256, and kind. For independent reads
    only a separately verified independent_readback proof is eligible.
    A successful match is still not a business verdict.
    """
    if (not validate_observation(row) or not validate_scope(scope) or not isinstance(verified_evidence, dict)
            or any(row[k] != scope[k] for k in SCOPE_FIELDS) or not row["evidence_refs"]):
        return False
    for ref in row["evidence_refs"]:
        proof = verified_evidence.get(ref["evidence_id"])
        if (not isinstance(proof, dict) or any(proof.get(k) != scope[k] for k in SCOPE_FIELDS)
                or proof.get("sha256") != ref["evidence_digest"]):
            return False
    primary = verified_evidence[row["evidence_id"]]
    if row["event_id"] is not None:
        bindings=primary.get("event_bindings")
        if not isinstance(bindings,dict):return False
        binding = bindings.get(row["event_id"])
        if not isinstance(binding, dict) or any(binding.get(k) != row[k] for k in
                ("seq", "event_kind", "source_kind", "step_id", "assertion_id", "page_id", "request_id", "operation_id", "clock_id", "status")):
            return False
    if row["source_kind"] == "independent_service_read" and (
            primary.get("kind") != "independent_readback" or primary.get("operation_id") != row["operation_id"]):
        return False
    # A trace receipt or screenshot is never promoted by changing its label.
    if row["source_kind"] == "service_reported" and primary.get("kind") != "runtime_trace":
        return False
    return True


# V4 shared internal operation-observation scope. This does not change the
# legacy Observation/v1 shape. Build/plan/rule digests are frozen identities,
# not permission or proof of an actual target execution.
OPERATION_SCOPE_FIELDS = (*SCOPE_FIELDS, "plan_digest", "rule_digest", "target_build")


def validate_operation_scope(scope: dict) -> bool:
    return validate_scope(scope) and all(digest_valid(scope.get(k)) for k in OPERATION_SCOPE_FIELDS[len(SCOPE_FIELDS):])


def validate_operation_keys(keys: tuple) -> bool:
    return (isinstance(keys,tuple) and len(keys)==2 and all(digest_valid(k) for k in keys)
            and keys[0]!=keys[1])
