"""One explicitly registered operation-key invariant, not a generic rule DSL.

The caller must be a trusted internal evidence adapter which has independently
verified the observation bytes and correlation. Nothing here imports target
code or accepts an HTTP request. Until a real adapter supplies all phases, the
product keeps this capability BLOCKED; synthetic tests do not sign a live path.
"""
from __future__ import annotations

import re

from .oracle_manifest import OPERATION_COMPARATOR, digest

_HASH=re.compile(r"[0-9a-f]{64}\Z")
_ID=re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z")
_PHASES=("baseline","same_first","same_second","after_duplicate","detail","new_operation","after_new")
_READS={"baseline","after_duplicate","after_new"}


def _hash(value):
    return isinstance(value,str) and bool(_HASH.fullmatch(value))


def _id(value):
    return isinstance(value,str) and bool(_ID.fullmatch(value))


def compare_operation_key(contract, scope, observations):
    """Return PASS/FAIL only from complete scoped, independently read state.

    Each phase carries an explicit causal predecessor. Sequence numbers are
    compared only within a clock, never across services. Raw keys/record IDs
    are represented as digests. The final observation after the approved
    window is required; a transient result is not a final verdict.
    """
    def result(status,reason,refs=()):
        return {"status":status,"reason_code":reason,"evidence_refs":list(refs)}
    try:
        if (contract["comparator_id"]!=OPERATION_COMPARATOR or contract["comparator_version"]!=1 or
                contract["source_kind"]!="business_invariant"):
            return result("BLOCKED","OPERATION_CONTRACT_UNAPPROVED_OR_UNSUPPORTED")
        op=contract["operation_key"]; delay=contract["allowed_delay_ms"]
        if (type(delay) is not int or not 0<=delay<=60000 or
                any(type(op[k]) is not int or op[k]!=v for k,v in (("initial_count",0),("after_duplicate_count",1),("after_new_key_count",1)))):
            return result("BLOCKED","OPERATION_CONTRACT_UNAPPROVED_OR_UNSUPPORTED")
        same,new=digest(op["same_key"]),digest(op["new_key"])
        if same==new or not isinstance(observations,list) or len(observations)!=len(_PHASES):
            return result("UNKNOWN","REQUIRED_INDEPENDENT_PHASES_MISSING")
        rows={row["phase"]:row for row in observations}
        if set(rows)!=set(_PHASES):
            return result("UNKNOWN","REQUIRED_INDEPENDENT_PHASES_MISSING")
        identities=set(); last_seq={}; previous=None; refs=[]; events=[]
        keys=("project_id","revision","run_id","case_id","case_version","rule_digest")
        for phase in _PHASES:
            row=rows[phase]
            if (row.get("schema")!="shipready.operation-observation/v1" or row.get("independently_verified") is not True or
                    row.get("completeness")!="COMPLETE" or any(row.get(k)!=scope.get(k) or scope.get(k) is None for k in keys)
                    or not _id(row.get("observation_id")) or row["observation_id"] in identities or
                    not _id(row.get("evidence_id")) or not _hash(row.get("evidence_digest")) or
                    not _id(row.get("clock_id")) or type(row.get("seq")) is not int or row["seq"]<=last_seq.get(row["clock_id"],0)
                    or row.get("causal_after")!=previous):
                return result("UNKNOWN","UNVERIFIED_OR_MISMATCHED_OPERATION_EVIDENCE")
            identities.add(row["observation_id"]); last_seq[row["clock_id"]]=row["seq"];previous=row["observation_id"]
            wanted="independent_service_read" if phase in _READS else "client_observed"
            if row.get("source_kind")!=wanted:
                return result("UNKNOWN","INDEPENDENT_READBACK_REQUIRED")
            if phase in _READS:
                records=row.get("records")
                if (not isinstance(records,dict) or set(records)!={same,new} or
                    any(not isinstance(v,list) or len(v)>1000 or any(not _hash(item) for item in v)
                        or len(v)!=len(set(v)) for v in records.values())):
                    return result("UNKNOWN","READBACK_SHAPE_OR_UNIQUE_IDS_UNVERIFIED")
                if phase!="baseline" and (row.get("window_complete") is not True or
                    type(row.get("window_elapsed_ms")) is not int or row["window_elapsed_ms"]<delay):
                    return result("UNKNOWN","APPROVED_OBSERVATION_WINDOW_INCOMPLETE")
            elif phase=="detail":
                if row.get("operation_key_digest")!=same or not _hash(row.get("logical_id_digest")):
                    return result("UNKNOWN","DETAIL_RECORD_ID_UNAVAILABLE")
            else:
                expected=new if phase=="new_operation" else same
                if (row.get("operation_key_digest")!=expected or not _id(row.get("operation_id"))
                    or not _id(row.get("request_id")) or row.get("trigger_observed") is not True):
                    return result("UNKNOWN","ACTUAL_OPERATION_TRIGGER_UNVERIFIED")
                events.append((row["operation_id"],row["request_id"]))
            refs.append({"evidence_id":row["evidence_id"],"evidence_digest":row["evidence_digest"],"observation_id":row["observation_id"],
                         "source_kind":wanted,"phase":phase})
        if len({x[0] for x in events})!=3 or len({x[1] for x in events})!=3:
            return result("UNKNOWN","REPEATED_TRIGGER_EVIDENCE_REUSED")
        if len({rows[p]["evidence_id"] for p in _READS})!=len(_READS):
            return result("UNKNOWN","INDEPENDENT_READBACK_ARTIFACT_REUSED")
        baseline=rows["baseline"]["records"]
        if baseline[same] or baseline[new]:
            return result("BLOCKED","FROZEN_EMPTY_PRECONDITION_NOT_MET",refs)
        duplicate=rows["after_duplicate"]["records"]
        final=rows["after_new"]["records"]
        if len(duplicate[same])!=1 or duplicate[new]:
            return result("FAIL","APPROVED_DUPLICATE_WRITE_INVARIANT_VIOLATED",refs)
        if rows["detail"]["logical_id_digest"]!=duplicate[same][0]:
            return result("FAIL","DETAIL_AND_INDEPENDENT_READBACK_DISAGREE",refs)
        if (final[same]!=duplicate[same] or len(final[new])!=1 or final[new][0]==duplicate[same][0]):
            return result("FAIL","APPROVED_DISTINCT_KEY_INVARIANT_VIOLATED",refs)
        return result("PASS","COMPLETE_INDEPENDENT_OPERATION_KEY_PROOF",refs)
    except (KeyError,TypeError,ValueError,AttributeError):
        return result("UNKNOWN","REQUIRED_INDEPENDENT_PHASES_MISSING")
