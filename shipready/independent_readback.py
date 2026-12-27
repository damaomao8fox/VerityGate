"""Trusted, in-process independent readback for a pre-authorized scope.

An owner-side verifier or isolated fixture supplies the actual reader. This
module is deliberately NOT a public endpoint, generic SQL/HTTP adapter, login
helper, or parser for target-service receipts. The registered reader must be
independent of the tested write path and authorized for the fixed target.
Only bounded counts, pseudonymous result digests and enumerated state leave
the reader. No query, credentials, bodies, errors or database paths persist.
"""
from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
import json
import time
from typing import Callable
from uuid import uuid4

from .observation_contract import (
    SCOPE_FIELDS, NULLABLE_FIELDS, canonical, digest, digest_valid,
    identifier, operation_id_valid, make_observation, validate_scope, references_match,
)

SOURCE = "shipready.independent-readback/v1"
_STAGES = {"before", "after", "reopened", "refreshed", "new_context", "relogin", "restart", "repeat", "new_key", "denied"}
_STATES = {"ABSENT", "READY", "PENDING", "COMPLETE", "CANCELLED", "FAILED", "UNKNOWN"}
_FIELDS = {"record_count","record_digests","state","value_digest"}
_MAX_RECORDS = 128


def _snapshot(value):
    if (not isinstance(value,dict) or set(value)!=_FIELDS or type(value["record_count"]) is not int
            or not 0<=value["record_count"]<=_MAX_RECORDS or not isinstance(value["record_digests"],list)
            or len(value["record_digests"])!=value["record_count"] or not all(digest_valid(x) for x in value["record_digests"])
            or len(set(value["record_digests"]))!=len(value["record_digests"])
            or not isinstance(value["state"],str) or value["state"] not in _STATES
            or (value["value_digest"] is not None and not digest_valid(value["value_digest"]))):
        raise ValueError("READBACK_SCHEMA_INVALID")
    # No row IDs or data; digests must be derived by the trusted reader using
    # scope-specific non-sensitive IDs. Never hash credentials for readback.
    return {"record_count":value["record_count"],"record_digests":sorted(value["record_digests"]),
            "state":value["state"],"value_digest":value["value_digest"]}


@dataclass(frozen=True)
class ReadbackResult:
    observation: dict
    raw: bytes | None
    evidence_digest: str | None


def verify_readback_registration(row: dict, raw: bytes | None, registration: dict, *,
                                 expected_scope: dict, operation_id: str, expected_plan_digest: str) -> dict | None:
    """Reverify an artifact against an immutable *trusted executor* registry.

    The caller resolves registration and expected_plan_digest from approved
    local storage. Never populate either from the artifact, target-service
    JSON, public request, or freeform worker advice. No registry storage or
    network authority is introduced by this pure function.
    """
    try:
        if (not validate_scope(expected_scope) or not operation_id_valid(operation_id)
                or not digest_valid(expected_plan_digest) or not isinstance(raw,bytes) or len(raw)>65536):
            return None
        if (registration["kind"]!="independent_readback" or registration["plan_digest"]!=expected_plan_digest
                or registration["operation_id"]!=operation_id or registration["authorized"] is not True
                or any(registration.get(k)!=expected_scope[k] for k in SCOPE_FIELDS)
                or sha256(raw).hexdigest()!=registration["sha256"] or row!=registration["observation"]):
            return None
        proof={**{k:expected_scope[k] for k in SCOPE_FIELDS},"sha256":registration["sha256"],"kind":"independent_readback",
               "operation_id":operation_id,"event_bindings":{row["event_id"]:{k:row[k] for k in (
                   "seq","event_kind","source_kind","step_id","assertion_id","page_id","request_id","operation_id","clock_id","status")}}}
        if not references_match(row,expected_scope,{registration["evidence_id"]:proof}):return None
        doc=json.loads(raw)
        if (doc.get("source")!=SOURCE or doc.get("plan_digest")!=expected_plan_digest or doc.get("stage")!=registration["stage"]
                or any(doc.get(k)!=expected_scope[k] for k in SCOPE_FIELDS)
                or any(doc.get(k)!=row[k] for k in ("seq","clock_id","event_id","operation_id","step_id","assertion_id"))):
            return None
        start,end,deadline = doc["captured_start_ns"],doc["captured_end_ns"],registration["deadline_ns"]
        if (any(type(v) is not int for v in (start,end,deadline)) or not 0<=start<=end<=deadline
                or doc.get("elapsed_ns")!=end-start):return None
        return _snapshot({k:doc[k] for k in _FIELDS})
    except (KeyError,TypeError,ValueError,RecursionError):
        return None


class IndependentReadbackSession:
    """One clock and one frozen operation; one capture attempt per approved stage.

    Construction is restricted to the application's trusted executor or QA
    code. Do not derive authorized/reader_ref/scope/digests from a service
    report. A deadline is monotonic **in this verifier process** only.
    This utility does not add any egress or permit a public submit route.
    """
    def __init__(self, scope: dict, *, operation_id: str, target_digest: str, policy_digest: str,
                 input_digest: str, reader_ref: str, reader: Callable[[],dict], authorized: bool,
                 stages: tuple[str,...], deadline_ns: int, clock=time.monotonic_ns):
        if (not validate_scope(scope) or not operation_id_valid(operation_id)
                or not all(digest_valid(x) for x in (target_digest,policy_digest,input_digest))
                or not identifier(reader_ref) or type(authorized) is not bool or not callable(reader)
                or not isinstance(stages,tuple) or not stages or len(stages)>len(_STAGES)
                or any(not isinstance(s,str) or s not in _STAGES for s in stages)
                or len(set(stages))!=len(stages) or type(deadline_ns) is not int or deadline_ns<0):
            raise ValueError("READBACK_PLAN_INVALID")
        self._scope={k:scope[k] for k in SCOPE_FIELDS}
        self._operation=operation_id
        self._reader=reader
        self._clock=clock
        self._deadline=deadline_ns
        self._authorized=authorized
        self._stages=stages
        self._attempted=set()
        self._sealed={}
        self._clock_id="rbclock_"+uuid4().hex
        self._seq=0
        self._plan_digest=digest({**self._scope,"operation_id":operation_id,"target_digest":target_digest,
                                 "policy_digest":policy_digest,"input_digest":input_digest,
                                 "reader_ref":reader_ref,"stages":list(stages),"deadline_ns":deadline_ns,
                                 "clock_id":self._clock_id})

    @property
    def plan_digest(self):
        return self._plan_digest

    def _missing(self, reason, step_id, assertion_id):
        fields={"operation_id":self._operation,"step_id":step_id,"assertion_id":assertion_id}
        return ReadbackResult(make_observation(self._scope,source_kind="unknown",completeness="MISSING",
                            null_reasons={k:reason for k in NULLABLE_FIELDS},
                            limitations=[reason],**fields),None,None)

    def capture(self, stage: str, *, step_id: str | None = None, assertion_id: str | None = None) -> ReadbackResult:
        if ((step_id is not None and not identifier(step_id)) or (assertion_id is not None and not identifier(assertion_id))):
            raise ValueError("READBACK_SCOPE_INVALID")
        if stage not in self._stages or stage in self._attempted:
            raise ValueError("READBACK_STAGE_NOT_AVAILABLE")
        self._attempted.add(stage)  # one attempt including failed/unavailable
        if not self._authorized:return self._missing("NOT_AUTHORIZED",step_id,assertion_id)
        start=self._clock()
        if start>self._deadline:return self._missing("EXPIRED",step_id,assertion_id)
        try:
            measured=_snapshot(self._reader())
        except Exception:
            # Do not reflect exception/SQL/connection/credential details.
            return self._missing("READER_UNAVAILABLE",step_id,assertion_id)
        end=self._clock()
        if end>self._deadline or end<start:return self._missing("EXPIRED",step_id,assertion_id)
        self._seq+=1
        ident="rb_"+uuid4().hex
        event_id="read_"+uuid4().hex
        doc={"source":SOURCE,**self._scope,"operation_id":self._operation,"stage":stage,
             "step_id":step_id,"assertion_id":assertion_id,"event_id":event_id,"seq":self._seq,
             "clock_id":self._clock_id,"captured_start_ns":start,"captured_end_ns":end,
             "elapsed_ns":end-start,"plan_digest":self._plan_digest,**measured}
        raw=canonical(doc);checksum=sha256(raw).hexdigest()
        ref={"evidence_id":ident,"evidence_digest":checksum}
        obs=make_observation(self._scope,source_kind="independent_service_read",completeness="COMPLETE",
                             evidence_refs=[ref],null_reasons={k:"NOT_APPLICABLE" for k in NULLABLE_FIELDS},
                             event_id=event_id,event_kind="independent_read",seq=self._seq,clock_id=self._clock_id,
                             operation_id=self._operation,step_id=step_id,assertion_id=assertion_id,status="OBSERVED")
        # A trusted session records what it actually sealed; externally
        # supplied digest strings cannot mint a new proof after execution.
        self._sealed[ident]={**self._scope,"kind":"independent_readback","sha256":checksum,
                             "evidence_id":ident,"observation":obs,"operation_id":self._operation,
                             "authorized":True,"plan_digest":self._plan_digest,"deadline_ns":self._deadline,"stage":stage}
        # Return defensive copies: a consumer mutating an observation cannot
        # rewrite the session's historical binding.
        return ReadbackResult(json.loads(canonical(obs)),raw,checksum)

    def sealed_registration(self,evidence_id: str) -> dict | None:
        """Copy the exact sealed registry record for trusted append-only storage."""
        row=self._sealed.get(evidence_id)
        return json.loads(canonical(row)) if row else None

    def verify(self, row: dict, raw: bytes | None, *, expected_scope: dict, operation_id: str) -> dict | None:
        """Exact readback check against this session's prior sealed records.

        A historical artifact remains valid after the capture deadline if it
        was acquired within it. Expiry never permits a new capture, and a
        changed/missing artifact is currently unverifiable, not recreated.
        Returns only bounded measured facts, never a PASS/FAIL verdict.
        """
        if not isinstance(row,dict):return None
        registration=self._sealed.get(row.get("evidence_id")) if isinstance(row.get("evidence_id"),str) else None
        if not registration:return None
        return verify_readback_registration(row,raw,registration,expected_scope=expected_scope,
                                            operation_id=operation_id,expected_plan_digest=self._plan_digest)
