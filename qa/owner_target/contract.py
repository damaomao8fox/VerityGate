"""Owner exchange negative-control fixture.

This V3 historical probe is deliberately not an exposed platform dispatcher or acceptance API.
The V4 trusted-controller registration/receipt protocol lives in shipready.owner_target.
Keep this probe as a no-execution negative regression; it never activates V4.
Only protocol binding and one-time consumption can be exercised in the
current environment. A structurally valid self-report stays UNVERIFIED. A
future independently qualified owner executor and evidence verifier must
replace this probe before a real target can earn any business verdict.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from hashlib import sha256
import re
import secrets
from threading import Lock
from typing import Any

from shipready.execution_plan import OWNER, SCHEMA, NATIVE, JS_CONTROL, UNKNOWN, _digest

_SHA=re.compile(r"[a-f0-9]{64}\Z")
_ID=re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,127}\Z")
_ROLE=re.compile(r"role_[a-f0-9]{32}\Z")
_ALLOWED_TRIGGERS={NATIVE,JS_CONTROL}
_BINDINGS=("project_id","revision","case_id","case_version","rule_digest","target_digest",
           "policy_digest","plan_digest","role_ref","lane","state_scope")

class ContractRefused(ValueError):
    """A fixed reason code, never a raw receipt or credential."""

def _is_sha(value):
    return isinstance(value,str) and bool(_SHA.fullmatch(value))

def _is_id(value):
    return isinstance(value,str) and bool(_ID.fullmatch(value))

def _time(value: datetime | None=None) -> datetime:
    now=value or datetime.now(timezone.utc)
    if now.tzinfo is None:
        raise ContractRefused("CLOCK_NOT_UTC_BOUND")
    return now.astimezone(timezone.utc)

def _parse_expiry(value):
    if not isinstance(value,str):
        raise ContractRefused("INVALID_PLAN_EXPIRY")
    try:
        dt=datetime.fromisoformat(value.replace("Z","+00:00"))
        if dt.tzinfo is None:raise ValueError
        return dt.astimezone(timezone.utc)
    except ValueError:
        raise ContractRefused("INVALID_PLAN_EXPIRY") from None


class OwnerContractProbe:
    """Ephemeral, process-owned one-shot challenge for a QA protocol probe.

    Refuses any claimed qualified owner plan. Drills cannot produce a real
    dispatch receipt, independently observed trigger, or functional verdict.
    """
    def __init__(self, plan:dict, *, run_id:str, target_build_digest:str,
                 trigger_kind:str, now:datetime|None=None):
        now=_time(now)
        if not isinstance(plan,dict) or plan.get("schema")!=SCHEMA or plan.get("lane")!=OWNER or (
            plan.get("readiness")!="BLOCKED" or plan.get("owner_executor_verified") is not False or
            plan.get("authorization_granted") is not False
        ):
            raise ContractRefused("NOT_BLOCKED_OWNER_PROBE_PLAN")
        expected_digest=plan.get("plan_digest")
        try: actual_digest=_digest({k:v for k,v in plan.items() if k!="plan_digest"})
        except (ValueError,TypeError,RecursionError):raise ContractRefused("INVALID_PLAN_DIGEST") from None
        if not _is_sha(expected_digest) or actual_digest!=expected_digest:
            raise ContractRefused("INVALID_PLAN_DIGEST")
        if not all(_is_sha(plan.get(k)) for k in ("rule_digest","target_digest","policy_digest")):
            raise ContractRefused("MISSING_FROZEN_SCOPE")
        if not all(_is_id(plan.get(k)) for k in ("project_id","revision","case_id")) or (
            type(plan.get("case_version")) is not int or plan["case_version"]<1
        ):
            raise ContractRefused("INVALID_CASE_SCOPE")
        role=plan.get("role_ref")
        if not isinstance(role,str) or not _ROLE.fullmatch(role):
            raise ContractRefused("OPAQUE_APPROVED_ROLE_REQUIRED")
        if not _is_id(run_id) or not _is_sha(target_build_digest) or trigger_kind not in _ALLOWED_TRIGGERS:
            raise ContractRefused("INVALID_RUN_OR_BUILD_SCOPE")
        # The operator must bind precisely the frozen intended trigger, not a
        # different UI or API substitute. UNKNOWN needs a new fixed contract.
        if plan.get("trigger_kind")!=trigger_kind:
            raise ContractRefused("TRIGGER_NOT_FROZEN")
        expiry=min(_parse_expiry(plan.get("expires_at")),now+timedelta(minutes=5))
        if expiry<=now:
            raise ContractRefused("PLAN_EXPIRED")
        self._expires=expiry
        self._bind={**{key:plan[key] for key in _BINDINGS},"run_id":run_id,
                    "target_build_digest":target_build_digest,"trigger_kind":trigger_kind}
        # In memory only. The only supported consumer is this process-owned
        # drill; loss of process invalidates the challenge rather than
        # reopening an old acceptance capability.
        self._nonce=secrets.token_hex(32)
        self._nonce_sha=sha256(self._nonce.encode("ascii")).hexdigest()
        self._issued=False
        self._consumed=False
        self._cancelled=False
        self._lock=Lock()

    def challenge(self) -> dict[str,Any]:
        """Request-free QA exchange: issue the opaque token exactly once."""
        with self._lock:
            if self._issued or self._cancelled:
                raise ContractRefused("CHALLENGE_UNAVAILABLE")
            self._issued=True
            token=self._nonce
            self._nonce=""  # only digest remains after one issuance
            return {"schema":"shipready.owner-contract-probe/v1","probe_only":True,
                    "challenge":token,"expires_at":self._expires.isoformat(),
                    **self._bind}

    def cancel(self) -> None:
        with self._lock:self._cancelled=True;self._nonce=""

    def consume(self, receipt:dict, *, now:datetime|None=None) -> dict[str,Any]:
        now=_time(now)
        with self._lock:
            if self._cancelled or not self._issued or self._consumed:
                raise ContractRefused("CHALLENGE_UNAVAILABLE")
            if now>=self._expires:
                raise ContractRefused("CHALLENGE_EXPIRED")
            expected={"schema","probe_only","challenge","execution_claim","observed_trigger_kind","evidence_refs",
                      *self._bind}
            if not isinstance(receipt,dict) or set(receipt)!=expected:
                raise ContractRefused("INVALID_RECEIPT_FIELDS")
            if receipt.get("schema")!="shipready.owner-contract-receipt/v1" or receipt.get("probe_only") is not True:
                raise ContractRefused("NOT_PROBE_RECEIPT")
            if any(type(receipt[key]) is not type(val) or receipt[key]!=val for key,val in self._bind.items()):
                raise ContractRefused("BINDING_MISMATCH")
            token=receipt.get("challenge")
            if not _is_sha(token) or not secrets.compare_digest(sha256(token.encode("ascii")).hexdigest(),self._nonce_sha):
                raise ContractRefused("CHALLENGE_MISMATCH")
            claim=receipt.get("execution_claim")
            observed=receipt.get("observed_trigger_kind")
            if claim not in {"OBSERVED_SELF_REPORTED","BLOCKED_SELF_REPORTED"} or observed not in (self._bind["trigger_kind"],UNKNOWN):
                raise ContractRefused("TRIGGER_CLAIM_INVALID")
            if claim=="OBSERVED_SELF_REPORTED" and observed!=self._bind["trigger_kind"]:
                raise ContractRefused("TRIGGER_CLAIM_INVALID")
            evidence=receipt.get("evidence_refs")
            if not isinstance(evidence,list) or len(evidence)>16:
                raise ContractRefused("INVALID_EVIDENCE_REFS")
            ids=set()
            keys={"evidence_id","evidence_digest","case_id","case_version","run_id","assertion_id"}
            for item in evidence:
                if not isinstance(item,dict) or set(item)!=keys or not _is_id(item["evidence_id"]) or not _is_sha(item["evidence_digest"]) or not _is_id(item["assertion_id"]):
                    raise ContractRefused("INVALID_EVIDENCE_REFS")
                if any(type(item[k]) is not type(self._bind[k]) or item[k]!=self._bind[k] for k in ("case_id","case_version","run_id")):
                    raise ContractRefused("EVIDENCE_SCOPE_MISMATCH")
                if item["evidence_id"] in ids:
                    raise ContractRefused("DUPLICATE_EVIDENCE")
                ids.add(item["evidence_id"])
            if claim=="OBSERVED_SELF_REPORTED" and not evidence:
                raise ContractRefused("MISSING_EVIDENCE_REFS")
            self._consumed=True
            # Digest is a receipt identity, not a signature or execution
            # proof. Do not echo the token or arbitrary content.
            return {"receipt_digest":_digest({k:v for k,v in receipt.items() if k!="challenge"}),
                    "protocol_probe_consumed":True,"independent_evidence_verified":False,
                    "target_execution_verified":False,"execution_status":"UNVERIFIED",
                    "assertion_status":"UNVERIFIED","evidence_status":"SELF_REPORTED",
                    "reason_code":"OWNER_ISOLATION_AND_INDEPENDENT_EVIDENCE_UNVERIFIED"}
