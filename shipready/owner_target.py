"""Trusted-controller owner target exchange. No public registration or submit API.

Installation is a local trust boundary: the caller installs separate approval,
isolation, client-evidence readers and an independently isolated browser
executor. None are constructed from HTTP input. The shipped service installs
none by default. DRILL is structural test-only and cannot yield client facts.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
import re
import secrets
from threading import RLock
from typing import Any, Callable
from uuid import uuid4

from .execution_plan import (
    OWNER, NATIVE, JS_CONTROL, MIXED, SCHEMA as PLAN_SCHEMA, _digest, _utc,
    build_execution_plan, target_digest, owner_policy_digest,
)
from .observation_contract import canonical, validate_scope, SCOPE_FIELDS, identifier, digest_valid
from .v2_cases import rule_digest as case_rule_digest

APPROVAL_SCHEMA = "shipready.owner-target-approval/v1"
QUALIFICATION_SCHEMA = "shipready.owner-isolation-qualification/v1"
ISOLATION_CHECK_SCHEMA = "shipready.owner-isolation-check/v1"
RECEIPT_SCHEMA = "shipready.owner-execution-receipt/v1"
WITNESS_SCHEMA = "shipready.owner-client-witness/v1"
UI_GESTURES = {"NATIVE_CLICK", "NATIVE_ENTER", "JS_CLICK", "NAVIGATE", "RELOAD",
               "LOGIN_UI", "LOGOUT_UI"}
CLIENT_PHASES = ("same_first", "same_second", "detail", "new_operation")
_WRITE_PHASES = {"same_first", "same_second", "new_operation"}
OTHER_PHASES = {"login","refresh","relogin","read_only_login","denied_write","logout",
                "logout_readback","history_refresh","detail_reopened"}
ISOLATION_CHECKS = frozenset({
    "fixed_build_verified", "system_default_deny", "approved_origin_reachable",
    "foreign_receiver_zero", "browser_sandbox_enabled", "original_csp_preserved",
    "no_host_mounts", "no_personal_browser_state", "synthetic_accounts_and_database",
    "no_physical_devices",
})
SCOPE = (*SCOPE_FIELDS, "plan_digest", "rule_digest", "target_build")
_ROLE = re.compile(r"role_[a-f0-9]{32}\Z", re.ASCII)
_ORIGIN = re.compile(r"ori_[a-f0-9]{32}\Z", re.ASCII)
_CTX = re.compile(r"ctx_[a-f0-9]{32}\Z", re.ASCII)
_PHASE = re.compile(r"(?:[a-z][a-z0-9_]{0,39})\Z", re.ASCII)
_PAGE = re.compile(r"pg_[a-f0-9]{32}\Z", re.ASCII)
_OP = re.compile(r"op_[a-f0-9]{32}\Z", re.ASCII)
_REQ = re.compile(r"rq_[a-f0-9]{32}\Z", re.ASCII)
_APPROVAL_FIELDS = {"schema","approval_ref","project_id","revision","target_digest","target_build",
                    "case_id","case_version","rule_digest","requirement_ref","requirement_digest","approver_ref","allowed_origin_ids",
                    "role_refs","actions","not_before","expires_at"}
_ACTION_FIELDS = {"phase","step_id","gesture_kind","role_ref","context_slot","operation_key_digest"}
_QUAL_FIELDS = {"schema","qualification_ref","approval_ref","approval_digest","target_build","target_digest",
                "environment_ref","runner_digest","allowed_origin_ids","mode","captured_at","expires_at","checks"}
_CHECK_FIELDS = {"schema","check","qualification_ref","approval_digest","target_build","environment_ref",
                 "runner_digest","mode","result","captured_at"}
_TICKET_BIND = (*SCOPE,"registration_id","approval_digest","qualification_digest","target_digest","policy_digest","mode",
                "action_manifest_digest","environment_ref","runner_digest")
_WITNESS_BASE = {*_TICKET_BIND,"phase","step_id","gesture_kind","role_ref","context_slot","context_id",
                 "observation_id","page_id","operation_id","request_id","clock_id","seq","causal_after",
                 "operation_key_digest","logical_id_digest","captured_at","trigger_observed","source_kind",
                 "completeness"}
_MAX_DOC = 128*1024
_MAX_REGISTRATIONS = 128
_MAX_ATTEMPTS = 2048


class OwnerRefused(ValueError):
    """Fixed reason codes only; no caller data or secrets in failures."""


@dataclass(frozen=True)
class SealedOwnerDocument:
    """Prior registration and raw bytes from an installed trusted local reader.

    The target receipt cannot provide this object. Kind/identity/digest are
    resolved independently by the operator's local evidence authority.
    """
    evidence_id: str
    kind: str
    sha256: str
    raw: bytes


Reader = Callable[[str], SealedOwnerDocument | None]
ScopeReader = Callable[[str,str,str,int], tuple[dict,dict]]
RuleReader = Callable[[str,str,str], dict|None]
Dispatch = Callable[[dict], dict]


def _require(condition: bool, reason: str) -> None:
    if not condition:
        raise OwnerRefused(reason)


def _id(v): return identifier(v)

def _hash(v): return digest_valid(v)

def _matches(pattern, value): return isinstance(value,str) and bool(pattern.fullmatch(value))


def _clock(now:datetime|None=None) -> datetime:
    value=now or datetime.now(timezone.utc)
    _require(isinstance(value,datetime) and value.tzinfo is not None,"CLOCK_INVALID")
    return value.astimezone(timezone.utc)


def _time(value:Any) -> datetime:
    _require(isinstance(value,str) and len(value)<=45,"CLOCK_INVALID")
    try:
        out=datetime.fromisoformat(value.replace("Z","+00:00"))
        _require(out.tzinfo is not None,"CLOCK_INVALID")
        return out.astimezone(timezone.utc)
    except (ValueError,AttributeError):
        raise OwnerRefused("CLOCK_INVALID") from None


def _equal(a:Any,b:Any)->bool:
    if type(a) is not type(b):
        return False
    if isinstance(a,dict):
        return a.keys()==b.keys() and all(_equal(a[k],b[k]) for k in a)
    if isinstance(a,list):
        return len(a)==len(b) and all(_equal(x,y) for x,y in zip(a,b,strict=True))
    return a==b


def _copy(value):
    return json.loads(canonical(value))


def _unique_pairs(pairs):
    obj={}
    for key,val in pairs:
        if key in obj:raise ValueError
        obj[key]=val
    return obj


def _read(reader:Reader|None, ref:str, kind:str, expected_digest:str|None=None)->tuple[dict,str]:
    _require(callable(reader) and _id(ref),"TRUSTED_READER_MISSING")
    try:
        sealed=reader(ref)
        _require(isinstance(sealed,SealedOwnerDocument) and sealed.evidence_id==ref
                 and sealed.kind==kind and _hash(sealed.sha256) and type(sealed.raw) is bytes
                 and 0<len(sealed.raw)<=_MAX_DOC,"TRUSTED_EVIDENCE_UNAVAILABLE")
        actual=sha256(sealed.raw).hexdigest()
        _require(secrets.compare_digest(actual,sealed.sha256) and (expected_digest is None or (
                 _hash(expected_digest) and secrets.compare_digest(actual,expected_digest))),"TRUSTED_EVIDENCE_DIGEST_MISMATCH")
        obj=json.loads(sealed.raw.decode("utf-8"),object_pairs_hook=_unique_pairs,
                       parse_constant=lambda _v: (_ for _ in ()).throw(ValueError()))
        _require(isinstance(obj,dict),"TRUSTED_EVIDENCE_INVALID")
        return obj,actual
    except OwnerRefused:
        raise
    except Exception:
        raise OwnerRefused("TRUSTED_EVIDENCE_UNAVAILABLE") from None


def _reference(ref):
    return isinstance(ref,dict) and set(ref)=={"evidence_id","evidence_digest"} and _id(ref["evidence_id"]) and _hash(ref["evidence_digest"])


def _scope_equal(row, scope, fields):
    return all(k in row and k in scope and _equal(row[k],scope[k]) for k in fields)


def _approval(doc, ref, now):
    _require(set(doc)==_APPROVAL_FIELDS and doc["schema"]==APPROVAL_SCHEMA and doc["approval_ref"]==ref
        and all(_id(doc[k]) for k in ("project_id","revision","case_id","approver_ref"))
        and isinstance(doc["requirement_ref"],str) and 1<=len(doc["requirement_ref"])<=160
        and type(doc["case_version"]) is int and 1<=doc["case_version"]<=1_000_000
        and all(_hash(doc[k]) for k in ("target_digest","target_build","rule_digest","requirement_digest")),"OWNER_APPROVAL_INVALID")
    start,end=_time(doc["not_before"]),_time(doc["expires_at"])
    _require(start<=now<end and end-start<=timedelta(hours=2),"OWNER_APPROVAL_EXPIRED")
    origins,roles=doc["allowed_origin_ids"],doc["role_refs"]
    _require(isinstance(origins,list) and 1<=len(origins)<=8 and all(_matches(_ORIGIN,x) for x in origins)
             and len(set(origins))==len(origins)
             and isinstance(roles,list) and 1<=len(roles)<=4 and all(_matches(_ROLE,x) for x in roles)
             and len(set(roles))==len(roles),"OWNER_ORIGIN_OR_ROLE_INVALID")
    actions=doc["actions"]
    _require(isinstance(actions,list) and 1<=len(actions)<=24,"OWNER_ACTION_MANIFEST_INVALID")
    phases=set();steps=set();slots={}
    for row in actions:
        _require(isinstance(row,dict) and set(row)==_ACTION_FIELDS
                 and _matches(_PHASE,row["phase"]) and row["phase"] in {*CLIENT_PHASES,*OTHER_PHASES}
                 and _id(row["step_id"]) and row["gesture_kind"] in UI_GESTURES
                 and row["role_ref"] in roles and _id(row["context_slot"])
                 and (row["operation_key_digest"] is None or _hash(row["operation_key_digest"])),
                 "OWNER_ACTION_MANIFEST_INVALID")
        phase=row["phase"]
        _require(phase not in phases and row["step_id"] not in steps,"OWNER_ACTION_DUPLICATE")
        _require(slots.get(row["context_slot"],row["role_ref"])==row["role_ref"],"OWNER_ROLE_CONTEXT_REUSE")
        phases.add(phase);steps.add(row["step_id"]);slots[row["context_slot"]]=row["role_ref"]
        if phase in {*_WRITE_PHASES,"denied_write"}:
            _require(row["gesture_kind"] in {"NATIVE_CLICK","NATIVE_ENTER","JS_CLICK"}
                     and _hash(row["operation_key_digest"]),"OWNER_UI_TRIGGER_REQUIRED")
        if phase=="detail":
            _require(row["gesture_kind"] in {"JS_CLICK","NAVIGATE","RELOAD"} and _hash(row["operation_key_digest"]),
                     "OWNER_DETAIL_ACTION_REQUIRED")
        if phase in {"login","relogin","read_only_login"}:
            _require(row["gesture_kind"]=="LOGIN_UI","OWNER_LOGIN_UI_REQUIRED")
        if phase=="logout":
            _require(row["gesture_kind"]=="LOGOUT_UI","OWNER_LOGOUT_UI_REQUIRED")
    amap={a["phase"]:a for a in actions}
    selected=[a["phase"] for a in actions if a["phase"] in CLIENT_PHASES]
    if selected:
        _require(tuple(selected)==CLIENT_PHASES,"OWNER_OPERATION_PHASE_ORDER_INVALID")
        k=amap["same_first"]["operation_key_digest"]
        _require(amap["same_second"]["operation_key_digest"]==k==amap["detail"]["operation_key_digest"]
                 and amap["new_operation"]["operation_key_digest"]!=k,"OWNER_OPERATION_KEY_BINDING_INVALID")
    # Relogin and second role cannot borrow a previously used context slot.
    prior_login_slots=set()
    for row in actions:
        if row["phase"] in {"login","relogin","read_only_login"}:
            _require(row["context_slot"] not in prior_login_slots,"OWNER_ROLE_CONTEXT_REUSE")
            prior_login_slots.add(row["context_slot"])
    return end


def _qualification(reader, qual_ref, approval, approval_sha, mode, now, expected_digest=None):
    doc,digest=_read(reader,qual_ref,"owner_isolation_qualification",expected_digest)
    _require(set(doc)==_QUAL_FIELDS and doc["schema"]==QUALIFICATION_SCHEMA and doc["qualification_ref"]==qual_ref
             and doc["approval_ref"]==approval["approval_ref"] and doc["approval_digest"]==approval_sha
             and doc["target_build"]==approval["target_build"] and doc["target_digest"]==approval["target_digest"]
             and doc["allowed_origin_ids"]==approval["allowed_origin_ids"] and doc["mode"]==mode
             and _id(doc["environment_ref"]) and _hash(doc["runner_digest"]),"OWNER_ISOLATION_SCOPE_MISMATCH")
    start,end=_time(doc["captured_at"]),_time(doc["expires_at"])
    _require(_time(approval["not_before"])<=start<=now<end<=_time(approval["expires_at"]),
             "OWNER_ISOLATION_EXPIRED")
    checks=doc["checks"]
    _require(isinstance(checks,dict) and set(checks)==ISOLATION_CHECKS and all(_reference(r) for r in checks.values())
             and len({r["evidence_id"] for r in checks.values()})==len(checks),"OWNER_ISOLATION_EVIDENCE_INCOMPLETE")
    for code,ref in checks.items():
        row,_=_read(reader,ref["evidence_id"],"owner_isolation_check",ref["evidence_digest"])
        _require(set(row)==_CHECK_FIELDS and row["schema"]==ISOLATION_CHECK_SCHEMA and row["check"]==code
                 and row["qualification_ref"]==qual_ref and row["approval_digest"]==approval_sha
                 and row["target_build"]==doc["target_build"] and row["environment_ref"]==doc["environment_ref"]
                 and row["runner_digest"]==doc["runner_digest"] and row["mode"]==mode and
                 row["result"]==("OBSERVED_PASS" if mode=="LIVE" else "CONTRACT_DRILL_ONLY")
                 and _time(approval["not_before"])<=_time(row["captured_at"])<=start,
                 "OWNER_ISOLATION_CHECK_UNVERIFIED")
    return doc,digest,end


def _case_scope(scope_reader, approval, *, allow_draft=False):
    _require(callable(scope_reader),"OWNER_CURRENT_SCOPE_READER_MISSING")
    try:
        revision,case=scope_reader(approval["project_id"],approval["revision"],
                                   approval["case_id"],approval["case_version"])
        _require(all(isinstance(obj,dict) for obj in (revision,case)) and
          _scope_equal(revision,approval,("project_id","revision")) and
          target_digest(revision)==approval["target_digest"] and
          _scope_equal(case,approval,("project_id","case_id","case_version","rule_digest")) and
          case["review_state"] in ({"draft","approved"} if allow_draft else {"approved"})
          and case_rule_digest(case)==approval["rule_digest"],
          "OWNER_CURRENT_SCOPE_CHANGED")
        # Do not use arbitrary script or locators sent by the receipt. The
        # trusted runner already holds the pre-approved target and action
        # definition. Verify action identities against the current case.
        from .oracle_manifest import _case_refs
        _require(approval["requirement_ref"] in _case_refs(case),"OWNER_CASE_REQUIREMENT_MISMATCH")
        steps={s["step_id"]:s for s in case["steps"]}
        gesture_actions={"NATIVE_CLICK":{"click"},"JS_CLICK":{"click"},"NATIVE_ENTER":{"press","enter"},
             "NAVIGATE":{"open"},"RELOAD":{"reload"},"LOGIN_UI":{"click","press","enter"},
             "LOGOUT_UI":{"click","press","enter"}}
        _require(len(steps)==len(case["steps"]) and all(
            a["step_id"] in steps and steps[a["step_id"]]["action"] in gesture_actions[a["gesture_kind"]]
            for a in approval["actions"]), "OWNER_GESTURE_CASE_MISMATCH")
        return revision,case
    except OwnerRefused:
        raise
    except Exception:
        raise OwnerRefused("OWNER_CURRENT_SCOPE_CHANGED") from None


def _owner_plan(reg, revision, case, run_id, now):
    approval=reg["approval"]
    plan=build_execution_plan(revision,case,requested_lane=OWNER,role_ref=approval["actions"][0]["role_ref"],now=now)
    live=reg["mode"]=="LIVE"
    kinds={NATIVE if action["gesture_kind"].startswith("NATIVE_") else JS_CONTROL
           for action in approval["actions"] if action["gesture_kind"] in {"NATIVE_CLICK","NATIVE_ENTER","JS_CLICK"}}
    plan.update({
        "run_id":run_id,"registration_id":reg["registration_id"],"approval_digest":reg["approval_digest"],
        "qualification_digest":reg["qualification_digest"],"target_build":approval["target_build"],
        "mode":reg["mode"],"action_manifest_digest":_digest(approval["actions"]),
        "environment_ref":reg["environment_ref"],"runner_digest":reg["runner_digest"],
        "policy_digest":owner_policy_digest(reg["qualification_digest"],approval["allowed_origin_ids"],_digest(approval["actions"])),
        "owner_actions":_copy(approval["actions"]),"allowed_origin_ids":list(approval["allowed_origin_ids"]),
        "expires_at":_utc(min(now+timedelta(minutes=5),reg["expires"])),
        "trigger_kind":next(iter(kinds)) if len(kinds)==1 else MIXED,
        "state_scope":"ISOLATED_OWNER_ROLE_SESSIONS",
        "readiness":"OWNER_EXECUTOR_READY" if live else "BLOCKED",
        "block_reason":None if live else "OWNER_PROTOCOL_DRILL_ONLY",
        "owner_executor_verified":live,
        # A plan is not an authorization token; only this process's prior
        # registered state can authorize one controlled dispatch.
        "authorization_granted":False,
    })
    plan.pop("plan_digest",None)
    plan["plan_digest"]=_digest(plan)
    return plan


def _unverified(reason, *, attempted=False, receipt_digest=None):
    return {"execution_status":"UNVERIFIED" if attempted else "BLOCKED","assertion_status":"UNVERIFIED",
            "independent_evidence_verified":False,"target_execution_verified":False,
            "trigger_contract_verified":False,"reason_code":reason,
            "receipt_digest":receipt_digest,"model_calls":0,"client_facts":[]}


class OwnerTargetRuntime:
    """Process-local pre-registration, one-attempt dispatch and evidence closure.

    No public API accepts these readers, mode, registration or receipt. A
    controller must install independently held local adapters explicitly;
    default or unavailable adapters stay BLOCKED. No host/network changes,
    storage-state exports, source transfers, credential/pass-through fields.
    """

    def __init__(self, *, approval_reader:Reader|None=None, isolation_reader:Reader|None=None,
                 client_reader:Reader|None=None, scope_reader:ScopeReader|None=None,
                 rule_reader:RuleReader|None=None, dispatch:Dispatch|None=None, mode:str="UNCONFIGURED", clock:Callable[[],datetime]|None=None):
        if mode not in {"UNCONFIGURED","DRILL","LIVE"}:
            raise ValueError("OWNER_RUNTIME_MODE_INVALID")
        self._mode=mode;self._approval_reader=approval_reader;self._isolation_reader=isolation_reader
        self._client_reader=client_reader;self._scope_reader=scope_reader;self._rule_reader=rule_reader;self._dispatch=dispatch
        self._clock=clock or (lambda:datetime.now(timezone.utc))
        self._registrations={};self._plans={};self._attempts=set();self._completed={};self._receipt_ids=set()
        self._lock=RLock()

    def _now(self):
        return _clock(self._clock())

    def _ready(self):
        _require(self._mode in {"DRILL","LIVE"} and all(callable(x) for x in
            (self._approval_reader,self._isolation_reader,self._client_reader,self._scope_reader,self._dispatch)),
            "OWNER_NO_QUALIFIED_LOCAL_ADAPTER")
        if self._mode=="LIVE":
            _require(callable(self._rule_reader),"OWNER_CURRENT_RULE_READER_MISSING")

    def _check_rule(self,approval):
        # The installed rule reader must resolve the exact currently approved
        # rule/receipt (not simply an old immutable database version).
        if self._mode!="LIVE" and self._rule_reader is None:return
        try:
            from .oracle_manifest import OPERATION_COMPARATOR, digest, _verify_rule
            rule=self._rule_reader(approval["project_id"],approval["revision"],approval["requirement_ref"])
            _require(isinstance(rule,dict) and _scope_equal(rule,approval,("project_id","revision","requirement_digest"))
                     and rule.get("reference")==approval["requirement_ref"] and rule.get("review_state")=="approved"
                     and _verify_rule(rule),"OWNER_CURRENT_RULE_STALE")
            actions={row["phase"]:row for row in approval["actions"]}
            if any(phase in actions for phase in CLIENT_PHASES):
                contract=rule.get("oracle_contract") or {}
                op=contract.get("operation_key") or {}
                _require(contract.get("comparator_id")==OPERATION_COMPARATOR and contract.get("comparator_version")==1
                      and contract.get("source_kind")=="business_invariant" and all(
                          actions[p]["operation_key_digest"]==digest(op["new_key"] if p=="new_operation" else op["same_key"])
                          for p in CLIENT_PHASES),"OWNER_CURRENT_RULE_KEY_SCOPE_CHANGED")
        except OwnerRefused:raise
        except Exception:raise OwnerRefused("OWNER_CURRENT_RULE_STALE") from None

    def register(self, approval_ref:str, qualification_ref:str)->str:
        """Resolve prior trusted approval and measured isolation evidence by ID."""
        try:
            self._ready();now=self._now()
            approval,approval_sha=_read(self._approval_reader,approval_ref,"owner_operator_approval")
            approval_end=_approval(approval,approval_ref,now)
            self._check_rule(approval)
            qual,qual_sha,qual_end=_qualification(self._isolation_reader,qualification_ref,approval,approval_sha,self._mode,now)
            _case_scope(self._scope_reader,approval,allow_draft=True)
            with self._lock:
                _require(len(self._registrations)<_MAX_REGISTRATIONS,"OWNER_REGISTRY_CAPACITY")
                _require(not any(r["approval_digest"]==approval_sha and r["qualification_digest"]==qual_sha
                          for r in self._registrations.values()),"OWNER_REGISTRATION_ALREADY_EXISTS")
                ident="ownerreg_"+uuid4().hex
                self._registrations[ident]={"registration_id":ident,"approval":approval,"approval_ref":approval_ref,
                     "approval_digest":approval_sha,"qualification_ref":qualification_ref,"qualification_digest":qual_sha,
                     "expires":min(approval_end,qual_end),"mode":self._mode,"revoked":False,
                     "environment_ref":qual["environment_ref"],"runner_digest":qual["runner_digest"]}
                return ident
        except OwnerRefused:
            raise
        except Exception:
            raise OwnerRefused("OWNER_REGISTRATION_INVALID") from None

    def revoke(self, registration_id:str)->None:
        with self._lock:
            reg=self._registrations.get(registration_id)
            if reg:reg["revoked"]=True

    def _refresh(self,reg,now,*,allow_draft=False):
        _require(not reg["revoked"] and now<reg["expires"],"OWNER_REGISTRATION_EXPIRED_OR_REVOKED")
        approval,_=_read(self._approval_reader,reg["approval_ref"],"owner_operator_approval",reg["approval_digest"])
        _approval(approval,reg["approval_ref"],now)
        _require(_equal(approval,reg["approval"]),"OWNER_APPROVAL_CHANGED")
        self._check_rule(approval)
        _qualification(self._isolation_reader,reg["qualification_ref"],approval,reg["approval_digest"],reg["mode"],
                       now,reg["qualification_digest"])
        return _case_scope(self._scope_reader,approval,allow_draft=allow_draft)

    def _find_registration(self,project,case,rule,*,allow_draft=False):
        if self._mode!="LIVE":return None
        try:
            from .oracle_manifest import OPERATION_COMPARATOR, digest, _case_refs, _verify_rule
            if not all(isinstance(obj,dict) for obj in (project,case,rule)):
                return None
            contract=rule.get("oracle_contract") or {}
            op=contract.get("operation_key") or {}
            if (rule.get("review_state")!="approved" or contract.get("comparator_id")!=OPERATION_COMPARATOR
                or contract.get("comparator_version")!=1 or contract.get("source_kind")!="business_invariant"
                or project.get("project_id")!=rule.get("project_id") or project.get("revision")!=rule.get("revision")
                or not _hash(rule.get("requirement_digest")) or not isinstance(rule.get("reference"),str) or not _verify_rule(rule)):
                return None
            refs=_case_refs(case)
            if rule["reference"] not in refs:return None
            matching=[]
            for ident,reg in self._registrations.items():
                a=reg["approval"]
                if not _scope_equal(project,a,("project_id","revision")) or target_digest(project)!=a["target_digest"]:
                    continue
                if not _scope_equal(case,a,("project_id","case_id","case_version","rule_digest")):
                    continue
                if a["requirement_ref"]!=rule["reference"] or a["requirement_digest"]!=rule["requirement_digest"]:
                    continue
                actions={row["phase"]:row for row in a["actions"]}
                if not set(CLIENT_PHASES)<=set(actions):continue
                if not all(actions[p]["operation_key_digest"]==digest(op["new_key"] if p=="new_operation" else op["same_key"]) for p in CLIENT_PHASES):
                    continue
                try:
                    actual_project,actual_case=self._refresh(reg,self._now(),allow_draft=allow_draft)
                    if not _scope_equal(actual_project,project,("project_id","revision")) or target_digest(actual_project)!=target_digest(project):continue
                    if (not _scope_equal(actual_case,case,("project_id","case_id","case_version","rule_digest"))
                        or actual_case.get("review_state")!=case.get("review_state")
                        or case_rule_digest(case)!=a["rule_digest"]):continue
                    matching.append(ident)
                except OwnerRefused:continue
            return matching[0] if len(matching)==1 else None
        except Exception:
            return None

    def permits_case_approval(self,project:dict,case:dict,rule:dict)->bool:
        """Only a pre-registered, currently qualified LIVE scope can approve a draft operation case."""
        with self._lock:return self._find_registration(project,case,rule,allow_draft=True) is not None

    def find_registration(self,project:dict,case:dict,rule:dict)->str|None:
        with self._lock:return self._find_registration(project,case,rule)

    def verify_owner_plan(self,plan:dict,project:dict,case:dict,rule:dict)->bool:
        """Recheck a previously prepared LIVE owner plan at queue dispatch."""
        try:
            with self._lock:
                found=self._find_registration(project,case,rule)
                if found is None or plan.get("registration_id")!=found:return False
                stored=self._plans.get(plan["plan_digest"])
                return (stored is not None and stored["state"] in {"PREPARED","PHASE_READY","PHASE_DISPATCHING","CONSUMED"} and _equal(stored["plan"],plan)
                        and plan["readiness"]=="OWNER_EXECUTOR_READY" and self._now()<_time(plan["expires_at"]))
        except Exception:return False

    def prepare_owner_plan(self, registration_id:str, *, run_id:str)->dict:
        """Create exactly one immutable plan per run/case version; no execution."""
        self._ready();now=self._now();_require(_id(run_id),"OWNER_RUN_INVALID")
        with self._lock:
            reg=self._registrations.get(registration_id)
            _require(reg is not None,"OWNER_REGISTRATION_MISSING")
            revision,case=self._refresh(reg,now)
            key=(run_id,reg["approval"]["project_id"],case["case_id"],case["case_version"])
            _require(key not in self._attempts and len(self._attempts)<_MAX_ATTEMPTS,"OWNER_ATTEMPT_ALREADY_RESERVED")
            self._attempts.add(key)
            plan=_owner_plan(reg,revision,case,run_id,now)
            self._plans[plan["plan_digest"]]={"plan":plan,"reg":reg,"state":"PREPARED"}
            return _copy(plan)

    def dispatch_once(self, plan:dict)->dict:
        """Invoke only the installed local execution closure, never a URL."""
        try:
            self._ready()
            _require(isinstance(plan,dict) and _hash(plan.get("plan_digest")),"OWNER_PLAN_INVALID")
            with self._lock:
                record=self._plans.get(plan["plan_digest"])
                _require(record is not None and _equal(record["plan"],plan),"OWNER_PLAN_NOT_REGISTERED")
                _require(record["state"]=="PREPARED","OWNER_CHALLENGE_ALREADY_USED")
                now=self._now();reg=record["reg"]
                self._refresh(reg,now)
                expires=min(_time(plan["expires_at"]),now+timedelta(minutes=5),reg["expires"])
                _require(now<expires,"OWNER_CHALLENGE_EXPIRED")
                nonce=secrets.token_hex(32)
                # Reserve before entering potentially effectful target code.
                record.update(state="DISPATCHING",issued_at=now,expires=expires,
                              challenge_digest=sha256(nonce.encode("ascii")).hexdigest())
                ticket={**{field:plan[field] for field in _TICKET_BIND},"schema":"shipready.owner-challenge/v1",
                    "challenge":nonce,"expires_at":_utc(expires),"actions":_copy(plan["owner_actions"])}
        except OwnerRefused as exc:
            return _unverified(str(exc))
        except Exception:
            return _unverified("OWNER_DISPATCH_NOT_AUTHORIZED")
        # This callback is preinstalled by the trusted local controller;
        # challenge contains no source, host URLs, test values or credentials.
        # No caller provides a response or a boolean 'verified' flag.
        try:
            receipt=self._dispatch(_copy(ticket))
            now=self._now()
            with self._lock:
                _require(record["state"]=="DISPATCHING","OWNER_CHALLENGE_ALREADY_USED")
                self._refresh(reg,now)
                _require(now<expires,"OWNER_CHALLENGE_EXPIRED")
                result=self._consume(record,ticket,receipt,now)
                record["state"]="CONSUMED"
                return result
        except OwnerRefused as exc:
            reason=str(exc)
        except Exception:
            reason="OWNER_EXECUTOR_UNAVAILABLE"
        finally:
            # Any attempted dispatch is terminal. Never rerun an effect after
            # lost/malformed/expired/revoked receipt.
            with self._lock:
                if record["state"]=="DISPATCHING":record["state"]="TERMINAL_UNVERIFIED"
                record.pop("challenge_digest",None)
        return _unverified(reason,attempted=True)

    def open_phase_dispatch(self,plan:dict):
        """Reserve one challenge for an interleaved, controller-owned phase sequence."""
        self._ready()
        with self._lock:
            _require(isinstance(plan,dict) and _hash(plan.get("plan_digest")),"OWNER_PLAN_INVALID")
            record=self._plans.get(plan["plan_digest"])
            _require(record is not None and _equal(record["plan"],plan),"OWNER_PLAN_NOT_REGISTERED")
            _require(record["state"]=="PREPARED","OWNER_CHALLENGE_ALREADY_USED")
            now=self._now();self._refresh(record["reg"],now)
            expires=min(_time(plan["expires_at"]),now+timedelta(minutes=5),record["reg"]["expires"])
            _require(now<expires,"OWNER_CHALLENGE_EXPIRED")
            token=secrets.token_hex(32)
            session=OwnerPhaseDispatchSession(self,plan["plan_digest"])
            record.update(state="PHASE_READY",issued_at=now,expires=expires,
                          challenge_digest=sha256(token.encode("ascii")).hexdigest(),_phase_nonce=token,
                          phase_cursor=0,phase_session=session,phase_failure=None,phase_receipts=[])
            self._completed[plan["plan_digest"]]={"record":record,"receipt_digest":None,"witnesses":{},
                                                  "actual_live":record["reg"]["mode"]=="LIVE"}
            return session

    def _end_phase_session(self,record,reason):
        if record["state"]!="CONSUMED":
            record["state"]="TERMINAL_UNVERIFIED"
            record["phase_failure"]=reason
        record.pop("_phase_nonce",None)
        record.pop("challenge_digest",None)

    def _phase_record(self,session):
        record=self._plans.get(session.plan_digest)
        _require(record is not None and record.get("phase_session") is session,"OWNER_PHASE_SESSION_UNAVAILABLE")
        return record

    @staticmethod
    def _prior_witness_bindings(previous,new):
        for saved in previous.values():
            old=saved["witness"]
            _require(new["observation_id"]!=old["observation_id"],"OWNER_WITNESS_SEQUENCE_OR_ID_REUSED")
            if new["clock_id"]==old["clock_id"]:
                _require(new["seq"]>old["seq"],"OWNER_WITNESS_SEQUENCE_OR_ID_REUSED")
            _require((new["context_id"]==old["context_id"])==(new["context_slot"]==old["context_slot"]),
                     "OWNER_RUNTIME_CONTEXT_REUSED")
            if new["phase"] in _WRITE_PHASES and old["phase"] in _WRITE_PHASES:
                _require(new["operation_id"]!=old["operation_id"] and new["request_id"]!=old["request_id"],
                         "OWNER_OPERATION_EVIDENCE_REUSED")

    def _dispatch_phase(self,session,phase,causal_after):
        record=None;started=False
        try:
            with self._lock:
                record=self._phase_record(session)
                _require(record["state"]=="PHASE_READY","OWNER_PHASE_ALREADY_USED")
                plan=record["plan"];actions=plan["owner_actions"];cursor=record["phase_cursor"]
                _require(cursor<len(actions) and actions[cursor]["phase"]==phase,"OWNER_PHASE_ORDER_INVALID")
                _require((causal_after is None or _id(causal_after)) and
                         (phase not in CLIENT_PHASES or _id(causal_after)),"OWNER_CAUSAL_PREDECESSOR_MISSING")
                now=self._now();self._refresh(record["reg"],now)
                _require(now<record["expires"],"OWNER_CHALLENGE_EXPIRED")
                action=actions[cursor]
                record["state"]="PHASE_DISPATCHING";started=True
                ticket={**{field:plan[field] for field in _TICKET_BIND},"schema":"shipready.owner-phase-challenge/v1",
                        "challenge":record["_phase_nonce"],"expires_at":_utc(record["expires"]),"phase":phase,
                        "causal_after":causal_after,"action":_copy(action)}
            response=self._dispatch(_copy(ticket))
            with self._lock:
                now=self._now();self._refresh(record["reg"],now)
                _require(record["state"]=="PHASE_DISPATCHING" and now<record["expires"],"OWNER_CHALLENGE_EXPIRED_OR_CANCELLED")
                fields={"schema","challenge","execution_claim","evidence_ref","phase",*_TICKET_BIND}
                _require(isinstance(response,dict) and set(response)==fields
                         and response["schema"]=="shipready.owner-phase-receipt/v1"
                         and _scope_equal(response,ticket,(*_TICKET_BIND,"phase")),"OWNER_RECEIPT_BINDING_MISMATCH")
                token=response["challenge"]
                _require(_hash(token) and secrets.compare_digest(sha256(token.encode("ascii")).hexdigest(),
                         record["challenge_digest"]),"OWNER_CHALLENGE_MISMATCH")
                _require(response["execution_claim"]=="OBSERVED_SELF_REPORTED" and _reference(response["evidence_ref"]),
                         "OWNER_RECEIPT_INDEPENDENT_EVIDENCE_INCOMPLETE")
                ref={**response["evidence_ref"],"phase":phase}
                digest=_digest({k:v for k,v in response.items() if k!="challenge"})
                _require(digest not in self._receipt_ids,"OWNER_RECEIPT_REPLAY")
                self._receipt_ids.add(digest)
                new=self._verify_witness(record,action,ref,now)
                _require(new["causal_after"]==causal_after,"OWNER_CAUSAL_PREDECESSOR_MISMATCH")
                completed=self._completed[plan["plan_digest"]];previous=completed["witnesses"]
                _require(phase not in previous and all(ref["evidence_id"]!=old["reference"]["evidence_id"]
                         for old in previous.values()),"OWNER_RECEIPT_EVIDENCE_REUSED")
                self._prior_witness_bindings(previous,new)
                previous[phase]={"reference":_copy(ref),"witness":new,"completed_at":now}
                record["phase_receipts"].append(digest)
                record["phase_cursor"]+=1
                if record["phase_cursor"]==len(actions):
                    record["state"]="CONSUMED"
                    completed["receipt_digest"]=_digest(record["phase_receipts"])
                    self._end_phase_session(record,None)
                else:
                    record["state"]="PHASE_READY"
                # DRILL validation never supplies a trusted observation ref.
                return _copy(response["evidence_ref"]) if completed["actual_live"] else None
        except OwnerRefused as exc:
            reason=str(exc)
        except Exception:
            reason="OWNER_PHASE_EXECUTOR_UNAVAILABLE"
        if record is not None:
            with self._lock:
                # Out-of-order or duplicate commands cannot become retries;
                # already sealed phase facts remain immutable.
                if record["state"] not in {"CONSUMED","TERMINAL_UNVERIFIED"}:
                    self._end_phase_session(record,reason)
        return None

    def _phase_status(self,session):
        with self._lock:
            row=self._phase_record(session);completed=self._completed[session.plan_digest]
            live=completed["actual_live"]
            return {"state":row["state"],"completed_phases":list(completed["witnesses"]),
                    "trigger_contract_verified":bool(completed["witnesses"]),"actual_owner_execution":live and bool(completed["witnesses"]),
                    "assertion_status":"UNVERIFIED","reason_code":row["phase_failure"] or
                      ("OWNER_CLIENT_GESTURES_NOT_BUSINESS_VERDICT" if live else "OWNER_PROTOCOL_DRILL_NOT_EXECUTION"),
                    "receipt_digest":completed.get("receipt_digest")}

    def _close_phase_session(self,session):
        with self._lock:
            row=self._phase_record(session)
            if row["state"]!="CONSUMED":self._end_phase_session(row,"OWNER_PHASE_SESSION_CLOSED")

    def _consume(self,record,ticket,receipt,now):
        fields={"schema","challenge","execution_claim","evidence_refs",*_TICKET_BIND}
        _require(isinstance(receipt,dict) and set(receipt)==fields and receipt["schema"]==RECEIPT_SCHEMA
                 and _scope_equal(receipt,ticket,_TICKET_BIND),"OWNER_RECEIPT_BINDING_MISMATCH")
        nonce=receipt["challenge"]
        _require(_hash(nonce) and secrets.compare_digest(sha256(nonce.encode("ascii")).hexdigest(),
                 record["challenge_digest"]),"OWNER_CHALLENGE_MISMATCH")
        _require(receipt["execution_claim"] in {"OBSERVED_SELF_REPORTED","BLOCKED_SELF_REPORTED"},
                 "OWNER_RECEIPT_CLAIM_INVALID")
        refs=receipt["evidence_refs"]
        actions={a["phase"]:a for a in record["plan"]["owner_actions"]}
        _require(isinstance(refs,list) and len(refs)<=len(actions) and all(isinstance(r,dict) and
                 set(r)=={"phase","evidence_id","evidence_digest"} and r["phase"] in actions and
                 _reference({k:v for k,v in r.items() if k!="phase"}) for r in refs),"OWNER_RECEIPT_EVIDENCE_INVALID")
        _require(len({r["phase"] for r in refs})==len(refs)==len({r["evidence_id"] for r in refs}),
                 "OWNER_RECEIPT_EVIDENCE_REUSED")
        digest=_digest({k:v for k,v in receipt.items() if k!="challenge"})
        _require(digest not in self._receipt_ids,"OWNER_RECEIPT_REPLAY")
        self._receipt_ids.add(digest)
        if receipt["execution_claim"]!="OBSERVED_SELF_REPORTED" or set(actions)!={r["phase"] for r in refs}:
            return _unverified("OWNER_RECEIPT_INDEPENDENT_EVIDENCE_INCOMPLETE",attempted=True,receipt_digest=digest)
        witnesses={};last_seq={};slots={};contexts={};identity=set();operations=set();requests=set()
        refs_by_phase={r["phase"]:r for r in refs}
        for phase,action in actions.items():
            ref=refs_by_phase[phase]
            witness=self._verify_witness(record,action,ref,now)
            _require(witness["observation_id"] not in identity and
               witness["seq"]>last_seq.get(witness["clock_id"],0),"OWNER_WITNESS_SEQUENCE_OR_ID_REUSED")
            identity.add(witness["observation_id"]);last_seq[witness["clock_id"]]=witness["seq"]
            slot=witness["context_slot"];ctx=witness["context_id"]
            _require(slots.get(slot,ctx)==ctx and contexts.get(ctx,slot)==slot,"OWNER_RUNTIME_CONTEXT_REUSED")
            slots[slot]=ctx;contexts[ctx]=slot
            if phase in _WRITE_PHASES:
                _require(witness["operation_id"] not in operations and witness["request_id"] not in requests,
                         "OWNER_OPERATION_EVIDENCE_REUSED")
                operations.add(witness["operation_id"]);requests.add(witness["request_id"])
            witnesses[phase]={"reference":_copy(ref),"witness":witness,"completed_at":now}
        live=record["reg"]["mode"]=="LIVE"
        self._completed[record["plan"]["plan_digest"]]={"record":record,"receipt_digest":digest,
            "completed_at":now,"witnesses":witnesses,"actual_live":live}
        if not live:
            result=_unverified("OWNER_PROTOCOL_DRILL_NOT_EXECUTION",attempted=True,receipt_digest=digest)
            result["trigger_contract_verified"]=True
            return result
        # This attests observed gestures only. The independent business oracle,
        # approved role/no-side-effect readback and verdict ledger still apply.
        return {"execution_status":"OBSERVED","assertion_status":"UNVERIFIED","independent_evidence_verified":True,
                "target_execution_verified":True,"trigger_contract_verified":True,
                "reason_code":"OWNER_CLIENT_GESTURES_VERIFIED_NOT_BUSINESS_VERDICT","receipt_digest":digest,
                "model_calls":0,"client_facts":[{"phase":phase,"evidence_id":row["reference"]["evidence_id"],
                     "evidence_digest":row["reference"]["evidence_digest"]} for phase,row in witnesses.items()]}

    def _verify_witness(self,record,action,ref,now):
        row,_=_read(self._client_reader,ref["evidence_id"],"owner_client_witness",ref["evidence_digest"])
        plan=record["plan"]
        _require(set(row)=={"schema",*_WITNESS_BASE} and row["schema"]==WITNESS_SCHEMA
                 and _scope_equal(row,plan,_TICKET_BIND) and _scope_equal(row,action,_ACTION_FIELDS),
                 "OWNER_WITNESS_SCOPE_OR_GESTURE_MISMATCH")
        _require(row["source_kind"]==("client_observed" if plan["mode"]=="LIVE" else "contract_drill")
                 and row["trigger_observed"] is True and row["completeness"]=="COMPLETE"
                 and _matches(_CTX,row["context_id"]) and _matches(_PAGE,row["page_id"])
                 and _matches(_OP,row["operation_id"]) and _matches(_REQ,row["request_id"])
                 and _id(row["clock_id"]) and type(row["seq"]) is int and 1<=row["seq"]<=1_000_000
                 and _id(row["observation_id"]) and (row["causal_after"] is None or _id(row["causal_after"])),
                 "OWNER_WITNESS_NOT_INDEPENDENT_CLIENT_OBSERVATION")
        captured=_time(row["captured_at"])
        _require(record["issued_at"]<=captured<=now<record["expires"],"OWNER_WITNESS_EXPIRED")
        _require((_hash(row["logical_id_digest"]) if row["phase"]=="detail" else row["logical_id_digest"] is None),
                 "OWNER_DETAIL_READBACK_UNAVAILABLE")
        return row

    def _historical_witness(self,reference:dict,expected_scope:dict,phase:str,causal_after:str|None):
        if not _reference(reference) or not validate_scope(expected_scope) or not all(
            _hash(expected_scope.get(k)) for k in ("plan_digest","rule_digest","target_build")
        ) or phase not in CLIENT_PHASES or (causal_after is not None and not _id(causal_after)):
            return None
        with self._lock:
            completed=self._completed.get(expected_scope["plan_digest"])
            if not completed:return None
            record=completed["record"];plan=record["plan"]
            if record["state"] not in {"CONSUMED","PHASE_READY","PHASE_DISPATCHING","TERMINAL_UNVERIFIED"} or not _scope_equal(plan,expected_scope,SCOPE):return None
            old=completed["witnesses"].get(phase)
            if not old or any(old["reference"][k]!=reference[k] for k in reference):return None
            action=next(a for a in plan["owner_actions"] if a["phase"]==phase)
            row=self._verify_witness(record,action,old["reference"],old["completed_at"])
            if not _equal(row,old["witness"]) or row["causal_after"]!=causal_after:
                return None
            return row,completed["actual_live"]

    def audit_receipt_integrity(self,reference:dict,*,expected_scope:dict,phase:str,causal_after:str|None)->dict:
        """Structural historical rehash, including DRILL, never a client fact."""
        try:
            resolved=self._historical_witness(reference,expected_scope,phase,causal_after)
        except Exception:
            resolved=None
        return {"receipt_integrity":"HASH_MATCHED" if resolved else "UNAVAILABLE",
                "actual_live_registry":bool(resolved and resolved[1]),
                "assertion_status":"UNVERIFIED"}

    def verify_client_phase(self,reference:dict,*,expected_scope:dict,phase:str,causal_after:str|None)->dict|None:
        """Rehash a previously consumed live receipt's scoped client witness.

        No caller can mint an independent observation marker. Current missing
        or changed evidence returns None. Historical timestamps remain valid
        after ticket expiry only if verification/consumption occurred within
        their original approved window. A lost process registry is unknown.
        """
        try:
            resolved=self._historical_witness(reference,expected_scope,phase,causal_after)
            if not resolved or not resolved[1]:
                return None
            row=resolved[0]
            result={"schema":"shipready.operation-observation/v1",**{k:row[k] for k in SCOPE},
                   "phase":phase,"independently_verified":True,"completeness":"COMPLETE",
                   "source_kind":"client_observed","evidence_id":reference["evidence_id"],
                   "evidence_digest":reference["evidence_digest"]}
            for key in ("step_id","observation_id","page_id","operation_id","request_id","clock_id",
                        "seq","causal_after","operation_key_digest","logical_id_digest","gesture_kind","role_ref",
                        "trigger_observed"):
                result[key]=row[key]
            return result
        except Exception:
            return None


class OwnerPhaseDispatchSession:
    """Opaque, controller-held phase session; no raw challenge export."""

    def __init__(self, runtime:OwnerTargetRuntime, plan_digest:str):
        self._runtime=runtime
        self.plan_digest=plan_digest

    def dispatch_phase(self,phase:str,causal_after:str|None)->dict|None:
        return self._runtime._dispatch_phase(self,phase,causal_after)

    def status(self)->dict:
        return self._runtime._phase_status(self)

    def close(self)->None:
        self._runtime._close_phase_session(self)

    def cancel(self)->None:
        self.close()
