"""Read-only execution-lane and trigger advisory contract.

This module never starts a target, a browser, a model or an HTTP request. A
static candidate does not authorize an effect. Live strict execution must
re-detect the selected DOM control immediately before the actual action.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import json
import re
from typing import Any
from urllib.parse import urlsplit

SCHEMA = "shipready.execution-plan/v1"
STRICT = "STRICT_SANDBOX"
API_REPLAY = "APPROVED_API_REPLAY"
OWNER = "OWNER_TARGET"
LANES = frozenset({STRICT, API_REPLAY, OWNER})
NATIVE = "NATIVE_SUBMIT"
JS_CONTROL = "JS_CONTROL"
API_TRIGGER = "API_REPLAY"
UNKNOWN = "UNKNOWN"
NON_TRIGGER = "NON_TRIGGER"
MIXED = "MIXED"
__TRIGGER_KINDS = frozenset({NATIVE, JS_CONTROL, API_TRIGGER, UNKNOWN, NON_TRIGGER, MIXED})
_STRICT_ORIGIN = "https://registered.shipready.invalid"
_SHA = re.compile(r"[a-f0-9]{64}\Z")
_ROLE_ID = re.compile(r"role_[a-f0-9]{32}\Z")
_IMPLICIT_INPUT = frozenset({"text", "search", "tel", "url", "email", "password",
                            "date", "month", "week", "time", "datetime-local", "number"})
_DOM_ACTIONS = frozenset({"click", "download"})
_READ_ONLY_ACTIONS = frozenset({"open", "reload", "resize", "observe", "fill", "select",
                               "wait", "wait_requests", "read_table"})
_POLICY_V1 = {
    "browser": "fresh-context; chromium-sandbox; network-offline; all-routes-intercepted",
    "native": "form-action none; CSP sandbox without allow-forms; actual submit controls blocked",
    "scope": "verified-static-assets or explicitly registered loopback origin and methods",
    "credentials": "no personal browser state, cookie or authorization proxying",
    "substitution": "no rewriting controls; no synthetic submit; no trigger substitution",
    "external_owner": "not enabled until independent target isolation, operator, build and evidence are verified",
}

def _digest(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"),
                                      ensure_ascii=False, allow_nan=False).encode("utf-8")).hexdigest()

def _origin_identifier(origin: str) -> str:
    return "ori_" + hashlib.sha256(origin.encode("utf-8")).hexdigest()[:32]

def _utc(now: datetime) -> str:
    return now.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")

def _policy_digest(lane: str) -> str:
    # Capture the actual existing strict CSP string, not a loosely equivalent
    # policy. Lazy import avoids cycles with the executor's live guard.
    from .v2_execution import _CSP
    return _digest({"version":SCHEMA, "lane":lane, "policy":_POLICY_V1, "strict_csp":_CSP})

def target_digest(revision: dict) -> str:
    """Bind the exact registered policy and immutable source, not service identity claims."""
    service = revision.get("service") or {}
    return _digest({
        "project_id":revision.get("project_id"), "revision":revision.get("revision"),
        "content_digest":revision.get("content_digest"), "mode":revision.get("mode"),
        "entry":revision.get("entry"), "asset_root":revision.get("asset_root"),
        "entry_url":revision.get("entry_url"), "source_binding":revision.get("source_binding"),
        "can_run":revision.get("can_run"), "service":{
            k:service.get(k) for k in ("base_url", "path_prefix", "allowed_methods",
                                      "authorized", "backend_trace_authorized")
        } if service else None,
    })

def _origin_scope(revision: dict, lane: str) -> list[str]:
    if lane == OWNER or not revision.get("can_run"):
        return []
    mode=revision.get("mode")
    if mode == "static":
        return [_origin_identifier(_STRICT_ORIGIN)] if lane == STRICT else []
    if mode in {"service","combined"}:
        service=revision.get("service") or {}
        if service.get("authorized") is not True:
            return []
        try:
            p=urlsplit(service.get("base_url"))
            if p.scheme not in {"http","https"} or p.hostname not in {"localhost","127.0.0.1","::1"} or not p.port or p.username or p.password:
                return []
            return [_origin_identifier(p.scheme+"://"+p.netloc)]
        except (AttributeError,TypeError,ValueError):
            return []
    return []

def markup_trigger(tag: str, attrs: dict[str, str | None], *, inside_form: bool,
                   dynamic: bool=False, parent_form: dict | None=None) -> dict:
    """Finite static markup hints. Never return actual action/target/handler values."""
    dynamic=bool(dynamic or any(
        key in {":type", "v-bind:type", ":form", "v-bind:form", ":formaction", "v-bind:formaction",
                ":formtarget", "v-bind:formtarget", ":formmethod", "v-bind:formmethod", ":target", "v-bind:target",
                ":action", "v-bind:action", ":method", "v-bind:method", "v-bind"}
        for key in attrs
    ))
    explicit_form="form" in attrs
    association="POSSIBLE" if explicit_form else "DECLARED_ANCESTOR" if inside_form else "NONE"
    associated=inside_form or explicit_form
    typ=attrs.get("type")
    typ=typ.strip().lower() if isinstance(typ,str) else ""
    if tag=="button":
        effective=typ if typ in {"button","reset","submit"} else "submit"
    elif tag=="input":
        effective=typ if typ else "text"
    else:
        effective=tag
    native = ((tag=="form") or associated and
              (tag=="button" and effective=="submit" or tag=="input" and effective in {"submit","image"}))
    # A text input associated with a form may cause an implicit submit on
    # Enter even without a visible submit button. Do not send Enter here.
    implicit = bool(associated and tag=="input" and effective in _IMPLICIT_INPUT)
    inherited_target=(parent_form or {}).get("target_nonself")
    raw_target=attrs.get("formtarget") if "formtarget" in attrs else attrs.get("target")
    target_nonself = (raw_target is not None and raw_target.strip().lower() not in {"","_self"}) if isinstance(raw_target,str) else inherited_target
    custom=any(
        key in {"onclick","onsubmit","onkeydown","onkeypress"} or key.startswith(
            ("@click","@submit","@keydown","@keyup","v-on:click","v-on:submit","v-on:keydown","v-on:keyup"))
        for key in attrs
    )
    if dynamic:
        trigger=UNKNOWN
    elif native:
        trigger=NATIVE
    elif tag in {"button","input"} and effective=="button":
        # This only states a non-native button candidate, not that any
        # JavaScript listener really exists or ran.
        trigger=JS_CONTROL
    else:
        trigger=UNKNOWN
    return {
        "trigger_kind":trigger,
        "trigger_basis":"STATIC_CANDIDATE",
        "form_association":"UNKNOWN" if dynamic else association,
        "implicit_enter_candidate":None if dynamic else implicit,
        "action_override":bool("formaction" in attrs or "formmethod" in attrs or "formtarget" in attrs),
        "target_nonself":None if dynamic else bool(target_nonself),
        "custom_handler_declared":custom or bool((parent_form or {}).get("custom_handler_declared")),
        "requires_live_recheck":True,
    }

def _step_candidates(case: dict, profile: dict | None) -> list[dict]:
    controls=(profile or {}).get("controls",[])
    rows=[]
    for step in case.get("steps",[]):
        action=step.get("action")
        code=None
        kind=UNKNOWN
        if action == "api":
            kind=API_TRIGGER
        elif action in _READ_ONLY_ACTIONS:
            kind=NON_TRIGGER
        elif action in _DOM_ACTIONS or action in {"press","enter"}:
            test_id=(step.get("target") or {}).get("test_id")
            matches=[r for r in controls if isinstance(test_id,str) and r.get("test_id")==test_id]
            if len(matches)==1:
                chosen=matches[0]
                kind=chosen.get("trigger_kind",UNKNOWN)
                if action in {"press","enter"}:
                    kind=NATIVE if chosen.get("implicit_enter_candidate") is True else UNKNOWN
                if kind not in {NATIVE,JS_CONTROL}:
                    kind=UNKNOWN
                code="STATIC_HINT_REQUIRES_RUNTIME_CONFIRMATION"
            else:
                code="DYNAMIC_OR_AMBIGUOUS_TARGET"
        if kind not in __TRIGGER_KINDS:
            kind=UNKNOWN
        rows.append({"step_id":step.get("step_id"),"trigger_kind":kind,
                     "reason_code":code,"actual_trigger_verified":False})
    return rows

def _api_shape(case: dict) -> bool:
    return bool(case.get("steps") and case.get("assertions")
                and all(s.get("action")=="api" for s in case["steps"])
                and all(isinstance(a.get("kind"),str) and a["kind"].startswith("api_") for a in case["assertions"]))

def _api_scope_valid(revision: dict, case: dict) -> bool:
    from .v2_projects import validate_service_url
    from .v2_execution import _service_url
    try:
        return all(validate_service_url(revision,_service_url(revision,s.get("path")),s.get("method"))
                   for s in case["steps"] if s.get("action")=="api")
    except (ValueError,TypeError,AttributeError,KeyError):
        return False
    except Exception:
        return False

def build_execution_plan(revision: dict, case: dict, profile: dict | None=None, *,
                         requested_lane: str | None=None, role_ref: str | None=None,
                         now: datetime | None=None) -> dict:
    """Build a metadata-only preview; does not authorize a run or owner lane."""
    if revision.get("project_id")!=case.get("project_id"):
        raise ValueError("case/project binding mismatch")
    if requested_lane is not None and requested_lane not in LANES:
        raise ValueError("unknown requested lane")
    if role_ref is not None and (not isinstance(role_ref,str) or not _ROLE_ID.fullmatch(role_ref)):
        raise ValueError("role_ref must be an opaque registered role reference")
    if profile is not None and any(profile.get(key)!=revision.get(key) for key in ("project_id","revision","content_digest")):
        raise ValueError("profile revision binding mismatch")
    now=now or datetime.now(timezone.utc)
    if now.tzinfo is None:
        raise ValueError("preview clock must be timezone-aware")
    rows=_step_candidates(case,profile)
    observed_kinds={r["trigger_kind"] for r in rows}-{NON_TRIGGER}
    trigger=next(iter(observed_kinds)) if len(observed_kinds)==1 else MIXED if observed_kinds else NON_TRIGGER
    api_only=_api_shape(case)
    lane=requested_lane or (API_REPLAY if api_only else STRICT)
    origins=_origin_scope(revision,lane)
    state_scope="NO_BROWSER" if lane==API_REPLAY else "FRESH_CONTEXT_PER_CASE" if lane==STRICT else "OWNER_ROLE_CONTEXT_UNAVAILABLE"
    readiness="REQUIRES_RUNTIME_CHECK"
    reason=None
    if case.get("review_state")!="approved":
        readiness,reason="BLOCKED","CASE_NOT_APPROVED"
    elif lane==OWNER:
        # No plain input flag, preview or arbitrary imported page is sufficient
        # to enable the independent owner executor. Keep this lane separately
        # visible rather than silently falling back to a different trigger.
        readiness,reason="BLOCKED","OWNER_ISOLATION_AND_INDEPENDENT_EXECUTOR_UNVERIFIED"
    elif role_ref is not None:
        readiness,reason="BLOCKED","ROLE_SESSION_NOT_SUPPORTED_IN_STRICT_LANE"
    elif lane==API_REPLAY and not api_only:
        readiness,reason="BLOCKED","ORIGINAL_TRIGGER_SUBSTITUTION_FORBIDDEN"
    elif lane==STRICT and api_only:
        readiness,reason="BLOCKED","EXPLICIT_API_CASE_USE_API_REPLAY_LANE"
    elif not origins:
        readiness,reason="BLOCKED","TARGET_MISSING_OR_UNAUTHORIZED"
    elif not _api_scope_valid(revision,case):
        readiness,reason="BLOCKED","API_OUTSIDE_REGISTERED_SCOPE"
    elif lane==API_REPLAY:
        readiness="APPROVED_API_REPLAY_CANDIDATE"
    elif NATIVE in observed_kinds:
        reason="STATIC_NATIVE_CANDIDATE_RUNTIME_GUARD_REQUIRED"
    elif UNKNOWN in observed_kinds:
        reason="DYNAMIC_TRIGGER_RUNTIME_GUARD_REQUIRED"
    # Hash only a projection of the case: its approved independent rule hash
    # already covers the full definition. No credentials, titles, form inputs,
    # original URL or expected values appear in the returned preview.
    result = {
        "schema":SCHEMA,"project_id":revision.get("project_id"),"revision":revision.get("revision"),
        "case_id":case.get("case_id"),"case_version":case.get("case_version"),
        "rule_digest":case.get("rule_digest"),"target_digest":target_digest(revision),
        "policy_digest":_policy_digest(lane),"lane":lane,"trigger_kind":trigger,
        "role_ref":role_ref,"allowed_origin_ids":origins,"state_scope":state_scope,
        "expires_at":_utc(now+timedelta(minutes=10)),"block_reason":reason,
        "readiness":readiness,"steps":rows,"trigger_observed":False,
        "owner_executor_verified":False,"authorization_granted":False,
    }
    result["plan_digest"]=_digest(result)
    return result


def verify_execution_plan(plan: dict, revision: dict, case: dict, *,
                          now: datetime | None=None) -> bool:
    """Recheck the stored default plan before dispatch. Never enable OWNER.

    This verifies identity and current policy only. It remains advisory;
    actual target checks, case approval and strict DOM/runtime guards apply.
    An identity-valid BLOCKED default plan stays blocked, not authorized.
    """
    try:
        if not isinstance(plan,dict) or plan.get("schema")!=SCHEMA:
            return False
        if plan.get("lane")!=(API_REPLAY if _api_shape(case) else STRICT) or plan.get("role_ref") is not None:
            return False
        if plan.get("authorization_granted") is not False or plan.get("owner_executor_verified") is not False or plan.get("trigger_observed") is not False:
            return False
        if revision.get("project_id")!=case.get("project_id") or case.get("review_state")!="approved":
            return False
        for key,expected in (("project_id",revision.get("project_id")),("revision",revision.get("revision")),
                             ("case_id",case.get("case_id")),("case_version",case.get("case_version")),
                             ("rule_digest",case.get("rule_digest"))):
            if type(plan.get(key)) is not type(expected) or plan[key]!=expected:
                return False
        if not isinstance(plan.get("rule_digest"),str) or not _SHA.fullmatch(plan["rule_digest"]):
            return False
        if plan.get("target_digest")!=target_digest(revision) or plan.get("policy_digest")!=_policy_digest(plan["lane"]):
            return False
        now=now or datetime.now(timezone.utc)
        if now.tzinfo is None:
            return False
        expiry=datetime.fromisoformat(plan["expires_at"].replace("Z","+00:00"))
        if expiry.tzinfo is None or not now < expiry <= now+timedelta(minutes=10,milliseconds=1000):
            return False
        # Validate schema surface and readiness against server-derived default
        # policy. Static trigger hints are not reused as authorization.
        baseline=build_execution_plan(revision,case,now=now)
        if set(plan)!=set(baseline) or any(plan.get(key)!=baseline[key] for key in (
            "readiness","allowed_origin_ids","state_scope","lane"
        )):
            return False
        rows=plan.get("steps")
        if not isinstance(rows,list) or len(rows)!=len(case["steps"]):
            return False
        for row,step in zip(rows,case["steps"],strict=True):
            if not isinstance(row,dict) or set(row)!={"step_id","trigger_kind","reason_code","actual_trigger_verified"}:
                return False
            if row.get("step_id")!=step.get("step_id") or row.get("actual_trigger_verified") is not False:
                return False
            kind=row.get("trigger_kind")
            if step.get("action")=="api":
                if kind!=API_TRIGGER:return False
            elif step.get("action") in _READ_ONLY_ACTIONS:
                if kind!=NON_TRIGGER:return False
            elif kind not in {NATIVE,JS_CONTROL,UNKNOWN}:
                return False
            if row.get("reason_code") not in {None,"STATIC_HINT_REQUIRES_RUNTIME_CONFIRMATION","DYNAMIC_OR_AMBIGUOUS_TARGET"}:
                return False
        kinds={row["trigger_kind"] for row in rows}-{NON_TRIGGER}
        aggregate=next(iter(kinds)) if len(kinds)==1 else MIXED if kinds else NON_TRIGGER
        if plan.get("trigger_kind")!=aggregate:
            return False
        allowed_reason={baseline.get("block_reason")}
        if baseline["readiness"]=="REQUIRES_RUNTIME_CHECK" and baseline["lane"]==STRICT:
            allowed_reason.update({None,"STATIC_NATIVE_CANDIDATE_RUNTIME_GUARD_REQUIRED","DYNAMIC_TRIGGER_RUNTIME_GUARD_REQUIRED"})
        if plan.get("block_reason") not in allowed_reason:
            return False
        digest=plan.get("plan_digest")
        return isinstance(digest,str) and bool(_SHA.fullmatch(digest)) and digest==_digest(
            {key:value for key,value in plan.items() if key!="plan_digest"}
        )
    except (KeyError,TypeError,ValueError,AttributeError,RecursionError,OverflowError):
        return False


def owner_policy_digest(qualification_digest: str, origin_ids: list[str], action_manifest_digest: str) -> str:
    """Bind a controller-qualified owner lane to its exact measured policy.

    This pure function is not an authorization API. Only the installed
    OwnerTargetRuntime's registered identity can dispatch such a plan.
    """
    if not all(isinstance(v,str) and _SHA.fullmatch(v) for v in (qualification_digest,action_manifest_digest)):
        raise ValueError("owner policy digest invalid")
    return _digest({"schema":"shipready.owner-execution-policy/v1","qualification_digest":qualification_digest,
                    "action_manifest_digest":action_manifest_digest,"allowed_origin_ids":origin_ids,
                    "policy":{"browser_sandbox":"enabled","application_csp":"unchanged",
                              "system_egress":"default_deny_registered_origins_only",
                              "host_mounts":"absent","physical_devices":"absent",
                              "roles":"fresh_synthetic_context_by_approved_scope",
                              "credentials":"operator_side_only_no_export",
                              "trigger":"actual_click_or_enter_no_api_substitution",
                              "dispatch":"one_challenge_bounded_lifetime_one_attempt_each_action"}})
