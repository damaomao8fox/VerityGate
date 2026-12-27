"""Side-effect-free projection of frozen executor observations.

The public read API never turns a user-supplied event/receipt into evidence.
This adapter derives its rows from the existing independently verified trace,
assertion-note and screenshot files. A separately authorized independent read
must use a trusted readback adapter, not an SDK span or this GET response.
"""
from __future__ import annotations

from collections import defaultdict
from hashlib import sha256
from fastapi import HTTPException

from .observation_contract import (
    SCHEMA, SCOPE_FIELDS, NULLABLE_FIELDS, identifier, operation_id_valid, page_id_valid,
    status_valid, make_observation, validate_scope, references_match,
)
from .runtime_events import (
    _evidence_index, _observations, _trusted_spans, independently_authorized, same_scope, verified_trace_view,
)
from .runtime_trace import SECRET, SENSITIVE_VALUE

MAX_OBSERVATIONS = 1000
_REQUEST_KINDS = {
    "request_start","upstream_start","upstream_response","upstream_error",
    "request_response","request_finished","request_failed","request_blocked","redirect_blocked",
    "api_request","api_response","api_finished","api_failed",
    "backend_trace_received","backend_trace_invalid","backend_trace_missing","backend_span",
}
_BACKEND_KINDS = {"backend_trace_received","backend_trace_invalid","backend_trace_missing","backend_span"}
_OBSERVATION_KINDS = {"assertion","step_end","dom_read"}
_MEMBER_OPERATION_KINDS = _REQUEST_KINDS | {"operation_start"}
_PROOF_BINDING = ("seq","event_kind","source_kind","step_id","assertion_id","page_id",
                  "request_id","operation_id","clock_id","status")


def _scope(run, case_id, case_version):
    return {**{k: run[k] for k in SCOPE_FIELDS[:3]}, "case_id": case_id, "case_version": case_version}


def _missing_row(scope):
    return make_observation(scope, source_kind="unknown", completeness="MISSING",
                            null_reasons={k:"MISSING_EVIDENCE" for k in NULLABLE_FIELDS},
                            limitations=["MISSING_EVIDENCE"])


def _refs(index, scope, ids):
    rows = []
    for eid in dict.fromkeys(ids):
        item = index[eid]
        if item["case_id"] != scope["case_id"]:
            raise ValueError("cross-case evidence")
        rows.append({"evidence_id": eid, "evidence_digest": item["sha256"]})
    return rows


def _event_row(run, event, note, index, proofs, trusted_span_ids, dom_proofs):
    cid, version = event["case_id"], event["case_version"]
    scope = _scope(run,cid,version)
    kind = event["kind"]
    api = event.get("source") == "api_step" or (
        isinstance(event.get("assertion_kind"),str) and event["assertion_kind"].startswith("api_")) or event.get("action")=="api"
    browser = event.get("source") == "browser"
    page_expected = browser or kind in {"page_observed","page_selected","console","page_error","dom_read"} or (
        kind in {"assertion","step_start","step_end","wait_requests"} and not api)
    proof = proofs.get(event["event_id"]) or dom_proofs.get(event["event_id"])
    # A sealed measured assertion requires independent original observation
    # evidence, not just an explicit-looking status in the trace artifact.
    needs_measurement = kind=="dom_read" or (kind in _OBSERVATION_KINDS and
                         event.get("status") in ("PASS","FAIL","OBSERVED"))
    trusted_observation = not needs_measurement or proof is not None
    limits = set()
    source = "service_reported" if kind == "backend_span" else "client_observed"
    if source == "service_reported":
        limits.add("SERVICE_SELF_REPORT")
    if not trusted_observation:
        source = "unknown"
        limits.add("UNVERIFIED_EVIDENCE")
    if note.get("truncated") is True:
        limits.add("TRUNCATED")
    if kind in {"backend_trace_missing","backend_trace_invalid"}:
        limits.add("MISSING_EVIDENCE" if kind=="backend_trace_missing" else "UNVERIFIED_EVIDENCE")
    if kind == "backend_span" and event["event_id"] not in trusted_span_ids:
        return None
    fields = {"event_id":event["event_id"], "event_kind":kind, "seq":event["seq"],
              "clock_id":"clock_"+sha256(run["run_id"].encode()).hexdigest()[:32]}
    for key in ("step_id","assertion_id","request_id"):
        value=event.get(key)
        fields[key]=value if identifier(value) else None
        if key in {"step_id","assertion_id"} and fields[key] is not None and (SECRET.search(value) or SENSITIVE_VALUE.search(value)):
            fields[key]=None
    fields["page_id"] = event.get("page_id") if page_id_valid(event.get("page_id")) else None
    fields["operation_id"] = event.get("operation_id") if operation_id_valid(event.get("operation_id")) else None
    fields["status"] = ("UNVERIFIED" if not trusted_observation and kind in {"assertion","dom_read"} else
                        event.get("status") if status_valid(event.get("status")) else None)
    reasons = {
        "step_id":"NOT_APPLICABLE" if kind in {"case_start","case_end","page_observed","page_selected"} else "NOT_CAPTURED",
        "assertion_id":"NOT_CAPTURED" if kind in _OBSERVATION_KINDS else "NOT_APPLICABLE",
        "request_id":"UNCONFIRMED_REQUEST" if kind in _REQUEST_KINDS else "NOT_APPLICABLE",
        "page_id":"UNVERIFIED_PAGE" if page_expected else "NOT_APPLICABLE",
        "operation_id":"MISSING_OPERATION" if kind in _MEMBER_OPERATION_KINDS else "NOT_APPLICABLE",
        "status":"NOT_APPLICABLE",
    }
    for key, reason in reasons.items():
        if fields[key] is None and reason != "NOT_APPLICABLE":
            limits.add(reason)
    # Keep an intact trace and its independently bound original observation
    # attachments separate, but maintain both exact digests in one row.
    refs = _refs(index,scope,[event["evidence_id"],*(proof["evidence_ids"] if proof else [])])
    row = make_observation(scope, source_kind=source, completeness="PARTIAL" if limits else "COMPLETE",
                           evidence_refs=refs,null_reasons=reasons,limitations=limits,**fields)
    return row


def get_observations(run_id: str, case_id: str | None = None, limit: int = MAX_OBSERVATIONS) -> dict:
    from .v2_runs import get_run, get_trace
    from .v2_source import get_trace_links

    if type(limit) is not int or not 20 <= limit <= MAX_OBSERVATIONS:
        raise ValueError("INVALID_OBSERVATION_LIMIT")
    run = get_run(run_id)
    trace = get_trace(run_id,case_id=case_id)
    exact,docs,rejected = verified_trace_view(run,trace)
    index = _evidence_index(run)
    limitations = []
    scopes = {}
    for plan in run.get("planned_cases",[]):
        if not isinstance(plan,dict) or not identifier(plan.get("case_id")) or (case_id and plan["case_id"]!=case_id):
            continue
        scope=_scope(run,plan["case_id"],plan.get("case_version"))
        if validate_scope(scope):
            scopes[plan["case_id"]]=scope
    missing_cases=set(scopes)-{doc["case_id"] for doc in docs.values()}
    if missing_cases or rejected:limitations.append("MISSING_EVIDENCE")
    auth_docs=independently_authorized(run,docs)
    links={}
    if auth_docs:
        try:
            c=get_trace_links(run_id)
            if same_scope(c,run):links=c
        except (HTTPException,OSError,ValueError,TypeError,KeyError,RecursionError):
            pass
    by_id={e["event_id"]:e for e in exact}
    trusted_spans={x[3]["event_id"] for x in _trusted_spans(links,by_id,auth_docs)}
    events=[]
    for e in exact:
        if e["kind"] in _BACKEND_KINDS and (
                e["evidence_id"] not in auth_docs or e["kind"]=="backend_span" and e["event_id"] not in trusted_spans):
            limitations.append("UNVERIFIED_EVIDENCE")
            continue
        events.append(e)
    proofs=_observations(run,events)
    # A DOM measurement precedes evidence-file sealing. Its proof comes only
    # from the exactly matching later assertion or step observation, never a
    # different case/page/assertion or a coincidentally nearby network event.
    corroborators=defaultdict(list)
    for e in events:
        if e["event_id"] in proofs and e["kind"] in {"step_end","assertion"}:
            corroborators[(e["case_id"],e.get("assertion_id"),e.get("step_id"))].append(e)
    dom_proofs={}
    for e in events:
        if e["kind"]!="dom_read":continue
        candidates=[f for f in corroborators[(e["case_id"],e.get("assertion_id"),e.get("step_id"))]
                    if f["case_version"]==e["case_version"] and f["evidence_id"]==e["evidence_id"]
                    and e["seq"]<f["seq"] and (e.get("page_id") is None or f.get("page_id") is None
                    or e["page_id"]==f["page_id"]) and
                    (e.get("status")==f.get("status") or (e.get("status") is None and f.get("status")=="OBSERVED"))
                    and e.get("observation_ids")==[e.get("assertion_id")]]
        if len(candidates)==1:dom_proofs[e["event_id"]]=proofs[candidates[0]["event_id"]]
    rows=[]
    # Exact proof binding is derived locally from verified bytes. It is not
    # accepted as input to this endpoint or exported as a trust token.
    trusted={}
    for e in events:
        try:
            row=_event_row(run,e,docs[e["evidence_id"]],index,proofs,trusted_spans,dom_proofs)
            if row is None:continue
            scope=scopes[row["case_id"]]
            for ref in row["evidence_refs"]:
                ident=ref["evidence_id"]
                trusted.setdefault(ident,{**scope,"sha256":index[ident]["sha256"],"kind":index[ident]["kind"],
                                           "event_bindings":{}})
            trusted[row["evidence_id"]]["event_bindings"][row["event_id"]]={k:row[k] for k in _PROOF_BINDING}
            if references_match(row,scope,trusted):rows.append(row)
            else:limitations.append("UNVERIFIED_EVIDENCE")
        except (KeyError,ValueError,TypeError,RecursionError):
            limitations.append("UNVERIFIED_EVIDENCE")
    rows.extend(_missing_row(scopes[c]) for c in sorted(missing_cases))
    total=len(rows)
    if total>limit:
        # Keep missing and known failed observations in view before routine
        # assets. Preserve original receipt order in emitted rows.
        priority={i for i,r in enumerate(rows) if r["completeness"]=="MISSING" or r["status"]=="FAIL"}
        selected=set(sorted(priority)[:limit])
        for i in range(total):
            if len(selected)>=limit:break
            selected.add(i)
        rows=[rows[i] for i in sorted(selected)]
        limitations.append("DISPLAY_LIMIT")
    if any(d.get("truncated") for d in docs.values()):limitations.append("TRUNCATED")
    counts={k:sum(r["completeness"]==k for r in rows) for k in ("COMPLETE","PARTIAL","MISSING")}
    status="UNAVAILABLE" if not docs else ("PARTIAL" if limitations or counts["PARTIAL"] or counts["MISSING"] else "AVAILABLE")
    return {"schema":SCHEMA,"run_id":run["run_id"],"project_id":run["project_id"],"revision":run["revision"],
            "observations":rows,"status":status,"counts":counts,"total_observations":total,
            "missing_case_ids":sorted(missing_cases),"limitations":sorted(set(limitations)),
            "clock_semantics":"executor_receipt_sequence_only","business_verdict_derived":False,
            "independent_readback_collected":False,"metadata_only":True}


def get_operation_observations_view(manifest, *, owner_runtime=None, client_registry=None,
                                    readback_registry=None, phase_refs=None) -> dict:
    """Trusted-controller-only read projection of the V4 seven-phase proof.

    Callers resolve the frozen manifest, recorded phase references, and
    runtime/registry objects from trusted startup/storage, not public
    parameters. The role03 adapter re-verifies each prefix row's actual
    evidence. Here we expose only metadata/links, no grouped record IDs,
    key digests, user values, expected assertions, or business verdict.
    Legacy get_observations above remains a trace-only read adapter.
    """
    from .operation_oracle import resolve_verified_operation_observations
    from .observation_contract import OPERATION_SCOPE_FIELDS, validate_operation_scope, digest_valid

    phases=("baseline","same_first","same_second","after_duplicate","detail","new_operation","after_new")
    try:
        result=resolve_verified_operation_observations(manifest,owner_runtime=owner_runtime,client_registry=client_registry,
                     readback_registry=readback_registry,phase_refs=phase_refs)
    except (HTTPException,KeyError,ValueError,TypeError,OSError,RecursionError):
        result={"status":"UNKNOWN","rows":[],"reason_code":"OPERATION_EVIDENCE_READBACK_UNAVAILABLE"}
    result=result if isinstance(result,dict) else {}
    status=result.get("status")
    if status not in ("VERIFIED","UNKNOWN","BLOCKED"):status="UNKNOWN"
    rows=[]
    scope={k:manifest.get(k) for k in OPERATION_SCOPE_FIELDS} if isinstance(manifest,dict) and validate_operation_scope(manifest) else {}
    previous=None
    verified_rows=result.get("rows",[])
    if not isinstance(verified_rows,list):verified_rows=[];status="UNKNOWN"
    for raw in verified_rows[:len(phases)]:
        phase=phases[len(rows)]
        if (not scope or not isinstance(raw,dict) or raw.get("phase")!=phase
                or any(raw.get(k)!=v for k,v in scope.items()) or raw.get("causal_after")!=previous
                or raw.get("source_kind") not in ("client_observed","independent_service_read")
                or raw.get("independently_verified") is not True or raw.get("completeness")!="COMPLETE"
                or not all(identifier(raw.get(k)) for k in ("observation_id","clock_id","evidence_id"))
                or not digest_valid(raw.get("evidence_digest")) or type(raw.get("seq")) is not int or raw["seq"]<1):
            status="UNKNOWN";break
        item={**scope,**{k:raw[k] for k in ("phase","observation_id","clock_id","seq","causal_after","source_kind",
                                          "completeness","evidence_id","evidence_digest")}}
        item["independently_verified"]=True
        for key in ("stage","snapshot_id","page_id","operation_id","request_id","step_id","role_ref","gesture_kind"):
            value=raw.get(key)
            # These references are typed opaque IDs or fixed labels, never
            # raw owner-account names, query/body, credentials or target URL.
            if identifier(value) and not SECRET.search(value) and not SENSITIVE_VALUE.search(value):
                item[key]=value
            elif key in ("page_id","operation_id","request_id"):item[key]=None
        if item["source_kind"]=="independent_service_read":
            item["null_reasons"]={k:"NOT_APPLICABLE" for k in ("page_id","operation_id","request_id") if item[k] is None}
            for key in ("allowed_delay_ms","window_elapsed_ms"):
                val=raw.get(key)
                if type(val) is int and 0<=val<=86_400_000:item[key]=val
            item["window_complete"]=raw.get("window_complete") is True
        rows.append(item);previous=item["observation_id"]
    if status=="VERIFIED" and len(rows)!=len(phases):status="UNKNOWN"
    count_readbacks=sum(r["source_kind"]=="independent_service_read" for r in rows)
    links=[{"kind":"verified_controller_predecessor","from_observation_id":a["observation_id"],
            "to_observation_id":b["observation_id"],"evidence_ids":[a["evidence_id"],b["evidence_id"]],
            "basis":"explicit_verified_phase_dependency","causality_confirmed":False}
           for a,b in zip(rows,rows[1:])]
    reason=result.get("reason_code")
    if not identifier(reason) or SECRET.search(reason) or SENSITIVE_VALUE.search(reason):
        reason="OPERATION_EVIDENCE_READBACK_UNAVAILABLE"
    return {"schema":"shipready.operation-evidence-view/v1",**scope,"status":status,
            "reason_code":reason,"observations":rows,"relations":links,"verified_phase_count":len(rows),
            "required_phase_count":len(phases),"missing_phases":list(phases[len(rows):]),
            "independent_readback_collected":count_readbacks>0,"independent_readback_complete":status=="VERIFIED" and count_readbacks==3,
            "business_verdict_derived":False,"causality_confirmed":False,"metadata_only":True}
