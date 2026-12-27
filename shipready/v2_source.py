"""v2 source-candidate and impact API. Read-only over pinned snapshot bytes."""
from __future__ import annotations

import hashlib
import json
from collections import defaultdict
from dataclasses import replace
from datetime import datetime

from fastapi import APIRouter, HTTPException
from . import v2_projects, v2_cases, v2_runs
from .v2_common import error
from .source_index import build_source_index, digest, source_ref
from .runtime_links import build_trace_links
from .impact import actual_changes, rank_candidates, build_impact, observation_targets
from .source_graph import build_dependency_graph, graph_payload, route_target

router = APIRouter()


def _case_id(case):
    return case.get("case_id") or case.get("id")


def _checked_evidence(run_id: str, eid: str, item: dict):
    """Re-hash the exact bytes that the attribution reader consumes."""
    path = v2_runs.verified_evidence_path(run_id, eid)
    size = item.get("bytes")
    if type(size) is not int or not 0 < size <= 8 * 1024 * 1024:
        raise ValueError("evidence size not verified")
    with path.open("rb") as stream:
        raw = stream.read(size + 1)
    if len(raw) != size or hashlib.sha256(raw).hexdigest() != item.get("sha256"):
        raise ValueError("evidence no longer matches recorded digest")
    return raw


def _same_json(a, b) -> bool:
    # Python equality otherwise treats bool/int as equivalent, including
    # nested values. Redacted notes do not carry raw response bodies.
    return json.dumps(a, sort_keys=True, ensure_ascii=False, allow_nan=False) == json.dumps(
        b, sort_keys=True, ensure_ascii=False, allow_nan=False)


def _verified_failures(run, cases, service_prefix):
    """Return verified observation identities, not a cross-case bag of IDs.

    Run verdicts are not recomputed here. Source localization requires the
    persisted observation envelope, its exact evidence set, and the original
    approved case version/digest from the run plan.
    """
    pinned, evidence, observations = defaultdict(list), defaultdict(list), defaultdict(list)
    for row in run.get("planned_cases", []):
        if isinstance(row, dict) and isinstance(row.get("case_id"), str):
            pinned[row["case_id"]].append(row)
    for row in run.get("evidence", []):
        if isinstance(row, dict) and isinstance(row.get("evidence_id"), str):
            evidence[row["evidence_id"]].append(row)
    for row in run.get("observations", []):
        if isinstance(row, dict) and isinstance(row.get("case_id"), str) and isinstance(row.get("assertion_id"), str):
            observations[(row["case_id"], row["assertion_id"])].append(row)
    by_case = {_case_id(case): case for case in cases}
    accepted, valid_ids = set(), set()
    for (cid, aid), rows in observations.items():
        case = by_case.get(cid)
        if len(rows) != 1 or len(pinned[cid]) != 1 or not case:
            continue
        obs, pin = rows[0], pinned[cid][0]
        if obs.get("status") != "FAIL":
            continue
        if (obs.get("run_id"), obs.get("revision"), obs.get("case_version"), case.get("case_version"),
                case.get("rule_digest")) != (run["run_id"], run["revision"], pin.get("case_version"),
                                              pin.get("case_version"), pin.get("rule_digest")):
            continue
        if (not isinstance(pin.get("rule_digest"), str) or not pin["rule_digest"] or
                case.get("project_id") != run["project_id"]):
            continue
        step_failure = aid.startswith("step:")
        pinned_defs = [entry for entry in case.get("steps" if step_failure else "assertions", [])
                       if isinstance(entry, dict) and entry.get("step_id" if step_failure else "assertion_id") ==
                       (aid[5:] if step_failure else aid)]
        if len(pinned_defs) != 1 or obs.get("kind") != ("step" if step_failure else pinned_defs[0].get("kind")):
            continue
        definition = pinned_defs[0]
        bound_step = definition.get("step_id")
        if bound_step is not None and obs.get("step_id") != bound_step:
            continue
        ids = obs.get("evidence_ids")
        if not isinstance(ids, list) or not 1 <= len(ids) <= 4 or not all(isinstance(eid, str) for eid in ids) or len(set(ids)) != len(ids):
            continue
        note_count, screenshots, matched = 0, 0, set()
        api_case = str(obs.get("kind", "")).startswith("api_")
        try:
            for eid in ids:
                if len(evidence[eid]) != 1:
                    break
                item = evidence[eid][0]
                if (item.get("case_id"), item.get("assertion_id")) != (cid, aid):
                    break
                raw = _checked_evidence(run["run_id"], eid, item)
                kind = item.get("kind")
                if kind == "screenshot" and not api_case:
                    screenshots += 1
                    matched.add(eid)
                    continue
                if kind != ("api_observation" if api_case else "observation"):
                    break
                note = json.loads(raw)
                if not isinstance(note, dict) or any(not _same_json(note.get(k), obs.get(k)) for k in
                    ("run_id", "revision", "case_id", "case_version", "assertion_id", "kind", "expected",
                     "actual", "status", "step_id", "target", "trace_refs")):
                    break
                sealed_ids = note.get("evidence_ids")
                if not isinstance(sealed_ids, list) or not all(isinstance(x, str) for x in sealed_ids) or (
                        len(sealed_ids) != len(set(sealed_ids)) or set(sealed_ids) != set(ids) - {eid}):
                    break
                if api_case:
                    meta = note.get("observed")
                    if not isinstance(meta, dict) or type(meta.get("status_code")) is not int or not 100 <= meta["status_code"] <= 599:
                        break
                    if "path" in meta or "method" in meta:
                        actual_target = route_target(meta.get("method"), meta.get("path"))
                        allowed = observation_targets(obs, case, service_prefix)
                        if actual_target is None or actual_target not in allowed:
                            break
                    # Older notes without method/path still carry a verified
                    # failure; they cannot prove a live route, only use the
                    # pinned input as a static source-selection hint.
                note_count += 1
                matched.add(eid)
        except (HTTPException, OSError, ValueError, UnicodeError, TypeError, RecursionError):
            continue
        if matched == set(ids) and note_count == 1 and screenshots == (0 if api_case else 1):
            accepted.add((cid, aid))
            valid_ids.update(matched)
    return accepted, valid_ids


def _historical_build_binding(run, manifest):
    """Verify stored target identity without treating an expired plan as live approval.

    This is a read-only historical check, not a dispatch, and the registered
    target digest is not an attestation of a remote service's deployed build.
    """
    from .execution_plan import target_digest, SCHEMA, STRICT
    summary={"status":"LEGACY_UNAVAILABLE","snapshot_content_digest":manifest.get("content_digest"),
             "registered_target_digest":None,"deployed_build_verified":False,
             "static_snapshot_binding_verified":False,"runtime_source_scope":"UNKNOWN"}
    if any(run.get(k)!=manifest.get(k) for k in ("project_id","revision")) or \
            run.get("mode") not in {None,manifest.get("mode")}:
        summary["status"]="MISMATCH"
        return summary
    plans=run.get("execution_plans")
    pinned=run.get("planned_cases",[])
    if plans is None:
        if not isinstance(pinned,list):
            summary["status"]="MISMATCH"
            return summary
        if any(isinstance(pin,dict) and pin.get("execution_plan_digest") is not None for pin in pinned):
            summary["status"]="MISMATCH"
        return summary
    try:
        td=target_digest(manifest)
        if not isinstance(pinned,list) or not isinstance(plans,list) or not 1<=len(plans)==len(pinned)<=30:
            raise ValueError("invalid plans")
        grouped=defaultdict(list)
        for plan in plans:
            if not isinstance(plan,dict) or not isinstance(plan.get("case_id"),str):
                raise ValueError("invalid plan")
            grouped[plan["case_id"]].append(plan)
        if len(grouped)!=len(pinned):
            raise ValueError("duplicate plans")
        seen_pins=set()
        for pin in pinned:
            if not isinstance(pin,dict) or not isinstance(pin.get("case_id"),str) or pin["case_id"] in seen_pins or len(grouped[pin["case_id"]])!=1:
                raise ValueError("missing pin")
            seen_pins.add(pin["case_id"])
            plan=grouped[pin["case_id"]][0]
            if plan.get("schema")!=SCHEMA or (plan.get("project_id"),plan.get("revision"))!=(run["project_id"],run["revision"]) or (
                type(pin.get("case_version")) is not int or type(plan.get("case_version")) is not int or
                pin["case_version"]!=plan["case_version"] or plan.get("rule_digest")!=pin.get("rule_digest") or
                not isinstance(plan.get("rule_digest"),str) or len(plan["rule_digest"])!=64 or
                any(c not in "0123456789abcdef" for c in plan["rule_digest"])):
                raise ValueError("scope mismatch")
            digest=hashlib.sha256(json.dumps({k:v for k,v in plan.items() if k!="plan_digest"},ensure_ascii=False,
                                 sort_keys=True,separators=(",",":"),allow_nan=False).encode()).hexdigest()
            if digest!=plan.get("plan_digest") or digest!=pin.get("execution_plan_digest") or plan.get("target_digest")!=td:
                raise ValueError("digest mismatch")
            created=datetime.fromisoformat(run["created_at"].replace("Z","+00:00"))
            expires=datetime.fromisoformat(plan["expires_at"].replace("Z","+00:00"))
            if created.tzinfo is None or expires.tzinfo is None or created>=expires:
                raise ValueError("plan was not valid at queue time")
        summary["registered_target_digest"]=td
        # A separately qualified owner runner may later attest target_build;
        # registration alone (and service self-report) never enables it here.
        if manifest.get("mode")=="static" and manifest.get("source_binding")=="verified" and all(p.get("lane")==STRICT for p in plans):
            summary.update(status="PINNED_STATIC_SNAPSHOT",runtime_source_scope="STATIC_ASSET_SNAPSHOT",
                           static_snapshot_binding_verified=True)
        else:
            summary.update(status="PINNED_TARGET_UNVERIFIED_BUILD",runtime_source_scope="REGISTERED_TARGET_ONLY")
    except (ValueError,TypeError,KeyError,AttributeError,RecursionError,OverflowError):
        summary["status"]="MISMATCH"
    return summary


def _contexts(run_id: str):
    run = v2_runs.get_run(run_id)
    if run.get("run_id", run.get("id")) != run_id:
        error(404, "RUN_NOT_FOUND", "找不到该次运行。")
    pid, revision = run["project_id"], run["revision"]
    manifest = v2_projects.get_revision(pid, revision)
    root = v2_projects.snapshot_root(pid, revision)
    index = build_source_index(root, manifest)
    binding=_historical_build_binding(run,manifest)
    run["_source_attribution_binding"]=binding
    if run.get("source_binding") not in {None,index.source_binding} or binding["status"]=="MISMATCH":
        index=replace(index,source_binding="mismatch")
    elif manifest.get("mode") in {"service","combined"}:
        # Even a pinned registered target does not attest its deployment.
        index=replace(index,source_binding="unverified") if index.source_binding!="unverified" else index
    service_prefix = (manifest.get("service") or {}).get("path_prefix", "/")
    graph = build_dependency_graph(index)
    cases = []
    case_unknowns = []
    known: set[str] = set()
    pins=defaultdict(list)
    for planned in run.get("planned_cases",[]):
        if isinstance(planned,dict) and isinstance(_case_id(planned),str):
            pins[_case_id(planned)].append(planned)
    # Retest suggestions stay attached to the approved immutable versions planned
    # in this run. Never substitute a later draft/new rule or a different project.
    for row in run.get("planned_cases", []) + run.get("cases", []):
        if not isinstance(row, dict):
            continue
        ident, version = _case_id(row), row.get("case_version")
        if not isinstance(ident, str) or not ident or ident in known:
            continue
        known.add(ident)
        if type(version) is not int or version < 1:
            case_unknowns.append("运行未固定用例版本，需明确选择并审批后复测：" + ident)
            continue
        try:
            case = v2_cases.get_case(ident, version)
            plans=pins[ident]
            if (case.get("project_id")==pid and case.get("case_version")==version and len(plans)==1 and
                    plans[0].get("case_version")==version and isinstance(plans[0].get("rule_digest"),str) and
                    plans[0].get("rule_digest")==case.get("rule_digest")):
                cases.append(case)
            else:
                case_unknowns.append("用例版本、规则摘要或运行项目未唯一绑定，未自动推荐：" + ident)
        except HTTPException:
            case_unknowns.append("运行固定用例版本已不可读取，需人工复核：" + ident)
    try:
        if any(_case_id(c) not in known for c in v2_cases.list_cases(pid)):
            case_unknowns.append("项目中还有本轮未固定版本的用例；如需全量回归，请人工选择并核验批准版本。")
    except HTTPException:
        case_unknowns.append("其他项目用例不可读取，需人工复核回归范围。")
    if binding["status"]=="MISMATCH":
        case_unknowns.append("固定运行的执行计划或目标摘要不一致；不输出基于这次运行的定位或精确回归关系。")
        cases=[]
    failure_keys, valid_evidence = _verified_failures(run, cases, service_prefix)
    parent = manifest.get("parent_revision")
    old_index = difference = None
    unknowns = list(case_unknowns)
    if parent:
        try:
            old = v2_projects.get_revision(pid, parent)
            old_index = build_source_index(v2_projects.snapshot_root(pid, parent), old)
            difference = v2_projects.diff_revisions(pid, parent, revision)
            unknowns.extend(old_index.limitations)
        except (HTTPException, OSError, ValueError):
            unknowns.append("父版本不可用，无法核实实际符号差异。")
    changes, change_unknowns = actual_changes(index, old_index, difference)
    unknowns.extend(change_unknowns)
    anchors=[]; observation_anchors=[]
    if failure_keys and index.source_binding!="mismatch":
        # Only the digest-rechecked trace view can provide repeat anchors.
        # Existing runs without that view retain static-only candidates.
        trace_context=_trace_links_for_context(run,index,cases)
        anchors=trace_context.get("repeat_anchors",[])
        if binding["status"] in {"PINNED_STATIC_SNAPSHOT","PINNED_TARGET_UNVERIFIED_BUILD"}:
            observation_anchors=trace_context.get("observation_anchors",[])
    candidates = rank_candidates(index, run, cases, changes, valid_evidence, repeat_anchors=anchors,
                                 observation_anchors=observation_anchors,
                                 verified_observations=failure_keys, service_prefix=service_prefix, graph=graph)
    if index.source_binding == "mismatch":
        candidates = []
    limitations = list(index.limitations) + list(graph.unknowns)
    by_case = {_case_id(case): case for case in cases}
    for obs in run.get("observations", []):
        if not isinstance(obs, dict) or (obs.get("case_id"), obs.get("assertion_id")) not in failure_keys:
            continue
        if any(len(graph.matching(target)) > 1 for target in
               observation_targets(obs, by_case.get(obs["case_id"]), service_prefix)):
            limitations.append("失败接口匹配多个静态路由；保留有界候选，不推断分发顺序或唯一根因。")
            break
    if index.source_binding != "verified":
        limitations.append("源码与运行版本未核实一致；仅提供静态候选，不做确定归因。")
    if binding["status"]=="LEGACY_UNAVAILABLE":
        limitations.append("历史执行计划未采集；保留旧静态候选，不新增运行锚点。")
    elif binding["status"]=="MISMATCH":
        limitations.append("执行计划或目标摘要不一致，禁止新归因。")
    if not valid_evidence:
        limitations.append("没有完整可核验的失败断言证据，无法排序源码候选。")
    limitations.append("静态分析仅建议排查位置，不能证明某一行就是缺陷根因。")
    return run, index, cases, changes, candidates, unknowns, limitations, bool(parent), service_prefix, graph


def analyze_run(run_id: str) -> dict:
    run, index, cases, _changes, candidates, unknowns, limitations, _parent, prefix, graph = _contexts(run_id)
    normalized=[]
    for row in candidates:
        ref=index.symbols[row["ref_id"]]
        retest=build_impact(index,run,cases,[ref],unknowns,kind="predicted_candidate",candidates=[row],
                            service_prefix=prefix,graph=graph)
        exact={r["case_id"]:r["case_version"] for r in retest["regression_recommendations"]
               if r.get("precise_association") is True}
        expanded={r["case_id"]:r["case_version"] for r in retest["regression_recommendations"]
                  if r.get("precise_association") is not True}
        normalized.append({
            "schema":"ImpactCandidate/v1","project_id":index.project_id,"revision":index.revision,"run_id":run_id,
            "source_digest":index.source_file_hashes.get(ref.path),"symbol_id":ref.ref_id,"path":ref.path,
            "span":{"start_line":ref.start_line,"end_line":ref.end_line},"snippet_hash":ref.snippet_hash,
            "basis":"client_observed_repetition_static_candidate" if row.get("repeat_anchor_id") else
                    "client_observed_scope_static_candidate" if row.get("observation_anchor_id") else row["basis"],
            "edge_ids":row.get("edge_ids",[]),"confidence":row.get("confidence","static_candidate"),
            "unknown_reason":row.get("unknown_reason"),"retest_case_versions":exact,
            "expanded_or_ambiguous_case_versions":expanded,"evidence_ids":row["evidence_ids"],
            "repeat_anchor_id":row.get("repeat_anchor_id"),"observation_anchor_id":row.get("observation_anchor_id"),
            "observation_anchor_kind":row.get("observation_anchor_kind"),"anchor_evidence_ids":row.get("anchor_evidence_ids",[]),
            "anchor_event_ids":row.get("anchor_event_ids",[]),"anchor_binding_ids":row.get("anchor_binding_ids",[]),
            "anchor_trace_link_ids":row.get("anchor_trace_link_ids",[]),
            "candidate_only":True,"actual_write_confirmed":False,"source_binding":index.source_binding,
            "source_attribution_binding":run["_source_attribution_binding"],
            "auto_apply":False})
    return {"run_id": run_id, "project_id": index.project_id, "revision": index.revision,
            "source_binding": index.source_binding, "source_attribution_binding":run["_source_attribution_binding"],
            "source_refs": candidates, "candidates": candidates,
            "impact_candidates":normalized,
            "limitations": list(dict.fromkeys(limitations)), "candidate_only": True,
            "indexed_symbols": len(index.symbols), "coverage_complete": index.coverage_complete,
            "static_route_candidates": len(graph.routes), "static_http_links": len(graph.http_edges)}


def _impact(run, index, cases, changes, candidates, unknowns, parent, prefix, graph):
    seeds = changes if parent else [index.symbols[c["ref_id"]] for c in candidates if c["ref_id"] in index.symbols][:3]
    result=build_impact(index,run,cases,seeds,unknowns,
                        kind="actual_revision_diff" if parent else "predicted_candidate",candidates=candidates,
                        service_prefix=prefix,graph=graph)
    result["source_attribution_binding"]=run.get("_source_attribution_binding")
    return result


def get_impact(run_id: str) -> dict:
    run, index, cases, changes, candidates, unknowns, _, parent, prefix, graph = _contexts(run_id)
    return _impact(run, index, cases, changes, candidates, unknowns, parent, prefix, graph)




def _trace_links_for_context(run, index, cases):
    """Re-read exact trace bytes and bound observation evidence before linking.

    Existing source and regression APIs never depend on this new trace feature.
    Older runs and missing/tampered trace files yield limitations, not invented
    events or failing source reports.
    """
    run_id=run["run_id"]
    missing=[p.get("case_id") for p in run.get("planned_cases",[]) if isinstance(p,dict) and p.get("case_id")]
    empty={"run_id":run_id,"project_id":run["project_id"],"revision":run["revision"],
           "events":[],"evidence_ids":[],"missing_case_ids":missing,"truncated":False}
    try:
        trace=v2_runs.get_trace(run_id)
    except (HTTPException,AttributeError,OSError,ValueError):
        trace=empty
    evidence_rows=defaultdict(list)
    for row in run.get("evidence",[]):
        if isinstance(row,dict) and isinstance(row.get("evidence_id"),str):
            evidence_rows[row["evidence_id"]].append(row)
    def verified_bytes(eid):
        matches=evidence_rows.get(eid,[])
        if len(matches)!=1:return None,None
        item=matches[0]
        try:
            return item,_checked_evidence(run_id,eid,item)
        except (HTTPException,OSError,ValueError,TypeError):
            return None,None
    kept=[];trace_ids=set();good_cases=set();backend_cases=set();valid=set()
    from .runtime_trace import validate_document
    by_evidence=defaultdict(list)
    for event in trace.get("events",[]):
        if isinstance(event,dict) and isinstance(event.get("evidence_id"),str):
            by_evidence[event["evidence_id"]].append(event)
    for eid in trace.get("evidence_ids",[]):
        if not isinstance(eid,str):continue
        item,raw=verified_bytes(eid)
        if item is None or item.get("kind")!="runtime_trace":continue
        try:
            note=json.loads(raw)
            if not validate_document(note,run,item):continue
            exact=[{**e,"evidence_id":eid,"case_version":note["case_version"]} for e in note["events"]]
            if exact!=by_evidence.get(eid,[]):continue
        except (ValueError,TypeError,KeyError,UnicodeError,RecursionError):
            continue
        kept.extend(exact);trace_ids.add(eid);valid.add(eid);good_cases.add(note["case_id"])
        if note.get("backend_trace_enabled") is True:backend_cases.add(note["case_id"])
    kept.sort(key=lambda e:e["seq"])
    wanted={(e["case_id"],e.get("assertion_id")) for e in kept if e.get("assertion_id")}
    # For observed DOM/assertions, verify the original note and all evidence
    # linked by that observation. The runtime trace alone is not a verdict.
    for obs in run.get("observations",[]):
        if (obs.get("case_id"),obs.get("assertion_id")) not in wanted or obs.get("status") not in {"PASS","FAIL","OBSERVED"}:
            continue
        ids=obs.get("evidence_ids",[])
        if not isinstance(ids,list) or not ids or not all(isinstance(e,str) for e in ids) or len(ids)!=len(set(ids)):continue
        matched=set();notes=0
        for eid in ids:
            item,raw=verified_bytes(eid)
            if item is None or item.get("case_id")!=obs.get("case_id") or item.get("assertion_id")!=obs.get("assertion_id"):continue
            if item.get("kind")=="screenshot":
                matched.add(eid);continue
            if item.get("kind") not in {"observation","api_observation"}:continue
            try:
                note=json.loads(raw)
                if not isinstance(note,dict) or any(not _same_json(note.get(k),obs.get(k)) for k in (
                    "run_id","revision","case_id","case_version","assertion_id","kind","expected",
                    "actual","status","step_id","target","trace_refs")):
                    continue
                sealed=note.get("evidence_ids")
                if not isinstance(sealed,list) or not all(isinstance(e,str) for e in sealed) or len(sealed)!=len(set(sealed)) or set(sealed)!=set(ids)-{eid}:
                    continue
            except (ValueError,TypeError,UnicodeError,AttributeError,RecursionError):
                continue
            notes+=1;matched.add(eid)
        if matched==set(ids) and notes==1:valid.update(matched)
    safe={**trace,"events":kept,"evidence_ids":sorted(trace_ids),
          "missing_case_ids":sorted(set(missing)-good_cases),
          "backend_trace_enabled_case_ids":sorted(backend_cases)}
    # Re-read the immutable registered service authorization as an independent
    # guard for this optional view; a self-reported label can never authorize it.
    backend_authorized=False
    service_prefix="/"
    try:
        frozen=v2_projects.get_revision(run["project_id"],run["revision"])
        service=frozen.get("service") or {}
        service_prefix=service.get("path_prefix","/")
        backend_authorized=(frozen.get("mode")==run.get("mode") and run.get("mode") in {"service","combined"}
            and run.get("backend_trace_service_authorized") is True and service.get("authorized") is True
            and service.get("backend_trace_authorized") is True)
    except (HTTPException,OSError,ValueError,TypeError):
        pass
    return build_trace_links(index,run,cases,safe,verified_evidence_ids=valid,backend_trace_authorized=backend_authorized,
                             service_prefix=service_prefix)


def get_trace_links(run_id: str) -> dict:
    run,index,cases,*_rest=_contexts(run_id)
    result=_trace_links_for_context(run,index,cases)
    result["source_attribution_binding"]=run.get("_source_attribution_binding")
    if run.get("_source_attribution_binding",{}).get("status")=="LEGACY_UNAVAILABLE":
        result["observation_anchors"]=[]
    return result


@router.get("/runs/{run_id}/trace-links")
def trace_links_endpoint(run_id: str):
    return get_trace_links(run_id)


def get_source_detail(run_id: str, ref_id: str) -> dict:
    run, index, cases, changes, candidates, unknowns, _, parent, prefix, graph = _contexts(run_id)
    impact = _impact(run, index, cases, changes, candidates, unknowns, parent, prefix, graph)
    allowed = {row["ref_id"]: row for row in impact["changed_refs"] + impact["related_refs"] + candidates}
    if ref_id not in allowed and ref_id in index.symbols:
        # A new runtime-anchored static candidate can be inspected, but only
        # while its exact run trace and snapshot evidence still validate.
        trace=_trace_links_for_context(run,index,cases)
        matching=[link for link in trace["links"] if link["source_ref_id"]==ref_id]
        if matching:
            allowed[ref_id]=source_ref(index,index.symbols[ref_id],
                reason="存在已核验运行事件对应的静态源码候选；不证明执行覆盖或缺陷根因。",
                evidence_ids=sorted({e for l in matching for e in l["evidence_ids"]}),
                case_ids=sorted({l["case_id"] for l in matching}),basis="static",kind="trace_candidate")
            allowed[ref_id]["trace_link_ids"]=[l["link_id"] for l in matching]
            allowed[ref_id]["trace_event_ids"]=[l["event_id"] for l in matching]
    if ref_id not in allowed or ref_id not in index.symbols:
        error(404, "SOURCE_REF_NOT_FOUND", "源码引用不属于本次运行的候选、影响或已核验追踪关联范围。")
    ref = index.symbols[ref_id]
    snippet = index.snippet(ref)
    if digest(snippet) != ref.snippet_hash or ref.snippet_hash != allowed[ref_id]["snippet_hash"]:
        error(409, "SOURCE_DIGEST_MISMATCH", "源码引用与固定快照摘要不一致。")
    return {**allowed[ref_id], "snippet": snippet,
            "lines": [{"line": ref.start_line+i, "text": line} for i, line in enumerate(snippet.split("\n"))]}


@router.get("/runs/{run_id}/source")
def source_endpoint(run_id: str):
    return analyze_run(run_id)


@router.get("/runs/{run_id}/source/{ref_id}")
def source_detail_endpoint(run_id: str, ref_id: str):
    return get_source_detail(run_id, ref_id)


@router.get("/runs/{run_id}/impact")
def impact_endpoint(run_id: str):
    return get_impact(run_id)


@router.get("/projects/{project_id}/revisions/{revision}/source-graph")
def source_graph_endpoint(project_id: str, revision: str):
    """Static catalogue is available even when execution is not authorized."""
    manifest = v2_projects.get_revision(project_id, revision)
    index = build_source_index(v2_projects.snapshot_root(project_id, revision), manifest)
    payload = graph_payload(index, build_dependency_graph(index))
    parent = manifest.get("parent_revision")
    payload["revision_diff"] = None
    if parent:
        try:
            previous = v2_projects.get_revision(project_id, parent)
            prior = build_source_index(v2_projects.snapshot_root(project_id, parent), previous)
            diff = v2_projects.diff_revisions(project_id, parent, revision)
            refs, unknowns = actual_changes(index, prior, diff)
            old_hashes=defaultdict(list);new_hashes=defaultdict(list)
            for name in diff["deleted"]:
                if name in prior.source_file_hashes:
                    old_hashes[prior.source_file_hashes[name]].append(name)
            for name in diff["added"]:
                if name in index.source_file_hashes:
                    new_hashes[index.source_file_hashes[name]].append(name)
            renames=[{"before_path":old_hashes[h][0],"after_path":new_hashes[h][0],"source_digest":h,
                      "basis":"unique_identical_snapshot_bytes_candidate","git_commit_verified":False}
                     for h in sorted(old_hashes.keys()&new_hashes.keys())
                     if len(old_hashes[h])==len(new_hashes[h])==1]
            payload["revision_diff"] = {
                "rename_candidates":renames[:120],
                "from_revision": parent, "to_revision": revision, "basis": "pinned_snapshot_sha256_comparison",
                "added": diff["added"][:200], "changed": diff["changed"][:200], "deleted": diff["deleted"][:200],
                "truncated": any(len(diff[k]) > 200 for k in ("added", "changed", "deleted")) or len(refs) > 120 or len(renames)>120,
                "changed_refs": [source_ref(index, ref, reason="固定父子快照比较，不依赖用户提供的 diff 文本。",
                                             kind="change") for ref in refs[:120]],
                "unknowns": list(dict.fromkeys([*prior.limitations, *index.limitations, *unknowns]))[:50],
                "git_commit_verified": False,
            }
        except (HTTPException, OSError, ValueError):
            payload["unknowns"].append("父版本不可用，未推断源码变更。")
            payload["status"] = "PARTIAL" if payload["nodes"] else "UNKNOWN"
    return payload
