"""Read-only cross-references between verified runtime events and source candidates.

Runtime events are client-side observations, not target instrumentation. Even a
successful HTTP response cannot establish which server-side function executed.
No source is imported, evaluated, or sent anywhere; only AST and immutable
snapshot symbols are examined.
"""
from __future__ import annotations

from collections import Counter, defaultdict
import re
from typing import Any

from .source_index import SourceIndex, stable_id, digest
from .source_routes import _METHODS, _path, _pattern, _matches, route_catalogue
from .impact import case_targets
from .source_graph import route_target

_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z", re.ASCII)
_HASH = re.compile(r"[a-f0-9]{64}\Z", re.ASCII)
_HTTP = frozenset({"request_start","upstream_start","upstream_response","request_response","request_finished",
                   "request_failed","request_blocked","redirect_blocked","upstream_error",
                   "api_request","api_response","api_finished","api_failed"})
_START = {"request_start","api_request"}
_RESPONSE = {"request_response","upstream_response","api_response"}
_DOM = {"dom_read","assertion"}
_MAX_LINKS = 450
_MAX_RELATIONS = 250
_MAX_BACKEND_RELATIONS = 300
_BACKEND_EVENTS = frozenset({"backend_trace_received","backend_trace_missing","backend_trace_invalid","backend_span"})
_MAX_EVENT_CANDIDATES = 12


def _id(v):
    return isinstance(v,str) and _ID.fullmatch(v) is not None


def _target_id(value):
    if isinstance(value,dict) and set(value)=={"test_id"} and isinstance(value["test_id"],str):
        return value["test_id"] if 0<len(value["test_id"])<=180 else None
    return None


def _bound_cases(run,cases):
    planned=defaultdict(list)
    for c in run.get("planned_cases",[]):
        if isinstance(c,dict) and _id(c.get("case_id")):planned[c["case_id"]].append(c)
    result={}
    for case in cases:
        cid=case.get("case_id")
        if not _id(cid) or len(planned[cid])!=1:continue
        pin=planned[cid][0]
        if case.get("project_id")!=run.get("project_id") or type(case.get("case_version")) is not int or \
                case["case_version"]!=pin.get("case_version") or case.get("rule_digest")!=pin.get("rule_digest"):
            continue
        result[cid]=case
    return result


def _obs_map(run):
    rows=defaultdict(list)
    for row in run.get("observations",[]):
        if isinstance(row,dict):rows[(row.get("case_id"),row.get("assertion_id"))].append(row)
    return rows


def _event_observation(event, observations, verified):
    aid=event.get("assertion_id")
    if not _id(aid) or event.get("observation_ids")!=[aid]:return None
    rows=observations.get((event.get("case_id"),aid),[])
    if len(rows)!=1:return None
    row=rows[0]
    if row.get("case_version")!=event.get("case_version") or row.get("step_id")!=event.get("step_id") or \
            row.get("status") not in {"PASS","FAIL","OBSERVED"}:
        return None
    ids=row.get("evidence_ids",[])
    event_ids=event.get("observation_evidence_ids",[])
    if not isinstance(ids,list) or not ids or not isinstance(event_ids,list) or set(event_ids)!=set(ids) or not set(ids)<=verified:
        return None
    if event.get("kind") in {"assertion","step_end"} and event.get("status")!=row.get("status"):return None
    return row


def _approved_target(case,row):
    aid=row.get("assertion_id")
    if isinstance(aid,str) and aid.startswith("step:"):
        defs=[x for x in case.get("steps",[]) if x.get("step_id")==aid[5:]]
    else:
        defs=[x for x in case.get("assertions",[]) if x.get("assertion_id")==aid]
    if len(defs)!=1:return None
    target=defs[0].get("target")
    return target if target==row.get("target") else None


def _valid_events(run,cases,trace,verified):
    case_map=_bound_cases(run,cases)
    obs_map=_obs_map(run)
    result=[];unknowns=[];seen_ids=set();seen_seq=set()
    raw=trace.get("events",[])
    if not isinstance(raw,list) or len(raw)>4000:
        return [],["运行轨迹超出核验预算。"],case_map,obs_map
    for e in raw:
        if not isinstance(e,dict) or not _id(e.get("event_id")) or type(e.get("seq")) is not int or not 1<=e["seq"]<=4000:
            unknowns.append("存在无效追踪事件；已省略。");continue
        if e["event_id"] in seen_ids or e["seq"] in seen_seq:
            return [],["运行轨迹事件 ID 或序号重复，无法核实顺序。"],case_map,obs_map
        seen_ids.add(e["event_id"]);seen_seq.add(e["seq"])
        case=case_map.get(e.get("case_id"))
        if not case or e.get("case_version")!=case["case_version"] or e.get("evidence_id") not in verified:
            unknowns.append("存在无法绑定固定用例版本或完整追踪证据的事件；已省略。");continue
        steps={s.get("step_id") for s in case.get("steps",[]) if isinstance(s,dict)}
        if any(e.get(k) is not None and e.get(k) not in steps for k in ("step_id","active_step_id")):
            unknowns.append("追踪步骤与固定用例不一致；已省略。");continue
        result.append(e)
    result.sort(key=lambda e:e["seq"])
    if any(type(e.get("elapsed_ms")) not in {int,float} for e in result) or any(
        a["elapsed_ms"]>b["elapsed_ms"] for a,b in zip(result,result[1:])):
        return [],["运行轨迹单调时间不一致，无法核实顺序。"],case_map,obs_map
    # DOM reads happen before screenshots/observation notes are persisted. A
    # later assertion/step_end seals the exact observed value's evidence IDs.
    corroborators=defaultdict(list)
    for e in result:
        if e.get("kind") in {"assertion","step_end"} and _event_observation(e,obs_map,verified) is not None:
            corroborators[(e["case_id"],e.get("assertion_id"))].append(e)
    accepted=[]
    for e in result:
        if e.get("kind")=="dom_read":
            later=[x for x in corroborators[(e["case_id"],e.get("assertion_id"))] if x["seq"]>e["seq"] and
                   x.get("step_id")==e.get("step_id") and x.get("case_version")==e.get("case_version")]
            if len(later)!=1:
                unknowns.append("DOM 读取没有唯一后续已封存的观察证据；未作源码关联。");continue
            e={**e,"observation_evidence_ids":later[0]["observation_evidence_ids"],"observation_event_id":later[0]["event_id"]}
        if e.get("kind") in _DOM:
            row=_event_observation(e,obs_map,verified)
            if row is None:
                unknowns.append("DOM/断言事件缺少与固定观察一致的完整证据；未作源码关联。");continue
            target=_approved_target(case_map[e["case_id"]],row)
            if target is not None:
                typ="test_id" if "test_id" in target else "role_name"
                if e.get("target_type")!=typ:
                    unknowns.append("实际 DOM 目标类型与固定用例不符。");continue
                e={**e,"_approved_target":target}
        accepted.append(e)
    return accepted,list(dict.fromkeys(unknowns)),case_map,obs_map


def _event_evidence(e, verified):
    return sorted({e["evidence_id"],*(v for v in e.get("observation_evidence_ids",[]) if v in verified)})


def _request_groups(events):
    groups=defaultdict(list)
    for e in events:
        if e.get("kind") in _HTTP and _id(e.get("request_id")):
            groups[(e["case_id"],e["request_id"])].append(e)
    return groups


def _responses(events, verified, obs_map):
    """Actual temporal relations from one exact case/request identity.

    A later response is not proof that a page accepted it. We never compare
    unapproved response bodies or infer application state from timing alone.
    """
    grouped=_request_groups(events)
    pairs=[];unknowns=[];valid_ids=set()
    for (case,rid),rows in grouped.items():
        starts=[e for e in rows if e.get("kind") in _START]
        if len(starts)!=1:
            unknowns.append("存在缺少唯一发起事件的请求，不能核实对应响应。");continue
        start=starts[0]
        if any(e.get("seq",0)<start["seq"] or e.get("method")!=start.get("method") or
               e.get("path")!=start.get("path") or e.get("step_id")!=start.get("step_id") or
               e.get("source")!=start.get("source") for e in rows):
            unknowns.append("请求 ID 对应的方法、路径或步骤不一致，未合并请求时序。");continue
        valid_ids.update(e["event_id"] for e in rows)
        responses=[e for e in rows if e.get("kind") in _RESPONSE and type(e.get("status")) is int
                   and 100<=e["status"]<=599 and e["seq"]>start["seq"]]
        # Browser-delivered response, direct API response, or (if the former
        # unavailable) actual upstream response. Keep layers explicit.
        response=next((e for e in responses if e["kind"]=="request_response"),None)
        if response is None:response=next((e for e in responses if e["kind"]=="api_response"),None)
        if response is None:response=next((e for e in responses if e["kind"]=="upstream_response"),None)
        blocked=any(e.get("kind") in {"request_blocked","redirect_blocked"} for e in rows)
        if blocked:
            unknowns.append("存在被阻止的请求/重定向；不能据此认定目标端点执行。")
        if response is None:continue
        if len([e for e in responses if e["kind"]==response["kind"]])!=1:
            unknowns.append("同一请求存在多个同层响应，未猜测最终响应。");continue
        origin_step=start.get("step_id");active=response.get("active_step_id")
        cross_step=origin_step is not None and active is not None and origin_step!=active
        follow=[];follow_evidence=set()
        for e in events:
            if e.get("case_id")!=case or e["seq"]<=response["seq"] or e.get("kind")!="assertion":continue
            if active is not None and e.get("step_id")!=active:continue
            row=_event_observation(e,obs_map,verified)
            if row and row["status"]=="FAIL":
                follow.append(e["event_id"]);follow_evidence.update(_event_evidence(e,verified))
            if len(follow)>=3:break
        pair={"relation_id":stable_id("trace_rel",case,rid,start["event_id"],response["event_id"]),
              "kind":"response_after_step_change" if cross_step else "request_response_sequence",
              "basis":"verified_trace_request_identity_and_order",
              "case_id":case,"case_version":start["case_version"],"request_id":rid,
              "request_event_id":start["event_id"],"response_event_id":response["event_id"],
              "request_seq":start["seq"],"response_seq":response["seq"],
              "origin_step_id":origin_step,"response_active_step_id":active,"cross_step_response":cross_step,
              "response_kind":response["kind"],"status":response["status"],"method":start.get("method"),
              "following_failed_assertion_event_ids":follow,"blocked_or_redirected":blocked,
              "evidence_ids":sorted(set(_event_evidence(start,verified)+_event_evidence(response,verified))|follow_evidence),
              "candidate_only":True,"coverage_confirmed":False,"backend_execution":"unknown",
              "limitations":["仅核实请求与响应身份和时间顺序；未证明页面接受该响应、后台函数执行或缺陷因果。"]}
        if cross_step:pair["limitations"].append("响应到达时执行器已在不同的批准步骤；可能需要检查陈旧响应保护。")
        if follow:
            pair["limitations"].append("响应后同一步骤有实测失败断言，仅时间相邻而非因果证明。" if active is not None else
                                       "响应后同一用例出现实测失败断言，但响应时活动步骤未知；不证明因果。")
        pairs.append((start,response,pair))
        if len(pairs)>=_MAX_RELATIONS:
            unknowns.append("请求时序关系达到预算。");break
    relations=[p for _,_,p in pairs]
    # A same-case, exact same route/method pair can show out-of-order response
    # arrival. Do not equate this to stale data actually rendering.
    buckets=defaultdict(list)
    for start,end,pair in pairs:
        path=_path(start.get("path"))
        if path and not pair["blocked_or_redirected"] and start.get("source")=="browser":
            buckets[(start["case_id"],start.get("method"),path,end["kind"])].append((start,end,pair))
    for values in buckets.values():
        values.sort(key=lambda t:t[0]["seq"])
        for i,(older,old_end,old_pair) in enumerate(values):
            for newer,new_end,new_pair in values[i+1:]:
                if not older["seq"]<newer["seq"]<new_end["seq"]<old_end["seq"]:continue
                relations.append({"relation_id":stable_id("trace_rel",older["case_id"],older["event_id"],newer["event_id"],"out_of_order"),
                    "kind":"out_of_order_response","basis":"verified_same_route_request_response_sequence",
                    "case_id":older["case_id"],"case_version":older["case_version"],
                    "request_id":older["request_id"],"later_request_id":newer["request_id"],
                    "request_event_id":older["event_id"],"response_event_id":old_end["event_id"],
                    "later_request_event_id":newer["event_id"],"later_response_event_id":new_end["event_id"],
                    "request_seq":older["seq"],"response_seq":old_end["seq"],
                    "later_request_seq":newer["seq"],"later_response_seq":new_end["seq"],
                    "origin_step_id":older.get("step_id"),"response_active_step_id":old_end.get("active_step_id"),
                    "response_kind":old_end["kind"],"status":old_end["status"],"method":older.get("method"),
                    "following_failed_assertion_event_ids":old_pair["following_failed_assertion_event_ids"],
                    "evidence_ids":sorted(set(old_pair["evidence_ids"]+new_pair["evidence_ids"])),
                    "candidate_only":True,"coverage_confirmed":False,"backend_execution":"unknown",
                    "limitations":["同一用例、同一方法/路径、同层响应：后发请求的响应先于先发请求到达。",
                                   "这是真实顺序，不代表旧响应已覆盖页面状态；仍需独立 DOM 断言及回归。"]})
                if len(relations)>=_MAX_RELATIONS:
                    unknowns.append("乱序关系达到预算，其他可能时序未列出。")
                    return relations[:_MAX_RELATIONS],unknowns,valid_ids
    return relations,unknowns,valid_ids




def _backend_relations(events,run,case_map,trace,verified,request_valid,backend_authorized):
    """Link a service-reported envelope to its actual completed upstream HTTP response.

    Offset and duration remain service-clock values, never merged into the
    executor's monotonic timeline. No textual span label is a source symbol,
    proof of SQL/backend execution, or proof of independent code coverage.
    """
    eligible_service=bool(backend_authorized and run.get("mode") in {"service","combined"} and run.get("backend_trace_service_authorized") is True)
    summary={"authorized":eligible_service,"enabled_case_ids":[],"received_request_count":0,
             "reported_span_count":0,"linked_span_count":0,"missing_request_count":0,
             "invalid_request_count":0,"truncated":False,"basis":"service_reported_only","receipt_basis":"client_observed",
             "coverage_confirmed":False,"backend_execution":"unknown"}
    unknowns=[];relations=[]
    backend_events=[e for e in events if e.get("kind") in _BACKEND_EVENTS]
    if not eligible_service:
        if backend_events:unknowns.append("运行未核实后端追踪的双重授权，未关联服务自报span。")
        return relations,unknowns,summary
    plans={p.get("case_id"):p for p in run.get("planned_cases",[]) if isinstance(p,dict)}
    trace_enabled=trace.get("backend_trace_enabled_case_ids",[])
    if not isinstance(trace_enabled,list):trace_enabled=[]
    approved={}
    for cid,case in case_map.items():
        policy=case.get("trace_policy")
        plan=plans.get(cid,{})
        if (cid in trace_enabled and isinstance(policy,dict) and policy.get("synthetic") is True
            and policy.get("backend_trace") is True and plan.get("backend_trace_requested") is True
            and plan.get("backend_trace_names",[])==policy.get("backend_trace_names",[])):
            approved[cid]=policy.get("backend_trace_names",[])
    summary["enabled_case_ids"]=sorted(approved)
    if not backend_events:
        if approved:unknowns.append("已批准后端追踪，但没有可核验的服务自报span事件。")
        return relations,unknowns,summary
    try:
        from .backend_trace_ingest import validate_spans, EnvelopeError, INVALID_REASONS, MISSING_REASONS
        from .backend_trace_sdk import REQUEST_ID_RE, SPAN_ID_RE, MAX_SPANS
    except ImportError:
        unknowns.append("后端追踪协议校验器不可用，未关联服务自报span。")
        return relations,unknowns,summary
    groups=defaultdict(list)
    for e in backend_events:
        rid=e.get("request_id")
        if e["case_id"] not in approved or not isinstance(rid,str) or not REQUEST_ID_RE.fullmatch(rid):
            unknowns.append("存在无法绑定已批准固定用例及合法请求ID的后端追踪事件，未关联。")
            continue
        groups[(e["case_id"],rid)].append(e)
    requests=_request_groups(events)
    duplicates=Counter(e.get("span_id") for e in backend_events if e.get("kind")=="backend_span" and isinstance(e.get("span_id"),str))
    for key,rows in groups.items():
        cid,rid=key
        request_rows=requests.get(key,[])
        starts=[x for x in request_rows if x["kind"] in _START and x["event_id"] in request_valid]
        if len(starts)!=1 or starts[0].get("path")=="[outside-scope]":
            unknowns.append("服务自报追踪没有唯一可核验的实发请求，未关联span。");continue
        start=starts[0]
        if any(any(e.get(k)!=start.get(k) for k in ("case_id","case_version","request_id","method","path","step_id","source","evidence_id"))
               or e["seq"]<=start["seq"] for e in rows):
            unknowns.append("服务自报追踪与实际请求身份、步骤或证据不一致，未关联span。");continue
        received=[e for e in rows if e["kind"]=="backend_trace_received"]
        invalid=[e for e in rows if e["kind"]=="backend_trace_invalid"]
        missing=[e for e in rows if e["kind"]=="backend_trace_missing"]
        spans=[e for e in rows if e["kind"]=="backend_span"]
        if invalid or missing:
            if received or spans or len(invalid)+len(missing)!=1:
                unknowns.append("服务自报追踪状态互相矛盾，未采用任何span。");continue
            marker=invalid[0] if invalid else missing[0]
            if marker.get("basis")!="client_observed" or marker.get("status")!=("INVALID" if invalid else "MISSING") or \
                    marker.get("reason") not in (INVALID_REASONS if invalid else MISSING_REASONS):
                unknowns.append("后端追踪缺失/无效标记的客户端证据格式不一致。");continue
            if invalid:summary["invalid_request_count"]+=1
            if missing:summary["missing_request_count"]+=1
            continue
        upstream=[e for e in request_rows if e.get("kind")=="upstream_response" and e["event_id"] in request_valid
                  and type(e.get("status")) is int and 100<=e["status"]<=599 and not 300<=e["status"]<400
                  and e["seq"]>start["seq"]]
        if len(received)!=1 or len(upstream)!=1 or any(e.get("kind") in {"request_blocked","redirect_blocked","upstream_error"} for e in request_rows):
            unknowns.append("服务自报span缺少唯一完整的授权上游响应或存在拦截/重定向，未关联。");continue
        marker=received[0];response=upstream[0]
        if (marker["seq"]<=response["seq"] or marker.get("basis")!="service_reported" or marker.get("status")!="RECEIVED"
            or marker.get("protocol_version")!=1 or type(marker.get("service_truncated")) is not bool
            or type(marker.get("span_count")) is not int or not 0<=marker["span_count"]<=MAX_SPANS
            or marker["span_count"]!=len(spans)):
            unknowns.append("服务自报span头元数据或响应顺序不一致，未采用任何span。");continue
        spans.sort(key=lambda e:e["seq"])
        if any(e.get("basis")!="service_reported" or e["seq"]!=marker["seq"]+i+1
               or e.get("active_step_id")!=marker.get("active_step_id") or not isinstance(e.get("span_id"),str)
               or not SPAN_ID_RE.fullmatch(e["span_id"]) or duplicates[e["span_id"]]!=1
               for i,e in enumerate(spans)):
            unknowns.append("服务自报span批次顺序或身份不一致，未采用该批次。");continue
        forest=[{"span_id":e.get("span_id"),"parent_id":e.get("parent_id"),"name":e.get("name"),
                 "kind":e.get("span_kind"),"start_offset_ms":e.get("start_offset_ms"),
                 "end_offset_ms":e.get("end_offset_ms"),"status":e.get("status")} for e in spans]
        try:
            validated=validate_spans(forest,approved[cid])
            if any(type(e.get("duration_ms")) not in {int,float} or
                   abs(e["duration_ms"]-(s["end_offset_ms"]-s["start_offset_ms"]))>.0011
                   for e,s in zip(spans,validated)):
                raise ValueError
        except (EnvelopeError,TypeError,ValueError,KeyError,OverflowError):
            unknowns.append("服务自报span标签、父子层级或服务时钟偏移不符合冻结协议，未采用该批次。");continue
        summary["received_request_count"]+=1
        summary["reported_span_count"]+=len(validated)
        summary["truncated"]|=marker["service_truncated"]
        if not validated:unknowns.append("服务返回合法空span集合，不代表后端无活动。")
        for e,s in zip(spans,validated):
            if len(relations)>=_MAX_BACKEND_RELATIONS:
                summary["truncated"]=True
                continue
            relations.append({"relation_id":stable_id("trace_rel",run["run_id"],cid,rid,e["event_id"],"service_reported_span"),
                              "kind":"service_reported_span","basis":"service_reported",
                              "event_id":e["event_id"],"envelope_event_id":marker["event_id"],
                              "case_id":cid,"case_version":e["case_version"],"request_id":rid,
                              "request_event_id":start["event_id"],"response_event_id":response["event_id"],
                              "request_seq":start["seq"],"response_seq":response["seq"],"span_event_seq":e["seq"],
                              "origin_step_id":start.get("step_id"),"step_id":e.get("step_id"),
                              "response_active_step_id":response.get("active_step_id"),
                              "response_kind":"upstream_response","response_status":response["status"],
                              "span_id":s["span_id"],"parent_id":s["parent_id"],"name":s["name"],"span_kind":s["kind"],
                              "start_offset_ms":s["start_offset_ms"],"end_offset_ms":s["end_offset_ms"],
                              "duration_ms":s["end_offset_ms"]-s["start_offset_ms"],"status":s["status"],
                              "service_truncated":marker["service_truncated"],"evidence_ids":sorted(
                                  set(_event_evidence(start,verified)+_event_evidence(response,verified)+_event_evidence(marker,verified)+_event_evidence(e,verified))),
                              "candidate_only":True,"coverage_confirmed":False,"backend_execution":"service_reported_not_independently_verified",
                              "source_ref_id":None,
                              "limitations":["实际授权 HTTP 响应携带该服务自报span；标签、父子关系和偏移均来自服务自报，不是独立执行证明。",
                                             "服务时钟偏移不是客户端单调时间，不能直接据此推断前后端因果、数据库操作或源码覆盖。",
                                             "没有已核实的公共span到源码映射；未猜测文件、函数或行号。"]})
    summary["linked_span_count"]=len(relations)
    if summary["invalid_request_count"]:unknowns.append("存在无效服务自报追踪头；其中的span均未被采用。")
    if summary["missing_request_count"]:unknowns.append("存在缺少合法服务自报追踪头的授权请求；后台活动未知。")
    if summary["truncated"]:unknowns.append("服务自报span或展示关系被截断；不能据此认定未列出的后台活动不存在。")
    return relations,list(dict.fromkeys(unknowns)),summary


_REPEAT_ASSERTIONS = frozenset({"repeated_submission","row_count","api_field","api_status"})
_MUTATION_VERBS = frozenset({"POST","PUT","PATCH","DELETE"})


def _repeat_anchors(index,run,case_map,events,relations,links,obs_map,verified,truncated,missing_cases,service_prefix):
    """Derive exact repeated *observations*, never business operation identity.

    Only same-case, same-clock trace sequence and sealed completion/failure
    observations may enter the anchor. No payload, hidden state or self-report
    is assumed to identify the same business intent or actual write.
    """
    if truncated:
        return [],["追踪截断；不以缺失事件推断重复操作或唯一写入候选。"]
    by_event={e["event_id"]:e for e in events}
    registrations=defaultdict(list)
    for b in index.action_bindings:
        if b.get("event")=="click" and b.get("handler_ref_id") in index.symbols:
            registrations[b["target"]].append(b)
    result=[];issues=[]
    for assertion in events:
        if assertion.get("kind")!="assertion" or assertion.get("status")!="FAIL":
            continue
        obs=_event_observation(assertion,obs_map,verified)
        if not obs or obs.get("kind") not in _REPEAT_ASSERTIONS or assertion["case_id"] in missing_cases:
            continue
        cid=assertion["case_id"];case=case_map[cid];seq=assertion["seq"]
        prior=[e for e in events if e["case_id"]==cid and e["seq"]<seq]
        navigation_seqs=[e["seq"] for e in prior if e.get("kind")=="step_start" and
                         e.get("action") in {"open","reload","login","logout","switch_page","switch_role"}]
        actions=defaultdict(list)
        steps={s["step_id"]:s for s in case["steps"]}
        for end in prior:
            if end.get("kind")!="step_end" or end.get("action")!="click" or end.get("status")!="OBSERVED":
                continue
            step=steps.get(end.get("step_id"),{})
            target=_target_id(step.get("target"))
            measured=_event_observation(end,obs_map,verified)
            starts=[e for e in prior if e.get("kind")=="step_start" and e.get("step_id")==end.get("step_id") and
                    e.get("action")=="click" and e["seq"]<end["seq"]]
            if (step.get("action")!="click" or not target or measured is None or
                    measured.get("kind")!="step" or measured.get("target")!=step["target"] or
                    not isinstance(measured.get("actual"),dict) or set(measured["actual"])!={"completed"} or
                    measured["actual"]["completed"] is not True or measured.get("expected")!="click" or
                    len(starts)!=1):
                continue
            phase=sum(n<starts[0]["seq"] for n in navigation_seqs)
            actions[target,phase].append((starts[0],end))
        def record(kind,ref_ids,event_rows,link_ids,binding_ids,ambiguous,**meta):
            if not ref_ids:
                return
            ordered=sorted(set(ref_ids))
            evidence=sorted({eid for e in [*event_rows,assertion] for eid in _event_evidence(e,verified)})
            if not evidence or len(ordered)>12:
                issues.append("重复操作的候选源或证据超过关联预算，保留未知。")
                return
            result.append({
                "anchor_id":stable_id("repeat",index.project_id,index.revision,cid,assertion["event_id"],
                                      kind,[e["event_id"] for e in event_rows],ordered),
                "run_id":run["run_id"],"project_id":index.project_id,"revision":index.revision,
                "case_id":cid,"case_version":assertion["case_version"],"assertion_id":obs["assertion_id"],
                "kind":kind,"source_ref_ids":ordered,"event_ids":[e["event_id"] for e in event_rows],
                "assertion_event_id":assertion["event_id"],"trace_link_ids":sorted(set(link_ids)),
                "binding_ids":sorted(set(binding_ids)),"evidence_ids":evidence,"ambiguous":ambiguous,
                "basis":"client_observed_repetition_static_candidate","candidate_only":True,
                "coverage_confirmed":False,"backend_execution":"unknown","actual_write_confirmed":False,
                "unknown_reason":"同一操作目标/方法与路径重复且发生在失败前；不证明相同业务意图、实际执行体或写入因果。",
                **meta})
        for (target,_phase),rows in actions.items():
            if len({end["step_id"] for _,end in rows})<2 or len(rows)>12:
                continue
            bindings=registrations.get(target,[])
            if not bindings:
                issues.append("已核验重复点击缺少明确静态事件处理函数；未按文件名猜测。")
                continue
            ids={b["handler_ref_id"] for b in bindings}
            # More than one registration for a target is not a unique
            # handler even if all registrations use the same function.
            record("repeated_observed_click",ids,[e for pair in rows for e in pair],[],
                   [b["binding_id"] for b in bindings],len(bindings)>1,
                   target_kind="test_id", target=target, request_ids=[])
        groups=defaultdict(list)
        for rel in relations:
            if rel.get("kind") not in {"request_response_sequence","response_after_step_change"} or rel.get("case_id")!=cid or rel.get("blocked_or_redirected"):
                continue
            start=by_event.get(rel.get("request_event_id"));end=by_event.get(rel.get("response_event_id"))
            if not start or not end or not start["seq"]<end["seq"]<seq or 300<=rel.get("status",0)<400:
                continue
            complete_kind="api_finished" if start.get("source")=="api_step" else "request_finished"
            complete=[e for e in prior if e.get("kind")==complete_kind and e.get("request_id")==start.get("request_id") and
                      end["seq"]<e["seq"] and all(e.get(k)==start.get(k) for k in ("source","step_id","method","path"))]
            if len(complete)!=1 or (type(complete[0].get("status")) is int and complete[0]["status"]!=rel.get("status")):
                continue
            method=start.get("method");path=_path(start.get("path"))
            if path is None or method not in _MUTATION_VERBS:
                continue
            if start.get("source")=="api_step":
                step=steps.get(start.get("step_id"),{})
                if step.get("action")!="api" or route_target(step.get("method"),step.get("path"),service_prefix)!=route_target(method,path):
                    continue
            elif start.get("source")=="browser":
                if start.get("resource_type") not in {"xhr","fetch"}:
                    continue
            else:
                continue
            groups[method,path].append((start,end,complete[0]))
        for (method,path),rows in groups.items():
            request_ids={start.get("request_id") for start,_,_ in rows}
            if len(request_ids)<2 or len(rows)>12:
                continue
            response_events={end["event_id"] for _,end,_ in rows}
            candidates=[l for l in links if l.get("event_id") in response_events and
                l.get("request_id") in request_ids and l.get("kind")=="http_route_candidate" and
                l.get("route_contract",{}).get("mount_static") is True]
            if not candidates:
                issues.append("已核验重复 HTTP 请求缺少明确静态挂载；未猜测写入函数。")
                continue
            ids={l["source_ref_id"] for l in candidates}
            if {l["request_id"] for l in candidates}!=request_ids:
                issues.append("重复 HTTP 请求只有部分关联到静态路由，未猜测完整写入链。")
                continue
            record("repeated_completed_mutation_requests",ids,[e for pair in rows for e in pair],
                   [l["link_id"] for l in candidates],[],len(ids)!=1,
                   target_kind="http_method_path",method=method,path=path,request_ids=sorted(request_ids))
    if len(result)>40:
        issues.append("重复操作关联达到预算，未作候选排序。")
        return [],issues
    return result,list(dict.fromkeys(issues))


def _observation_anchors(index,run,case_map,events,relations,links,obs_map,verified,truncated,missing_cases,service_prefix):
    """Source candidates attached to specific client observations or gestures.

    No service-reported span joins, request-body comparisons, cross-clock
    ordering, or claims about which backend method actually ran are allowed.
    """
    if truncated:
        return [],["运行追踪截断；不新增基于完整时序的源码排查锚点。"]
    event_by_id={e["event_id"]:e for e in events}
    by_case=defaultdict(list)
    links_by_event=defaultdict(list)
    relations_by_case=defaultdict(list)
    action_by_target=defaultdict(list)
    for e in events:by_case[e["case_id"]].append(e)
    for link in links:links_by_event[link["event_id"]].append(link)
    for relation in relations:
        if relation.get("kind") in {"request_response_sequence","response_after_step_change","out_of_order_response"}:
            relations_by_case[relation["case_id"]].append(relation)
    for b in index.action_bindings:
        if b["handler_ref_id"] in index.symbols:
            action_by_target[b["target"],b["event"]].append(b)
    output=[];issues=[]
    for assertion in events:
        if assertion.get("kind")!="assertion" or assertion.get("status")!="FAIL":
            continue
        obs=_event_observation(assertion,obs_map,verified)
        if not obs or assertion["case_id"] in missing_cases:
            continue
        cid=assertion["case_id"];case=case_map[cid]
        case_events=by_case[cid];steps={s["step_id"]:s for s in case["steps"]}
        is_api=obs.get("kind","").startswith("api_")
        cut=assertion["seq"]
        if not is_api:
            # Actual DOM measurement precedes screenshot/file sealing. A
            # response arriving after the read must not be blamed for it.
            reads=[e for e in case_events if e.get("kind")=="dom_read" and
                   e.get("assertion_id")==obs["assertion_id"] and e.get("observation_event_id")==assertion["event_id"]]
            if len(reads)!=1:
                continue
            cut=reads[0]["seq"]
        def record(kind,refs,site_links,rows,binding_ids=(),ambiguous=False,**extra):
            refs=sorted(set(refs))
            if not refs or len(refs)>12:
                if refs:issues.append("实测对应的静态候选超过预算；不选任意部分。")
                return
            if len(output)>=60:return
            rows=list({e["event_id"]:e for e in rows}.values())
            refs=[r for r in refs if r in index.symbols and index.symbols[r].parse_quality=="static"]
            if not refs:return
            evidences=sorted({v for e in [*rows,assertion] for v in _event_evidence(e,verified)})
            output.append({
                "anchor_id":stable_id("observed_candidate",index.project_id,index.revision,cid,assertion["event_id"],kind,refs,
                                      sorted(e["event_id"] for e in rows)),
                "kind":kind,"run_id":run["run_id"],"project_id":index.project_id,"revision":index.revision,
                "case_id":cid,"case_version":assertion["case_version"],"assertion_id":obs["assertion_id"],
                "assertion_event_id":assertion["event_id"],"measurement_cutoff_seq":cut,
                "source_ref_ids":refs,"event_ids":[e["event_id"] for e in sorted(rows,key=lambda e:e["seq"])],
                "trace_link_ids":sorted({l["link_id"] for l in site_links}),"binding_ids":sorted(set(binding_ids)),
                "evidence_ids":evidences,"ambiguous":bool(ambiguous),
                "basis":"client_observed_scope_static_candidate","candidate_only":True,
                "coverage_confirmed":False,"backend_execution":"unknown","actual_write_confirmed":False,
                "unknown_reason":"该请求、动作和失败观察已核实其作用域及顺序；静态源码候选不等于实际执行或错误因果。",
                **extra})
        completed_mutations=[]
        for rel in relations_by_case[cid]:
            if rel.get("kind")=="out_of_order_response":
                if is_api:continue
                ids=[rel.get(k) for k in ("request_event_id","response_event_id","later_request_event_id","later_response_event_id")]
                rows=[event_by_id.get(i) for i in ids]
                if any(e is None for e in rows) or max(e["seq"] for e in rows)>=cut:
                    continue
                if assertion["event_id"] not in rel.get("following_failed_assertion_event_ids",[]):
                    continue
                first,first_end,later,later_end=rows
                matched=[l for e in (first_end,later_end) for l in links_by_event[e["event_id"]]
                         if l["kind"]=="http_request_literal_candidate" and l["candidate_only"] is True]
                refs={l["source_ref_id"] for l in matched}
                if {l.get("request_id") for l in matched}!={first["request_id"],later["request_id"]}:
                    continue
                record("observed_response_reordering",refs,matched,rows,ambiguous=len(refs)!=1,
                       request_ids=[first["request_id"],later["request_id"]],
                       observed_method=first["method"],observed_path=_path(first["path"]))
                continue
            if rel.get("blocked_or_redirected") or not 100<=rel.get("status",0)<=599 or 300<=rel.get("status",0)<400:
                continue
            start=event_by_id.get(rel.get("request_event_id"));end=event_by_id.get(rel.get("response_event_id"))
            if not start or not end or not start["seq"]<end["seq"]<cut:
                continue
            method=start.get("method");path=_path(start.get("path"))
            if method not in _METHODS or path is None:continue
            source=start.get("source")
            if source=="api_step":
                step=steps.get(start.get("step_id"),{})
                if step.get("action")!="api" or route_target(step.get("method"),step.get("path"),service_prefix)!=route_target(method,path):
                    continue
            elif source=="browser":
                if start.get("resource_type") not in {"fetch","xhr"}:continue
            else:continue
            complete=[e for e in case_events if e.get("request_id")==start.get("request_id") and
                      e.get("kind")==("api_finished" if source=="api_step" else "request_finished") and
                      end["seq"]<e["seq"]<cut and
                      all(e.get(k)==start.get(k) for k in ("method","path","source","step_id"))]
            matched=[l for l in links_by_event[end["event_id"]] if l.get("request_id")==start.get("request_id") and
                     l.get("candidate_only") is True and (l.get("kind")=="http_request_literal_candidate" or
                     (l.get("kind")=="http_route_candidate" and l.get("route_contract",{}).get("mount_static") is True))]
            front=[l for l in matched if l["kind"]=="http_request_literal_candidate"]
            back=[l for l in matched if l["kind"]=="http_route_candidate"]
            if source=="api_step" and is_api and start.get("step_id")==obs.get("step_id") and len(complete)==1:
                refs={l["source_ref_id"] for l in back}
                record("observed_assertion_request",refs,back,[start,end,*complete],ambiguous=len(refs)!=1,
                       request_ids=[start["request_id"]],observed_method=method,observed_path=path)
            elif source=="browser" and not is_api and assertion["event_id"] in rel.get("following_failed_assertion_event_ids",[]):
                # Keep the caller and backend contract separate; a client
                # rendering failure is not in itself a server fault.
                for group,kind in ((front,"observed_browser_request_literal"),(back,"observed_browser_route")):
                    refs={l["source_ref_id"] for l in group}
                    record(kind,refs,group,[start,end],ambiguous=len(refs)!=1,request_ids=[start["request_id"]],
                           observed_method=method,observed_path=path)
            if method in _MUTATION_VERBS and len(complete)==1 and 200<=rel["status"]<300 and obs.get("kind") in {
                "api_field","row_count","repeated_submission","persisted_text","text","text_contains","money_cents"}:
                # A completed, observed mutating HTTP request is only an
                # intent/temporal clue (e.g. actual storage write not proven).
                completed_mutations.append((method,path,start,end,complete[0],back,front))
        mutations=defaultdict(list)
        for row in completed_mutations:
            mutations[row[0],row[1]].append(row)
        for (method,path),rows in mutations.items():
            # Repeated cases have their separate stronger V3 anchor. This
            # entry also handles a single write then independent read.
            ref_links=[l for row in rows for l in row[5]] # backend route; no span mapping
            refs={l["source_ref_id"] for l in ref_links}
            request_ids={row[2]["request_id"] for row in rows}
            if not refs or {l["request_id"] for l in ref_links}!=request_ids:
                continue
            record("observed_preceding_mutation",refs,ref_links,[e for row in rows for e in row[2:5]],
                   ambiguous=len(refs)!=1 or len(mutations)>1,request_ids=sorted(request_ids),
                   observed_method=method,observed_path=path)
        # One completed approved gesture can be relevant when a failed DOM
        # reader isn't the handler. For same-step bindings use all exact
        # registrations, not arbitrary similar names.
        if not is_api:
            gesture_map={"click":{"click"},"select":{"change","input"},"fill":{"input"}}
            actions=[]
            for end in case_events:
                if end.get("kind")!="step_end" or end["seq"]>=cut or end.get("status")!="OBSERVED":
                    continue
                step=steps.get(end.get("step_id"),{})
                kinds=gesture_map.get(step.get("action"))
                target=_target_id(step.get("target"))
                if not kinds or target is None or end.get("action")!=step["action"]:continue
                observed=_event_observation(end,obs_map,verified)
                if not observed or observed.get("target")!=step["target"] or observed.get("expected")!=step["action"] or (
                        observed.get("actual")!={"completed":True} or observed["actual"]["completed"] is not True):
                    continue
                start=[e for e in case_events if e.get("kind")=="step_start" and e.get("step_id")==end["step_id"] and
                       e.get("action")==step["action"] and e["seq"]<end["seq"]]
                if len(start)!=1:continue
                bindings=[b for kind in kinds for b in action_by_target[target,kind]]
                if bindings:actions.append((start[0],end,bindings))
            exact=[a for a in actions if a[1]["step_id"]==obs.get("step_id")]
            # When a persisted/count read follows other steps, preserve the
            # last completed click as a temporal candidate only. Never infer
            # an emitted submit event, page identity, or login state.
            if not exact and obs.get("kind") in {"persisted_text","row_count","repeated_submission"} and actions:
                exact=[max(actions,key=lambda a:a[1]["seq"])]
            for start,end,bindings in exact:
                refs={b["handler_ref_id"] for b in bindings}
                record("observed_action_binding",refs,[],[start,end],binding_ids=[b["binding_id"] for b in bindings],
                       ambiguous=len(bindings)!=1,request_ids=[],same_step=end["step_id"]==obs.get("step_id"))
    if len(output)>=60:
        issues.append("实测源码锚点达到预算，未将部分排序视为完整。")
        return [],issues
    return output,list(dict.fromkeys(issues))


def build_trace_links(index:SourceIndex, run:dict, cases:list[dict], trace:dict, *, verified_evidence_ids:set[str],
                      backend_trace_authorized:bool=False, service_prefix:str="/")->dict:
    """Create source candidates from a server-validated trace view.

    Caller verifies the actual evidence bytes and immutable source manifest.
    Defense in depth checks scope, identities, pinned versions and observation
    evidence; unknown data is not promoted to source-level attribution.
    """
    unknowns=[]
    result={"run_id":run.get("run_id"),"project_id":index.project_id,"revision":index.revision,
            "source_binding":index.source_binding,"links":[],"runtime_relations":[],"repeat_anchors":[],"observation_anchors":[],
            "unknowns":unknowns,"candidate_only":True,"coverage_confirmed":False,
            "backend_execution":"unknown","trace_truncated":False,"missing_case_ids":[]}
    if any(trace.get(k)!=run.get(k) for k in ("run_id","project_id","revision")) or \
            run.get("project_id")!=index.project_id or run.get("revision")!=index.revision:
        unknowns.append("追踪、运行与源码快照的项目或版本不一致，未生成关联。")
        return result
    result["trace_truncated"]=trace.get("truncated") is True
    result["missing_case_ids"]=[c for c in trace.get("missing_case_ids",[]) if _id(c)]
    result["trace_evidence_ids"]=[e for e in trace.get("evidence_ids",[]) if e in verified_evidence_ids]
    if result["trace_truncated"]:unknowns.append("追踪达到采集上限，不能断言未出现事件不存在。")
    if result["missing_case_ids"]:unknowns.append("部分固定用例没有可核验追踪。")
    if index.source_binding!="verified":
        unknowns.append("运行服务与当前源码版本未核实一致；任何路径或行号仅为静态候选。")
    unknowns.append("客户端请求、转发及批准的 DOM/断言可实测；可选服务自报span独立标注，没有独立后台函数、数据库或真实代码覆盖探针。")
    events,issues,case_map,obs_map=_valid_events(run,cases,trace,verified_evidence_ids)
    unknowns.extend(issues)
    if not events:
        unknowns.append("本次运行没有可核验追踪事件；不推测实际运行路径。")
        return result
    relations,issues,request_valid=_responses(events,verified_evidence_ids,obs_map)
    result["runtime_relations"]=relations
    unknowns.extend(issues)
    backend,issues,backend_summary=_backend_relations(events,run,case_map,trace,verified_evidence_ids,request_valid,
                                                       backend_trace_authorized)
    result["runtime_relations"].extend(backend)
    result["backend_observation"]=backend_summary
    unknowns.extend(issues)
    if index.source_binding not in {"verified","unverified"} or run.get("source_binding") not in {None,index.source_binding}:
        unknowns.append("运行记录与快照的源码绑定状态不一致或明确不匹配；保留真实时序，不生成源码链接。")
        return result
    routes,issues=route_catalogue(index)
    unknowns.extend(issues)
    if not index.coverage_complete:unknowns.extend(index.limitations[:20])
    if any(s.request_dynamic for s in index.symbols.values()):
        unknowns.append("源码存在动态请求路径/方法，未猜测静态匹配。")
    route_lookup=defaultdict(list)
    for route in routes:route_lookup[route.method].append(route)
    http_symbols=defaultdict(list);dom_symbols=defaultdict(list)
    for ref in index.symbols.values():
        if ref.parse_quality!="static":continue
        for literal in ref.request_literals:
            p=_path(literal.get("path"))
            if p and literal.get("method") in _METHODS:http_symbols[(literal["method"],p)].append((ref,literal))
        for target in ref.dom_targets_raw:
            if not isinstance(target,str) or target.startswith("route:"):continue
            dom_symbols[target].append(ref)
            for alias in index.aliases.get(target,set()):
                if alias!=target:dom_symbols[alias].append(ref)
    request_groups=_request_groups(events)
    req_starts={key:next((e for e in rows if e.get("kind") in _START and e["event_id"] in request_valid),None)
                for key,rows in request_groups.items()}
    links=[];seen=set()
    def add(event,ref,kind,basis,line,*,parametric=False,mount_known=True,ambiguous=False,target=None,route=None):
        if len(links)>=_MAX_LINKS:return
        if ref.parse_quality!="static" or (line is not None and not ref.start_line<=line<=ref.end_line):return
        if digest(index.snippet(ref))!=ref.snippet_hash:return
        route_site=(route.declaration_ref_id,route.declaration_line) if route is not None else None
        key=(event["event_id"],ref.ref_id,kind,line,route_site)
        if key in seen:return
        seen.add(key)
        limits=["实际运行事件存在并已核验；源码匹配只是静态候选，不证明执行覆盖、后台函数调用或缺陷根因。"]
        if kind=="http_route_candidate":
            limits.append("HTTP 方法/路径与源码路由声明匹配，不证明实际服务注册或执行该函数。")
            if not mount_known:limits.append("该路由的完整运行挂载路径尚未核实。")
            if parametric:limits.append("按明确路径参数语法匹配；动态注册顺序未知。")
            if route is not None and route.framework == "express":
                limits.append("仅比较受支持的精确路径/参数；Express 大小写、严格横杠、重写及中间件顺序未知。")
        elif kind=="http_request_literal_candidate":
            limits.append("JS/TS 请求路径字面量匹配，尚未获取实际发起调用栈。")
        else:limits.append("DOM 目标的静态绑定匹配；仅引用符号范围，不虚构具体绑定行，也不证明该符号/其他元素实际执行。")
        if ambiguous:limits.append("存在多个匹配位置，保留为歧义候选，不自动选择。")
        blocked=any(e.get("kind") in {"request_blocked","redirect_blocked"} for e in
                    request_groups.get((event["case_id"],event.get("request_id")),[]))
        if blocked:limits.append("该请求流程有拦截或重定向；不会把跳转目标认定为已经请求。")
        if index.source_binding!="verified":limits.append("服务源码版本未核实对应当前运行。")
        confidence=("unverified_source_candidate" if index.source_binding!="verified" else
                    "ambiguous_candidates" if ambiguous else "static_parameterized_candidate" if parametric else "static_exact_candidate")
        related=[]
        if target is not None:
            related=[cid for cid,c in case_map.items() if target in case_targets(c, service_prefix)]
        link={"link_id":stable_id("trace_link",index.project_id,index.revision,*key),"event_id":event["event_id"],
              "event_kind":event["kind"],"source_ref_id":ref.ref_id,"path":ref.path,"symbol":ref.symbol,
              "start_line":ref.start_line,"end_line":ref.end_line,"line":line,
              "line_kind":"static_declaration" if kind=="http_route_candidate" else "static_literal" if kind=="http_request_literal_candidate" else "symbol_range",
              "snippet_hash":ref.snippet_hash,
              "kind":kind,"basis":basis,"confidence":confidence,"limitations":limits,
              "case_id":event["case_id"],"case_version":event["case_version"],"step_id":event.get("step_id"),
              "assertion_id":event.get("assertion_id"),"seq":event["seq"],"request_id":event.get("request_id"),
              "source_binding":index.source_binding,"related_case_ids":sorted(set([event["case_id"],*related])),
              "evidence_ids":_event_evidence(event,verified_evidence_ids),"candidate_only":True,
              "runtime_observation_verified":True,"coverage_confirmed":False,"backend_execution":"unknown",
              "blocked_or_redirected":blocked,
              "feature_id":stable_id("runtime_feature",index.project_id,index.revision,target) if target is not None else None}
        if route is not None:
            site=index.symbols.get(route.declaration_ref_id)
            if site is None or site.path!=route.declaration_path or not site.start_line<=route.declaration_line<=site.end_line or \
                    digest(index.snippet(site))!=site.snippet_hash:
                return
            if site.ref_id!=ref.ref_id:
                link["line_kind"]="static_handler_entry"
            link["route_contract"]={"method":route.method,"route_pattern":route.path,"framework":route.framework,
                "mount_static":route.mounting_known,"declaration_ref_id":site.ref_id,"declaration_path":site.path,
                "declaration_line":route.declaration_line,"declaration_snippet_hash":site.snippet_hash}
        links.append(link)
    unsupported_http=False;withheld=False;ambiguous=False
    for event in events:
        kind=event.get("kind")
        if kind in _HTTP:
            if event["event_id"] not in request_valid:continue
            path=_path(event.get("path"));method=event.get("method")
            if path is None or method not in _METHODS:
                withheld=True;continue
            start=req_starts.get((event["case_id"],event.get("request_id")))
            if start is None:continue
            # Explicit direct API steps never receive a JS-origin attribution.
            # Browser fetch/XHR starts or actual responses may match static
            # request literals, not arbitrary loaded script/document assets.
            if start.get("source")=="browser" and start.get("resource_type") in {"xhr","fetch"} and \
                    kind in {"request_start","upstream_response","request_response","request_finished","request_failed"}:
                candidates=http_symbols.get((method,path),[])
                multi=len({r.ref_id for r,_ in candidates})>1 or len(candidates)>1
                if multi:ambiguous=True
                for ref,literal in candidates[:_MAX_EVENT_CANDIDATES]:
                    add(event,ref,"http_request_literal_candidate","static_request_literal",literal["line"],ambiguous=multi,
                        target="route:"+method+":"+path)
                if not candidates:unsupported_http=True
                if len(candidates)>_MAX_EVENT_CANDIDATES:unknowns.append("单事件的静态请求候选已达预算。")
            if kind in {"upstream_start","upstream_response","api_request","api_response","request_response"}:
                # A browser response for a static asset is not evidence of a
                # target backend endpoint. Require service mode or an actual
                # upstream/direct API observation before linking routes.
                if kind=="request_response" and run.get("mode") not in {"service","combined"}:continue
                matches=[r for r in route_lookup.get(method,[]) if _matches(r.pattern,path)]
                multi=len({(r.ref_id,r.declaration_ref_id,r.declaration_line,r.path) for r in matches})>1
                if multi:ambiguous=True
                for route in matches[:_MAX_EVENT_CANDIDATES]:
                    if route.ref_id not in index.symbols:continue
                    add(event,index.symbols[route.ref_id],"http_route_candidate","static_route_declaration",route.line,
                        parametric=any(t!="literal" for t,_ in route.pattern),mount_known=route.mounting_known,
                        ambiguous=multi,target="route:"+method+":"+path,route=route)
                if not matches:unsupported_http=True
                if len(matches)>_MAX_EVENT_CANDIDATES:unknowns.append("单事件的静态路由候选已达预算。")
        elif kind in _DOM:
            row=_event_observation(event,obs_map,verified_evidence_ids)
            if row is None:continue
            target=_target_id(event.get("_approved_target"))
            if target is None:
                if row.get("target") is not None:
                    unknowns.append("部分 DOM/断言使用非精确 test ID 定位或目标未核实，未猜测对应源码。")
                continue
            matches=list({r.ref_id:r for r in dom_symbols.get(target,[])}.values())
            # Avoid module-only proximity if there is a more specific actual
            # binding; never spread the event to other targets of a symbol.
            specific=[r for r in matches if r.symbol!="<module>"]
            matches=specific or matches
            if len(matches)>1:ambiguous=True
            for ref in matches[:_MAX_EVENT_CANDIDATES]:
                add(event,ref,"dom_binding_candidate","static_dom_binding",None,ambiguous=len(matches)>1,target=target)
            if not matches:unknowns.append("部分已批准 DOM 目标没有可核实的静态绑定。")
            if len(matches)>_MAX_EVENT_CANDIDATES:unknowns.append("单个 DOM 事件的候选已达预算。")
    if withheld:unknowns.append("部分运行路径被隐去、超出授权或编码不明确，未尝试静态关联。")
    if unsupported_http:unknowns.append("部分真实 HTTP 事件没有受支持的精确静态路由/请求字面量候选。")
    if ambiguous:unknowns.append("存在静态同路径/同目标的多符号候选，不能确定实际调用。")
    if len(links)>=_MAX_LINKS:unknowns.append("运行时源码链接达到预算；候选列表不完整。")
    result["links"]=links
    # A service-provided span never becomes an execution assertion or a
    # source-ranking anchor. The repeat path uses client trace identity only.
    anchors,issues=_repeat_anchors(index,run,case_map,events,relations,links,obs_map,verified_evidence_ids,
                                  result["trace_truncated"],set(result["missing_case_ids"]),service_prefix)
    result["repeat_anchors"]=anchors
    unknowns.extend(issues)
    observed,issues=_observation_anchors(index,run,case_map,events,relations,links,obs_map,verified_evidence_ids,
                                      result["trace_truncated"],set(result["missing_case_ids"]),service_prefix)
    result["observation_anchors"]=observed
    unknowns.extend(issues)
    result["unknowns"]=list(dict.fromkeys(unknowns))[:80]
    return result
