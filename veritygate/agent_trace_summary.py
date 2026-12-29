"""Strictly allowlisted runtime context for explicitly authorized advisory input.

No path/query, headers, response/DOM values, screenshots, exception text,
service span names, IDs, offsets or source content leaves this adapter. The
real trace evidence ID/hash is bound to the preview; the model sees an alias.
"""
from __future__ import annotations

from fastapi import HTTPException

from .runtime_events import (
    _http_status, _observations, _trusted_spans, _verifies_order_relation,
    independently_authorized, same_scope, verified_trace_view,
)

_METHOD = {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}
_ORDER_RANK = {"out_of_order_response": 0, "response_after_step_change": 1, "request_response_sequence": 2}


def _case(run, case_id, related):
    planned = {p["case_id"] for p in run.get("planned_cases", []) if isinstance(p, dict) and p.get("case_id")}
    if case_id:
        return case_id if case_id in planned else None
    # T5: prioritize a verified failed case in the fixed run. Never switch
    # an explicitly selected case to a different trace to make a row fit.
    failures = [o.get("case_id") for o in run.get("observations", []) if o.get("status") == "FAIL"]
    return next((c for c in [*failures, *related, *sorted(planned)] if c in planned), None)


def collect(run_id, project_id, revision, case_id, related):
    """Select at most three safe rows, each attested to one exact case trace."""
    from .v2_runs import get_run, get_trace
    from .v2_source import get_trace_links

    empty = {"rows": [], "evidence": {}, "limitations": ["本次没有可发送的已核验运行时摘要。"]}
    try:
        run = get_run(run_id)
        if (run.get("run_id"), run.get("project_id"), run.get("revision")) != (run_id, project_id, revision):
            return empty
        cid = _case(run, case_id, related)
        if cid is None:
            return empty
        trace = get_trace(run_id, case_id=cid)
        exact, docs, rejected = verified_trace_view(run, trace)
        if rejected or len(docs) != 1 or not exact:
            return empty
        eid, note = next(iter(docs.items()))
        if note.get("case_id") != cid:
            return empty
        item, = (i for i in run.get("evidence", []) if i.get("evidence_id") == eid)
        by_id = {e["event_id"]: e for e in exact}
        observations = _observations(run, exact)

        # Match statements from the separately verified source-link API
        # against exact trace rows. Missing links do not block functional facts.
        try:
            linked = get_trace_links(run_id)
        except (HTTPException, OSError, ValueError, KeyError, TypeError, RecursionError):
            linked = {}
        if not same_scope(linked, run):
            linked = {}
        relations = []
        for rel in linked.get("runtime_relations", []):
            if not isinstance(rel, dict):
                continue
            members = _verifies_order_relation(rel, by_id)
            if not members:
                continue
            start, end = members[0], members[-1]
            row = {"kind": rel["kind"], "seq": [e["seq"] for e in members]}
            if _http_status(end.get("status")) is not None:
                row["status"] = end["status"]
            if start.get("method") in _METHOD:
                row["method"] = start["method"]
            following = sorted(
                by_id[ident]["seq"] for ident in rel.get("following_failed_assertion_event_ids", [])[:3]
                if ident in observations and by_id[ident]["kind"] == "assertion"
                and by_id[ident].get("status") == "FAIL" and by_id[ident]["seq"] > end["seq"])
            if following:
                row["following_failed_seq"] = following[:1]
            relations.append((row, start["request_id"]))
        relations.sort(key=lambda pair: (_ORDER_RANK[pair[0]["kind"]],
                                        not bool(pair[0].get("following_failed_seq")), pair[0]["seq"][0]))
        rows = [relations[0][0]] if relations else []
        failures = [e for e in exact if e["kind"] == "assertion" and e.get("status") == "FAIL" and e["event_id"] in observations]
        anchor = rows[0].get("following_failed_seq", []) if rows else []
        failures.sort(key=lambda e: (e["seq"] not in anchor, e["seq"]))
        if failures:
            rows.append({"kind": "assertion", "seq": [failures[0]["seq"]], "status": "FAIL"})

        def preference(span):
            start, response, _, event = span
            # Prefer self-reported non-ok status, then link the already
            # selected request; no claim about which event caused the failure.
            return (event["status"] == "ok", not bool(relations and start["request_id"] == relations[0][1]),
                    event["span_kind"] != "handler", response["seq"], event["seq"])

        spans = _trusted_spans(linked, by_id, independently_authorized(run, docs))
        limits = ["运行时摘要只表示已核验客户端记录；不证明覆盖、页面接纳响应、后端实际执行或根因。"]
        if spans:
            start, response, marker, event = min(spans, key=preference)
            rows.append({"kind": "service_reported_span", "basis": "service_reported",
                         "seq": [start["seq"], response["seq"], event["seq"]],
                         "span_kind": event["span_kind"], "status": event["status"],
                         "response_status": response["status"],
                         **({"service_truncated": True} if marker["service_truncated"] else {})})
            limits.append("仅发送一个服务自报片段的类型、状态及收录顺序；不是后台时间、源码、SQL或实际执行证明。")
        elif note.get("backend_trace_enabled") is True:
            limits.append("没有可发送的、经双重授权并与实际响应关联的服务自报片段；后台活动未知。")
        if note.get("truncated"):
            limits.append("追踪采集达到预算，摘要不是完整时间线。")
        if not rows:
            return {"rows": [], "evidence": {}, "limitations": empty["limitations"] + limits}
        return {"rows": rows, "evidence": {eid: item["sha256"]}, "limitations": limits}
    except (HTTPException, OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError):
        return empty
