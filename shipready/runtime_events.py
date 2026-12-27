"""Project minimal, verified runtime evidence onto a non-causal event graph.

This is a read-only view over frozen run, case and evidence records. It does
not collect new data, execute project code, infer hidden events, alter verdicts
or use a model. A server receipt and a service's own report are different
things; a static candidate is never proof that a source line executed.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from hashlib import sha256
import json
import re
from typing import Any

from fastapi import HTTPException

from .backend_trace_ingest import REQUEST_ID_RE, SPAN_ID_RE, SPAN_KINDS, SPAN_STATUSES
from .runtime_trace import MAX_BACKEND_CASE_BYTES, MAX_CASE_BYTES, validate_document

SOURCE = "shipready.runtime_timeline.v1"
MAX_EVENTS = 1000
MAX_RELATIONS = 420
_MAX_TRACE_BYTES = MAX_CASE_BYTES + MAX_BACKEND_CASE_BYTES + 32 * 1024
_MAX_OBSERVATION_BYTES = 8 * 1024 * 1024
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z", re.ASCII)
_DIGEST = re.compile(r"[0-9a-f]{64}\Z", re.ASCII)
_STARTS = {"request_start", "api_request"}
_RESPONSES = {"request_response", "upstream_response", "api_response"}
_BACKEND = {"backend_trace_received", "backend_trace_missing", "backend_trace_invalid", "backend_span"}
_ORDER_KINDS = {"request_response_sequence", "response_after_step_change", "out_of_order_response"}
_METHODS = {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "OTHER"}
_STATUSES = {
    "PASS", "FAIL", "BLOCKED", "UNVERIFIED", "OBSERVED", "CANCELLED", "TRUNCATED",
    "FINISHED", "STARTED", "ERROR", "MISSING", "INVALID", "RECEIVED", "INTERRUPTED", "ok", "error", "cancelled",
}
_ACTIONS = {
    "open", "fill", "select", "click", "wait", "reload", "resize", "read_table", "download",
    "api", "observe", "wait_requests",
}
_CONSOLE_LEVELS = {"log", "debug", "info", "error", "warning", "warn", "assert", "trace", "dir", "count", "timeEnd", "table", "other"}
_LINK_KINDS = {"http_route_candidate", "http_request_literal_candidate", "dom_binding_candidate"}
_MATCH_FIELDS = ("case_id", "case_version", "request_id", "step_id", "source", "method", "path", "evidence_id", "page_id", "operation_id")
_EMPTY_LIMIT = "没有可核验的运行时追踪；不重建旧记录或假设未记录的事件。"
_ORDER_LIMIT = "事件关联只说明已观察的身份或时间顺序，不证明状态覆盖、请求触发原因、后端实际执行或缺陷因果。"
_SPAN_LIMIT = "后端片段是获准服务的自报，不是独立的数据库、函数或源码覆盖证明；自报偏移不与客户端时钟混用。"


def _identifier(value: Any) -> bool:
    return isinstance(value, str) and _ID.fullmatch(value) is not None


def same_scope(view: dict, run: dict) -> bool:
    return all(isinstance(run.get(k), str) and view.get(k) == run[k]
               for k in ("run_id", "project_id", "revision"))


def _http_status(value):
    return value if type(value) is int and 100 <= value <= 599 else None


def _member(value, options):
    return isinstance(value, str) and value in options


def _proof_ids(value) -> list[str] | None:
    if (not isinstance(value, list) or not 0 < len(value) <= 20
            or not all(_identifier(v) for v in value) or len(value) != len(set(value))):
        return None
    return value


def _evidence_index(run):
    rows = [r for r in run.get("evidence", []) if isinstance(r, dict) and _identifier(r.get("evidence_id"))]
    count = Counter(r["evidence_id"] for r in rows)
    return {r["evidence_id"]: r for r in rows if count[r["evidence_id"]] == 1}


def _verified_bytes(run_id, item, max_bytes):
    from .v2_runs import verified_evidence_path

    digest, size = item.get("sha256"), item.get("bytes")
    if (not isinstance(digest, str) or not _DIGEST.fullmatch(digest)
            or type(size) is not int or not 0 < size <= max_bytes):
        raise ValueError("invalid evidence metadata")
    path = verified_evidence_path(run_id, item["evidence_id"])
    with path.open("rb") as file:
        raw = file.read(size + 1)
    # Check the exact bytes used here; the path-level API already verifies
    # metadata and scope, but another file read must be attested independently.
    if len(raw) != size or sha256(raw).hexdigest() != digest:
        raise ValueError("evidence bytes changed")
    return raw


def verified_trace_view(run, trace):
    """Recheck exact stored bytes and discard nonmatching trace subsets."""
    empty = ([], {}, True)
    if not same_scope(trace, run):
        return empty
    rows, ids = trace.get("events"), trace.get("evidence_ids")
    if (not isinstance(rows, list) or not isinstance(ids, list) or not all(_identifier(eid) for eid in ids)
            or len(set(ids)) != len(ids)):
        return empty
    actual = _evidence_index(run)
    seen: dict[str, list] = defaultdict(list)
    for row in rows:
        if not isinstance(row, dict) or not _identifier(row.get("evidence_id")):
            return empty
        seen[row["evidence_id"]].append(row)
    events, documents = [], {}
    bad = bool(set(seen) - set(ids))
    for eid in ids:
        item = actual.get(eid)
        if item is None or item.get("kind") != "runtime_trace":
            bad = True
            continue
        try:
            raw = _verified_bytes(run["run_id"], item, _MAX_TRACE_BYTES)
            note = json.loads(raw)
            if not validate_document(note, run, item):
                raise ValueError
            exact = [{**e, "evidence_id": eid, "case_version": note["case_version"]} for e in note["events"]]
            if exact != seen.get(eid, []):
                raise ValueError
        except (HTTPException, OSError, ValueError, TypeError, KeyError, RecursionError):
            bad = True
            continue
        documents[eid] = note
        events.extend(exact)
    events.sort(key=lambda e: e["seq"])
    if (len({e["seq"] for e in events}) != len(events)
            or len({e["event_id"] for e in events}) != len(events)
            or any(a["elapsed_ms"] > b["elapsed_ms"] for a, b in zip(events, events[1:]))):
        return empty
    return events, documents, bad


def _same_case(left, right):
    return all(left.get(k) == right.get(k) for k in ("case_id", "case_version", "evidence_id"))


def _page_compatible(left,right):
    a,b=left.get("page_id"),right.get("page_id")
    return a is None or b is None or a==b


def _page_match(left,right):
    return "same_page" if left.get("page_id") is not None and left.get("page_id")==right.get("page_id") else "unknown"


def _verifies_order_relation(rel, by_id):
    """Check relation IDs and order against stored events again."""
    if rel.get("kind") not in _ORDER_KINDS:
        return None
    start = by_id.get(rel.get("request_event_id"), {})
    response = by_id.get(rel.get("response_event_id"), {})
    if (start.get("kind") not in _STARTS or response.get("kind") not in _RESPONSES
            or not start.get("request_id") or _http_status(response.get("status")) is None
            or any(start.get(k) != response.get(k) for k in _MATCH_FIELDS)
            or (rel.get("case_id"), rel.get("case_version"), rel.get("request_id"))
            != (start["case_id"], start["case_version"], start["request_id"])
            or (rel.get("request_seq"), rel.get("response_seq")) != (start["seq"], response["seq"])
            or start["seq"] >= response["seq"]
            or start["evidence_id"] not in (_proof_ids(rel.get("evidence_ids")) or [])):
        return None
    if rel["kind"] == "response_after_step_change":
        if not start.get("step_id") or not response.get("active_step_id") or start["step_id"] == response["active_step_id"]:
            return None
    if rel["kind"] != "out_of_order_response":
        return [start, response]
    later = by_id.get(rel.get("later_request_event_id"), {})
    later_response = by_id.get(rel.get("later_response_event_id"), {})
    if (later.get("kind") not in _STARTS or later_response.get("kind") != response["kind"]
            or not _same_case(later, start) or not later.get("request_id") or later["request_id"] == start["request_id"]
            or not _page_compatible(later,start)
            or any(later.get(k) != later_response.get(k) for k in _MATCH_FIELDS)
            or start.get("method") != later.get("method") or start.get("path") != later.get("path")
            or start.get("path") in {None, "[outside-scope]", "[path-withheld]"}
            or _http_status(later_response.get("status")) is None
            or not start["seq"] < later["seq"] < later_response["seq"] < response["seq"]
            or (rel.get("later_request_seq"), rel.get("later_response_seq")) != (later["seq"], later_response["seq"])):
        return None
    return [start, later, later_response, response]


def independently_authorized(run, documents):
    """Use the immutable registration and pinned approved case, not a report label."""
    from .v2_cases import get_case
    from .v2_projects import get_revision

    if run.get("mode") not in {"service", "combined"} or run.get("backend_trace_service_authorized") is not True:
        return set()
    try:
        rev = get_revision(run["project_id"], run["revision"])
        service = rev.get("service") or {}
        if (rev.get("project_id") != run["project_id"] or rev.get("revision") != run["revision"]
                or rev.get("mode") != run["mode"] or service.get("authorized") is not True
                or service.get("backend_trace_authorized") is not True):
            return set()
    except (HTTPException, OSError, ValueError, KeyError, TypeError):
        return set()
    plans = {r.get("case_id"): r for r in run.get("planned_cases", []) if isinstance(r, dict)}
    accepted = set()
    for eid, note in documents.items():
        if note.get("backend_trace_enabled") is not True:
            continue
        pin = plans.get(note["case_id"], {})
        try:
            case = get_case(note["case_id"], note["case_version"])
            policy = case.get("trace_policy") or {}
            if (pin.get("backend_trace_requested") is True and policy.get("backend_trace") is True
                    and policy.get("synthetic") is True and case.get("project_id") == run["project_id"]
                    and case.get("case_id") == note["case_id"] and case.get("case_version") == note["case_version"]
                    and case.get("case_version") == pin.get("case_version")
                    and case.get("rule_digest") == pin.get("rule_digest")
                    and case.get("review_state") in {"approved", "retired"}
                    and policy.get("backend_trace_names", []) == pin.get("backend_trace_names", [])):
                # Retiring an immutable previously approved case doesn't make
                # its historical receipt a newly authorized future execution.
                accepted.add(eid)
        except (HTTPException, OSError, ValueError, KeyError, TypeError):
            continue
    return accepted


def _trusted_spans(links, by_id, authorized_docs):
    """Return only self-reported spans correlated to an actual upstream response."""
    if not (authorized_docs and links.get("backend_observation", {}).get("authorized") is True):
        return []
    trusted = []
    seen = set()
    for rel in links.get("runtime_relations", []):
        if not isinstance(rel, dict) or rel.get("kind") != "service_reported_span" or rel.get("basis") != "service_reported":
            continue
        start = by_id.get(rel.get("request_event_id"), {})
        response = by_id.get(rel.get("response_event_id"), {})
        marker = by_id.get(rel.get("envelope_event_id"), {})
        event = by_id.get(rel.get("event_id"), {})
        if (start.get("kind") not in _STARTS or response.get("kind") != "upstream_response"
                or marker.get("kind") != "backend_trace_received" or event.get("kind") != "backend_span"):
            continue
        eid = start["evidence_id"]
        rid = start.get("request_id")
        if (eid not in authorized_docs or _proof_ids(rel.get("evidence_ids")) != [eid]
                or not isinstance(rid, str) or not REQUEST_ID_RE.fullmatch(rid)
                or any(any(start.get(k) != x.get(k) for k in _MATCH_FIELDS) for x in (response, marker, event))
                or marker.get("basis") != "service_reported" or event.get("basis") != "service_reported"
                or marker.get("status") != "RECEIVED" or _http_status(response.get("status")) is None
                or 300 <= response["status"] < 400
                or not start["seq"] < response["seq"] < marker["seq"] < event["seq"]
                or (rel.get("case_id"), rel.get("case_version"), rel.get("request_id")) !=
                    (start["case_id"], start["case_version"], rid)
                or (rel.get("request_seq"), rel.get("response_seq"), rel.get("span_event_seq")) !=
                    (start["seq"], response["seq"], event["seq"])
                or event["event_id"] in seen
                or any(rel.get(k) != event.get(k) for k in (
                    "span_id", "parent_id", "name", "span_kind", "status", "start_offset_ms", "end_offset_ms"))
                or not isinstance(event.get("span_id"), str) or not SPAN_ID_RE.fullmatch(event["span_id"])
                or event.get("span_kind") not in SPAN_KINDS or event.get("status") not in SPAN_STATUSES):
            continue
        seen.add(event["event_id"])
        trusted.append((start, response, marker, event))
    return trusted


def _observations(run, events):
    """Match the exact observation bytes and verified screenshot, if present."""
    meta = _evidence_index(run)
    rows = defaultdict(list)
    for row in run.get("observations", []):
        if isinstance(row, dict):
            rows[(row.get("case_id"), row.get("assertion_id"))].append(row)
    accepted = {}
    for event in events:
        if event["kind"] not in {"step_end", "assertion"} or not _member(event.get("status"), {"PASS", "FAIL", "OBSERVED"}):
            continue
        aid = event.get("assertion_id")
        if not _identifier(aid) or event.get("observation_ids") != [aid]:
            continue
        found = rows[(event["case_id"], aid)]
        if len(found) != 1:
            continue
        obs = found[0]
        ids = _proof_ids(obs.get("evidence_ids"))
        if (ids is None or ids != _proof_ids(event.get("observation_evidence_ids"))
                or obs.get("run_id") != run["run_id"] or obs.get("revision") != run["revision"]
                or any(event.get(k) != obs.get(k) for k in ("step_id", "case_version", "status"))):
            continue
        notes, pictures = [], []
        try:
            for eid in ids:
                item = meta[eid]
                if item.get("case_id") != event["case_id"] or item.get("assertion_id") != aid:
                    raise ValueError
                raw = _verified_bytes(run["run_id"], item, _MAX_OBSERVATION_BYTES)
                if item.get("kind") == "screenshot":
                    pictures.append(eid)
                elif item.get("kind") in {"observation", "api_observation"}:
                    doc = json.loads(raw)
                    if any(doc.get(k) != obs.get(k) for k in (
                            "run_id", "revision", "case_id", "case_version", "step_id", "assertion_id", "status",
                            "kind", "expected", "actual", "target")):
                        raise ValueError
                    notes.append((eid, item["kind"]))
                else:
                    raise ValueError
            if len(notes) != 1:
                continue
            api = isinstance(obs.get("kind"), str) and obs["kind"].startswith("api_")
            if event["kind"] == "assertion" and ((api and notes[0][1] != "api_observation")
                    or (not api and (notes[0][1] != "observation" or not pictures))):
                continue
        except (HTTPException, OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError):
            continue
        accepted[event["event_id"]] = {"evidence_ids": ids, "observation_id": notes[0][0],
                                        "screenshot_evidence_ids": pictures}
    return accepted


def _project_event(event, proof=None):
    """Allowlist metadata; never copy values, paths, free text or headers."""
    kind = event["kind"]
    service = kind == "backend_span"
    row = {"event_id": event["event_id"], "seq": event["seq"], "kind": kind,
           "case_id": event["case_id"], "case_version": event["case_version"],
           "basis": "service_reported" if service else "client_observed",
           "evidence_ids": [event["evidence_id"], *(proof["evidence_ids"] if proof else [])]}
    # For backend spans seq is the receipt/record sequence, not execution time.
    # Their supplied offsets are a distinct field with no cross-clock promise.
    row["clock"] = "service_reported_offsets" if service else "client_monotonic_receipt"
    if not service:
        row["elapsed_ms"] = event["elapsed_ms"]
    for key in ("step_id", "request_id", "active_step_id", "assertion_id", "page_id", "operation_id"):
        if _identifier(event.get(key)):
            row[key] = event[key]
    if _member(event.get("source"), {"browser", "api_step"}):
        row["request_source"] = event["source"]
        if kind in _STARTS:
            row["step_association"] = "observed_context" if event["source"] == "browser" else "explicit_api_step"
    if _member(event.get("method"), _METHODS):
        row["method"] = event["method"]
    if _member(event.get("action"), _ACTIONS):
        row["action"] = event["action"]
    if kind == "console" and _member(event.get("level"), _CONSOLE_LEVELS):
        row["level"] = event["level"]
    status = event.get("status")
    if _http_status(status) is not None or _member(status, _STATUSES):
        row["status"] = status
    if kind in {"assertion", "dom_read"} and _member(status, {"PASS", "FAIL"}) and not proof:
        # The display is not the functional verdict; an intact timeline alone
        # does not restore a damaged measured assertion or screenshot.
        row.update(status="UNVERIFIED", basis="unknown")
    if service:
        row.update(span_kind=event["span_kind"],
                   start_offset_ms=event["start_offset_ms"], end_offset_ms=event["end_offset_ms"])
    if kind == "backend_trace_received":
        row["service_truncated"] = event["service_truncated"]
    if proof:
        row["observation_evidence_id"] = proof["observation_id"]
        row["screenshot_evidence_ids"] = proof["screenshot_evidence_ids"]
    return row


def runtime_timeline(run_id: str, case_id: str | None = None, limit: int = 350) -> dict:
    """Return bounded associated events from one run and revision."""
    from .v2_runs import get_run, get_trace
    from .v2_source import get_trace_links

    run = get_run(run_id)
    trace = get_trace(run_id, case_id=case_id)
    events, docs, rejected = verified_trace_view(run, trace)
    limitations = [_ORDER_LIMIT, _SPAN_LIMIT,
                   "浏览器异步通知可能跨步骤；请求关联只表示观测上下文，真实触发动作与调用栈未确认。",
                   "响应与页面读取可按同一步骤的观察顺序关联；未直接探测状态写入、DOM 内部调用或网络之外的后台活动。"]
    missing = [p["case_id"] for p in run.get("planned_cases", []) if isinstance(p, dict) and _identifier(p.get("case_id"))
               and (case_id is None or case_id == p["case_id"])]
    missing = sorted(set(missing) - {d["case_id"] for d in docs.values()})
    if rejected or missing:
        limitations.append(_EMPTY_LIMIT if not docs else "部分固定用例的证据缺失或无法独立核验。")
    capture_truncated = any(n.get("truncated") is True for n in docs.values())
    if capture_truncated:
        limitations.append("原追踪采集已截断，未记录部分保持未知。")
    try:
        links = get_trace_links(run_id) if events else {}
        if not same_scope(links, run):
            links = {}
    except (HTTPException, OSError, ValueError, KeyError, TypeError, RecursionError):
        links = {}
    if not links and events:
        limitations.append("额外关联不可核验；仅保留当前可核验的观察。")
    by_id = {e["event_id"]: e for e in events}
    authorized_docs = independently_authorized(run, docs)
    spans = _trusted_spans(links, by_id, authorized_docs)
    span_events = {e["event_id"] for _, _, _, e in spans}
    # Valid received markers may indicate a complete *empty* envelope. Keep
    # the actual receipt but never transform it into invented span/coverage.
    events = [e for e in events if e["kind"] not in _BACKEND or
              e["evidence_id"] in authorized_docs and (e["kind"] != "backend_span" or e["event_id"] in span_events)]
    unbound_backend = any(e["kind"] in _BACKEND for e in by_id.values()) and len(events) != len(by_id)
    if unbound_backend:
        limitations.append("有后端追踪缺少已核验授权、请求身份或自报完整性证据，未展示相应片段。")
    absent_backend = any(e["kind"] in {"backend_trace_missing", "backend_trace_invalid"} for e in events)
    if absent_backend:
        limitations.append("存在缺失或无效的后端自报；实际后台活动仍未知。")

    observations = _observations(run, events)
    by_assertion = defaultdict(list)
    by_step = defaultdict(list)
    dom_before = defaultdict(list)
    for event in events:
        k = (event["case_id"], event.get("assertion_id"), event.get("step_id"))
        if event["kind"] in {"step_end", "assertion"} and event["event_id"] in observations:
            by_assertion[k].append(event)
        if event["kind"] == "step_start" and event.get("step_id") is not None:
            by_step[(event["case_id"], event["step_id"])].append(event)
        if event["kind"] == "dom_read":
            dom_before[k].append(event)

    relation_rows = []
    used_relation_keys = set()
    triggered_budget = False

    def relate(kind, basis, members, proof_ids=(), **extra):
        nonlocal triggered_budget
        ids = [e["event_id"] for e in members]
        key = (kind, tuple(ids), extra.get("source_ref_id"))
        if not ids or key in used_relation_keys:
            return
        if len(relation_rows) >= MAX_RELATIONS:
            triggered_budget = True
            return
        used_relation_keys.add(key)
        relation_rows.append({"kind": kind, "basis": basis, "event_ids": ids,
                              "case_id": members[0]["case_id"], "causal": False,
                              "evidence_ids": list(dict.fromkeys([*(e["evidence_id"] for e in members), *proof_ids])),
                              **extra})

    # Verify and prioritize failed measurement chains before background assets.
    dom_proofs = {}
    for event in events:
        k = (event["case_id"], event.get("assertion_id"), event.get("step_id"))
        if event["kind"] != "dom_read":
            continue
        later = [x for x in by_assertion[k]
                 if x["seq"] > event["seq"] and _same_case(event, x) and _page_compatible(event,x)
                 and (event.get("status") == x.get("status")
                      or (event.get("status") is None and x.get("status") == "OBSERVED"))
                 and event.get("observation_ids") == [event.get("assertion_id")]]
        if len(later) == 1:
            proof = observations[later[0]["event_id"]]
            dom_proofs[event["event_id"]] = proof
            relate("dom_read_then_sealed_observation", "client_observed", [event, later[0]], proof["evidence_ids"])

    for event in events:
        proof = observations.get(event["event_id"])
        if event["kind"] == "assertion" and proof:
            relate("assertion_evidence", "client_observed", [event], proof["evidence_ids"],
                   observation_evidence_id=proof["observation_id"], screenshot_evidence_ids=proof["screenshot_evidence_ids"])
    for start, response, marker, event in spans:
        relate("service_reported_span", "service_reported", [start, response, marker, event])
    for event in events:
        if event["kind"] not in _STARTS or not event.get("step_id"):
            continue
        candidates = by_step[(event["case_id"], event["step_id"])]
        if len(candidates) == 1 and candidates[0]["seq"] < event["seq"] and _same_case(candidates[0], event) and _page_compatible(candidates[0],event):
            relate("request_observed_in_step_context", "client_observed", [candidates[0], event],
                   step_association="explicit_api_step" if event.get("source") == "api_step" else "observed_context",
                   page_match=_page_match(candidates[0],event))

    operation_starts={e.get("operation_id"):e for e in events if e["kind"]=="operation_start"}
    for event in events:
        op=event.get("operation_id");start=operation_starts.get(op)
        if (op and start and event["kind"]!="operation_start" and start["seq"]<event["seq"]
                and _same_case(start,event) and event["kind"] not in _BACKEND):
            relate("controller_operation_membership", "client_observed", [start,event], operation_id=op,
                   business_result_confirmed=False)

    for rel in links.get("runtime_relations", []):
        if not isinstance(rel, dict):
            continue
        matched = _verifies_order_relation(rel, by_id)
        if not matched:
            continue
        relate(rel["kind"], "client_observed", matched)
        response = matched[-1]
        for fid in rel.get("following_failed_assertion_event_ids", [])[:3]:
            fail = by_id.get(fid, {})
            proof = observations.get(fid)
            if proof is None or fail.get("status") != "FAIL" or not _same_case(response, fail) or response["seq"] >= fail["seq"] or not _page_compatible(response,fail):
                continue
            active = response.get("active_step_id")
            if active is not None and active != fail.get("step_id"):
                continue
            # A late response during screenshot IO can precede the seal while
            # following the actual DOM read. Only label read order when seen.
            k = (fail["case_id"], fail.get("assertion_id"), fail.get("step_id"))
            reads = [e for e in dom_before[k] if e["event_id"] in dom_proofs and _same_case(e, fail) and _page_compatible(e,fail) and _page_compatible(e,response)
                     and dom_proofs[e["event_id"]] == proof and e["seq"] < fail["seq"]]
            if len(reads) == 1 and active is not None and response["seq"] < reads[0]["seq"]:
                relate("response_before_dom_read", "client_observed", [response, reads[0], fail], proof["evidence_ids"],page_match=_page_match(response,reads[0]))
            else:
                relate("response_before_assertion_seal", "client_observed", [response, fail], proof["evidence_ids"],page_match=_page_match(response,fail))

    event_ids = {e["event_id"] for e in events}
    usable_proof = set(docs) | {eid for proof in observations.values() for eid in proof["evidence_ids"]}
    for link in links.get("links", []):
        if not isinstance(link, dict):
            continue
        eid, ref = link.get("event_id"), link.get("source_ref_id")
        proof_ids = _proof_ids(link.get("evidence_ids")) or []
        if (_identifier(eid) and eid in event_ids and _identifier(ref) and link.get("kind") in _LINK_KINDS
                and link.get("candidate_only") is True and link.get("coverage_confirmed") is False
                and link.get("runtime_observation_verified") is True and proof_ids
                and set(proof_ids) <= usable_proof):
            e = by_id[eid]
            if (e["evidence_id"] in proof_ids and (link.get("seq"), link.get("case_id"), link.get("case_version")) ==
                    (e["seq"], e["case_id"], e["case_version"])):
                # The source endpoint continues to validate and render file
                # locations. No source snippets or paths duplicate here.
                relate("static_candidate", "static_candidate", [e], proof_ids,
                       source_ref_id=ref, source_binding="verified" if link.get("source_binding") == "verified" else "unverified",
                       candidate_only=True, coverage_confirmed=False)

    rows = [_project_event(e, observations.get(e["event_id"]) or dom_proofs.get(e["event_id"])) for e in events]
    limit = min(MAX_EVENTS, max(1, limit))
    display_truncated = len(rows) > limit or triggered_budget
    if len(rows) > limit:
        # Keep the actual failure and its recorded neighborhood visible while
        # preserving the original global sequence. No timestamp is fabricated.
        centers = [i for i, row in enumerate(rows) if row["kind"] == "assertion" and row.get("status") == "FAIL"][:3]
        chosen = {i for center in centers for i in range(max(0, center - 6), min(len(rows), center + 4))}
        if len(chosen) > limit:
            chosen = set(sorted(chosen, key=lambda i: (min(abs(i-c) for c in centers), i))[:limit])
        for i in range(len(rows)):
            if len(chosen) >= limit:
                break
            chosen.add(i)
        rows = [rows[i] for i in sorted(chosen)]
    shown_ids = {r["event_id"] for r in rows}
    relation_rows = [r for r in relation_rows if set(r["event_ids"]) <= shown_ids]
    if display_truncated:
        limitations.append("时间线达到展示预算，未列出的事件和关联保持未知。")
    unverified_observations = any(row["basis"] == "unknown" for row in rows)
    if unverified_observations:
        limitations.append("至少一项观察缺少一致的封存证据，未重建断言结论。")
    partial = bool(missing or rejected or capture_truncated or display_truncated or not links
                   or unbound_backend or absent_backend or unverified_observations)
    status = "UNAVAILABLE" if not rows else ("PARTIAL" if partial else "AVAILABLE")
    evidence_ids = sorted({eid for row in rows + relation_rows for eid in row["evidence_ids"]})
    return {"source": SOURCE, "run_id": run["run_id"], "project_id": run["project_id"], "revision": run["revision"],
            "status": status, "events": rows, "relations": relation_rows, "evidence_ids": evidence_ids,
            "limitations": limitations, "missing_case_ids": missing, "truncated": capture_truncated or display_truncated,
            "coverage_confirmed": False, "causality_confirmed": False, "backend_execution": "unknown",
            "metadata_only": True}


def get_observations(run_id: str, case_id: str | None = None, limit: int = 1000) -> dict:
    """Observation/v1 read-only adapter; no new network or model work."""
    from .observation_view import get_observations as read
    return read(run_id,case_id,limit)


def get_operation_observations_view(manifest, *, owner_runtime=None, client_registry=None,
                                    readback_registry=None, phase_refs=None) -> dict:
    """Internal V4 owner-operation evidence view after exact reference replay.

    Registry objects and the frozen manifest are supplied by the local
    controller; nothing in the normal trace route enables a target action.
    """
    from .observation_view import get_operation_observations_view as read
    return read(manifest,owner_runtime=owner_runtime,client_registry=client_registry,
                readback_registry=readback_registry,phase_refs=phase_refs)
