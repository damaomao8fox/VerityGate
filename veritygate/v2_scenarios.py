"""Ranked local scenario previews and separately requested, unapproved drafts."""
from __future__ import annotations

import re
from collections import Counter
from importlib.util import find_spec

from fastapi import APIRouter, Body

from .scenario_generation import (
    CATEGORIES, GENERATED_KIND, HIGH_RISK, READ_ONLY, compile_rule, display_text,
    find_conflicts, fingerprint, signatures, target_digest,
)
from .runtime_trace import SECRET, SENSITIVE_VALUE, safe_policy_path
from .v2_api_coverage import _db as _api_db, _reviewed, get_api_coverage
from .v2_cases import create_case, is_generated_case, list_cases, rule_digest
from .v2_common import error
from .v2_knowledge import _inventory
from .v2_projects import _lookup, _metadata, get_revision

router = APIRouter()

_PLAN_SCHEMA = "veritygate.scenario-preview/v1"
_MAX_ROWS = 60
_ID = re.compile(r"scn_[0-9a-f]{32}\Z")
_DIGEST = re.compile(r"[0-9a-f]{64}\Z")
_RUN_ID = re.compile(r"run_[0-9a-f]{32}\Z")
_TEMPLATE_PATH = re.compile(r"/[A-Za-z0-9_./{}~-]{0,238}\Z")
_LIMITATIONS = [
    "只在本机生成预览，不访问被测目标、不发起模型请求、不自动批准或执行用例。",
    "只接受当前快照人工批准、独立且结构化的预期；静态资料、历史实测值与 HTTP 结果都不是业务真值。",
    "探索与受阻项目不会生成可运行用例，也不计作业务失败或已覆盖。",
    "运行前仍须审核用例并单独发起。服务类须明确确认隔离与合成数据，这不是平台对服务数据隔离的证明。",
    "源码候选、预估耗时、缺口提示仅供计划；没有核验的测试结果保持未知。未自动注入网络故障。",
]


def _approved_api(project_id, revision):
    # Read only; safe while case review/dedup holds an existing write lock.
    with _api_db(init=False) as conn:
        return [entry for inv in _reviewed(conn, project_id, revision).values()
                if inv["review_state"] == "approved" for entry in inv["entries"]]


def _compile(project, requirements, api_rows):
    compiled, blocked, prose = [], [], []
    for rule in requirements:
        definitions, reasons = compile_rule(rule, project, api_rows)
        compiled.extend(definitions)
        blocked.extend((rule, problem) for problem in reasons)
        if not definitions and not reasons:
            prose.append(rule)
    return compiled, blocked, prose


def _profile(project):
    # Partial upgrades still report registered targets and approved criteria;
    # a missing profile is never represented as complete discovery.
    if find_spec(f"{__package__}.v2_project_profile") is None:
        return {}
    from .v2_project_profile import get_project_profile
    profile = get_project_profile(project["project_id"], project["revision"])
    return profile if (profile.get("project_id"), profile.get("revision"), profile.get("content_digest")) == (
        project["project_id"], project["revision"], project["content_digest"]) else {}


def _path_hint(path):
    return path if (isinstance(path, str) and _TEMPLATE_PATH.fullmatch(path) and not path.startswith("//")
                    and not any(piece in {".", ".."} for piece in path.split("/"))
                    and not SECRET.search(path) and not SENSITIVE_VALUE.search(path)) else ""


def _source_hint(row):
    source = display_text(row.get("source_path"), 200)
    line = row.get("line")
    out = {"kind": "STATIC_CANDIDATE"}
    if source:
        out["source_path"] = source
    if type(line) is int and line > 0:
        out["line"] = line
    return out


def _row(project, category, key, title, purpose, readiness, *,
         features=(), reasons=(), preconditions=(), steps=(), expected=None,
         sources=(), evidence=(), draft=None, case=None, result=None, estimate=None):
    recorded = result or {"status": "NOT_TESTED" if readiness in {"DRAFT_READY", "EXISTING_CASE"} else "UNKNOWN"}
    rank = {
        "REGRESSION_SUGGESTED": 0, "DRAFT_READY": 1, "EXISTING_CASE": 2,
        "EXPLORATORY": 3, "BLOCKED": 4,
    }[readiness]
    risk = "HIGH" if category in HIGH_RISK else ("LOW" if category == "NORMAL" else "MEDIUM")
    return {
        "scenario_id": "scn_" + fingerprint([project["project_id"], project["revision"], category, key])[:32],
        "category": category, "category_label": CATEGORIES[category],
        "title": title, "purpose": purpose, "readiness": readiness, "risk": risk,
        "priority": f"P{min(rank, 3)}", "_rank": rank,
        "related_features": list(features), "preconditions": list(preconditions), "steps": list(steps),
        "independent_expected": expected, "expected_sources": list(sources), "limitations": list(reasons),
        "result": recorded, "evidence_refs": list(evidence), "estimated_seconds": estimate,
        "draft": draft, "existing_case": case,
        "confirm_isolated_target_required": bool(draft and project["mode"] in {"service", "combined"}),
    }


def _approved_row(project, row, requirements, existing, failure_refs):
    definition = row["definition"]
    rule = requirements[row["requirement"]]
    source = {"kind": "APPROVED_REQUIREMENT", "reference": rule["reference"],
              "revision": rule["revision"], "sha256": rule["requirement_digest"],
              "document": display_text((rule.get("source") or {}).get("document")),
              "paragraph": display_text((rule.get("source") or {}).get("paragraph"))}
    supporting_scope = [{"kind": "APPROVED_API_INVENTORY", "reference": ref,
                         "expected_value": False} for ref in row["api_refs"]]
    reasons = ["草稿未执行；期望来自人工已批准的独立规则和具体样例。"]
    if row["category"] == "FAST_REQUEST_ORDER":
        reasons.append("只等待和观察实际请求完成；不会注入延迟或凭先后推断因果。须使用预先准备的隔离样例。")
    key = rule_digest(definition)
    case = existing.get(key)
    if case:
        reasons.append("等价的草稿或用例已存在；仍须显式审核并选择运行。")
    view = _row(project, row["category"], [row["signature"], row["requirement"]], row["title"],
        "用已批准独立样例验证指定行为。", "EXISTING_CASE" if case else "DRAFT_READY",
        features=[display_text(rule["title"])], preconditions=definition["preconditions"],
        steps=definition["steps"], expected=definition["assertions"], sources=[source, *supporting_scope],
        draft=None if case else definition,
        case=({"case_id":case["case_id"], "case_version":case["case_version"], "review_state":case["review_state"]}
              if case else None), reasons=reasons,
        estimate=3 + sum(max(1, (step.get("timeout_ms", 2000)+999)//1000)
                         for step in (*definition["steps"], *definition["assertions"])))
    # A genuinely failed requirement makes a new vector more useful, but
    # its old evidence is not evidence for the new vector.
    if not case and row["requirement"] in failure_refs:
        view["_rank"] = 0.5
        view["priority"] = "P1"
    return view


def _regressions(project, run, cases):
    if run is None or run["revision"] != project["revision"] or run.get("status") not in {"PASS", "FAIL", "PARTIAL"}:
        return []
    active = {c["case_id"]: c for c in cases if c["review_state"] == "approved"}
    plans = {c["case_id"]: c for c in run.get("planned_cases", [])}
    available = {e["evidence_id"]: e for e in run.get("evidence", []) if e.get("available") is True}
    by_case = {}
    for o in run.get("observations", []):
        by_case.setdefault(o.get("case_id"), []).append(o)
    out = []
    for case in run.get("cases", []):
        ident = case.get("case_id")
        if ident not in active or case.get("status") != "FAIL" or ident not in plans:
            continue
        latest = active[ident]
        if any(case.get(k) != latest.get(k) or plans[ident].get(k) != latest.get(k)
               for k in ("case_version", "rule_digest")):
            continue
        refs = []
        expected_checks = {a["assertion_id"]: a["kind"] for a in latest["assertions"]}
        for o in by_case.get(ident, []):
            if (o.get("status") != "FAIL" or o.get("assertion_id") not in expected_checks or
                    o.get("kind") != expected_checks[o["assertion_id"]] or
                    o.get("revision") != project["revision"] or o.get("run_id") != run["run_id"] or
                    o.get("case_version") != latest["case_version"]):
                continue
            ids = o.get("evidence_ids") or []
            if not ids or len(ids) != len(set(ids)) or any(e not in available or
                    available[e].get("case_id") != ident or available[e].get("assertion_id") != o["assertion_id"] for e in ids):
                continue
            refs.extend({"run_id": run["run_id"], "case_id": ident, "case_version": latest["case_version"],
                         "assertion_id": o["assertion_id"], "evidence_id": evidence_id,
                         "kind": "VERIFIED_ASSERTION_EVIDENCE"} for evidence_id in ids)
        if not refs:
            continue
        out.append(_row(project, "REGRESSION", [ident, latest["case_version"], run["run_id"]],
            "复测：" + display_text(latest["title"], 120), "复测已有用例的已核验失败；不改预期、不自动运行。",
            "REGRESSION_SUGGESTED", features=[display_text(latest["title"])],
            sources=[{"kind": "EXISTING_APPROVED_CASE", "case_id": ident, "case_version": latest["case_version"]}],
            evidence=refs[:16], case={"case_id": ident, "case_version": latest["case_version"], "review_state": "approved"},
            result={"status": "FAIL", "historical": True, "run_id": run["run_id"],
                    "reason": "选定历史运行的证据已核验；没有生成或声称本轮运行失败。"},
            reasons=["若改了目标快照，请使用该快照已批准的预期与人工复测流程。"]))
    return out


def _api_refs(run_id, entry):
    if not run_id or entry.get("status") not in {"OBSERVED_HTTP_SUCCESS", "OBSERVED_HTTP_ERROR"}:
        return []
    found = {}
    for request in entry.get("requests", []):
        if not request.get("completed") or request.get("ambiguous"):
            continue
        for trace in request.get("trace_refs", []):
            ident = trace.get("evidence_id")
            event = trace.get("event_id")
            if isinstance(ident, str) and isinstance(event, str):
                found[(ident, event)] = {"run_id": run_id, "evidence_id": ident, "event_id": event,
                                        "case_id": request.get("case_id"), "kind": "VERIFIED_HTTP_TRACE"}
    return list(found.values())[:8]


def _opportunities(project, profile, api_coverage, run_id):
    """Generate non-runnable, locally useful checks based on available signals."""
    rows = []
    ready = project.get("can_run") is True
    target = [{"kind": "REGISTERED_TARGET", "mode": project["mode"], "revision": project["revision"]}]
    pages = {}
    initial = _path_hint(project.get("entry_url") if project["mode"] == "static" else
                         (project.get("service") or {}).get("path_prefix"))
    if initial:
        pages[initial] = target
    for page in profile.get("pages", []):
        path = _path_hint(page.get("path"))
        if path:
            pages.setdefault(path, [_source_hint(page)])
    for path, source in list(pages.items())[:8]:
        rows.append(_row(project, "NORMAL", ["page", path], "页面主流程 " + path,
            "打开页面并识别可验证的主操作。", "EXPLORATORY" if ready else "BLOCKED", features=[path],
            preconditions=["准备能独立说明结果的验收规则。"],
            steps=["打开已登记页面；确认目标控件和正常数据。", "在纸面规则下定义成功提示或业务值。"],
            sources=source, reasons=["页面存在不代表任何业务预期。"] + ([] if ready else ["当前版本缺少可运行目标。"])))
    if len(pages) >= 2:
        first, second = list(pages)[:2]
        rows.append(_row(project, "STATE_SWITCH", [first, second], "页面切换与状态归属",
            "往返不同页面或选项，检查状态属于当前对象。", "EXPLORATORY" if ready else "BLOCKED",
            features=[first, second], sources=pages[first] + pages[second],
            steps=["选择两个合成对象或两个已登记页面；依次切换。", "独立录入各状态及先后预期，不能从当前显示反推。"],
            reasons=["静态路径不能证明存在可操作的状态切换。"]))
    seen_forms = set()
    for form in profile.get("forms", [])[:40]:
        form_key = [form.get("source_path"), form.get("line")]
        ident = fingerprint(form_key)
        if ident in seen_forms:
            continue
        seen_forms.add(ident)
        path = _path_hint(form.get("path"))
        features = [path] if path else [display_text(form.get("source_path"), 160) or "静态表单候选"]
        form_source = [_source_hint(form)]
        for category, steps, reason in (
            ("BOUNDARY", ["从批准规范登记最小值、最大值及相邻的合成输入。", "分别核对边界接受或拒绝的独立结果。"],
             "输入限制提示只是静态线索，不能确定业务边界。"),
            ("EMPTY_INVALID", ["仅在隔离环境清空一个明确字段或输入合成类型不匹配值。", "根据批准规则核对错误提示及不应保存的记录。"],
             "字段是否必填和拒绝形式须由独立规范确认。"),
            ("FORM_VALIDATION", ["人工确认控件唯一定位与安全输入；记录正常和异常样例。", "核对校验提示和提交结果。"],
             "未从源码推断有效业务值或批准结果。"),
            ("REPEAT_SUBMISSION", ["仅在授权合成实例重复同一提交。", "依据业务规则核对新增条数；记录所有请求及结果。"],
             "静态表单不能说明幂等；没有隔离及独立计数不得执行。"),
            ("PERSISTENCE", ["在隔离实例准备可清理的记录。", "提交后刷新，并核对预先批准的持久值。"],
             "响应成功不等同持久化；需要独立记录预期和清理步骤。"),
        ):
            rows.append(_row(project, category, [ident, category], CATEGORIES[category] + " · " + features[0],
                "为静态表单候选补足例子、定位与独立规则。", "EXPLORATORY" if ready else "BLOCKED",
                features=features, sources=form_source, preconditions=["确认表单、隔离与合成数据。"],
                steps=steps, reasons=[reason]))
        if len(seen_forms) >= 5:
            break
    api_rows = sorted(api_coverage.get("rows", []), key=lambda e: (
        0 if e.get("status") in {"NOT_TESTED", "UNKNOWN", "INCOMPLETE"} else 1, e["method"], e["path_template"]
    ))
    for entry in api_rows[:12]:
        path = _path_hint(entry["path_template"])
        if not path:
            continue
        method = entry["method"]
        source = [{"kind": "APPROVED_API_INVENTORY", "reference": entry["reference"],
                   "expected_value": False, "observed_status": entry["status"]}]
        needs_path = "{" in path
        blocked = needs_path or method not in READ_ONLY or not ready or entry["reason"] == "OUTSIDE_REGISTERED_TARGET_SCOPE"
        reasons = ["目录方法和路径不是 HTTP 状态或业务响应预期。"]
        if needs_path:
            reasons.append("缺少经批准的具体路径与合成参数。")
        if method not in READ_ONLY:
            reasons.append("写入方法只可进入另行授权的隔离测试，不由本入口执行。")
        rows.append(_row(project, "NORMAL", ["api", entry["reference"]], method + " " + path,
            "确认已登记接口的最小正常样例和独立结果。", "BLOCKED" if blocked else "EXPLORATORY",
            features=[method + " " + path], steps=["准备独立规范和合成输入。", "登记具体路径及预期状态或响应字段。"],
            sources=source, evidence=_api_refs(run_id, entry), reasons=reasons))
        if pages and method in READ_ONLY and not needs_path:
            page = next(iter(pages))
            rows.append(_row(project, "API_CONSISTENCY", ["page-api", page, entry["reference"]], "页面与接口字段一致性",
                "先确认页面确实依赖该接口，再对两侧使用同一独立预期。", "BLOCKED" if blocked else "EXPLORATORY",
                features=[page, method + " " + path], sources=source + pages[page],
                steps=["观察已授权页面的真实请求；确认字段映射。", "用独立预期分别核对页面和响应字段，不能互为真值。"],
                reasons=["此处只是候选组合，未验证调用或字段关系。"]))
            # A single suggestion avoids a Cartesian product and implied links.
            pages = {}
    calls = {}
    for call in profile.get("http_calls", [])[:80]:
        path = _path_hint(call.get("path"))
        if path and "{" not in path and call.get("method") in READ_ONLY:
            calls.setdefault(path, [_source_hint(call)])
    for entry in api_rows[:12]:
        path = _path_hint(entry["path_template"])
        if path and "{" not in path and entry["method"] in READ_ONLY:
            calls.setdefault(path, [{"kind": "APPROVED_API_INVENTORY", "reference": entry["reference"],
                                     "expected_value": False}])
    if calls:
        path = next(iter(calls))
        rows.append(_row(project, "FAST_REQUEST_ORDER", ["fast", path], "快速切换与晚到响应",
            "验证多次快速操作后 UI 只展示当前对象的状态。", "EXPLORATORY" if ready else "BLOCKED",
            features=[path], sources=calls[path], preconditions=["准备实际可能乱序、只含合成数据的隔离目标。"],
            steps=["快速选择不同的合成对象；记录请求发出和完成顺序。", "根据独立预期核对当前页面状态，不以响应先后认定根因。"],
            reasons=["候选路径不证明发生乱序；测试生成器不注入时序。"]))
        rows.append(_row(project, "NETWORK_FAILURE", ["net", path], "延迟、超时与失败恢复",
            "在授权隔离目标验证异常响应后的明确应用行为。", "BLOCKED",
            features=[path], sources=calls[path], preconditions=["独立准备无真实数据的受控故障环境。"],
            steps=["分别验证正常控制和预先定义的延迟/失败条件。", "观察错误反馈、重试与恢复。"],
            reasons=["此入口未实现网络错误/延迟注入，不把普通 HTTP 观测当作故障测试结果。"]))
    return rows


def _plan(project_id, revision, run_id):
    if run_id is not None and (not isinstance(run_id, str) or not _RUN_ID.fullmatch(run_id)):
        error(422, "INVALID_SCENARIO_RUN_ID", "请选择一个明确的运行标识。", "run_id")
    project = get_revision(project_id, revision)
    from .v2_runs import get_run
    run = get_run(run_id) if run_id is not None else None
    if run is not None and run.get("project_id") != project_id:
        error(409, "SCENARIO_RUN_PROJECT_MISMATCH", "不能以其他项目的运行生成场景。", "run_id")
    exact = run is not None and run.get("revision") == revision
    active_run_id = run_id if exact else None
    requirements = _inventory(project_id, revision)
    rule_map = {rule["reference"]: rule for rule in requirements}
    api_coverage = get_api_coverage(project_id, revision, active_run_id)
    cases = list_cases(project_id)
    existing = {c["rule_digest"]: c for c in reversed(cases) if is_generated_case(c) and c["review_state"] != "retired"}
    reg = _regressions(project, run if exact else None, cases)
    failure_refs = {ref for case in cases if any(h["existing_case"]["case_id"] == case["case_id"] for h in reg)
                    for ref in case["requirement_refs"] if isinstance(ref, str)}
    compiled, blocked, prose = _compile(project, requirements, api_coverage["rows"])
    conflicts = find_conflicts(compiled)
    rows = list(reg)
    seen = set()
    dedup = 0
    for candidate in sorted(compiled, key=lambda item: (item["category"], item["title"], item["requirement"])):
        key = candidate["signature"]
        if key in seen:
            dedup += 1
            continue
        seen.add(key)
        ref = candidate["requirement"]
        if key in conflicts:
            blocked.append((rule_map[ref], {"title": candidate["title"], "category": candidate["category"],
                "reason": "已批准样例对同一条件下的同一观察给出不同预期；请人工解决冲突。"}))
        else:
            rows.append(_approved_row(project, candidate, rule_map, existing, failure_refs))
    for rule, problem in blocked:
        rows.append(_row(project, problem["category"], [rule["reference"], problem["title"], problem["reason"]],
            problem["title"] or display_text(rule["title"]) or "修订独立预期", "补足条件后才能产生安全草稿。", "BLOCKED",
            features=[display_text(rule["title"])], reasons=[problem["reason"]],
            sources=[{"kind": "APPROVED_REQUIREMENT", "reference": rule["reference"]}]))
    for rule in prose:
        rows.append(_row(project, "NORMAL", ["prose", rule["reference"]], display_text(rule["title"]) or "人工规则",
            "从已批准的人工规则设计可重复的最小独立样例。", "EXPLORATORY",
            features=[display_text(rule["title"])], steps=["编写明确的测试步骤、定位和独立真值。"],
            expected=display_text(rule["expected"], 240), reasons=["不从自然语言猜测可执行数值；请提供结构化独立预期。"],
            sources=[{"kind": "APPROVED_REQUIREMENT_PROSE", "reference": rule["reference"]}]))
    profile = _profile(project)
    rows.extend(_opportunities(project, profile, api_coverage, active_run_id))
    by_id = {}
    for row in rows:
        by_id.setdefault(row["scenario_id"], row)
    dedup += len(rows) - len(by_id)
    ranked = sorted(by_id.values(), key=lambda row: (row["_rank"], row["risk"] != "HIGH", row["category"], row["title"], row["scenario_id"]))
    for row in ranked:
        del row["_rank"]
    visible = ranked[:_MAX_ROWS]
    counts = Counter(row["readiness"] for row in ranked)
    category_counts = Counter(row["category"] for row in ranked)
    categories = [{"category": key, "label": label, "count": category_counts[key],
                   "draft_ready": sum(row["category"] == key and row["readiness"] == "DRAFT_READY" for row in ranked),
                   "status": "HAS_SUGGESTIONS" if category_counts[key] else "NO_BOUND_SIGNAL"}
                  for key, label in CATEGORIES.items()]
    limitations = list(_LIMITATIONS)
    if run_id and not exact:
        limitations.append("所选运行不属于该项目快照；保留未知，不引用其证据。")
    if not profile:
        limitations.append("当前版本没有同源的 ProjectProfile；候选仅来自登记目标与批准登记表。")
    if len(ranked) > _MAX_ROWS:
        limitations.append(f"按优先级仅展示前 {_MAX_ROWS} 项；其余候选未逐项审看，未计作验收覆盖。")
    if not ranked:
        limitations.append("当前没有可绑定的场景信号；先导入可测试目标并登记独立需求。")
    plan = {"schema": _PLAN_SCHEMA, "project_id": project_id, "revision": revision,
            "content_digest": project["content_digest"], "run_id": run_id,
            "run_selection": ("EXACT_REVISION" if exact else ("RUN_REVISION_MISMATCH" if run_id else "NONE")),
            "model_calls": 0, "auto_execution": False, "scenarios": visible, "limitations": limitations,
            "counts": {key: counts[key] for key in ("DRAFT_READY", "EXISTING_CASE", "REGRESSION_SUGGESTED", "EXPLORATORY", "BLOCKED")},
            "total_ranked": len(ranked), "omitted": len(ranked)-len(visible), "deduplicated": dedup,
            "coverage_gaps": categories, "approved_requirement_count": len(requirements),
            "approved_api_count": api_coverage["counts"]["approved_total"],
            "profile_status": profile.get("status", "UNAVAILABLE"),
            "estimated_seconds_basis": "静态规划估算：启动与各动作/断言时限；非实测耗时。"}
    return {**plan, "preview_digest": fingerprint({"plan": plan, "target": target_digest(project)})}


@router.get("/projects/{project_id}/revisions/{revision}/scenarios")
def scenarios_route(project_id: str, revision: str, run_id: str | None = None):
    return _plan(project_id, revision, run_id)


@router.post("/projects/{project_id}/revisions/{revision}/scenarios/drafts", status_code=201)
def draft_route(project_id: str, revision: str, payload: dict = Body(...)):
    scenario_id, digest = payload.get("scenario_id"), payload.get("preview_digest")
    confirm = payload.get("confirm_isolated_target", False)
    if (set(payload) - {"scenario_id", "preview_digest", "run_id", "confirm_isolated_target"} or
            not isinstance(scenario_id, str) or not _ID.fullmatch(scenario_id) or
            not isinstance(digest, str) or not _DIGEST.fullmatch(digest) or type(confirm) is not bool):
        error(422, "INVALID_SCENARIO_DRAFT", "请选择预览中的具体场景、摘要和明确的隔离授权选项。")
    plan = _plan(project_id, revision, payload.get("run_id"))
    if plan["preview_digest"] != digest:
        error(409, "SCENARIO_PREVIEW_STALE", "需求、用例或证据已变化；请重新预览。")
    row = next((row for row in plan["scenarios"] if row["scenario_id"] == scenario_id), None)
    if row is None or row["readiness"] != "DRAFT_READY" or not row["draft"]:
        error(409, "SCENARIO_NOT_DRAFTABLE", "探索、受阻、重复或不存在的场景不能直接存为可审用例。")
    if row["confirm_isolated_target_required"] and confirm is not True:
        error(409, "SCENARIO_ISOLATED_TARGET_REQUIRED", "请明确确认服务是已授权、仅含合成数据的隔离实例。")
    return create_case(row["draft"], deduplicate_generated=True)


def validate_scenario_run(project, case):
    """Fail closed against stale, forged, conflicting or changed generated proof."""
    oracle = case["oracle_source"]
    if (oracle.get("kind") != GENERATED_KIND or case["project_id"] != project["project_id"] or
            oracle.get("revision") != project["revision"] or oracle.get("target_digest") != target_digest(project)):
        error(409, "SCENARIO_REVISION_MISMATCH", "生成用例只适用于其明确批准的项目快照。")
    requirements = _inventory(project["project_id"], project["revision"])
    if not any(rule["reference"] == oracle.get("reference") and rule["requirement_digest"] == oracle.get("requirement_digest")
               for rule in requirements):
        error(409, "SCENARIO_ORACLE_STALE", "生成用例引用的独立规则已过期、未批准或不属于快照。")
    compiled, _, _ = _compile(project, requirements, _approved_api(project["project_id"], project["revision"]))
    bad = find_conflicts(compiled)
    incoming = rule_digest(case)
    if not any(candidate["signature"] not in bad and candidate["definition"]["oracle_source"] == oracle
               and rule_digest(candidate["definition"]) == incoming for candidate in compiled):
        error(409, "SCENARIO_ORACLE_CHANGED", "独立样例、执行范围或冲突状态已变化；需要重新草拟与审核。")


def validate_scenario_review(conn, case):
    oracle = case["oracle_source"]
    revision = oracle.get("revision")
    if not isinstance(revision, str):
        error(409, "SCENARIO_ORACLE_CHANGED", "生成用例缺少绑定的固定项目版本。")
    project = _metadata(_lookup(conn, case["project_id"], revision))
    validate_scenario_run(project, case)
