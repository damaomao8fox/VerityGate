"""Deterministic, bounded scenario compilation from immutable operator oracles.

Static/profile findings and runtime results are intentionally not passed into
the compiler. They may prioritize opportunities, never supply expected values.
This module does not run a project, a model, a process, or a network request.
"""
from __future__ import annotations

import hashlib
import json
import math
import re
from collections import defaultdict

from fastapi import HTTPException

from .runtime_trace import SECRET, SENSITIVE_VALUE, safe_policy_path
from .v2_cases import validate_draft
from .v2_projects import validate_service_url

ORACLE_SCHEMA = "shipready.scenario-oracle/v1"
GENERATED_KIND = "shipready_scenario_v1"
CATEGORIES = {
    "NORMAL": "正常流程",
    "BOUNDARY": "边界值",
    "EMPTY_INVALID": "空值与异常输入",
    "FORM_VALIDATION": "表单校验",
    "REPEAT_SUBMISSION": "重复提交",
    "FAST_REQUEST_ORDER": "快速操作与请求完成顺序",
    "PERSISTENCE": "刷新与持久化",
    "STATE_SWITCH": "页面状态切换",
    "NETWORK_FAILURE": "网络延迟、超时与失败",
    "API_CONSISTENCY": "页面与接口一致性",
    "REGRESSION": "缺陷回归",
}
HIGH_RISK = frozenset({"REPEAT_SUBMISSION", "FAST_REQUEST_ORDER", "PERSISTENCE", "NETWORK_FAILURE", "REGRESSION"})
READ_ONLY = frozenset({"GET", "HEAD"})
_ACTIONS = frozenset({"open", "fill", "select", "click", "wait", "reload", "resize",
                      "read_table", "api", "observe", "wait_requests"})
_DOM_RESULTS = frozenset({"text", "money_cents", "row_count", "persisted_text", "repeated_submission"})
_TEMPLATE_KEY = re.compile(r"[a-z][a-z0-9_]{0,39}\Z")
_BENIGN_SCOPE_LIMITATION = "仅在已授权、仅含合成数据的隔离服务实例；程序无法独立证明服务数据隔离。"
_STOP = object()


class TemplateError(ValueError):
    """A safe, localized reason a requirement cannot produce a case."""


def fingerprint(payload) -> str:
    raw = json.dumps(payload, ensure_ascii=True, allow_nan=False, sort_keys=True,
                     separators=(",", ":")).encode("ascii")
    return hashlib.sha256(raw).hexdigest()


def target_digest(project: dict) -> str:
    return fingerprint({key: project.get(key) for key in (
        "project_id", "revision", "mode", "content_digest", "entry_url", "asset_root", "service"
    )})


def display_text(value, limit=180) -> str:
    """Preview only; do not copy possible secret values from metadata."""
    if not isinstance(value, str):
        return ""
    value = SENSITIVE_VALUE.sub("[已隐去]", value)
    return "".join(c if c.isprintable() else " " for c in value).strip()[:limit]


def _check(condition, message):
    if not condition:
        raise TemplateError(message)


def _clean(value, depth=0) -> bool:
    """Bound simple synthetic criteria and reject obvious private data markers."""
    if depth > 4:
        return False
    if value is None or type(value) is bool:
        return True
    if type(value) is int:
        return abs(value) <= 10**12
    if type(value) is float:
        return math.isfinite(value) and abs(value) <= 10**12
    if isinstance(value, str):
        return len(value) <= 300 and all(c.isprintable() for c in value) and not SENSITIVE_VALUE.search(value)
    if isinstance(value, list):
        return len(value) <= 24 and all(_clean(item, depth+1) for item in value)
    if isinstance(value, dict):
        return len(value) <= 24 and all(isinstance(key, str) and bool(key) and len(key) <= 100
            and all(c.isprintable() for c in key) and not SECRET.search(key) and _clean(item, depth+1)
            for key, item in value.items())
    return False


def _title(value, fallback=None):
    if value is None and fallback is not None:
        return fallback
    _check(isinstance(value, str) and 1 <= len(value.strip()) <= 65 and _clean(value),
           "模板或样例名称须是简短文字，不得包含敏感值。")
    return value.strip()


def _dict(value, allowed, reason, required=()):
    _check(isinstance(value, dict) and not set(value) - set(allowed) and set(required) <= set(value), reason)
    return value


def _list(value, low, high, reason):
    _check(isinstance(value, list) and low <= len(value) <= high, reason)
    return value


def _unique_json(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate")
        result[key] = value
    return result


def _no_nonfinite(_):
    raise ValueError("nonfinite")


def _oracle(expected):
    if not isinstance(expected, str) or not expected.lstrip().startswith("{"):
        return None
    try:
        data = json.loads(expected, object_pairs_hook=_unique_json, parse_constant=_no_nonfinite)
    except (ValueError, RecursionError, OverflowError):
        if ORACLE_SCHEMA in expected:
            raise TemplateError("结构化独立预期不是有效的唯一键 JSON。") from None
        return None
    if not isinstance(data, dict) or data.get("schema") != ORACLE_SCHEMA:
        return None
    _dict(data, {"schema", "plans"}, "独立预期文档含未知字段或缺少模板。", ("schema", "plans"))
    return _list(data["plans"], 1, 3, "每条独立规则须明确 1–3 组模板。")


def _substitute(raw, field, inputs, used):
    key = field + "_from"
    slot = raw.pop(key, _STOP)
    if slot is _STOP:
        return
    _check(field not in raw and isinstance(slot, str) and bool(_TEMPLATE_KEY.fullmatch(slot)) and slot in inputs,
           "值绑定须引用唯一明确的样例字段，不能同时登记字面值或缺省。")
    used.add(slot)
    raw[field] = inputs[slot]


def _safe_locator(row):
    for key in ("test_id", "target_id"):
        value = row.get(key)
        _check(value is None or (isinstance(value, str) and _clean(value) and not SECRET.search(value)),
               "生成用例不允许敏感定位。")
    target = row.get("target")
    if target is None:
        return
    if isinstance(target, str):
        _check(_clean(target) and not SECRET.search(target), "生成用例不允许敏感定位。")
        return
    _check(isinstance(target, dict) and all(isinstance(item, str) and _clean(item) and not SECRET.search(item)
                                           for item in target.values()), "生成用例不允许敏感定位。")


def _case_parts(plan, vector):
    steps_in = _list(plan.get("steps"), 1, 16, "每组需 1–16 个显式有限步骤。")
    assertions_in = _list(plan.get("assertions"), 1, 12, "每组需 1–12 个独立断言。")
    inputs, outputs = vector.get("inputs", {}), vector.get("expected", {})
    for vals in (inputs, outputs):
        _check(isinstance(vals, dict) and len(vals) <= 16 and all(
            _TEMPLATE_KEY.fullmatch(key) and not SECRET.search(key) and _clean(item)
            for key, item in vals.items()), "样例字段必须有限、明确、无敏感值。")
    input_used, output_used = set(), set()
    steps, assertions = [], []
    for raw in steps_in:
        _check(isinstance(raw, dict), "步骤必须是对象。")
        row = raw.copy()
        action = row.get("action")
        _check(isinstance(action, str) and action in _ACTIONS, "生成器不支持此动作类型。")
        _check("value_from" not in row or action in {"fill", "select"}, "只能绑定填值或选项。")
        _check("path_from" not in row or action in {"open", "api"}, "只能绑定打开或 API 的路径。")
        _substitute(row, "value", inputs, input_used)
        _substitute(row, "path", inputs, input_used)
        _safe_locator(row)
        _check("value" not in row or _clean(row["value"]), "步骤值超过安全合成样例预算。")
        _check("path" not in row or safe_policy_path(row["path"]), "路径必须是无查询、无凭据的安全绝对路径。")
        if action == "wait":
            _check("value" not in row, "用例等待只确认可见，业务值须写为带独立预期的单独断言。")
        steps.append(row)
    for raw in assertions_in:
        _check(isinstance(raw, dict), "独立断言必须是对象。")
        row = raw.copy()
        _substitute(row, "expected", outputs, output_used)
        _safe_locator(row)
        _check("expected" in row and _clean(row["expected"]), "每条断言必须明确、独立给定预期，不能使用默认值。")
        if row.get("kind") in ("visible", "no_overflow"):
            _check(type(row["expected"]) is bool, "可见性或视口预期必须明确为 true 或 false。")
        if row.get("kind") == "api_status":
            _check(type(row["expected"]) is int and 100 <= row["expected"] <= 599, "HTTP 状态预期必须是明确的合法状态码。")
        field = row.get("field")
        if field is not None:
            _check((isinstance(field, str) and bool(field) and not SECRET.search(field) and _clean(field)) or (
                isinstance(field, list) and bool(field) and all(
                    (type(key) is int and 0 <= key <= 5000) or
                    (isinstance(key, str) and bool(key) and not SECRET.search(key) and _clean(key))
                    for key in field)), "接口断言不能读取敏感字段。")
        assertions.append(row)
    _check(input_used == set(inputs) and output_used == set(outputs), "样例中有未使用的输入或预期字段。")
    return steps, assertions


def _path_in_snapshot(project, path):
    root = (project.get("asset_root") or "").strip("/")
    rel = path.lstrip("/")
    prefix = root + "/" if root else ""
    allowed = {entry["path"] for entry in project["files"] if isinstance(entry.get("path"), str)}
    candidate = (project.get("entry") if not rel else prefix + rel + ("index.html" if rel.endswith("/") else ""))
    return isinstance(candidate, str) and candidate in allowed and candidate.lower().endswith((".html", ".htm"))


def _approved_endpoint(api_rows, method, path):
    from .v2_api_coverage import _match
    hits = [row for row in api_rows if row["method"] == method and _match(row["path_template"], path)]
    return hits[0] if len(hits) == 1 else None


def _bounds(definition, category, project, api_rows):
    """Validate execution scope and realistic supported category semantics."""
    steps, assertions = definition["steps"], definition["assertions"]
    actions = [s["action"] for s in steps]
    mode = project.get("mode")
    service = project.get("service") or {}
    endpoints = []
    _check(project.get("can_run") is True and mode in {"static", "service", "combined"},
           "当前快照没有已登记可验收的目标。请先准备构建产物或隔离服务。")
    if mode != "static":
        _check(service.get("authorized") is True, "服务目标未明确授权。")
        _check(set(service.get("allowed_methods") or ()) <= READ_ONLY,
               "现有服务允许写操作。请为生成器单独登记仅 GET/HEAD 的隔离服务；写入场景留作人工隔离测试。")
    if mode == "static":
        _check(project.get("source_binding") == "verified", "静态快照缺少明确的源码/执行版本绑定。")
    uses_browser = any(s["action"] != "api" for s in steps)
    if uses_browser:
        _check(actions[0] == "open", "浏览器场景必须从已登记页面开始。")
    for step in steps:
        action = step["action"]
        if mode == "static":
            _check(action != "api", "静态快照没有已授权的真实 API 实例。")
            if action == "open" and step.get("path") is not None:
                _check(_path_in_snapshot(project, step["path"]), "页面路径未对应到当前快照的静态页面。")
        elif action in {"open", "api", "wait_requests"}:
            if action == "wait_requests":
                path = step["value"]["path"]
                method = step["value"].get("method") or "GET"
            else:
                path = step.get("path") or service.get("path_prefix", "/")
                method = step.get("method", "GET")
            _check(method in READ_ONLY, "生成器只允许已登记的只读 HTTP 方法。")
            try:
                validate_service_url(project, service["base_url"] + path, method)
            except HTTPException:
                raise TemplateError("步骤路径或方法不在当前隔离服务的授权范围。") from None
            if action == "api":
                entry = _approved_endpoint(api_rows, method, path)
                _check(entry is not None, "具体只读 API 未唯一关联到当前快照的已批准接口目录。")
                endpoints.append(entry["reference"])
    for assertion in assertions:
        prefix = actions
        if assertion.get("step_id") is not None:
            end = next(i for i, step in enumerate(steps) if step["step_id"] == assertion["step_id"])
            prefix = actions[:end+1]
        kind = assertion["kind"]
        _check((kind.startswith("api_") and "api" in prefix) or
               (not kind.startswith("api_") and "open" in prefix and kind not in {"csv_header", "csv_rows"}),
               "断言之前缺少对应、受支持的浏览器或 HTTP 步骤。")
        _check(kind != "persisted_text" or "reload" in prefix, "持久化断言须在明确刷新之后。")
        _check(kind != "repeated_submission" or _repeated_click(steps[:len(prefix)]), "重复提交断言须在同一目标重复点击之后。")
    if category in {"BOUNDARY", "EMPTY_INVALID", "FORM_VALIDATION"}:
        _check(any(a in {"fill", "select", "api"} for a in actions), "此场景缺少明确的实际输入变体。")
    if category == "FORM_VALIDATION":
        _check(any(a in {"fill", "select"} for a in actions), "表单校验需要明确定位的表单操作。")
    if category == "REPEAT_SUBMISSION":
        _check(mode == "static" and _repeated_click(steps) and any(
            a["kind"] == "repeated_submission" for a in assertions),
            "重复提交需离线静态合成环境、同一目标的重复操作和独立提交次数断言。")
    if category == "FAST_REQUEST_ORDER":
        waits = [i for i, s in enumerate(steps) if s["action"] == "wait_requests" and s["value"]["count"] >= 2]
        _check(bool(waits) and actions.count("click") + actions.count("select") >= 2 and any(
            a["kind"] in _DOM_RESULTS and (not a.get("step_id") or next(
                i for i, s in enumerate(steps) if s["step_id"] == a["step_id"]) >= waits[-1])
            for a in assertions), "快速操作需至少两个操作、等待真实请求完成和等待后的独立状态断言。")
    if category == "PERSISTENCE":
        _check("reload" in actions and any(a["kind"] == "persisted_text" for a in assertions),
               "持久化用例需刷新并核对明确的独立持久文本。")
    if category == "STATE_SWITCH":
        switches = {(s["action"], fingerprint(s.get("target")), fingerprint(s.get("value")))
                    for s in steps if s["action"] in {"click", "select"}}
        _check(len(switches) >= 2, "状态切换需要至少两个明确、不同的切换操作。")
    if category == "NETWORK_FAILURE":
        raise TemplateError("此入口暂不注入网络延迟、超时或故障；必须单独准备授权隔离实验。")
    if category == "API_CONSISTENCY":
        http = [a["expected"] for a in assertions if a["kind"] == "api_field"]
        dom = [a["expected"] for a in assertions if a["kind"] in _DOM_RESULTS]
        _check(any(type(a) in {str, int} and type(b) in {str, int} and str(a) == str(b)
                   for a in http for b in dom),
               "页面/API 一致性需对两侧分别断言同一独立文本或整数预期，不能互抄实测值。")
    return sorted(set(endpoints))


def _repeated_click(steps):
    targets = [fingerprint(s["target"]) for s in steps if s["action"] == "click"]
    return len(targets) != len(set(targets))


def _ordinal_semantics(definition):
    steps = definition["steps"]
    ordinals = {s["step_id"]: i for i, s in enumerate(steps)}
    clean_steps = [{k: v for k, v in s.items() if k != "step_id"} for s in steps]
    checks = [{**{k: v for k, v in a.items() if k not in {"assertion_id", "step_id"}},
               "after_step": ordinals.get(a.get("step_id"), len(steps)-1)}
              for a in definition["assertions"]]
    return clean_steps, checks


def signatures(definition):
    """Return equal-observation identity and full behavior identity.

    Local step/assertion ID aliases and title do not change case behavior.
    Preconditions are included since the same operations can be distinct
    when applied to independently documented fixture states.
    """
    steps, checks = _ordinal_semantics(definition)
    base = {"steps": steps, "preconditions": sorted(set(definition["preconditions"]))}
    slots = {fingerprint({k: v for k, v in check.items() if k not in {"expected", "timeout_ms"}}):
             fingerprint(check["expected"]) for check in checks}
    exact = fingerprint({**base, "checks": sorted(fingerprint(check) for check in checks)})
    return fingerprint(base), exact, slots


def _case(rule, plan, vector, project, api_rows):
    name = _title(plan.get("name"))
    label = _title(vector.get("name"))
    category = vector.get("category")
    _check(isinstance(category, str) and category in CATEGORIES, "样例须明确一个受支持的场景分类。")
    steps, assertions = _case_parts(plan, vector)
    preconditions = _list(plan.get("preconditions", []), 0, 5, "前置条件须为有限人工描述。")
    _check(all(isinstance(v, str) and bool(v.strip()) and _clean(v) for v in preconditions),
           "前置条件须是简短、非敏感合成说明。")
    cleanup = plan.get("cleanup", "只使用隔离的浏览器上下文及授权合成目标；不修改原工程。")
    _check(isinstance(cleanup, str) and _clean(cleanup), "清理边界说明无效。")
    if project.get("mode") in {"service", "combined"}:
        preconditions = [*preconditions, _BENIGN_SCOPE_LIMITATION]
    title = name + " / " + label
    definition = validate_draft({"project_id": project["project_id"], "title": title,
        "requirement_refs": [rule["reference"]], "preconditions": preconditions, "steps": steps,
        "assertions": assertions, "cleanup": cleanup})
    endpoints = _bounds(definition, category, project, api_rows)
    base, signature, slots = signatures(definition)
    _check(len(slots) == len(definition["assertions"]), "同一检查位置的断言不可重复或互相矛盾。")
    # Case approval metadata binds the compiled definition, not title or a
    # digest supplied by the frontend. API coverage references are pinned too.
    stamp = {"kind": GENERATED_KIND, "source": "人工已批准的结构化独立预期",
             "reference": rule["reference"], "requirement_digest": rule["requirement_digest"],
             "revision": project["revision"], "target_digest": target_digest(project),
             "api_refs": endpoints, "category": category}
    stamp["scenario_signature"] = fingerprint({**definition, "title": "", "oracle_source": stamp})
    definition["oracle_source"] = stamp
    return {"category": category, "title": title, "definition": definition, "requirement": rule["reference"],
            "base": base, "signature": signature, "slots": slots, "api_refs": endpoints}


def _range_vectors(plan):
    """Generate adjacent integer probes from explicit inclusive business bounds.

    A DOM min/max attribute is not an oracle. Both accepted and rejected
    expected outcomes must be supplied in the independently approved rule.
    """
    spec = _dict(plan["integer_range"], {"input", "min", "max", "accepted", "rejected", "empty", "fixed_inputs"},
                 "整数范围字段无效。", ("input", "min", "max", "accepted", "rejected"))
    slot, low, high = spec["input"], spec["min"], spec["max"]
    fixed = spec.get("fixed_inputs", {})
    ok, bad = spec["accepted"], spec["rejected"]
    _check(isinstance(slot, str) and bool(_TEMPLATE_KEY.fullmatch(slot)) and
           type(low) is int and type(high) is int and -100000 <= low <= high <= 100000,
           "整数范围必须明确输入变量及合成数据的闭区间（±100000 内）。")
    _check(isinstance(fixed, dict) and slot not in fixed and isinstance(ok, dict) and isinstance(bad, dict)
           and bool(ok) and set(ok) == set(bad) and fingerprint(ok) != fingerprint(bad),
           "整数范围须给出不同的接受/拒绝预期，且不能覆盖范围变量。")
    if "empty" in spec:
        _check(isinstance(spec["empty"], dict) and set(spec["empty"]) == set(ok), "空值断言也必须明确独立预期。")
    _check(any(isinstance(step, dict) and step.get("value_from") == slot and step.get("action") in {"fill", "select"}
               for step in _list(plan.get("steps"), 1, 16, "样例需要一个可绑定的表单操作。")),
           "范围输入只能绑定到明确的合成表单控件，不能拼接 API 路径。")
    examples = [("下界外", low-1, "BOUNDARY", bad), ("下界", low, "BOUNDARY", ok)]
    if high-low > 1:
        examples.append(("区间内控制", (low+high)//2, "NORMAL", ok))
    if high != low:
        examples.append(("上界", high, "BOUNDARY", ok))
    examples.append(("上界外", high+1, "BOUNDARY", bad))
    if "empty" in spec:
        examples.append(("空值", "", "EMPTY_INVALID", spec["empty"]))
    return [{"name": name, "category": category, "inputs": {**fixed, slot: str(value)}, "expected": wanted}
            for name, value, category, wanted in examples]


def compile_rule(rule, project, api_rows):
    """Compile separately; one bad vector never makes its siblings executable by guessing."""
    if (rule.get("review_state") != "approved" or rule.get("project_id") != project["project_id"] or
            rule.get("revision") != project["revision"] or rule.get("unknowns") or rule.get("conflicts")):
        return [], []
    contract=rule.get("oracle_contract")
    if contract:
        from .oracle_manifest import CASE_COMPARATOR
        if contract.get("comparator_id")!=CASE_COMPARATOR or set(contract.get("required_evidence",[]))-{"functional_assertion","client_trigger"}:
            return [], [{"title":display_text(rule.get("title")),"category":"REPEAT_SUBMISSION",
                "reason":"已批准独立写入/回读不变量仍缺核验的隔离执行及独立证据通道；不生成普通通过/失败断言。"}]
    try:
        plans = _oracle(rule.get("expected"))
    except TemplateError as exc:
        return [], [{"title": display_text(rule.get("title")), "category": "NORMAL", "reason": str(exc)}]
    if plans is None:
        return [], []
    found, blocked = [], []
    for plan in plans:
        try:
            _dict(plan, {"name", "steps", "assertions", "vectors", "integer_range", "preconditions", "cleanup"},
                  "模板字段无效。", ("name", "steps", "assertions"))
            _check(("vectors" in plan) != ("integer_range" in plan), "模板须选择独立样例或批准的整数范围之一。")
            vectors = (_list(plan["vectors"], 1, 6, "模板须包含 1–6 个独立样例。") if "vectors" in plan
                       else _range_vectors(plan))
        except TemplateError as exc:
            blocked.append({"title": display_text(rule.get("title")), "category": "NORMAL", "reason": str(exc)})
            continue
        for vector in vectors:
            try:
                _dict(vector, {"name", "category", "inputs", "expected"}, "样例字段无效。", ("name", "category"))
                found.append(_case(rule, plan, vector, project, api_rows))
            except (TemplateError, HTTPException) as exc:
                category = vector.get("category") if isinstance(vector, dict) else None
                blocked.append({"title": display_text(vector.get("name")) if isinstance(vector, dict) else "",
                                "category": category if isinstance(category, str) and category in CATEGORIES else "NORMAL",
                                "reason": str(exc) if isinstance(exc, TemplateError) else "动作、定位或断言不符合既有用例执行契约。"})
    return found, blocked


def find_conflicts(compiled):
    """Flag exact same declared setup and check with incompatible criteria.

    This narrow check does not infer the meaning of prose preconditions or
    whether two semantically different selectors identify the same element.
    """
    lookups = defaultdict(lambda: defaultdict(set))
    for row in compiled:
        for slot, expected in row["slots"].items():
            lookups[(row["base"], slot)][expected].add(row["signature"])
    return {signature for expected in lookups.values() if len(expected) > 1
            for signatures_group in expected.values() for signature in signatures_group}
