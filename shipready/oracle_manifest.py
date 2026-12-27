"""Frozen independent oracle metadata for the existing reviewed-case lane.

No target calls or executable requirement expressions. Explicit new contracts
are fail-closed, while legacy requirements and manual cases retain their
original execution/review semantics and are labelled as unbound audit inputs.
"""
from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from .v2_common import error, new_id, utc_now

CONTRACT_SCHEMA = "shipready.oracle-contract/v1"
MANIFEST_SCHEMA = "OracleManifest/v1"
SCOPE_SCHEMA = "shipready.oracle-scope/v1"
CASE_COMPARATOR = "shipready.case_assertions"
OPERATION_COMPARATOR = "shipready.operation_key_uniqueness"
_SOURCE_KINDS = {"approved_spec", "independent_manual_vector", "independent_reference_calculation", "business_invariant"}
_ALIAS = re.compile(r"[A-Za-z][A-Za-z0-9_.-]{0,63}\Z")
_SHA = re.compile(r"[0-9a-f]{64}\Z")
_OPERATION_KEY = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,63}\Z")
_CATEGORIES = {"functional_assertion", "client_trigger", "independent_readback", "detail_readback"}
_OPERATION_REQUIRED = {"client_trigger", "independent_readback", "detail_readback"}


def digest(value: Any) -> str:
    encoded = json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")
    return hashlib.sha256(encoded).hexdigest()


def _check(condition, detail, field="oracle_contract"):
    if not condition:
        error(422, "INVALID_ORACLE_CONTRACT", detail, field)


def approver_alias(value):
    _check(isinstance(value, str) and bool(_ALIAS.fullmatch(value)),
           "审批者只能提供短小本地别名（不是账户或凭据）。","approver_ref")
    return value


def normalize_contract(raw):
    if raw is None:
        return None
    fields = {"schema", "source_kind", "comparator_id", "comparator_version", "required_evidence",
              "unit", "precision", "timezone", "operation_key", "allowed_delay_ms"}
    _check(isinstance(raw, dict) and not set(raw)-fields and raw.get("schema")==CONTRACT_SCHEMA,
           "未知独立预期契约版本或字段。")
    source, comparator = raw.get("source_kind"), raw.get("comparator_id")
    _check(isinstance(source,str) and source in _SOURCE_KINDS,
           "独立预期仅接受人工确认的规范、独立样例、参考计算或业务不变量，不能引用待测实测或 AI 作为真值。")
    _check(isinstance(comparator, str) and comparator in {CASE_COMPARATOR, OPERATION_COMPARATOR} and
           type(raw.get("comparator_version")) is int and raw["comparator_version"]==1, "未登记比较器或版本。")
    required = raw.get("required_evidence")
    _check(isinstance(required,list) and bool(required) and len(required)<=4 and
           all(isinstance(item,str) and item in _CATEGORIES for item in required) and
           len(set(required))==len(required), "必须指定有限、已登记的必需证据种类。")
    _check("functional_assertion" in required if comparator==CASE_COMPARATOR else
           source=="business_invariant" and _OPERATION_REQUIRED <= set(required),
           "已登记比较器缺少独立断言或操作键触发、详情和独立回读证据。")
    unit, precision, timezone, delay = (raw.get(k) for k in ("unit","precision","timezone","allowed_delay_ms"))
    _check(unit is None or isinstance(unit,str) and 1<=len(unit)<=40 and all(c.isprintable() for c in unit),
           "单位须为简短文字。")
    _check(precision is None or type(precision) is int and 0<=precision<=12,"精度必须为 0–12；仅作为批准元数据，不自动舍入。")
    _check(timezone is None or isinstance(timezone,str) and len(timezone)<=64 and
           bool(re.fullmatch(r"(?:UTC|[A-Za-z_]+(?:/[A-Za-z0-9_+-]+)+)",timezone)),
           "时区须明确为 UTC 或规范时区名；不自动转换实际值。")
    _check(delay is None or type(delay) is int and 0<=delay<=60000,"允许延迟须为 0–60000 毫秒。")
    result={**{k:raw[k] for k in ("schema","source_kind","comparator_id","comparator_version")},
            "required_evidence":sorted(required),"unit":unit,"precision":precision,"timezone":timezone,
            "allowed_delay_ms":delay}
    if comparator==OPERATION_COMPARATOR:
        op=raw.get("operation_key")
        keys=("same_key","new_key")
        _check(isinstance(op,dict) and set(op)=={"same_key","new_key","initial_count","after_duplicate_count","after_new_key_count"},
               "操作键不变量须明确两个合成键及预先批准的数量。")
        _check(all(isinstance(op[k],str) and _OPERATION_KEY.fullmatch(op[k]) for k in keys)
               and op["same_key"]!=op["new_key"],"需登记同一意图的键与另一个独立合成键。")
        _check(all(type(op[k]) is int and op[k]==v for k,v in (
            ("initial_count",0),("after_duplicate_count",1),("after_new_key_count",1))),
            "此版本只支持预先独立批准的 0→同键唯一记录→新键另建一条语义。")
        _check(delay is not None,"操作键须预先指定独立状态读取允许延迟。")
        result["operation_key"]={k:op[k] for k in sorted(op)}
    else:
        _check("operation_key" not in raw,"普通断言不能冒充操作键不变量。")
        _check(delay is None,"普通精确断言的等待上限由已批准用例 timeout_ms 支持；独立状态回读窗口须使用专门通道。")
    return result


def validate_contract_approval(requirement, reviewer):
    contract=requirement.get("oracle_contract")
    if contract is None:
        return
    approver_alias(reviewer)
    if contract["comparator_id"]==CASE_COMPARATOR:
        from .scenario_generation import _oracle, TemplateError
        try:
            structured=_oracle(requirement.get("expected"))
        except TemplateError:
            structured=None
        _check(bool(structured),"显式机器绑定规则须提供 shipready.scenario-oracle/v1 独立预期样例。","expected")


def ensure_review_schema(conn):
    conn.execute("""CREATE TABLE IF NOT EXISTS v2_oracle_review_receipts(
        receipt_id TEXT PRIMARY KEY, project_id TEXT NOT NULL, requirement_id TEXT NOT NULL,
        requirement_version INTEGER NOT NULL, revision TEXT NOT NULL, review_state TEXT NOT NULL,
        requirement_digest TEXT NOT NULL, source_digest TEXT NOT NULL, approver_ref TEXT NOT NULL,
        recorded_at TEXT NOT NULL, UNIQUE(project_id, requirement_id, requirement_version, review_state))""")


def _table(conn, name):
    return conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",(name,)).fetchone() is not None


def _receipt(conn, rule):
    if not _table(conn,"v2_oracle_review_receipts"):
        return None
    row=conn.execute("""SELECT * FROM v2_oracle_review_receipts WHERE project_id=? AND requirement_id=?
        AND requirement_version=? AND review_state='approved'""",(rule["project_id"],rule["requirement_id"],rule["requirement_version"])).fetchone()
    if row is None:
        return None
    value=dict(row)
    if (value["revision"]!=rule["revision"] or value["requirement_digest"]!=rule["requirement_digest"] or
            value["source_digest"]!=digest(rule["source"]) or not _ALIAS.fullmatch(value["approver_ref"])):
        return None
    return value


def append_review_receipt(conn, rule, reviewer, state, recorded_at):
    if not rule.get("oracle_contract"):
        return
    approver_alias(reviewer)
    ensure_review_schema(conn)
    conn.execute("""INSERT INTO v2_oracle_review_receipts VALUES (?,?,?,?,?,?,?,?,?,?)""",
        (new_id("orreview"),rule["project_id"],rule["requirement_id"],rule["requirement_version"],rule["revision"],
         state,rule["requirement_digest"],digest(rule["source"]),reviewer,recorded_at))


def _verify_rule(rule):
    from .v2_knowledge import _FIELDS, _digest
    try:
        definition={k:rule[k] for k in _FIELDS if k in rule}
        return _digest(definition)==rule["requirement_digest"]
    except Exception:
        return False


def _rules(conn, project_id, revision):
    if not _table(conn,"v2_knowledge_requirements"):
        return []
    from .v2_knowledge import _view
    # Latest visible and latest reviewed, not all historical document bodies.
    return [_view(row) for row in conn.execute("""SELECT * FROM v2_knowledge_requirements t
        WHERE project_id=? AND revision=? AND (
            requirement_version=(SELECT MAX(requirement_version) FROM v2_knowledge_requirements n
                WHERE n.project_id=t.project_id AND n.revision=t.revision AND n.requirement_id=t.requirement_id)
            OR requirement_version=(SELECT MAX(requirement_version) FROM v2_knowledge_requirements n
                WHERE n.project_id=t.project_id AND n.revision=t.revision AND n.requirement_id=t.requirement_id
                    AND n.review_state IN ('approved','retired')))
        ORDER BY requirement_id,requirement_version DESC""",(project_id,revision))]

def _active(rows):
    latest={}
    for row in rows:
        if row["review_state"] in {"approved","retired"}:
            latest.setdefault((row["requirement_id"],row["revision"]),row)
    return {row["reference"]:row for row in latest.values() if row["review_state"]=="approved"}


def _case_refs(case):
    from .v2_knowledge import parse_requirement_ref, requirement_reference
    return {requirement_reference(*ref) for raw in case.get("requirement_refs",[])
            if (ref:=parse_requirement_ref(raw)) is not None}


def _generated(case, rule):
    oracle=case.get("oracle_source")
    return (isinstance(oracle,dict) and oracle.get("kind")=="shipready_scenario_v1" and
        oracle.get("reference")==rule["reference"] and oracle.get("revision")==rule["revision"] and
        oracle.get("requirement_digest")==rule["requirement_digest"])


def _explicit_guard(conn, case, revision=None):
    # Finite owner Enter intent must never fall through to the ordinary strict
    # browser or API replay, even if it somehow came from a legacy definition.
    if any(step.get("action")=="enter" for step in case.get("steps",[]) if isinstance(step,dict)):
        error(409,"ORACLE_EVIDENCE_LANE_UNAVAILABLE","回车提交只能在经批准的独立业主执行通道运行。")
    if not _table(conn,"v2_knowledge_requirements"):
        return
    from .v2_knowledge import parse_requirement_ref, _view
    for ref in _case_refs(case):
        ident,version=parse_requirement_ref(ref)
        item=conn.execute("""SELECT * FROM v2_knowledge_requirements WHERE project_id=? AND requirement_id=?
             AND requirement_version=?""",(case["project_id"],ident,version)).fetchone()
        if item is None:
            continue
        rule=_view(item)
        if not rule.get("oracle_contract"):
            continue
        contract=rule["oracle_contract"]
        active=conn.execute("""SELECT review_state,requirement_version FROM v2_knowledge_requirements
              WHERE project_id=? AND revision=? AND requirement_id=? AND review_state IN ('approved','retired')
              ORDER BY requirement_version DESC LIMIT 1""",(case["project_id"],rule["revision"],ident)).fetchone()
        if (active is None or active["review_state"]!="approved" or active["requirement_version"]!=version or
                (revision is not None and rule["revision"]!=revision) or not _verify_rule(rule) or not _receipt(conn,rule)):
            error(409,"ORACLE_CONTRACT_STALE","显式独立预期来源、版本或批准回执失效；不得启动或批准。")
        if contract["comparator_id"]!=CASE_COMPARATOR or set(contract["required_evidence"])-{"functional_assertion","client_trigger"}:
            error(409,"ORACLE_EVIDENCE_LANE_UNAVAILABLE","独立回读或操作键证据需要另行核验的隔离执行通道。")
        if not _generated(case,rule):
            error(409,"ORACLE_CASE_NOT_BOUND","显式机器规则须从已批准独立样例生成固定用例；人工映射不能替代真值。")


def validate_case_oracle(conn, case):
    """Approval-time hook; caller owns its existing write transaction.
    Only concrete local startup bindings can authorize an owner operation.
    All ordinary generated/manual case paths retain the original checks.
    """
    refs=_case_refs(case)
    owner_enter=any(step.get("action")=="enter" for step in case.get("steps",[]) if isinstance(step,dict))
    if not refs and not owner_enter:
        return
    if len(refs)==1 and _table(conn,"v2_knowledge_requirements"):
        from .v2_knowledge import parse_requirement_ref, _view
        ident,version=parse_requirement_ref(next(iter(refs)))
        row=conn.execute("SELECT * FROM v2_knowledge_requirements WHERE project_id=? AND requirement_id=? AND requirement_version=?",
                         (case["project_id"],ident,version)).fetchone()
        if row is not None:
            rule=_view(row)
            if (rule.get("oracle_contract") or {}).get("comparator_id")==OPERATION_COMPARATOR:
                try:
                    from .qualified_owner_context import OwnerBindings,current_owner_bindings
                    from .v2_projects import _lookup,_metadata
                    bindings=current_owner_bindings()
                    if type(bindings) is OwnerBindings:
                        project=_metadata(_lookup(conn,case["project_id"],rule["revision"]))
                        validate_qualified_operation_case(conn,project,case,owner_runtime=bindings.owner_runtime)
                        return
                except ImportError:
                    pass
    # Only the concrete qualified branch above may approve an Enter intent;
    # no free-text/manual/AI or other comparator reference is sufficient.
    if owner_enter:
        error(409,"ORACLE_EVIDENCE_LANE_UNAVAILABLE","回车意图只能由已登记的独立业主执行器核验批准。")
    _explicit_guard(conn,case)

def execution_target_digest(project):
    from importlib.util import find_spec
    if find_spec(__package__+".execution_plan") is not None:
        from .execution_plan import target_digest
        return target_digest(project)
    # Identical ExecutionPlan/v1 contract for isolated role03 source testing before integration.
    service=project.get("service") or {}
    payload={k:project.get(k) for k in ("project_id","revision","content_digest","mode","entry","asset_root","entry_url","source_binding","can_run")}
    payload["service"]={k:service.get(k) for k in ("base_url","path_prefix","allowed_methods","authorized","backend_trace_authorized")} if service else None
    return hashlib.sha256(json.dumps(payload,sort_keys=True,separators=(",",":"),ensure_ascii=False,allow_nan=False).encode("utf-8")).hexdigest()


def _execution_plans(project,cases,execution_plans):
    plans={}
    selected={(c["case_id"],c["case_version"]):c for c in cases}
    if execution_plans is None:
        return plans
    _check(isinstance(execution_plans,list),"执行计划必须为固定列表。")
    target=execution_target_digest(project)
    for plan in execution_plans:
        _check(isinstance(plan,dict),"执行计划格式无效。")
        key=(plan.get("case_id"),plan.get("case_version"))
        if (key not in selected or key in plans or
            plan.get("project_id")!=project["project_id"] or plan.get("revision")!=project["revision"] or
            plan.get("target_digest")!=target or plan.get("rule_digest")!=selected[key]["rule_digest"] or
            not isinstance(plan.get("policy_digest"),str) or not _SHA.fullmatch(plan["policy_digest"])):
            error(409,"ORACLE_EXECUTION_PLAN_MISMATCH","执行计划和独立预期目标、版本或已批准用例不一致。")
        plans[key]=plan
    if set(plans)!=set(selected):
        error(409,"ORACLE_EXECUTION_PLAN_MISSING","缺少所选用例的明确执行计划。")
    return plans


def _manifest(conn, project, case, rule, selected, plan):
    from .v2_cases import rule_digest
    approved=rule is not None and rule["review_state"]=="approved" and _verify_rule(rule)
    contract=rule.get("oracle_contract") or {} if approved else {}
    bound=approved and _generated(case,rule)
    receipt=_receipt(conn,rule) if approved else None
    validity="PINNED_APPROVED" if bound and (not contract or receipt) else "LEGACY_DECLARED_UNBOUND"
    if contract and not bound or case.get("rule_digest")!=rule_digest(case):
        validity="BLOCKED"
    steps=case.get("steps",[])
    assertions=case.get("assertions",[])
    actions=[{"step_id":s["step_id"],"action":s["action"]} for s in steps]
    required=[]
    for assertion in assertions:
        prefix=actions
        if assertion.get("step_id") is not None:
            prefix=actions[:next((i+1 for i,s in enumerate(actions) if s["step_id"]==assertion["step_id"]),0)]
        required.append({"assertion_id":assertion["assertion_id"],"kind":assertion["kind"],
            "step_id":assertion.get("step_id") or (actions[-1]["step_id"] if actions else None),
            "expected_digest":digest(assertion.get("expected")),"target_digest":digest(assertion.get("target")),
            "required_steps":prefix,
            "artifacts":["api_observation"] if assertion["kind"].startswith("api_") else ["observation","screenshot"]})
    manifest={"schema":MANIFEST_SCHEMA,"project_id":project["project_id"],"revision":project["revision"],
        "case_id":case["case_id"],"case_version":case["case_version"],"selected":selected,
        "rule_digest":rule_digest(case), "requirement_id":rule["requirement_id"] if approved else None,
        "requirement_version":rule["requirement_version"] if approved else None,
        "requirement_digest":rule["requirement_digest"] if approved else None,
        "source_ref":rule["reference"] if approved else None, "source_digest":digest(rule["source"]) if approved else None,
        "source_kind":contract.get("source_kind","legacy_operator_structured" if bound else None),
        "approver_ref":receipt["approver_ref"] if receipt else None,
        "approval_receipt_id":receipt["receipt_id"] if receipt else None,
        "approved_at":rule.get("reviewed_at") if approved else None,
        "approval_identity":"declared_local_operator" if receipt else "not_collected",
        "input_digest":digest({"steps":steps,"preconditions":case.get("preconditions",[])}),
        "comparator_id":contract.get("comparator_id",CASE_COMPARATOR if bound else None),
        "comparator_version":contract.get("comparator_version",1 if bound else None),
        "expected_digest":digest(assertions) if assertions else None,"required_evidence":required,
        "required_source_kinds":contract.get("required_evidence",["functional_assertion","client_trigger"] if bound else []),
        "unit":contract.get("unit"),"precision":contract.get("precision"),"timezone":contract.get("timezone"),
        "allowed_delay_ms":contract.get("allowed_delay_ms"),"target_digest":execution_target_digest(project),
        "policy_digest":plan.get("policy_digest") if plan else None,
        "lane":plan.get("lane") if plan else None,"validity":validity,"explicit_contract":bool(contract),
        "limitations":(["历史审批未采集可复核审批者别名。"] if not receipt else ["审批者为本地人工声明，平台未证明账户身份。"])}
    if validity!="PINNED_APPROVED":
        manifest["limitations"].append("尚无可冻结的、独立且经精确绑定的机器规则；保留原有功能验收，不在新账本签收。")
    if manifest["policy_digest"] is None:
        manifest["limitations"].append("未采集独立执行策略摘要。")
    return {**manifest,"manifest_digest":digest(manifest)}


def freeze_run_oracles(project, cases, *, execution_plans=None):
    """Queue-time immutable scope; stores only metadata and semantic digests."""
    from .v2_common import connect
    from .v2_cases import list_cases
    from contextlib import closing
    selected={(c["case_id"],c["case_version"]) for c in cases}
    candidates={(c["case_id"],c["case_version"]):c for c in list_cases(project["project_id"]) if c["review_state"]=="approved"}
    candidates.update({(c["case_id"],c["case_version"]):c for c in cases})
    plans=_execution_plans(project,cases,execution_plans)
    with closing(connect()) as conn:
        conn.execute("BEGIN")
        same=_rules(conn,project["project_id"],project["revision"])
        active=_active(same)
        for case in cases:
            _explicit_guard(conn,case,project["revision"])
        known={}
        for rule in same:
            known.setdefault(rule["requirement_id"],rule)
        for rule in active.values():
            if rule["revision"]==project["revision"]:
                known[rule["requirement_id"]]=rule
        current={r["reference"]:r for r in known.values()}
        rows=[]
        for rule in known.values():
            approved=rule["reference"] in active and _verify_rule(rule)
            receipt=_receipt(conn,rule) if approved else None
            contract=rule.get("oracle_contract")
            independent=bool(approved and rule.get("expected") and rule.get("scope") and not rule.get("conflicts") and not rule.get("unknowns")
                            and (not contract or receipt))
            mapped=[{"case_id":c["case_id"],"case_version":c["case_version"],"rule_digest":c["rule_digest"]}
                for c in candidates.values() if rule["reference"] in _case_refs(c)]
            rows.append({"reference":rule["reference"],"requirement_id":rule["requirement_id"],
                "requirement_version":rule["requirement_version"],"requirement_digest":rule["requirement_digest"],
                "review_state":rule["review_state"],"applicable":rule["review_state"]!="retired",
                "independent_expected":independent, "expected_basis":"operator_declared" if independent else "unknown",
                "mapped_cases":sorted(mapped,key=lambda m:(m["case_id"],m["case_version"])),
                "reason_code":("RETIREMENT" if rule["review_state"]=="retired" else
                    "ORACLE_EVIDENCE_LANE_UNAVAILABLE" if contract and contract["comparator_id"]==OPERATION_COMPARATOR else
                    "INDEPENDENT_RULE_AVAILABLE" if independent else "INDEPENDENT_RULE_UNAPPROVED_OR_MISSING")})
        manifests=[]
        for key,case in candidates.items():
            references=_case_refs(case)
            matched=[current[ref] for ref in sorted(references) if ref in current and ref in active]
            for rule in matched or ([None] if key in selected else []):
                m=_manifest(conn,project,case,rule,key in selected,plans.get(key))
                manifests.append(m)
    scope={"schema":SCOPE_SCHEMA,"project_id":project["project_id"],"revision":project["revision"],
           "target_digest":execution_target_digest(project),"requirements":sorted(rows,key=lambda r:r["reference"]),
           "manifests":sorted(manifests,key=lambda m:(m["case_id"],m["case_version"],m["source_ref"] or "")),
           "limitations":["范围冻结仅覆盖已登记规则，不证明未登记的业务规则。","旧人工规则保留原行为；无机器绑定独立预期或审批回执须单列。"]}
    return {**scope,"scope_digest":digest(scope)}

def revalidate_frozen_selected_oracles(project,cases,scope,execution_plans=None):
    """Queue-start check of explicit selected rules and plans only.

    Unselected rule edits do not invalidate a run's frozen scope. Legacy
    generated-case checks remain the existing runner's responsibility.
    """
    from .v2_common import connect
    from contextlib import closing
    plans=_execution_plans(project,cases,execution_plans)
    if (not isinstance(scope,dict) or scope.get("schema")!=SCOPE_SCHEMA or
            scope.get("scope_digest")!=digest({k:v for k,v in scope.items() if k!="scope_digest"}) or
            scope.get("target_digest")!=execution_target_digest(project)):
        error(409,"ORACLE_SCOPE_UNTRUSTED","冻结的独立预期范围摘要或目标已改变。")
    frozen={(m["case_id"],m["case_version"],m["source_ref"]):m for m in scope["manifests"] if m["selected"] and m["explicit_contract"]}
    with closing(connect()) as conn:
        conn.execute("BEGIN")
        for case in cases:
            _explicit_guard(conn,case,project["revision"])
            for ref in _case_refs(case):
                key=(case["case_id"],case["case_version"],ref)
                if key not in frozen:
                    continue
                from .v2_knowledge import parse_requirement_ref, _view
                ident,version=parse_requirement_ref(ref)
                row=conn.execute("SELECT * FROM v2_knowledge_requirements WHERE project_id=? AND requirement_id=? AND requirement_version=?",
                    (project["project_id"],ident,version)).fetchone()
                if row is None:
                    error(409,"ORACLE_CONTRACT_STALE","所选规则不再可核验。")
                fresh=_manifest(conn,project,case,_view(row),True,plans.get(key[:2]))
                old=frozen.pop(key)
                if fresh["manifest_digest"]!=old["manifest_digest"]:
                    error(409,"ORACLE_SCOPE_UNTRUSTED","所选独立规则或证据要求在排队期间改变。")
        if frozen:
            error(409,"ORACLE_SCOPE_UNTRUSTED","冻结的所选独立规则未完整重新核验。")


OPERATION_PHASES = ("baseline","same_first","same_second","after_duplicate","detail","new_operation","after_new")
OPERATION_ASSERTION_ID = "oracle:operation_key"
_OPERATION_SCOPE_KEYS = ("project_id","revision","run_id","case_id","case_version","rule_digest","plan_digest","target_build")


def _operation_expiry(plan):
    from datetime import datetime, timezone
    try:
        expiry=datetime.fromisoformat(plan["expires_at"].replace("Z","+00:00"))
        if expiry.tzinfo is None:
            raise ValueError
        return expiry.astimezone(timezone.utc)
    except (KeyError,ValueError,TypeError,AttributeError):
        error(409,"ORACLE_OWNER_PLAN_INVALID","独立通道的冻结计划有效期无效。")


def _owner_source(conn, project, case):
    from .v2_knowledge import _view, parse_requirement_ref
    refs=_case_refs(case)
    if len(refs)!=1 or not _table(conn,"v2_knowledge_requirements"):
        error(409,"ORACLE_OWNER_RULE_UNBOUND","独立操作仅接受一条固定版本、已批准的操作键不变量。")
    ident,version=parse_requirement_ref(next(iter(refs)))
    item=conn.execute("""SELECT * FROM v2_knowledge_requirements WHERE project_id=? AND requirement_id=? AND requirement_version=?""",
                      (project["project_id"],ident,version)).fetchone()
    if item is None:
        error(409,"ORACLE_OWNER_RULE_UNBOUND","没有可核验的独立操作键规则。")
    rule=_view(item)
    contract=rule.get("oracle_contract") or {}
    active=conn.execute("""SELECT review_state,requirement_version FROM v2_knowledge_requirements
      WHERE project_id=? AND revision=? AND requirement_id=? AND review_state IN ('approved','retired')
      ORDER BY requirement_version DESC LIMIT 1""",(project["project_id"],project["revision"],ident)).fetchone()
    receipt=_receipt(conn,rule)
    if (contract.get("comparator_id")!=OPERATION_COMPARATOR or rule["revision"]!=project["revision"] or
            active is None or active["review_state"]!="approved" or active["requirement_version"]!=version or
            rule.get("review_state")!="approved" or rule.get("unknowns") or rule.get("conflicts") or
            not _verify_rule(rule) or not receipt):
        error(409,"ORACLE_CONTRACT_STALE","操作键不变量或独立批准回执失效。")
    # Re-normalize the specific registered comparator, reject changed inputs.
    normalized=normalize_contract(contract)
    if normalized!=contract:
        error(409,"ORACLE_CONTRACT_STALE","操作键不变量不符合冻结的比较器版本。")
    return rule,contract,receipt


def _prepare_owner_operation(conn, project, case, plan, *, run_id, target_build, now=None):
    """Only trusted server-side code calls this after obtaining the approved
    case and fixed owner plan from local storage, never directly from HTTP."""
    from datetime import datetime, timezone
    from .v2_cases import rule_digest
    from .execution_plan import OWNER, SCHEMA, _digest, owner_policy_digest
    now=now or datetime.now(timezone.utc)
    if now.tzinfo is None:
        error(409,"ORACLE_OWNER_PLAN_INVALID","计划时钟须为具时区时间。")
    expected_scope={"project_id":project["project_id"],"revision":project["revision"],
        "run_id":run_id,"case_id":case.get("case_id"),"case_version":case.get("case_version"),
        "rule_digest":case.get("rule_digest"),"plan_digest":plan.get("plan_digest") if isinstance(plan,dict) else None,
        "target_build":target_build}
    from .observation_contract import validate_scope, identifier, digest_valid
    try:
        policy=owner_policy_digest(plan["qualification_digest"],plan["allowed_origin_ids"],plan["action_manifest_digest"])
    except (KeyError,ValueError,TypeError,AttributeError):
        error(409,"ORACLE_OWNER_PLAN_INVALID","独立业主执行计划与已登记隔离策略不一致。")
    if (not isinstance(plan,dict) or plan.get("schema")!=SCHEMA or plan.get("lane")!=OWNER or
            not validate_scope(expected_scope) or not all(digest_valid(expected_scope[k]) for k in ("rule_digest","plan_digest","target_build"))
            or case.get("review_state")!="approved" or case.get("project_id")!=project["project_id"] or
            rule_digest(case)!=case.get("rule_digest") or any(plan.get(k)!=expected_scope[k] for k in
                ("project_id","revision","case_id","case_version","rule_digest","plan_digest")) or
            plan.get("target_digest")!=execution_target_digest(project) or plan.get("policy_digest")!=policy or
            plan.get("run_id")!=run_id or plan.get("target_build")!=target_build or
            not identifier(plan.get("registration_id")) or not all(digest_valid(plan.get(k))
                for k in ("approval_digest","qualification_digest","action_manifest_digest")) or
            not identifier(plan.get("role_ref")) or
            _digest({k:v for k,v in plan.items() if k!="plan_digest"})!=plan["plan_digest"] or
            now>=_operation_expiry(plan)):
        error(409,"ORACLE_OWNER_PLAN_INVALID","独立通道的案例、目标、策略或计划已改变、未确认或过期。")
    rule,contract,receipt=_owner_source(conn,project,case)
    op=contract["operation_key"]
    keys=[digest(op["same_key"]),digest(op["new_key"])]
    actions=plan.get("owner_actions")
    client_phases=["same_first","same_second","detail","new_operation"]
    if (not isinstance(actions,list) or len(actions)!=4 or not all(isinstance(a,dict) for a in actions) or
            [action.get("phase") for action in actions]!=client_phases or
            _digest(actions)!=plan["action_manifest_digest"] or actions[0].get("role_ref")!=plan["role_ref"] or
            any(action.get("operation_key_digest")!=(keys[1] if phase=="new_operation" else keys[0]) or
                not identifier(action.get("role_ref")) or not identifier(action.get("step_id")) or
                action.get("gesture_kind") not in ({"NAVIGATE","RELOAD","NATIVE_CLICK","NATIVE_ENTER","JS_CLICK"} if phase=="detail" else
                                                  {"NATIVE_CLICK","NATIVE_ENTER","JS_CLICK"})
                for phase,action in zip(client_phases,actions))):
        error(409,"ORACLE_OWNER_ACTIONS_UNBOUND","操作键不变量需要四个按序绑定的实际 UI 动作、分别批准的角色及两个操作键；不得以接口替换。")
    enter_steps={step["step_id"] for step in case.get("steps",[]) if step.get("action")=="enter"}
    if not enter_steps<={action["step_id"] for action in actions if action["gesture_kind"]=="NATIVE_ENTER"}:
        error(409,"ORACLE_OWNER_ACTIONS_UNBOUND","已登记的回车步骤须逐个绑定真实回车手势，不得遗漏或替代。")
    expected={"initial_count":op["initial_count"],"after_duplicate_count":op["after_duplicate_count"],
            "after_new_key_count":op["after_new_key_count"],"key_digests":keys}
    payload={"schema":MANIFEST_SCHEMA,**expected_scope,"selected":True,
        "requirement_id":rule["requirement_id"],"requirement_version":rule["requirement_version"],
        "requirement_digest":rule["requirement_digest"],"source_ref":rule["reference"],"source_digest":digest(rule["source"]),
        "source_kind":contract["source_kind"],"approver_ref":receipt["approver_ref"],
        "approval_receipt_id":receipt["receipt_id"],"approved_at":receipt["recorded_at"],
        "approval_identity":"declared_local_operator","approval_receipt_digest":digest(receipt),
        "comparator_id":OPERATION_COMPARATOR,"comparator_version":contract["comparator_version"],
        "input_digest":digest({"steps":case.get("steps",[]),"preconditions":case.get("preconditions",[])}),
        "expected_digest":digest(expected),"operation_key_digests":keys,
        "operation_expected_counts":{k:v for k,v in expected.items() if k!="key_digests"},
        "required_evidence":[{"assertion_id":OPERATION_ASSERTION_ID,"kind":"operation_key_uniqueness","phases":list(OPERATION_PHASES)}],
        "required_source_kinds":contract["required_evidence"],
        "allowed_delay_ms":contract["allowed_delay_ms"],"unit":contract.get("unit"),"precision":contract.get("precision"),
        "timezone":contract.get("timezone"),"target_digest":plan["target_digest"],"policy_digest":plan["policy_digest"],
        "lane":OWNER,"role_ref":plan["role_ref"],"trigger_kind":plan["trigger_kind"],"plan_expires_at":plan["expires_at"],
        "owner_registration_id":plan["registration_id"],"owner_mode":plan.get("mode"),
        "owner_approval_digest":plan["approval_digest"],"owner_qualification_digest":plan["qualification_digest"],
        "action_manifest_digest":plan["action_manifest_digest"],
        "client_phases":[{k:action[k] for k in ("phase","step_id","gesture_kind","role_ref","operation_key_digest")}
                         for action in actions],
        "validity":"PINNED_OPERATION_RULE","explicit_contract":True,
        "limitations":["仅冻结独立规则；不是实际执行批准凭证、触发证据或业务结论。必须由可信隔离运行端与读取端再次核验。"]}
    return {**payload,"manifest_digest":digest(payload)}


def freeze_owner_operation_oracle(project,case,plan,run_id,target_build,*,now=None):
    """Prepare digests-only owner invariant. Does not grant execution authority.

    The ordinary public case approval/queue guard remains closed. The caller
    must separately possess a qualified server-owned runtime to run this plan.
    """
    from contextlib import closing
    from .v2_common import connect
    with closing(connect()) as conn:
        conn.execute("BEGIN")
        return _prepare_owner_operation(conn,project,case,plan,run_id=run_id,target_build=target_build,now=now)


def verify_operation_manifest(manifest):
    """Check the bounded immutable frozen shape, not a dispatch authorization."""
    from .observation_contract import validate_scope, identifier, digest_valid
    try:
        if (not isinstance(manifest,dict) or manifest.get("schema")!=MANIFEST_SCHEMA or
                manifest.get("validity")!="PINNED_OPERATION_RULE" or manifest.get("explicit_contract") is not True or
                manifest.get("lane")!="OWNER_TARGET" or manifest.get("comparator_id")!=OPERATION_COMPARATOR or
                type(manifest.get("comparator_version")) is not int or manifest["comparator_version"]!=1 or
                manifest.get("source_kind")!="business_invariant" or not validate_scope(manifest) or
                any(not digest_valid(manifest.get(k)) for k in ("manifest_digest","plan_digest","rule_digest","target_build",
                    "target_digest","policy_digest","source_digest","requirement_digest","expected_digest","input_digest","approval_receipt_digest")) or
                not identifier(manifest.get("approval_receipt_id")) or not identifier(manifest.get("role_ref")) or
                not identifier(manifest.get("owner_registration_id")) or manifest.get("owner_mode") not in {"DRILL","LIVE"} or
                not all(digest_valid(manifest.get(k)) for k in ("owner_approval_digest","owner_qualification_digest","action_manifest_digest")) or
                manifest["manifest_digest"]!=digest({k:v for k,v in manifest.items() if k!="manifest_digest"})):
            return False
        keys=manifest.get("operation_key_digests")
        counts=manifest.get("operation_expected_counts")
        delay=manifest.get("allowed_delay_ms")
        actions=manifest.get("client_phases");phases=["same_first","same_second","detail","new_operation"]
        if (not isinstance(actions,list) or len(actions)!=4 or not all(isinstance(a,dict) for a in actions)
                or [a.get("phase") for a in actions]!=phases):
            return False
        if not isinstance(keys,list) or len(keys)!=2:
            return False
        if actions[0].get("role_ref")!=manifest["role_ref"] or any(a.get("operation_key_digest")!=(keys[1] if phase=="new_operation" else keys[0]) or
            not identifier(a.get("role_ref")) or not identifier(a.get("step_id")) or
            a.get("gesture_kind") not in ({"NAVIGATE","RELOAD","JS_CLICK","NATIVE_CLICK","NATIVE_ENTER"} if phase=="detail"
                                         else {"JS_CLICK","NATIVE_CLICK","NATIVE_ENTER"})
            for phase,a in zip(phases,actions)):
            return False
        return (isinstance(keys,list) and len(keys)==2 and all(digest_valid(k) for k in keys) and keys[0]!=keys[1]
            and isinstance(counts,dict) and set(counts)=={"initial_count","after_duplicate_count","after_new_key_count"}
            and all(type(counts[k]) is int and counts[k]==v for k,v in (("initial_count",0),("after_duplicate_count",1),("after_new_key_count",1)))
            and manifest["expected_digest"]==digest({**counts,"key_digests":keys})
            and type(delay) is int and 0<=delay<=60000 and manifest["required_evidence"]==[
                {"assertion_id":OPERATION_ASSERTION_ID,"kind":"operation_key_uniqueness","phases":list(OPERATION_PHASES)}])
    except (ValueError,TypeError,KeyError,RecursionError):
        return False


def revalidate_owner_operation_oracle(project,case,plan,manifest,*,now=None):
    """Start-time recheck only the selected frozen rule and approval receipt."""
    if not verify_operation_manifest(manifest):
        error(409,"ORACLE_SCOPE_UNTRUSTED","冻结的操作键独立预期范围无法核验。")
    fresh=freeze_owner_operation_oracle(project,case,plan,run_id=manifest["run_id"],target_build=manifest["target_build"],now=now)
    if fresh["manifest_digest"]!=manifest["manifest_digest"]:
        error(409,"ORACLE_SCOPE_UNTRUSTED","操作键规则、审批、目标或执行计划在开始前发生变化。")

def get_approved_owner_operation_rule(project,case):
    """Exact locally approved independent source for startup registration lookup."""
    from contextlib import closing
    from .v2_common import connect
    with closing(connect()) as conn:
        conn.execute("BEGIN")
        rule,_,_=_owner_source(conn,project,case)
        return rule


def _concrete_runtime(owner_runtime):
    try:
        from .owner_target import OwnerTargetRuntime
        return type(owner_runtime) is OwnerTargetRuntime
    except ImportError:
        return False


def validate_qualified_operation_case(conn,project,case,*,owner_runtime):
    """Approval only: an independently enrolled LIVE local runtime must
    permit precisely the proposed case and independently approved rule.
    No HTTP input can construct the runtime or this qualification.
    """
    rule,_,_=_owner_source(conn,project,case)
    try:
        allowed=_concrete_runtime(owner_runtime) and owner_runtime.permits_case_approval(project,case,rule) is True
    except Exception:
        allowed=False
    if not allowed:
        error(409,"ORACLE_EVIDENCE_LANE_UNAVAILABLE","操作键不变量必须由独立批准的隔离执行端登记此固定用例。")


def freeze_qualified_operation_manifest(project,case,plan,run_id,target_build,*,owner_runtime,now=None):
    """Bind a qualified LIVE server-owned owner lane, not a public flag."""
    rule=get_approved_owner_operation_rule(project,case)
    try:
        reg=owner_runtime.find_registration(project,case,rule) if _concrete_runtime(owner_runtime) else None
        verified=bool(reg and plan.get("registration_id")==reg and plan.get("mode")=="LIVE" and
                      owner_runtime.verify_owner_plan(plan,project,case,rule) is True)
    except Exception:
        verified=False
    if not verified:
        error(409,"ORACLE_EVIDENCE_LANE_UNAVAILABLE","未找到实际隔离执行端的当前资格及独立审批。")
    return freeze_owner_operation_oracle(project,case,plan,run_id,target_build,now=now)
