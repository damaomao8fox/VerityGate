"""Qualified owner operation lane, isolated from the ordinary sandbox runner.

The HTTP caller may select an already-enrolled opaque role only. It cannot
supply a plan, qualification, proof, adapter, data source or verdict. Production
CLI starts with no bindings: this lane is deliberately BLOCKED.
"""
from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import re
import time
from typing import Any

from fastapi import HTTPException
from .qualified_owner_context import current_owner_bindings, OwnerBindings
from .v2_common import data_dir, error, new_id, utc_now

_ROLE = re.compile(r"role_[0-9a-f]{32}\Z")
_SHA = re.compile(r"[0-9a-f]{64}\Z")
_REASON = re.compile(r"[A-Z0-9_]{1,100}\Z")
_PHASES = frozenset(("baseline","same_first","same_second","after_duplicate","detail","new_operation","after_new"))


def _reason(result: dict) -> str:
    value = result.get("reason_code")
    return value if isinstance(value,str) and _REASON.fullmatch(value) else "OWNER_OPERATION_UNVERIFIED"


def _refs(value: Any) -> dict:
    """Only bounded identities/digests can persist. Never persist supplied verdict fields."""
    if not isinstance(value,dict) or not set(value)<=_PHASES:
        raise ValueError("phase proof refs must be scoped to the frozen seven phases")
    result={}
    for p,ref in value.items():
        if (not isinstance(ref,dict) or set(ref)!={"evidence_id","evidence_digest"}
                or not isinstance(ref["evidence_id"],str)
                or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}",ref["evidence_id"])
                or not isinstance(ref["evidence_digest"],str) or not _SHA.fullmatch(ref["evidence_digest"])):
            raise ValueError("malformed owner proof reference")
        result[p]=dict(ref)
    return result


def _functional(status: str) -> str:
    return status if status in {"PASS","FAIL","BLOCKED"} else "UNVERIFIED"


def _approved_rule(project,case):
    from .oracle_manifest import get_approved_owner_operation_rule
    return get_approved_owner_operation_rule(project,case)


def _recheck(bindings, run_id, plan, manifest, *, require_running=False):
    from .v2_runs import _get_raw
    from .v2_cases import get_case
    from .v2_projects import get_revision
    from .oracle_manifest import revalidate_owner_operation_oracle
    from .v2_knowledge import validate_requirement_refs
    record=_get_raw(run_id)
    if (require_running and record["status"]!="RUNNING") or record["status"] not in {"RUNNING","QUEUED"}:
        error(409,"OWNER_RUN_STOPPED","独立验收已取消或不再可运行。")
    if record.get("owner_operation_manifest")!=manifest or record.get("execution_plans")!=[plan]:
        error(409,"OWNER_SCOPE_CHANGED","独立验收固定计划或预期已改变。")
    project=get_revision(record["project_id"],record["revision"])
    case=get_case(plan["case_id"],plan["case_version"])
    if case.get("review_state")!="approved" or case.get("rule_digest")!=plan["rule_digest"]:
        error(409,"OWNER_CASE_STALE","独立验收用例已撤销或改变。")
    validate_requirement_refs(project["project_id"],case.get("requirement_refs",[]))
    rule=_approved_rule(project,case)
    if not bindings.owner_runtime.verify_owner_plan(plan,project,case,rule):
        error(409,"OWNER_QUALIFICATION_STALE","隔离目标、角色或批准已失效；不执行目标动作。")
    revalidate_owner_operation_oracle(project,case,plan,manifest)
    return project,case


async def create_owner_operation_run(payload: dict, capacity=None) -> dict:
    """An explicit, single case/version, owner lane, registered locally before run."""
    from .v2_runs import _identifier,_case_version_map,_plan_view,_event,_db,_CAPACITY,_TASKS,_json
    from .v2_cases import get_case
    from .v2_projects import get_revision
    from .v2_knowledge import validate_requirement_refs
    allowed={"project_id","revision","case_ids","case_versions","execution_lane","role_ref","confirm_owner_isolated_target"}
    if set(payload)-allowed or payload.get("execution_lane")!="OWNER_TARGET":
        error(422,"INVALID_OWNER_RUN","独立业主运行仅接受固定用例、版本和登记角色。")
    bindings=current_owner_bindings()
    if bindings is None:
        error(409,"OWNER_RUNTIME_UNAVAILABLE","未配置独立核验、隔离且经授权的业主执行器；本轮受阻。")
    from .oracle_manifest import freeze_qualified_operation_manifest
    project_id,revision,ids,role=payload.get("project_id"),payload.get("revision"),payload.get("case_ids"),payload.get("role_ref")
    if (not _identifier(project_id) or not isinstance(revision,str) or not revision or len(revision)>128
            or not isinstance(ids,list) or len(ids)!=1 or not _identifier(ids[0])
            or not isinstance(role,str) or not _ROLE.fullmatch(role)):
        error(422,"INVALID_OWNER_SCOPE","独立业主运行需要单个已批准用例版本和不透明角色标识。")
    if payload.get("confirm_owner_isolated_target") is not True:
        error(409,"OWNER_ISOLATION_CONFIRMATION_REQUIRED","需要明确确认本轮仅访问隔离、已批准的合成测试目标。")
    versions=_case_version_map(payload.get("case_versions"))
    if set(versions)!={ids[0]}:
        error(422,"OWNER_CASE_VERSION_REQUIRED","独立业主运行必须明确固定所选用例版本。")
    project=get_revision(project_id,revision)
    case=get_case(ids[0],versions[ids[0]])
    if case["project_id"]!=project_id or case["review_state"]!="approved":
        error(409,"OWNER_CASE_NOT_APPROVED","独立业主运行只允许项目内已批准的固定用例。")
    validate_requirement_refs(project_id,case.get("requirement_refs",[]))
    rule=_approved_rule(project,case)
    run_id=new_id("run")
    try:
        registration=bindings.owner_runtime.find_registration(project,case,rule)
        if not registration:
            error(409,"OWNER_QUALIFICATION_UNAVAILABLE","不存在匹配用例、独立规则和真实隔离证明的登记。")
        plan=bindings.owner_runtime.prepare_owner_plan(registration,run_id=run_id)
        if (not isinstance(plan,dict) or plan.get("role_ref")!=role or plan.get("run_id")!=run_id
                or not bindings.owner_runtime.verify_owner_plan(plan,project,case,rule)):
            error(409,"OWNER_PLAN_UNVERIFIED","未核实所选角色、固定版本及独立隔离计划。")
        manifest=freeze_qualified_operation_manifest(project,case,plan,run_id=run_id,
                      target_build=plan["target_build"],owner_runtime=bindings.owner_runtime)
    except HTTPException:raise
    except (ValueError,KeyError,TypeError,RuntimeError,OSError):
        error(409,"OWNER_QUALIFICATION_UNVERIFIED","独立登记或计划无法核验；未发起目标动作。")
    record={"run_id":run_id,"id":run_id,"project_id":project_id,"revision":revision,
            "functional_status":"QUEUED","status":"QUEUED","created_at":utc_now(),"finished_at":None,
            "cases":[],"observations":[],"evidence":[],"events":[],
            "planned_cases":[{**_plan_view(case),"execution_plan_digest":plan["plan_digest"]}],
            "execution_plans":[plan],"owner_operation_manifest":manifest,"owner_operation_phase_refs":{},
            "owner_operation_recorded":None,"owner_isolated_target_operator_confirmed":True,
            "model_mode":"mock","source_binding":"unverified","mode":project.get("mode"),
            "backend_trace_service_authorized":False}
    _event(record,"run.queued","固定独立业主计划和业务规则；目标动作仍需启动前核验。")
    directory=data_dir()
    with _db() as conn,conn:
        conn.execute("BEGIN IMMEDIATE")
        if conn.execute("SELECT count(*) FROM v2_runs WHERE status IN ('QUEUED','RUNNING')").fetchone()[0]>=8:
            error(429,"RUN_QUEUE_FULL","浏览器待处理队列已满。")
        conn.execute("INSERT INTO v2_runs VALUES(?,?,?,?,?,?)",
                     (run_id,project_id,revision,record["created_at"],"QUEUED",_json(record)))
    if capacity is None:capacity=_CAPACITY.setdefault((directory,asyncio.get_running_loop()),asyncio.Semaphore(1))
    key=(directory,run_id)
    task=asyncio.create_task(_execute_owner(run_id,plan,manifest,bindings,capacity))
    _TASKS[key]=task
    def done(finished):
        _TASKS.pop(key,None)
        if not finished.cancelled():finished.exception()
    task.add_done_callback(done)
    return record


async def _execute_owner(run_id,plan,manifest,bindings: OwnerBindings,capacity):
    from .v2_runs import _mutate,_set_status,_event,_finish,_uncompleted,_get_raw
    try:
        from .operation_oracle import run_verified_operation,evaluate_verified_operation
        async with capacity:
            _project,case=await asyncio.to_thread(_recheck,bindings,run_id,plan,manifest)
            def begin(record):
                _set_status(record,"RUNNING")
                _event(record,"run.started","已重新核验独立业主计划，开始独立证据阶段。")
            if not _mutate(run_id,begin):return
            remaining=(datetime.fromisoformat(plan["expires_at"].replace("Z","+00:00"))-datetime.now(timezone.utc)).total_seconds()
            if remaining<=0:raise ValueError("plan expired")
            deadline=time.monotonic_ns()+int(min(remaining,300)*1_000_000_000)
            reader_ref=bindings.reader_ref_for(manifest)
            def before_phase(_phase):
                # asyncio.to_thread cancellation does not stop a running thread.
                # Gate *each next* action against current run state and current
                # authorization; the already-started authorized action cannot
                # be undone. Owner runtime independently checks its challenge.
                _recheck(bindings,run_id,plan,manifest,require_running=True)
            result=await asyncio.to_thread(run_verified_operation,manifest,
                owner_runtime=bindings.owner_runtime,readback_registry=bindings.readback_registry,
                reader_ref=reader_ref,deadline_ns=deadline,execution_plan=plan,before_phase=before_phase)
            refs=_refs(result.get("phase_refs",{}))
            # No fact or verdict from a dispatch callback can become a status
            # until the seven exact independent references reverify again.
            if result.get("status") in {"PASS","FAIL"}:
                before_phase("finalize")
                checked=await asyncio.to_thread(evaluate_verified_operation,manifest,
                    owner_runtime=bindings.owner_runtime,readback_registry=bindings.readback_registry,phase_refs=refs)
                if checked.get("status")!=result.get("status"):
                    result={"status":"UNKNOWN","reason_code":"OWNER_PROOF_RECHECK_DISAGREES"}
                else:result=checked
            status=_functional(result.get("status"))
            reason=_reason(result)
            def finish(record):
                p=record["planned_cases"][0]
                record["owner_operation_phase_refs"]=refs
                record["owner_operation_recorded"]={"status":status,"reason_code":reason}
                record["cases"].append({**p,"id":case["case_id"],"status":status,
                    "expected":"固定独立操作键业务规则","actual":reason,
                    "evidence":[],"evidence_ids":[]})
                _event(record,"case.finished","独立业务规则核验完成。",case_id=case["case_id"])
                _finish(record,status,"独立业主操作验收结束；仅核验完整可信证据才产生业务结论。")
            _mutate(run_id,finish)
    except asyncio.CancelledError:
        def cancelled(record):
            _uncompleted(record,"BLOCKED","独立业主运行被中断，未完成阶段不产生业务结论。")
            _finish(record,"BLOCKED","独立业主运行被中断。")
        _mutate(run_id,cancelled)
        raise
    except Exception:
        def blocked(record):
            _uncompleted(record,"BLOCKED","独立资格、执行计划或证据不可核验。")
            _finish(record,"BLOCKED","独立业主运行受阻；没有接受未经核验的结论。")
        _mutate(run_id,blocked)


def project_owner_view(record:dict,include_ledger=True)->dict:
    """Read-only current recheck; retain the historical measured status."""
    bindings=current_owner_bindings()
    try:
        from .verdict_ledger import project_owner_operation_ledger
        audit=project_owner_operation_ledger(record,
             owner_runtime=bindings.owner_runtime if bindings else None,
             readback_registry=bindings.readback_registry if bindings else None)
    except Exception:
        audit={"status":"UNKNOWN","reason_code":"OWNER_PROOF_UNAVAILABLE","entries":[]}
    qualification=audit.get("status")
    if record["status"] in {"PASS","FAIL"} and qualification!=record["status"]:
        record["recorded_status"]=record["status"]
        record["status"]=record["functional_status"]="UNVERIFIED"
        for item in record["cases"]:
            if item.get("status") in {"PASS","FAIL"}:
                item["recorded_status"]=item["status"]
                item["status"]="UNVERIFIED"
                item["limitation"]="独立证据当前不可复核；原历史记录保持不变。"
    if include_ledger:
        record["owner_operation_ledger"]=audit
        try:
            from .runtime_events import get_operation_observations_view
            record["owner_operation_observations"]=get_operation_observations_view(
                record.get("owner_operation_manifest"),
                owner_runtime=bindings.owner_runtime if bindings else None,
                readback_registry=bindings.readback_registry if bindings else None,
                phase_refs=record.get("owner_operation_phase_refs"))
        except Exception:
            record["owner_operation_observations"]={"status":"UNKNOWN","reason_code":"OWNER_PROOF_UNAVAILABLE",
                "observations":[],"verified_phase_count":0,"required_phase_count":7,
                "metadata_only":True,"business_verdict_derived":False}
    else:
        record.pop("owner_operation_manifest",None)
        record.pop("owner_operation_phase_refs",None)
    return record
