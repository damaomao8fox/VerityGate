"""V4 owner qualification and execution exchange contract. DRILL only."""
from __future__ import annotations
from copy import deepcopy
from datetime import timedelta
from dataclasses import replace

import pytest

from qa.owner_target.v4_drill import OwnerDrill,_seal
from shipready.owner_target import OwnerTargetRuntime,OwnerRefused,CLIENT_PHASES
from shipready.execution_plan import OWNER, build_execution_plan, verify_execution_plan, _digest


def _registered():
    f=OwnerDrill()
    f.registration_id=f.register()
    return f


def _scope(plan):
    return {k:plan[k] for k in ("project_id","revision","run_id","case_id","case_version","plan_digest","rule_digest","target_build")}


def test_default_disabled_and_untrusted_preview_never_dispatch():
    runtime=OwnerTargetRuntime()
    f=OwnerDrill()
    preview=build_execution_plan(f.project,f.case,requested_lane=OWNER,role_ref=f.role_a)
    assert preview["readiness"]=="BLOCKED"
    assert not verify_execution_plan(preview,f.project,f.case)
    assert not runtime.permits_case_approval(f.project,f.case,{})
    assert runtime.find_registration(f.project,f.case,{}) is None
    with pytest.raises(OwnerRefused,match="OWNER_NO_QUALIFIED_LOCAL_ADAPTER"):
        runtime.register(f.approval_ref,f.qual_ref)
    assert runtime.dispatch_once(preview)["execution_status"]=="BLOCKED"
    assert runtime.verify_client_phase({},expected_scope={},phase="same_first",causal_after=None) is None


def test_draft_registration_cannot_execute_until_approved_and_drill_never_approves():
    f=OwnerDrill(draft=True);f.registration_id=f.register()
    assert not f.runtime.permits_case_approval(f.project,f.case,{})
    with pytest.raises(OwnerRefused,match="OWNER_CURRENT_SCOPE_CHANGED"):f.plan()
    f.case["review_state"]="approved"
    plan=f.plan()
    assert plan["readiness"]=="BLOCKED" and plan["owner_executor_verified"] is False
    assert plan["target_build"]==f.target_build and plan["owner_actions"]==f.approval["actions"]
    assert not f.runtime.verify_owner_plan(plan,f.project,f.case,{})
    assert not verify_execution_plan(plan,f.project,f.case)
    assert f.calls==[]


def test_one_challenge_all_four_drill_phases_contract_valid_no_trusted_fact():
    f=_registered();plan=f.plan();session=f.runtime.open_phase_dispatch(plan)
    for i,phase in enumerate(CLIENT_PHASES):
        causal="prior_read_"+str(i)
        assert session.dispatch_phase(phase,causal) is None
        assert session.status()["completed_phases"]==list(CLIENT_PHASES[:i+1])
        assert f.runtime.verify_client_phase(f.refs[phase],expected_scope=_scope(plan),phase=phase,causal_after=causal) is None
    status=session.status()
    assert status["state"]=="CONSUMED" and status["trigger_contract_verified"]
    assert not status["actual_owner_execution"] and status["assertion_status"]=="UNVERIFIED"
    assert f.calls==list(CLIENT_PHASES)
    session.close()
    with pytest.raises(OwnerRefused,match="OWNER_CHALLENGE_ALREADY_USED"):f.runtime.open_phase_dispatch(plan)
    assert f.runtime.dispatch_once(plan)["execution_status"]=="BLOCKED"


@pytest.mark.parametrize("field,bad",[
    ("target_build","7"*64),("policy_digest","8"*64),("run_id","run_wrong"),
    ("challenge","9"*64),("phase","same_second"),("case_version",2),
])
def test_wrong_receipt_binding_invalidates_entire_phase(field,bad):
    f=_registered();plan=f.plan()
    f.mutate_receipt=lambda receipt:{**receipt,field:bad}
    session=f.runtime.open_phase_dispatch(plan)
    assert session.dispatch_phase("same_first","baseline_read")==None
    assert session.status()["state"]=="TERMINAL_UNVERIFIED"
    assert not session.status()["completed_phases"]
    assert f.calls==["same_first"]
    assert session.dispatch_phase("same_first","baseline_read") is None
    assert f.calls==["same_first"]


@pytest.mark.parametrize("field,bad",[
    ("role_ref","role_"+"c"*32),("gesture_kind","API_REPLAY"),("source_kind","service_reported"),
    ("causal_after","unrelated_prior"),("target_build","0"*64),("step_id","another_step"),
    ("operation_key_digest","5"*64),("trigger_observed",False),("completeness","MISSING"),
])
def test_independent_witness_scope_and_trigger_rejected(field,bad):
    f=_registered();plan=f.plan()
    f.mutate_witness=lambda row:{**row,field:bad}
    session=f.runtime.open_phase_dispatch(plan)
    assert session.dispatch_phase("same_first","baseline_read") is None
    assert not session.status()["completed_phases"]
    assert session.status()["state"]=="TERMINAL_UNVERIFIED"
    assert session.status()["assertion_status"]=="UNVERIFIED"


def test_self_report_only_and_check_bytes_tamper_fail_closed():
    f=_registered();plan=f.plan();f.self_report_only=True
    session=f.runtime.open_phase_dispatch(plan)
    assert session.dispatch_phase("same_first","baseline_read") is None
    assert not session.status()["completed_phases"]
    other=_registered();plan=other.plan()
    ref=other.qualification["checks"]["system_default_deny"]["evidence_id"]
    old=other.isolation[ref]
    other.isolation[ref]=replace(old,raw=old.raw+b" ")
    with pytest.raises(OwnerRefused,match="TRUSTED_EVIDENCE_DIGEST_MISMATCH"):
        other.runtime.open_phase_dispatch(plan)
    assert not other.calls


def test_expired_revoked_and_duplicate_run_do_not_retry():
    f=_registered();run_id="run_"+'1'*32;plan=f.plan(run_id)
    with pytest.raises(OwnerRefused,match="OWNER_ATTEMPT_ALREADY_RESERVED"):f.plan(run_id)
    session=f.runtime.open_phase_dispatch(plan)
    f.now+=timedelta(minutes=6)
    assert session.dispatch_phase("same_first","baseline_read") is None
    assert not f.calls
    assert session.status()["state"]=="TERMINAL_UNVERIFIED"
    other=_registered();plan=other.plan();session=other.runtime.open_phase_dispatch(plan)
    other.runtime.revoke(other.registration_id)
    assert session.dispatch_phase("same_first","baseline_read") is None
    assert not other.calls


def test_plan_and_actual_case_changes_rejected_before_any_callback():
    f=_registered();plan=f.plan()
    forged={**plan,"authorization_granted":True}
    forged["plan_digest"]=_digest({k:v for k,v in forged.items() if k!="plan_digest"})
    with pytest.raises(OwnerRefused):f.runtime.open_phase_dispatch(forged)
    f.case["review_state"]="retired"
    with pytest.raises(OwnerRefused,match="OWNER_CURRENT_SCOPE_CHANGED"):f.runtime.open_phase_dispatch(plan)
    assert not f.calls


def test_wrong_phase_order_and_cancellation_do_not_invoke_runner():
    f=_registered();session=f.runtime.open_phase_dispatch(f.plan())
    assert session.dispatch_phase("same_second","baseline") is None
    assert not f.calls and session.status()["state"]=="TERMINAL_UNVERIFIED"
    other=_registered();session=other.runtime.open_phase_dispatch(other.plan());session.cancel()
    assert not session.dispatch_phase("same_first","baseline")
    assert not other.calls


def test_role_switch_context_reuse_and_duplicate_actual_operation_rejected():
    f=_registered();session=f.runtime.open_phase_dispatch(f.plan())
    for i,p in enumerate(CLIENT_PHASES[:3]):
        session.dispatch_phase(p,"prior_"+str(i))
    first=f.witness_rows["same_first"]
    f.mutate_witness=lambda row:{**row,"context_id":first["context_id"]}
    session.dispatch_phase("new_operation","prior_new")
    assert session.status()["completed_phases"]==list(CLIENT_PHASES[:3])
    assert session.status()["state"]=="TERMINAL_UNVERIFIED"
    g=_registered();session=g.runtime.open_phase_dispatch(g.plan())
    session.dispatch_phase("same_first","prior_a")
    first=g.witness_rows["same_first"]
    g.mutate_witness=lambda row:{**row,"operation_id":first["operation_id"],"request_id":first["request_id"]}
    session.dispatch_phase("same_second","prior_b")
    assert session.status()["completed_phases"]==["same_first"]
    assert session.status()["reason_code"]=="OWNER_OPERATION_EVIDENCE_REUSED"


def test_drill_cannot_promote_itself_to_live_qualification():
    f=OwnerDrill()
    # Do not fabricate LIVE qualification records. The already sealed DRILL
    # qualification cannot pass the live adapter registration.
    candidate=OwnerTargetRuntime(approval_reader=f.approvals.get,isolation_reader=f.isolation.get,
        client_reader=f.clients.get,scope_reader=f._current,dispatch=f._dispatch,mode="LIVE",
        rule_reader=lambda *_: None,clock=lambda:f.now)
    # A missing independently current approved rule blocks even earlier.
    with pytest.raises(OwnerRefused):candidate.register(f.approval_ref,f.qual_ref)
    assert not f.calls


def test_full_batch_offline_contract_drill_remains_unverified():
    f=_registered();plan=f.plan()
    result=f.runtime.dispatch_once(plan)
    assert result["execution_status"]=="UNVERIFIED" and result["trigger_contract_verified"]
    assert result["assertion_status"]=="UNVERIFIED" and not result["independent_evidence_verified"]
    assert not result["target_execution_verified"] and result["client_facts"]==[]
    assert f.calls==list(CLIENT_PHASES)
    assert f.runtime.dispatch_once(plan)["execution_status"]=="BLOCKED"


def test_historical_prior_receipt_rehash_and_tamper_downgrade_even_after_expiry():
    f=_registered();plan=f.plan();session=f.runtime.open_phase_dispatch(plan)
    session.dispatch_phase("same_first","baseline_read")
    ref=f.refs["same_first"];scope=_scope(plan)
    f.now+=timedelta(minutes=12)
    audit=f.runtime.audit_receipt_integrity(ref,expected_scope=scope,phase="same_first",causal_after="baseline_read")
    assert audit=={"receipt_integrity":"HASH_MATCHED","actual_live_registry":False,"assertion_status":"UNVERIFIED"}
    assert f.runtime.verify_client_phase(ref,expected_scope=scope,phase="same_first",causal_after="baseline_read") is None
    assert f.runtime.audit_receipt_integrity(ref,expected_scope={**scope,"project_id":"project_wrong"},
        phase="same_first",causal_after="baseline_read")["receipt_integrity"]=="UNAVAILABLE"
    assert f.runtime.audit_receipt_integrity(ref,expected_scope=scope,phase="same_first",
        causal_after="wrong_predecessor")["receipt_integrity"]=="UNAVAILABLE"
    sealed=f.clients[ref["evidence_id"]]
    f.clients[ref["evidence_id"]]=replace(sealed,raw=sealed.raw+b" ")
    assert f.runtime.audit_receipt_integrity(ref,expected_scope=scope,phase="same_first",
        causal_after="baseline_read")["receipt_integrity"]=="UNAVAILABLE"
    assert not f.runtime.verify_client_phase(ref,expected_scope=scope,phase="same_first",causal_after="baseline_read")


def test_production_execution_entry_cannot_promote_drill_or_forged_plan():
    from shipready.v2_execution import open_qualified_owner_session,Issue
    f=_registered();plan=f.plan()
    with pytest.raises(Issue) as exc:open_qualified_owner_session(f.runtime,plan)
    assert exc.value.status=="BLOCKED" and f.calls==[]
    forged={**plan,"owner_executor_verified":True,"readiness":"OWNER_EXECUTOR_READY"}
    forged["plan_digest"]=_digest({k:v for k,v in forged.items() if k!="plan_digest"})
    with pytest.raises(Issue) as exc:open_qualified_owner_session(f.runtime,forged)
    assert exc.value.status=="BLOCKED" and f.calls==[]


@pytest.mark.parametrize("field,bad",[("environment_ref","different_environment"),("runner_digest","2"*64)])
def test_witness_must_bind_qualified_runner_and_environment(field,bad):
    f=_registered();plan=f.plan()
    f.mutate_witness=lambda row:{**row,field:bad}
    session=f.runtime.open_phase_dispatch(plan)
    assert session.dispatch_phase("same_first","baseline_read") is None
    assert session.status()["state"]=="TERMINAL_UNVERIFIED" and not session.status()["completed_phases"]
