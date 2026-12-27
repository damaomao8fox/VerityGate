"""Integration-negative controls with the concrete sealed DRILL owner runtime.

No fake LIVE qualification, no real owner app or account, no business result
claimed. Run after role02 and role04 source are integrated.
"""
from __future__ import annotations

import time

import pytest
from fastapi import HTTPException

from qa.owner_target.v4_drill import OwnerDrill
from shipready.execution_plan import target_digest
from shipready.independent_readback import OperationReadbackRegistry
from shipready.operation_oracle import (TrustedClientPhaseRegistry,evaluate_verified_operation,
    resolve_verified_operation_observations,run_verified_operation)
from shipready.oracle_manifest import (OPERATION_COMPARATOR,freeze_owner_operation_oracle,
    freeze_qualified_operation_manifest,verify_operation_manifest,revalidate_owner_operation_oracle)
from shipready.v2_cases import rule_digest
from shipready.v2_common import request_scope

from test_v2_scenarios import api,req,target
from test_oracle_ledger_next import make_rule,review,contract


def test_v4_actual_drill_proof_never_enables_operation_approval_or_verdict(api,tmp_path):
    project=target(api)
    op=contract(OPERATION_COMPARATOR)
    op["operation_key"]["same_key"]="synthetic-K"
    op["operation_key"]["new_key"]="synthetic-K2"
    independent=make_rule(api,project,"Independent two-key constraint; no live owner product",c=op)
    rule=review(api,project,independent)
    drill=OwnerDrill()
    # The DRILL fixture emulates an internal reviewed case for protocol
    # binding only, and expressly avoids public owner case approval or LIVE
    # runtime qualification. The independent rule/receipt is actual local DB.
    drill.project=project
    drill.case["project_id"]=project["project_id"]
    drill.case["requirement_refs"]=[rule["reference"]]
    drill.case["rule_digest"]=rule_digest(drill.case)
    drill.approval.update(project_id=project["project_id"],revision=project["revision"],
        target_digest=target_digest(project),rule_digest=drill.case["rule_digest"],
        requirement_ref=rule["reference"],requirement_digest=rule["requirement_digest"])
    drill.reseal_isolation()
    drill.registration_id=drill.register()
    plan=drill.plan()
    with request_scope(tmp_path):
        manifest=freeze_owner_operation_oracle(project,drill.case,plan,plan["run_id"],drill.target_build,now=drill.now)
        assert verify_operation_manifest(manifest)
        assert manifest["owner_mode"]=="DRILL"
        assert manifest["approval_receipt_id"] and manifest["approval_receipt_digest"]
        assert "synthetic-K" not in str(manifest)
        revalidate_owner_operation_oracle(project,drill.case,plan,manifest,now=drill.now)
        with pytest.raises(HTTPException) as rejected:
            freeze_qualified_operation_manifest(project,drill.case,plan,plan["run_id"],drill.target_build,
                owner_runtime=drill.runtime,now=drill.now)
        assert rejected.value.detail["code"]=="ORACLE_EVIDENCE_LANE_UNAVAILABLE"
    private_dir=tmp_path/"private-drill-readback"
    private_dir.mkdir(mode=0o700)
    registry=OperationReadbackRegistry(private_dir)
    # The concrete DRILL runtime passes neither the live qualification nor
    # owner case-approval predicate. It must not be dispatched by the adapter.
    result=run_verified_operation(manifest,owner_runtime=drill.runtime,readback_registry=registry,
        reader_ref="reader_drill",deadline_ns=time.monotonic_ns()+1_000_000_000,execution_plan=plan)
    assert result["status"]=="BLOCKED" and result["phase_refs"]=={} and drill.calls==[]
    scoped=TrustedClientPhaseRegistry(drill.runtime,manifest)
    challenge=drill.runtime.open_phase_dispatch(plan)
    assert challenge.dispatch_phase("same_first","baseline_drill") is None
    assert challenge.status()["completed_phases"]==["same_first"]
    # Even a genuinely sealed DRILL client receipt is not live evidence.
    assert scoped.register_phase("same_first",drill.refs["same_first"],"baseline_drill") is None
    challenge.close()
    result=evaluate_verified_operation(manifest,owner_runtime=drill.runtime,readback_registry=registry,
                                      phase_refs={"same_first":drill.refs["same_first"]})
    assert result["status"]=="UNKNOWN"
    resolved=resolve_verified_operation_observations(manifest,owner_runtime=drill.runtime,readback_registry=registry,
                                      phase_refs={"same_first":drill.refs["same_first"]})
    assert resolved["rows"]==[]


def test_v4_public_enter_intent_never_approves_without_qualified_owner(api):
    project=target(api)
    # Root allows this finite intent as draft only. It must not be approved
    # as manual/legacy browser execution without trusted owner qualification.
    payload={"project_id":project["project_id"],"title":"Public synthetic Enter intent",
        "requirement_refs":["legacy-operator-rule"],"oracle_source":"Independent legacy example",
        "steps":[{"action":"open"},{"action":"enter","target":{"test_id":"answer"}}],
        "assertions":[{"kind":"visible","target":{"test_id":"answer"},"expected":True}]}
    draft=req(api,"POST","/cases",payload,201)
    refused=req(api,"POST",f"/cases/{draft['case_id']}/approve",{"case_version":1},409)
    assert refused["code"]=="ORACLE_EVIDENCE_LANE_UNAVAILABLE"
