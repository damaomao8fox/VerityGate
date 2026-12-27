"""Public role03 proofs. No independent QA holdout answers are used."""
from __future__ import annotations

import json
import os
from copy import deepcopy

import pytest
from fastapi import HTTPException

from test_v2_scenarios import (api, req, target, service, inventory, business_path, http_oracle, browser_oracle,
    plan, draftable, save, approve, queue, terminal)
from shipready.oracle_manifest import (CONTRACT_SCHEMA, CASE_COMPARATOR, OPERATION_COMPARATOR, normalize_contract, digest,
    freeze_run_oracles, execution_target_digest, revalidate_frozen_selected_oracles)
from shipready.operation_oracle import compare_operation_key
from shipready.verdict_ledger import project_ledger, coverage_progression
from shipready.v2_common import request_scope


def contract(comparator=CASE_COMPARATOR):
    base={"schema":CONTRACT_SCHEMA,"source_kind":"approved_spec","comparator_id":comparator,
          "comparator_version":1,"required_evidence":["functional_assertion","client_trigger"],"unit":"count","precision":0,"timezone":"UTC"}
    if comparator==OPERATION_COMPARATOR:
        base.update(source_kind="business_invariant",required_evidence=["client_trigger","independent_readback","detail_readback"],
            allowed_delay_ms=25,operation_key={"same_key":"fixture-A","new_key":"fixture-B","initial_count":0,
            "after_duplicate_count":1,"after_new_key_count":1})
    return base


def make_rule(api,p,expected,*,c=None):
    return req(api,"POST",business_path(p)+"/requirements",{"revision":p["revision"],"title":"Frozen public synthetic criterion",
      "source":{"document":"Synthetic operator spec","paragraph":"p1","text":"Independently supplied expected result"},
      "expected":json.dumps(expected,ensure_ascii=False) if isinstance(expected,dict) else expected,
      "scope":"isolated public fixture only","oracle_contract":c or contract()},201)


def review(api,p,r,reviewer="QA01",state="approve",status=200):
    return req(api,"POST",business_path(p)+f"/requirements/{r['requirement_id']}/{state}",
      {"requirement_version":r["requirement_version"],**({"approver_ref":reviewer} if reviewer is not None else {})},status)


def generated(api,p,isolated=False):
    preview=plan(api,p)
    candidate,=draftable(preview)
    return approve(api,save(api,p,preview,candidate,isolated=isolated))


def frozen(tmp_path,p,cases,plans=None):
    with request_scope(tmp_path):
        return freeze_run_oracles(p,cases,execution_plans=plans)


def run_scope(run,scope):
    # Role03's isolated copy intentionally does not own root's queue file.
    # For integrated QA set this flag; actual queue hook must then be present.
    if "oracle_scope" not in run:
        assert os.environ.get("SHIPREADY_REQUIRE_ORACLE_INTEGRATION")!="1","root queue hook missing"
        return {**run,"oracle_scope":scope}
    assert run["oracle_scope"]["project_id"]==scope["project_id"]
    return run


def test_explicit_approval_receipt_and_scope_guards(api,tmp_path):
    with service() as (registered,seen):
        p=target(api,mode="service",service=registered)
        inv=inventory(api,p)
        r=make_rule(api,p,http_oracle())
        assert review(api,p,r,None,status=422)["code"]=="INVALID_ORACLE_CONTRACT"
        review(api,p,r)
        # Direct caller-supplied business assertion may not borrow the new contract.
        raw=req(api,"POST","/cases",{"project_id":p["project_id"],"title":"Unbound assertion",
            "requirement_refs":[r["reference"]],"steps":[{"action":"api","method":"GET","path":"/api/slots/sample-1"}],
            "assertions":[{"kind":"api_field","field":"slots","expected":999}],"oracle_source":"operator guessed"},201)
        assert req(api,"POST",f"/cases/{raw['case_id']}/approve",{"case_version":1},409)["code"]=="ORACLE_CASE_NOT_BOUND"
        case=generated(api,p,True)
        plan_stub={"case_id":case["case_id"],"case_version":case["case_version"],"project_id":p["project_id"],
          "revision":p["revision"],"rule_digest":case["rule_digest"],"policy_digest":"f"*64,
          "lane":"APPROVED_API_REPLAY","target_digest":execution_target_digest(p)}
        scope=frozen(tmp_path,p,[case],[plan_stub])
        manifest,=[m for m in scope["manifests"] if m["selected"]]
        assert manifest["validity"]=="PINNED_APPROVED" and manifest["approver_ref"]=="QA01"
        assert manifest["target_digest"]==plan_stub["target_digest"]==scope["target_digest"]
        assert manifest["policy_digest"]=="f"*64 and manifest["source_digest"]
        assert "/api/slots/sample-1" not in json.dumps(scope) and "Synthetic operator spec" not in json.dumps(scope)
        with request_scope(tmp_path):
            with pytest.raises(HTTPException):
                freeze_run_oracles(p,[case],execution_plans=[{**plan_stub,"target_digest":"0"*64}])
            revalidate_frozen_selected_oracles(p,[case],scope,[plan_stub])
        # Unrelated draft does not invalidate the frozen selected rule.
        make_rule(api,p,http_oracle())
        with request_scope(tmp_path): revalidate_frozen_selected_oracles(p,[case],scope,[plan_stub])
        review(api,p,r,state="retire")
        with request_scope(tmp_path):
            with pytest.raises(HTTPException) as err: revalidate_frozen_selected_oracles(p,[case],scope,[plan_stub])
            assert err.value.detail["code"]=="ORACLE_CONTRACT_STALE"
        assert seen==[]


def test_live_http_ledger_retains_confirmed_failure_but_marks_missing_other_assertion(api,tmp_path,monkeypatch):
    import shipready.v2_runs as runs
    from shipready.verdict_ledger import append_review,review_detail,list_reviews
    with service() as (registered,seen):
        p=target(api,mode="service",service=registered)
        inventory(api,p)
        oracle=http_oracle()
        oracle["plans"][0]["vectors"][0]["expected"]["slots"]=4
        r=make_rule(api,p,oracle)
        review(api,p,r)
        case=generated(api,p,True)
        frozen_scope=frozen(tmp_path,p,[case])
        result=terminal(api,queue(api,p,[case],isolate=True))
        assert result["status"]=="FAIL" and seen==["/api/slots/sample-1"]
        result=run_scope(result,frozen_scope)
        scope=result["oracle_scope"]
        with request_scope(tmp_path):
            ledger=project_ledger(result)
        assert {e["assertion_status"] for e in ledger["entries"]}=={"PASS","FAIL"},ledger
        assert all(e["execution_status"]=="EXECUTED" and e["evidence_status"]=="COMPLETE" for e in ledger["entries"])
        assert all(ref["source_kind"]=="client_observed" for e in ledger["entries"] for ref in e["observation_refs"])
        # Bind isolated test run to its real pre-frozen scope without changing
        # persisted production data. Integrated root hook supplies it directly.
        original=runs.get_run
        def audited(run_id):
            return run_scope(original(run_id),scope)
        monkeypatch.setattr(runs,"get_run",audited)
        with request_scope(tmp_path):
            receipt=append_review(p["project_id"],p["revision"],result["run_id"],"QA01")
            assert receipt["prior_record_id"] is None
            prior_json=json.dumps(review_detail(p["project_id"],p["revision"],result["run_id"],receipt["record_id"]),sort_keys=True)
        passing=next(o for o in result["observations"] if o["status"]=="PASS" and o["kind"]=="api_status")
        ev=next(e for e in result["evidence"] if e["evidence_id"] in passing["evidence_ids"])
        (tmp_path/"v2-evidence"/result["run_id"]/ev["filename"]).write_bytes(b"synthetic corrupted proof")
        with request_scope(tmp_path):
            after=audited(result["run_id"])
            assert after["status"]=="FAIL"
            ledger=project_ledger(after)
            assert {e["assertion_status"] for e in ledger["entries"]}=={"FAIL","UNKNOWN"},ledger
            assert next(e for e in ledger["entries"] if e["assertion_status"]=="UNKNOWN")["recorded_assertion_status"]=="PASS"
            progress=coverage_progression(scope,ledger)
            assert progress["counts"]["FAIL"]==1 and progress["incomplete"]==1 and progress["counts"]["PASS"]==0
            second=append_review(p["project_id"],p["revision"],result["run_id"],"QA02")
            assert second["prior_record_id"]==receipt["record_id"]
            assert len(list_reviews(p["project_id"],p["revision"],result["run_id"]))==2
            assert json.dumps(review_detail(p["project_id"],p["revision"],result["run_id"],receipt["record_id"]),sort_keys=True)==prior_json
            with pytest.raises(HTTPException): append_review("project_"+("0"*32),p["revision"],result["run_id"],"QA01")
        assert seen==["/api/slots/sample-1"]


def test_no_machine_oracle_no_pass_and_operation_lane_blocked(api,tmp_path):
    p=target(api)
    r=make_rule(api,p,"Approved operation-key invariant",c=contract(OPERATION_COMPARATOR))
    review(api,p,r)
    preview=plan(api,p)
    assert not draftable(preview)
    assert any("独立写入" in " ".join(row.get("limitations",[])) for row in preview["scenarios"])
    scope=frozen(tmp_path,p,[])
    progress=coverage_progression(scope,mode="CURRENT_INVENTORY_PREVIEW")
    assert progress["counts"]["BLOCKED"]==1 and len(progress["rows"])==1
    assert [r["n"] for r in progress["stages"]]==[1,1,0,0,0,0]
    assert project_ledger({"run_id":"old","project_id":p["project_id"],"revision":p["revision"]})["status"]=="LEGACY_NOT_COLLECTED"


def test_operation_comparator_full_proof_and_negative_controls():
    spec=normalize_contract(contract(OPERATION_COMPARATOR))
    scope={"project_id":"project_public","revision":"rev_public","run_id":"run_public","case_id":"case_public",
        "case_version":1,"rule_digest":"f"*64}
    a,b=digest("fixture-A"),digest("fixture-B")
    first,second=digest("logical-A"),digest("logical-B")
    phases=["baseline","same_first","same_second","after_duplicate","detail","new_operation","after_new"]
    def sample():
        rows=[]
        for i,phase in enumerate(phases):
            state=phase in {"baseline","after_duplicate","after_new"}
            row={**scope,"schema":"shipready.operation-observation/v1","phase":phase,"observation_id":f"o{i}",
              "independently_verified":True,"completeness":"COMPLETE","source_kind":"independent_service_read" if state else "client_observed",
              "evidence_id":f"ev{i}","evidence_digest":digest(phase),"clock_id":"state" if state else "client",
              "seq":i+1,"causal_after":f"o{i-1}" if i else None}
            if state:
                row["records"]={a:[] if i==0 else [first],b:[second] if i==6 else []}
                row.update(window_complete=True,window_elapsed_ms=25)
            elif phase=="detail": row.update(operation_key_digest=a,logical_id_digest=first)
            else: row.update(operation_key_digest=b if phase=="new_operation" else a,operation_id=f"op{i}",request_id=f"req{i}",trigger_observed=True)
            rows.append(row)
        return rows
    assert compare_operation_key(spec,scope,sample())["status"]=="PASS"
    rows=sample();rows[3]["records"][a].append(digest("duplicate"))
    assert compare_operation_key(spec,scope,rows)["status"]=="FAIL"
    for change in ("foreign","self_report","short_window","reuse","wrong_cause","missing"):
        rows=sample()
        if change=="foreign": rows[3]["project_id"]="project_other"
        elif change=="self_report": rows[3]["source_kind"]="service_reported"
        elif change=="short_window": rows[3]["window_elapsed_ms"]=24
        elif change=="reuse": rows[2]["request_id"]=rows[1]["request_id"]
        elif change=="wrong_cause": rows[3]["causal_after"]="o0"
        else: rows.pop(3)
        assert compare_operation_key(spec,scope,rows)["status"]=="UNKNOWN",change
    rows=sample();rows[0]["records"][a]=[first]
    assert compare_operation_key(spec,scope,rows)["status"]=="BLOCKED"


def test_real_browser_measured_boundary_vs_missing_trigger(api,tmp_path):
    # An original browser may report a step failure. The new ledger leaves
    # a missing trigger unadjudicated instead of counting a business defect.
    p=target(api,broken=True)
    r=make_rule(api,p,browser_oracle(base_only=True))
    review(api,p,r)
    missing=browser_oracle(base_only=True)
    missing["plans"][0]["steps"][1]["target"]={"test_id":"nonexistent-public-fixture"}
    r2=make_rule(api,p,missing);review(api,p,r2)
    approved=[]
    for locator in ("days","nonexistent-public-fixture"):
        out=plan(api,p)
        row=next(item for item in draftable(out) if item["draft"]["steps"][1]["target"]["test_id"]==locator)
        approved.append(approve(api,save(api,p,out,row)))
    scope=frozen(tmp_path,p,approved)
    run=terminal(api,queue(api,p,approved))
    assert run["status"]=="FAIL",run
    run=run_scope(run,scope)
    with request_scope(tmp_path): ledger=project_ledger(run)
    measured=next(e for e in ledger["entries"] if e["case_id"]==approved[0]["case_id"])
    missing_trigger=next(e for e in ledger["entries"] if e["case_id"]==approved[1]["case_id"])
    assert measured["assertion_status"]=="FAIL" and measured["evidence_status"]=="COMPLETE",measured
    assert missing_trigger["assertion_status"]=="UNKNOWN" and missing_trigger["execution_status"]=="BLOCKED",missing_trigger


def _v4_formula_fixture():
    """Independent deterministic comparator vectors, not runtime attestation."""
    from shipready.oracle_manifest import OPERATION_PHASES
    scope={"project_id":"project_public_v4","revision":"rev_public_v4","run_id":"run_public_v4",
        "case_id":"case_public_v4","case_version":2,"rule_digest":"1"*64,"plan_digest":"2"*64,"target_build":"3"*64}
    same,new=digest("synthetic-K"),digest("synthetic-K2")
    a,b=digest("logical-A"),digest("logical-B")
    role={phase:"role_"+("a"*32 if phase!="new_operation" else "b"*32) for phase in ("same_first","same_second","detail","new_operation")}
    reads={"baseline":"before","after_duplicate":"repeat","after_new":"new_key"}
    rows=[]
    for index,phase in enumerate(OPERATION_PHASES):
        source="independent_service_read" if phase in reads else "client_observed"
        row={**scope,"schema":"shipready.operation-observation/v1","phase":phase,"source_kind":source,
             "independently_verified":True,"completeness":"COMPLETE","observation_id":f"obs_v4_{index}",
             "evidence_id":f"ev_v4_{index}","evidence_digest":digest("test-"+phase),
             "clock_id":"read-clock" if phase in reads else "client-clock","seq":index+1,
             "causal_after":f"obs_v4_{index-1}" if index else None}
        if phase in reads:
            sid=f"snap_v4_{index}"
            row.update(stage=reads[phase],snapshot_id=sid,group_snapshot_ids={same:sid,new:sid},
                records={same:[] if phase=="baseline" else [a],new:[b] if phase=="after_new" else []},
                window_complete=True,window_elapsed_ms=25,allowed_delay_ms=25)
        else:
            row.update(page_id=f"pg_{index}",operation_id=f"op_{index}",request_id=f"rq_{index}",
                operation_key_digest=new if phase=="new_operation" else same,role_ref=role[phase],trigger_observed=True,
                gesture_kind="NAVIGATE" if phase=="detail" else "NATIVE_ENTER" if phase=="same_second" else "NATIVE_CLICK")
            if phase=="detail":row["logical_id_digest"]=a
        rows.append(row)
    return same,new,a,b,scope,rows,role


def test_v4_predeclared_comparator_same_total_wrong_ownership_and_complete_control():
    from shipready.operation_oracle import _compare_bound
    from copy import deepcopy
    same,new,a,b,scope,rows,role=_v4_formula_fixture()
    def judge(values):
        return _compare_bound(same,new,25,scope,values,strict=True,role_ref=role)
    assert judge(rows)["status"]=="PASS"
    # Same global count (2), different ownership. The current independent
    # keyed snapshots show an actual distinct-key rule violation.
    wrong=deepcopy(rows)
    wrong[-1]["records"]={same:[a,b],new:[]}
    assert sum(map(len,wrong[-1]["records"].values()))==2
    assert judge(wrong)["reason_code"]=="APPROVED_DISTINCT_KEY_INVARIANT_VIOLATED"
    duplicate=deepcopy(rows);duplicate[3]["records"][same].append(b)
    assert judge(duplicate)["reason_code"]=="APPROVED_DUPLICATE_WRITE_INVARIANT_VIOLATED"
    mismatch=deepcopy(rows);mismatch[4]["logical_id_digest"]=b
    assert judge(mismatch)["reason_code"]=="DETAIL_AND_INDEPENDENT_READBACK_DISAGREE"
    occupied=deepcopy(rows);occupied[0]["records"][same]=[a]
    assert judge(occupied)["status"]=="BLOCKED"


@pytest.mark.parametrize("defect",[
    "missing","cross_revision","cross_build","cross_plan","wrong_case_version",
    "mixed_snapshot","stale_snapshot","incomplete_window","changed_window","partial_read",
    "self_reported","wrong_predecessor","reused_artifact","reused_request","api_substitute","wrong_role"
])
def test_v4_incomplete_or_mismatched_wrong_key_proof_never_fails_business(defect):
    """Pure negative controls: even a wrong expected state is not a business
    defect until every independently required event/artifact is present."""
    from shipready.operation_oracle import _compare_bound
    same,new,a,b,scope,rows,roles=_v4_formula_fixture()
    rows[-1]["records"]={same:[a,b],new:[]}
    if defect=="missing": rows.pop(3)
    elif defect=="cross_revision":rows[3]["revision"]="rev_other"
    elif defect=="cross_build":rows[3]["target_build"]="f"*64
    elif defect=="cross_plan":rows[3]["plan_digest"]="f"*64
    elif defect=="wrong_case_version":rows[3]["case_version"]=1
    elif defect=="mixed_snapshot":rows[3]["group_snapshot_ids"][same]="snap_wrong"
    elif defect=="stale_snapshot":
        rows[3]["snapshot_id"]=rows[0]["snapshot_id"];rows[3]["group_snapshot_ids"]=dict(rows[0]["group_snapshot_ids"])
    elif defect=="incomplete_window":rows[-1]["window_elapsed_ms"]=24
    elif defect=="changed_window":rows[-1]["allowed_delay_ms"]=0
    elif defect=="partial_read":rows[-1]["completeness"]="PARTIAL"
    elif defect=="self_reported":rows[3]["source_kind"]="service_reported"
    elif defect=="wrong_predecessor":rows[4]["causal_after"]="unknown_obs"
    elif defect=="reused_artifact":rows[-1]["evidence_id"]=rows[0]["evidence_id"]
    elif defect=="reused_request":rows[2]["request_id"]=rows[1]["request_id"]
    elif defect=="api_substitute":rows[1]["gesture_kind"]="API_REPLAY"
    elif defect=="wrong_role":rows[5]["role_ref"]="role_"+'c'*32
    result=_compare_bound(same,new,25,scope,rows,strict=True,role_ref=roles)
    assert result["status"]=="UNKNOWN",result


def _negative_v4_manifest(plan):
    """A hash-consistent claim used only to demonstrate lack of authority.
    No LIVE owner registration is fabricated or accepted in tests."""
    from shipready.oracle_manifest import OPERATION_PHASES, OPERATION_ASSERTION_ID
    same,new=plan["owner_actions"][0]["operation_key_digest"],plan["owner_actions"][-1]["operation_key_digest"]
    counts={"initial_count":0,"after_duplicate_count":1,"after_new_key_count":1}
    m={k:plan[k] for k in ("project_id","revision","case_id","case_version","rule_digest","policy_digest",
                           "plan_digest","target_digest","target_build","role_ref","run_id")}
    m.update(schema="OracleManifest/v1",validity="PINNED_OPERATION_RULE",explicit_contract=True,selected=True,lane="OWNER_TARGET",
        comparator_id=OPERATION_COMPARATOR,comparator_version=1,requirement_id="req_"+"a"*32,requirement_version=1,
        requirement_digest="e"*64,source_digest="c"*64,source_kind="business_invariant",source_ref="req_"+"a"*32+"@1",
        approval_receipt_id="orreview_test",approval_receipt_digest="f"*64,expected_digest=digest({**counts,"key_digests":[same,new]}),
        input_digest="8"*64,operation_key_digests=[same,new],operation_expected_counts=counts,allowed_delay_ms=25,
        owner_registration_id=plan["registration_id"],owner_mode=plan["mode"],owner_approval_digest=plan["approval_digest"],
        owner_qualification_digest=plan["qualification_digest"],action_manifest_digest=plan["action_manifest_digest"],
        plan_expires_at=plan["expires_at"],client_phases=[{k:a[k] for k in ("phase","step_id","gesture_kind","role_ref","operation_key_digest")}
        for a in plan["owner_actions"]],required_evidence=[{"assertion_id":OPERATION_ASSERTION_ID,"kind":"operation_key_uniqueness",
                                                          "phases":list(OPERATION_PHASES)}])
    return {**m,"manifest_digest":digest(m)}


def test_v4_forged_hash_consistent_claim_cannot_activate_or_rewrite_history():
    from shipready.execution_plan import _digest
    from shipready.oracle_manifest import verify_operation_manifest
    from shipready.operation_oracle import evaluate_verified_operation,run_verified_operation
    from shipready.verdict_ledger import project_owner_operation_ledger
    from copy import deepcopy
    s,n,_,_,scope,_,roles=_v4_formula_fixture()
    plan={**scope,"run_id":scope["run_id"],"role_ref":roles["same_first"],"mode":"LIVE","target_digest":"5"*64,
          "policy_digest":"6"*64,"registration_id":"ownerreg_forged","approval_digest":"7"*64,
          "qualification_digest":"8"*64,"action_manifest_digest":"9"*64,"expires_at":"2050-01-01T00:00:00Z",
          "owner_actions":[{"phase":phase,"step_id":f"s{i}","gesture_kind":"NAVIGATE" if phase=="detail" else "NATIVE_CLICK",
                             "role_ref":roles[phase],"operation_key_digest":n if phase=="new_operation" else s}
                            for i,phase in enumerate(roles)]}
    plan["action_manifest_digest"]=_digest(plan["owner_actions"]);plan.pop("plan_digest")
    plan["plan_digest"]=_digest(plan)
    manifest=_negative_v4_manifest(plan)
    assert verify_operation_manifest(manifest)
    class Fake:
        def __getattr__(self,_):
            pytest.fail("untrusted pseudo adapter was invoked")
    refs={phase:{"evidence_id":f"ev_claim_{i}","evidence_digest":digest(f"claim{i}")} for i,phase in enumerate(
        ("baseline","same_first","same_second","after_duplicate","detail","new_operation","after_new"))}
    fake=Fake()
    assert evaluate_verified_operation(manifest,owner_runtime=fake,readback_registry=fake,phase_refs=refs)["status"]=="BLOCKED"
    assert run_verified_operation(manifest,owner_runtime=fake,readback_registry=fake,reader_ref="reader_claim",
        deadline_ns=1_000_000_000_000,execution_plan=plan)["status"]=="BLOCKED"
    record={"project_id":manifest["project_id"],"revision":manifest["revision"],"run_id":manifest["run_id"],
        "status":"PASS","owner_operation_manifest":manifest,"owner_operation_phase_refs":refs,
        "owner_operation_recorded":{"status":"PASS","reason_code":"synthetic historical claim"},
        "planned_cases":[{"case_id":manifest["case_id"],"case_version":manifest["case_version"],
            "rule_digest":manifest["rule_digest"],"execution_plan_digest":manifest["plan_digest"]}],
        "execution_plans":[plan]}
    frozen=deepcopy(record)
    audit=project_owner_operation_ledger(record,owner_runtime=fake,readback_registry=fake)
    assert audit["status"]=="BLOCKED" and audit["recorded_status"]=="PASS" and record==frozen
    assert audit["entry"]["evidence_status"]!="COMPLETE"
