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
