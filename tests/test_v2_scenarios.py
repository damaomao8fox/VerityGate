"""Scenario planner proofs: isolated HTTP, sandboxed browser, and stale guards."""
from __future__ import annotations

import json
import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from fastapi.testclient import TestClient

from veritygate.api import create_app

V2 = "/api/v2"
HTML = """<!doctype html><meta charset=utf-8><form>
<label>日数<input data-testid="days" type="number" required min="1" max="4"></label>
<button data-testid="calculate" type="button">核对</button></form>
<p data-testid="answer"></p><script>
const q = document.querySelector('[data-testid=days]');
const out = document.querySelector('[data-testid=answer]');
document.querySelector('button').onclick = () => {out.textContent =
q.value === '' ? '需填写' : Number(q.value) LOW 1 || Number(q.value) > 4 ? '不可用' : '可用';}
</script>"""


def req(c, method, url, body=None, status=200, query=None):
    response = c.request(method, V2+url, params=query, **({"json": body} if body is not None else {}))
    assert response.status_code == status, response.text[:2000]
    return response.json()


@pytest.fixture
def api(tmp_path):
    with TestClient(create_app(data_dir=tmp_path)) as c:
        yield c


def target(c, previous=None, *, broken=False, mode="static", service=None):
    body = {"mode": mode}
    if mode != "service":
        body["files"] = [{"path": "index.html", "content": HTML.replace("LOW", "<=" if broken else "<")}]
    if service:
        body["service"] = service
    if previous:
        body["parent_revision"] = previous["revision"]
        route = f"/projects/{previous['project_id']}/revisions"
    else:
        route = "/projects/import"
        body["name"] = "Synthetic schedule quota test"
    return req(c, "POST", route, body, 201)


def business_path(p):
    return f"/knowledge/projects/{p['project_id']}"


def rule(c, p, oracle, *, approved=True, title="Booking advance limit"):
    res = req(c, "POST", business_path(p)+"/requirements", {"revision":p["revision"], "title":title,
        "source":{"document":"Independent synthetic booking contract", "paragraph":"Accepted days",
                  "text":"Synthetic independent desk requirement, written before running the fixture."},
        "scope":"Only the synthetic booking calculator and its isolated HTTP demo.",
        "expected":oracle if isinstance(oracle, str) else json.dumps(oracle, ensure_ascii=False)}, 201)
    if approved:
        req(c, "POST", business_path(p)+f"/requirements/{res['requirement_id']}/approve",
            {"requirement_version":res["requirement_version"]})
    return res


def plan_route(p):
    return f"/projects/{p['project_id']}/revisions/{p['revision']}/scenarios"


def plan(c, p, run_id=None):
    return req(c, "GET", plan_route(p), query={"run_id":run_id} if run_id else None)


def draftable(preview):
    return [row for row in preview["scenarios"] if row["readiness"]=="DRAFT_READY"]


def save(c, p, preview, row, *, isolated=False, status=201):
    return req(c, "POST", plan_route(p)+"/drafts", {"scenario_id":row["scenario_id"],
        "preview_digest":preview["preview_digest"], "run_id":preview["run_id"],
        "confirm_isolated_target":isolated}, status)


def approve(c, case):
    return req(c, "POST", f"/cases/{case['case_id']}/approve", {"case_version":case["case_version"]})


def queue(c, p, cases, *, isolate=False, status=202):
    return req(c, "POST", "/runs", {"project_id":p["project_id"],"revision":p["revision"],
        "case_ids":[case["case_id"] for case in cases],
        **({"confirm_scenario_isolated_target":True} if isolate else {})}, status)


def terminal(c, queued):
    deadline=time.monotonic()+40
    while time.monotonic()<deadline:
        result=req(c,"GET",f"/runs/{queued['run_id']}")
        if result["status"] not in {"RUNNING","QUEUED"}:
            return result
        time.sleep(.08)
    pytest.fail("run did not finish")


def browser_oracle(*, upto=4, expected="可用", base_only=False):
    plan_def={"name":"预约日数", "steps":[{"action":"open"},{"action":"fill","target":{"test_id":"days"},"value_from":"days"},
        {"action":"click","target":{"test_id":"calculate"}}],
        "assertions":[{"kind":"text","target":{"test_id":"answer"},"expected_from":"message"}]}
    if base_only:
        plan_def["vectors"]=[{"name":"下界","category":"BOUNDARY","inputs":{"days":"1"},"expected":{"message":expected}}]
    else:
        plan_def["integer_range"]={"input":"days","min":1,"max":upto,"accepted":{"message":expected},
                                  "rejected":{"message":"不可用"},"empty":{"message":"需填写"}}
    return {"schema":"veritygate.scenario-oracle/v1","plans":[plan_def]}


def http_oracle(path="/api/slots/sample-1"):
    return {"schema":"veritygate.scenario-oracle/v1","plans":[{"name":"Get slot",
       "steps":[{"action":"api","method":"GET","path_from":"path"}],
       "assertions":[{"kind":"api_status","expected":200},{"kind":"api_field","field":"slots","expected_from":"slots"}],
       "vectors":[{"name":"Normal","category":"NORMAL","inputs":{"path":path},"expected":{"slots":3}}]}]}


@contextmanager
def service(*, methods=("GET",)):
    seen=[]
    class Local(BaseHTTPRequestHandler):
        def log_message(self,*_): pass
        def do_GET(self):
            seen.append(self.path)
            content=b'{"slots":3}'
            self.send_response(200)
            self.send_header("Content-Type","application/json")
            self.send_header("Content-Length",str(len(content)))
            self.end_headers()
            self.wfile.write(content)
    server=ThreadingHTTPServer(("127.0.0.1",0),Local)
    worker=threading.Thread(target=server.serve_forever,daemon=True)
    worker.start()
    try:
        yield {"base_url":f"http://127.0.0.1:{server.server_port}","authorized":True,
               "path_prefix":"/api", "allowed_methods":list(methods)},seen
    finally:
        server.shutdown()
        server.server_close()
        worker.join(2)


def inventory(c, p, paths=("/api/slots/{id}",), approve_inv=True):
    path=business_path(p)+"/api-inventory"
    inv=req(c,"POST",path,{"revision":p["revision"],"document":"Synthetic HTTP method and route ledger",
           "endpoints":[{"method":"GET","path_template":x} for x in paths]},201)
    if approve_inv:
        req(c,"POST",f"{path}/{inv['inventory_id']}/approve",{"version":1})
    return inv


def test_profile_only_prose_and_draft_rule_are_not_oracles(api):
    p=target(api)
    rule(api,p,"Obey the agreed time limits.")
    rule(api,p,browser_oracle(),approved=False)
    preview=plan(api,p)
    assert preview == plan(api,p)
    assert not draftable(preview)
    assert preview["model_calls"]==0 and preview["auto_execution"] is False
    assert preview["approved_requirement_count"]==1
    assert {"BOUNDARY","FORM_VALIDATION","EMPTY_INVALID","PERSISTENCE"} <= {row["category"] for row in preview["scenarios"]}
    assert all(row["result"]["status"]=="UNKNOWN" for row in preview["scenarios"])
    assert save(api,p,preview,preview["scenarios"][0],status=409)["code"]=="SCENARIO_NOT_DRAFTABLE"
    assert req(api,"GET","/cases",query={"project_id":p["project_id"]})==[]
    assert req(api,"GET","/runs",query={"project_id":p["project_id"]})==[]


def test_dedup_explicit_review_and_forged_oracle_refused(api):
    p=target(api)
    rule(api,p,browser_oracle(base_only=True))
    rule(api,p,browser_oracle(base_only=True))
    preview=plan(api,p)
    row,=draftable(preview)
    assert preview["deduplicated"]>=1
    assert req(api,"POST","/cases",row["draft"],422)["code"]=="INVALID_CASE"
    assert req(api,"POST","/cases/import",{"project_id":p["project_id"],"cases":[row["draft"]]},422)["code"]=="INVALID_CASE"
    c=save(api,p,preview,row)
    assert queue(api,p,[c],status=409)["code"]=="CASE_NOT_APPROVED"
    assert req(api,"PUT",f"/cases/{c['case_id']}",{"oracle_source":"unbound fallback"},422)["code"]=="INVALID_CASE"
    assert req(api,"PUT",f"/cases/{c['case_id']}",{"assertions":[{"kind":"visible","test_id":"answer","expected":True}]},
               422)["code"]=="INVALID_CASE"
    assert save(api,p,preview,row,status=409)["code"]=="SCENARIO_PREVIEW_STALE"
    assert not draftable(plan(api,p))
    assert len(req(api,"GET","/cases",query={"project_id":p["project_id"]}))==1
    approve(api,c)


def test_concurrent_generated_draft_remains_single(api):
    p=target(api)
    rule(api,p,browser_oracle(base_only=True))
    preview=plan(api,p)
    row,=draftable(preview)
    body={"scenario_id":row["scenario_id"],"preview_digest":preview["preview_digest"]}
    def post():
        return api.post(V2+plan_route(p)+"/drafts",json=body)
    with ThreadPoolExecutor(4) as pool:
        attempts=list(pool.map(lambda _:post(),range(4)))
    assert any(r.status_code==201 for r in attempts)
    assert all(r.status_code in {201,409} for r in attempts)
    assert len({r.json()["case_id"] for r in attempts if r.status_code==201})==1
    assert len(req(api,"GET","/cases",query={"project_id":p["project_id"]}))==1


def test_conflicting_expectation_second_approval_blocks_preview_and_existing_run(api):
    p=target(api)
    rule(api,p,browser_oracle(base_only=True))
    preview=plan(api,p)
    case=approve(api,save(api,p,preview,draftable(preview)[0]))
    rule(api,p,browser_oracle(base_only=True,expected="不可用"))
    out=plan(api,p)
    assert not draftable(out)
    assert any("不同预期" in " ".join(row["limitations"]) for row in out["scenarios"])
    assert queue(api,p,[case],status=409)["code"]=="SCENARIO_ORACLE_CHANGED"


def test_duplicate_json_missing_expectation_and_unimplemented_network_stay_blocked(api):
    p=target(api)
    malformed='{"schema":"veritygate.scenario-oracle/v1","plans":[],"plans":[]}'
    rule(api,p,malformed)
    invalid=browser_oracle(base_only=True)
    invalid["plans"][0]["assertions"]=[{"kind":"visible","test_id":"answer","expected":None}]
    invalid["plans"][0]["vectors"][0]["expected"]={}
    rule(api,p,invalid)
    network=browser_oracle(base_only=True)
    network["plans"][0]["vectors"][0]["category"]="NETWORK_FAILURE"
    rule(api,p,network)
    out=plan(api,p)
    assert not draftable(out)
    limits=" ".join(reason for row in out["scenarios"] if row["readiness"]=="BLOCKED" for reason in row["limitations"])
    assert "唯一键 JSON" in limits and "true 或 false" in limits and "暂不注入" in limits


def test_actual_http_with_double_isolation_and_inventory_revalidation(api):
    with service() as (registered,seen):
        p=target(api,mode="service",service=registered)
        rule(api,p,http_oracle())
        inv=inventory(api,p,approve_inv=False)
        assert not draftable(plan(api,p))
        assert seen==[]
        req(api,"POST",business_path(p)+f"/api-inventory/{inv['inventory_id']}/approve",{"version":1})
        preview=plan(api,p)
        candidate,=draftable(preview)
        assert candidate["confirm_isolated_target_required"]
        assert save(api,p,preview,candidate,status=409)["code"]=="SCENARIO_ISOLATED_TARGET_REQUIRED"
        c=approve(api,save(api,p,preview,candidate,isolated=True))
        assert queue(api,p,[c],status=409)["code"]=="SCENARIO_ISOLATED_TARGET_REQUIRED"
        assert seen==[]
        result=terminal(api,queue(api,p,[c],isolate=True))
        assert result["status"]=="PASS",result
        assert result["scenario_isolated_target_operator_confirmed"] and seen==["/api/slots/sample-1"]
        assert all(item["available"] for item in result["evidence"])
        observed=plan(api,p,result["run_id"])
        assert any(e["kind"]=="VERIFIED_HTTP_TRACE" for row in observed["scenarios"] for e in row["evidence_refs"])
        assert all(row["result"]["status"]!="FAIL" for row in observed["scenarios"])
        req(api,"POST",business_path(p)+f"/api-inventory/{inv['inventory_id']}/retire",{"version":1})
        assert queue(api,p,[c],isolate=True,status=409)["code"]=="SCENARIO_ORACLE_CHANGED"
        assert seen==["/api/slots/sample-1"]


def test_http_write_enabled_and_ambiguous_catalog_fail_closed(api):
    for methods,paths in [(("GET","POST"),("/api/slots/{id}",)),(("GET",),("/api/slots/{id}","/api/slots/sample-1"))]:
        with service(methods=methods) as (registered,seen):
            p=target(api,mode="service", service=registered)
            rule(api,p,http_oracle())
            inventory(api,p,paths)
            result=plan(api,p)
            assert not draftable(result)
            assert result["counts"]["BLOCKED"]>=1
            assert seen==[]


def test_queued_rule_retirement_blocks_before_target_access(api):
    with service() as (registered,seen):
        p=target(api,mode="service",service=registered)
        criterion=rule(api,p,http_oracle())
        inventory(api,p)
        preview=plan(api,p)
        c=approve(api,save(api,p,preview,draftable(preview)[0],isolated=True))
        gate=api.app.state.capacity
        api.portal.call(gate.acquire)
        try:
            queued=queue(api,p,[c],isolate=True)
            req(api,"POST",business_path(p)+f"/requirements/{criterion['requirement_id']}/retire",
                {"requirement_version":1})
        finally:
            api.portal.call(gate.release)
        result=terminal(api,queued)
        assert result["status"]=="BLOCKED" and seen==[] and result["evidence"]==[]
        assert all(case["status"]=="BLOCKED" for case in result["cases"])


def test_actual_browser_derived_inclusive_bounds_failure_and_retest(api,tmp_path):
    p=None
    original=None
    failure_run=None
    evidence_path=None
    for broken, expected_status in ((False,"PASS"),(True,"FAIL"),(False,"PASS")):
        current=target(api,p,broken=broken)
        axis=rule(api,current,browser_oracle())
        preview=plan(api,current)
        candidates=draftable(preview)
        assert len(candidates)==6
        assert {r["draft"]["steps"][1]["value"] for r in candidates}=={"0","1","2","4","5",""}
        approved=[]
        for value in ("0","1","2","4","5",""):
            fresh=plan(api,current)
            row=next(row for row in draftable(fresh) if row["draft"]["steps"][1]["value"]==value)
            approved.append(approve(api,save(api,current,fresh,row)))
        if original:
            assert queue(api,current,[original],status=409)["code"]=="SCENARIO_REVISION_MISMATCH"
        result=terminal(api,queue(api,current,approved))
        if result["status"]=="BLOCKED" and not p and os.environ.get("VERITYGATE_REQUIRE_BROWSER")!="1":
            pytest.skip("Chromium sandbox could not run in this test environment.")
        assert result["status"]==expected_status,result
        if broken:
            failure_run=result["run_id"]
            fails=[o for o in result["observations"] if o["status"]=="FAIL"]
            obs,=fails
            assert (obs["expected"],obs["actual"])==("可用","不可用")
            again=plan(api,current,result["run_id"])
            reg,=[row for row in again["scenarios"] if row["readiness"]=="REGRESSION_SUGGESTED"]
            assert reg["result"]["historical"] and reg["result"]["status"]=="FAIL"
            assert reg["draft"] is None and reg["evidence_refs"]
            for item in result["evidence"]:
                if item["evidence_id"] in obs["evidence_ids"]:
                    evidence_path=tmp_path/"v2-evidence"/result["run_id"]/item["filename"]
                    break
            assert evidence_path
            evidence_path.write_bytes(b"corrupted synthetic evidence")
            after=plan(api,current,result["run_id"])
            assert not any(row["readiness"]=="REGRESSION_SUGGESTED" for row in after["scenarios"])
        else:
            assert not any(row["readiness"]=="REGRESSION_SUGGESTED" for row in plan(api,current,result["run_id"])["scenarios"])
        if failure_run and not broken:
            other=plan(api,current,failure_run)
            assert other["run_selection"]=="RUN_REVISION_MISMATCH"
            assert all(not row["evidence_refs"] for row in other["scenarios"])
        p=current
        original=approved[0]
