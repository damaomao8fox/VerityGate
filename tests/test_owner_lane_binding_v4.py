"""The public workbench cannot register a qualified executor or forge a verdict."""
from pathlib import Path
import tempfile
import pytest
from fastapi.testclient import TestClient
from shipready.api import create_app
from shipready.qualified_owner_context import current_owner_bindings
from unittest.mock import patch


def request_payload():
    return {"execution_lane":"OWNER_TARGET","project_id":"synthetic-project","revision":"rev1",
        "case_ids":["synthetic-case"],"case_versions":{"synthetic-case":1},
        "role_ref":"role_"+"a"*32,"confirm_owner_isolated_target":True}


def test_owner_default_closed_no_project_or_queue_access():
    assert current_owner_bindings() is None
    with tempfile.TemporaryDirectory() as d, TestClient(create_app(data_dir=Path(d))) as c:
        with patch("shipready.v2_projects.get_revision",side_effect=AssertionError("no target discovery")) as target:
            response=c.post("/api/v2/runs",json=request_payload())
        assert response.status_code==409
        assert response.json()["code"]=="OWNER_RUNTIME_UNAVAILABLE"
        target.assert_not_called()
        assert c.get("/api/v2/runs").json()==[]


def test_public_payload_cannot_register_or_submit_an_observed_verdict():
    with tempfile.TemporaryDirectory() as d, TestClient(create_app(data_dir=Path(d))) as c:
        for k,val in [("owner_bindings",{"authorized":True}),("owner_operation_phase_refs",{"baseline":{"independently_verified":True}}),
                      ("verified",True),("owner_operation_recorded",{"status":"PASS"})]:
            response=c.post("/api/v2/runs",json={**request_payload(),k:val})
            assert response.status_code in (409,422),response.text
        assert c.get("/api/v2/runs").json()==[]


def test_app_factory_requires_concrete_trusted_local_bindings():
    with pytest.raises(TypeError):
        create_app(owner_bindings={"qualified":True})


def test_existing_standard_run_rejects_owner_options_without_explicit_lane():
    with tempfile.TemporaryDirectory() as d, TestClient(create_app(data_dir=Path(d))) as c:
        p=request_payload();p.pop("execution_lane")
        response=c.post("/api/v2/runs",json=p)
        assert response.status_code==422
        assert response.json()["code"]=="INVALID_RUN"


def test_owner_historical_claim_without_trusted_proof_downgrades_view_only():
    from shipready.v2_runs import _db, _json, _get_raw
    from shipready.v2_common import request_scope
    record={"run_id":"owner-history-negative","id":"owner-history-negative","project_id":"synthetic-project",
        "revision":"rev1","functional_status":"PASS","status":"PASS","created_at":"2026-12-27T00:00:00Z",
        "finished_at":"2026-12-27T00:00:01Z","cases":[{"case_id":"synthetic-case","case_version":1,"status":"PASS"}],
        "observations":[],"evidence":[],"events":[],"planned_cases":[],"execution_plans":[],
        "owner_operation_manifest":{"untrusted_fixture":True},"owner_operation_phase_refs":{},
        "owner_operation_recorded":{"status":"PASS","reason_code":"UNTRUSTED_FIXTURE"}}
    with tempfile.TemporaryDirectory() as d, TestClient(create_app(data_dir=Path(d))) as c:
        with request_scope(Path(d)),_db() as db,db:
            db.execute("INSERT INTO v2_runs VALUES(?,?,?,?,?,?)",(record["run_id"],record["project_id"],record["revision"],record["created_at"],record["status"],_json(record)))
        response=c.get("/api/v2/runs/"+record["run_id"])
        assert response.status_code==200,response.text
        view=response.json()
        assert view["status"]=="UNVERIFIED" and view["recorded_status"]=="PASS"
        assert view["owner_operation_ledger"]["status"] in {"BLOCKED","UNKNOWN"}
        assert c.get("/api/v2/runs").json()[0]["status"]=="UNVERIFIED"
        with request_scope(Path(d)):
            assert _get_raw(record["run_id"])==record


def test_enter_is_finite_draft_only_and_ordinary_approval_cannot_enable_it():
    with tempfile.TemporaryDirectory() as d, TestClient(create_app(data_dir=Path(d))) as c:
        project=c.post("/api/v2/projects/import",json={"name":"Owner enter draft control","mode":"static",
            "files":[{"path":"index.html","content":"<!doctype html><form><input data-testid='draft-input'></form>"}]})
        assert project.status_code==201,project.text
        pid=project.json()["project_id"]
        definition={"project_id":pid,"title":"Owner Enter draft","requirement_refs":["R1"],
          "preconditions":[],"steps":[{"action":"open"},{"action":"enter","target":{"test_id":"draft-input"}}],
          "assertions":[{"kind":"visible","target":{"test_id":"draft-input"},"expected":True}],
          "oracle_source":"independent synthetic control"}
        draft=c.post("/api/v2/cases",json=definition)
        assert draft.status_code==201,draft.text
        assert draft.json()["review_state"]=="draft"
        case=draft.json()["case_id"]
        assert c.post(f"/api/v2/cases/{case}/approve",json={}).status_code==409
        for patch_value in ({"value":"arbitrary key"},{"path":"/unexpected"},{"method":"POST"}):
            wrong={**definition,"steps":[{"action":"open"},{"action":"enter","target":{"test_id":"draft-input"},**patch_value}]}
            assert c.post("/api/v2/cases",json=wrong).status_code==422
        assert c.get("/api/v2/runs").json()==[]
