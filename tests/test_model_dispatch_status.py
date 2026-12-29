"""Mode/queue/API contracts, exercised on isolated synthetic data only."""
from __future__ import annotations

from datetime import UTC, datetime
import json
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import time
from contextlib import closing
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

from veritygate import local_analysis as la, sol, v2_agent_analysis as agent
from veritygate.api import create_app
from veritygate.model_dispatch import inline_adapter
from veritygate.v2_model_status import _statistics

STATUS = "/api/v2/models/status"
AGENT = "/api/v2/analysis/agent"
OFF = {"VERITYGATE_ENABLE_SOL":"0", "VERITYGATE_SOL_AGENT_ENABLED":"0", "VERITYGATE_LIVE_ENABLED":"0"}
LOCAL = {"VERITYGATE_LIVE_ENABLED":"1", "VERITYGATE_API_KEY":"synthetic-key-mark-disallowed",
         "VERITYGATE_MODEL":"qwen3.5:9b-q4_K_M", "VERITYGATE_MODEL_ALLOW_LOOPBACK_HTTP":"1",
         "VERITYGATE_API_BASE_URL":"http://127.0.0.1:11434/v1", "VERITYGATE_MODEL_TOKEN_FIELD":"max_tokens"}
T1_ANSWER = {"rules":[{"passage_ids":["P1"], "condition":"", "action":"保存", "expected":"独立合计"}],
             "conflicts":[], "limitations":[]}


class ModelStatusContract(unittest.TestCase):
    def setUp(self):
        folder=tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root=Path(folder.name)
        env=patch.dict(os.environ,{**OFF,"VERITYGATE_DATA_DIR":folder.name})
        env.start()
        self.addCleanup(env.stop)
        self.app=create_app(data_dir=self.root)
        self.client=TestClient(self.app,base_url="http://127.0.0.1",client=("127.0.0.1",32123))
        self.client.__enter__()
        self.addCleanup(self.client.__exit__,None,None,None)

    def call(self,method,path,body=None,expected=200,**kwargs):
        r=self.client.request(method,path,**({"json":body} if body is not None else {}),**kwargs)
        self.assertEqual(r.status_code,expected,r.text[:1200])
        return r.json()

    def states(self,pid=None):
        body=self.call("GET",STATUS if pid is None else STATUS+"?project_id="+pid)
        self.assertEqual(body["schema_version"],1)
        self.assertEqual(body["statistics_scope"],"v2_advisory_jobs")
        self.assertTrue(body["statistics_available"])
        self.assertFalse(body["network_probe_performed"])
        return {row["mode"]:row for row in body["modes"]}

    def project(self,name):
        p=self.call("POST","/api/v2/projects/import",{"name":name,"mode":"source","files":[
            {"path":"orders.js","content":"export const amount = 20;"}]},201)
        self.call("PUT",f"/api/v2/projects/{p['project_id']}/analysis-authorization",{"authorized":True})
        return p

    def order(self,p):
        req={"project_id":p["project_id"],"revision":p["revision"],"task":"T1",
             "requirements":"合成规则：保存后显示独立核算合计。", "cloud_consent":True}
        preview=self.call("POST",AGENT+"/preview",req)
        return self.call("POST",AGENT+"/jobs",{**req,"preview_digest":preview["preview_digest"]},202)

    def test_only_redacted_read_only_configuration_and_loopback(self):
        with patch.object(la,"request_local") as local, patch.object(sol,"invoke") as cli, \
             patch.object(sol,"login_status") as login:
            off=self.states()
            self.assertEqual({k:v["state"] for k,v in off.items()},
                             {"LOCAL_QWEN":"DISABLED","CODEX_CLI":"DISABLED","SOL_AGENT":"DISABLED","OFFLINE":"AVAILABLE"})
            with patch.dict(os.environ,{**LOCAL,"VERITYGATE_ENABLE_SOL":"1","VERITYGATE_SOL_AGENT_ENABLED":"1",
                                        "VERITYGATE_CODEX_EXE":str(self.root/"private-exe-path-marker")}):
                states=self.states()
                self.assertEqual(states["LOCAL_QWEN"]["state"],"CONFIGURED_UNVERIFIED")
                self.assertEqual(states["CODEX_CLI"]["state"],"CONFIGURED_UNVERIFIED")
                self.assertEqual(states["SOL_AGENT"]["state"],"OPERATOR_REQUIRED")
                self.assertEqual(states["LOCAL_QWEN"]["tasks"],["T1","T2","T3","T4","T5"])
                self.assertTrue(states["SOL_AGENT"]["requires_trusted_operator"])
                self.assertIsNone(states["CODEX_CLI"]["reachable"])
                encoded=json.dumps(states)
                for forbidden in ("synthetic-key-mark-disallowed","private-exe-path-marker","11434","api_key","endpoint"):
                    self.assertNotIn(forbidden,encoded)
                with patch.dict(os.environ,{"VERITYGATE_API_BASE_URL":"https://example.invalid/v1"}):
                    self.assertEqual(self.states()["LOCAL_QWEN"]["state"],"BLOCKED")
            self.call("GET",STATUS,expected=403,headers={"x-forwarded-for":"127.0.0.1"})
            self.call("GET",STATUS,expected=403,headers={"origin":"http://example.invalid"})
            self.call("GET",STATUS+"?project_id=not-a-project",expected=404)
            local.assert_not_called();cli.assert_not_called();login.assert_not_called()

    def test_inline_cached_attempts_and_project_scope(self):
        project=self.project("Synthetic model-mode QA project")
        other=self.project("No analysis jobs")
        req={"project_id":project["project_id"],"revision":project["revision"],"task":"T1",
             "requirements":"保存后显示独立合计。"}
        with patch.dict(os.environ,LOCAL), patch.object(la,"request_local",return_value=la.Response(T1_ANSWER,None,None,37,1)) as local:
            job=self.call("POST","/api/v2/analysis",req,202)
            for _ in range(100):
                done=self.call("GET","/api/v2/analysis/"+job["job_id"])
                if done["status"] not in ("queued","running"):
                    break
                time.sleep(.01)
            self.assertEqual(done["status"],"complete",done)
            self.assertTrue(self.call("POST","/api/v2/analysis",req,202)["cached"])
            local.assert_awaited_once()
        history=self.states(project["project_id"])["LOCAL_QWEN"]["statistics"]
        self.assertEqual(history["complete"],2)
        self.assertEqual(history["cached"],1)
        self.assertEqual(history["platform_attempts_recorded"],1)
        self.assertEqual(history["inference_samples"],1)
        self.assertEqual(history["mean_inference_ms"],37)
        self.assertEqual(self.states(other["project_id"])["LOCAL_QWEN"]["statistics"]["complete"],0)

    def test_agent_worker_declare_failure_and_expire_without_writing_on_status(self):
        # Override setUp's explicit opt-out after opening the isolated app.
        with patch.dict(os.environ,{"VERITYGATE_SOL_AGENT_ENABLED":"1"}), patch.object(la,"request_local") as local, \
             patch.object(sol,"invoke") as cli:
            p=self.project("Mock queue lifecycle, not a model result")
            pid=p["project_id"]
            j=self.order(p)
            path=AGENT+"/jobs/"+j["job_id"]
            self.assertEqual(self.states(pid)["SOL_AGENT"]["queue"]["queued"],1)
            lease=self.call("POST",path+"/claim",{"claim_capability":j["claim_capability"],"worker_label":"synthetic"})
            before=self.states(pid)["SOL_AGENT"]
            self.assertEqual(before["queue"]["claimed"],1)
            self.assertEqual(before["statistics"]["worker_submissions_received"],0)
            self.assertIsNone(before["statistics"]["external_model_calls"])
            body={"lease_capability":lease["lease_capability"],"project_id":pid,"reason_code":"WORKER_TIMEOUT"}
            self.call("POST",path+"/decline",{**body,"lease_capability":"x"*43},403)
            self.call("POST",path+"/decline",{**body,"project_id":"another"},404)
            self.call("POST",path+"/decline",{**body,"reason_code":"unrecognized failure"},422)
            ended=self.call("POST",path+"/decline",body)
            self.assertEqual(ended["status"],"blocked")
            self.assertEqual(ended["failure_reason_code"],"WORKER_TIMEOUT")
            self.assertTrue(ended["operator_failure_declared"])
            self.assertFalse(ended["worker_submission_received"])
            self.assertFalse(ended["agent_execution_confirmed"])
            self.assertIsNone(ended["inference_ms"])
            self.assertIsNotNone(ended["queue_ms"])
            self.assertIsNotNone(ended["lifecycle_ms"])
            self.call("POST",path+"/decline",body,409)
            self.call("POST",path+"/submit",{"lease_capability":body["lease_capability"],
                      "project_id":pid,"worker_model":agent.MODEL,"output":T1_ANSWER},409)
            exp=self.order(p)["job_id"]
            dbp=self.root/"upgrade.sqlite3"
            with closing(sqlite3.connect(dbp)) as db, db:
                db.execute("UPDATE v2_agent_analysis_jobs SET expires_at=? WHERE job_id=?",(time.time()-1,exp))
                original=db.execute("SELECT status,finished_at,claim_hash FROM v2_agent_analysis_jobs WHERE job_id=?",(exp,)).fetchone()
            after=self.states(pid)["SOL_AGENT"]
            self.assertEqual(after["queue"]["queued"],0)
            self.assertEqual(after["statistics"]["blocked"],1)
            self.assertEqual(after["statistics"]["expired"],1)
            self.assertEqual(after["statistics"]["platform_attempts_recorded"],0)
            self.assertEqual(after["statistics"]["worker_submissions_received"],0)
            with closing(sqlite3.connect(dbp)) as db:
                stored=db.execute("SELECT status,finished_at,claim_hash FROM v2_agent_analysis_jobs WHERE job_id=?",(exp,)).fetchone()
            self.assertEqual(stored,original)
            self.assertEqual(stored[0],"queued")
            local.assert_not_called();cli.assert_not_called()

    def test_provider_failure_does_not_fail_deterministic_workbench_health(self):
        with patch.dict(os.environ,{"VERITYGATE_ENABLE_SOL":"1","VERITYGATE_CODEX_EXE":"relative-disabled"}):
            self.assertEqual(self.states()["CODEX_CLI"]["state"],"BLOCKED")
            self.assertEqual(self.call("GET","/api/health")["status"],"ok")


class ModelDispatchBoundary(unittest.IsolatedAsyncioTestCase):
    async def test_inline_adapter_uses_exact_requested_mode_and_never_fallbacks(self):
        with patch.dict(os.environ,{**LOCAL,"VERITYGATE_ENABLE_SOL":"1","VERITYGATE_CODEX_EXE":sys.executable}):
            cli,local=inline_adapter("sol"),inline_adapter("local")
            self.assertIsInstance(cli.configured(),sol.SolSettings)
            self.assertIsInstance(local.configured(),la.LocalSettings)
            with patch.object(sol,"request_sol",side_effect=sol.SolError("CODEX_TIMEOUT")) as remote, \
                 patch.object(la,"request_local") as ollama:
                with self.assertRaises(sol.SolError) as exc:
                    await cli.request(cli.configured(),"T1",{})
                self.assertEqual(exc.exception.code,"CODEX_TIMEOUT")
                remote.assert_awaited_once()
                ollama.assert_not_called()
                with self.assertRaises(sol.GatewayError):
                    await cli.request(local.configured(),"T1",{})
                with self.assertRaises(sol.GatewayError):
                    inline_adapter("sol_agent")

    def test_missing_statistics_never_initializes_storage(self):
        with tempfile.TemporaryDirectory() as folder:
            missing=Path(folder)/"missing"
            with patch.dict(os.environ,{"VERITYGATE_DATA_DIR":str(missing)}):
                self.assertEqual(_statistics(None,datetime.now(UTC)),[])
            self.assertFalse(missing.exists())
