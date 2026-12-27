"""Exact reply recovery and receipt negative controls; model output is synthetic."""
from __future__ import annotations
from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import time
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

from shipready import dispatch_receipts as receipts, local_analysis as la, sol, v2_agent_analysis as agent
from shipready.api import create_app
from scripts import agent_work_order as operator

BASE="/api/v2/analysis/agent"
STATUS="/api/v2/models/status"
MODEL=agent.MODEL
ANSWER={"rules":[{"passage_ids":["P1"],"condition":"","action":"保存","expected":"独立合计"}],
        "conflicts":[],"limitations":[]}
ENV={"SHIPREADY_SOL_AGENT_ENABLED":"1","SHIPREADY_ENABLE_SOL":"0","SHIPREADY_LIVE_ENABLED":"0"}


class RecoveryContract(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup);self.root=Path(tmp.name)
        env=patch.dict(os.environ,{**ENV,"SHIPREADY_DATA_DIR":tmp.name})
        env.start();self.addCleanup(env.stop)
        self.client=None
        self.restart()
        self.addCleanup(lambda:self.client.__exit__(None,None,None) if self.client else None)
        self.project=self.call("POST","/api/v2/projects/import",
            {"name":"Isolated recovery negative controls","mode":"source","files":[{"path":"test.js","content":"export const n=1;"}]},201)
        self.pid=self.project["project_id"];self.auth=f"/api/v2/projects/{self.pid}/analysis-authorization"
        self.call("PUT",self.auth,{"authorized":True})
        self.req={"project_id":self.pid,"revision":self.project["revision"],"task":"T1",
                  "requirements":"合成规则：保存后显示独立核算合计。","cloud_consent":True}

    def restart(self):
        if self.client:
            self.client.__exit__(None,None,None)
        self.client=TestClient(create_app(data_dir=self.root),base_url="http://127.0.0.1",client=("127.0.0.1",43123))
        self.client.__enter__()

    def call(self,method,path,body=None,status=200,**kwargs):
        r=self.client.request(method,path,**({"json":body} if body is not None else {}),**kwargs)
        self.assertEqual(r.status_code,status,r.text[:1200]);return r.json()

    def claim(self):
        preview=self.call("POST",BASE+"/preview",self.req)
        j=self.call("POST",BASE+"/jobs",{**self.req,"preview_digest":preview["preview_digest"]},202)
        path=BASE+"/jobs/"+j["job_id"]
        c=self.call("POST",path+"/claim",{"claim_capability":j["claim_capability"],"worker_label":"synthetic"})
        return path,c

    def binding(self,c,answer=ANSWER):
        return {"project_id":self.pid,"input_digest":c["input_digest"],"dispatch_digest":c["wire_digest"],
                "response_digest":la.digest(answer)}

    def witness(self,c,answer=ANSWER):
        return {"kind":"trusted_operator_observed","attempt_id":c["attempt_id"],
                "dispatch_digest":c["wire_digest"],"response_digest":la.digest(answer)}

    def seal(self,path,c,answer=ANSWER):
        return self.call("POST",path+"/seal",{**self.binding(c,answer),"lease_capability":c["lease_capability"]})

    def body(self,c,answer=ANSWER):
        return {**self.binding(c,answer),"recovery_capability":c["recovery_capability"],"output":answer,"worker_model":MODEL}

    def test_exact_sealed_replay_is_a_new_record_never_a_model_call(self):
        with patch.object(la,"request_local") as local,patch.object(sol,"invoke") as cli:
            path,c=self.claim()
            self.assertEqual(c["dispatch_receipt"]["schema"],receipts.SCHEMA)
            self.assertEqual(c["dispatch_receipt"]["dispatch_digest"],c["wire_digest"])
            self.assertEqual(c["dispatch_receipt"]["execution_evidence"]["external_model_calls"],None)
            self.seal(path,c)
            # Immutable seal. Model content and capabilities remain local.
            changed={**ANSWER,"limitations":["distinct response"]}
            self.call("POST",path+"/seal",{**self.binding(c,changed),"lease_capability":c["lease_capability"]},409)
            self.restart()
            old=self.call("GET",path)
            self.assertEqual(old["status"],"blocked")
            self.assertTrue(old["recovery_available"])
            original=self.call("GET","/api/v2/models/receipts/"+c["job_id"])
            body=self.body(c)
            self.call("POST",path+"/submit",{"lease_capability":c["lease_capability"],"worker_model":MODEL,"output":ANSWER},409)
            self.call("POST",path+"/recover",{**body,"project_id":"not-current"},404)
            self.call("POST",path+"/recover",{**body,"recovery_capability":"x"*43},403)
            self.call("POST",path+"/recover",{**body,"input_digest":"0"*64},409)
            self.call("POST",path+"/recover",{**body,"dispatch_digest":"0"*64},409)
            self.call("POST",path+"/recover",{**body,"output":changed,"response_digest":la.digest(changed)},409)
            self.call("POST",path+"/recover",{**body,"execution_witness":{**self.witness(c),"attempt_id":"another"}},422)
            recovered=self.call("POST",path+"/recover",body,202)
            self.assertNotEqual(recovered["job_id"],c["job_id"])
            self.assertEqual(recovered["status"],"complete")
            self.assertEqual(recovered["recovery_of"],c["attempt_id"])
            self.assertEqual(recovered["dispatch_receipt"]["response_digest"],la.digest(ANSWER))
            self.assertTrue(recovered["dispatch_receipt"]["execution_evidence"]["replay"])
            self.assertFalse(recovered["dispatch_receipt"]["execution_evidence"]["external_model_identity_verified"])
            self.assertEqual(recovered["dispatch_receipt"]["validation_status"],"VERIFIED")
            self.assertIsNone(recovered["inference_ms"])
            self.assertEqual(recovered["platform_model_calls"],0)
            after=self.call("GET",path)
            self.assertEqual(after["status"],"blocked")
            self.assertFalse(after["recovery_available"])
            self.assertEqual(self.call("GET","/api/v2/models/receipts/"+c["job_id"]),original)
            self.call("POST",path+"/recover",body,409)
            stats=next(m for m in self.call("GET",STATUS+"?project_id="+self.pid)["modes"] if m["mode"]=="SOL_AGENT")["statistics"]
            self.assertEqual(stats["task_count"],2)
            self.assertEqual(stats["recorded_replays"],1)
            self.assertEqual(stats["recorded_operator_handoffs"],1)
            self.assertEqual(stats["worker_submissions_received"],1)
            self.assertEqual(stats["recorded_process_starts"],0)
            self.assertIsNone(stats["external_model_calls"])
            recorded=json.dumps(recovered,ensure_ascii=False)
            for cap in ("recovery_capability","lease_capability","capability_hash",c["recovery_capability"],c["lease_capability"]):
                self.assertNotIn(cap,recorded)
            local.assert_not_called();cli.assert_not_called()

    def test_unsealed_cancelled_revoked_expired_and_invalid_consumed(self):
        path,c=self.claim();self.restart()
        self.call("POST",path+"/recover",self.body(c),409)
        path,c=self.claim();self.seal(path,c);self.call("POST",path+"/cancel")
        self.restart();self.call("POST",path+"/recover",self.body(c),409)
        path,c=self.claim();self.seal(path,c);self.restart()
        self.call("PUT",self.auth,{"authorized":False})
        self.call("PUT",self.auth,{"authorized":True})
        self.call("POST",path+"/recover",self.body(c),409)
        path,c=self.claim();self.seal(path,c);self.restart()
        self.call("POST",path+"/cancel")
        self.assertEqual(self.call("GET",path)["status"],"blocked")
        self.call("POST",path+"/recover",self.body(c),409)
        path,c=self.claim();self.seal(path,c);self.restart()
        with closing(sqlite3.connect(self.root/"upgrade.sqlite3")) as db,db:
            db.execute("UPDATE v2_agent_recovery SET expires_at=? WHERE job_id=?",(time.time()-1,c["job_id"]))
        self.call("POST",path+"/recover",self.body(c),409)
        path,c=self.claim();bad={**ANSWER,"rules":[{"passage_ids":["P999"],"condition":"","action":"保存","expected":"伪造"}]}
        self.seal(path,c,bad);self.restart()
        self.call("POST",path+"/recover",self.body(c,bad),422)
        self.call("POST",path+"/recover",self.body(c,bad),409)
        jobs=self.call("GET",BASE+"/jobs?project_id="+self.pid)
        trial=next(j for j in jobs if j["recovery_of"]==c["attempt_id"])
        self.assertEqual(trial["status"],"blocked")
        self.assertEqual(trial["rules"],[])

    def test_normal_submit_checks_optional_witness_and_consumes_sealed_ticket(self):
        path,c=self.claim()
        self.call("POST",path+"/seal",{**self.binding(c),"lease_capability":c["lease_capability"],
                                      "execution_witness":self.witness(c)})
        result=self.call("POST",path+"/submit",{"lease_capability":c["lease_capability"],"worker_model":MODEL,
                                              "output":ANSWER,"execution_witness":self.witness(c)})
        self.assertEqual(result["status"],"complete")
        ev=result["dispatch_receipt"]["execution_evidence"]
        self.assertTrue(ev["operator_witness_declared"]);self.assertFalse(ev["external_model_identity_verified"])
        self.restart()
        self.call("POST",path+"/recover",self.body(c),409)

    def test_changed_bound_snapshot_and_sealed_normal_mismatch(self):
        path,c=self.claim();self.seal(path,c);self.restart()
        # Synthetic DB corruption representing stale frozen snapshot metadata.
        with closing(sqlite3.connect(self.root/"upgrade.sqlite3")) as db,db:
            raw=db.execute("SELECT metadata_json FROM v2_project_revisions WHERE project_id=? AND revision=?",
                           (self.pid,self.project["revision"])).fetchone()[0]
            changed=json.loads(raw);changed["content_digest"]="0"*64
            db.execute("UPDATE v2_project_revisions SET metadata_json=? WHERE project_id=? AND revision=?",
                       (json.dumps(changed),self.pid,self.project["revision"]))
        self.call("POST",path+"/recover",self.body(c),422)
        self.call("POST",path+"/recover",self.body(c),409)
        self.assertEqual(self.call("GET",path)["status"],"blocked")
        with closing(sqlite3.connect(self.root/"upgrade.sqlite3")) as db,db:
            db.execute("UPDATE v2_project_revisions SET metadata_json=? WHERE project_id=? AND revision=?",
                       (raw,self.pid,self.project["revision"]))
        path,c=self.claim();self.seal(path,c)
        self.call("POST",path+"/submit",{"lease_capability":c["lease_capability"],"worker_model":MODEL,
                                        "output":{**ANSWER,"limitations":["different"]}},422)
        self.restart()
        self.call("POST",path+"/recover",self.body(c),409)

    def test_old_t4_contract_response_not_recovered_as_new_contract(self):
        # Synthetic version transition: issue a sealed older-policy T4 with
        # controlled proof inputs, then re-enter the current contract. No
        # actual historical/QA work order or external reply is accessed.
        from copy import deepcopy
        self.req={"project_id":self.pid,"revision":self.project["revision"],"task":"T4",
                  "run_id":"synthetic_run","case_id":"synthetic_primary","cloud_consent":True}
        data={"case_id":"synthetic_primary","source_binding":"verified","observations":[{"evidence_ids":["obs"]}],
              "evidence":[{"id":"obs"}],"source_refs":[{"ref_id":"candidate","snippet":"return cost;","evidence_ids":["obs"]}],
              "related_cases":[],"diagnosis":[],"numeric_witnesses":[]}
        answer={"suggestions":[],"limitations":["无可安全改动"]}

        def build(_):return deepcopy(data),"synthetic_primary",[],{"case_id":"synthetic_primary"}
        with patch.object(agent.api,"_build",side_effect=build),patch.object(agent,"_run_proof",return_value={"source_binding":"verified"}),patch.object(agent,"_verified_refs",return_value=True):
            with patch.object(la,"T4_CONTRACT_REVISION","synthetic_older_t4"):
                path,c=self.claim()
                self.seal(path,c,answer)
            self.restart()
            self.assertEqual(self.call("GET",path)["status"],"blocked")
            self.call("POST",path+"/recover",self.body(c,answer),422)
            self.call("POST",path+"/recover",self.body(c,answer),409)
            original=self.call("GET",path)
            self.assertEqual(original["status"],"blocked")
            self.assertFalse(original["recovery_available"])
            jobs=self.call("GET",BASE+"/jobs?project_id="+self.pid)
            attempt=next(j for j in jobs if j["recovery_of"]==c["attempt_id"])
            self.assertEqual(attempt["status"],"blocked")
            self.assertEqual(attempt["t4_disposition"]["state"],"RESPONSE_REJECTED")
            self.assertEqual(attempt["platform_model_calls"],0)

    def test_operator_helper_control_keeps_recovery_only_while_available(self):
        preview=self.call("POST",BASE+"/preview",self.req)
        private=operator._create_private_dir(self.root/"operator")
        result=operator.prepare_work_order(self.client,"http://127.0.0.1:8000",
            {**self.req,"preview_digest":preview["preview_digest"]},private)
        control_path,control=operator._control(private)
        payload=json.loads((private/"task_payload.json").read_text(encoding="utf-8"))
        self.assertEqual(set(payload),{"system_prompt","model_input","response_schema"})
        self.assertNotIn(control["recovery_capability"],json.dumps(payload))
        operator.seal_work_order(self.client,control_path,control,ANSWER)
        self.restart()
        out=operator.recover_work_order(self.client,control_path,control,ANSWER,MODEL)
        self.assertEqual(out["status"],"complete")
        self.assertFalse(control_path.exists())
        self.assertNotEqual(out["job_id"],result["job_id"])
