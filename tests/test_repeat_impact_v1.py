"""Public role-05 regressions; no holdout truth or user data.

The API test uses real loopback HTTP, the optional UI test uses the real
sandboxed browser. Static candidates never assert actual handler execution.
"""
from __future__ import annotations

from contextlib import contextmanager
import os
from pathlib import Path
import socket
from tempfile import TemporaryDirectory
from threading import Thread
import time
import unittest
from unittest.mock import patch
from hashlib import sha256

from fastapi import FastAPI
from fastapi.testclient import TestClient
import uvicorn

from shipready.api import create_app
from shipready.source_graph import build_dependency_graph
from shipready.source_index import build_source_index
from shipready.v2_common import request_scope


def index_fixture(root, sources):
    entries=[]
    for name,content in sources.items():
        path=root/name
        path.parent.mkdir(parents=True,exist_ok=True)
        raw=content.encode()
        path.write_bytes(raw)
        entries.append({"path":name,"size":len(raw),"sha256":sha256(raw).hexdigest()})
    return build_source_index(root,{"project_id":"public","revision":"fixture","source_binding":"unverified","files":entries})


def source_bundle(rename=False):
    # Deliberately change all role-specific names, including filenames and
    # aliases. The resolver cannot use a known benchmark symbol or path.
    m="dispatch" if not rename else "layer_z"
    r="registry" if not rename else "layer_q"
    service="Processor" if not rename else "BatchRouter"
    store="Shelf" if not rename else "EntryBox"
    write="register" if not rename else "place_atom"
    step="accept" if not rename else "transform_atom"
    handler="submit" if not rename else "put_atom"
    files={
        "pkg/main.py":(
            "from fastapi import FastAPI, APIRouter\n"
            f"from . import {m} as team\n"
            f"unit=team.{service}()\n"
            "api=APIRouter(prefix='/slots')\n"
            "@api.post('/assign')\n"
            f"def {handler}(body:dict):\n    return unit.{step}(body['marker'])\n"
            "@api.get('/size')\n"
            "def gauge():\n    return {'count':unit.amount()}\n"
            "app=FastAPI()\napp.include_router(router=api,prefix='/work')\n"
            "@app.get('/heartbeat')\ndef heartbeat(): return {'ready':True}\n"),
        f"pkg/{m}.py": (
            f"from .{r} import {store} as R\n"
            f"class {service}:\n"
            "    def __init__(self):\n        self.inner=R()\n"
            f"    def {step}(self, marker):\n        return self.inner.{write}(marker)\n"
            "    def amount(self):\n        return self.inner.amount()\n"),
        f"pkg/{r}.py":(
            f"class {store}:\n"
            "    def __init__(self):\n        self.values=[]\n"
            f"    def {write}(self, marker):\n        self.values.append(marker)\n        return {{'ok':True}}\n"
            "    def amount(self):\n        return len(self.values)\n"),
        "pkg/unrelated.py":(
            f"class {store}:\n"
            f"    def {write}(self, marker):\n        return 777\n"
            "def auxiliary(): return {'unused':True}\n"),
    }
    return files,(f"pkg/{r}.py",f"{store}.{write}"),(f"pkg/{m}.py",f"{service}.{step}"),handler


class ReceiverSourceGraphTests(unittest.TestCase):
    def test_explicit_receiver_cross_module_alias_reexport_and_rebinding_negative(self):
        for rename in (False,True):
            with self.subTest(rename=rename), TemporaryDirectory() as tmp:
                files,writer,service,handler=source_bundle(rename)
                files["pkg/main.py"]+="\ndef shadow(unit):\n    return unit."+service[1].split(".")[1]+"('x')\n"
                files["pkg/extra.py"]=(
                    "from .registry import Shelf as Alias\n"
                    "def unknown(alias):\n    return alias.register('x')\n"
                    "def separate():\n    obj=Alias()\n    return obj.register('x')\n"
                ) if not rename else "def unrelated(): return True\n"
                idx=index_fixture(Path(tmp),files)
                graph=build_dependency_graph(idx)
                edges={(e["from_symbol"],idx.symbols[e["to_ref_id"]].path,e["to_symbol"],e["relation"]) for e in graph.call_edges}
                self.assertIn((handler,*service,"constructed_receiver_call"),edges)
                self.assertIn((service[1],*writer,"constructed_receiver_call"),edges)
                self.assertFalse(any(e[0]=="shadow" and e[1]==service[0] for e in edges),edges)
                self.assertFalse(any(e[1]=="pkg/unrelated.py" and e[2]==writer[1] for e in edges),edges)
                if not rename:
                    self.assertIn(("separate",*writer,"constructed_receiver_call"),edges)
                    self.assertFalse(any(e[0]=="unknown" and e[1]==writer[0] for e in edges))
                # Change a direct constructor into a dynamic receiver. Keep
                # the unresolved dependence rather than matching same names.
                files[service[0]]=files[service[0]].replace("self.inner=R()","self.inner=choose_at_runtime()")
                changed=index_fixture(Path(tmp),files)
                conservative=build_dependency_graph(changed)
                self.assertFalse(any(e["from_symbol"]==service[1] and e["to_symbol"]==writer[1] for e in conservative.call_edges))
                self.assertTrue(any("未知的实例属性" in p for p in conservative.unknowns))


class StaticImpactNegativeTests(unittest.TestCase):
    def test_unrelated_delta_missing_source_and_ambiguous_action_not_precise(self):
        from shipready.impact import actual_changes,build_impact
        with TemporaryDirectory() as tmp:
            root=Path(tmp)
            first_sources,writer,_,_=source_bundle()
            prior=index_fixture(root,first_sources)
            modified={**first_sources,"pkg/unrelated.py":first_sources["pkg/unrelated.py"].replace("777","999")}
            after=index_fixture(root,modified)
            seeds,unknown=actual_changes(after,prior,{"added":[],"deleted":[],"changed":["pkg/unrelated.py"]})
            case={"case_id":"expected","case_version":1,"review_state":"approved","steps":[
                  {"action":"api","method":"POST","path":"/work/slots/assign"}]}
            impact=build_impact(after,{"run_id":"public"},[case],seeds,unknown,kind="actual_revision_diff",candidates=[])
            self.assertEqual(impact["exact_regression_case_versions"],{},impact)
            self.assertEqual(impact["expanded_or_ambiguous_case_versions"],{"expected":1})
            # A file missing from the pinned source inventory cannot supply
            # a fabricated symbol or hash. Old function references stay old.
            subset={k:v for k,v in modified.items() if k!=writer[0]}
            missing=index_fixture(root,subset)
            gone,warning=actual_changes(missing,after,{"added":[],"deleted":[writer[0]],"changed":[]})
            self.assertFalse(gone)
            self.assertTrue(warning)
            self.assertFalse(any(sym.path==writer[0] for sym in missing.symbols.values()))
        with TemporaryDirectory() as tmp:
            idx=index_fixture(Path(tmp),{
                "main.js":"export function alpha(){return true;}\nexport function beta(){return false;}\n"
                          "document.getElementById('button').addEventListener('click',alpha);\n"
                          "document.getElementById('button').addEventListener('click',beta);\n",
                "index.html":"<button id='button' data-testid='same'>Repeat</button><script type='module' src='main.js'></script>",
            })
            if not any(s.language=="javascript" for s in idx.symbols.values()):
                self.skipTest("Trusted TypeScript parser unavailable")
            case={"case_id":"ambiguous","case_version":2,"review_state":"approved","steps":[
                   {"action":"click","target":{"test_id":"same"}}]}
            seed=next(s for s in idx.symbols.values() if s.symbol=="alpha")
            impact=build_impact(idx,{"run_id":"public"},[case],[seed],[],kind="predicted_candidate",candidates=[])
            self.assertFalse(impact["exact_regression_case_versions"])
            self.assertEqual(impact["expanded_or_ambiguous_case_versions"],{"ambiguous":2})
            self.assertTrue(any(row["basis"]=="ambiguous_dependency_candidate" for row in impact["regression_recommendations"]))

    def test_commonjs_explicit_alias_calls_without_same_name_guess(self):
        with TemporaryDirectory() as tmp:
            idx=index_fixture(Path(tmp),{
                "entry.cjs":"const moduleA=require('./storage.cjs');\nfunction send(){return moduleA.applyEntry('A');}\n",
                "storage.cjs":"function commit(marker){return marker;}\nexports.applyEntry=commit;\n",
                "other.cjs":"function commit(marker){return -1;}\nexports.applyEntry=commit;\n",
            })
            if not any(s.language=="javascript" for s in idx.symbols.values()):
                self.skipTest("Trusted TypeScript parser unavailable")
            graph=build_dependency_graph(idx)
            hits=[idx.symbols[e["to_ref_id"]] for e in graph.call_edges if e["from_symbol"]=="send"]
            self.assertEqual([(sym.path,sym.symbol) for sym in hits],[("storage.cjs","commit")])


@contextmanager
def real_target():
    state=[]
    app=FastAPI()
    @app.post("/work/slots/assign")
    def mutate(body:dict):
        state.append(body["marker"])
        return {"ok":True}
    @app.get("/work/slots/size")
    def measure():
        return {"count":len(state)}
    @app.get("/heartbeat")
    def health():
        return {"ready":True}
    with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1",0))
        host=f"http://127.0.0.1:{listener.getsockname()[1]}"
        server=uvicorn.Server(uvicorn.Config(app,access_log=False,log_config=None,lifespan="off"))
        thread=Thread(target=server.run,kwargs={"sockets":[listener]},daemon=True);thread.start()
        try:
            end=time.monotonic()+8
            while thread.is_alive() and not server.started and time.monotonic()<end:
                time.sleep(.02)
            if not server.started:
                raise RuntimeError("isolated mutation test service did not start")
            yield host
        finally:
            server.should_exit=True;thread.join(8)
            if thread.is_alive():
                raise RuntimeError("isolated mutation test service did not stop")


class Driver:
    def __init__(self,case,client):
        self.case,self.c=case,client
    def req(self,method,path,payload=None,status=200):
        kw={} if payload is None else {"json":payload}
        reply=self.c.request(method,"/api/v2"+path,**kw)
        self.case.assertEqual(reply.status_code,status,reply.text[:600])
        return reply.json()
    def project(self,name,files,service=None,parent=None):
        body={"name":name,"mode":"combined" if service else "static","files":[{"path":p,"content":v} for p,v in files.items()]}
        if service is not None:
            body["service"]=service
        if parent is None:
            return self.req("POST","/projects/import",body,201)
        return self.req("POST",f"/projects/{parent['project_id']}/revisions",
                        {**body,"parent_revision":parent["revision"]},201)
    def approved(self,project,title,steps,assertions,paths=()):
        body={"project_id":project["project_id"],"title":title,"requirement_refs":["synthetic-independent-R05"],
              "oracle_source":"Independent public fixture rule: same marker is a single logical entry; new marker is another entry.",
              "steps":steps,"assertions":assertions,"trace_policy":{"synthetic":True,"paths":list(paths)}}
        draft=self.req("POST","/cases",body,201)
        return self.req("POST",f"/cases/{draft['case_id']}/approve",{})
    def run(self,project,cases):
        row=self.req("POST","/runs",{"project_id":project["project_id"],"revision":project["revision"],
                    "case_ids":[c["case_id"] for c in cases]},202)
        end=time.monotonic()+60
        while time.monotonic()<end:
            row=self.req("GET",f"/runs/{row['run_id']}")
            if row["status"] not in {"QUEUED","RUNNING"}:
                return row
            time.sleep(.05)
        self.case.fail("run deadline")
    def source(self,run):
        return self.req("GET",f"/runs/{run['run_id']}/source")
    def passed(self,rr):
        return {c["case_id"]:c["status"] for c in rr["cases"]}


class RealMutationHTTPTests(unittest.TestCase):
    def test_repeated_post_then_independent_get_projects_write_chain_and_scope(self):
        for rename in (False,True):
            with self.subTest(rename=rename), TemporaryDirectory() as tmp, real_target() as host, patch.dict(os.environ,{
                "SHIPREADY_DATA_DIR":tmp,"SHIPREADY_LIVE_ENABLED":"0","SHIPREADY_SOL_AGENT_ENABLED":"0"}):
                with TestClient(create_app(data_dir=Path(tmp))) as c:
                    d=Driver(self,c)
                    files,writer,service,handler=source_bundle(rename)
                    project=d.project("Public independent receiver fixture",files,service={
                        "base_url":host,"path_prefix":"/","allowed_methods":["GET","POST"],"authorized":True})
                    steps=[{"action":"api","method":"POST","path":"/work/slots/assign","step_id":ident,"value":{"marker":"PUB-A"}}
                           for ident in ("first","second")]+[
                           {"action":"api","method":"GET","path":"/work/slots/size","step_id":"read"}]
                    repeated=d.approved(project,"same input should be one stored entry",steps,
                      [{"assertion_id":"count","kind":"api_field","field":"count","step_id":"read","expected":1}],
                      ["/work/slots/assign","/work/slots/size"])
                    control=d.approved(project,"unrelated readiness",[{"action":"api","method":"GET","path":"/heartbeat","step_id":"ready"}],
                      [{"assertion_id":"readiness","kind":"api_field","field":"ready","step_id":"ready","expected":True}],["/heartbeat"])
                    rr=d.run(project,[repeated,control])
                    self.assertEqual(d.passed(rr),{repeated["case_id"]:"FAIL",control["case_id"]:"PASS"},rr)
                    trace=d.req("GET",f"/runs/{rr['run_id']}/trace-links")
                    anchors=[a for a in trace["repeat_anchors"] if a["kind"]=="repeated_completed_mutation_requests"]
                    self.assertEqual(len(anchors),1,trace["unknowns"])
                    self.assertEqual(anchors[0]["method"],"POST")
                    self.assertEqual(len(anchors[0]["request_ids"]),2)
                    self.assertFalse(anchors[0]["actual_write_confirmed"])
                    source=d.source(rr)
                    top=[(x["path"],x["symbol"]) for x in source["source_refs"][:3]]
                    self.assertIn(writer,top,source)
                    self.assertIn(service,top,source)
                    candidate=next(x for x in source["impact_candidates"] if x["path"]==writer[0] and
                                   x["symbol_id"]==next(r["ref_id"] for r in source["source_refs"] if r["path"]==writer[0] and r["symbol"]==writer[1]))
                    self.assertEqual(candidate["schema"],"ImpactCandidate/v1")
                    self.assertEqual(candidate["source_digest"],sha256(files[writer[0]].encode()).hexdigest())
                    self.assertEqual(candidate["source_binding"],"unverified")
                    self.assertEqual(len(candidate["edge_ids"]),2,candidate)
                    self.assertEqual(candidate["retest_case_versions"],{repeated["case_id"]:repeated["case_version"]})
                    self.assertNotIn(control["case_id"],candidate["retest_case_versions"])
                    self.assertFalse(candidate["auto_apply"])
                    self.assertTrue(candidate["anchor_evidence_ids"])
                    # Corrupt only the disposable runtime trace, not the
                    # actual API assertion; no stale repeat attribution.
                    from shipready import v2_runs
                    trace_id=next(e["evidence_id"] for e in rr["evidence"] if e["case_id"]==repeated["case_id"] and e["kind"]=="runtime_trace")
                    with request_scope(Path(tmp)):
                        path=v2_runs.verified_evidence_path(rr["run_id"],trace_id)
                        path.write_bytes(path.read_bytes()+b" ")
                    self.assertFalse(d.req("GET",f"/runs/{rr['run_id']}/trace-links")["repeat_anchors"])
                    self.assertFalse(any(x.get("repeat_anchor_id") for x in d.source(rr)["source_refs"]))


def browser_files(fault,rename=False):
    leaf="unit" if not rename else "cell_q"
    file="inventory.js" if not rename else "flux_q.js"
    api="track" if not rename else "process_atom"
    view="render" if not rename else "project_sum"
    return {
        "index.html":("<!doctype html><html><body><button type='button' id='main-action' data-testid='perform'>New entry</button>"
                      "<button type='button' id='next-action' data-testid='next'>Different entry</button>"
                      "<button type='button' id='read-help' data-testid='help'>Help</button>"
                      "<span id='meter' data-testid='count'>0</span><span id='note' data-testid='note'>start</span>"
                      "<script type='module' src='./ui.js'></script></body></html>"),
        file:(f"const {leaf}=[];\nexport function {api}(key){{\n"+
              ("" if fault else f"  if({leaf}.includes(key)) return;\n")+
              f"  {leaf}.push(key);\n}}\nexport function size(){{return {leaf}.length;}}\n"),
        "ui.js":(f"import {{ {api} as commit, size }} from './{file}';\n"
                 f"function {view}(){{document.getElementById('meter').textContent=String(size());}}\n"
                 f"function inbound(){{commit('A');{view}();}}\n"
                 f"function alternate(){{commit('B');{view}();}}\n"
                 "function separate(){document.getElementById('note').textContent='ready';}\n"
                 "const action=document.getElementById('main-action');\naction.addEventListener('click',inbound);\n"
                 "document.getElementById('next-action').addEventListener('click',alternate);\n"
                 "document.getElementById('read-help').addEventListener('click',separate);\n"),
    },(file,api)


@unittest.skipUnless(os.environ.get("SHIPREADY_RUNTIME_QA")=="1","Explicit real Chromium runtime QA")
class RealRepeatedUI(unittest.TestCase):
    def test_original_clicks_repeated_failure_restored_and_renamed_writer(self):
        with TemporaryDirectory() as tmp, patch.dict(os.environ,{"SHIPREADY_DATA_DIR":tmp,"SHIPREADY_LIVE_ENABLED":"0",
                                                                "SHIPREADY_SOL_AGENT_ENABLED":"0"}):
            with TestClient(create_app(data_dir=Path(tmp))) as c:
                d=Driver(self,c)
                for rename in (False,True):
                    files,writer=browser_files(False,rename)
                    first=d.project("Independent native JS control",files)
                    def click(t,i):
                        return {"action":"click","target":{"test_id":t},"step_id":i}
                    repeated=d.approved(first,"same marker once",[click("perform","first"),click("perform","second")],
                      [{"assertion_id":"row-limit","kind":"repeated_submission","target":{"test_id":"count"},"step_id":"second","expected":1}])
                    distinct=d.approved(first,"distinct marker creates a second logical entry",[click("perform","first"),click("next","other")],
                      [{"assertion_id":"distinct","kind":"row_count","target":{"test_id":"count"},"step_id":"other","expected":2}])
                    control=d.approved(first,"unrelated panel",[click("help","once")],
                      [{"assertion_id":"help","kind":"text","target":{"test_id":"note"},"step_id":"once","expected":"ready"}])
                    cases=[repeated,distinct,control]
                    normal=d.run(first,cases)
                    self.assertEqual(set(d.passed(normal).values()),{"PASS"},normal)
                    fault,_=browser_files(True,rename)
                    broken=d.project("Independent native JS control",fault,parent=first)
                    rr=d.run(broken,cases)
                    self.assertEqual(d.passed(rr),{repeated["case_id"]:"FAIL",distinct["case_id"]:"PASS",control["case_id"]:"PASS"},rr)
                    anchors=d.req("GET",f"/runs/{rr['run_id']}/trace-links")["repeat_anchors"]
                    self.assertEqual(len(anchors),1,anchors)
                    self.assertEqual(anchors[0]["kind"],"repeated_observed_click")
                    source=d.source(rr)
                    self.assertIn(writer,[(x["path"],x["symbol"]) for x in source["source_refs"][:3]])
                    ref=next(x for x in source["source_refs"] if (x["path"],x["symbol"])==writer)
                    self.assertTrue(ref.get("repeat_anchor_id"),ref)
                    normalized=next(x for x in source["impact_candidates"] if x["symbol_id"]==ref["ref_id"])
                    self.assertIn(repeated["case_id"],normalized["retest_case_versions"])
                    self.assertIn(distinct["case_id"],normalized["retest_case_versions"])
                    self.assertNotIn(control["case_id"],normalized["retest_case_versions"])
                    restored=d.project("Independent native JS control",files,parent=broken)
                    cc=d.run(restored,cases)
                    self.assertEqual(set(d.passed(cc).values()),{"PASS"},cc)
                    d.req("GET",f"/runs/{cc['run_id']}/source/{ref['ref_id']}",status=404)


if __name__=="__main__":
    unittest.main()
