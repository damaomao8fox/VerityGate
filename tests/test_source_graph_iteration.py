"""Independent static fixtures and an actual, disposable loopback acceptance.

The real HTTP fixture is authored here, not an imported script executed by the
platform. Its network responses are real; source matches remain candidates
because the registered service has no attested source/deployment binding.
"""
from __future__ import annotations

from contextlib import contextmanager
from hashlib import sha256
import os
from pathlib import Path
import socket
from tempfile import TemporaryDirectory
from threading import Thread
import time
import unittest
from unittest.mock import patch

from fastapi import APIRouter, FastAPI
from fastapi.testclient import TestClient
import uvicorn

from veritygate.api import create_app
from veritygate.source_graph import build_dependency_graph
from veritygate.source_index import build_source_index
from veritygate.v2_common import request_scope


def sample_index(root, texts, revision="rev_test"):
    rows = []
    for name, content in texts.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        raw = content if isinstance(content, bytes) else content.encode("utf-8")
        path.write_bytes(raw)
        rows.append({"path": name, "size": len(raw), "sha256": sha256(raw).hexdigest()})
    manifest = {"project_id": "project_test", "revision": revision, "files": rows}
    return build_source_index(root, manifest), manifest


class StaticSourceGraphTests(unittest.TestCase):
    def test_python_relative_module_mount_and_literal_registration_with_crlf(self):
        with TemporaryDirectory() as temp:
            root = Path(temp)
            files = {
                "服务端/main.py": (
                    "from fastapi import FastAPI as Server\r\n"
                    "from . import receipts as feature\r\n"
                    "app = Server()\r\n"
                    "app.include_router(router=feature.router, prefix='/ledger')\r\n"
                    "raise AssertionError('static index must never execute fixture code')\r\n"
                ).encode("utf-8"),
                "服务端/receipts.py": (
                    "from fastapi.routing import APIRouter as Router\n"
                    "from .totals import checkout\n"
                    "router = Router(prefix='/receipts')\n"
                    "router.add_api_route('/{receipt:int}', checkout, methods=['GET'])\n"
                ),
                "服务端/totals.py": "def checkout(receipt):\n    return {'amount': receipt}\n",
                "服务端/dynamic.py": (
                    "from fastapi import FastAPI, APIRouter\n"
                    "api, other = None, None\n"
                    "app = FastAPI()\n"
                    "router = APIRouter()\n"
                    "@router.get('/internal-value')\n"
                    "def hidden(): return 42\n"
                    "app.include_router(router, prefix=configured_prefix)\n"
                ),
            }
            idx, manifest = sample_index(root, files)
            graph = build_dependency_graph(idx)
            matched = graph.matching("route:GET:/ledger/receipts/7")
            self.assertEqual(len(matched), 1)
            route = matched[0]
            handler = idx.symbols[route.ref_id]
            site = idx.symbols[route.declaration_ref_id]
            self.assertEqual((route.path, handler.path, handler.symbol, handler.start_line),
                             ("/ledger/receipts/{receipt:int}", "服务端/totals.py", "checkout", 1))
            self.assertEqual((site.path, route.declaration_line), ("服务端/receipts.py", 4))
            self.assertEqual(idx.source_file_hashes["服务端/main.py"], sha256(files["服务端/main.py"]).hexdigest())
            self.assertFalse(graph.matching("route:POST:/ledger/receipts/7"))
            self.assertFalse(graph.matching("route:GET:/ledger/receipts/label"))
            self.assertFalse(graph.matching("route:GET:/internal-value", mounted_only=False))
            self.assertTrue(any("动态" in row for row in graph.unknowns), graph.unknowns)
            (root / "服务端/totals.py").write_text("def checkout(receipt): return 0\n", encoding="utf-8")
            tampered = build_dependency_graph(build_source_index(root, manifest))
            self.assertFalse(tampered.matching("route:GET:/ledger/receipts/7"))

    def test_express_cjs_esm_and_ambiguity_with_frontend_literals(self):
        with TemporaryDirectory() as temp:
            idx, _ = sample_index(Path(temp), {
                "service.cjs": (
                    "const express = require('express');\n"
                    "const app = express();\n"
                    "const sales = require('./sales.cjs');\n"
                    "app.use('/shop', sales);\n"
                ),
                "sales.cjs": (
                    "const express = require('express');\n"
                    "const router = express.Router();\n"
                    "const view = require('./handlers.cjs');\n"
                    "router.get('/orders/:order', view.readOrder);\n"
                    "router.get('/orders/a', (req, res) => res.json({count: 1}));\n"
                    "router.get(configRoute, view.readOrder);\n"
                    "module.exports = router;\n"
                ),
                "handlers.cjs": "function readOrder(req,res){ return res.json({count:2}); }\nexports.readOrder = readOrder;\n",
                "shipping.ts": (
                    "import server, {Router as Route} from 'express';\n"
                    "import {ready as check} from './status.js';\n"
                    "const http = server();\n"
                    "const router = Route();\n"
                    "router.get('/ready', check);\n"
                    "http.use('/shipping', router);\n"
                ),
                "status.ts": "export function ready(req: any, res: any) { return res.json({ok:true}); }\n",
                "web.ts": (
                    "export function renderOrder() { return fetch('/shop/orders/a?panel=main'); }\n"
                    "export function dynamic(k: string) { return fetch('/shop/orders/'+k); }\n"
                    "export function wrongVerb() { return fetch('/shop/orders/a', {method:'POST'}); }\n"
                ),
            })
            if not any(sym.language in {"typescript", "javascript"} for sym in idx.symbols.values()):
                self.skipTest("Platform trusted TypeScript parser unavailable")
            graph = build_dependency_graph(idx)
            matched = graph.matching("route:GET:/shop/orders/a")
            self.assertEqual(len(matched), 2, matched)
            self.assertEqual({idx.symbols[r.ref_id].path for r in matched}, {"handlers.cjs", "sales.cjs"})
            self.assertEqual({r.declaration_path for r in matched}, {"sales.cjs"})
            self.assertEqual(len(graph.matching("route:GET:/shipping/ready")), 1)
            self.assertFalse(graph.matching("route:POST:/shop/orders/a"))
            self.assertFalse(graph.matching("route:GET:/orders/a"))
            edges = graph.http_edges
            self.assertEqual(len(edges), 2, edges)
            self.assertTrue(all(e["from_symbol"] == "renderOrder" and e["ambiguous"] and e["candidate_only"] for e in edges))
            self.assertTrue(any("动态" in u for u in graph.unknowns), graph.unknowns)
            self.assertTrue(graph.module_edges)

    def test_known_prefix_not_treated_as_local_path_and_static_run_no_http_attribution(self):
        from veritygate.impact import rank_candidates
        with TemporaryDirectory() as temp:
            idx, _ = sample_index(Path(temp), {
                "main.py": (
                    "from fastapi import FastAPI, APIRouter\n"
                    "app=FastAPI()\nrouter=APIRouter()\n"
                    "@router.get('/quote')\ndef server_endpoint(): return 7\n"
                    "app.include_router(router,prefix='/prices')\n"
                ),
                "view.js": (
                    "export async function draw(){\n"
                    " const response=await fetch('/prices/quote');\n"
                    " document.getElementById('summary').textContent=await response.text();\n}\n"
                ),
            })
            case = {"case_id": "wrong", "title": "Prepared measurement",
                    "steps": [{"action": "api", "step_id": "lookup", "path": "/quote", "method": "GET"}]}
            run = {"mode": "combined", "observations": [{"status": "FAIL", "kind": "api_field", "case_id": "wrong",
                   "step_id": "lookup", "evidence_ids": ["mock-proof"]}]}
            refs = rank_candidates(idx, run, [case], [], {"mock-proof"})
            self.assertFalse(any(row["symbol"] == "server_endpoint" for row in refs), refs)
            if not any(s.language == "javascript" for s in idx.symbols.values()):
                self.skipTest("Platform trusted TypeScript parser unavailable")
            visual = {"case_id": "visual", "title": "Prepared measurement", "assertions": [
                {"assertion_id": "first", "target": {"test_id": "summary"}}]}
            visual_run = {"mode": "static", "observations": [{"status": "FAIL", "kind": "text", "case_id": "visual",
                "assertion_id": "first", "target": {"test_id": "summary"}, "evidence_ids": ["mock-proof"]}]}
            bounded = rank_candidates(idx, visual_run, [visual], [], {"mock-proof"})
            self.assertEqual([row["symbol"] for row in bounded], ["draw"])
            combined = rank_candidates(idx, {**visual_run, "mode": "combined"}, [visual], [], {"mock-proof"})
            self.assertIn("server_endpoint", [row["symbol"] for row in combined])


@contextmanager
def isolated_inventory_service():
    """Trusted, real JSON target without subprocess pass_fds or test mock proxies."""
    handler = APIRouter(prefix="/products")

    @handler.get("/{sku:int}")
    def stock(sku: int):
        return {"units": sku * 3}

    app = FastAPI()
    app.include_router(router=handler, prefix="/retail")

    @app.get("/retail/heartbeat")
    def heartbeat():
        return {"ready": True}

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        host = f"http://127.0.0.1:{listener.getsockname()[1]}"
        server = uvicorn.Server(uvicorn.Config(app, access_log=False, log_config=None, lifespan="off"))
        thread = Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
        thread.start()
        try:
            until = time.monotonic() + 8
            while thread.is_alive() and not server.started and time.monotonic() < until:
                time.sleep(.02)
            if not server.started:
                raise RuntimeError("isolated HTTP fixture did not start")
            yield host
        finally:
            server.should_exit = True
            thread.join(8)
            if thread.is_alive():
                raise RuntimeError("isolated HTTP fixture did not stop")


class SourceGraphServiceAcceptance(unittest.TestCase):
    @staticmethod
    def files(multiplier):
        return [
            {"path": "backend/main.py", "content":
             "from fastapi import FastAPI\nfrom . import inventory as stock\napp=FastAPI()\n"
             "app.include_router(router=stock.api,prefix='/retail')\n"
             "@app.get('/retail/heartbeat')\ndef heartbeat():\n    return {'ready':True}\n"},
            {"path": "backend/inventory.py", "content":
             "from fastapi import APIRouter\nfrom .stock import units_for\napi=APIRouter(prefix='/products')\n"
             "@api.get(path='/{sku:int}')\ndef load_stock(sku:int):\n    return {'units':units_for(sku)}\n"},
            {"path": "backend/stock.py", "content": f"def units_for(sku:int):\n    return sku*{multiplier}\n"},
            {"path": "client.js", "content":
             "export async function showStock(){\n  const reply=await fetch('/retail/products/7');\n"
             "  document.getElementById('stock-display').textContent=(await reply.json()).units;\n}\n"},
            {"path": "index.html", "content": "<span id='stock-display' data-testid='stock'></span>"},
        ]

    def test_real_http_source_diff_impact_and_out_of_scope_proof(self):
        with TemporaryDirectory() as temp, isolated_inventory_service() as host, patch.dict(os.environ, {
                "VERITYGATE_DATA_DIR": temp, "VERITYGATE_LIVE_ENABLED": "0", "VERITYGATE_SOL_AGENT_ENABLED": "0"}):
            location = Path(temp)
            with TestClient(create_app(data_dir=location)) as c:
                def req(http_method, path, data=None, status=200):
                    kw = {} if data is None else {"json": data}
                    response = c.request(http_method, "/api/v2" + path, **kw)
                    self.assertEqual(response.status_code, status, response.text[:550])
                    return response.json()

                config = {"mode": "combined", "service": {"base_url": host, "path_prefix": "/retail",
                          "allowed_methods": ["GET"], "authorized": True}}
                a = req("POST", "/projects/import", {**config, "name": "Synthetic inventory contract", "files": self.files(5)}, 201)
                pid = a["project_id"]
                b = req("POST", f"/projects/{pid}/revisions", {**config, "parent_revision": a["revision"], "files": self.files(3)}, 201)

                def make_case(title, path, field, expected):
                    case = req("POST", "/cases", {"project_id": pid, "title": title,
                        "requirement_refs": ["Independent synthetic inventory contract"],
                        "oracle_source": "Independent fixture rule: five stock units per SKU index; heartbeat is ready.",
                        "steps": [{"action": "api", "method": "GET", "path": path, "step_id": "api"}],
                        "assertions": [{"assertion_id": "measure", "kind": "api_field", "field": field,
                                        "step_id": "api", "expected": expected}],
                        "trace_policy": {"synthetic": True, "paths": ["/retail/" + path]}}, 201)
                    return req("POST", f"/cases/{case['case_id']}/approve", {})

                failure = make_case("SKU 7 is thirty-five units", "products/7", "units", 35)
                control = make_case("Heartbeat is ready", "heartbeat", "ready", True)
                items = [failure["case_id"], control["case_id"]]
                rr = req("POST", "/runs", {"project_id": pid, "revision": b["revision"], "case_ids": items}, 202)
                rid = rr["run_id"]
                until = time.monotonic() + 30
                while time.monotonic() < until:
                    rr = req("GET", f"/runs/{rid}")
                    if rr["status"] not in {"QUEUED", "RUNNING"}:
                        break
                    time.sleep(.04)
                observations = {obs["case_id"]:obs for obs in rr["observations"] if obs["assertion_id"] == "measure"}
                self.assertEqual(rr["functional_status"], "FAIL", rr)
                self.assertEqual((observations[items[0]]["status"], observations[items[0]]["actual"]), ("FAIL", 21))
                self.assertEqual((observations[items[1]]["status"], observations[items[1]]["actual"]), ("PASS", True))
                graph = req("GET", f"/projects/{pid}/revisions/{b['revision']}/source-graph")
                self.assertEqual(graph["source_binding"], "unverified")
                self.assertFalse(graph["runtime_execution_confirmed"])
                routes = {route["path_template"]:route for route in graph["routes"]}
                self.assertEqual(routes["/retail/products/{sku:int}"]["declaration_path"], "backend/inventory.py")
                self.assertEqual(graph["revision_diff"]["changed"], ["backend/stock.py"])
                self.assertFalse(graph["revision_diff"]["git_commit_verified"])
                candidates = req("GET", f"/runs/{rid}/source")["source_refs"]
                self.assertIn("units_for", [ref["symbol"] for ref in candidates[:3]], candidates)
                self.assertIn("load_stock", [ref["symbol"] for ref in candidates[:3]], candidates)
                stock_ref = next(ref for ref in candidates if ref["symbol"]=="units_for")
                detail = req("GET", f"/runs/{rid}/source/{stock_ref['ref_id']}")
                self.assertEqual(sha256(detail["snippet"].encode()).hexdigest(), detail["snippet_hash"])
                trace = req("GET", f"/runs/{rid}/trace-links")
                route_links = [l for l in trace["links"] if l["kind"]=="http_route_candidate" and l["case_id"]==items[0]]
                self.assertTrue(route_links, trace["unknowns"])
                self.assertTrue(all(l["path"]=="backend/inventory.py" and l["coverage_confirmed"] is False and
                                    l["route_contract"]["mount_static"] is True for l in route_links))
                impact = req("GET", f"/runs/{rid}/impact")
                by_case = {rec["case_id"]:rec for rec in impact["regression_recommendations"]}
                self.assertEqual(by_case[items[0]]["basis"], "static_dependency_candidate", impact)
                self.assertEqual(by_case[items[1]]["basis"], "expanded_due_to_unknowns", impact)
                self.assertTrue(all(not row["auto_execute"] for row in by_case.values()))
                if any(edge["relation"]=="http_contract_candidate" for edge in graph["edges"]):
                    self.assertTrue(any(edge["relation"]=="http_contract_candidate" for edge in impact["edges"]), impact)

                from veritygate import v2_runs
                # Simulate a damaged local metadata record on the disposable
                # test DB. Previously authenticated bytes cannot be rebound to
                # a different pinned case rule or used for a new source claim.
                with request_scope(location), v2_runs._db() as conn, conn:
                    record = v2_runs._raw(conn, rid)
                    plan = next(p for p in record["planned_cases"] if p["case_id"] == items[0])
                    plan["rule_digest"] = "0" * 64
                    conn.execute("UPDATE v2_runs SET record=? WHERE run_id=?", (v2_runs._json(record), rid))
                self.assertFalse(req("GET", f"/runs/{rid}/source")["source_refs"])
                downgraded = req("GET", f"/runs/{rid}/trace-links")
                self.assertFalse(any(l["case_id"]==items[0] for l in downgraded["links"]))


if __name__ == "__main__":
    unittest.main()
