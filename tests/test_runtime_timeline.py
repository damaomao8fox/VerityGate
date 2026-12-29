"""Isolated real HTTP/Chromium targets and explicit model-protocol fixtures.

No real model, credential, user project or production database is touched.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import patch

import httpx
from fastapi.testclient import TestClient

from qa.backend_runtime.harness import (
    MODELS_OFF, api_case, instrumented_files, policy, run_service, service_registration,
)
from qa.runtime.harness import case, race_steps, req, run, text
from veritygate import local_analysis as la
from veritygate.api import create_app
from veritygate.model_gateway import GatewayError


class RuntimeTimelineTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory(prefix="veritygate-timeline-check-")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.env = patch.dict(os.environ, {**MODELS_OFF, "VERITYGATE_ENABLE_SOL": "0",
                                            "VERITYGATE_SOL_AGENT_ENABLED": "1"})
        self.env.start()
        self.addCleanup(self.env.stop)
        self.data = self.root / "runner"
        self.c = TestClient(create_app(data_dir=self.data), base_url="http://127.0.0.1", client=("127.0.0.1", 40739))
        self.c.__enter__()
        self.addCleanup(self.c.__exit__, None, None, None)

    def project(self, host, auth=True):
        return req(self.c, "POST", "/projects/import", {
            "name": "Independent runtime graph fixture", "mode": "combined",
            "service": service_registration(host, auth), "files": instrumented_files("B"),
        }, 201)

    def _timeline(self, run_id, case_id=None, code=200):
        return req(self.c, "GET", f"/runs/{run_id}/runtime-timeline" +
                   (f"?case_id={case_id}" if case_id else ""), code=code)

    def _job(self, job_id):
        for _ in range(200):
            item = req(self.c, "GET", f"/analysis/{job_id}")
            if item["status"] not in {"queued", "running"}:
                return item
            time.sleep(.02)
        self.fail("Synthetic analysis did not settle")

    def test_actual_http_receipt_permissions_and_model_preview(self):
        with run_service("instrumented", self.root / "target", "B") as host:
            project = self.project(host)
            pid, revision = project["project_id"], project["revision"]
            case_with = api_case(self.c, pid, "Independent control must return 200", "/api/error",
                                 200, policy_value=policy(paths=("/api/error",)))
            case_without = api_case(self.c, pid, "Error case without trace opt-in", "/api/error",
                                    503, policy_value=policy(enable=False, paths=("/api/error",)))
            record = run(self.c, project, [case_with, case_without])
            self.assertEqual(record["functional_status"], "FAIL")
            rid, cid = record["run_id"], case_with["case_id"]
            box = self._timeline(rid, cid)
            self.assertEqual(box["status"], "AVAILABLE", box)
            self.assertFalse(box["causality_confirmed"])
            self.assertFalse(box["coverage_confirmed"])
            self.assertEqual(box["backend_execution"], "unknown")
            by_id = {e["event_id"]: e for e in box["events"]}
            rel, = [r for r in box["relations"] if r["kind"] == "service_reported_span"]
            actual_start, actual_upstream, receipt, declared = [by_id[eid] for eid in rel["event_ids"]]
            self.assertEqual([x["kind"] for x in (actual_start, actual_upstream, receipt, declared)],
                             ["api_request", "upstream_response", "backend_trace_received", "backend_span"])
            self.assertEqual(actual_upstream["status"], 503)
            self.assertEqual(actual_start["step_association"], "explicit_api_step")
            self.assertEqual(declared["basis"], "service_reported")
            self.assertEqual(declared["status"], "error")
            self.assertNotIn("elapsed_ms", declared)
            self.assertEqual(declared["clock"], "service_reported_offsets")
            self.assertNotIn("name", declared)
            self.assertFalse(rel["causal"])
            self.assertTrue(any(r["kind"] == "assertion_evidence" for r in box["relations"]))
            self.assertTrue(any(r["kind"] == "request_observed_in_step_context" for r in box["relations"]))
            for event in box["events"]:
                self.assertFalse(set(event) & {"path", "query", "value", "response_fields", "summary", "headers"})
            linked = req(self.c, "GET", f"/runs/{rid}/trace-links")
            for relation in linked["runtime_relations"]:
                if relation["kind"] == "service_reported_span":
                    relation["span_event_seq"] += 1
            with patch("veritygate.v2_source.get_trace_links", return_value=linked):
                # A manufactured relation from an integration defect must not
                # be treated as proof, even though real stored receipts exist.
                mismatch = self._timeline(rid, cid)
                self.assertFalse(any(e["kind"] == "backend_span" for e in mismatch["events"]))
                self.assertEqual(mismatch["status"], "PARTIAL")
            nontrace = self._timeline(rid, case_without["case_id"])
            self.assertFalse(any(x["kind"].startswith("backend_") for x in nontrace["events"]))
            self._timeline(rid, "case_nonexistent", code=404)

            # Immutable service registration without a backend authorization
            # flag must reject the active case's independent opt-in too.
            denied = self.project(host, auth=False)
            disallowed = api_case(self.c, denied["project_id"], "Denied service trace", "/api/error",
                                  503, policy_value=policy(paths=("/api/error",)))
            d = run(self.c, denied, [disallowed])
            self.assertEqual(d["functional_status"], "PASS")
            restricted = self._timeline(d["run_id"])
            self.assertFalse(any(x["kind"].startswith("backend_") for x in restricted["events"]))

            req(self.c, "PUT", f"/projects/{pid}/analysis-authorization", {"authorized": True})
            body = {"project_id": pid, "revision": revision, "run_id": rid, "task": "T5"}
            default = req(self.c, "POST", "/analysis/preview", body)
            self.assertEqual(default["trace_status"], "not_requested")
            self.assertNotIn("trace_summary", default["model_input"])
            opted = {**body, "include_runtime_trace": True}
            pre = req(self.c, "POST", "/analysis/preview", opted)
            self.assertEqual(pre["trace_status"], "included", pre)
            self.assertNotEqual(pre["preview_digest"], default["preview_digest"])
            span, = [r for r in pre["trace_summary"] if r["kind"] == "service_reported_span"]
            self.assertEqual(span["evidence_id"], "TR1")
            self.assertEqual((span["basis"], span["span_kind"], span["status"]), ("service_reported", "handler", "error"))
            for needle in ("/api/error", "http.handler", "request_id", "start_offset_ms", "token", declared["request_id"]):
                self.assertNotIn(needle, json.dumps(pre["trace_summary"]))
            self.assertEqual(pre["input"]["features"], default["input"]["features"])
            self.assertEqual(pre["input"]["verified_paths"], default["input"]["verified_paths"])
            req(self.c, "POST", "/analysis", opted, 422)

            # The same metadata is usable in an explicitly opted-in Agent
            # preview; no real model job is created or counted here.
            agent = req(self.c, "POST", "/analysis/agent/preview", {**opted, "cloud_consent": True})
            self.assertEqual(agent["trace_status"], "included", agent)
            self.assertIn("service_reported_span", [x["kind"] for x in agent["trace_summary"]])
            self.assertFalse(any(x["kind"].startswith("backend_") for x in
                                 req(self.c, "POST", "/analysis/agent/preview", body)["trace_summary"]))
            deny_t3 = {**opted, "task": "T3", "case_id": cid}
            no_t3 = req(self.c, "POST", "/analysis/preview", deny_t3)
            self.assertEqual(no_t3["trace_status"], "not_sent")
            self.assertEqual(no_t3["input_bytes"], 0)
            t3 = req(self.c, "POST", "/analysis", {**deny_t3, "preview_digest": no_t3["preview_digest"]}, 202)
            self.assertEqual(t3["status"], "complete")
            self.assertEqual(t3["calls"], 0)
            self.assertTrue(t3["facts"])
            self.assertFalse(t3["hypotheses"])
            self.assertFalse(t3["trace_evidence_ids"])

            source_trace = next(e for e in record["evidence"] if e["kind"] == "runtime_trace" and e["case_id"] == cid)
            tf = self.data / "v2-evidence" / rid / source_trace["filename"]
            original = tf.read_bytes()
            try:
                tf.write_bytes(original + b"\n")
                bad = self._timeline(rid, cid)
                self.assertEqual(bad["status"], "UNAVAILABLE")
                self.assertFalse(bad["events"])
                self.assertIn(cid, bad["missing_case_ids"])
                bad_pre = req(self.c, "POST", "/analysis/preview", opted)
                self.assertEqual(bad_pre["trace_status"], "unavailable")
                self.assertFalse(bad_pre["trace_summary"])
                req(self.c, "POST", "/analysis", {**opted, "preview_digest": pre["preview_digest"]}, 409)
                self.assertEqual(req(self.c, "GET", f"/runs/{rid}")["functional_status"], "FAIL")
            finally:
                tf.write_bytes(original)

            # This is a deterministic protocol test, not live Qwen. Use the
            # actual adapter and separate citation validation via MockTransport.
            seen = []
            original_request = la.request_local
            response_kind = "forged"
            def response(request):
                payload = json.loads(request.content)
                self.assertIn("服务自报", payload["messages"][0]["content"])
                self.assertEqual(payload["response_format"]["json_schema"]["schema"]["properties"]
                                 ["trace_evidence_ids"]["items"]["enum"], ["TR1"])
                wire = json.loads(payload["messages"][1]["content"])
                self.assertEqual(wire["trace_summary"], pre["trace_summary"])
                seen.append(wire)
                if response_kind == "stale":
                    tf.write_bytes(original + b"\n")
                answer = {"impacts": [], "expand_regression": False, "limitations": [],
                          "trace_evidence_ids": ["E1" if response_kind == "forged" else "TR1"]}
                return httpx.Response(200, json={"choices": [{"message": {"content": json.dumps(answer)}, "finish_reason": "stop"}]})
            async def synthetic(settings, task, data, **kwargs):
                return await original_request(settings, task, data, transport=httpx.MockTransport(response), **kwargs)
            with patch.dict(os.environ, {
                "VERITYGATE_LIVE_ENABLED": "1", "VERITYGATE_API_BASE_URL": "http://127.0.0.1:1/v1",
                "VERITYGATE_MODEL_ALLOW_LOOPBACK_HTTP": "1", "VERITYGATE_MODEL": la.MODEL,
            }), patch.object(la, "request_local", side_effect=synthetic):
                for response_kind in ("forged", "stale", "valid"):
                    try:
                        started = req(self.c, "POST", "/analysis", {**opted, "preview_digest": pre["preview_digest"]}, 202)
                        result = self._job(started["job_id"])
                        self.assertEqual(result["calls"], 1, result)
                        if response_kind != "valid":
                            self.assertEqual(result["status"], "blocked", result)
                            self.assertFalse(result["trace_evidence_ids"])
                        else:
                            self.assertEqual(result["status"], "complete", result)
                            self.assertEqual(result["trace_evidence_ids"], [source_trace["evidence_id"]])
                            self.assertTrue(result["expand_regression"])
                            self.assertFalse(result["evidence_ids"])
                    finally:
                        if response_kind == "stale":
                            tf.write_bytes(original)
                self.assertEqual(len(seen), 3)
            self.assertEqual(req(self.c, "GET", f"/runs/{rid}")["observations"], record["observations"])

    @unittest.skipUnless(os.environ.get("VERITYGATE_CHROMIUM_EXECUTABLE"),
                         "Configured sandboxed Chromium required for transformed race target")
    def test_actual_chromium_race_and_missing_screenshot(self):
        with run_service("instrumented", self.root / "target-browser", "B") as host:
            project = self.project(host)
            check = case(self.c, project["project_id"], "Latest vehicle should stay selected", race_steps(),
                         [text("chart-vehicle", "CAR-C", step_id="s5")], ["Independent latest response rule"],
                         policy(paths=("/api/signals",)))
            record = run(self.c, project, [check])
            rid = record["run_id"]
            self.assertEqual(record["functional_status"], "FAIL", record["status"])
            box = self._timeline(rid)
            self.assertTrue(any(r["kind"] == "out_of_order_response" for r in box["relations"]))
            self.assertTrue(any(r["kind"] == "response_before_dom_read" for r in box["relations"]))
            self.assertTrue(any(r["kind"] == "dom_read_then_sealed_observation" for r in box["relations"]))
            self.assertTrue(all(e["step_association"] == "observed_context"
                                for e in box["events"] if e["kind"] == "request_start"))
            failure, = [e for e in box["events"] if e["kind"] == "assertion" and e.get("status") == "FAIL"]
            evidence, = failure["screenshot_evidence_ids"]
            self.assertFalse("CAR-A" in json.dumps(box) or "CAR-C" in json.dumps(box))
            tiny = req(self.c, "GET", f"/runs/{rid}/runtime-timeline?limit=20")
            self.assertEqual(tiny["status"], "PARTIAL")
            self.assertTrue(tiny["truncated"])
            self.assertLessEqual(len(tiny["events"]), 20)
            ids = {e["event_id"] for e in tiny["events"]}
            self.assertIn(failure["event_id"], ids)
            self.assertTrue(all(set(e["event_ids"]) <= ids for e in tiny["relations"]))
            req(self.c, "GET", f"/runs/{rid}/runtime-timeline?limit=1001", code=422)
            shot = self.data / "v2-evidence" / rid / (evidence + ".png")
            original = shot.read_bytes()
            try:
                shot.write_bytes(original + b"tampered synthetic screenshot")
                degraded = self._timeline(rid)
                exact = next(e for e in degraded["events"] if e["event_id"] == failure["event_id"])
                self.assertEqual(exact["basis"], "unknown")
                self.assertEqual(exact["status"], "UNVERIFIED")
                self.assertEqual(degraded["status"], "PARTIAL")
                self.assertNotIn(evidence, degraded["evidence_ids"])
            finally:
                shot.write_bytes(original)

    def test_separate_reference_domain(self):
        base = {"evidence": [{"id": "obs01"}], "candidates": [{"ref_id": "src01"}]}
        raw = {**base, "trace_summary": [{"kind": "assertion", "seq": [3], "status": "FAIL", "evidence_id": "trace01"}]}
        wire, aliases = la.compact_payload("T3", raw)
        self.assertEqual(wire["trace_summary"][0]["evidence_id"], "TR1")
        good = {"facts": [], "hypotheses": [], "limitations": [], "trace_evidence_ids": ["TR1"]}
        parsed = la.validate_output("T3", wire, json.dumps(good))
        self.assertEqual(la.restore_references(parsed, aliases)["trace_evidence_ids"], ["trace01"])
        for rejected in ({**good, "trace_evidence_ids": ["E1"]},
                         {**good, "trace_evidence_ids": ["TR1", "TR1"]},
                         {**good, "facts": [{"text": "synthetic", "evidence_ids": ["TR1"]}]}):
            with self.assertRaises(GatewayError):
                la.validate_output("T3", wire, json.dumps(rejected))
        with self.assertRaises(GatewayError):
            la.validate_output("T3", base, json.dumps(good))


if __name__ == "__main__":
    unittest.main()
