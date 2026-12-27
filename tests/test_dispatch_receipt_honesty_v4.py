"""Metadata guards cannot create external model identity, timing, or repair credit."""
import sqlite3
import unittest

from shipready import dispatch_receipts as receipts, v2_agent_analysis as agent


class ReceiptHonesty(unittest.TestCase):
    def row(self):
        return {"job_id":"agentanalysis_"+"1"*32,"project_id":"p","revision":"r","run_id":"run",
                "case_id":"case","task":"T4","input_digest":"a"*64}

    def test_internal_receipt_rejects_fabricated_external_evidence(self):
        db=sqlite3.connect(":memory:");db.row_factory=sqlite3.Row
        self.addCleanup(db.close);receipts.ensure_schema(db)
        row=self.row()
        receipts.record(db,row,"prepared",provider="SOL_AGENT",dispatch_digest="b"*64)
        for event,kwargs in (
            ("claimed",{"evidence":{"external_model_identity_verified":True}}),
            ("claimed",{"timings":{"inference_ms":1}}),
            ("process_started",{"evidence":{"process_started":True}}),
            ("sealed",{"evidence":{"response_digest_kind":"fabricated_model_proof"}}),
        ):
            with self.subTest(event=event),self.assertRaises(ValueError):receipts.record(db,row,event,**kwargs)
        receipts.record(db,row,"claimed",evidence={"operator_claimed":True})
        receipts.record(db,row,"response_received",response_digest="c"*64,
                        evidence={"worker_submission_received":True,"operator_witness_declared":True,
                                  "response_digest_kind":"canonical_worker_json"})
        receipts.record(db,row,"validated",validation_status="VERIFIED",timings={"inference_ms":None})
        summary=receipts.summary(db,row["job_id"])
        self.assertEqual(summary["events"],["prepared","claimed","response_received","validated"])
        self.assertIsNone(summary["execution_evidence"]["external_model_calls"])
        self.assertFalse(summary["execution_evidence"]["external_model_identity_verified"])
        self.assertEqual(summary["execution_evidence"]["isolated_retest_status"],"NOT_RECORDED")
        self.assertIsNone(summary["timings"]["inference_ms"])

    def test_t4_structural_acceptance_never_proves_patch_success(self):
        import json
        base={"job_id":"agentanalysis_"+"1"*32,"task":"T4","status":"complete","created_at":"now",
              "claimed_at":None,"submitted_at":"submitted","finished_at":None,
              "limitations_json":"[]","output_json":"{}"}
        done=agent._public(base)
        self.assertEqual(done["t4_disposition"]["state"],"NO_EXECUTABLE_PATCH")
        patch={"source_ref_id":"s","evidence_ids":["e"],"before":"before","after":"after"}
        with_patch=agent._public({**base,"output_json":json.dumps({"suggestions":[patch]})})
        self.assertEqual(with_patch["t4_disposition"]["state"],"PATCH_PROPOSED")
        self.assertEqual(with_patch["t4_disposition"]["validated_patch_pairs"],1)
        self.assertFalse(with_patch["t4_disposition"]["semantic_correctness_verified"])
        self.assertEqual(with_patch["t4_disposition"]["isolated_retest_status"],"NOT_RECORDED")
        rejected=agent._public({**base,"status":"blocked"})
        self.assertEqual(rejected["t4_disposition"]["state"],"RESPONSE_REJECTED")
        self.assertEqual(rejected["t4_disposition"]["validated_patch_pairs"],0)
