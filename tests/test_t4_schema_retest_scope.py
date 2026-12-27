"""A failed case's short alias is not itself an approved T4 retest reference."""
import unittest

from shipready import local_analysis as la, sol


class T4RetestScope(unittest.TestCase):
    def packet(self, related):
        return {"case_id":"primary_failure","related_cases":[{"case_id":cid} for cid in related],
                "evidence":[{"id":"observation_proof"}],
                "source_refs":[{"ref_id":"source_candidate","snippet":"return cost;"}]}

    def schema(self,data):
        compact,reverse=la.compact_payload("T4",data)
        schema=la.response_schema("T4",reverse,compact)
        return compact,reverse,schema

    def suggestion(self,retests):
        return la.canonical({"suggestions":[{"source_ref_id":"S1","evidence_ids":["E1"],
            "change":"按已批准规则核对数量运算。","before":None,"after":None,
            "side_effects":[],"retest_case_ids":retests}],"limitations":[]})

    def test_primary_alias_only_advertised_if_explicit_related_case(self):
        data=self.packet(["related_case"])
        compact,reverse,schema=self.schema(data)
        self.assertEqual(compact["case_id"],"C1")
        self.assertEqual(reverse["cases"],{"C1":"primary_failure","C2":"related_case"})
        self.assertEqual(schema["$defs"]["Suggestion"]["properties"]["retest_case_ids"]["items"],
                         {"type":"string","enum":["C2"]})
        # The prior schema advertised both aliases. The strict validator must
        # continue to reject that response; never salvage it or remove C1.
        with self.assertRaises(la.GatewayError):
            la.validate_output("T4",compact,self.suggestion(["C1","C2"]))
        valid=la.validate_output("T4",compact,self.suggestion(["C2"]))
        checked=la.validate_output("T4",data,la.canonical(la.restore_references(valid,reverse)))
        self.assertEqual(checked["suggestions"][0]["retest_case_ids"],["related_case"])
        strict=sol.strict_schema(schema)
        self.assertEqual(strict["$defs"]["Suggestion"]["properties"]["retest_case_ids"]["items"]["enum"],["C2"])
        _,_,explicit=self.schema(self.packet(["primary_failure","related_case"]))
        self.assertEqual(explicit["$defs"]["Suggestion"]["properties"]["retest_case_ids"]["items"]["enum"],["C1","C2"])

    def test_no_related_cases_means_empty_array_only(self):
        data=self.packet([])
        compact,reverse,schema=self.schema(data)
        self.assertEqual(reverse["cases"],{"C1":"primary_failure"})
        field=schema["$defs"]["Suggestion"]["properties"]["retest_case_ids"]
        self.assertEqual(field["maxItems"],0)
        self.assertNotIn("enum",field["items"])
        with self.assertRaises(la.GatewayError):
            la.validate_output("T4",compact,self.suggestion(["C1"]))
        valid=la.validate_output("T4",compact,self.suggestion([]))
        self.assertEqual(valid["suggestions"][0]["retest_case_ids"],[])
