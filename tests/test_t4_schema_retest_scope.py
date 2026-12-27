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

    def test_wire_alias_order_not_reverse_map_order_or_allocated_aliases(self):
        data=self.packet(["case_z","primary_failure","case_a"])
        compact,reverse,schema=self.schema(data)
        # The failed case is allocated first, but the retained order is the
        # actual related_cases order, not alias allocation/numeric order.
        field=schema["$defs"]["Suggestion"]["properties"]["retest_case_ids"]
        self.assertEqual([row["case_id"] for row in compact["related_cases"]],["C2","C1","C3"])
        self.assertEqual(field["items"]["enum"],["C2","C1","C3"])
        disorder={**reverse,"cases":{"C3":"case_a","C1":"primary_failure","C2":"case_z","C999":"not_in_wire"},
                  "sources":{**reverse["sources"],"S999":"not_in_source_refs"},
                  "evidence":{**reverse["evidence"],"E999":"not_in_evidence"}}
        self.assertEqual(la.response_schema("T4",disorder,compact),schema)
        ordered=la.validate_output("T4",compact,self.suggestion(["C3","C2"]))
        restored=la.restore_references(ordered,disorder)
        self.assertEqual(la.validate_output("T4",data,la.canonical(restored))["suggestions"][0]["retest_case_ids"],
                         ["case_a","case_z"])
        for bad in (["C999"],["C2","C2"],["case_a"]):
            with self.assertRaises(la.GatewayError):
                la.validate_output("T4",compact,self.suggestion(bad))
        for malformed in ({**reverse,"cases":{"C1":"primary_failure","C2":"case_z"}},
                          {**reverse,"cases":{"C1":"primary_failure","C2":"case_z","C3":"case_z"}}):
            with self.assertRaises(la.GatewayError):la.response_schema("T4",malformed,compact)

    def test_cardinalities_and_mandatory_source_evidence(self):
        import json
        data=self.packet(["related_case"])
        compact,reverse,schema=self.schema(data)
        self.assertEqual(schema["properties"]["suggestions"]["maxItems"],1)
        self.assertEqual(schema["properties"]["limitations"]["maxItems"],3)
        fields=schema["$defs"]["Suggestion"]["properties"]
        self.assertEqual(fields["source_ref_id"]["enum"],["S1"])
        self.assertEqual(fields["evidence_ids"]["items"]["enum"],["E1"])
        self.assertEqual(fields["evidence_ids"]["minItems"],1)
        self.assertEqual(fields["evidence_ids"]["maxItems"],1)
        self.assertEqual(fields["retest_case_ids"]["maxItems"],1)
        good=json.loads(self.suggestion(["C2"]))
        cases=[{**good,"suggestions":good["suggestions"]*2},
               {**good,"limitations":["局限"]*4}]
        for key,value in (("evidence_ids",[]),("evidence_ids",["E999"]),("source_ref_id","S999")):
            row={**good["suggestions"][0],key:value}
            cases.append({**good,"suggestions":[row]})
        for invalid in cases:
            with self.assertRaises(la.GatewayError):
                la.validate_output("T4",compact,la.canonical(invalid))
        for absent in ("evidence","source_refs"):
            incomplete={**data,absent:[]}
            c,_,s=self.schema(incomplete)
            self.assertEqual(s["properties"]["suggestions"]["maxItems"],0)
            self.assertEqual(la.validate_output("T4",c,la.canonical({"suggestions":[],"limitations":[]}))["suggestions"],[])
            with self.assertRaises(la.GatewayError):la.validate_output("T4",c,self.suggestion(["C2"]))

    def test_ambiguous_before_is_never_salvaged_but_no_patch_is_allowed(self):
        import json
        data=self.packet([])
        data["source_refs"][0]["snippet"]="return cost;\nreturn cost;"
        compact,_,_=self.schema(data)
        proposed=json.loads(self.suggestion([]))
        with self.assertRaises(la.GatewayError):
            la.validate_output("T4",compact,la.canonical({**proposed,"suggestions":[
                {**proposed["suggestions"][0],"before":"return cost;","after":"return 0;"}]}))
        advisory=la.validate_output("T4",compact,self.suggestion([]))
        self.assertIsNone(advisory["suggestions"][0]["before"])
        self.assertIsNone(advisory["suggestions"][0]["after"])

    def test_t4_inline_cache_identity_changed_from_older_contract(self):
        from copy import deepcopy
        from unittest.mock import patch
        from shipready import v2_analysis as api
        data={**self.packet(["related_case"]),"source_binding":"verified",
              "observations":[{"evidence_ids":["observation_proof"]}],"diagnosis":[]}
        req=api.AnalysisRequest(project_id="p",revision="r",task="T4",run_id="run",case_id="primary_failure")
        identity={"project_id":"p","revision":"r","task":"T4","run_id":"run","case_id":"primary_failure"}
        def build(_):return deepcopy(data),"primary_failure",[],dict(identity)
        with patch.object(api,"_build",side_effect=build),patch.object(api,"_budget"),patch.object(api,"_settings",side_effect=la.GatewayError("disabled")):
            _,_,_,new_digest,_,_,_=api._prepare(req)
        old_identity={**identity,"advisory_safety_revision":api._ADVISORY_SAFETY_REVISION,"safety_policy":{"mode":"model"}}
        legacy=la.digest({"identity":old_identity,"input":data,"prompt":la.prompt("T4",data)})
        self.assertNotEqual(new_digest,legacy)
        self.assertEqual(new_digest,la.digest({"identity":{**old_identity,"t4_contract_revision":la.T4_CONTRACT_REVISION},
                                              "input":data,"prompt":la.prompt("T4",data)}))

    def test_actual_agent_wire_uses_budgeted_scope_and_rejects_unlinked_refs(self):
        """Exercise the real wire builder with controlled internal proof inputs."""
        from copy import deepcopy
        from hashlib import sha256
        from unittest.mock import patch
        from shipready import v2_agent_analysis as agent
        data={**self.packet(["related_case"]),"source_binding":"verified",
              "observations":[{"evidence_ids":["observation_proof","extra_proof"]}],"diagnosis":[]}
        data["evidence"].append({"id":"extra_proof"})
        source=data["source_refs"][0]
        source["evidence_ids"]=["observation_proof"]
        source["snippet_hash"]=sha256(source["snippet"].encode()).hexdigest()
        source2={**source,"ref_id":"orphan","evidence_ids":["already_trimmed"]}
        data["source_refs"].append(source2)
        req=agent.AgentRequest(project_id="p",revision="r",task="T4",run_id="run",case_id="primary_failure",cloud_consent=True)
        def build(_):return deepcopy(data),"primary_failure",[],{"case_id":"primary_failure"}
        with patch.object(agent.api,"_build",side_effect=build),patch.object(agent,"_run_proof",return_value={"source_binding":"verified"}),patch.object(agent,"_verified_refs",return_value=True),patch.object(agent.api,"_budget"):
            plan=agent._prepare(req)
            self.assertEqual(plan["policy"]["mode"],"model")
            self.assertEqual([r["ref_id"] for r in plan["wire"]["source_refs"]],["S1"])
            self.assertEqual(plan["schema"]["$defs"]["Suggestion"]["properties"]["retest_case_ids"]["items"]["enum"],["C2"])
            import json
            reply=json.loads(self.suggestion(["C2"]))
            validated=agent._validate(plan,reply)
            self.assertEqual(validated["suggestions"][0]["retest_case_ids"],["related_case"])
            # E2 is a known observed evidence alias, but it does not belong
            # to the selected candidate; the semantic guard rejects it.
            reply["suggestions"][0]["evidence_ids"]=["E2"]
            with self.assertRaises(la.GatewayError):agent._validate(plan,reply)

    def test_duplicate_visible_ids_are_not_collapsed_into_ambiguous_scope(self):
        from copy import deepcopy
        for key in ("source_refs","evidence","related_cases"):
            data=self.packet(["related_case"])
            data[key].append(deepcopy(data[key][0]))
            compact,reverse=la.compact_payload("T4",data)
            with self.subTest(key=key),self.assertRaises(la.GatewayError):
                la.response_schema("T4",reverse,compact)
            with self.assertRaises(la.GatewayError):
                la.validate_output("T4",compact,la.canonical({"suggestions":[],"limitations":[]}))
