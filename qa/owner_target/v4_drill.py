"""Offline structural-only owner protocol fixture.

No browser, network, target, credentials, actual account, physical device or
real activation. All records are deliberately DRILL, never LIVE.
"""
from __future__ import annotations

from copy import deepcopy
from datetime import datetime,timedelta,timezone
from hashlib import sha256
from uuid import uuid4

from shipready.execution_plan import target_digest, _utc
from shipready.observation_contract import canonical,digest
from shipready.owner_target import (
    OwnerTargetRuntime,SealedOwnerDocument,APPROVAL_SCHEMA,QUALIFICATION_SCHEMA,
    ISOLATION_CHECK_SCHEMA,ISOLATION_CHECKS,WITNESS_SCHEMA,RECEIPT_SCHEMA,
    _TICKET_BIND,
)
from shipready.v2_cases import rule_digest


def _seal(ref,kind,body):
    raw=canonical(body)
    return SealedOwnerDocument(ref,kind,sha256(raw).hexdigest(),raw)


def make_fixture_case():
    project={"project_id":"project_"+"1"*32,"revision":"rev_"+"2"*32,"content_digest":"a"*64,
        "mode":"combined","can_run":True,"source_binding":"unverified","entry":"index.html",
        "entry_url":"/index.html","service":{"base_url":"http://127.0.0.1:65531","path_prefix":"/",
        "allowed_methods":["GET","POST"],"authorized":True}}
    # The owner-specific Enter intention is in this independent fixture only;
    # the existing strict public case validator still does not accept it.
    case={"project_id":project["project_id"],"case_id":"case_"+"3"*32,"case_version":1,"review_state":"approved",
        "title":"Synthetic contract drill","requirement_refs":["req_"+"4"*32+"@1"],"preconditions":[],
        "steps":[{"step_id":"s1","action":"click","target":{"test_id":"synth1"}},
                 {"step_id":"s2","action":"enter","target":{"test_id":"synth2"}},
                 {"step_id":"s3","action":"open","path":"/synthetic-detail"},
                 {"step_id":"s4","action":"click","target":{"test_id":"synth4"}}],
        "assertions":[{"assertion_id":"a1","kind":"text","target":{"test_id":"result"},"expected":"synthetic"}],
        "oracle_source":"Independent synthetic fixture","cleanup":"No target execution"}
    case["rule_digest"]=rule_digest(case)
    return project,case


class OwnerDrill:
    """Concrete runtime and sealed loaders, limited to a non-executing DRILL."""
    def __init__(self, *, draft=False):
        self.now=datetime(2026,1,1,12,tzinfo=timezone.utc)
        self.project,self.case=make_fixture_case()
        if draft:self.case["review_state"]="draft"
        self.role_a="role_"+"a"*32;self.role_b="role_"+"b"*32
        self.key_a=digest("synthetic-K");self.key_b=digest("synthetic-K2")
        self.approval_ref="owap_"+"a"*32;self.qual_ref="owqa_"+"b"*32
        self.target_build="c"*64;self.environment_ref="owenv_"+"4"*32;self.runner_digest="d"*64
        roles=[self.role_a,self.role_b]
        self.approval={
            "schema":APPROVAL_SCHEMA,"approval_ref":self.approval_ref,
            "project_id":self.project["project_id"],"revision":self.project["revision"],
            "target_digest":target_digest(self.project),"target_build":self.target_build,
            "case_id":self.case["case_id"],"case_version":self.case["case_version"],
            "rule_digest":self.case["rule_digest"],"requirement_ref":self.case["requirement_refs"][0],
            "requirement_digest":"e"*64,"approver_ref":"synthetic_approver",
            "allowed_origin_ids":["ori_"+"f"*32],"role_refs":roles,
            "actions":[
              {"phase":"same_first","step_id":"s1","gesture_kind":"NATIVE_CLICK","role_ref":self.role_a,
               "context_slot":"context_slot_1","operation_key_digest":self.key_a},
              {"phase":"same_second","step_id":"s2","gesture_kind":"NATIVE_ENTER","role_ref":self.role_a,
               "context_slot":"context_slot_1","operation_key_digest":self.key_a},
              {"phase":"detail","step_id":"s3","gesture_kind":"NAVIGATE","role_ref":self.role_a,
               "context_slot":"context_slot_1","operation_key_digest":self.key_a},
              {"phase":"new_operation","step_id":"s4","gesture_kind":"JS_CLICK","role_ref":self.role_b,
               "context_slot":"context_slot_2","operation_key_digest":self.key_b},
            ],
            "not_before":_utc(self.now-timedelta(minutes=5)),
            "expires_at":_utc(self.now+timedelta(minutes=30)),
        }
        self.approvals={};self.isolation={};self.clients={}
        self.reseal_isolation()
        self.calls=[];self.contexts={};self.pages={};self.witness_rows={};self.refs={}
        self.seq=0;self.mutate_witness=None;self.mutate_receipt=None;self.self_report_only=False
        self.runtime=OwnerTargetRuntime(approval_reader=self.approvals.get,isolation_reader=self.isolation.get,
                client_reader=self.clients.get,scope_reader=self._current,dispatch=self._dispatch,
                mode="DRILL",clock=lambda:self.now)

    def reseal_isolation(self):
        self.approvals[self.approval_ref]=_seal(self.approval_ref,"owner_operator_approval",self.approval)
        ap_sha=self.approvals[self.approval_ref].sha256
        checks={}
        qualified_at=self.now
        for code in sorted(ISOLATION_CHECKS):
            ref="owcheck_"+uuid4().hex
            body={"schema":ISOLATION_CHECK_SCHEMA,"check":code,"qualification_ref":self.qual_ref,
                  "approval_digest":ap_sha,"target_build":self.target_build,"environment_ref":self.environment_ref,
                  "runner_digest":self.runner_digest,"mode":"DRILL","result":"CONTRACT_DRILL_ONLY",
                  "captured_at":_utc(qualified_at)}
            self.isolation[ref]=_seal(ref,"owner_isolation_check",body)
            checks[code]={"evidence_id":ref,"evidence_digest":self.isolation[ref].sha256}
        doc={"schema":QUALIFICATION_SCHEMA,"qualification_ref":self.qual_ref,"approval_ref":self.approval_ref,
             "approval_digest":ap_sha,"target_build":self.target_build,"target_digest":self.approval["target_digest"],
             "environment_ref":self.environment_ref,"runner_digest":self.runner_digest,
             "allowed_origin_ids":self.approval["allowed_origin_ids"],"mode":"DRILL","captured_at":_utc(qualified_at),
             "expires_at":self.approval["expires_at"],"checks":checks}
        self.isolation[self.qual_ref]=_seal(self.qual_ref,"owner_isolation_qualification",doc)
        self.qualification=doc

    def _current(self,*_):
        return deepcopy(self.project),deepcopy(self.case)

    def register(self):
        return self.runtime.register(self.approval_ref,self.qual_ref)

    def plan(self, run_id=None):
        return self.runtime.prepare_owner_plan(self.registration_id,run_id=run_id or "run_"+uuid4().hex)

    def _witness(self,ticket,action,causal_after):
        self.seq+=1;phase=action["phase"];slot=action["context_slot"]
        context=self.contexts.setdefault(slot,"ctx_"+uuid4().hex)
        page=self.pages.setdefault(slot,"pg_"+uuid4().hex)
        doc={"schema":WITNESS_SCHEMA,**{k:ticket[k] for k in _TICKET_BIND},**action,
             "context_id":context,"observation_id":"obs_"+uuid4().hex,"page_id":page,
             "operation_id":"op_"+uuid4().hex,"request_id":"rq_"+uuid4().hex,"clock_id":"drillclock",
             "seq":self.seq,"causal_after":causal_after,"logical_id_digest":digest("synthetic-record-A") if phase=="detail" else None,
             "captured_at":_utc(self.now),"trigger_observed":True,"source_kind":"contract_drill","completeness":"COMPLETE"}
        if self.mutate_witness:doc=self.mutate_witness(doc)
        ref="owev_"+uuid4().hex
        sealed=_seal(ref,"owner_client_witness",doc)
        if not self.self_report_only:self.clients[ref]=sealed
        result={"evidence_id":ref,"evidence_digest":sealed.sha256}
        self.witness_rows[phase]=doc;self.refs[phase]=result
        return result

    def _dispatch(self,ticket):
        # Retain only action names, never challenge nonce or credentials.
        if ticket["schema"]=="shipready.owner-phase-challenge/v1":
            phase=ticket["phase"];self.calls.append(phase)
            response={"schema":"shipready.owner-phase-receipt/v1",**{k:ticket[k] for k in _TICKET_BIND},
                      "challenge":ticket["challenge"],"phase":phase,"execution_claim":"OBSERVED_SELF_REPORTED",
                      "evidence_ref":self._witness(ticket,ticket["action"],ticket["causal_after"])}
        else:
            phases=[]
            for action in ticket["actions"]:
                self.calls.append(action["phase"])
                ref=self._witness(ticket,action,"prior_synthetic_controller_event")
                phases.append({"phase":action["phase"],**ref})
            response={"schema":RECEIPT_SCHEMA,**{k:ticket[k] for k in _TICKET_BIND},
                      "challenge":ticket["challenge"],"execution_claim":"OBSERVED_SELF_REPORTED","evidence_refs":phases}
        return self.mutate_receipt(response) if self.mutate_receipt else response
