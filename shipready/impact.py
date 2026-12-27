"""Rank source candidates and compute conservative reverse-call impact paths."""
from __future__ import annotations

from collections import defaultdict, deque
import difflib
import ast
import textwrap
import re
from typing import Any
from .source_index import SourceIndex, Symbol, source_ref, stable_id
from .source_graph import DependencyGraph, build_dependency_graph, parse_target, route_target

MAX_CANDIDATES = 8
MAX_DEPTH = 12
MAX_VISITED = 500
MAX_FEATURES = 120


def _records(value) -> list[dict]:
    return [r for r in value if isinstance(r, dict)] if isinstance(value, list) else []


def _case_id(case: dict) -> str:
    return str(case.get("case_id") or case.get("id") or "")


def _target(target: Any, service_prefix: str = "/") -> str | None:
    if isinstance(target, str):
        return target[:180] if target else None
    if isinstance(target, dict):
        for key in ("test_id", "testId", "target_id"):
            if isinstance(target.get(key), str) and target[key]:
                return target[key][:180]
        if isinstance(target.get("method"), str) and isinstance(target.get("path"), str):
            return route_target(target["method"], target["path"], service_prefix)
    return None


def _targets_from_row(row: dict, service_prefix: str = "/") -> set[str]:
    targets = set()
    for field in ("target", "test_id", "target_id", "selector"):
        target = _target(row.get(field), service_prefix)
        if target:
            targets.add(target)
    request = route_target(row.get("method"), row.get("path"), service_prefix)
    if request:
        targets.add(request)
    op = row.get("operation")
    if isinstance(op, dict):
        t = _target(op, service_prefix)
        if t:
            targets.add(t)
    return targets


def _api_step(case: dict, step_id: str | None) -> dict | None:
    rows = [row for row in _records(case.get("steps")) if row.get("action") == "api" and
            (step_id is None or row.get("step_id") == step_id)]
    return rows[0] if len(rows) == 1 else None


def case_targets(case: dict, service_prefix: str = "/") -> set[str]:
    """Assertions identify features; API assertions use their pinned request."""
    asserted: set[str] = set()
    for row in _records(case.get("assertions")):
        asserted.update(_targets_from_row(row, service_prefix))
        if str(row.get("kind", "")).startswith("api_"):
            step = _api_step(case, row.get("step_id"))
            if step is not None:
                asserted.update(_targets_from_row(step, service_prefix))
    if asserted:
        return asserted
    return {target for row in _records(case.get("steps")) for target in _targets_from_row(row, service_prefix)}


def observation_targets(obs: dict, case: dict | None = None, service_prefix: str = "/") -> set[str]:
    if not case:
        return _targets_from_row(obs, service_prefix)
    assertion_id, step_id = obs.get("assertion_id"), obs.get("step_id")
    # A direct API measurement pins its request step. An end-of-case
    # assertion with several possible calls does not name a unique route.
    if str(obs.get("kind", "")).startswith("api_"):
        step = _api_step(case, step_id)
        return _targets_from_row(step, service_prefix) if step is not None else set()
    for assertion in _records(case.get("assertions")):
        if assertion_id and assertion_id == (assertion.get("assertion_id") or assertion.get("id")):
            result = _targets_from_row(assertion, service_prefix)
            if result:
                return result
    explicit = _targets_from_row(obs, service_prefix)
    if explicit:
        return explicit
    if step_id:
        for step in _records(case.get("steps")):
            if step_id == (step.get("step_id") or step.get("id")):
                result = _targets_from_row(step, service_prefix)
                if result:
                    return result
    return case_targets(case, service_prefix)


def _changed_lines(before: str, after: str) -> set[int] | None:
    a, b = before.splitlines(), after.splitlines()
    if max(len(a), len(b)) > 10000:
        return None
    changed = set()
    for action, _i1, _i2, j1, j2 in difflib.SequenceMatcher(a=a, b=b, autojunk=True).get_opcodes():
        if action != "equal":
            changed.update(range(j1 + 1, j2 + 1) if j2 > j1 else [max(1, min(len(b), j1 + 1))])
    return changed


def actual_changes(index: SourceIndex, parent: SourceIndex | None, diff: dict | None) -> tuple[list[Symbol], list[str]]:
    """Find changed current-version symbols, not lines fabricated from a diff."""
    if parent is None or diff is None:
        return [], []
    if (parent.project_id != index.project_id or diff.get("project_id", index.project_id) != index.project_id or
            diff.get("from_revision", parent.revision) != parent.revision or
            diff.get("to_revision", index.revision) != index.revision):
        return [], ["变更范围与固定项目/版本不一致，未引用差异。"]
    unknown = []
    refs: dict[str, Symbol] = {}
    if diff.get("deleted"):
        unknown.append("有文件删除或重命名，当前版本不能引用已删除源码；建议扩大回归范围。")
    for path in sorted(set(diff.get("added", [])) | set(diff.get("changed", []))):
        current = [s for s in index.symbols.values() if s.path == path]
        old = [s for s in parent.symbols.values() if s.path == path]
        if not current:
            unknown.append("变更文件没有可索引符号（配置、资源或不支持的语法）：" + path)
            continue
        old_by_name: dict[str, list[Symbol]] = defaultdict(list)
        for ref in old:
            old_by_name[ref.symbol].append(ref)
        new_names = {ref.symbol for ref in current}
        removed = [ref for ref in old if ref.symbol not in new_names and ref.symbol != "<module>"]
        if removed:
            unknown.append("变更文件包含删除或重命名的符号：" + path)
        changed_lines = _changed_lines(parent.texts.get(path, ""), index.texts.get(path, ""))
        if changed_lines is None:
            unknown.append("逐行差异比较超出预算：" + path)
        changed = []
        for ref in current:
            if ref.symbol == "<module>" or ("callback@" in ref.symbol and any(owner.symbol == ref.parent for owner in current)):
                continue
            matching = old_by_name.get(ref.symbol, [])
            if len(matching) != 1 or matching[0].snippet_hash != ref.snippet_hash:
                changed.append(ref)
        for ref in changed:
            children = [x for x in changed if x.ref_id != ref.ref_id and
                        ref.start_line <= x.start_line <= x.end_line <= ref.end_line and
                        (ref.start_line, ref.end_line) != (x.start_line, x.end_line)]
            own = {(line) for line in (changed_lines or []) if ref.start_line <= line <= ref.end_line}
            if children and own and all(any(c.start_line <= line <= c.end_line for c in children) for line in own):
                continue  # A nested function actually changed; avoid treating entire parent as changed.
            refs[ref.ref_id] = ref
        if changed_lines is None or not changed or any(
            not any(s.start_line <= line <= s.end_line for s in changed) for line in (changed_lines or [])
        ):
            modules = [s for s in current if s.symbol == "<module>"]
            for ref in modules:
                old_modules = old_by_name.get(ref.symbol, [])
                if not any(prior.snippet_hash == ref.snippet_hash for prior in old_modules):
                    refs[ref.ref_id] = ref
            unknown.append("模块级变更可能影响索引调用关系之外的行为：" + path)
    return sorted(refs.values(), key=lambda r: (r.path, r.start_line, r.symbol)), list(dict.fromkeys(unknown))


def _graph(graph: DependencyGraph):
    outgoing, incoming = defaultdict(list), defaultdict(list)
    for edge in (*graph.call_edges, *graph.http_edges):
        outgoing[edge["from_ref_id"]].append(edge)
        incoming[edge["to_ref_id"]].append(edge)
    return outgoing, incoming


def _tokens(text: str) -> set[str]:
    return {t.casefold() for t in re.findall(r"[A-Za-z0-9]{3,}|[\u4e00-\u9fff]{2,}",
            re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", text)) if len(t) > 2}


def _write_syntax(index: SourceIndex, ref: Symbol) -> int:
    """Generic mutation-like syntax for ordering only, not a write witness.

    DOM rendering can itself mutate a collection. A storage/literal SQL call
    earns a small priority hint, not proof that a stored value changed.
    """
    names={str(call.get("name","")) for call in ref.calls}
    if any(n.endswith((".setItem",".removeItem")) for n in names):
        return 18
    if ref.language=="python":
        try:
            tree=ast.parse(textwrap.dedent(index.snippet(ref)))
            for node in ast.walk(tree):
                if (isinstance(node,ast.Call) and isinstance(node.func,ast.Attribute) and
                    node.func.attr in {"execute","executemany"} and node.args and
                    isinstance(node.args[0],ast.Constant) and isinstance(node.args[0].value,str) and
                    re.match(r"^\s*(?:INSERT|UPDATE|DELETE|REPLACE)\b",node.args[0].value,re.I)):
                    return 18
        except (SyntaxError,ValueError,RecursionError):
            pass
    if any(n.rpartition(".")[2] in {"push","append","extend","insert","splice","remove","discard","pop","unshift","shift"} and
           "." in n for n in names):
        return 8
    return 0


def rank_candidates(index: SourceIndex, run: dict, cases: list[dict], changes: list[Symbol],
                    verified_evidence_ids: set[str], *,
                    verified_observations: set[tuple[str, str]] | None = None,
                    service_prefix: str = "/", graph: DependencyGraph | None = None,
                    repeat_anchors: list[dict] | None = None,
                    observation_anchors: list[dict] | None = None) -> list[dict]:
    """Static and trace-linked candidates for verified failed observations only.

    Loaded files provide context, not call coverage. No source line is declared
    a root cause even if a runtime trace is present.
    """
    case_map = {_case_id(case): case for case in cases}
    change_ids = {s.ref_id for s in changes}
    graph = graph or build_dependency_graph(index)
    outgoing, incoming = _graph(graph)
    mounted_refs = {route.ref_id for route in graph.routes if route.mounting_known}
    can_follow_http = run.get("mode") in {"service", "combined"}
    ranked: dict[str, dict] = {}
    write_hints={}
    def write_hint(ref):
        if ref.ref_id not in write_hints:
            write_hints[ref.ref_id]=_write_syntax(index,ref) if ref.symbol!="<module>" and ref.end_line-ref.start_line<=500 else 0
        return write_hints[ref.ref_id]

    def add(ref: Symbol, points: int, reason: str, evidences: list[str], cid: str, basis: str, *,
            edge_path=(), anchor=None, ambiguous=False):
        if ref.symbol == "<module>" and basis != "runtime_trace":
            points -= 20
        current = ranked.setdefault(ref.ref_id, {"score": -1000, "reasons": [], "evidence": set(),
                                                "cases": set(), "basis": "heuristic"})
        if points>current["score"]:
            current["edge_ids"]=[e["edge_id"] for e in edge_path]
            current["best_anchor"]=anchor
            current["ambiguous"]=ambiguous
            current["best_reason"]=reason
        current["score"] = max(current["score"], points)
        if reason not in current["reasons"] and len(current["reasons"]) < 3:
            current["reasons"].append(reason)
        current["evidence"].update(evidences)
        if cid:
            current["cases"].add(cid)
        if basis == "runtime_trace" or (basis == "static" and current["basis"] == "heuristic"):
            current["basis"] = basis

    failures = [obs for obs in _records(run.get("observations")) if obs.get("status") == "FAIL"]
    for obs in failures:
        cid = str(obs.get("case_id", ""))
        if verified_observations is not None and (cid, obs.get("assertion_id")) not in verified_observations:
            continue
        evidence = sorted({str(e) for e in obs.get("evidence_ids", []) if isinstance(e, str) and e in verified_evidence_ids})
        if not evidence:
            continue
        case = case_map.get(cid, {})
        targets=observation_targets(obs,case,service_prefix)
        definition=next((a for a in _records(case.get("assertions")) if a.get("assertion_id")==obs.get("assertion_id")),{})
        path_tokens=definition.get("field",[]) if definition.get("kind")=="api_field" else []
        field=next((t for t in reversed(path_tokens) if isinstance(t,str)),None) if isinstance(path_tokens,list) else None
        if field is not None and not re.fullmatch(r"[A-Za-z_$][A-Za-z0-9_$-]{0,79}",field):
            field=None
        numeric=obs.get("kind") in {"money_cents","row_count","repeated_submission"} or (
            obs.get("kind")=="api_field" and type(obs.get("expected")) in {int,float} and type(obs.get("actual")) in {int,float})
        guard=obs.get("kind") in {"api_status","visible"} or (obs.get("kind")=="api_field" and type(obs.get("expected")) is bool)
        def semantic(ref,path):
            h=graph.syntax_hints.get(ref.ref_id,{})
            score=0;hints=[]
            if path and all(e.get("result_dependency_candidate") is True for e in path):
                score+=min(16,len(path)*5);hints.append("存在静态返回表达式调用候选")
            if field and field in h.get("fields",[]):
                score+=8;hints.append("静态返回对象含批准断言字段名")
            if field and any(field in edge.get("result_field_candidates",[]) for edge in path):
                score+=14 if all(e.get("result_dependency_candidate") is True for e in path) else 7
                hints.append("批准字段名对应返回表达式调用候选")
            if numeric and h.get("calculation") and not h.get("pass_through"):
                score+=10;hints.append("有计算语法")
            if guard and h.get("guard"):
                score+=12;hints.append("有条件或状态分支语法")
            if path and h.get("pass_through"):
                score-=3
            return score, hints
        traces = _records(obs.get("trace_refs"))
        loaded = {t.get("path") for t in traces if t.get("kind") == "loaded_asset" and isinstance(t.get("path"), str)}
        # Legacy trace_refs contain loaded assets/context, not independently
        # verified call frames. The runtime link API validates its own evidence;
        # do not promote an unsealed stack-shaped dict to actual execution.
        routed: set[str] = set()
        route_refs: set[str] = set()
        for target in sorted(targets):
            matches = graph.matching(target)
            if matches:
                routed.add(target)
                if len(matches) <= 12:
                    route_refs.update(r.ref_id for r in matches)
        legacy_targets = targets - routed
        def local_targets(ref):
            matches = legacy_targets & ref.targets
            if ref.ref_id in mounted_refs:
                # A known mounted declaration is not also registered at its
                # raw decorator path. Match that concrete contract only.
                return {target for target in matches if not target.startswith("route:")}
            return matches
        roots = [s for s in index.symbols.values() if
                 s.ref_id in route_refs or (local_targets(s) and s.symbol != "<module>")]
        if not roots:
            roots = [s for s in index.symbols.values() if local_targets(s)]
        queue = deque((s.ref_id, 0, False, []) for s in roots)
        visited: set[str] = set()
        while queue and len(visited) < MAX_VISITED:
            ident, depth, via_http, path = queue.popleft()
            if ident in visited or depth > MAX_DEPTH:
                continue
            visited.add(ident)
            ref = index.symbols[ident]
            score = 105 - min(depth, 10) * 7 + (70 if ident in change_ids else 0) + (5 if ref.path in loaded else 0)
            if depth == 0 and ident in route_refs:
                reason = "已批准接口步骤的方法和具体路径匹配静态路由声明；保留所有有界候选，不证明实际执行。"
            elif depth == 0 and any(target.startswith("route:") for target in local_targets(ref)):
                reason = "失败目标只匹配未核实挂载的局部路由声明；完整路径或服务执行未知。"
                score -= 18
            elif depth == 0:
                reason = "静态 DOM 绑定匹配失败断言的目标。"
            elif via_http:
                reason = "失败目标存在含 HTTP 契约候选的静态依赖路径；未验证应用实际调用。"
            else:
                reason = "失败断言所绑定的功能存在到此符号的静态调用路径。"
            # Only exact route or DOM-rooted paths receive syntax hints;
            # matching an identifier name elsewhere isn't a data-flow edge.
            bonus,hints=semantic(ref,path)
            score+=bonus
            if hints:reason+=" "+ "；".join(hints)+"（非运行证明）。"
            if ident in change_ids:
                reason += " 此符号相较父版本已发生变更。"
            add(ref, score, reason, evidence, cid, "static",edge_path=path,
                ambiguous=any(e.get("ambiguous") is True for e in path))
            queue.extend((edge["to_ref_id"], depth + 1, via_http or edge["relation"] == "http_contract_candidate", [*path,edge])
                         for edge in outgoing.get(ident, [])
                         if edge["relation"] != "http_contract_candidate" or can_follow_http)
        # A repeated, independently observed action/request can point to a
        # mutation handler when the failed assertion is on a different reader
        # entirely. Scope gates keep this change out of unrelated failures.
        applicable=[a for a in (repeat_anchors or []) if
                    (a.get("run_id"),a.get("project_id"),a.get("revision"),a.get("case_id"),
                     a.get("case_version"),a.get("assertion_id"))==
                    (run.get("run_id"),index.project_id,index.revision,cid,case.get("case_version"),obs.get("assertion_id"))
                    and set(evidence)<=set(a.get("evidence_ids",[])) and a.get("candidate_only") is True and
                    a.get("actual_write_confirmed") is False and a.get("basis")=="client_observed_repetition_static_candidate"]
        for anchor in applicable[:12]:
            ambiguous=anchor.get("ambiguous") is True
            initial=[ref_id for ref_id in anchor.get("source_ref_ids",[]) if ref_id in index.symbols and
                     index.symbols[ref_id].parse_quality=="static"]
            linked=deque((ref_id,0,[]) for ref_id in initial)
            touched=set()
            while linked and len(touched)<MAX_VISITED:
                ident,depth,path=linked.popleft()
                if ident in touched or depth>MAX_DEPTH:
                    continue
                touched.add(ident)
                ref=index.symbols[ident]
                uncertainty=ambiguous or any(e.get("ambiguous") is True for e in path)
                score=(132 if depth==0 else 126-min(depth,10)*4)+write_hint(ref)
                if uncertainty:
                    score-=13
                if ident in change_ids:
                    score+=65
                reason=("已核验同一用例的重复点击与后续失败，对应静态事件处理函数。"
                        if anchor["kind"]=="repeated_observed_click" else
                        "已核验同一用例的重复 HTTP 方法与路径及后续失败，对应静态路由处理函数。")
                if depth:
                    reason+=" 沿唯一或保留歧义的静态依赖排查；写入与实际执行仍未知。"
                if write_hint(ref):
                    reason+=" 存在通用状态修改语法，仅作排序线索。"
                if ident in change_ids:
                    reason+=" 此符号与父快照不同。"
                add(ref,score,reason,evidence,cid,"static",edge_path=path,anchor=anchor,ambiguous=uncertainty)
                linked.extend((e["to_ref_id"],depth+1,[*path,e]) for e in outgoing.get(ident,[])
                    if e["relation"]!="http_contract_candidate" or can_follow_http)
        # V4 observation anchors from the re-hashed trace. Their categories
        # keep actual request/gesture observations separate from static
        # handler, receiver and result-expression relationships.
        scoped=[a for a in (observation_anchors or []) if
                (a.get("run_id"),a.get("project_id"),a.get("revision"),a.get("case_id"),a.get("case_version"),a.get("assertion_id"))==
                (run.get("run_id"),index.project_id,index.revision,cid,case.get("case_version"),obs.get("assertion_id")) and
                a.get("candidate_only") is True and a.get("actual_write_confirmed") is False and
                a.get("basis")=="client_observed_scope_static_candidate" and set(evidence)<=set(a.get("evidence_ids",[]))]
        policies={
            "observed_assertion_request":(124,"实际核验的断言接口方法和路径与静态处理函数匹配"),
            "observed_preceding_mutation":(125,"同一用例在实测失败前有已完成的变更类请求，对应静态路由候选"),
            "observed_browser_request_literal":(123,"失败前实际浏览器响应匹配静态请求字面量"),
            "observed_browser_route":(112,"失败前浏览器响应匹配静态后端声明"),
            "observed_response_reordering":(138,"同一用例可核验的响应顺序与客户端请求字面量匹配"),
            "observed_action_binding":(131,"已完成的同一用例操作对应静态事件处理函数")
        }
        # When the stronger, completed repetition anchor already exists for
        # this failure, keep the V3 mutation-chain ranking. A later read-out
        # cannot displace the previously observed mutation chain solely
        # because its return expression names the assertion field.
        for anchor in ([] if applicable else scoped[:20]):
            kind=anchor.get("kind")
            if kind not in policies:continue
            base,reason_base=policies[kind]
            mutation=kind=="observed_preceding_mutation"
            roots=[ref_id for ref_id in anchor.get("source_ref_ids",[]) if ref_id in index.symbols and index.symbols[ref_id].parse_quality=="static"]
            if len(roots)>12:continue
            queue2=deque((ref_id,0,[]) for ref_id in roots)
            done2=set()
            while queue2 and len(done2)<MAX_VISITED:
                ident,depth,path=queue2.popleft()
                if ident in done2 or depth>MAX_DEPTH:continue
                done2.add(ident)
                ref=index.symbols[ident]
                uncertainty=anchor.get("ambiguous") is True or any(e.get("ambiguous") is True for e in path)
                score=base-min(depth,10)*4
                bonus,hints=semantic(ref,path)
                # A preceding mutation may affect a later read through state,
                # but a return-field match on that write response is not the
                # later read's data lineage. Mutation hints are local syntax.
                if mutation:
                    lexical=graph.syntax_hints.get(ident,{})
                    score+=min(26,round(write_hint(ref)*1.5))+(5 if lexical.get("mutation") else 0)
                    score+=min(10,bonus)
                    # A leaf with local work (including a possibly missing
                    # mutation) is worth inspecting before a pure relay.
                    # This is syntax/shape, not an assertion that it writes.
                    if depth and not lexical.get("pass_through") and not any(
                            e.get("result_dependency_candidate") is True for e in outgoing.get(ident,[])):
                        score+=12
                    if lexical.get("pass_through"):
                        score-=5
                elif kind=="observed_response_reordering":
                    score+=min(10,bonus)
                    if graph.syntax_hints.get(ident,{}).get("mutation"):score+=5
                else:
                    score+=bonus
                if kind=="observed_action_binding" and not anchor.get("same_step"):
                    score-=7
                if uncertainty:score-=16
                if ident in change_ids:score+=65
                why=reason_base+"。"
                if depth:why+="沿明确或保留歧义的静态调用接收者、导入和返回关系排查；不证明执行链。"
                if mutation and write_hint(ref):why+="存在通用修改状态语法，不能证明实际记账或写入。"
                elif hints:why+="；".join(hints)+"（非运行证明）。"
                if ident in change_ids:why+="符号相较父版本发生变化。"
                add(ref,score,why,evidence,cid,"static",edge_path=path,anchor=anchor,ambiguous=uncertainty)
                queue2.extend((edge["to_ref_id"],depth+1,[*path,edge]) for edge in outgoing.get(ident,[])
                    if (edge["relation"]!="http_contract_candidate" or (can_follow_http and
                        kind!="observed_response_reordering")))
            # Request helpers often return to a caller that applies a view
            # update. Reverse candidates are considered only when the caller
            # matches the approved DOM target or a separately observed action.
            if kind in {"observed_response_reordering","observed_browser_request_literal"}:
                actions={r for a in scoped if a.get("kind")=="observed_action_binding" for r in a.get("source_ref_ids",[])}
                reverse=deque((r,0,[]) for r in roots);seen_reverse=set()
                while reverse and len(seen_reverse)<80:
                    ident,depth,path=reverse.popleft()
                    if ident in seen_reverse or depth>3:continue
                    seen_reverse.add(ident)
                    if depth:
                        ref=index.symbols[ident]
                        if ref.language in {"javascript","typescript"} and (ref.ref_id in actions or targets & ref.targets):
                            score=base-5*depth+ (65 if ident in change_ids else 0)
                            add(ref,score,"实际请求静态字面量的调用者同时匹配批准操作或目标；仍不证明响应如何写入页面。",
                                evidence,cid,"static",edge_path=path,anchor=anchor,
                                ambiguous=anchor.get("ambiguous") is True or any(e.get("ambiguous") is True for e in path))
                    reverse.extend((edge["from_ref_id"],depth+1,[edge,*path]) for edge in incoming.get(ident,[])
                                   if edge["relation"]!="http_contract_candidate")
        # Only promote heuristics if a matching symbol/field or loaded changed file exists.
        terms = _tokens(" ".join([str(case.get("title", "")), *sorted(targets)]))
        for ref in index.symbols.values():
            if ref.symbol == "<module>" or ref.ref_id in visited:
                continue
            overlap = terms & _tokens(ref.symbol)
            if overlap or (ref.ref_id in change_ids and ref.path in loaded):
                score = min(58, 23 + 9 * len(overlap) + (20 if ref.ref_id in change_ids else 0) + (8 if ref.path in loaded else 0))
                add(ref, score, "名称相似或已加载文件发生变更，仅提示排查候选；未确认调用覆盖。",
                    evidence, cid, "heuristic")
    ordered=sorted(ranked,key=lambda k:(-ranked[k]["score"],index.symbols[k].path,index.symbols[k].start_line,k))
    selected=ordered[:MAX_CANDIDATES]
    # A unique completed prior mutation and its later independent reader are
    # two different observed roles. Preserve at least one mutation-chain
    # hypothesis in Top3 instead of letting many read-wrapper symbols crowd
    # it out. Never apply this to the V3 repeated-anchor family or ambiguous
    # routes; no choice based on sample names or a diagnosed answer.
    if len({str(obs.get("case_id")) for obs in failures if
            verified_observations is None or (str(obs.get("case_id")),obs.get("assertion_id")) in verified_observations})==1:
        mutation_rows=[key for key in ordered if (ranked[key].get("best_anchor") or {}).get("kind")=="observed_preceding_mutation"
                       and not ranked[key].get("ambiguous")]
        if mutation_rows and not any(key in selected[:3] for key in mutation_rows):
            key=mutation_rows[0]
            selected=[k for k in selected if k!=key]
            selected.insert(min(2,len(selected)),key)
            selected=selected[:MAX_CANDIDATES]
    rows=[]
    for key in selected:
        info=ranked[key]
        ref=index.symbols[key]
        ordered_reasons=list(dict.fromkeys([info.get("best_reason",""),*info["reasons"]]))
        row=source_ref(index,ref,reason=" ".join(r for r in ordered_reasons[:3] if r),evidence_ids=sorted(info["evidence"]),
                       case_ids=sorted(info["cases"]),basis=info["basis"])
        anchor=info.get("best_anchor")
        row["edge_ids"]=info.get("edge_ids",[])
        row["confidence"]=("ambiguous_static_candidate" if info.get("ambiguous") else
                           "verified_repetition_static_chain" if anchor and anchor.get("basis")=="client_observed_repetition_static_candidate" else
                           "observed_scope_static_chain" if anchor else
                           "static_candidate" if row["basis"]=="static" else "heuristic_candidate")
        row["unknown_reason"]=("源码与实际服务部署未核实；不能认定实际写入/函数执行。" if index.source_binding!="verified" else
                               "静态关联不能证明实际写入、执行覆盖或失败因果。")
        if anchor:
            if anchor.get("basis")=="client_observed_repetition_static_candidate":
                row["repeat_anchor_id"]=anchor["anchor_id"]
                row["repeat_anchor_kind"]=anchor["kind"]
            else:
                row["observation_anchor_id"]=anchor["anchor_id"]
                row["observation_anchor_kind"]=anchor["kind"]
            row["anchor_evidence_ids"]=anchor["evidence_ids"]
            row["anchor_event_ids"]=anchor["event_ids"]
            row["anchor_binding_ids"]=anchor["binding_ids"]
            row["anchor_trace_link_ids"]=anchor["trace_link_ids"]
        rows.append(row)
    return rows


def build_impact(index: SourceIndex, run: dict, cases: list[dict], seeds: list[Symbol],
                 known_unknowns: list[str], *, kind: str, candidates: list[dict],
                 service_prefix: str = "/", graph: DependencyGraph | None = None) -> dict:
    """Follow caller edges in reverse; each feature retains its actual edge IDs."""
    graph = graph or build_dependency_graph(index)
    _outgoing, incoming = _graph(graph)
    unknowns = list(known_unknowns) + list(index.limitations) + list(graph.unknowns)
    if index.source_binding != "verified":
        unknowns.append("尚未核实运行服务或产物对应此源码版本；所有关系均为候选。")
    case_by_target: dict[str, list[dict]] = defaultdict(list)
    approved = [c for c in cases if c.get("review_state") == "approved" and type(c.get("case_version")) is int
                and c["case_version"] > 0]
    for case in cases:
        if case not in approved:
            unknowns.append("运行固定用例版本尚未批准、已退役或无法核实；不自动推荐，需人工重新审批：" + _case_id(case))
    route_targets_by_ref: dict[str, set[str]] = defaultdict(set)
    route_templates_by_ref: dict[str, set[str]] = defaultdict(set)
    for route in graph.routes:
        if route.mounting_known:
            route_templates_by_ref[route.ref_id].add("route:" + route.method + ":" + route.path)
    for case in approved:
        targets=case_targets(case,service_prefix)
        # The test can independently read a different endpoint after a write.
        # Its pinned API input still establishes a static regression attachment.
        targets.update(t for step in _records(case.get("steps")) if step.get("action")=="api"
                       for t in [route_target(step.get("method"),step.get("path"),service_prefix)] if t)
        for target in targets:
            case_by_target[target].append(case)
            if parse_target(target):
                matches = graph.matching(target)
                if len(matches) > 12:
                    unknowns.append("批准用例的静态 HTTP 路由候选超出预算，需扩大回归。")
                    continue
                for route in matches:
                    route_targets_by_ref[route.ref_id].add(target)
                if len(matches) > 1:
                    unknowns.append("批准用例匹配多个静态路由，需扩大回归而不是只选一个。")
    ambiguous_targets=set()
    for target in case_by_target:
        if parse_target(target) and len(graph.matching(target))>1:
            ambiguous_targets.add(target)
    action_groups=defaultdict(list)
    for action in index.action_bindings:
        if action.get("event") in {"click","change","input"} and action.get("handler_ref_id") in index.symbols:
            action_groups[action["target"],action["event"]].append(action)
    action_targets_by_ref=defaultdict(set)
    for case in approved:
        for step in _records(case.get("steps")):
            target=step.get("target")
            kinds={"click":{"click"},"select":{"change","input"},"fill":{"input"}}.get(step.get("action"))
            if not kinds or not isinstance(target,dict) or set(target)!={"test_id"}:
                continue
            hits=[a for kind in kinds for a in action_groups.get((target["test_id"],kind),[])]
            if not hits:
                continue
            feature_target="action:"+step["action"]+":"+target["test_id"]
            if len(hits)!=1:
                ambiguous_targets.add(feature_target)
                unknowns.append("操作目标存在多个静态事件注册，未认定唯一相关用例。")
            if case not in case_by_target[feature_target]:
                case_by_target[feature_target].append(case)
            for hit in hits[:12]:
                action_targets_by_ref[hit["handler_ref_id"]].add(feature_target)
    paths: dict[str, tuple[list[str], list[dict]]] = {}
    queue = deque(([ref.ref_id], []) for ref in seeds)
    while queue and len(paths) < MAX_VISITED:
        refs, edges = queue.popleft()
        current = refs[-1]
        if current in paths:
            continue
        paths[current] = (refs, edges)
        ref = index.symbols[current]
        if ref.dynamic:
            unknowns.append("存在动态或无法解析的调用关系：" + ref.path + ":" + ref.symbol)
        if len(edges) >= MAX_DEPTH:
            if incoming.get(current):
                unknowns.append("反向调用深度达到上限，建议扩大回归范围。")
            continue
        for edge in incoming.get(current, []):
            caller = edge["from_ref_id"]
            if caller not in refs:
                queue.append((refs + [caller], edges + [edge]))
    if queue:
        unknowns.append("反向调用图达到节点预算，回归范围可能不完整。")

    features: dict[tuple[str, tuple], dict] = {}
    edge_map: dict[str, dict] = {}
    related: dict[str, dict] = {}
    recommended: set[str] = set()
    known_candidate = {r["ref_id"]: r for r in candidates}
    changed_ids = {ref.ref_id for ref in seeds}
    changed_refs = []
    for ref in seeds:
        candidate = known_candidate.get(ref.ref_id, {})
        reason = ("保存的版本差异中存在此符号变更；影响为静态推断，并非已确认失败。"
                  if kind == "actual_revision_diff" else "候选符号：假设修改该符号的预测影响。")
        changed_refs.append(source_ref(index, ref, reason=reason, evidence_ids=candidate.get("evidence_ids", []),
                                       case_ids=candidate.get("case_ids", []), basis="static",
                                       kind="change" if kind == "actual_revision_diff" else "candidate"))
    for node, (refs, edges) in paths.items():
        if node not in changed_ids:
            related[node] = source_ref(index, index.symbols[node], reason="存在通向变更或候选符号的静态调用链。", kind="related")
        edge_map.update({edge["edge_id"]: edge for edge in edges})
        ref = index.symbols[node]
        targets = set(ref.targets) if ref.symbol != "<module>" else set()
        if route_templates_by_ref.get(node):
            # A mounted route's literal prefix is canonical; keep concrete
            # approved paths when a parameterized handler covers them.
            targets = {t for t in targets if not t.startswith("route:")}
            targets.update(route_targets_by_ref.get(node) or route_templates_by_ref[node])
        targets.update(action_targets_by_ref.get(node,()))
        targets = sorted(targets)
        # Avoid showing duplicate id/test-ID aliases when a case uses one of them.
        bound = [target for target in targets if target in case_by_target]
        unmatched = [target for target in targets if target not in case_by_target and
                     not (index.aliases.get(target, set()) & set(bound))]
        for target in bound + unmatched:
            case_ids = sorted({_case_id(case) for case in case_by_target.get(target, []) if _case_id(case)})
            feature_key = (target, tuple(refs))
            if len(features) >= MAX_FEATURES and feature_key not in features:
                unknowns.append("功能数量达到上限，更多关系已省略。")
                break
            feature_id = stable_id("feature", index.project_id, index.revision, target, refs)
            precise=(target not in ambiguous_targets and not any(edge.get("ambiguous") is True for edge in edges))
            features[feature_key] = {"feature_id": feature_id, "target_id": target, "name": target,
                "case_ids": case_ids, "precise_association":precise,
                "unknown_reason":None if precise else "存在多候选或未唯一绑定的静态关系。",
                 "path_ref_ids": refs, "path_ids": [edge["edge_id"] for edge in edges],
                "relationship": "direct" if len(edges) <= 1 else "indirect", "basis": "static",
                "reason": ("含前端请求到后端处理函数的静态 HTTP 契约候选；实际调用和影响待复测。"
                           if any(e["relation"] == "http_contract_candidate" for e in edges) else
                           "静态绑定与调用路径；实际行为须通过回归测试验证。")}
            recommended.update(case_ids)
    if seeds and not features:
        unknowns.append("未找到可核验的目标到符号关系；不能据此认定功能不受影响。")
    if not seeds and kind == "predicted_candidate":
        unknowns.append("没有与证据关联的候选符号，暂不能预测影响。")
    if not index.symbols:
        unknowns.append("没有可安全索引的源码符号。")
    # Unknown coverage means test more, not claim that unrelated features are broken.
    expanded = bool(unknowns)
    directly_matched={cid for f in features.values() if f["precise_association"] for cid in f["case_ids"]}
    ambiguously_matched=set(recommended)-directly_matched
    if expanded:
        recommended.update(_case_id(case) for case in approved if _case_id(case))
    unique_unknowns = list(dict.fromkeys(unknowns))
    return {"run_id": run.get("run_id") or run.get("id"), "project_id": index.project_id,
            "revision": index.revision, "source_binding": index.source_binding, "kind": kind,
            "changed_refs": changed_refs, "related_refs": list(related.values()), "edges": list(edge_map.values()),
            "affected_features": list(features.values()), "recommended_case_ids": sorted(recommended),
            "recommended_case_versions": {_case_id(case): case["case_version"] for case in approved
                                          if _case_id(case) in recommended},
            "exact_regression_case_versions": {_case_id(case):case["case_version"] for case in approved
                                               if _case_id(case) in directly_matched},
            "expanded_or_ambiguous_case_versions": {_case_id(case):case["case_version"] for case in approved
                                                      if _case_id(case) in recommended-directly_matched},
            "regression_recommendations": [
                {"case_id": _case_id(case), "case_version": case["case_version"],
                 "basis": "static_dependency_candidate" if _case_id(case) in directly_matched else
                          "ambiguous_dependency_candidate" if _case_id(case) in ambiguously_matched else "expanded_due_to_unknowns",
                 "precise_association":_case_id(case) in directly_matched,
                 "feature_ids": sorted(f["feature_id"] for f in features.values() if _case_id(case) in f["case_ids"]),
                 "auto_execute": False}
                for case in sorted(approved, key=_case_id) if _case_id(case) in recommended
            ],
            "unknowns": unique_unknowns, "expand_regression": expanded,
            "limitations": ["静态声明、调用关系与实测证据不同。影响路径仅建议复测，不等于已失败。",
                            "动态派发、运行时生成的代码和缺失 source map 可能隐藏关联。"]}
