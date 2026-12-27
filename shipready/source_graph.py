"""Bounded graph of pinned static declarations and dependency candidates."""
from __future__ import annotations

from collections import OrderedDict, defaultdict
from dataclasses import dataclass
from threading import Lock

from .source_index import SourceIndex, digest, source_ref, stable_id
from .source_routes import StaticRoute, _METHODS, _matches, _path, route_catalogue
from .source_receivers import build_receiver_edges

_MAX_HTTP_EDGES = 1000
_MAX_ROUTE_CANDIDATES = 12
_MAX_GRAPH_NODES = 280
_MAX_GRAPH_EDGES = 700
_MAX_GRAPH_ROUTES = 140
_LOCK = Lock()
_CACHE: OrderedDict[int, tuple[SourceIndex, "DependencyGraph"]] = OrderedDict()


def route_target(method, path, service_prefix="/") -> str | None:
    """Canonicalize only exact paths, with explicit service prefix if needed."""
    if not isinstance(method, str) or method.upper() not in _METHODS or not isinstance(path, str) or not path:
        return None
    if not path.startswith("/"):
        prefix = _path(service_prefix)
        if prefix is None:
            return None
        path = prefix.rstrip("/") + "/" + path
    normalized = _path(path)
    return None if normalized is None else "route:" + method.upper() + ":" + normalized


def parse_target(value: str) -> tuple[str, str] | None:
    if not isinstance(value, str) or not value.startswith("route:"):
        return None
    method, sep, path = value[6:].partition(":")
    normalized = _path(path)
    return (method, normalized) if sep and method in _METHODS and normalized is not None else None


@dataclass(frozen=True)
class DependencyGraph:
    routes: tuple[StaticRoute, ...]
    routes_by_verb: dict[str, tuple[StaticRoute, ...]]
    call_edges: tuple[dict, ...]
    http_edges: tuple[dict, ...]
    module_edges: tuple[dict, ...]
    unknowns: tuple[str, ...]

    def matching(self, target: str, *, mounted_only=True) -> tuple[StaticRoute, ...]:
        key = parse_target(target)
        if key is None:
            return ()
        method, path = key
        return tuple(r for r in self.routes_by_verb.get(method, ()) if
                     (r.mounting_known or not mounted_only) and _matches(r.pattern, path))


def _has_line(index: SourceIndex, ref_id: str, line: int | None) -> bool:
    s = index.symbols.get(ref_id)
    return (s is not None and s.parse_quality == "static" and s.path in index.source_file_hashes and
            (line is None or type(line) is int and s.start_line <= line <= s.end_line))


def build_dependency_graph(index: SourceIndex) -> DependencyGraph:
    """In-process cache of already authenticated snapshot metadata only."""
    key = id(index)
    with _LOCK:
        cached = _CACHE.get(key)
        if cached is not None and cached[0] is index:
            _CACHE.move_to_end(key)
            return cached[1]
    all_routes, route_unknowns = route_catalogue(index)
    unknowns = list(route_unknowns)
    routes = tuple(r for r in all_routes if _has_line(index, r.ref_id, r.line) and
                   _has_line(index, r.declaration_ref_id, r.declaration_line))
    if len(routes) != len(all_routes):
        unknowns.append("部分路由声明或处理函数未绑定已校验的源码范围。")
    if any(not r.mounting_known for r in routes):
        unknowns.append("部分字面 HTTP 声明尚无可核实的静态挂载链。")
    if any(s.request_dynamic for s in index.symbols.values()):
        unknowns.append("存在动态前端 HTTP 路径或方法，未猜测关联路由。")
    groups = defaultdict(list)
    for r in routes:
        groups[r.method].append(r)
    indexed = {verb: tuple(rows) for verb, rows in groups.items()}
    links, seen = [], set()
    stop = False
    for sym in index.symbols.values():
        if sym.parse_quality != "static":
            continue
        for request in sym.request_literals:
            method, path, line = request.get("method"), _path(request.get("path")), request.get("line")
            if path is None or not _has_line(index, sym.ref_id, line):
                continue
            matches = [r for r in indexed.get(method, ()) if r.mounting_known and _matches(r.pattern, path)]
            if len(matches) > _MAX_ROUTE_CANDIDATES:
                unknowns.append("前端请求对应的静态路由过多；未选择部分作为确定依赖。")
                continue
            for route in matches:
                ident = (sym.ref_id, route.ref_id, line, route.declaration_ref_id, route.declaration_line, "http_contract")
                if ident in seen:
                    continue
                seen.add(ident)
                target = index.symbols[route.ref_id]
                links.append({
                    "edge_id": stable_id("edge", index.project_id, index.revision, *ident),
                    "from_ref_id": sym.ref_id, "to_ref_id": target.ref_id, "from_symbol": sym.symbol,
                    "to_symbol": target.symbol, "path": sym.path, "line": line,
                    "relation": "http_contract_candidate", "basis": "static",
                    "method": method, "route_pattern": route.path,
                    "declaration_ref_id": route.declaration_ref_id,
                    "declaration_line": route.declaration_line,
                    "ambiguous": len(matches) > 1, "candidate_only": True,
                })
                if len(links) >= _MAX_HTTP_EDGES:
                    unknowns.append("HTTP 静态依赖边达到预算。")
                    stop = True
                    break
            if stop:
                break
        if stop:
            break
    if any(e["ambiguous"] for e in links):
        unknowns.append("存在同一请求的多个静态路由候选；需要人工确认实际服务映射。")
    receivers, receiver_unknowns, shadowed = build_receiver_edges(index)
    unknowns.extend(receiver_unknowns)
    # Existing call edges only contain a line, not a column. If a line has
    # any locally shadowed root, avoid falsely attaching its original global
    # call match. Retain separately parsed explicit receiver candidates.
    blocked_sites={(ref,line) for ref,line,_name in shadowed}
    def shadowed_global(edge):
        if (edge["from_ref_id"],edge["line"]) not in blocked_sites:
            return False
        callee=index.symbols.get(edge["to_ref_id"])
        caller=index.symbols.get(edge["from_ref_id"])
        return edge["relation"]=="import_call" or bool(callee and caller and
                 edge["relation"]=="direct_call" and callee.parent=="<module>" and callee.symbol==callee.local_name)
    calls=[edge for edge in index.edges if not shadowed_global(edge)]
    if any(shadowed_global(edge) for edge in index.edges):
        unknowns.append("局部变量可能遮蔽全局导入，原静态候选已省略。")
    graph = DependencyGraph(
        routes, indexed,
        tuple(edge for edge in [*calls,*receivers] if _has_line(index, edge["from_ref_id"], edge["line"]) and
              _has_line(index, edge["to_ref_id"], None)),
        tuple(links),
        tuple(edge for edge in index.module_edges if _has_line(index, edge["from_ref_id"], edge["line"]) and
              _has_line(index, edge["to_ref_id"], None)),
        tuple(dict.fromkeys(unknowns)),
    )
    with _LOCK:
        _CACHE[key] = (index, graph)
        _CACHE.move_to_end(key)
        while len(_CACHE) > 4:
            _CACHE.popitem(last=False)
    return graph


def graph_payload(index: SourceIndex, graph: DependencyGraph) -> dict:
    """Report static symbols/edges without returning source text or executing code."""
    route_refs = {ref for r in graph.routes for ref in (r.ref_id, r.declaration_ref_id)}
    route_refs.update(a["handler_ref_id"] for a in index.action_bindings)
    static = [s for s in index.symbols.values() if _has_line(index, s.ref_id, None)]
    static.sort(key=lambda s: (s.ref_id not in route_refs, s.path, s.start_line, s.symbol, s.ref_id))
    nodes = []
    for symbol in static[:_MAX_GRAPH_NODES]:
        if digest(index.snippet(symbol)) != symbol.snippet_hash:
            continue
        nodes.append({**source_ref(index, symbol, reason="已校验快照中的静态符号，不代表实际执行。",
                                  kind="graph_node"),
                      "language": symbol.language, "source_file_sha256": index.source_file_hashes[symbol.path]})
    accepted = {node["ref_id"] for node in nodes}
    all_edges = [*graph.http_edges, *graph.call_edges, *graph.module_edges]
    edges = [e for e in all_edges if e["from_ref_id"] in accepted and e["to_ref_id"] in accepted and
             e.get("declaration_ref_id", e["from_ref_id"]) in accepted]
    routes = []
    for route in graph.routes:
        if route.ref_id not in accepted or route.declaration_ref_id not in accepted:
            continue
        site = index.symbols[route.declaration_ref_id]
        routes.append({
            "route_id": stable_id("route", index.project_id, index.revision, route.method, route.path,
                                  route.ref_id, route.declaration_ref_id, route.declaration_line),
            "framework": route.framework, "method": route.method, "path_template": route.path,
            "handler_ref_id": route.ref_id, "handler_line": route.line,
            "declaration_ref_id": route.declaration_ref_id, "declaration_path": site.path,
            "declaration_line": route.declaration_line, "declaration_snippet_hash": site.snippet_hash,
            "mount_static": route.mounting_known, "basis": "static", "candidate_only": True,
        })
    selected_actions=[dict(row) for row in index.action_bindings if row["handler_ref_id"] in accepted][:120]
    partial = (len(selected_actions)!=len(index.action_bindings) or len(nodes) != len(static) or len(edges) != len(all_edges) or len(routes) != len(graph.routes) or
               len(edges) > _MAX_GRAPH_EDGES or len(routes) > _MAX_GRAPH_ROUTES)
    unknowns = list(index.limitations) + list(graph.unknowns)
    if partial:
        unknowns.append("图输出已裁剪，省略的节点和依赖不能视为不存在。")
    if not nodes:
        unknowns.append("无可核验静态源码符号。")
    return {
        "schema_version": 1, "project_id": index.project_id, "revision": index.revision,
        "source_binding": index.source_binding, "basis": "immutable_source_snapshot",
        "candidate_only": True, "runtime_execution_confirmed": False, "coverage_confirmed": False,
        "status": "UNKNOWN" if not nodes else "PARTIAL" if unknowns else "INDEXED",
        "nodes": nodes, "edges": [dict(e) for e in edges[:_MAX_GRAPH_EDGES]],
        "action_bindings":selected_actions,"action_binding_count":len(index.action_bindings),
        "routes": routes[:_MAX_GRAPH_ROUTES], "unknowns": list(dict.fromkeys(unknowns))[:50],
        "indexed_symbol_count": len(static), "edge_count": len(all_edges), "route_count": len(graph.routes),
        "limitations": ["源码散列只核实导入内容。即使方法和路径吻合，也不证明部署反向代理、路由注册顺序或执行覆盖。",
                        "未执行导入脚本。非字面路径、动态依赖、编译映射和字段运行时值可能未知。"],
    }
