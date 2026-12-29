"""Conservative route catalogue over already verified source-index bytes.

All records locate static declarations; none assert a server's registered
routes, request dispatch, deployment root, or handler execution.
"""
from __future__ import annotations

import ast
import re
from collections import OrderedDict, defaultdict
from dataclasses import dataclass
from threading import Lock
from urllib.parse import unquote

from .source_index import SourceIndex, _module_candidates

_METHODS = frozenset({"GET","HEAD","POST","PUT","PATCH","DELETE","OPTIONS"})
_PARAM = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)(?::(str|int|float|uuid|path))?\}\Z")
_FLASK_PARAM = re.compile(r"<(?:(string|int|float|uuid|path):)?([A-Za-z_][A-Za-z0-9_]*)>\Z")
_UUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\Z")
_MAX_ROUTES = 1000


def _path(value, *, declaration=False):
    """Normalize one unambiguous path; never turn redacted/redirect data into a path."""
    if not isinstance(value,str) or not value.startswith("/") or value.startswith("//") or len(value)>520:
        return None
    if any(c in value for c in "\\?#\x00") or "//" in value:
        return None
    # Ambiguous URL normalization, encoded separators, double encoding, or
    # malformed UTF-8 can be interpreted differently by servers/proxies.
    if re.search(r"%(?![a-fA-F0-9]{2})|%2[fF]|%5[cC]|%25|%3[fF]|%23|%00|%2[eE]|%7[bBdD]|%3[cCeE]",value):
        return None
    try:
        decoded=unquote(value,errors="strict")
    except (UnicodeError,ValueError):
        return None
    if decoded.startswith("//") or "//" in decoded or any(c in decoded for c in "\\?#\x00%") or \
            any(ord(c)<32 or ord(c)==127 or c.isspace() for c in decoded):
        return None
    if any(s in {".",".."} for s in decoded.split("/")):
        return None
    if not declaration and any(c in decoded for c in "{}<>"):return None
    return decoded


def _pattern(value):
    p=_path(value,declaration=True)
    if p is None:return None
    bits=p[1:].split("/")
    result=[]
    for i,seg in enumerate(bits):
        param=_PARAM.fullmatch(seg)
        flask=_FLASK_PARAM.fullmatch(seg)
        if param:
            name,typ=param.groups();typ=typ or "str"
        elif flask:
            typ,name=flask.groups();typ={"string":"str"}.get(typ,typ) or "str"
        else:
            if any(c in seg for c in "{}<>"):return None
            result.append(("literal",seg));continue
        if typ=="path" and i!=len(bits)-1:return None
        if any(t!="literal" and n==name for t,n in result):return None
        result.append((typ,name))
    return tuple(result)


def _matches(pattern,path):
    parts=path[1:].split("/")
    for i,(typ,lit) in enumerate(pattern):
        if typ=="path":return i<len(parts) and all(parts[i:])
        if i>=len(parts):return False
        val=parts[i]
        if typ=="literal" and val!=lit:return False
        if typ=="str" and not val:return False
        if typ=="int" and not re.fullmatch(r"[0-9]+",val):return False
        if typ=="float" and not re.fullmatch(r"[0-9]+(?:\.[0-9]+)?",val):return False
        if typ=="uuid" and not _UUID.fullmatch(val):return False
    return len(parts)==len(pattern)


def _lit(node):
    return node.value if isinstance(node,ast.Constant) and isinstance(node.value,str) else None


def _kw(node,key):
    rows=[kw.value for kw in node.keywords if kw.arg==key]
    return rows[0] if len(rows)==1 else None


def _dotted(node):
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        if len(parts) >= 16:
            return None
        node = node.value
    if not isinstance(node, ast.Name):
        return None
    return ".".join([node.id, *reversed(parts)])


def _join(prefix,path):
    if not prefix:return path
    if path=="/":return prefix+"/"
    return prefix+path


def _prefix(node):
    if node is None:return ""
    p=_lit(node)
    if p=="":return ""
    valid=_path(p)
    return valid if valid and valid!="/" and not valid.endswith("/") else None


@dataclass(frozen=True)
class _Container:
    kind: str
    prefix: str | None


@dataclass(frozen=True)
class StaticRoute:
    ref_id: str
    method: str
    path: str
    line: int
    pattern: tuple
    mounting_known: bool
    framework: str
    declaration_ref_id: str
    declaration_path: str
    declaration_line: int


_ROOTS = {"FastAPI", "Flask", "Express"}
_PY_CONSTRUCTORS = {"FastAPI", "APIRouter", "Flask", "Blueprint"}
_PY_FRAMEWORKS = {"fastapi", "fastapi.routing", "flask", "flask.blueprints"}
_PY_MOUNTS = {"include_router", "register_blueprint", "mount"}


def _module_name(path: str) -> str:
    raw = path[:-3].replace("/", ".")
    return "" if raw == "__init__" else raw.removesuffix(".__init__")


def _module_lookup(path, spec, level, modules):
    if level:
        here = _module_name(path)
        package = here if path.endswith("/__init__.py") or path == "__init__.py" else here.rpartition(".")[0]
        parts = package.split(".") if package else []
        if level - 1 > len(parts):
            return None
        parts = parts[:len(parts)-(level-1)]
        if spec:
            parts.append(spec)
        module = ".".join(x for x in parts if x)
    else:
        module = spec or ""
    candidates = set(modules.get(module, ()))
    if not level and module and not candidates:
        candidates = {p for n, ps in modules.items() if n.endswith("." + module) for p in ps}
    return next(iter(candidates)) if len(candidates) == 1 else None


def _bound_object(st):
    if isinstance(st, ast.Assign) and len(st.targets) == 1 and isinstance(st.targets[0], ast.Name):
        return st.targets[0].id, st.value
    if isinstance(st, ast.AnnAssign) and isinstance(st.target, ast.Name):
        return st.target.id, st.value
    return None, None


def _bind_counts(tree):
    """Count explicit bindings without walking nested scopes."""
    counts = defaultdict(int)
    for st in tree.body:
        if isinstance(st, ast.ImportFrom):
            for a in st.names:
                counts[a.asname or a.name] += 1
        elif isinstance(st, ast.Import):
            for a in st.names:
                counts[a.asname or a.name.split(".")[0]] += 1
        elif isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            counts[st.name] += 1
        else:
            names = []
            if isinstance(st, ast.Assign):
                names = st.targets
            elif isinstance(st, (ast.AnnAssign, ast.AugAssign)):
                names = [st.target]
            elif isinstance(st, ast.Delete):
                names = st.targets
            for target in names:
                for n in ast.walk(target):
                    if isinstance(n, ast.Name) and isinstance(n.ctx, (ast.Store, ast.Del)):
                        counts[n.id] += 1
    return counts


def _mount_paths(containers, mounts, unknown_mounts, key, issues, trail=(), budget=None):
    if budget is None:
        budget = [120]
    budget[0] -= 1
    if budget[0] < 0:
        if "路由挂载解析达到搜索预算。" not in issues:
            issues.append("路由挂载解析达到搜索预算。")
        return []
    if key in trail or len(trail) >= 8:
        issues.append("存在循环或过深的路由挂载；未猜测部署路径。")
        return []
    obj = containers.get(key)
    if obj is None or obj.prefix is None:
        return []
    results = []
    for owner, extra in dict.fromkeys(mounts.get(key, ())):
        if budget[0] <= 0:
            if "路由挂载解析达到搜索预算。" not in issues:
                issues.append("路由挂载解析达到搜索预算。")
            return []
        for parent, known in _mount_paths(containers, mounts, unknown_mounts, owner, issues, trail + (key,), budget):
            results.append((parent + extra + obj.prefix, known))
            if len(results) > 16:
                issues.append("同一路由容器的挂载候选达到预算；不猜测路径。")
                return []
    if results:
        return list(dict.fromkeys(results))
    if key in unknown_mounts or mounts.get(key):
        return []
    # An unmounted router is only a declaration, never a proven run route.
    return [(obj.prefix, obj.kind in _ROOTS)]


def _arg(call, index, *keywords):
    choices = [k.value for k in call.keywords if k.arg in keywords]
    if len(call.args) > index:
        return call.args[index] if not choices else None
    return choices[0] if len(choices) == 1 else None


def _checked_kwargs(call):
    keys = [k.arg for k in call.keywords]
    return None not in keys and len(keys) == len(set(keys)) and not any(isinstance(a, ast.Starred) for a in call.args)


def _route_methods(node, default=True):
    if node is None or isinstance(node, ast.Constant) and node.value is None:
        return ["GET"] if default else []
    if isinstance(node, (ast.List, ast.Tuple)) and 1 <= len(node.elts) <= len(_METHODS):
        values = [_lit(e) for e in node.elts]
        if 1 <= len(values) <= len(_METHODS) and all(v is not None and v.upper() in _METHODS for v in values):
            return list(dict.fromkeys(v.upper() for v in values))
    return []


def _python_routes(index: SourceIndex):
    """Resolve literal FastAPI and Flask declarations and direct router mounts."""
    modules, trees, issues = defaultdict(list), {}, []
    for path, text in index.texts.items():
        if not path.endswith(".py"):
            continue
        try:
            trees[path] = ast.parse(text, filename=path)
        except (SyntaxError, ValueError, RecursionError):
            issues.append("存在无法解析的 Python 路由源码。")
            continue
        modules[_module_name(path)].append(path)
    containers, imports, top_symbols = {}, {}, {}
    module_refs = {s.path: s for s in index.symbols.values() if
                   s.language == "python" and s.parse_quality == "static" and s.symbol == "<module>"}
    fn_refs = defaultdict(list)
    for s in index.symbols.values():
        if s.language == "python" and s.parse_quality == "static" and s.symbol == s.local_name and s.parent == "<module>":
            fn_refs[(s.path, s.local_name)].append(s)

    for path, tree in trees.items():
        counts = _bind_counts(tree)
        imp, fw = {}, {}
        for st in tree.body:
            if isinstance(st, ast.ImportFrom):
                name = st.module or ""
                source = _module_lookup(path, name, st.level, modules)
                for a in st.names:
                    alias = a.asname or a.name
                    if counts[alias] != 1:
                        continue
                    if st.level == 0 and name in _PY_FRAMEWORKS and a.name in _PY_CONSTRUCTORS:
                        fw[alias] = a.name
                        continue
                    sub_spec = (name + "." if name else "") + a.name
                    sub_module = _module_lookup(path, sub_spec, st.level, modules)
                    # from . import routes (including namespace packages), or
                    # from .routes import router. Re-exports can be followed
                    # by the downstream bounded resolver, not by importing.
                    if sub_module and sub_module != source:
                        imp[alias] = (sub_module, None)
                    elif source and a.name != "*":
                        imp[alias] = (source, a.name)
            elif isinstance(st, ast.Import):
                for a in st.names:
                    base = a.asname or a.name.split(".")[0]
                    if counts[base] != 1:
                        continue
                    alias = a.asname or a.name
                    if a.name in _PY_FRAMEWORKS:
                        fw[alias] = "module"
                    else:
                        target = _module_lookup(path, a.name, 0, modules)
                        if target:
                            imp[alias] = (target, None)
        imports[path] = imp
        for st in tree.body:
            if isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef)) and counts[st.name] == 1:
                rows = [s for s in fn_refs[(path, st.name)] if s.start_line <= st.lineno <= s.end_line == st.end_lineno]
                if len(rows) == 1:
                    top_symbols[(path, st.name)] = rows[0]
            name, call = _bound_object(st)
            if name is None or counts[name] != 1 or not isinstance(call, ast.Call):
                continue
            func = _dotted(call.func)
            cls = fw.get(func)
            if func and "." in func and fw.get(func.rpartition(".")[0]) == "module":
                cls = func.rpartition(".")[2]
            if cls not in _PY_CONSTRUCTORS:
                continue
            if cls == "APIRouter":
                prefix = _prefix(_kw(call, "prefix"))
            elif cls == "Blueprint":
                prefix = _prefix(_kw(call, "url_prefix"))
            elif cls == "FastAPI":
                # root_path reflects deployment/proxy configuration, not a
                # registry prefix; a nonempty or dynamic one is not guessed.
                root = _kw(call, "root_path")
                prefix = "" if root is None or _lit(root) == "" else None
            else:
                prefix = ""
            if not _checked_kwargs(call):
                prefix = None
            containers[(path, name)] = _Container(cls, prefix)

    def resolve(path, name, table, trail=()):
        key = (path, name)
        if not name or key in trail or len(trail) >= 8:
            return None
        if key in table:
            return key
        imp = imports[path]
        if name in imp:
            source, attr = imp[name]
            return resolve(source, attr, table, trail + (key,))
        # The longest explicit import prefix handles both aliases and an
        # unaliased dotted import (import package.routes; package.routes.api).
        aliases = [alias for alias in imp if name.startswith(alias + ".")]
        if aliases:
            alias = max(aliases, key=len)
            source, attr = imp[alias]
            suffix = name[len(alias)+1:]
            return resolve(source, suffix if attr is None else attr + "." + suffix, table, trail + (key,))
        return None

    def receiver(path, node):
        return resolve(path, _dotted(node), containers)

    mounts, unknown_mounts = defaultdict(list), set()
    for path, tree in trees.items():
        top_calls = {id(st.value) for st in tree.body if isinstance(st, ast.Expr) and isinstance(st.value, ast.Call)}
        for call in (n for n in ast.walk(tree) if isinstance(n, ast.Call) and
                     isinstance(n.func, ast.Attribute) and n.func.attr in _PY_MOUNTS):
            attr = call.func.attr
            owner = receiver(path, call.func.value)
            if attr == "include_router":
                child = receiver(path, _arg(call, 0, "router"))
                extra = _prefix(_kw(call, "prefix"))
                kinds = ({"FastAPI", "APIRouter"}, {"APIRouter"})
            elif attr == "register_blueprint":
                child = receiver(path, _arg(call, 0, "blueprint"))
                extra = _prefix(_kw(call, "url_prefix"))
                kinds = ({"Flask", "Blueprint"}, {"Blueprint"})
            else:
                child = receiver(path, _arg(call, 1, "app"))
                choice = _arg(call, 0, "path")
                extra = _prefix(choice) if choice is not None else None
                kinds = ({"FastAPI", "APIRouter"}, {"FastAPI"})
            if owner is None and child is None and attr == "mount":
                continue  # Not every arbitrary object.mount is an HTTP router.
            valid = id(call) in top_calls and _checked_kwargs(call) and owner and child and extra is not None and (
                containers[owner].kind in kinds[0] and containers[child].kind in kinds[1])
            if not valid:
                if child:
                    unknown_mounts.add(child)
                issues.append("存在动态、非顶层或无法核实的 Python 路由挂载；未猜测完整路径。")
                continue
            if attr == "register_blueprint" and _kw(call, "url_prefix") is not None:
                # Explicit Flask override is not additive. Do not pretend to
                # know a nested blueprint's composition in the presence of
                # an override; report UNKNOWN instead of fabricating paths.
                unknown_mounts.add(child)
                issues.append("Blueprint 显式覆盖前缀未作静态路径推断。")
                continue
            mounts[child].append((owner, extra))

    routes = []
    prefix_cache = {}
    def add(container, raw, methods, symbol, site, line):
        if raw is None or not methods or site is None or symbol is None:
            issues.append("存在动态、缺失或不明确的 Python 路由路径、方法或处理函数。")
            return
        if container not in prefix_cache:
            prefix_cache[container] = _mount_paths(containers, mounts, unknown_mounts, container, issues)
        prefixes = prefix_cache[container]
        if not prefixes:
            issues.append("路由挂载前缀未能核实，未作精确路径关联。")
        for prefix, known in prefixes:
            full = _join(prefix, raw)
            pattern = _pattern(full)
            if pattern is None:
                issues.append("存在不支持或不明确的路由参数表达式。")
                continue
            for method in methods:
                routes.append(StaticRoute(symbol.ref_id, method, full, line if site.ref_id == symbol.ref_id else symbol.start_line,
                    pattern, known, "flask" if containers[container].kind in {"Flask", "Blueprint"} else "fastapi",
                    site.ref_id, site.path, line))
                if len(routes) >= _MAX_ROUTES:
                    return

    for path, tree in trees.items():
        for st in tree.body:
            if isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef)):
                symbol = top_symbols.get((path, st.name))
                for dec in st.decorator_list:
                    if not isinstance(dec, ast.Call) or not isinstance(dec.func, ast.Attribute):
                        continue
                    verb = dec.func.attr
                    if verb.upper() not in _METHODS and verb not in {"route", "api_route"}:
                        continue
                    container = receiver(path, dec.func.value)
                    if container is None or not _checked_kwargs(dec):
                        issues.append("存在无法确认框架接收者的 HTTP 装饰器；未作为精确路由。")
                        continue
                    raw = _lit(_arg(dec, 0, "path", "rule"))
                    methods = [verb.upper()] if verb.upper() in _METHODS else _route_methods(_kw(dec, "methods"))
                    add(container, raw, methods, symbol, symbol, dec.lineno)
                    if len(routes) >= _MAX_ROUTES:
                        issues.append("静态路由索引已达预算。")
                        return routes[:_MAX_ROUTES], list(dict.fromkeys(issues))
            if not isinstance(st, ast.Expr) or not isinstance(st.value, ast.Call) or not isinstance(st.value.func, ast.Attribute):
                continue
            call = st.value
            attr = call.func.attr
            if attr not in {"add_api_route", "add_route", "add_url_rule"}:
                continue
            container = receiver(path, call.func.value)
            if container is None or not _checked_kwargs(call):
                issues.append("存在无法核实的 Python 注册式路由；未猜测处理函数。")
                continue
            raw = _lit(_arg(call, 0, "path", "rule"))
            handler = _arg(call, 2, "view_func") if attr == "add_url_rule" else _arg(call, 1, "endpoint", "route")
            key = resolve(path, _dotted(handler), top_symbols)
            # Flask add_url_rule allows method inference from attributes of
            # view_func; require explicit methods rather than assume GET.
            methods = _route_methods(_kw(call, "methods"), default=attr != "add_url_rule")
            add(container, raw, methods, top_symbols.get(key), module_refs.get(path), call.lineno)
            if len(routes) >= _MAX_ROUTES:
                issues.append("静态路由索引已达预算。")
                return routes[:_MAX_ROUTES], list(dict.fromkeys(issues))
    return routes, list(dict.fromkeys(issues))


_EXPRESS_PARAM = re.compile(r":[A-Za-z_][A-Za-z0-9_]*\Z")
_ROUTE_CACHE: OrderedDict[int, tuple[SourceIndex, tuple[StaticRoute, ...], tuple[str, ...]]] = OrderedDict()
_ROUTE_LOCK = Lock()


def _express_pattern(path: str):
    normalized = _path(path, declaration=True)
    if normalized is None:
        return None
    result = []
    seen = set()
    for part in normalized[1:].split("/"):
        if _EXPRESS_PARAM.fullmatch(part):
            name = part[1:]
            if name in seen:
                return None
            seen.add(name)
            result.append(("str", name))
        elif any(c in part for c in ":*+(){}<>[]"):
            return None
        else:
            result.append(("literal", part))
    return tuple(result)


def _express_routes(index: SourceIndex):
    """Connect explicit imports/exports and bounded Express route syntax."""
    metadata = index.express_metadata
    if not metadata:
        return [], []
    issues = []
    containers = {(path, row["name"]): _Container(row["kind"], "") for path, record in metadata.items()
                  for row in record["containers"]}
    by_path = defaultdict(list)
    named_handlers = defaultdict(list)
    for symbol in index.symbols.values():
        if symbol.parse_quality != "static" or symbol.language not in {"javascript", "typescript"}:
            continue
        by_path[symbol.path].append(symbol)
        if symbol.parent == "<module>" and symbol.symbol == symbol.local_name and symbol.symbol != "<module>":
            named_handlers[(symbol.path, symbol.symbol)].append(symbol)

    handlers = {key: rows[0] for key, rows in named_handlers.items() if len(rows) == 1}

    def resolve(path, name, table, trail=()):
        key = (path, name)
        if not name or key in trail or len(trail) >= 8:
            return None
        if key in table:
            return key
        first, dot, member = name.partition(".")
        bindings = [row for row in metadata.get(path, {}).get("imports", ()) if row["local"] == first]
        if len(bindings) != 1:
            return None
        row = bindings[0]
        paths = _module_candidates(path, row["spec"], False, set(metadata))
        if len(paths) != 1:
            return None
        target = paths[0]
        exported = row["imported"]
        if dot:
            if exported not in {"*", "cjs"} or "." in member:
                return None
            exported = member
        names = {record["local"] for record in metadata[target]["exports"] if record["exported"] == exported}
        if len(names) != 1:
            return None
        return resolve(target, next(iter(names)), table, trail + (key,))

    mounts = defaultdict(list)
    unknown_mounts = set()
    for path, record in metadata.items():
        if record["unknown"] and record["containers"]:
            issues.append("存在不支持的 Express 路由声明、挂载或中间件组合，未猜测路径。")
        for row in record["mounts"]:
            owner = (path, row["owner"])
            child = resolve(path, row["child"], containers)
            raw = row["prefix"]
            prefix = "" if raw in {"", "/"} else _path(raw)
            if child is None or prefix is None or (prefix and prefix.endswith("/")):
                if child is not None:
                    unknown_mounts.add(child)
                issues.append("存在无法解析的 Express 路由挂载；未猜测路径。")
                continue
            mounts[child].append((owner, prefix))

    routes = []
    prefix_cache = {}
    for path, record in metadata.items():
        for row in record["routes"]:
            owner = (path, row["owner"])
            if "handler" in row:
                symbol = handlers.get(resolve(path, row["handler"], handlers))
            else:
                matches = [s for s in by_path[path] if s.parent == "<module>" and
                           s.start_line == row["handler_start"] and s.end_line == row["handler_end"]]
                symbol = matches[0] if len(matches) == 1 else None
            site = [s for s in by_path[path] if s.symbol == "<module>" and s.start_line <= row["line"] <= s.end_line]
            if symbol is None or len(site) != 1:
                issues.append("Express 路由处理函数或声明位置未能唯一绑定快照。")
                continue
            raw = row["path"]
            if not raw.startswith("/"):
                issues.append("存在不支持的 Express 路径表达式。")
                continue
            if owner not in prefix_cache:
                prefix_cache[owner] = _mount_paths(containers, mounts, unknown_mounts, owner, issues)
            if not prefix_cache[owner]:
                issues.append("Express 路由挂载前缀未知。")
            for prefix, known in prefix_cache[owner]:
                full = _join(prefix, raw)
                pattern = _express_pattern(full)
                if pattern is None:
                    issues.append("Express 仅支持字面路径和完整的 :name 参数段；正则/通配/可选路由未知。")
                    continue
                routes.append(StaticRoute(symbol.ref_id, row["method"], full, symbol.start_line, pattern, known,
                    "express", site[0].ref_id, site[0].path, row["line"]))
                if len(routes) >= _MAX_ROUTES:
                    issues.append("静态 Express 路由索引已达预算。")
                    return routes, list(dict.fromkeys(issues))
    return routes, list(dict.fromkeys(issues))


def route_catalogue(index: SourceIndex):
    key = id(index)
    with _ROUTE_LOCK:
        previous = _ROUTE_CACHE.get(key)
        if previous is not None and previous[0] is index:
            _ROUTE_CACHE.move_to_end(key)
            return previous[1], previous[2]
    python, issues = _python_routes(index)
    express, extra = _express_routes(index)
    rows = sorted(set(python + express),
                  key=lambda r: (r.method, r.path, r.declaration_path, r.declaration_line, r.ref_id, r.line))
    if len(rows) > _MAX_ROUTES:
        extra.append("静态路由目录达到全局预算。")
    result = tuple(rows[:_MAX_ROUTES]), tuple(dict.fromkeys(issues + extra))
    with _ROUTE_LOCK:
        _ROUTE_CACHE[key] = (index, *result)
        _ROUTE_CACHE.move_to_end(key)
        while len(_ROUTE_CACHE) > 4:
            _ROUTE_CACHE.popitem(last=False)
    return result
