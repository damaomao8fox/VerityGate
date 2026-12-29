"""Bounded AST-only FastAPI/Pydantic discovery for imported snapshots."""
from __future__ import annotations

import ast
import posixpath
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any

from ._profile_common import (
    MAX_FIELDS, METHODS, Signals, Source, identifier, join_route, port_number,
    route_path, safe_method,
)

_NODE_BUDGET = 150_000
_MOUNT_LIMIT = 8
_FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)
_PARAM_KINDS = {
    "Query": "query", "Path": "path", "Body": "body", "Header": "header",
    "Cookie": "cookie", "Form": "form", "File": "file", "Depends": "dependency",
    "Security": "dependency",
}
_TYPE_NAMES = {
    "str", "int", "float", "bool", "bytes", "list", "dict", "set", "tuple", "None",
    "Any", "Mapping", "Sequence", "Iterable", "List", "Dict", "Tuple", "Set",
    "Optional", "Union", "Literal", "Annotated", "UUID", "datetime", "date",
    "Decimal", "Request", "Response", "UploadFile", "JSONResponse",
}


def _dotted(node: ast.AST | None) -> str | None:
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        if len(parts) >= 6:
            return None
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return None


def _literal(node: ast.AST | None) -> Any:
    return node.value if isinstance(node, ast.Constant) else None


def _kw(call: ast.Call, key: str) -> ast.expr | None:
    return next((kw.value for kw in call.keywords if kw.arg == key), None)


def _arg(call: ast.Call, key: str, pos: int = 0) -> ast.expr | None:
    return call.args[pos] if pos < len(call.args) else _kw(call, key)


def _annotation_name(node: ast.AST | None) -> str | None:
    dotted = _dotted(node)
    if dotted:
        return identifier(dotted.rsplit(".", 1)[-1])
    # Forward references are not evaluated. A quoted single identifier is enough
    # to link a known, statically declared model.
    return identifier(_literal(node))


def _type_label(node: ast.AST | None, model_names: set[str], depth: int = 0) -> str | None:
    if depth > 3:
        return None
    if isinstance(node, ast.Subscript):
        wrap = _annotation_name(node.value)
        if wrap == "Annotated":
            inner = node.slice.elts[0] if isinstance(node.slice, ast.Tuple) and node.slice.elts else node.slice
            return _type_label(inner, model_names, depth + 1)
        if wrap in _TYPE_NAMES:
            return wrap
    name = _annotation_name(node)
    if name in _TYPE_NAMES or name in model_names:
        return name
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
        return "Union"
    return None


def _annotation_terms(node: ast.AST | None, depth: int = 0) -> list[str]:
    if depth > 6:
        return []
    if isinstance(node, ast.Subscript):
        return _annotation_terms(node.slice, depth + 1)
    if isinstance(node, ast.Tuple):
        return [x for item in node.elts[:MAX_FIELDS] for x in _annotation_terms(item, depth + 1)]
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
        return _annotation_terms(node.left, depth + 1) + _annotation_terms(node.right, depth + 1)
    name = _annotation_name(node)
    return [name] if name else []


def _import_table(body: list[ast.stmt]) -> dict[str, str]:
    names: dict[str, str] = {}
    for item in body:
        if isinstance(item, ast.Import):
            for alias in item.names:
                local = alias.asname or alias.name.split(".")[0]
                names[local] = alias.name if alias.asname else local
        if isinstance(item, ast.ImportFrom):
            module = "." * item.level + (item.module or "")
            prefix = module if module.endswith(".") else module + "."
            for alias in item.names:
                if alias.name != "*":
                    names[alias.asname or alias.name] = prefix + alias.name
    return names


def _imported(node: ast.AST | None, names: dict[str, str]) -> str | None:
    name = _dotted(node)
    if not name:
        return None
    first, _, rest = name.partition(".")
    imported = names.get(first)
    if imported is None:
        return None
    return imported + ("." + rest if rest else "")


def _scope_nodes(body: list[ast.stmt]):
    """Visit one lexical scope, without entering a function or a class body."""
    stack: list[ast.AST] = list(reversed(body))
    while stack:
        item = stack.pop()
        yield item
        if not isinstance(item, (*_FUNCTIONS, ast.ClassDef, ast.Lambda)):
            stack.extend(reversed(list(ast.iter_child_nodes(item))))


def _scope_list(tree: ast.Module):
    stack = [(tuple(), tree.body)]
    while stack:
        keys, body = stack.pop()
        yield keys, body
        if len(keys) < 5:
            for node in reversed(body):
                if isinstance(node, _FUNCTIONS):
                    stack.append(((*keys, node.lineno), node.body))


@dataclass
class _Definition:
    source: Source
    name: str
    line: int
    kind: str
    prefix: str | None


_Key = tuple[str, tuple[int, ...], str]


@dataclass
class _PyFile:
    source: Source
    tree: ast.Module
    root_imports: dict[str, str]
    models: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    imports: dict[tuple[int, ...], dict[str, str]] = field(default_factory=dict)
    routers: dict[tuple[tuple[int, ...], str], _Key] = field(default_factory=dict)


def _parse_sources(sources: list[Source], signals: Signals) -> dict[str, _PyFile]:
    out: dict[str, _PyFile] = {}
    remaining = _NODE_BUDGET
    for source in sources:
        if remaining <= 0:
            signals.limit("PYTHON_NODE_LIMIT", "The Python syntax-tree budget was reached.")
            break
        try:
            tree = ast.parse(source.text, filename=source.path)
        except (RecursionError, SyntaxError, ValueError):
            signals.limit("PYTHON_PARSE_UNAVAILABLE", "Python syntax could not be parsed; no candidates inferred from this file.", source.path)
            continue
        count = sum(1 for _ in ast.walk(tree))
        remaining -= count
        if remaining < 0:
            signals.limit("PYTHON_NODE_LIMIT", "The Python syntax-tree budget was reached.")
            break
        root = _import_table(tree.body)
        if any(name == "fastapi" or name.startswith("fastapi.") for name in root.values()):
            signals.stacks.add("fastapi")
        out[source.path] = _PyFile(source, tree, root)
    return out


def _data_models(files: dict[str, _PyFile], signals: Signals) -> None:
    for file in files.values():
        model_classes = [
            item for item in file.tree.body if isinstance(item, ast.ClassDef) and identifier(item.name)
            and any((_imported(base, file.root_imports) or "") in {
                "pydantic.BaseModel", "pydantic.v1.BaseModel", "pydantic.main.BaseModel",
            } for base in item.bases)
        ]
        names = {item.name for item in model_classes}
        for item in model_classes:
            fields: list[dict[str, Any]] = []
            for row in item.body:
                if len(fields) >= MAX_FIELDS:
                    signals.limit("MODEL_FIELD_LIMIT", "A declared model has more fields than the profile budget.", file.source.path)
                    break
                if not isinstance(row, ast.AnnAssign) or not isinstance(row.target, ast.Name):
                    continue
                name = identifier(row.target.id)
                if not name or name.startswith("_"):
                    continue
                kind = _annotation_name(row.annotation.value) if isinstance(row.annotation, ast.Subscript) else None
                if kind == "ClassVar":
                    continue
                required = row.value is None or (isinstance(row.value, ast.Constant) and row.value.value is ...)
                if isinstance(row.value, ast.Call):
                    ctor = _imported(row.value.func, file.root_imports)
                    if ctor in {"pydantic.Field", "pydantic.v1.Field"}:
                        default = _arg(row.value, "default")
                        required = _kw(row.value, "default_factory") is None and (
                            default is None or isinstance(default, ast.Constant) and default.value is ...
                        )
                    else:
                        required = None
                fields.append({"name": name, "kind": "field",
                               "type": _type_label(row.annotation, names), "required": required})
            file.models[item.name] = fields
            signals.add("data_models", (file.source.path, item.name), {
                **file.source.ref(item.lineno), "name": item.name, "framework": "pydantic", "fields": fields,
            })


def _find_module(path: str, spec: str, all_paths: set[str], *, allow_roots: bool = True) -> str | None:
    leading = len(spec) - len(spec.lstrip("."))
    module = spec[leading:].replace(".", "/")
    if not module or len(module) > 256:
        return None
    directory = posixpath.dirname(path)
    if leading:
        for _ in range(leading - 1):
            if not directory:
                return None
            directory = posixpath.dirname(directory)
    else:
        directory = ""
    base = posixpath.join(directory, module)
    aims = {base + ".py", posixpath.join(base, "__init__.py")}
    candidates = aims.intersection(all_paths)
    if not leading and allow_roots:
        candidates.update(
            candidate for candidate in all_paths
            if any(candidate.endswith("/" + aim) for aim in aims)
        )
    return next(iter(candidates)) if len(candidates) == 1 else None


def _binding(file: _PyFile, scopes: tuple[int, ...], node: ast.AST | None,
             files: dict[str, _PyFile], paths: set[str]) -> _Key | None:
    name = _dotted(node)
    if not name:
        return None
    if "." not in name:
        for size in range(len(scopes), -1, -1):
            scope = scopes[:size]
            value = file.routers.get((scope, name))
            if value:
                return value
    imported = _imported(node, file.imports.get(scopes, file.root_imports))
    if imported:
        module, _, symbol = imported.rpartition(".")
        if module or imported.startswith("."):
            # A direct relative import ("from . import router") retains the
            # final dot as the package marker.
            if not module:
                module = "."
            target = _find_module(file.source.path, module, paths)
            if target:
                return files[target].routers.get((tuple(), symbol))
    return None


def _model_fields(file: _PyFile, scopes: tuple[int, ...], names: list[str], files: dict[str, _PyFile], paths: set[str]):
    matched: list[tuple[str, list[dict[str, Any]]]] = []
    imports = file.imports.get(scopes, file.root_imports)
    for name in dict.fromkeys(names):
        if name in file.models:
            matched.append((name, file.models[name]))
            continue
        ref = imports.get(name)
        if ref and "." in ref:
            module, _, symbol = ref.rpartition(".")
            if module:
                target = _find_module(file.source.path, module, paths)
                if target and symbol in files[target].models:
                    matched.append((symbol, files[target].models[symbol]))
    return matched[0] if len(matched) == 1 else (None, [])


def _parameter_marker(annotation: ast.AST | None, default: ast.AST | None, imports: dict[str, str]) -> ast.Call | None:
    candidates: list[ast.AST | None] = [default]
    if (isinstance(annotation, ast.Subscript) and _annotation_name(annotation.value) == "Annotated"
            and isinstance(annotation.slice, ast.Tuple)):
        candidates.extend(annotation.slice.elts[1:MAX_FIELDS])
    for item in candidates:
        if isinstance(item, ast.Call):
            name = (_imported(item.func, imports) or "").split(".")
            if name[0] == "fastapi" and name[-1] in _PARAM_KINDS:
                return item
    return None


def _request_fields(file: _PyFile, scopes: tuple[int, ...], function: Any, path: str,
                    files: dict[str, _PyFile], paths: set[str], signals: Signals) -> list[dict[str, Any]]:
    args = function.args
    positional = [*args.posonlyargs, *args.args]
    defaults = [None] * (len(positional) - len(args.defaults)) + list(args.defaults)
    rows = [*zip(positional, defaults), *zip(args.kwonlyargs, args.kw_defaults)]
    imports = file.imports.get(scopes, file.root_imports)
    params = set(part.split(":", 1)[0].removeprefix("{") for part in path.split("/")
                 if part.startswith("{") and part.endswith("}"))
    params = {param.removesuffix("}") for param in params}
    fields = []
    for arg, default in rows:
        if len(fields) >= MAX_FIELDS:
            signals.limit("REQUEST_FIELD_LIMIT", "A handler has more request fields than the profile budget.", file.source.path)
            break
        name = identifier(arg.arg)
        if not name:
            continue
        label = _type_label(arg.annotation, set(file.models))
        annotation_import = _imported(arg.annotation, imports) or ""
        if (name in {"self", "cls"} or annotation_import in {
            "fastapi.Request", "fastapi.Response", "starlette.requests.Request", "starlette.responses.Response",
            "fastapi.WebSocket", "fastapi.BackgroundTasks",
        }):
            continue
        marker = _parameter_marker(arg.annotation, default, imports)
        model, _ = _model_fields(file, scopes, _annotation_terms(arg.annotation), files, paths)
        if name in params:
            kind = "path"
        elif marker:
            kind = _PARAM_KINDS[(_imported(marker.func, imports) or "").rsplit(".", 1)[-1]]
            if kind == "dependency":
                continue
        elif model:
            kind = "body"
        elif label in {"str", "int", "float", "bool", "UUID", "Decimal", "datetime", "date"}:
            kind = "query_candidate"
        else:
            kind = "unknown"
        required = default is None
        if marker is default and marker is not None:
            marker_default = _arg(marker, "default")
            required = marker_default is None or isinstance(marker_default, ast.Constant) and marker_default.value is ...
        alias = identifier(_literal(_kw(marker, "alias"))) if marker else None
        fields.append({"name": alias or name, "kind": kind, "type": model or label,
                       "required": True if kind == "path" else required})
    return fields


def _dict_response_fields(function: Any) -> list[dict[str, Any]]:
    variants: list[list[str]] = []
    for node in _scope_nodes(function.body):
        if not isinstance(node, ast.Return):
            continue
        if not isinstance(node.value, ast.Dict) or len(node.value.keys) > MAX_FIELDS:
            return []
        keys = [identifier(_literal(key)) for key in node.value.keys]
        if not keys or any(key is None for key in keys) or len(set(keys)) != len(keys):
            return []
        variants.append(keys)
    if variants and all(set(keys) == set(variants[0]) for keys in variants):
        return [{"name": name, "kind": "field", "type": None, "required": None} for name in variants[0]]
    return []


def _response_fields(file: _PyFile, scopes: tuple[int, ...], function: Any, decorator: ast.Call,
                     files: dict[str, _PyFile], paths: set[str]) -> tuple[str, list[dict[str, Any]]]:
    node = _kw(decorator, "response_model")
    if node is None:
        node = function.returns
    model, fields = _model_fields(file, scopes, _annotation_terms(node), files, paths)
    top = _annotation_name(node.value) if isinstance(node, ast.Subscript) else None
    if model:
        return ("array" if top in {"list", "List", "Sequence", "tuple", "Tuple"} else "object", fields)
    literal = _dict_response_fields(function)
    if literal:
        return "object_candidate", literal
    return "unknown", []


def _prefixes(key: _Key, defs: dict[_Key, _Definition], linked: dict[_Key, list[tuple[_Key, str | None]]],
              seen: frozenset[_Key] = frozenset()) -> list[tuple[str, bool]]:
    own = defs[key]
    local = own.prefix or ""
    if key in seen or len(seen) >= _MOUNT_LIMIT or own.prefix is None:
        return [(local, False)]
    if own.kind == "app":
        return [("", True)]
    parents = linked.get(key, [])
    if not parents:
        return [(local, False)]
    result = []
    for parent, mount in parents[:_MOUNT_LIMIT]:
        if mount is None:
            result.append((local, False))
            continue
        for upstream, complete in _prefixes(parent, defs, linked, seen | {key}):
            resolved = route_path(upstream.rstrip("/") + mount + local, allow_empty=True)
            if resolved is not None:
                result.append((resolved, complete))
            if len(result) >= _MOUNT_LIMIT:
                return list(dict.fromkeys(result))
    return list(dict.fromkeys(result)) or [(local, False)]


def scan_python(sources: list[Source], signals: Signals) -> None:
    files = _parse_sources(sources, signals)
    _data_models(files, signals)
    paths = set(files)
    defs: dict[_Key, _Definition] = {}
    scopes: list[tuple[_PyFile, tuple[int, ...], list[ast.AST]]] = []
    for file in files.values():
        for scope, body in _scope_list(file.tree):
            imports = {**file.root_imports, **file.imports.get(scope[:-1], {}), **_import_table(body)}
            file.imports[scope] = imports
            nodes = list(_scope_nodes(body))
            scopes.append((file, scope, nodes))
            local_assignments: dict[str, list[ast.AST | None]] = defaultdict(list)
            for node in nodes:
                if isinstance(node, ast.Assign):
                    targets, value = node.targets, node.value
                elif isinstance(node, ast.AnnAssign):
                    targets, value = [node.target], node.value
                else:
                    continue
                for target in targets:
                    if isinstance(target, ast.Name):
                        local_assignments[target.id].append(value)
            for name, candidates in local_assignments.items():
                if len(candidates) != 1 or not identifier(name) or not isinstance(candidates[0], ast.Call):
                    continue
                call = candidates[0]
                resolved = _imported(call.func, imports)
                if resolved in {"fastapi.FastAPI", "fastapi.applications.FastAPI"}:
                    kind, prefix = "app", ""
                elif resolved in {"fastapi.APIRouter", "fastapi.routing.APIRouter"}:
                    value = _kw(call, "prefix")
                    kind, prefix = "router", "" if value is None else route_path(_literal(value), allow_empty=True)
                else:
                    continue
                key = (file.source.path, scope, name)
                defs[key] = _Definition(file.source, name, call.lineno, kind, prefix)
                file.routers[(scope, name)] = key
                signals.stacks.add("fastapi")
                if kind == "app":
                    signals.add("entries", (file.source.path, name, call.lineno), {
                        **file.source.ref(call.lineno), "kind": "fastapi_app_candidate", "symbol": name,
                        "module_level": not scope,
                    })
    linked: dict[_Key, list[tuple[_Key, str | None]]] = defaultdict(list)
    for file, scope, nodes in scopes:
        imports = file.imports[scope]
        for node in nodes:
            if not isinstance(node, ast.Call):
                continue
            if _imported(node.func, imports) == "uvicorn.run":
                port = port_number(_literal(_kw(node, "port")))
                if port is not None:
                    signals.add("ports", (file.source.path, node.lineno, port), {
                        **file.source.ref(node.lineno), "port": port, "framework": "uvicorn",
                    })
            if not isinstance(node.func, ast.Attribute) or node.func.attr != "include_router":
                continue
            parent = _binding(file, scope, node.func.value, files, paths)
            if parent is None:
                continue
            child = _binding(file, scope, _arg(node, "router"), files, paths)
            prefix = _kw(node, "prefix")
            mount = "" if prefix is None else route_path(_literal(prefix), allow_empty=True)
            if child is None or mount is None:
                signals.limit("PYTHON_DYNAMIC_MOUNT", "A router mount or prefix could not be statically resolved.", file.source.path)
            if child is not None and (parent, mount) not in linked[child] and len(linked[child]) < _MOUNT_LIMIT:
                linked[child].append((parent, mount))
    for file, scope, nodes in scopes:
        for node in nodes:
            if not isinstance(node, _FUNCTIONS) or not identifier(node.name):
                continue
            for decorator in node.decorator_list:
                if not isinstance(decorator, ast.Call) or not isinstance(decorator.func, ast.Attribute):
                    continue
                called = decorator.func.attr
                if called.upper() not in METHODS and called != "api_route":
                    continue
                key = _binding(file, scope, decorator.func.value, files, paths)
                if key is None:
                    continue
                rawpath = route_path(_literal(_arg(decorator, "path")), allow_empty=True)
                if called == "api_route":
                    methods_node = _kw(decorator, "methods")
                    if methods_node is None:
                        methods = ["GET"]
                    elif isinstance(methods_node, (ast.List, ast.Tuple, ast.Set)) and len(methods_node.elts) <= 7:
                        methods = [safe_method(_literal(method)) for method in methods_node.elts]
                    else:
                        methods = []
                else:
                    methods = [safe_method(called)]
                if rawpath is None or not methods or any(method is None for method in methods):
                    signals.limit("PYTHON_DYNAMIC_ROUTE", "A decorated HTTP path or method is dynamic or outside the literal policy.", file.source.path)
                    continue
                shape, response = _response_fields(file, scope, node, decorator, files, paths)
                request = _request_fields(file, scope, node, rawpath, files, paths, signals)
                for prefix, complete in _prefixes(key, defs, linked):
                    path = join_route(prefix, rawpath) if rawpath else route_path(prefix)
                    if path is None:
                        signals.limit("PYTHON_DYNAMIC_ROUTE", "A router path could not be composed safely.", file.source.path)
                        continue
                    if not complete:
                        signals.limit("PYTHON_UNBOUND_ROUTER", "Some routes are relative to unverified or unresolved mount prefixes.", file.source.path)
                    for method in methods:
                        signals.add("api_endpoints", (method, path, file.source.path, decorator.lineno, complete), {
                            **file.source.ref(decorator.lineno), "framework": "fastapi", "method": method,
                            "path": path, "path_complete": complete, "handler": node.name,
                            "request_fields": request, "response_shape": shape, "response_fields": response,
                        })
