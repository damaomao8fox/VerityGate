"""HTML inspection and optional use of ShipReady's pinned TypeScript parser."""
from __future__ import annotations

import json
import os
import posixpath
import shutil
import subprocess
from collections import defaultdict
from dataclasses import dataclass
from html.parser import HTMLParser
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import quote

from .execution_plan import markup_trigger, UNKNOWN
from ._profile_common import (
    MAX_FIELDS, Signals, Source, identifier, join_route, port_number, route_path,
    safe_method,
)

_JS_EXTS = {".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx"}
_START = frozenset({"input", "select", "textarea", "button", "output", "a"})
_TYPES = frozenset({
    "text", "number", "date", "time", "datetime-local", "email", "url", "tel", "password",
    "checkbox", "radio", "hidden", "file", "range", "search", "color", "month", "week",
    "submit", "reset", "button",
})
_FIXED_NOTICES = {
    "JS_NODE_LIMIT": "The JavaScript/TypeScript node budget was reached; omitted source is unknown.",
    "JS_SIGNAL_LIMIT": "The JavaScript/TypeScript candidate budget was reached.",
    "JS_PARSE_UNAVAILABLE": "JavaScript/TypeScript syntax could not be parsed; no structural candidates inferred from this script.",
    "JS_DYNAMIC_ROUTE": "An Express path is dynamic or outside the literal policy.",
    "JS_DYNAMIC_MOUNT": "An Express router mounting prefix could not be statically resolved.",
    "JS_DYNAMIC_PORT": "A service port is not a supported literal.",
    "JS_DYNAMIC_PAGE": "A frontend route table is dynamic or outside the supported literal subset.",
    "JS_DYNAMIC_HTTP": "A frontend request cannot be resolved to a safe literal local path and method.",
}
_FRAMEWORKS = {"vue", "vite", "react", "express"}
_FIELDS = {"field", "path", "query_candidate", "body", "header"}


@dataclass
class _Script:
    source: Source
    lang: str
    offset: int
    text: str


class _Markup(HTMLParser):
    def __init__(self, source: Source, signals: Signals, vue: bool = False):
        super().__init__(convert_charrefs=True)
        self.source = source
        self.signals = signals
        self.vue = vue
        self.forms: list[dict[str, Any] | None] = []
        self.scripts: list[_Script] = []
        self.script: tuple[str, int] | None = None
        self.skip_script = False
        self.inert = 0
        self.styles = 0
        self.count = 0

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.handle_starttag(tag, attrs)
        self.handle_endtag(tag)

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.count += 1
        if self.count > 12_000:
            self.signals.limit("MARKUP_NODE_LIMIT", "The markup node budget was reached.", self.source.path)
            return
        data = dict(attrs)
        line = self.getpos()[0]
        if tag == "style":
            self.styles += 1
        if tag in {"noscript", "template"} and not (tag == "template" and self.vue):
            self.inert += 1
        if tag == "script":
            self.skip_script = (
                "src" in data
                or data.get("type", "") not in {"", "module", "application/javascript", "text/javascript", "text/typescript"}
            )
            if not self.skip_script:
                lang = data.get("lang", "js")
                self.script = (lang if lang in {"js", "jsx", "ts", "tsx"} else "js", line)
            return
        if self.inert or self.styles or self.script or self.skip_script:
            return
        dynamic = len(data) != len(attrs) or self.vue and ("v-bind" in data or "v-for" in data or "v-if" in data or "v-show" in data)
        if tag == "form":
            raw_method = data.get("method", "GET")
            method = None if dynamic or ":method" in data or "v-bind:method" in data else safe_method(raw_method)
            # HTML forms only define GET/POST (dialog has no HTTP submission).
            if method not in {"GET", "POST"}:
                method = None
            path = None if dynamic or ":action" in data or "v-bind:action" in data else route_path(data.get("action"))
            test_id = None if dynamic or ":data-testid" in data or "v-bind:data-testid" in data else identifier(data.get("data-testid"))
            item = {**self.source.ref(line), "path": path, "method": method or "UNKNOWN",
                    "test_id": test_id, "fields": [],
                    **markup_trigger("form", data, inside_form=False, dynamic=dynamic)}
            self.signals.add("forms", (self.source.path, line, self.count), item)
            self.forms.append(item)
        if tag in _START:
            kind = tag
            if tag == "input":
                typ = data.get("type", "text")
                kind = typ.lower() if isinstance(typ, str) and typ.lower() in _TYPES else "unknown"
                if self.vue and (dynamic or ":type" in data or "v-bind:type" in data):
                    kind = "unknown"
            required = "required" in data
            if self.vue and (dynamic or ":required" in data or "v-bind:required" in data):
                required = None
            if not self.vue and len(data) != len(attrs):
                # Duplicate attributes are ambiguous in source. Do not choose
                # a selector that might differ from the effective DOM.
                dynamic = True
            name = None if dynamic or self.vue and (":name" in data or "v-bind:name" in data) else identifier(data.get("name"))
            test_id = None if dynamic or self.vue and (":data-testid" in data or "v-bind:data-testid" in data) else identifier(data.get("data-testid"))
            item = {**self.source.ref(line), "kind": kind, "name": name, "required": required, "test_id": test_id,
                    **markup_trigger(tag, data, inside_form=bool(self.forms), dynamic=dynamic,
                                     parent_form=self.forms[-1] if self.forms else None)}
            if test_id is not None:
                self.signals.add("controls", (self.source.path, line, self.count), item)
            if self.forms and self.forms[-1] is not None:
                fields = self.forms[-1]["fields"]
                if len(fields) < MAX_FIELDS:
                    fields.append(item)
                else:
                    self.signals.limit("FORM_FIELD_LIMIT", "An HTML form has more fields than the profile budget.", self.source.path)

    def handle_endtag(self, tag: str) -> None:
        if tag == "style":
            self.styles = max(0, self.styles - 1)
        if tag in {"noscript", "template"} and not (tag == "template" and self.vue):
            self.inert = max(0, self.inert - 1)
        if tag == "script":
            self.script = None
            self.skip_script = False
        if tag == "form" and self.forms and not self.inert:
            self.forms.pop()

    def handle_data(self, data: str) -> None:
        if self.script and not self.inert and len(self.scripts) < 8:
            lang, _ = self.script
            if data.strip():
                # getpos() points at the inline source data, not opening tag.
                self.scripts.append(_Script(self.source, lang, self.getpos()[0] - 1, data))


def _markup(source: Source, signals: Signals, vue: bool = False) -> list[_Script]:
    parser = _Markup(source, signals, vue)
    try:
        parser.feed(source.text)
        parser.close()
    except (AssertionError, RecursionError, ValueError):
        signals.limit("MARKUP_PARSE_UNAVAILABLE", "Some markup could not be parsed.", source.path)
    if len(parser.scripts) >= 8:
        signals.limit("MARKUP_SCRIPT_LIMIT", "Inline script candidates are capped per source file.", source.path)
    return parser.scripts


def _typed_rows(scripts: list[_Script], signals: Signals) -> list[tuple[_Script, dict[str, Any]]]:
    if not scripts:
        return []
    if len(scripts) > 180:
        signals.limit("JS_INPUT_LIMIT", "The JavaScript/TypeScript script count budget was reached.")
        scripts = scripts[:180]
    node = shutil.which("node")
    compiler = Path(__file__).resolve().parent.parent / "frontend/node_modules/typescript/lib/typescript.js"
    parser = Path(__file__).with_name("profile_ts.cjs")
    if not node or not compiler.is_file() or not parser.is_file():
        signals.limit("JS_PARSER_UNAVAILABLE", "ShipReady's Node/TypeScript parser is not installed. Package and HTML signals remain available; JS/TS route and request inventories are unknown.")
        return []
    allowed = {"PATH", "PATHEXT", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "TMPDIR", "LANG"}
    env = {name: value for name, value in os.environ.items() if name.upper() in allowed}
    packet = [{"path": script.source.path, "lang": script.lang, "offset": script.offset,
               "text": script.text} for script in scripts]
    try:
        result = subprocess.run(
            [node, "--max-old-space-size=224", str(parser.resolve()), str(compiler.resolve())],
            input=json.dumps(packet, ensure_ascii=False).encode("utf-8"), stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, timeout=15, env=env, cwd=compiler.parent, check=True,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        if len(result.stdout) > 3 * 1024 * 1024:
            raise ValueError("parser result too large")
        rows = json.loads(result.stdout)
        if not isinstance(rows, list) or len(rows) != len(scripts):
            raise ValueError("parser result does not match planned inputs")
        if any(not isinstance(row, dict) or row.get("key") != i for i, row in enumerate(rows)):
            raise ValueError("parser input binding mismatch")
        return list(zip(scripts, rows))
    except (OSError, subprocess.SubprocessError, ValueError, UnicodeError):
        signals.limit("JS_PARSER_UNAVAILABLE", "The bounded ShipReady JS/TS parser was unavailable; source was not executed.")
        return []


def _relative_module(path: str, spec: str, paths: set[str]) -> str | None:
    if not spec.startswith(("./", "../")) or len(spec) > 160 or any(char in spec for char in "\\:%?#\x00"):
        return None
    base = posixpath.normpath(posixpath.join(posixpath.dirname(path), spec))
    if base in {"..", "."} or base.startswith(("../", "/")):
        return None
    opts = {base, *(base + ext for ext in _JS_EXTS),
            *(posixpath.join(base, "index" + ext) for ext in _JS_EXTS)}
    suffix = PurePosixPath(base).suffix
    if suffix in {".js", ".cjs", ".mjs"}:
        opts.update(base[:-len(suffix)] + ext for ext in {".ts", ".tsx", ".cts", ".mts"})
    found = opts & paths
    return next(iter(found)) if len(found) == 1 else None


def _clean_field(raw: dict[str, Any], *, control: bool = False) -> dict[str, Any] | None:
    name = identifier(raw.get("name"))
    test_id = identifier(raw.get("test_id"))
    required = raw.get("required") if isinstance(raw.get("required"), bool) else None
    if control:
        kind = raw.get("kind")
        return {"name": name, "test_id": test_id, "required": required,
                "kind": kind if kind in (_TYPES | {"select", "textarea", "unknown"}) else "unknown"}
    kind = raw.get("kind")
    if name is not None and kind in _FIELDS:
        return {"name": name, "kind": kind, "type": None, "required": required}
    return None


def _line(raw: dict[str, Any], source: Source) -> int | None:
    value = raw.get("line")
    return value if type(value) is int and 1 <= value <= len(source.starts) else None


def _js_prefixes(key: tuple[int, str], router_info: dict[tuple[int, str], str],
                 parents: dict[tuple[int, str], list[tuple[tuple[int, str], str | None]]]) -> list[tuple[str, bool]]:
    stack: list[tuple[tuple[int, str], tuple[str, ...], frozenset[tuple[int, str]], int]] = [
        (key, (), frozenset(), 0)
    ]
    result: list[tuple[str, bool]] = []
    hops = 0
    while stack and len(result) < 8 and hops < 64:
        current, parts, seen, depth = stack.pop()
        hops += 1
        if current in seen or depth > 8:
            result.append(("", False))
            continue
        prefix = route_path("".join(x.rstrip("/") for x in reversed(parts)), allow_empty=True)
        if prefix is None:
            result.append(("", False))
            continue
        if router_info[current] == "app":
            result.append((prefix, True))
        elif not parents.get(current):
            result.append((prefix, False))
        else:
            for parent, mount in reversed(parents[current][:8]):
                if mount is None:
                    result.append((prefix, False))
                else:
                    stack.append((parent, parts + (mount,), seen | {current}, depth + 1))
    if stack:
        result.append(("", False))
    return list(dict.fromkeys(result)) or [("", False)]


def _consume_js(parsed: list[tuple[_Script, dict[str, Any]]], signals: Signals) -> None:
    by_file: dict[str, list[int]] = defaultdict(list)
    router_info: dict[tuple[int, str], str] = {}
    local_exports: dict[tuple[int, str], tuple[int, str] | None] = {}
    imports = {}
    for index, (script, data) in enumerate(parsed):
        src = script.source
        by_file[src.path].append(index)
        for notice in data["notices"]:
            if notice in _FIXED_NOTICES:
                signals.limit(notice, _FIXED_NOTICES[notice], src.path)
        signals.stacks.update(stack for stack in data["stacks"] if stack in _FRAMEWORKS)
        for row in data["routers"]:
            name, kind, line = identifier(row.get("name")), row.get("kind"), _line(row, src)
            if name is None or line is None or kind not in {"app", "router"}:
                continue
            key = (index, name)
            router_info[key] = kind
            if kind == "app":
                signals.add("entries", (src.path, line, name), {
                    **src.ref(line), "kind": "express_app_candidate", "symbol": name, "module_level": True,
                })
            for export in row["exported"]:
                if identifier(export):
                    ref = (index, export)
                    local_exports[ref] = None if ref in local_exports else key
        imports[index] = {row["name"]: row for row in data["imports"] if identifier(row.get("name"))}
    paths = set(by_file)
    parents: dict[tuple[int, str], list[tuple[tuple[int, str], str | None]]] = defaultdict(list)
    for index, (script, data) in enumerate(parsed):
        src = script.source
        for row in data["mounts"]:
            receiver, child = identifier(row.get("parent")), identifier(row.get("child"))
            parent = (index, receiver)
            if not child or parent not in router_info:
                continue
            target = (index, child)
            if target not in router_info:
                binding = imports[index].get(child)
                module = _relative_module(src.path, binding["spec"], paths) if binding else None
                export = row.get("member") or (binding["imported"] if binding else None)
                indices = by_file.get(module, [])
                target = local_exports.get((indices[0], export)) if len(indices) == 1 and identifier(export) else None
            prefix = route_path(row.get("prefix"), allow_empty=True)
            if target is None or prefix is None:
                signals.limit("JS_DYNAMIC_MOUNT", _FIXED_NOTICES["JS_DYNAMIC_MOUNT"], src.path)
            if target and len(parents[target]) < 8 and (parent, prefix) not in parents[target]:
                parents[target].append((parent, prefix))
    for index, (script, data) in enumerate(parsed):
        src = script.source
        for row in data["routes"]:
            receiver = identifier(row.get("receiver"))
            key = (index, receiver)
            method, path, line = safe_method(row.get("method")), route_path(row.get("path")), _line(row, src)
            if key not in router_info or method is None or path is None or line is None:
                continue
            for mount, complete in _js_prefixes(key, router_info, parents):
                target = join_route(mount, path)
                if target is None:
                    signals.limit("JS_DYNAMIC_ROUTE", _FIXED_NOTICES["JS_DYNAMIC_ROUTE"], src.path)
                    continue
                if not complete:
                    signals.limit("JS_UNBOUND_ROUTER", "Some Express declarations have an unresolved mount prefix.", src.path)
                signals.add("api_endpoints", (method, target, src.path, line, complete), {
                    **src.ref(line), "framework": "express", "method": method, "path": target,
                    "path_complete": complete, "handler": identifier(row.get("handler")),
                    "request_fields": [value for field in row["request_fields"][:MAX_FIELDS] if (value := _clean_field(field))],
                    "response_fields": [value for field in row["response_fields"][:MAX_FIELDS] if (value := _clean_field(field))],
                    "response_shape": "object_candidate" if row["response_shape"] == "object_candidate" else "unknown",
                })
        for row in data["calls"]:
            method, path, line = safe_method(row.get("method")), route_path(row.get("path")), _line(row, src)
            framework = row.get("framework")
            if method and path and line and framework in {"fetch", "axios"}:
                signals.add("http_calls", (method, path, src.path, line), {
                    **src.ref(line), "framework": framework, "method": method, "path": path,
                })
        for row in data["pages"]:
            path, line, framework = route_path(row.get("path")), _line(row, src), row.get("framework")
            if path and line and framework in {"vue-router", "react-router"}:
                signals.add("pages", (path, src.path, line, framework), {
                    **src.ref(line), "kind": "frontend_route", "path": path, "framework": framework,
                })
        for row in data["ports"]:
            port, line, framework = port_number(row.get("port")), _line(row, src), row.get("framework")
            if port and line and framework in {"express", "vite-server", "vite-preview"}:
                signals.add("ports", (port, src.path, line, framework), {
                    **src.ref(line), "port": port, "framework": framework,
                })
        for row in data["forms"]:
            line = _line(row, src)
            if line is None:
                continue
            fields = []
            for raw in row["fields"][:MAX_FIELDS]:
                field = _clean_field(raw, control=True)
                field_line = _line(raw, src)
                if field and field_line:
                    # The existing trusted JSX syntax parser does not export
                    # form/type override and external-association details.
                    # Mark unknown instead of inferring an actual native/JS trigger.
                    fields.append({**src.ref(field_line), **field, "trigger_kind": UNKNOWN,
                                   "trigger_basis":"STATIC_CANDIDATE", "requires_live_recheck":True})
            signals.add("forms", (src.path, line, identifier(row.get("test_id"))), {
                **src.ref(line), "path": route_path(row.get("path")),
                "method": safe_method(row.get("method")) or "UNKNOWN",
                "test_id": identifier(row.get("test_id")), "fields": fields,
                "trigger_kind": UNKNOWN, "trigger_basis":"STATIC_CANDIDATE", "requires_live_recheck":True,
            })
        for row in data["controls"]:
            line = _line(row, src)
            field = _clean_field(row, control=True)
            if line is not None and field and field["test_id"] is not None:
                signals.add("controls", (src.path, line, field["test_id"]), {**src.ref(line), **field,
                    "trigger_kind":UNKNOWN,"trigger_basis":"STATIC_CANDIDATE","requires_live_recheck":True})


def scan_web(sources: list[Source], metadata: dict[str, Any], signals: Signals) -> None:
    scripts: list[_Script] = []
    for source in sources:
        leaf = PurePosixPath(source.path)
        suffix = leaf.suffix.lower()
        if suffix in {".html", ".htm"}:
            signals.stacks.add("html")
            asset_root = metadata.get("asset_root") or ""
            public = not asset_root or source.path.startswith(asset_root + "/")
            relative = source.path[len(asset_root) + 1:] if public and asset_root else source.path
            url = "/" + quote(relative, safe="/") if public else None
            signals.add("pages", (source.path,), {**source.ref(), "kind": "static_html",
                "path": url, "framework": "html", "selected_entry": metadata.get("entry") == source.path})
            if metadata.get("entry") == source.path:
                signals.add("entries", (source.path, "selected_html"), {
                    **source.ref(), "kind": "html_entry", "path": metadata.get("entry_url"),
                })
            scripts.extend(_markup(source, signals))
        elif suffix == ".vue":
            signals.stacks.add("vue")
            if identifier(leaf.stem):
                signals.add("components", (source.path,), {
                    **source.ref(), "name": leaf.stem, "framework": "vue",
                })
            scripts.extend(_markup(source, signals, vue=True))
        elif suffix in _JS_EXTS:
            signals.stacks.add("typescript" if suffix in {".ts", ".tsx", ".mts", ".cts"} else "javascript")
            if suffix in {".jsx", ".tsx"} and identifier(leaf.stem):
                signals.add("components", (source.path,), {
                    **source.ref(), "name": leaf.stem, "framework": "jsx",
                })
            language = suffix.removeprefix(".")
            if suffix in {".mjs", ".cjs"}:
                language = "js"
            if suffix in {".mts", ".cts"}:
                language = "ts"
            scripts.append(_Script(source, language, 0, source.text))
    try:
        _consume_js(_typed_rows(scripts, signals), signals)
    except (AttributeError, KeyError, TypeError, ValueError):
        # A malformed/older trusted worker response must never create an
        # execution authorization or leak imported source into an error.
        signals.limit("JS_PARSER_FORMAT", "The parser's output was not fully understood; missing candidates remain unknown.")
