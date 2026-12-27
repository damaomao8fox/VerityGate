"""Read-only ecosystem, capability and setup hints tied to a project revision.

A profile is not a business oracle, an execution plan, or proof that any
candidate is reachable. Receives only a bounded, immutable snapshot reader.
"""
from __future__ import annotations

import hashlib
import json
import re
import tomllib
from pathlib import PurePosixPath
from typing import Any, Callable

from ._profile_common import MAX_ROWS, Signals, Source, dependency_name, identifier
from ._profile_python import scan_python
from ._profile_web import _JS_EXTS, scan_web

SCHEMA_VERSION = 1
MAX_PROFILE_FILES = 180
MAX_PROFILE_BYTES = 5 * 1024 * 1024
MAX_PROFILE_FILE_BYTES = 384 * 1024

_DECLARED_STACKS = {
    "vue": "vue", "@vue/runtime-core": "vue", "vue-router": "vue",
    "react": "react", "react-dom": "react", "react-router": "react", "react-router-dom": "react",
    "vite": "vite", "express": "express", "fastapi": "fastapi",
}
_SOURCE_EXTS = {".py", ".html", ".htm", ".vue", *_JS_EXTS}
_PROJECT_EXCLUDED_DIRS = {
    ".git", ".github", ".svn", ".hg", "node_modules", "venv", ".venv", "__pycache__",
    ".cache", ".pytest_cache", ".mypy_cache", "vendor", "test", "tests", "__tests__",
    "__mocks__", "fixtures", "docs", "qa", "examples",
}
_ARTIFACT_DIRS = {"dist", "build", "out", "coverage", ".output", ".next", ".nuxt"}
_SCRIPT_NAMES = ("dev", "start", "serve", "build", "preview")
_DEP_LINE = re.compile(r"^([A-Za-z0-9_.-]{1,64})(?:\s*(?:\[|[<>=~!;@]|$))")
_CONFIG = re.compile(r"^vite\.config\.[cm]?[jt]s$")
_TEST_FILE = re.compile(r"(?:^test_|_test\.py$|\.(?:test|spec)\.[cm]?[jt]sx?$)")
_MANIFEST_NAMES = {"package.json", "pyproject.toml", "requirements.txt", "requirements.lock", "pipfile"}


def _unique_object(rows: list[tuple[str, Any]]) -> dict[str, Any]:
    out = {}
    for name, value in rows:
        if name in out:
            raise ValueError("ambiguous project manifest")
        out[name] = value
    return out


def _req_name(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    match = _DEP_LINE.match(value.strip())
    if match is not None:
        return dependency_name(match[1].lower().replace("_", "-"))
    return None


def _dependency(source: Source, signals: Signals, candidate: Any, ecosystem: str, scope: str,
                line: int = 1) -> None:
    name = dependency_name(candidate)
    if name is None:
        return
    if name in _DECLARED_STACKS:
        signals.stacks.add(_DECLARED_STACKS[name])
    signals.add("dependencies", (source.path, name, ecosystem, scope),
                {**source.ref(line), "name": name, "ecosystem": ecosystem, "scope": scope})


def _manifest(source: Source, signals: Signals) -> None:
    leaf = PurePosixPath(source.path).name.lower()
    try:
        if leaf == "package.json":
            obj = json.loads(source.text, object_pairs_hook=_unique_object)
            if not isinstance(obj, dict):
                raise ValueError("not a package manifest")
            signals.stacks.add("nodejs")
            for scope in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
                deps = obj.get(scope)
                if isinstance(deps, dict):
                    for dep in sorted(deps)[:MAX_ROWS]:
                        _dependency(source, signals, dep, "node", scope)
                    if len(deps) > MAX_ROWS:
                        signals.limit("DEPENDENCY_LIMIT", "Some dependency names were omitted.", source.path)
            scripts = obj.get("scripts")
            if isinstance(scripts, dict):
                for name in _SCRIPT_NAMES:
                    if isinstance(scripts.get(name), str) and scripts[name].strip():
                        # Return a fixed interface label, not the uploaded shell
                        # program. Reading this profile never executes npm.
                        signals.add("entries", (source.path, name, "package_script"), {
                            **source.ref(), "kind": "package_script", "script": name,
                            "candidate_command": f"npm run {name}",
                            "requires_script_review": True,
                        })
            for field in ("main", "module", "browser"):
                raw = obj.get(field)
                if (isinstance(raw, str) and 0 < len(raw) <= 180
                        and re.fullmatch(r"(?:\./)?[A-Za-z0-9_.@/-]+", raw)
                        and not raw.startswith("/")
                        and not any(part in {".", "..", ""} for part in raw.removeprefix("./").split("/"))):
                    # The path is bound to an actual snapshot file later.
                    signals.add("entries", (source.path, field), {
                        **source.ref(), "kind": "package_entry_candidate",
                        "_relative_path": raw.removeprefix("./"), "manifest_field": field,
                    })
        elif leaf == "pyproject.toml" or leaf == "pipfile":
            obj = tomllib.loads(source.text)
            signals.stacks.add("python")
            if leaf == "pipfile":
                groups = [("packages", obj.get("packages", {})), ("dev-packages", obj.get("dev-packages", {}))]
                for group, values in groups:
                    if isinstance(values, dict):
                        for name in sorted(values)[:MAX_ROWS]:
                            _dependency(source, signals, _req_name(name), "python", group)
                return
            project = obj.get("project")
            if isinstance(project, dict):
                reqs = project.get("dependencies")
                if isinstance(reqs, list):
                    for item in reqs[:MAX_ROWS]:
                        _dependency(source, signals, _req_name(item), "python", "runtime")
                    if len(reqs) > MAX_ROWS:
                        signals.limit("DEPENDENCY_LIMIT", "Some dependency names were omitted.", source.path)
                group_map = project.get("optional-dependencies")
                if isinstance(group_map, dict):
                    for group, items in list(group_map.items())[:20]:
                        if isinstance(items, list):
                            for item in items[:MAX_ROWS]:
                                _dependency(source, signals, _req_name(item), "python", "optional")
                scripts = project.get("scripts")
                if isinstance(scripts, dict):
                    for name in sorted(scripts)[:20]:
                        if identifier(name):
                            signals.add("entries", (source.path, name, "python_script"), {
                                **source.ref(), "kind": "python_script", "script": name,
                                "requires_script_review": True,
                            })
            tools = obj.get("tool")
            poetry = tools.get("poetry") if isinstance(tools, dict) else None
            deps = poetry.get("dependencies") if isinstance(poetry, dict) else None
            if isinstance(deps, dict):
                for name in sorted(deps)[:MAX_ROWS]:
                    if name.lower() != "python":
                        _dependency(source, signals, _req_name(name), "python", "runtime")
        elif leaf.startswith("requirements"):
            signals.stacks.add("python")
            for line, row in enumerate(source.text.splitlines(), 1):
                if line > 1200:
                    signals.limit("DEPENDENCY_LIMIT", "Some requirement lines were omitted.", source.path)
                    break
                _dependency(source, signals, _req_name(row), "python", "runtime", line)
    except (RecursionError, SyntaxError, TypeError, ValueError):
        signals.limit("MANIFEST_PARSE_UNAVAILABLE", "This dependency manifest could not be parsed; no executable command was inferred.", source.path)


def _manifest_kind(path: str) -> bool:
    leaf = PurePosixPath(path).name.lower()
    return leaf in _MANIFEST_NAMES or leaf.startswith("requirements-") and leaf.endswith((".txt", ".in"))


def _wrapper(paths: list[str]) -> str:
    if not paths or any("/" not in path for path in paths):
        return ""
    heads = {path.split("/", 1)[0] for path in paths}
    return next(iter(heads)) + "/" if len(heads) == 1 else ""


def _scope(path: str, wrapper: str, entry: str | None) -> str:
    local = path.removeprefix(wrapper)
    parts = local.lower().split("/")
    if path == entry:
        return "candidate"
    if any(p in _PROJECT_EXCLUDED_DIRS for p in parts[:-1]) or _TEST_FILE.search(parts[-1]):
        return "excluded_context"
    suffix = PurePosixPath(local).suffix.lower()
    if any(p in _ARTIFACT_DIRS for p in parts[:-1]) and suffix not in {".html", ".htm"}:
        return "generated_artifact"
    if _manifest_kind(path) or suffix in _SOURCE_EXTS:
        return "candidate"
    return "non_source"


def _priority(path: str, entry: str | None, wrapper: str) -> tuple[int, int, str]:
    relative = path.removeprefix(wrapper)
    leaf = PurePosixPath(relative).name.lower()
    parent = PurePosixPath(relative).parent.parts
    if path == entry:
        priority = 0
    elif _manifest_kind(path) or _CONFIG.fullmatch(leaf):
        priority = 1
    elif leaf in {"index.html", "main.py", "app.py", "server.py"} or (
        relative.startswith(("src/", "frontend/", "client/", "backend/", "server/", "app/"))
        and len(parent) <= 3
    ):
        priority = 2
    else:
        priority = 3
    return priority, len(parent), path


def _entry_records(signals: Signals, all_paths: set[str]) -> list[dict[str, Any]]:
    out = []
    known = {"html_entry", "fastapi_app_candidate", "express_app_candidate",
             "package_entry_candidate", "package_script", "python_script"}
    for item in signals.entries:
        kind = item["kind"]
        if kind not in known:
            continue
        row = item.copy()
        rel = row.pop("_relative_path", None)
        if rel is not None:
            target = (PurePosixPath(item["source_path"]).parent / rel).as_posix()
            if target not in all_paths:
                signals.limit("ENTRY_TARGET_MISSING", "A package manifest entry has no matching file in the snapshot.", item["source_path"])
                continue
            row["path"] = target
        if kind == "fastapi_app_candidate" and item.get("module_level") and identifier(item.get("symbol")):
            parts = PurePosixPath(item["source_path"]).with_suffix("").parts
            if all(re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,63}", p) for p in parts):
                row["module_candidate"] = ".".join(parts)
        out.append(row)
    return out


def _feature(kind: str, title: str, row: dict[str, Any]) -> dict[str, Any]:
    ref = {key: row[key] for key in ("source_path", "line", "source_sha256")}
    identity = json.dumps([kind, title, ref["source_path"], ref["line"], row.get("test_id")],
                          ensure_ascii=False, separators=(",", ":"))
    return {**ref, "id": "feature_" + hashlib.sha256(identity.encode("utf-8")).hexdigest()[:24],
            "kind": kind, "title": title, "status": "UNVERIFIED_CANDIDATE"}


def _features(signals: Signals) -> list[dict[str, Any]]:
    rows = []
    seen = set()
    for kind, collection in (("page", signals.pages), ("api", signals.api_endpoints), ("form", signals.forms)):
        for row in collection:
            if kind == "api":
                title = f'{row["method"]} {row["path"]}'
            elif kind == "page":
                title = row["path"] or row["source_path"]
            else:
                title = row.get("test_id") or "Form"
            feature = _feature(kind, title, row)
            if feature["id"] in seen:
                continue
            if len(rows) >= MAX_ROWS:
                signals.limit("FEATURE_LIMIT", "The feature inventory is capped; not listed does not mean absent.")
                return rows
            seen.add(feature["id"])
            rows.append(feature)
    return rows


def build_project_profile(metadata: dict[str, Any], reader: Callable[[str], bytes]) -> dict[str, Any]:
    """Return one verified-revision advisory inventory, without any side effects."""
    signals = Signals()
    if metadata.get("files"):
        signals.limit("STATIC_ANALYSIS_ONLY", "Only literal static candidates are shown; they do not prove reachability, execution, or correct behavior.")
        signals.limit("NO_INDEPENDENT_ORACLE", "Inferred features are not expectations; use independently approved requirements and cases.")
    if metadata.get("mode") in {"service", "combined"}:
        signals.limit("SERVICE_NOT_PROBED", "The registered loopback service was not contacted; source binding is not upgraded.")
    inventory = sorted(metadata["files"], key=lambda item: item["path"])
    paths = [item["path"] for item in inventory]
    wrapper = _wrapper(paths)
    entry = metadata.get("entry")
    scopes = {item["path"]: _scope(item["path"], wrapper, entry) for item in inventory}
    candidates = sorted((item for item in inventory if scopes[item["path"]] == "candidate"),
                        key=lambda item: _priority(item["path"], entry, wrapper))
    sources: list[Source] = []
    scanned_bytes = scanned_files = skipped_bytes = bad_encoding = 0
    exhausted = False
    for item in candidates:
        path, size = item["path"], item["size"]
        if size > MAX_PROFILE_FILE_BYTES:
            skipped_bytes += 1
            continue
        if scanned_files >= MAX_PROFILE_FILES or scanned_bytes + size > MAX_PROFILE_BYTES:
            exhausted = True
            continue
        body = reader(path)  # A changed or missing file is rejected (409), not guessed.
        scanned_files += 1
        scanned_bytes += len(body)
        try:
            value = body.decode("utf-8-sig")
            if "\x00" in value:
                raise ValueError("binary input")
        except (UnicodeError, ValueError):
            bad_encoding += 1
            continue
        sources.append(Source(path, item["sha256"], value))
    if exhausted or skipped_bytes:
        signals.limit("SCAN_LIMIT", "Some source exceeded the file-count or byte budget; absent candidates are unknown.")
    if bad_encoding:
        signals.limit("UNREADABLE_TEXT", "Some verified files are not supported UTF-8 source and could not be profiled.")
    if "excluded_context" in scopes.values():
        signals.limit("NON_APP_SOURCE_OMITTED", "Examples, fixtures, test sources, private directories and docs are not used as application declarations.")
    if not paths:
        signals.limit("NO_SNAPSHOT_SOURCE", "A service-only registration has no immutable source snapshot to inspect.")
    for source in sources:
        if _manifest_kind(source.path):
            _manifest(source, signals)
    python_sources = [item for item in sources if item.path.lower().endswith(".py")]
    if python_sources:
        signals.stacks.add("python")
        scan_python(python_sources, signals)
    scan_web(sources, metadata, signals)
    # Retain obvious legacy stack hints without treating them as verified
    # per-file evidence. The stricter profile section uses scans above.
    stacks = sorted(signals.stacks)
    layers = [
        layer for layer, recognized in (
            ("frontend", bool(signals.stacks & {"html", "react", "vue"})),
            ("backend", bool(signals.stacks & {"fastapi", "express"})),
        ) if recognized
    ]
    roots: dict[str, int] = {}
    for location in paths:
        path = location.removeprefix(wrapper)
        root = path.split("/", 1)[0] if "/" in path else "."
        roots[root] = roots.get(root, 0) + 1
    root_rows = [{"path": name, "files": count} for name, count in sorted(roots.items())[:40]]
    if len(roots) > len(root_rows):
        signals.limit("STRUCTURE_LIMIT", "Some top-level directory entries were omitted.")
    features = _features(signals)
    entries = _entry_records(signals, set(paths))
    if metadata.get("mode") in {"service", "combined"} and metadata.get("can_run"):
        readiness = "SERVICE_REGISTERED"
        next_steps = ["VERIFY_ISOLATED_SERVICE_RUNNING", "APPROVE_INDEPENDENT_TEST_CASES"]
    elif metadata.get("mode") == "static" and metadata.get("can_run"):
        readiness = "STATIC_READY"
        next_steps = ["APPROVE_INDEPENDENT_TEST_CASES"]
    else:
        readiness = "BLOCKED"
        next_steps = ["PROVIDE_PREBUILT_OUTPUT_OR_REGISTER_AUTHORIZED_SERVICE", "APPROVE_INDEPENDENT_TEST_CASES"]
    technical_codes = {item["code"] for item in signals.limitations} - {
        "STATIC_ANALYSIS_ONLY", "NO_INDEPENDENT_ORACLE", "SERVICE_NOT_PROBED", "NON_APP_SOURCE_OMITTED",
    }
    if not stacks and not features:
        status = "UNKNOWN"
    elif technical_codes or signals._limited:
        status = "PARTIAL"
    else:
        status = "IDENTIFIED"
    return {
        "schema_version": SCHEMA_VERSION,
        "project_id": metadata["project_id"], "revision": metadata["revision"],
        "content_digest": metadata["content_digest"], "mode": metadata["mode"],
        "can_run": metadata["can_run"], "source_binding": metadata["source_binding"], "status": status,
        "execution_capabilities": {
            "strict_lane":"STRICT_SANDBOX","native_forms":"BLOCKED","credential_sessions":"BLOCKED",
            "isolated_api_lane":"APPROVED_API_REPLAY","owner_lane":"OWNER_TARGET",
            "owner_lane_status":"BLOCKED","owner_reason":"OWNER_ISOLATION_AND_INDEPENDENT_EXECUTOR_UNVERIFIED",
            "trigger_hints_only":True,
        },
        "stacks": stacks, "layers": layers,
        "structure": {"wrapper": wrapper.removesuffix("/") or None, "directories": root_rows,
                      "layout": "frontend_backend" if len(layers) == 2 else layers[0] if len(layers) == 1 else "unknown"},
        "pages": signals.pages, "api_endpoints": signals.api_endpoints, "http_calls": signals.http_calls,
        "forms": signals.forms, "controls": signals.controls, "components": signals.components,
        "data_models": signals.data_models, "dependencies": signals.dependencies, "features": features,
        "limitations": signals.limitations,
        "setup": {"readiness": readiness, "entry_candidates": entries, "port_candidates": signals.ports,
                  "next_steps": next_steps, "missing": list(metadata.get("missing") or []),
                  "selected_entry": entry, "service_probed": False, "commands_executed": False,
                  "artifacts": list((metadata.get("artifacts") or [])[:40])},
        "scan": {"snapshot_files": len(paths), "candidate_files": len(candidates),
                 "scanned_files": scanned_files, "scanned_bytes": scanned_bytes,
                 "skipped_files": len(candidates) - scanned_files + bad_encoding,
                 "non_app_files": sum(scope == "excluded_context" for scope in scopes.values()),
                 "generated_files": sum(scope == "generated_artifact" for scope in scopes.values()),
                 "budget_exhausted": exhausted or skipped_bytes > 0,
                 "verified_scope": "scanned_files_only"},
    }
