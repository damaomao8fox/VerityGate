"""Conservative primitives for the read-only project profiler.

Everything originating in a source file is treated as data. No source snippets,
configuration values, request contents or shell commands are copied through.
"""
from __future__ import annotations

import bisect
import re
from dataclasses import dataclass, field
from typing import Any

METHODS = frozenset({"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"})
MAX_ROWS = 80
MAX_FIELDS = 20
_SIMPLE_NAME = re.compile(r"[A-Za-z_$][A-Za-z0-9_$.-]{0,63}\Z")
_PATH_PART = re.compile(
    r"(?:[A-Za-z0-9._~-]{1,64}|:[A-Za-z_][A-Za-z0-9_]{0,39}|"
    r"\{[A-Za-z_][A-Za-z0-9_]{0,39}(?::(?:path|int|str|uuid|float))?\})\Z"
)
# Never publish literal URL credentials, queries, fragments, or high-entropy
# tokens. Template segments audited by the caller are left as templates.
_ENTROPY_LIKE = re.compile(r"(?:[A-Fa-f0-9]{20,}|[A-Za-z0-9_-]{36,})\Z")
_DEP_NAME = re.compile(r"(?:@[a-zA-Z0-9_.-]{1,48}/)?[A-Za-z0-9_.-]{1,64}\Z")


def identifier(value: Any) -> str | None:
    if isinstance(value, str) and _SIMPLE_NAME.fullmatch(value) and not _ENTROPY_LIKE.fullmatch(value):
        return value
    return None


def dependency_name(value: Any) -> str | None:
    if isinstance(value, str) and _DEP_NAME.fullmatch(value) and not _ENTROPY_LIKE.fullmatch(value):
        return value
    return None


def route_path(value: Any, *, allow_empty: bool = False) -> str | None:
    if not isinstance(value, str) or len(value) > 180:
        return None
    if allow_empty and value == "":
        return value
    if not value.startswith("/") or "//" in value:
        return None
    parts = value[1:].removesuffix("/").split("/")
    if value == "/":
        return value
    if len(parts) > 16 or any(
        part in {".", ".."} or not _PATH_PART.fullmatch(part) or _ENTROPY_LIKE.fullmatch(part)
        for part in parts
    ):
        return None
    return value


def join_route(base: str, tail: str) -> str | None:
    if not base:
        return route_path(tail)
    return route_path(base.rstrip("/") + tail)


def safe_method(value: Any) -> str | None:
    if isinstance(value, str) and len(value) < 10 and value.upper() in METHODS:
        return value.upper()
    return None


def port_number(value: Any) -> int | None:
    return value if type(value) is int and 1 <= value <= 65535 else None


@dataclass
class Source:
    path: str
    sha256: str
    text: str
    starts: list[int] = field(init=False, repr=False)

    def __post_init__(self) -> None:
        self.starts = [0] + [match.end() for match in re.finditer("\n", self.text)]

    def line(self, index: int) -> int:
        return bisect.bisect_right(self.starts, index)

    def ref(self, line: int = 1) -> dict[str, Any]:
        return {"source_path": self.path, "line": line, "source_sha256": self.sha256}


@dataclass
class Signals:
    stacks: set[str] = field(default_factory=set)
    pages: list[dict[str, Any]] = field(default_factory=list)
    forms: list[dict[str, Any]] = field(default_factory=list)
    controls: list[dict[str, Any]] = field(default_factory=list)
    api_endpoints: list[dict[str, Any]] = field(default_factory=list)
    http_calls: list[dict[str, Any]] = field(default_factory=list)
    components: list[dict[str, Any]] = field(default_factory=list)
    data_models: list[dict[str, Any]] = field(default_factory=list)
    dependencies: list[dict[str, Any]] = field(default_factory=list)
    entries: list[dict[str, Any]] = field(default_factory=list)
    ports: list[dict[str, Any]] = field(default_factory=list)
    limitations: list[dict[str, str]] = field(default_factory=list)
    # Keep both list sizes and key memory bounded even when an input contains
    # unusually many apparent declarations.
    _keys: dict[str, set[tuple[Any, ...]]] = field(default_factory=dict, repr=False)
    _limited: set[str] = field(default_factory=set, repr=False)

    def add(self, section: str, key: tuple[Any, ...], value: dict[str, Any]) -> None:
        rows = getattr(self, section)
        if len(rows) >= MAX_ROWS:
            if section not in self._limited:
                self._limited.add(section)
                self.limit("SIGNAL_LIMIT", f"The {section} inventory is capped; omitted candidates are unknown.")
            return
        keys = self._keys.setdefault(section, set())
        if key not in keys:
            keys.add(key)
            rows.append(value)

    def limit(self, code: str, detail: str, source_path: str | None = None) -> None:
        if len(self.limitations) >= MAX_ROWS:
            self._limited.add("limitations")
            return
        key = (code, source_path)
        keys = self._keys.setdefault("limitations", set())
        if key not in keys:
            keys.add(key)
            value = {"code": code, "detail": detail}
            if source_path is not None:
                value["source_path"] = source_path
            self.limitations.append(value)
