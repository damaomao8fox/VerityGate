"""Process-local injection boundary for a qualified, separately isolated owner runner.

The CLI creates the application without these bindings. No HTTP input,
project metadata, model output or environment flag can construct them.
The concrete registries themselves verify independently enrolled owner and
readback evidence; a factory is not an isolation attestation.
"""
from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from typing import Callable, Any


@dataclass(frozen=True)
class OwnerBindings:
    owner_runtime: Any
    readback_registry: Any
    reader_ref_for: Callable[[dict], str]

    def __post_init__(self):
        from .owner_target import OwnerTargetRuntime
        from .independent_readback import OperationReadbackRegistry
        if (type(self.owner_runtime) is not OwnerTargetRuntime or
                type(self.readback_registry) is not OperationReadbackRegistry or
                not callable(self.reader_ref_for)):
            raise TypeError("Trusted owner execution requires concrete local registries")


_current: ContextVar[OwnerBindings | None] = ContextVar("qualified_owner_bindings",default=None)


def current_owner_bindings() -> OwnerBindings | None:
    """Only local app construction establishes this context; no public setter."""
    return _current.get()


@contextmanager
def owner_bindings_scope(bindings: OwnerBindings | None):
    if bindings is not None and type(bindings) is not OwnerBindings:
        raise TypeError("Invalid trusted owner binding")
    token=_current.set(bindings)
    try:
        yield
    finally:
        _current.reset(token)
