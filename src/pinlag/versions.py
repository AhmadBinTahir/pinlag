"""Release-version parsing and the advisory range syntax GitHub publishes."""

from __future__ import annotations

import operator
import re
from collections.abc import Callable

Version = tuple[int, int, int]

_RELEASE = re.compile(r"v?(\d{1,9})\.(\d{1,9})\.(\d{1,9})", re.ASCII)
_CLAUSE = re.compile(r"(<=|>=|<|>|=)\s*(\S+)")
_OPS: dict[str, Callable[[Version, Version], bool]] = {
    "<": operator.lt,
    "<=": operator.le,
    ">": operator.gt,
    ">=": operator.ge,
    "=": operator.eq,
}


def parse_release(text: str) -> Version | None:
    """Parse ``v1.2.3`` or ``1.2.3``; anything else (``v1``, ``1.2.3-rc1``) is None."""
    m = _RELEASE.fullmatch(text)
    return (int(m[1]), int(m[2]), int(m[3])) if m else None


def in_range(version: Version, expression: str) -> bool | None:
    """Evaluate e.g. ``>= 1.0.0, < 1.0.74``. None means the syntax is not understood."""
    result = True
    for clause in expression.split(","):
        m = _CLAUSE.fullmatch(clause.strip())
        bound = parse_release(m[2]) if m else None
        if m is None or bound is None:
            return None
        result = result and _OPS[m[1]](version, bound)
    return result
