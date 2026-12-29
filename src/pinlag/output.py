"""Render findings. Every value that came from a scanned file is untrusted text."""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Callable, Sequence
from dataclasses import asdict
from typing import Any
from urllib.parse import quote

from ._version import __version__
from .data import AFFECTED, DISPUTED, NOT_AFFECTED, UNKNOWN
from .scan import INVALID, MISMATCH, STATUSES, Finding

CAVEAT = "Findings state exposure to a published advisory, not proven exploitability."

_RULES = {
    AFFECTED: "Reference is covered by a security advisory",
    DISPUTED: "Advisory and git history disagree about this reference",
    UNKNOWN: "Exposure of this reference cannot be determined",
    MISMATCH: "Version comment does not match the pinned SHA",
    INVALID: "File cannot be parsed, so it was not checked",
    NOT_AFFECTED: "No known advisory covers this reference",
}


def level(f: Finding) -> str:
    """error, warning or note: the SARIF level names, also used for GitHub annotations."""
    if f.status == AFFECTED:
        severe = f.advisory is not None and f.advisory.severity in ("high", "critical")
        return "error" if severe else "warning"
    if f.status == INVALID:
        return "error"
    return "warning" if f.status in (DISPUTED, MISMATCH) else "note"


def _clean(text: str) -> str:
    """Escape control and other unprintable characters so a ref cannot drive a terminal."""
    return "".join(c if c.isprintable() else c.encode("unicode_escape").decode() for c in text)


def render_text(findings: Sequence[Finding], files: int, retrieved: str) -> str:
    out = []
    for f in findings:
        out.append(f"{_clean(f.file)}:{f.line}:{f.column}: {f.status}: {_clean(f.message)}")
        if f.uses:
            out.append(f"    uses: {_clean(f.uses)}")
        if f.advisory:
            out.append(f"    see:  {f.advisory.url}")
        if f.fix:
            out.append(f"    fix:  {f.fix}")
        out.append("")
    counts = Counter(f.status for f in findings)
    summary = ", ".join(f"{counts[s]} {s}" for s in STATUSES if counts[s]) or "no findings"
    out.append(f"{files} file{'' if files == 1 else 's'} scanned: {summary}. Data: {retrieved}.")
    if findings:
        out.append(CAVEAT)
    return "\n".join(out)


def render_json(findings: Sequence[Finding], files: int, retrieved: str) -> str:
    return json.dumps(
        {
            "tool": "pinlag",
            "version": __version__,
            "data_retrieved": retrieved,
            "files_scanned": files,
            "note": CAVEAT,
            "findings": [asdict(f) for f in findings],
        },
        indent=2,
    )


def render_sarif(findings: Sequence[Finding], files: int, retrieved: str) -> str:
    rules: dict[str, dict[str, Any]] = {}
    results = []
    for f in findings:
        rule_id = f"pinlag/{f.status}"
        rule: dict[str, Any] = {"shortDescription": {"text": _RULES[f.status]}}
        if f.advisory:
            rule_id += f"/{f.advisory.id}"
            rule = {
                "shortDescription": {"text": f"{_RULES[f.status]}: {f.advisory.id}"},
                "fullDescription": {"text": f.advisory.summary},
                "helpUri": f.advisory.url,
            }
        rules.setdefault(rule_id, {"id": rule_id, "help": {"text": CAVEAT}, **rule})
        message = _clean(f.message) + (f" Suggested reference: {f.fix}" if f.fix else "")
        path = f.file.replace("\\", "/")
        results.append(
            {
                "ruleId": rule_id,
                "ruleIndex": list(rules).index(rule_id),
                "level": level(f),
                "message": {"text": message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": quote(path, safe="/:")},
                            "region": {"startLine": f.line, "startColumn": f.column},
                        }
                    }
                ],
            }
        )
    driver = {"name": "pinlag", "version": __version__, "rules": list(rules.values())}
    return json.dumps(
        {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {"driver": driver},
                    "columnKind": "unicodeCodePoints",
                    "properties": {"filesScanned": files, "dataRetrieved": retrieved},
                    "results": results,
                }
            ],
        },
        indent=2,
    )


def render_github(findings: Sequence[Finding], files: int, retrieved: str) -> str:
    """Workflow commands. Newlines and separators are escaped so a ref cannot add a command."""

    def data(s: str) -> str:
        return _clean(s).replace("%", "%25")

    def prop(s: str) -> str:
        return data(s).replace(":", "%3A").replace(",", "%2C")

    out = []
    for f in findings:
        title = f"pinlag: {f.status}" + (f" ({f.advisory.id})" if f.advisory else "")
        message = f.message + (f" Suggested reference: {f.fix}" if f.fix else "")
        kind = {"note": "notice"}.get(level(f), level(f))
        out.append(
            f"::{kind} file={prop(f.file)},line={f.line},col={f.column},title={prop(title)}"
            f"::{data(message)}"
        )
    out.append(f"pinlag: {files} file(s) scanned, {len(findings)} finding(s). Data: {retrieved}.")
    return "\n".join(out)


RENDERERS: dict[str, Callable[[Sequence[Finding], int, str], str]] = {
    "text": render_text,
    "json": render_json,
    "sarif": render_sarif,
    "github": render_github,
}
