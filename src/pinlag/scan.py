"""Find `uses:` references in workflow, action and lock files and report their exposure."""

from __future__ import annotations

import re
from collections.abc import Callable, Container, Iterator
from dataclasses import dataclass

import yaml

from .data import (
    AFFECTED,
    CODES,
    DISPUTED,
    NOT_AFFECTED,
    SHA,
    UNKNOWN,
    Action,
    Advisory,
    Data,
    Resolved,
    load,
)
from .versions import parse_release

MISMATCH = "mismatch"
INVALID = "invalid"
STATUSES = (AFFECTED, DISPUTED, UNKNOWN, MISMATCH, INVALID, NOT_AFFECTED)

LOCKFILE = "actions.lock"

Resolver = Callable[[Action, str], Resolved]

_USES = re.compile(r"([\w.-]+/[\w.-]+)((?:/[^@]*)?)(?:@(.*))?", re.ASCII | re.DOTALL)
# A comment counts as a version claim only if it starts with one: "# v1.2.3", "# tag: v1", "# beta".
_CLAIM = re.compile(
    r"[\s}\],]*\s#[#\s]*(?:(?:tag|pin|version)\s*[=:@]\s*)?"
    r"(v\d+(?:\.\d+){0,2}|\d+\.\d+\.\d+|beta)(?=$|[\s,;)]|\.(?:\s|$))",
    re.ASCII,
)
_LOCKED_COMMIT = re.compile(r"(?:sha1-)?([0-9a-fA-F]{40})", re.ASCII)


@dataclass(frozen=True)
class Finding:
    """One statement about one reference. `status` is exposure, not proof of exploitability."""

    file: str
    line: int
    column: int
    status: str
    message: str
    uses: str = ""
    action: str | None = None
    ref: str | None = None
    commit: str | None = None
    advisory: Advisory | None = None
    fix: str | None = None


@dataclass(frozen=True)
class _Use:
    value: str
    line: int
    column: int
    comment: str  # the rest of the source line after the value


def scan_text(
    text: str,
    filename: str,
    *,
    data: Data | None = None,
    resolve: Resolver = Action.resolve,
    locked: Container[str] = frozenset(),
    include_ok: bool = False,
) -> list[Finding]:
    """Scan one workflow, action.yml or actions.lock given as text.

    locked: lower-case `owner/repo@ref` keys that a lockfile resolves for this workflow. Those
    steps are skipped here because the commit that runs is the one reported from the lockfile.
    include_ok: also return a finding for references that no known advisory covers.
    """
    data = load() if data is None else data
    text = text.removeprefix("\ufeff")
    try:
        root = yaml.compose(text, Loader=yaml.SafeLoader)
    except yaml.MarkedYAMLError as e:
        mark = e.problem_mark or e.context_mark
        line, column = (mark.line + 1, mark.column + 1) if mark else (1, 1)
        return [Finding(filename, line, column, INVALID, f"not valid YAML: {e.problem}")]
    except (yaml.YAMLError, RecursionError) as e:
        why = "nested too deeply" if isinstance(e, RecursionError) else str(e).split("\n")[0]
        return [Finding(filename, 1, 1, INVALID, f"cannot be parsed: {why}")]

    if is_lockfile(filename):
        return _scan_lock(root, text, filename, data, resolve, include_ok)

    findings: list[Finding] = []
    seen: set[int] = set()
    for node, is_step in _uses_nodes(root):
        if id(node) in seen:  # an alias repeats the anchor's node; report it once, where it is
            continue
        seen.add(id(node))
        use = _use(node, text)
        if is_step and lock_key(use.value) in locked:
            continue
        findings += _check(use, filename, data, resolve, include_ok)
    return findings


def is_lockfile(filename: str) -> bool:
    return re.split(r"[\\/]", filename)[-1] == LOCKFILE


def lock_key(uses: str) -> str:
    return uses.strip().lower()


def locked_keys(lock_text: str, workflow: str) -> set[str]:
    """Keys the lockfile resolves for `workflow` (a path such as .github/workflows/ci.yml)."""
    try:
        root = yaml.compose(lock_text.removeprefix("\ufeff"), Loader=yaml.SafeLoader)
    except (yaml.YAMLError, RecursionError):
        return set()  # scan_text reports the broken lockfile itself
    resolved = {k.value for deps in _values(root, "dependencies") for k, _ in _pairs(deps)}
    return {
        lock_key(item.value)
        for workflows in _values(root, "workflows")
        for key, items in _pairs(workflows)
        if key.value == workflow
        for item in _items(items)
        if isinstance(item, yaml.ScalarNode) and item.value in resolved
    }


# --- YAML nodes. Working on nodes keeps line numbers and avoids building any Python object.


def _pairs(node: yaml.Node | None) -> Iterator[tuple[yaml.ScalarNode, yaml.Node]]:
    if isinstance(node, yaml.MappingNode):
        for key, value in node.value:
            if isinstance(key, yaml.ScalarNode):
                yield key, value


def _items(node: yaml.Node) -> list[yaml.Node]:
    return node.value if isinstance(node, yaml.SequenceNode) else []


def _values(node: yaml.Node | None, name: str) -> Iterator[yaml.Node]:
    return (value for key, value in _pairs(node) if key.value == name)


def _uses_nodes(root: yaml.Node | None) -> Iterator[tuple[yaml.ScalarNode, bool]]:
    """Yield (node, is_step) for every place GitHub reads `uses`, and nowhere else."""
    holders = [job for jobs in _values(root, "jobs") for _, job in _pairs(jobs)]
    for job in holders:
        for value in _values(job, "uses"):
            if isinstance(value, yaml.ScalarNode):
                yield value, False
    holders += _values(root, "runs")
    for holder in holders:
        for steps in _values(holder, "steps"):
            for step in _items(steps):
                for value in _values(step, "uses"):
                    if isinstance(value, yaml.ScalarNode):
                        yield value, True


def _use(node: yaml.ScalarNode, text: str) -> _Use:
    end = node.end_mark.index
    comment = "" if node.style in ("|", ">") else re.split(r"[\r\n]", text[end:], maxsplit=1)[0]
    return _Use(node.value.strip(), node.start_mark.line + 1, node.start_mark.column + 1, comment)


# --- Judging one reference.


def _check(
    use: _Use,
    filename: str,
    data: Data,
    resolve: Resolver,
    include_ok: bool,
    locked_commit: str | None = None,
) -> list[Finding]:
    m = _USES.fullmatch(use.value)
    if m is None:
        if "${{" in use.value.partition("@")[0]:
            message = "the action name is an expression, so it cannot be checked"
            return [Finding(filename, use.line, use.column, UNKNOWN, message, use.value)]
        return []  # local path, docker image, or not a reference GitHub accepts
    action = data.get(m[1])
    if action is None:
        return []
    subpath, ref = m[2].strip("/"), m[3]

    def finding(
        status: str, message: str, adv: Advisory | None = None, commit: str | None = None
    ) -> Finding:
        return Finding(
            filename, use.line, use.column, status, message, use.value, action.name, ref, commit,
            adv, _fix(action, subpath) if status in (AFFECTED, DISPUTED) else None,
        )  # fmt: skip

    if not action.advisories:
        note = f"no advisories known for {action.name} as of {data.retrieved}"
        return [finding(NOT_AFFECTED, note)] if include_ok else []
    if not ref:
        return [finding(UNKNOWN, "no version given; GitHub requires owner/repo@ref")]
    if "${{" in ref:
        return [finding(UNKNOWN, "the version is an expression, so it cannot be checked")]

    target = locked_commit or ref
    resolved = resolve(action, target)
    findings = []
    where = _describe(action, target, resolved)
    if locked_commit:
        where = f"locked to {where}"
    undecided = []
    for adv, code in zip(action.advisories, resolved.codes, strict=True):
        status = CODES[code]
        if status == UNKNOWN:
            undecided.append(adv.id)
        elif status == NOT_AFFECTED:
            if include_ok:
                message = f"{where} is not in the affected range of {adv.id} ({adv.range})"
                if resolved.kind in ("moving", "branch"):
                    message += f"; it moves, so this holds as of {data.retrieved}"
                findings.append(finding(status, message, adv, resolved.commit))
        elif subpath:
            message = (
                f"{where} is in the affected range of {adv.id} ({adv.range}), but the advisory "
                f"does not say whether it applies to {subpath}"
            )
            findings.append(finding(UNKNOWN, message, adv, resolved.commit))
        else:
            findings.append(
                finding(
                    status,
                    _exposed(adv, status, where, target, resolved),
                    adv,
                    resolved.commit,
                )
            )
    if undecided:
        reason = resolved.reason or "the affected range could not be evaluated"
        message = f"cannot tell whether {', '.join(undecided)} applies: {reason}"
        findings.append(finding(UNKNOWN, message, commit=resolved.commit))
    if locked_commit is None and SHA.fullmatch(ref):
        problem = _comment_problem(action, use.comment, resolved)
        if problem:
            findings.append(finding(MISMATCH, problem, commit=resolved.commit))
    return findings


def _describe(action: Action, ref: str, resolved: Resolved) -> str:
    releases = action.releases_of(resolved.commit) if resolved.commit else []
    if resolved.kind == "frozen" and releases:
        return f"{ref} (a tag left at {releases[-1]})"
    if not SHA.fullmatch(ref):
        return ref
    what = " = ".join(releases) if releases else "unreleased commit"
    if resolved.kind == "tag-object":
        what = f"tag object for {what}"
    return f"{ref[:12]} ({what})"


def _exposed(adv: Advisory, status: str, where: str, ref: str, resolved: Resolved) -> str:
    cve = f", {adv.cve}" if adv.cve else ""
    if status == DISPUTED:
        why = resolved.disputes.get(adv.id, "sources disagree")
        return f"{where} may be covered by {adv.id} ({adv.severity}{cve}): {why}"
    message = f"{where} is covered by {adv.id} ({adv.severity}{cve}): {adv.summary}."
    if adv.patched:
        message += f" Fixed in {adv.patched}."
    if SHA.fullmatch(ref):
        message += " GitHub documents that Dependabot does not alert on SHA-pinned actions."
    elif adv.in_global_database is False:
        message += " The advisory was not in the global GitHub Advisory Database when retrieved."
    if adv.note:
        message += f" {adv.note}"
    return message


def _fix(action: Action, subpath: str) -> str | None:
    releases = [t for t in action.tags.values() if t.kind == "release"]
    if not releases:
        return None
    latest = max(releases, key=lambda t: parse_release(t.name) or (0, 0, 0))
    path = f"/{subpath}" if subpath else ""
    return f"{action.name}{path}@{latest.commit} # {latest.name}"


def _comment_problem(action: Action, comment: str, resolved: Resolved) -> str | None:
    m = _CLAIM.match(comment)
    if m is None:
        return None
    claim = m[1]
    if resolved.commit is None:
        return f"the comment says {claim}, but the SHA is not known to be any release"
    releases = action.releases_of(resolved.commit)
    wanted = claim if claim.startswith(("v", "beta")) else f"v{claim}"
    if any(r == wanted or r.startswith(f"{wanted}.") for r in releases):
        return None
    tag = action.tags.get(wanted)
    if tag is not None and tag.commit == resolved.commit:
        return None
    if tag is not None and tag.kind != "release":
        # Moving and once-moving tags pointed at many commits; only a wrong major is a conflict.
        majors = {r.split(".")[0] for r in releases}
        if not majors or wanted in majors or (wanted == "beta" and "v0" in majors):
            return None
    actual = " = ".join(releases) if releases else "a commit that no release tag points at"
    return f"the comment says {claim}, but the SHA is {actual}"


# --- actions.lock (https://docs.github.com/en/actions/concepts/security/workflow-dependency-lockfiles)


def _scan_lock(
    root: yaml.Node | None,
    text: str,
    filename: str,
    data: Data,
    resolve: Resolver,
    include_ok: bool,
) -> list[Finding]:
    findings = []
    for deps in _values(root, "dependencies"):
        for key, entry in _pairs(deps):
            use = _use(key, text)
            m = _USES.fullmatch(use.value)
            if m is None or data.get(m[1]) is None:
                continue
            commits = [v.value for v in _values(entry, "commit") if isinstance(v, yaml.ScalarNode)]
            sha = _LOCKED_COMMIT.fullmatch(commits[0]) if len(commits) == 1 else None
            if sha is None:
                message = "the lockfile entry has no commit in a form pinlag understands"
                findings.append(
                    Finding(filename, use.line, use.column, UNKNOWN, message, use.value)
                )
                continue
            findings += _check(use, filename, data, resolve, include_ok, sha[1].lower())
    return findings
