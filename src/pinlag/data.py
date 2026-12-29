"""Bundled advisory data and the lookup that turns a ref into per-advisory statuses."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field, replace
from functools import cache
from importlib import resources
from typing import Any

SCHEMA = 1
SHA = re.compile(r"[0-9a-fA-F]{40}", re.ASCII)
SHORT_SHA = re.compile(r"[0-9a-fA-F]{7,39}", re.ASCII)

AFFECTED = "affected"
NOT_AFFECTED = "not-affected"
DISPUTED = "disputed"
UNKNOWN = "unknown"

# One letter per advisory, in the order the action lists its advisories.
CODES = {"A": AFFECTED, "N": NOT_AFFECTED, "D": DISPUTED, "U": UNKNOWN}


@dataclass(frozen=True)
class Advisory:
    id: str
    severity: str
    summary: str
    range: str
    patched: str
    url: str
    cve: str | None = None
    published: str | None = None
    fix_commit: str | None = None
    in_global_database: bool | None = None
    note: str | None = None


@dataclass(frozen=True)
class Tag:
    name: str
    commit: str
    object: str | None  # annotated tag object, None for a lightweight tag
    kind: str  # "release", "moving" or "frozen"
    disputed: dict[str, str] = field(default_factory=dict)
    stated_fixed: tuple[str, ...] = ()  # advisories that name this tag as already fixed


@dataclass(frozen=True)
class Resolved:
    """What a ref points at, and whether each advisory covers it."""

    codes: str
    commit: str | None = None
    kind: str = "unresolved"  # tag kind, "commit", "tag-object", "branch" or "unresolved"
    reason: str | None = None  # why it is unresolved
    disputes: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class Action:
    name: str
    advisories: tuple[Advisory, ...]
    mapped: bool = True
    default_branch: str = "main"
    head: str | None = None
    tags: dict[str, Tag] = field(default_factory=dict)
    objects: dict[str, str] = field(default_factory=dict)  # tag object -> commit
    commits: dict[str, str] = field(default_factory=dict)  # default-branch commit -> codes

    def releases_of(self, commit: str) -> list[str]:
        return [t.name for t in self.tags.values() if t.kind == "release" and t.commit == commit]

    def unresolved(self, reason: str) -> Resolved:
        return Resolved("U" * len(self.advisories), reason=reason)

    def resolve(self, ref: str) -> Resolved:
        """Look a ref up. Whatever the data does not contain is unknown, never safe."""
        if SHA.fullmatch(ref):
            sha = ref.lower()
            commit = self.objects.get(sha, sha)
            if commit in self.commits:
                kind = "commit" if commit == sha else "tag-object"
                return Resolved(self.commits[commit], commit, kind)
            return self.unresolved(
                "this SHA is not a release tag or a default-branch commit in the data; it may be "
                "newer than the data, or come from another branch or a fork"
            )

        branch = ref.removeprefix("refs/heads/")
        name = ref.removeprefix("refs/tags/")
        tag = self.tags.get(name)
        if tag is not None:
            codes = "".join(
                "D" if a.id in tag.disputed else "N" if a.id in tag.stated_fixed else c
                for a, c in zip(self.advisories, self.commits[tag.commit], strict=True)
            )
            return Resolved(codes, tag.commit, tag.kind, disputes=tag.disputed)
        if branch == self.default_branch and self.head in self.commits:
            return Resolved(self.commits[self.head], self.head, "branch")
        if SHORT_SHA.fullmatch(ref):
            hits = [s for s in (*self.commits, *self.objects) if s.startswith(ref.lower())]
            hint = f"; the only known match is {hits[0]}" if len(hits) == 1 else ""
            return self.unresolved(
                "GitHub Actions requires the full 40-character SHA, not an abbreviated one" + hint
            )
        return self.unresolved(
            "no such tag in the data; it may be a branch, a typo, or a release newer than the data"
        )


@dataclass(frozen=True)
class Data:
    retrieved: str
    actions: dict[str, Action]  # keyed by lower-case owner/repo

    def get(self, name: str) -> Action | None:
        return self.actions.get(name.lower())

    def with_action(self, action: Action) -> Data:
        return replace(self, actions={**self.actions, action.name.lower(): action})


def parse(raw: dict[str, Any]) -> Data:
    if raw.get("schema") != SCHEMA:
        raise ValueError(f"unsupported data schema {raw.get('schema')!r}, expected {SCHEMA}")
    actions = {}
    for name, a in raw["actions"].items():
        tags = {}
        for tag, commit, obj in a.get("releases", ()):
            tags[tag] = Tag(tag, commit, obj, "release")
        for tag, t in a.get("tags", {}).items():
            tags[tag] = Tag(
                tag,
                t["commit"],
                t["object"],
                t["kind"],
                t.get("disputed", {}),
                tuple(t.get("stated_fixed", ())),
            )
        objects = {t.object: t.commit for t in tags.values() if t.object}
        objects.update({sha: commit for sha, _, commit in a.get("retired_tag_objects", ())})
        commits = {s: codes for codes, shas in a.get("commits", {}).items() for s in shas.split()}
        actions[name.lower()] = Action(
            name=name,
            advisories=tuple(Advisory(**adv) for adv in a["advisories"]),
            mapped=a["mapped"],
            default_branch=a.get("default_branch", "main"),
            head=a.get("head"),
            tags=tags,
            objects=objects,
            commits=commits,
        )
    return Data(raw["retrieved"], actions)


@cache
def load() -> Data:
    text = resources.files("pinlag").joinpath("data/pinlag.json").read_text(encoding="utf-8")
    return parse(json.loads(text))
