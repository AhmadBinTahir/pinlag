"""Optional refresh of the bundled data. Talks to api.github.com and nothing else."""

from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import replace
from datetime import datetime, timezone
from http.client import HTTPException, HTTPMessage
from typing import IO, Any

from .data import SHA, SHORT_SHA, Action, Advisory, Data, Resolved, Tag
from .versions import in_range, parse_release

API = "https://api.github.com/"
_PAGE = 100
_SAFE_REF = re.compile(r"[\w.\-/]+", re.ASCII)

Get = Callable[[str], Any]  # path -> decoded JSON, or None for 404


class OnlineError(Exception):
    """GitHub could not be asked, so the result would silently be the offline one."""


class _SameHost(urllib.request.HTTPRedirectHandler):
    def redirect_request(
        self, req: urllib.request.Request, fp: IO[bytes], code: int, msg: str,
        headers: HTTPMessage, newurl: str,
    ) -> urllib.request.Request | None:  # fmt: skip
        if not newurl.startswith(API):
            raise OnlineError("GitHub redirected to another host; refusing to follow")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def http_get(path: str) -> Any:
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "pinlag"}
    if token := os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN"):
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(API + path, headers=headers)  # noqa: S310
    try:
        with urllib.request.build_opener(_SameHost).open(request, timeout=30) as response:
            return json.load(response)
    except urllib.error.HTTPError as e:
        if e.code in (404, 422):  # 422: not a valid object name in that repository
            return None
        hint = "; set GITHUB_TOKEN for a higher rate limit" if e.code in (403, 429) else ""
        raise OnlineError(f"GET /{path}: HTTP {e.code}{hint}") from e
    except (OSError, ValueError, HTTPException) as e:
        raise OnlineError(f"GET /{path}: {e}") from e


class Online:
    def __init__(self, get: Get = http_get) -> None:
        self._get = get
        self._resolved: dict[tuple[str, str], Resolved] = {}

    # --- refresh: advisories, tags and the default branch

    def refresh(self, data: Data) -> Data:
        for action in list(data.actions.values()):
            data = data.with_action(self._refresh_action(action))
        return replace(data, retrieved=datetime.now(timezone.utc).date().isoformat())

    def _refresh_action(self, action: Action) -> Action:
        advisories = self._advisories(action)
        if not advisories:
            return replace(action, advisories=())

        tags = dict(action.tags)
        for name, commit in self._tags(action.name):
            old = tags.get(name)
            if old is None or old.commit != commit:
                kind = "release" if name.startswith("v") and parse_release(name) else "moving"
                tags[name] = Tag(name, commit, None, kind)

        ref = self._get(f"repos/{action.name}/git/ref/heads/{action.default_branch}")
        head = ref["object"]["sha"] if ref else None

        unchanged = {a: i for i, a in enumerate(action.advisories)}
        versions: dict[str, list[str]] = {}
        for tag in tags.values():
            if tag.kind == "release":
                versions.setdefault(tag.commit, []).append(tag.name)
        commits = {}
        wanted = {*action.commits, *(t.commit for t in tags.values()), *([head] if head else [])}
        for commit in wanted:
            old_codes = action.commits.get(commit)
            commits[commit] = "".join(
                old_codes[unchanged[adv]]
                if old_codes and adv in unchanged
                else _by_version(versions.get(commit, []), adv)
                for adv in advisories
            )
        return replace(
            action, advisories=advisories, mapped=True, tags=tags, head=head, commits=commits
        )

    def _advisories(self, action: Action) -> tuple[Advisory, ...]:
        found = self._get(
            f"repos/{action.name}/security-advisories?state=published&per_page={_PAGE}"
        )
        if found is None:
            raise OnlineError(f"{action.name}: advisories not found")
        known = {(a.id, a.range): a for a in action.advisories}
        result = []
        for adv in found:
            if adv.get("withdrawn_at"):
                continue
            for v in adv["vulnerabilities"]:
                package = v["package"]
                if package["ecosystem"] != "actions":
                    continue
                if (package["name"] or "").lower() != action.name.lower():
                    continue
                span = v["vulnerable_version_range"] or ""
                result.append(
                    known.get((adv["ghsa_id"], span))
                    or Advisory(
                        id=adv["ghsa_id"],
                        severity=adv["severity"] or "unknown",
                        summary=adv["summary"],
                        range=span,
                        patched=v["patched_versions"] or "",
                        url=f"https://github.com/{action.name}/security/advisories/{adv['ghsa_id']}",
                        cve=adv["cve_id"],
                        published=(adv["published_at"] or "")[:10] or None,
                    )
                )
        return tuple(sorted(result, key=lambda a: (a.published or "", a.id)))

    def _tags(self, repo: str) -> list[tuple[str, str]]:
        tags: list[tuple[str, str]] = []
        page = 1
        while True:
            batch = self._get(f"repos/{repo}/tags?per_page={_PAGE}&page={page}") or []
            tags += [(t["name"], t["commit"]["sha"]) for t in batch]
            if len(batch) < _PAGE:
                return tags
            page += 1

    # --- resolve: one ref the data cannot decide

    def resolve(self, action: Action, ref: str) -> Resolved:
        local = action.resolve(ref)
        if "U" not in local.codes:
            return local
        key = (action.name, ref)
        if key not in self._resolved:
            self._resolved[key] = self._resolve(action, ref, local)
        return self._resolved[key]

    def _resolve(self, action: Action, ref: str, local: Resolved) -> Resolved:
        commit, kind = local.commit, local.kind
        if commit is None and SHA.fullmatch(ref):
            obj = self._get(f"repos/{action.name}/git/tags/{ref.lower()}")
            commit = obj["object"]["sha"] if obj else ref.lower()
            kind = "tag-object" if obj else "commit"
        elif commit is None:
            name = ref.removeprefix("refs/tags/")
            if SHORT_SHA.fullmatch(ref) or not _SAFE_REF.fullmatch(name) or ".." in name:
                return local
            found = self._get(f"repos/{action.name}/git/ref/tags/{urllib.parse.quote(name)}")
            if not found:
                return local
            commit, kind = found["object"]["sha"], "moving"
            if found["object"]["type"] == "tag":
                commit = self._get(f"repos/{action.name}/git/tags/{commit}")["object"]["sha"]

        base = action.commits.get(commit, "U" * len(action.advisories))
        if "U" in base and not self._contains(action, commit, action.default_branch):
            return replace(
                local,
                reason=f"commit {commit[:12]} is not on the {action.default_branch} branch; "
                "it may come from another branch or a fork",
            )
        codes = ""
        for adv, code in zip(action.advisories, base, strict=True):
            if code == "U":
                patched = action.tags.get(f"v{adv.patched.removeprefix('v')}")
                fix = adv.fix_commit or (patched.commit if patched else None)
                if fix:
                    code = "N" if self._contains(action, fix, commit) else "A"
            codes += code
        return Resolved(codes, commit, kind, disputes=local.disputes)

    def _contains(self, action: Action, ancestor: str, descendant: str) -> bool:
        """True if `ancestor` is `descendant` or reachable from it."""
        found = self._get(
            f"repos/{action.name}/compare/{ancestor}...{descendant}?per_page=1&page=2"
        )
        return bool(found) and found["status"] in ("ahead", "identical")


def _by_version(names: list[str], adv: Advisory) -> str:
    covered = [in_range(v, adv.range) for v in map(parse_release, names) if v]
    if not covered or None in covered:
        return "U"
    return "A" if any(covered) else "N"
