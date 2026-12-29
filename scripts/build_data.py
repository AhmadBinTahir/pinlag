"""Build the bundled data from local clones and scripts/sources.json.

    python scripts/build_data.py --fetch                # refresh sources.json (api.github.com)
    python scripts/build_data.py --clones DIR           # write the data files
    python scripts/build_data.py --clones DIR --check   # fail if the committed files differ

DIR holds one clone per mapped action, named <repo> or <repo>.git. Blobs are never read, so
`git clone --bare --filter=tree:0 URL` is enough.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import urllib.error
import urllib.request
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from pinlag.versions import in_range, parse_release  # noqa: E402

SOURCES = ROOT / "scripts" / "sources.json"
BUNDLED = ROOT / "src" / "pinlag" / "data" / "pinlag.json"
WEB = ROOT / "web" / "pinlag-data.json"

# Everything a person decided, as opposed to read from git or an advisory, is in RULES.
#
# frozen:     non-release tags expected to stay behind. The build stops if one moves.
# fix_commit: where the advisory's fix entered the default branch. Without an entry, the commit of
#             the first patched release is used, so an earlier commit that already had the fix is
#             reported as affected rather than the reverse.
# stated_fixed: advisory -> tags whose users the advisory says already have the fix.
# disputed:   advisory -> tag -> why the advisory text and the git history disagree.
RULES: dict[str, dict[str, Any]] = {
    "anthropics/claude-code-action": {
        "mapped": True,
        "frozen": {
            "beta": "28f83620103c48a57093dcc2837eec89e036bb9f",
            "v0": "28f83620103c48a57093dcc2837eec89e036bb9f",
        },
        # "Restore .claude/ and .mcp.json from PR base branch before CLI runs (#1066)", the only
        # commit between v1.0.73 and v1.0.74 apart from the release commit.
        "fix_commit": {"GHSA-8q5r-mmjf-575q": "9ddce40de8c1ab71fb6303a125fdad0968dc1312"},
        "stated_fixed": {"GHSA-8q5r-mmjf-575q": ["beta", "v0"]},
    },
    "google-github-actions/run-gemini-cli": {
        "mapped": True,
        "notes": {
            "GHSA-wpqr-6v78-jr5g": "The advisory also covers the Gemini CLI itself. The action "
            "installs the latest CLI unless gemini_cli_version is set; check that input too."
        },
    },
    "openai/codex-action": {"mapped": False},
}


class BuildError(Exception):
    pass


def git(repo: Path, *args: str) -> str:
    env = {**os.environ, "GIT_NO_LAZY_FETCH": "1"}
    done = subprocess.run(
        ["git", "-C", str(repo), *args], capture_output=True, text=True, encoding="utf-8", env=env
    )
    if done.returncode:
        raise BuildError(f"git {' '.join(args)}: {done.stderr.strip()}")
    return done.stdout


def ancestors(parents: dict[str, list[str]], start: str) -> set[str]:
    """`start` and everything reachable from it."""
    seen, stack = {start}, [start]
    while stack:
        for p in parents.get(stack.pop(), ()):
            if p not in seen:
                seen.add(p)
                stack.append(p)
    return seen


def descendants(parents: dict[str, list[str]], start: str) -> set[str]:
    """`start` and everything that contains it."""
    children = defaultdict(list)
    for commit, ps in parents.items():
        for p in ps:
            children[p].append(commit)
    return ancestors(children, start)


def build_action(
    repo: Path, rules: dict[str, Any], advisories: list[dict[str, Any]], retired: list[list[str]]
) -> dict[str, Any]:
    parents: dict[str, list[str]] = {}
    for line in git(repo, "rev-list", "--parents", "--all").splitlines():
        commit, *ps = line.split()
        parents[commit] = ps
    head = git(repo, "rev-parse", "HEAD").strip()
    branch = git(repo, "symbolic-ref", "--short", "HEAD").strip()
    main = ancestors(parents, head)

    releases: list[tuple[str, str, str | None]] = []
    others: dict[str, tuple[str, str | None]] = {}
    fmt = "%(refname:strip=2) %(objecttype) %(objectname) %(*objectname)"
    for line in git(repo, "for-each-ref", "refs/tags", f"--format={fmt}").splitlines():
        name, kind, sha, *peeled = line.split()
        commit, obj = (peeled[0], sha) if kind == "tag" else (sha, None)
        if commit not in main:
            raise BuildError(f"tag {name} is not on {branch}; decide how to report it")
        if name.startswith("v") and parse_release(name):
            releases.append((name, commit, obj))
        else:
            others[name] = (commit, obj)
    releases.sort(key=lambda r: parse_release(r[0]) or (0, 0, 0))
    commit_of = {name: commit for name, commit, _ in releases}
    latest = releases[-1][0]

    fixes = []
    for adv in advisories:
        patched = f"v{adv['patched'].removeprefix('v')}"
        if patched not in commit_of:
            raise BuildError(f"{adv['id']}: patched release {patched} has no tag")
        fix = rules.get("fix_commit", {}).get(adv["id"], commit_of[patched])
        fixed = descendants(parents, fix)
        for name, commit, _ in releases:
            covered = in_range(parse_release(name) or (0, 0, 0), adv["range"])
            if covered is None or covered == (commit in fixed):
                raise BuildError(f"{adv['id']}: range and git history disagree about {name}")
        fixes.append((fix, fixed))

    tags = {}
    for name, (commit, obj) in sorted(others.items()):
        if name in rules.get("frozen", {}):
            if rules["frozen"][name] != commit:
                raise BuildError(f"{name} was expected to be frozen but moved to {commit}")
            kind = "frozen"
        elif commit == commit_of[latest]:
            kind = "moving"
        else:
            raise BuildError(f"tag {name} neither follows {latest} nor is listed as frozen")
        disputed = {i: t[name] for i, t in rules.get("disputed", {}).items() if name in t}
        stated = [i for i, names in rules.get("stated_fixed", {}).items() if name in names]
        tag: dict[str, Any] = {"kind": kind, "commit": commit, "object": obj, "disputed": disputed}
        tags[name] = {**tag, "stated_fixed": stated} if stated else tag

    for sha, name, commit in retired:
        if commit not in main:
            raise BuildError(f"retired tag object {sha} ({name}) is not on {branch}")

    groups = defaultdict(list)
    for commit in sorted(main):
        groups["".join("N" if commit in fixed else "A" for _, fixed in fixes)].append(commit)

    return {
        "mapped": True,
        "default_branch": branch,
        "head": head,
        "latest_release": latest,
        "advisories": [
            {**a, "fix_commit": fix, "note": rules.get("notes", {}).get(a["id"])}
            for a, (fix, _) in zip(advisories, fixes, strict=True)
        ],
        "releases": [list(r) for r in releases],
        "tags": tags,
        "retired_tag_objects": sorted(retired),
        "commits": {codes: " ".join(shas) for codes, shas in sorted(groups.items())},
    }


def build(sources: dict[str, Any], clones: Path) -> dict[str, Any]:
    actions: dict[str, Any] = {}
    for name, rules in RULES.items():
        src = sources["actions"][name]
        if not rules["mapped"]:
            if src["advisories"]:
                raise BuildError(f"{name} now has advisories; map it")
            actions[name] = {"mapped": False, "advisories": []}
            continue
        base = name.split("/")[1]
        repo = next((p for p in (clones / f"{base}.git", clones / base) if p.exists()), None)
        if repo is None:
            raise BuildError(f"no clone of {name} in {clones}")
        actions[name] = build_action(
            repo, rules, src["advisories"], src.get("retired_tag_objects", [])
        )
    return {"schema": 1, "retrieved": sources["retrieved"], "actions": actions}


def export_web(data: dict[str, Any]) -> dict[str, Any]:
    """Flatten to `actions[lowercase name].refs[ref]` -> one status letter per advisory."""
    out: dict[str, Any] = {}
    for name, a in data["actions"].items():
        commits = {s: codes for codes, shas in a.get("commits", {}).items() for s in shas.split()}
        refs = dict(commits)
        for tag, commit, obj in a.get("releases", []):
            refs[tag] = commits[commit]
            if obj:
                refs[obj] = commits[commit]
        for tag, t in a.get("tags", {}).items():
            if t["object"]:
                refs[t["object"]] = commits[t["commit"]]
            refs[tag] = "".join(
                "D"
                if adv["id"] in t["disputed"]
                else "N"
                if adv["id"] in t.get("stated_fixed", ())
                else c
                for adv, c in zip(a["advisories"], commits[t["commit"]], strict=True)
            )
        for sha, _, commit in a.get("retired_tag_objects", []):
            refs[sha] = commits[commit]
        if a["mapped"]:
            refs[a["default_branch"]] = commits[a["head"]]
        out[name.lower()] = {
            "name": name,
            "mapped": a["mapped"],
            "latest_release": a.get("latest_release"),
            "advisories": a["advisories"],
            "disputed": {t: v["disputed"] for t, v in a.get("tags", {}).items() if v["disputed"]},
            "moving": [
                *(t for t, v in a.get("tags", {}).items() if v["kind"] == "moving"),
                *([a["default_branch"]] if a["mapped"] else []),
            ],
            "refs": refs,
        }
    return {
        "schema": data["schema"],
        "retrieved": data["retrieved"],
        "codes": {"A": "affected", "N": "not-affected", "D": "disputed"},
        "missing_ref": "unknown",
        "actions": out,
    }


def dump(data: dict[str, Any]) -> str:
    return json.dumps(data, separators=(",", ":"), ensure_ascii=True) + "\n"


def api(path: str) -> Any:
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "pinlag"}
    if token := os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN"):
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(f"https://api.github.com/{path}", headers=headers)
    with urllib.request.urlopen(request, timeout=30) as response:  # noqa: S310
        return json.load(response)


def fetch(old: dict[str, Any]) -> dict[str, Any]:
    """Refresh advisories and re-check every retired tag object against the API."""
    actions = {}
    for name in RULES:
        advisories = []
        for adv in api(f"repos/{name}/security-advisories?state=published&per_page=100"):
            ours = [
                v
                for v in adv["vulnerabilities"]
                if v["package"]["ecosystem"] == "actions"
                and v["package"]["name"].lower() == name.lower()
            ]
            if adv["withdrawn_at"] or not ours:
                continue
            if len(ours) > 1:
                raise BuildError(f"{adv['ghsa_id']} lists several ranges; extend the script")
            try:
                api(f"advisories/{adv['ghsa_id']}")
                in_global = True
            except urllib.error.HTTPError as e:
                if e.code != 404:
                    raise
                in_global = False
            advisories.append(
                {
                    "id": adv["ghsa_id"],
                    "cve": adv["cve_id"],
                    "severity": adv["severity"],
                    "summary": adv["summary"],
                    "range": ours[0]["vulnerable_version_range"],
                    "patched": ours[0]["patched_versions"],
                    "url": f"https://github.com/{name}/security/advisories/{adv['ghsa_id']}",
                    "in_global_database": in_global,
                    "published": adv["published_at"][:10],
                }
            )
        advisories.sort(key=lambda a: a["published"])
        retired = []
        for sha, *_ in old["actions"].get(name, {}).get("retired_tag_objects", []):
            obj = api(f"repos/{name}/git/tags/{sha}")
            if obj["object"]["type"] != "commit":
                raise BuildError(f"{sha} does not point at a commit")
            retired.append([sha, obj["tag"], obj["object"]["sha"]])
        actions[name] = {"advisories": advisories, "retired_tag_objects": retired}
    return {"retrieved": datetime.now(timezone.utc).date().isoformat(), "actions": actions}


def main() -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n")[0])
    parser.add_argument("--fetch", action="store_true", help="refresh scripts/sources.json")
    parser.add_argument("--clones", type=Path, help="directory holding the action clones")
    parser.add_argument("--check", action="store_true", help="compare instead of writing")
    args = parser.parse_args()
    if not (args.fetch or args.clones):
        parser.error("give --fetch, --clones DIR, or both")

    sources = json.loads(SOURCES.read_text(encoding="utf-8"))
    if args.fetch:
        sources = fetch(sources)
        SOURCES.write_text(json.dumps(sources, indent=1) + "\n", encoding="utf-8", newline="\n")
    if args.clones:
        data = build(sources, args.clones)
        for path, text in ((BUNDLED, dump(data)), (WEB, dump(export_web(data)))):
            if args.check:
                if path.read_text(encoding="utf-8") != text:
                    raise BuildError(f"{path.relative_to(ROOT)} does not match the generator")
            else:
                path.write_text(text, encoding="utf-8", newline="\n")
            print(f"{path.relative_to(ROOT)}: {len(text)} bytes")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except BuildError as e:
        sys.exit(f"error: {e}")
