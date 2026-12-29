"""The bundled data must obey the generator's rules, and the generator must obey git."""

import copy
import importlib.util
import json
import os
import re
import subprocess
from pathlib import Path
from typing import Any

import pytest

from pinlag.data import SHA, load, parse
from pinlag.versions import in_range, parse_release

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("build_data", ROOT / "scripts" / "build_data.py")
assert spec and spec.loader
gen = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gen)

RAW = json.loads(gen.BUNDLED.read_text(encoding="utf-8"))
SOURCES = json.loads(gen.SOURCES.read_text(encoding="utf-8"))
MAPPED = [name for name, rules in gen.RULES.items() if rules["mapped"]]


def test_bundle_matches_sources_and_web_export() -> None:
    assert RAW["retrieved"] == SOURCES["retrieved"]
    assert set(RAW["actions"]) == set(gen.RULES) == set(SOURCES["actions"])
    for name, action in RAW["actions"].items():
        src = SOURCES["actions"][name]
        stripped = [
            {k: v for k, v in a.items() if k not in ("fix_commit", "note")}
            for a in action["advisories"]
        ]
        assert stripped == src["advisories"]
        assert action.get("retired_tag_objects", []) == src["retired_tag_objects"]
    assert gen.WEB.read_text(encoding="utf-8") == gen.dump(gen.export_web(RAW))
    assert gen.BUNDLED.read_text(encoding="utf-8") == gen.dump(RAW)


@pytest.mark.parametrize("name", MAPPED)
def test_bundle_obeys_rules(name: str) -> None:
    rules, raw, action = gen.RULES[name], RAW["actions"][name], load().actions[name]
    every = [s for shas in raw["commits"].values() for s in shas.split()]
    assert len(every) == len(set(every)) == len(action.commits)
    assert all(SHA.fullmatch(s) for s in (*every, *action.objects))
    assert not set(every) & set(action.objects)

    latest = action.tags[raw["latest_release"]]
    for i, adv in enumerate(action.advisories):
        patched = action.tags[f"v{adv.patched}"].commit
        assert adv.fix_commit == rules.get("fix_commit", {}).get(adv.id, patched)
        assert action.commits[adv.fix_commit][i] == "N"
        for tag in action.tags.values():
            version = parse_release(tag.name)
            if version:
                covered = in_range(version, adv.range)
                assert action.commits[tag.commit][i] == ("A" if covered else "N"), tag.name
    for tag in action.tags.values():
        if tag.name in rules.get("frozen", {}):
            assert (tag.kind, tag.commit) == ("frozen", rules["frozen"][tag.name])
        elif parse_release(tag.name):
            assert tag.kind == "release"
        else:
            assert (tag.kind, tag.commit) == ("moving", latest.commit)
        if tag.object:
            assert action.objects[tag.object] == tag.commit
    assert all(commit in action.commits for commit in action.objects.values())


def test_web_lookup_agrees_with_the_library() -> None:
    web = json.loads(gen.WEB.read_text(encoding="utf-8"))
    for name in MAPPED:
        action = load().actions[name]
        refs = web["actions"][name]["refs"]
        assert set(refs) == {*action.tags, *action.objects, *action.commits, "main"}
        assert all(action.resolve(ref).codes == codes for ref, codes in refs.items())


def test_unsupported_schema_is_refused() -> None:
    with pytest.raises(ValueError, match="schema"):
        parse({**RAW, "schema": 99})


@pytest.mark.parametrize(
    ("version", "expression", "expected"),
    [
        ("1.0.9", "< 1.0.74", True),  # numeric, not lexical
        ("1.0.74", "< 1.0.74", False),
        ("1.0.74", "<= 1.0.74", True),
        ("1.0.5", ">= 1.0.0, < 1.0.6", True),
        ("0.9.0", ">= 1.0.0, < 1.0.6", False),
        ("1.0.5", "= 1.0.5", True),
        ("1.0.5", "~> 1.0", None),
        ("1.0.5", "", None),
        ("1.0.5", "< 1.0.6 || > 2", None),
    ],
)
def test_ranges(version: str, expression: str, expected: bool | None) -> None:
    parsed = parse_release(version)
    assert parsed
    assert in_range(parsed, expression) is expected


# --- the generator, run on a small real repository


def _git(repo: Path, *args: str) -> str:
    env = {
        **{k: v for k, v in os.environ.items() if not k.startswith("GIT_")},
        **{f"GIT_{w}_{k}": "t" for w in ("AUTHOR", "COMMITTER") for k in ("NAME", "EMAIL")},
        "GIT_CONFIG_GLOBAL": os.devnull,
    }
    done = subprocess.run(
        ["git", "-C", str(repo), *args], check=True, capture_output=True, text=True, env=env
    )
    return done.stdout.strip()


ADV = {"id": "GHSA-x", "range": "< 1.0.2", "patched": "1.0.2"}


@pytest.fixture(scope="module")
def toy(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, dict[str, str]]:
    """main: r1 - gap - fix(merge of side) - r2 - tip, plus a branch that is not on main."""
    repo = tmp_path_factory.mktemp("toy")
    _git(repo, "init", "-q", "-b", "main")
    sha = {}

    def commit(name: str) -> None:
        _git(repo, "commit", "-q", "--allow-empty", "-m", name)
        sha[name] = _git(repo, "rev-parse", "HEAD")

    commit("r1")
    _git(repo, "tag", "v1.0.1")
    _git(repo, "tag", "beta")
    _git(repo, "checkout", "-q", "-b", "side")
    commit("side")
    _git(repo, "checkout", "-q", "main")
    commit("gap")
    _git(repo, "merge", "-q", "--no-ff", "-m", "fix", "side")
    sha["fix"] = _git(repo, "rev-parse", "HEAD")
    commit("r2")
    _git(repo, "tag", "-a", "-m", "x", "v1.0.2")
    _git(repo, "tag", "-a", "-m", "x", "v1")
    commit("tip")
    _git(repo, "checkout", "-q", "-b", "stray")
    commit("stray")
    _git(repo, "checkout", "-q", "main")
    return repo, sha


def _rules(sha: dict[str, str], **extra: Any) -> dict[str, Any]:
    return {"frozen": {"beta": sha["r1"]}, **extra}


def _codes(built: dict[str, Any]) -> dict[str, str]:
    return {s: codes for codes, shas in built["commits"].items() for s in shas.split()}


def test_generator_uses_ancestry(toy: tuple[Path, dict[str, str]]) -> None:
    repo, sha = toy
    built = gen.build_action(repo, _rules(sha), [ADV], [])
    want = {"r1": "A", "side": "A", "gap": "A", "fix": "A", "r2": "N", "tip": "N"}
    assert _codes(built) == {sha[k]: v for k, v in want.items()}  # and stray is absent
    assert [(n, c) for n, c, _ in built["releases"]] == [
        ("v1.0.1", sha["r1"]),
        ("v1.0.2", sha["r2"]),
    ]
    assert built["releases"][0][2] is None
    assert built["releases"][1][2] == _git(repo, "rev-parse", "refs/tags/v1.0.2")
    assert {n: t["kind"] for n, t in built["tags"].items()} == {"beta": "frozen", "v1": "moving"}

    named = gen.build_action(repo, _rules(sha, fix_commit={"GHSA-x": sha["fix"]}), [ADV], [])
    assert _codes(named) == {sha[k]: v for k, v in {**want, "fix": "N"}.items()}


@pytest.mark.parametrize(
    ("change", "message"),
    [
        (lambda s: ({"frozen": {}}, ADV, []), "neither follows"),
        (lambda s: ({"frozen": {"beta": s["r2"]}}, ADV, []), "expected to be frozen"),
        (lambda s: (_rules(s, fix_commit={"GHSA-x": s["tip"]}), ADV, []), "disagree about v1.0.2"),
        (lambda s: (_rules(s), {**ADV, "range": "< 1.0.1"}, []), "disagree about v1.0.1"),
        (lambda s: (_rules(s), {**ADV, "range": "weird"}, []), "disagree"),
        (lambda s: (_rules(s), {**ADV, "patched": "9.9.9"}, []), "has no tag"),
        (lambda s: (_rules(s), ADV, [["f" * 40, "v1", s["stray"]]]), "is not on main"),
    ],
)
def test_generator_stops_on_surprises(
    toy: tuple[Path, dict[str, str]], change: Any, message: str
) -> None:
    repo, sha = toy
    rules, adv, retired = change(sha)
    with pytest.raises(gen.BuildError, match=re.escape(message)):
        gen.build_action(repo, rules, [adv], retired)


def test_generator_refuses_new_advisories_for_an_unmapped_action(tmp_path: Path) -> None:
    sources = copy.deepcopy(SOURCES)
    for name in MAPPED:
        sources["actions"].pop(name)
    sources["actions"]["openai/codex-action"]["advisories"] = [ADV]
    original = gen.RULES
    try:
        gen.RULES = {"openai/codex-action": original["openai/codex-action"]}
        with pytest.raises(gen.BuildError, match="now has advisories"):
            gen.build(sources, tmp_path)
    finally:
        gen.RULES = original


@pytest.mark.skipif("PINLAG_CLONES" not in os.environ, reason="set PINLAG_CLONES to run")
def test_bundle_is_reproducible_from_clones() -> None:
    assert gen.build(SOURCES, Path(os.environ["PINLAG_CLONES"])) == RAW
