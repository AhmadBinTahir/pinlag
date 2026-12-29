import json
from pathlib import Path

import pytest

from pinlag.cli import main
from pinlag.data import load

CC = "anthropics/claude-code-action"
TAGS = load().actions[CC].tags
OLD, NEW = TAGS["v1.0.73"].commit, TAGS["v1.0.298"].commit


def workflow(uses: str) -> str:
    return f"jobs:\n  a:\n    steps:\n      - uses: {uses}\n"


@pytest.fixture
def repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    (tmp_path / ".github" / "workflows").mkdir(parents=True)
    monkeypatch.chdir(tmp_path)
    return tmp_path


def put(repo: Path, uses: str, name: str = "ci.yml") -> Path:
    path = repo / ".github" / "workflows" / name
    path.write_text(workflow(uses), encoding="utf-8")
    return path


@pytest.mark.parametrize(
    ("uses", "args", "code"),
    [
        (f"{CC}@{OLD}", [], 1),
        (f"{CC}@{OLD}", ["--fail-on", "never"], 0),
        (f"{CC}@{OLD}", ["--fail-on", "unknown"], 0),
        (f"{CC}@{NEW}", ["--fail-on", "any"], 0),
        (f"{CC}@{NEW}", ["--fail-on", "any", "--show-all"], 0),
        (f"{CC}@nope", [], 0),
        (f"{CC}@nope", ["--fail-on", "unknown,disputed"], 1),
        (f"{CC}@nope", ["--fail-on", "any"], 1),
        (f"{CC}@beta", ["--fail-on", "disputed"], 0),
        (f"{CC}@{NEW} # v1.0.1", ["--fail-on", "mismatch"], 1),
        ("[", [], 1),
    ],
)
def test_exit_codes(repo: Path, uses: str, args: list[str], code: int) -> None:
    put(repo, uses)
    assert main(args) == code


def test_errors_are_exit_2(repo: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main([]) == 2  # an empty scan must not look like a clean one
    assert main(["missing.yml"]) == 2
    assert "missing.yml" in capsys.readouterr().err
    for bad in ("high", "any,affected", ""):
        with pytest.raises(SystemExit) as e:
            main(["--fail-on", bad])
        assert e.value.code == 2


def test_discovery(repo: Path, capsys: pytest.CaptureFixture[str]) -> None:
    put(repo, f"{CC}@v1.0.298", "a.yaml")
    (repo / ".github" / "workflows" / "notes.txt").write_text(":[")
    (repo / "docker-compose.yml").write_text(":[")  # not a workflow; must not be parsed
    for d in (".", ".github/actions/x", "node_modules/y"):
        (repo / d).mkdir(parents=True, exist_ok=True)
        (repo / d / "action.yml").write_text(
            f"runs:\n  steps:\n    - uses: {CC}@{OLD}\n", encoding="utf-8"
        )
    assert main(["--format", "json"]) == 1
    out = json.loads(capsys.readouterr().out)
    assert out["files_scanned"] == 3
    assert {f["file"] for f in out["findings"]} == {"action.yml", ".github/actions/x/action.yml"}
    # The same files through overlapping paths are scanned once.
    assert main([".", ".github/workflows", "action.yml", "--format", "json"]) == 1
    assert json.loads(capsys.readouterr().out)["files_scanned"] == 3


def test_non_utf8_file_is_invalid_not_a_crash(repo: Path) -> None:
    put(repo, "x").write_bytes(b"jobs: \xff\xfe")
    assert main([]) == 1


def test_sarif(repo: Path, capsys: pytest.CaptureFixture[str]) -> None:
    put(repo, f"{CC}@{OLD} # v1.0.298", "a b.yml")
    main(["--format", "sarif"])
    log = json.loads(capsys.readouterr().out)
    run = log["runs"][0]
    assert log["version"] == "2.1.0"
    assert [r["level"] for r in run["results"]] == ["warning", "error", "warning"]
    rules = run["tool"]["driver"]["rules"]
    for r in run["results"]:
        assert rules[r["ruleIndex"]]["id"] == r["ruleId"]
        place = r["locations"][0]["physicalLocation"]
        assert place["artifactLocation"]["uri"] == ".github/workflows/a%20b.yml"
        assert place["region"] == {"startLine": 4, "startColumn": 15}


@pytest.mark.parametrize("fmt", ["text", "github"])
def test_untrusted_refs_cannot_inject_output(
    repo: Path, capsys: pytest.CaptureFixture[str], fmt: str
) -> None:
    put(repo, f'"{CC}@x\\n::error::pwned\\r\\n\\e[2J\\u202e%0A\\ud7ff"')
    main(["--format", fmt, "--fail-on", "never"])
    out = capsys.readouterr().out
    assert not any(line.startswith("::error") for line in out.splitlines())
    assert "\x1b" not in out
    assert "\u202e" not in out


def test_github_format(repo: Path, capsys: pytest.CaptureFixture[str]) -> None:
    put(repo, f"{CC}@v1.0.297", "a,b.yml")
    main(["--format", "github"])
    first = capsys.readouterr().out.splitlines()[0]
    assert first.startswith(
        "::error file=.github/workflows/a%2Cb.yml,line=4,col=15,title=pinlag%3A"
    )


LOCK = """version: 'v0.0.3'
workflows:
    '.github/workflows/ci.yml':
        - '{key}'
dependencies:
    '{key}':
        ref: 'v1'
        commit: 'sha1-{sha}'
"""


def test_lockfile_decides_what_a_moving_tag_runs(
    repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = put(repo, f"{CC}@v1")
    lock = repo / ".github" / "workflows" / "actions.lock"
    assert main([]) == 0

    lock.write_text(LOCK.format(key=f"{CC}@v1", sha=OLD))
    for args in ([], [str(path)]):  # also when only the workflow is named
        capsys.readouterr()
        assert main([*args, "--format", "json"]) == 1
        found = json.loads(capsys.readouterr().out)["findings"]
        assert {(Path(f["file"]).name, f["line"]) for f in found} == {("actions.lock", 6)}
        assert "locked to" in found[0]["message"]

    # The lock wins over an old tag too, but only for the workflows it lists.
    put(repo, f"{CC}@v1.0.73")
    lock.write_text(LOCK.format(key=f"{CC}@v1.0.73", sha=NEW))
    assert main([]) == 0
    put(repo, f"{CC}@v1.0.73", "other.yml")
    assert main([]) == 1


@pytest.mark.parametrize("sha", ["zz", "", "0" * 39])
def test_unreadable_lock_entry_is_unknown(repo: Path, sha: str) -> None:
    put(repo, f"{CC}@v1")
    lock = repo / ".github" / "workflows" / "actions.lock"
    lock.write_text(LOCK.format(key=f"{CC}@v1", sha=sha))
    assert main(["--fail-on", "unknown"]) == 1
    lock.write_text("workflows: [")
    assert main([]) == 1
    lock.write_bytes(b"\xff")
    assert main([]) == 1
