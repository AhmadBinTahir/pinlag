import pytest

from pinlag import Finding, scan_text
from pinlag.data import load

CC = "anthropics/claude-code-action"
GEM = "google-github-actions/run-gemini-cli"
MCP, UNTRUSTED, TRUST = "GHSA-8q5r-mmjf-575q", "GHSA-3p87-cmgv-85j2", "GHSA-wpqr-6v78-jr5g"

ACTION = load().actions[CC]
V73, V74, V297, V298 = (ACTION.tags[f"v1.0.{n}"] for n in (73, 74, 297, 298))


def step(uses: str) -> str:
    return f"jobs:\n  a:\n    steps:\n      - uses: {uses}\n"


def scan(uses: str, **kw: object) -> list[Finding]:
    return scan_text(step(uses), "w.yml", **kw)  # type: ignore[arg-type]


def summary(findings: list[Finding]) -> set[tuple[str, str | None]]:
    return {(f.status, f.advisory.id if f.advisory else None) for f in findings}


BOTH = {("affected", MCP), ("affected", UNTRUSTED)}
ONE = {("affected", UNTRUSTED)}


@pytest.mark.parametrize(
    ("ref", "expected"),
    [
        ("v1.0.73", BOTH),
        ("v1.0.74", ONE),
        ("v1.0.297", ONE),
        ("v1.0.298", set()),
        (V73.commit, BOTH),
        (V74.commit, ONE),
        (V298.commit, set()),
        # The 40-hex annotated tag object, which many workflows pin instead of the commit.
        (V73.object, BOTH),
        (V74.object, ONE),
        (V298.object, set()),
        (V73.commit.upper(), BOTH),
        ("refs/tags/v1.0.73", BOTH),
        ("v1", set()),
        ("main", set()),
        ("refs/heads/main", set()),
        ("beta", ONE),
        ("v0", ONE),
        ("28f83620103c48a57093dcc2837eec89e036bb9f", BOTH),
        # An unreleased commit just before the later fix, and the earlier fix commit itself.
        ("1a3bc333c4fefcadf566766579844fdbeee07c0b", ONE),
        ("9ddce40de8c1ab71fb6303a125fdad0968dc1312", ONE),
        # A tag object v1 used to point at. Git no longer has a ref to it.
        ("0a2593483e318c6693adcb04af942367df7157f0", BOTH),
    ],
)
def test_claude_code_action_refs(ref: str, expected: set[tuple[str, str]]) -> None:
    assert V73.object != V73.commit
    assert summary(scan(f"{CC}@{ref}")) == expected


def test_gemini_refs() -> None:
    gemini = load().actions[GEM]
    assert summary(scan(f"{GEM}@v0.1.21")) == {("affected", TRUST)}
    assert summary(scan(f"{GEM}@{gemini.tags['v0.1.21'].commit}")) == {("affected", TRUST)}
    assert scan(f"{GEM}@v0.1.22") == scan(f"{GEM}@v0") == []
    assert "gemini_cli_version" in scan(f"{GEM}@v0.1.21")[0].message


@pytest.mark.parametrize(
    "ref",
    [
        "0" * 40,  # fork or typo
        "v1.0.299",  # newer than the data: never assumed safe
        "v1.0.5000",
        "1.0.298",  # no such tag; tags have a leading v
        "v1.0",
        "v1.0.298-rc1",
        "V1",  # refs are case-sensitive
        "some-branch",
        "refs/heads/v1",  # a branch called v1 is not the tag v1
        "refs/tags/main",
        V73.commit[:7],
        V298.commit[:12],
        V298.commit + "0",
        "${{ inputs.version }}",
        "v1 ",
        "",
    ],
)
def test_undecidable_refs_are_unknown_never_safe(ref: str) -> None:
    quoted = f'"{CC}@{ref}"'
    expected = set() if ref == "v1 " else {("unknown", None)}  # YAML value is trimmed
    assert summary(scan(quoted)) == expected


def test_missing_ref_and_short_sha_messages() -> None:
    assert "no version" in scan(CC)[0].message
    assert V73.commit in scan(f"{CC}@{V73.commit[:9]}")[0].message


@pytest.mark.parametrize(
    "uses",
    [
        "Anthropics/Claude-Code-ACTION@v1.0.73",
        f"'{CC}@v1.0.73'",
        f'"{CC}@v1.0.73"',
        '"anthropics\\u002fclaude-code-action@v1.0.73"',
        f">-\n          {CC}@v1.0.73",
        f"!!str {CC}@v1.0.73",
    ],
)
def test_spelling_variants(uses: str) -> None:
    findings = scan(uses)
    assert summary(findings) == BOTH
    assert findings[0].line == 4


@pytest.mark.parametrize(
    "uses",
    [
        "./.github/actions/anthropics/claude-code-action",
        f"docker://{CC}@v1.0.73",
        "actions/checkout@v4",
        "evil-anthropics/claude-code-action@v1.0.73",
        "anthropics/claude-code-action-fork@v1.0.73",
        "\u0430nthropics/claude-code-action@v1.0.73",  # Cyrillic a
        "openai/codex-action@v1",
        "[a, b]",
        "",
    ],
)
def test_other_references_are_ignored(uses: str) -> None:
    assert scan(uses) == []


def test_expression_as_action_name() -> None:
    assert summary(scan("${{ matrix.action }}@v1")) == {("unknown", None)}


def test_uses_outside_steps_is_not_a_reference() -> None:
    text = f"""
on: push
env: {{uses: {CC}@v1.0.73}}
jobs:
  a:
    env: {{uses: {CC}@v1.0.73}}
    steps:
      - run: |
          uses: {CC}@v1.0.73
      # - uses: {CC}@v1.0.73
      - uses: actions/checkout@v4
        with:
          uses: {CC}@v1.0.73
"""
    assert scan_text(text, "w.yml") == []


def test_sub_action_and_reusable_workflow_are_unknown_not_affected() -> None:
    findings = scan(f"{CC}/base-action@v1.0.73")
    assert {f.status for f in findings} == {"unknown"}
    assert "base-action" in findings[0].message
    text = f"jobs:\n  a:\n    uses: {CC}/.github/workflows/x.yml@v1.0.73\n"
    assert [(f.status, f.line) for f in scan_text(text, "w.yml")] == [("unknown", 3)] * 2


def test_composite_action() -> None:
    text = f"runs:\n  using: composite\n  steps:\n    - uses: {CC}@v1.0.74\n"
    assert summary(scan_text(text, "action.yml")) == ONE


def test_anchor_is_reported_once_at_its_definition() -> None:
    text = f"""jobs:
  a:
    steps: &steps
      - &agent
        uses: {CC}@v1.0.74
      - *agent
  b:
    steps: *steps
"""
    assert [f.line for f in scan_text(text, "w.yml")] == [5]


def test_locations_with_crlf_bom_and_wide_characters() -> None:
    lines = ["\ufeff# \U0001f600 caf\u00e9", *step(f"{CC}@{V74.commit} # v1.0.73").splitlines(), ""]
    text = "\r\n".join(lines)
    findings = scan_text(text, "w.yml")
    assert [(f.status, f.line, f.column) for f in findings] == [
        ("affected", 5, 15),
        ("mismatch", 5, 15),
    ]


@pytest.mark.parametrize(
    "text",
    [
        "jobs: [",
        "a: b: c",
        "jobs:\n\t- x",
        "a: *missing",
        "a: 1\n---\nb: 2",
        "\x00",
        "a: \x1b[31m",
        "[" * 5000,
    ],
)
def test_unparseable_files_are_reported(text: str) -> None:
    findings = scan_text(text, "w.yml")
    assert [f.status for f in findings] == ["invalid"]
    assert findings[0].line >= 1


@pytest.mark.parametrize(
    "text",
    ["", "# only a comment", "null", "- a", "jobs:", "jobs: {a: }", "jobs: {a: {steps: x}}",
     "jobs: {a: {steps: [x, null, {uses: [a]}, {? [k] : v}]}}", "jobs: &j {a: *j}",
     "a: &a [*a]", "!!python/object/apply:os.system ['exit 1']"],
)  # fmt: skip
def test_odd_but_valid_yaml_is_harmless(text: str) -> None:
    assert scan_text(text, "w.yml") == []


def test_alias_expansion_bomb_is_cheap() -> None:
    lines = ["a0: &a0 [x, x]"]
    lines += [f"a{i}: &a{i} [{', '.join([f'*a{i - 1}'] * 9)}]" for i in range(1, 60)]
    assert scan_text("\n".join(lines) + "\njobs: *a59\n", "w.yml") == []


@pytest.mark.parametrize(
    ("ref", "comment", "mismatch"),
    [
        (V298.commit, "# v1.0.298", False),
        (V298.commit, "#v1.0.298", False),
        (V298.commit, "# 1.0.298", False),
        (V298.commit, "# tag: v1.0.298", False),
        (V298.commit, "# v1", False),
        (V297.commit, "# v1", False),  # v1 pointed there once
        (V298.object, "# v1.0.298", False),
        (V298.commit, "# v1.0.298.", False),
        (V298.commit, "# TODO bump to v2.0.0 later", False),
        (V298.commit, "# 2 reviewers", False),
        (V298.commit, "# v1.0.298-custom", False),
        (V298.commit, "", False),
        (V298.commit, "# v1.0.297", True),
        (V298.commit, "# v1.0.29", True),
        (V298.commit, "# v2", True),
        (V298.commit, "# beta", True),
        (V298.commit, "# v1.0.999 pinned", True),
        (V73.commit, "# v1.0.298", True),  # looks patched, is not
        ("28f83620103c48a57093dcc2837eec89e036bb9f", "# beta", False),
        ("28f83620103c48a57093dcc2837eec89e036bb9f", "# v0", False),
        ("0" * 40, "# v1.0.298", True),
    ],
)
def test_version_comment(ref: str, comment: str, mismatch: bool) -> None:
    for quote in ("", "'", '"'):
        findings = scan(f"{quote}{CC}@{ref}{quote} {comment}")
        assert any(f.status == "mismatch" for f in findings) is mismatch


def test_comment_in_flow_mapping_and_inside_quotes() -> None:
    text = f"jobs: {{a: {{steps: [{{uses: {CC}@{V298.commit}}}]}}}} # v1.0.1\n"
    assert summary(scan_text(text, "w.yml")) == {("mismatch", None)}
    assert summary(scan(f'"{CC}@{V298.commit} # v1.0.1"')) == {("unknown", None)}


def test_two_tags_on_one_commit_both_match() -> None:
    commit = ACTION.tags["v1.0.285"].commit
    assert commit == ACTION.tags["v1.0.286"].commit
    for tag in ("v1.0.285", "v1.0.286"):
        assert summary(scan(f"{CC}@{commit} # {tag}")) == ONE


def test_include_ok() -> None:
    findings = scan(f"{CC}@v1", include_ok=True)
    assert summary(findings) == {("not-affected", MCP), ("not-affected", UNTRUSTED)}
    assert "it moves" in findings[0].message
    assert "no advisories known" in scan("openai/codex-action@v1", include_ok=True)[0].message


def test_finding_carries_advisory_and_fix() -> None:
    f = scan(f"{CC}@v1.0.297")[0]
    assert (f.action, f.ref, f.commit) == (CC, "v1.0.297", V297.commit)
    assert f.fix == f"{CC}@{V298.commit} # v1.0.298"
    assert "not in the global" in f.message
    assert "Dependabot does not alert" in scan(f"{CC}@{V297.commit}")[0].message
