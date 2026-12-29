import json
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any

import pytest

from pinlag import online, scan_text
from pinlag.cli import main
from pinlag.data import load
from pinlag.online import Online, OnlineError

CC = "anthropics/claude-code-action"
GEM = "google-github-actions/run-gemini-cli"
HEAD = "e" * 40
NEW, NEWER, MAIN, FORK = "a" * 40, "b" * 40, "c" * 40, "f" * 40
NEW_OBJECT = "d" * 40


def advisory(id: str, span: str, patched: str, name: str = CC, **kw: Any) -> dict[str, Any]:
    package = {"ecosystem": "actions", "name": name}
    vulnerable = {
        "package": package, "vulnerable_version_range": span, "patched_versions": patched
    }  # fmt: skip
    return {
        "ghsa_id": id, "cve_id": None, "severity": "high", "summary": "s",
        "published_at": "2027-01-01T00:00:00Z", "withdrawn_at": None,
        "vulnerabilities": [vulnerable], **kw,
    }  # fmt: skip


class FakeGitHub:
    """Two releases newer than the bundle; the second fixes a new advisory."""

    def __init__(self) -> None:
        self.calls: list[str] = []
        action = load().actions[CC]
        self.advisories = [
            advisory(a.id, a.range, a.patched, published_at=f"{a.published}T00:00:00Z")
            for a in action.advisories
        ] + [
            advisory("GHSA-new", "< 1.0.300", "1.0.300"),
            advisory("GHSA-gone", "< 9.0.0", "9.0.0", withdrawn_at="2027-01-02T00:00:00Z"),
            advisory("GHSA-npm", "< 9.0.0", "9.0.0", name="other/package"),
        ]
        self.tags = {t.name: t.commit for t in action.tags.values()}
        self.tags |= {"v1.0.299": NEW, "v1.0.300": NEWER, "v1": NEWER}
        # Position on main; a commit contains every commit with a lower or equal position.
        fixes = {a.fix_commit or "": i for i, a in enumerate(action.advisories)}
        self.main = {**fixes, NEW: 2, MAIN: 3, NEWER: 4, HEAD: 5}

    def __call__(self, path: str) -> Any:
        self.calls.append(path)
        _, _, rest = path.removeprefix("repos/").partition("/")
        name, _, rest = rest.partition("/")
        if rest.startswith("security-advisories"):
            return self.advisories if name == "claude-code-action" else []
        if rest.startswith("tags?"):
            page = int(rest.rpartition("=")[2])
            batch = list(self.tags.items())[(page - 1) * 100 : page * 100]
            return [{"name": n, "commit": {"sha": c}} for n, c in batch]
        if rest == "git/ref/heads/main":
            return {"object": {"sha": HEAD}}
        if rest == f"git/tags/{NEW_OBJECT}":
            return {"object": {"sha": NEW, "type": "commit"}}
        if rest.startswith("compare/"):
            a, b = rest.removeprefix("compare/").partition("?")[0].split("...")
            low, high = (self.main.get(HEAD if x == "main" else x) for x in (a, b))
            if low is None or high is None:
                return {"status": "diverged"}
            return {"status": "ahead" if low < high else "identical" if low == high else "behind"}
        return None


def scan(github: FakeGitHub, ref: str) -> set[tuple[str, str | None]]:
    client = Online(github)
    data = client.refresh(load())
    text = f"jobs:\n  a:\n    steps:\n      - uses: {CC}@{ref}\n"
    found = scan_text(text, "w.yml", data=data, resolve=client.resolve)
    return {(f.status, f.advisory.id if f.advisory else None) for f in found}


@pytest.mark.parametrize(
    ("ref", "expected"),
    [
        ("v1.0.299", {("affected", "GHSA-new")}),
        ("v1.0.300", set()),
        ("v1", set()),
        ("main", set()),
        (NEW, {("affected", "GHSA-new")}),
        (f"{NEW} # v1.0.299", {("affected", "GHSA-new")}),
        (f"{NEW} # v1.0.300", {("affected", "GHSA-new"), ("mismatch", None)}),
        (NEW_OBJECT, {("affected", "GHSA-new")}),
        (MAIN, {("affected", "GHSA-new")}),  # unreleased, decided by comparison
        (FORK, {("unknown", None)}),
        ("no-such-branch", {("unknown", None)}),
        ("../../../users/x", {("unknown", None)}),
        (
            "v1.0.73",
            {
                ("affected", "GHSA-8q5r-mmjf-575q"),
                ("affected", "GHSA-3p87-cmgv-85j2"),
                ("affected", "GHSA-new"),
            },
        ),
    ],
)
def test_online_refresh(ref: str, expected: set[tuple[str, str | None]]) -> None:
    github = FakeGitHub()
    assert scan(github, ref) == expected
    assert not any(".." in call.replace("...", "") for call in github.calls)


def test_withdrawn_advisory_disappears() -> None:
    github = FakeGitHub()
    github.advisories = [a for a in github.advisories if a["ghsa_id"] != "GHSA-8q5r-mmjf-575q"]
    assert ("affected", "GHSA-8q5r-mmjf-575q") not in scan(github, "v1.0.73")


def test_failure_is_an_error_not_a_silent_offline_result(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Any, capsys: pytest.CaptureFixture[str]
) -> None:
    def broken(path: str) -> Any:
        raise OnlineError("no network")

    monkeypatch.setattr(online.Online.__init__, "__defaults__", (broken,))
    workflow = tmp_path / "w.yml"
    workflow.write_text("on: push\n")
    assert main(["--online", str(workflow)]) == 2
    assert "no network" in capsys.readouterr().err


# --- the HTTP layer against a local server


@pytest.fixture
def server(monkeypatch: pytest.MonkeyPatch) -> Iterator[list[str | None]]:
    seen: list[str | None] = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            seen.append(self.headers["Authorization"])
            status = {"/404": 404, "/403": 403, "/moved": 302, "/away": 302}.get(self.path, 200)
            self.send_response(status)
            if self.path == "/moved":
                self.send_header("Location", online.API + "ok")
            if self.path == "/away":
                self.send_header("Location", "http://localhost:9/elsewhere")
            self.end_headers()
            self.wfile.write(b"<html>" if self.path == "/html" else json.dumps([1]).encode())

        def log_message(self, *args: Any) -> None:
            pass

    httpd = HTTPServer(("127.0.0.1", 0), Handler)
    monkeypatch.setattr(online, "API", f"http://127.0.0.1:{httpd.server_port}/")
    monkeypatch.setenv("GITHUB_TOKEN", "test-value")
    monkeypatch.setenv("no_proxy", "*")
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield seen
    httpd.shutdown()
    httpd.server_close()


def test_http_get(server: list[str | None]) -> None:
    assert online.http_get("ok") == online.http_get("moved") == [1]
    assert server[0] == "Bearer test-value"
    assert online.http_get("404") is None
    with pytest.raises(OnlineError, match="GITHUB_TOKEN"):
        online.http_get("403")
    with pytest.raises(OnlineError):
        online.http_get("html")
    with pytest.raises(OnlineError, match="another host"):
        online.http_get("away")
