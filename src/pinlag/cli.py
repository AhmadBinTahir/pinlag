"""Command line interface."""

from __future__ import annotations

import argparse
import os
import sys
from collections.abc import Iterator, Sequence
from pathlib import Path

from ._version import __version__
from .data import AFFECTED, Action, load
from .online import Online, OnlineError
from .output import RENDERERS
from .scan import INVALID, LOCKFILE, STATUSES, Finding, Resolver, locked_keys, scan_text

EXIT_OK, EXIT_FINDINGS, EXIT_ERROR = 0, 1, 2

_YAML = {".yml", ".yaml"}
_SKIP_DIRS = {".git", ".venv", "node_modules"}
_FAIL_CHOICES = (*STATUSES[:-1], "any", "never")


class UsageError(Exception):
    pass


def _fail_on(value: str) -> frozenset[str]:
    names = {part.strip() for part in value.split(",")}
    bad = names - set(_FAIL_CHOICES)
    if bad or (len(names) > 1 and names & {"any", "never"}):
        raise argparse.ArgumentTypeError(
            f"expected 'any', 'never', or a comma-separated list of {', '.join(STATUSES[:-1])}"
        )
    if "never" in names:
        return frozenset()
    return frozenset(STATUSES[:-1] if "any" in names else names)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pinlag",
        description="Report AI-coding-agent actions referenced at a version covered by a "
        "published security advisory.",
        epilog="exit codes: 0 nothing matched --fail-on; 1 a finding matched --fail-on; "
        "2 bad usage, unreadable input, nothing to scan, or a failed --online request",
    )
    parser.add_argument(
        "paths",
        nargs="*",
        metavar="PATH",
        help="files, workflow directories or repository roots "
        "(default: .github/workflows and the action.yml files of this repository)",
    )
    parser.add_argument("--format", choices=sorted(RENDERERS), default="text")
    parser.add_argument(
        "--fail-on",
        type=_fail_on,
        default=frozenset({AFFECTED, INVALID}),
        metavar="LIST",
        help=f"comma-separated statuses that cause exit code 1: {', '.join(_FAIL_CHOICES)} "
        "(default: affected,invalid)",
    )
    parser.add_argument(
        "--online",
        action="store_true",
        help="refresh advisories and tags from api.github.com (uses GITHUB_TOKEN if set)",
    )
    parser.add_argument(
        "--show-all", action="store_true", help="also list references no known advisory covers"
    )
    parser.add_argument("--version", action="version", version=f"pinlag {__version__}")
    return parser


def _workflow_files(directory: Path) -> Iterator[Path]:
    for path in sorted(directory.iterdir()):
        if path.is_file() and (path.suffix.lower() in _YAML or path.name == LOCKFILE):
            yield path


def _action_files(root: Path) -> Iterator[Path]:
    for current, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in _SKIP_DIRS)
        for name in sorted(files):
            if name in ("action.yml", "action.yaml"):
                yield Path(current, name)


def discover(paths: Sequence[str]) -> list[Path]:
    found: list[Path] = []
    for raw in paths or ["."]:
        path = Path(raw)
        if path.is_file():
            files = [path]
        elif path.is_dir():
            workflows = path / ".github" / "workflows"
            files = []
            if workflows.is_dir():
                files += _workflow_files(workflows)
            elif paths and not (path / ".github").is_dir():
                files += _workflow_files(path)  # a directory of workflows, not a repository
            files += _action_files(path)
        else:
            raise UsageError(f"{raw}: no such file or directory")
        if not files:
            raise UsageError(f"{raw}: no workflow or action files found")
        found += files
    return list({p.resolve(): p for p in found}.values())


def _read(path: Path) -> str:
    return path.read_bytes().decode("utf-8-sig")


def _locked(path: Path) -> set[str]:
    lock = path.parent / LOCKFILE
    if path.name == LOCKFILE or not lock.is_file():
        return set()
    try:
        return locked_keys(_read(lock), f".github/workflows/{path.name}")
    except UnicodeDecodeError:
        return set()  # reported when the lockfile itself is scanned


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    findings: list[Finding] = []
    try:
        data = load()
        resolve: Resolver = Action.resolve
        if args.online:
            online = Online()
            data, resolve = online.refresh(data), online.resolve
        files = discover(args.paths)
        # A workflow given on its own still needs the findings of the lockfile it relies on.
        for path in list(files):
            if _locked(path) and all(path.parent / LOCKFILE != p for p in files):
                files.append(path.parent / LOCKFILE)
        for path in files:
            name = path.as_posix()
            try:
                text = _read(path)
            except UnicodeDecodeError:
                findings.append(Finding(name, 1, 1, INVALID, "not valid UTF-8"))
                continue
            findings += scan_text(
                text,
                name,
                data=data,
                resolve=resolve,
                locked=_locked(path),
                include_ok=args.show_all,
            )
    except (UsageError, OnlineError, OSError) as e:
        print(f"pinlag: error: {e}", file=sys.stderr)
        return EXIT_ERROR

    report = RENDERERS[args.format](findings, len(files), data.retrieved)
    # Bytes, because a legacy Windows code page cannot encode every ref or file name.
    sys.stdout.flush()
    sys.stdout.buffer.write(report.encode("utf-8", "backslashreplace") + b"\n")
    sys.stdout.buffer.flush()
    return EXIT_FINDINGS if any(f.status in args.fail_on for f in findings) else EXIT_OK
