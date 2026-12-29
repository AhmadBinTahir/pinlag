# pinlag

`pinlag` scans GitHub Actions workflows and reports AI-coding-agent actions that are referenced at a
version covered by a published security advisory. It works on full commit SHAs, annotated-tag SHAs,
release tags and moving tags, and it runs offline from a bundled data file.

GitHub's documentation says:

> Dependabot only creates alerts for vulnerable actions that use semantic versioning and will not
> create alerts for actions pinned to SHA values.
>
> — [Secure use reference](https://docs.github.com/en/actions/reference/security/secure-use)

Pinning to a SHA is good practice, but a pinned workflow then stays on old code without an alert.
`pinlag` checks for that.

**A finding states exposure, not exploitability.** It means the referenced version is in the range of
an advisory. Whether your workflow can be attacked depends on its triggers, permissions and inputs,
which `pinlag` does not look at. Read the linked advisory.

## Install

Python 3.10 or newer. The only runtime dependency is PyYAML.

```console
$ python -m pip install git+https://github.com/AhmadBinTahir/pinlag
```

## Example

Real output for [`examples/affected.yml`](examples/affected.yml):

<!-- example:start -->
```console
$ pinlag examples/affected.yml
examples/affected.yml:8:15: affected: a052a3efa871 (v1.0.297) is covered by GHSA-3p87-cmgv-85j2 (high): Claude Code Action untrusted content handling: multiple issues. Fixed in 1.0.298. GitHub documents that Dependabot does not alert on SHA-pinned actions.
    uses: anthropics/claude-code-action@a052a3efa871868d76f33efdaf97d0a367b6798d
    see:  https://github.com/anthropics/claude-code-action/security/advisories/GHSA-3p87-cmgv-85j2
    fix:  anthropics/claude-code-action@bbf0250c9672175517039bce8e01e0ec1dfc7b23 # v1.0.298

examples/affected.yml:8:15: mismatch: the comment says v1.0.298, but the SHA is v1.0.297
    uses: anthropics/claude-code-action@a052a3efa871868d76f33efdaf97d0a367b6798d

examples/affected.yml:10:15: affected: 91782ab1b797 (tag object for v1.0.200) is covered by GHSA-3p87-cmgv-85j2 (high): Claude Code Action untrusted content handling: multiple issues. Fixed in 1.0.298. GitHub documents that Dependabot does not alert on SHA-pinned actions.
    uses: anthropics/claude-code-action@91782ab1b797c454fa0799730ac05fdc8719dba6
    see:  https://github.com/anthropics/claude-code-action/security/advisories/GHSA-3p87-cmgv-85j2
    fix:  anthropics/claude-code-action@bbf0250c9672175517039bce8e01e0ec1dfc7b23 # v1.0.298

examples/affected.yml:11:15: affected: beta (a tag left at v0.0.63) is covered by GHSA-3p87-cmgv-85j2 (high): Claude Code Action untrusted content handling: multiple issues. Fixed in 1.0.298. The advisory was not in the global GitHub Advisory Database when retrieved.
    uses: anthropics/claude-code-action@beta
    see:  https://github.com/anthropics/claude-code-action/security/advisories/GHSA-3p87-cmgv-85j2
    fix:  anthropics/claude-code-action@bbf0250c9672175517039bce8e01e0ec1dfc7b23 # v1.0.298

1 file scanned: 3 affected, 1 mismatch. Data: 2026-12-28.
Findings state exposure to a published advisory, not proven exploitability.
```
<!-- example:end -->

`v1` is not listed: it moves with releases and points at a fixed one as of the data date. Add
`--show-all` to see such references.

## Usage

```text
pinlag [PATH...] [--format text|json|sarif|github] [--fail-on LIST] [--online] [--show-all]
```

`PATH` is a file, a directory of workflows, or a repository root. With no path, `pinlag` scans
`.github/workflows` and every `action.yml` or `action.yaml` below the current directory.

| Status | Meaning |
| --- | --- |
| `affected` | The version is in the affected range of an advisory. |
| `disputed` | The advisory text and the git history disagree. The message explains how. |
| `unknown` | It cannot be decided. This is never reported as safe. |
| `mismatch` | The `# v1.2.3` comment does not match the pinned SHA. |
| `invalid` | The file could not be parsed, so it was not checked. |
| `not-affected` | No known advisory covers it. Shown only with `--show-all`. |

`--fail-on` takes a comma-separated list of the first five, or `any`, or `never`. The default is
`affected,invalid`.

| Exit code | Meaning |
| --- | --- |
| 0 | No finding matched `--fail-on`. |
| 1 | At least one finding matched `--fail-on`. |
| 2 | Bad usage, unreadable input, nothing to scan, or a failed `--online` request. |

`--online` refreshes advisories and tags, and looks up references the bundled data cannot decide. It
contacts only `api.github.com`, and sends `GITHUB_TOKEN` or `GH_TOKEN` there if one is set. If a
request fails, `pinlag` stops with exit code 2 instead of falling back to older data.

### In a workflow

Pin the action to a full commit SHA of this repository. The runner needs Python 3.10 or newer.

```yaml
permissions:
  contents: read
steps:
  - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
    with:
      persist-credentials: false
  - uses: AhmadBinTahir/pinlag@FULL_COMMIT_SHA # replace with the commit of the release you reviewed
```

Inputs: `paths` (one per line), `format`, `output` (a file for the report), `fail-on`, `online`,
`token`. For code scanning, set `format: sarif` and `output: pinlag.sarif`, and pass that file to
`github/codeql-action/upload-sarif`.

### As a library

```python
from pinlag import scan_text

for finding in scan_text(text, "ci.yml"):
    print(finding.line, finding.status, finding.message)
```

## What the data covers

Retrieved on 2026-12-28:

| Action | Advisories |
| --- | --- |
| `anthropics/claude-code-action` | [GHSA-8q5r-mmjf-575q](https://github.com/anthropics/claude-code-action/security/advisories/GHSA-8q5r-mmjf-575q) (< 1.0.74), [GHSA-3p87-cmgv-85j2](https://github.com/anthropics/claude-code-action/security/advisories/GHSA-3p87-cmgv-85j2) (< 1.0.298) |
| `google-github-actions/run-gemini-cli` | [GHSA-wpqr-6v78-jr5g](https://github.com/google-github-actions/run-gemini-cli/security/advisories/GHSA-wpqr-6v78-jr5g) (< 0.1.22) |
| `openai/codex-action` | None known |

How a reference is decided:

- **Release tag, its commit, or its annotated tag object:** by the advisory's version range. An
  annotated tag has its own 40-character SHA, different from the commit's, and workflows pin both.
- **Another commit on the default branch:** by git ancestry. It is affected unless it contains the
  fix commit. If the fix commit could not be identified, the first patched release is used, so a
  commit shortly before that release may be reported although it already has the fix.
- **`v1`, `v0` of run-gemini-cli, and `main`:** they move, and are fixed as of the data date.
- **`beta` and `v0` of claude-code-action:** both have pointed at v0.0.63 since August 2025.
  GHSA-3p87-cmgv-85j2 says they lack its fixes, so they are `affected`. For GHSA-8q5r-mmjf-575q the
  data follows the statement in the advisory.
- **Workflows covered by an
  [`actions.lock`](https://docs.github.com/en/actions/concepts/security/workflow-dependency-lockfiles):**
  by the locked commit, because that is what runs. Findings point at the lockfile.
- **Anything else:** `unknown`. This includes abbreviated SHAs, which GitHub Actions does not accept,
  and commits from other branches or forks.

`web/pinlag-data.json` holds the same data as a flat lookup for a static page:
`actions["owner/repo"].refs[ref]` gives one letter per entry of `advisories` (see `codes`). A missing
ref means unknown. Lower-case the action name and any SHA first.

## Limits

- Only the actions in the table are checked. This is not a general workflow linter.
- The bundled data is a snapshot. A release published later is `unknown` until you use `--online` or
  update.
- Tools the action installs are not checked, including a `gemini_cli_version` you set yourself.
- Agents run by a `run:` step, a Docker image, or inside another action are not seen, except where an
  `actions.lock` lists them.
- Advisories name the root action. For sub-actions such as `claude-code-action/base-action` and for
  reusable workflows in those repositories, an old version is reported as `unknown`.
- YAML is read with PyYAML, which can reject a file that GitHub accepts. That is reported as
  `invalid`, not skipped.

## Compared with other tools

Use `pinlag` next to these, not instead of them.

**Dependabot** covers many ecosystems and opens update pull requests. As quoted above, it does not
create alerts for SHA-pinned actions. Its version updates can still move a pinned SHA forward.

**[zizmor](https://docs.zizmor.sh)** is a static analyser with many audits for workflow weaknesses,
which `pinlag` does not attempt. Its online `known-vulnerable-actions` audit covers every action in
the GitHub Advisory Database, and it does check SHA pins. We ran zizmor 1.33.1 on 2026-12-28 against
references to `claude-code-action`:

| Reference | zizmor `known-vulnerable-actions` | pinlag |
| --- | --- | --- |
| `v1.0.73`, or its commit SHA | GHSA-8q5r | GHSA-8q5r, GHSA-3p87 |
| Tag-object SHA of v1.0.73 | none | GHSA-8q5r, GHSA-3p87 |
| Unreleased commit older than both fixes | none | GHSA-8q5r, GHSA-3p87 |
| `v1.0.297`, or its commit SHA | none | GHSA-3p87 |

GHSA-3p87 was missing there because it was published on the action's repository but was not in the
global Advisory Database that day. If it is added, zizmor and Dependabot can pick it up. Other zizmor
audits did report the tag-object and unreleased-commit pins, for not matching a tag.

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md). MIT licence.
