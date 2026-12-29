# Contributing

## Setup

```console
$ python -m venv .venv
$ . .venv/bin/activate          # Windows: .venv\Scripts\activate
$ python -m pip install -e ".[dev]"
$ python -m pytest
$ ruff check . && ruff format --check . && mypy
```

## Updating the data

The data files are generated. Do not edit `src/pinlag/data/pinlag.json` or `web/pinlag-data.json`.

```console
$ mkdir clones
$ git clone --bare --filter=tree:0 https://github.com/anthropics/claude-code-action clones/claude-code-action.git
$ git clone --bare --filter=tree:0 https://github.com/google-github-actions/run-gemini-cli clones/run-gemini-cli.git
$ python scripts/build_data.py --fetch --clones clones
$ PINLAG_CLONES=clones python -m pytest
```

`--fetch` rewrites `scripts/sources.json` from the GitHub API (about 40 requests; set `GITHUB_TOKEN`).
Then update the date and table in the README, and the changelog.

The build stops, rather than guesses, when a tag moves unexpectedly, a release is not on the default
branch, or an advisory's range disagrees with the git history. Everything decided by a person is in
`RULES` in `scripts/build_data.py`; give the evidence for a change there in the pull request.

`retired_tag_objects` in `scripts/sources.json` lists annotated tag objects that `v1` or `beta` used to
point at. Git keeps no ref to them, so a clone does not contain them, but workflows still pin them. The
list was seeded from SHAs seen in public workflows and is not complete. To add one, append
`["SHA", "", ""]` and run `--fetch`, which fills in the rest from the API.

## Rules for changes

- A reference that cannot be decided is `unknown`, never safe.
- Do not name repositories that use an affected version, in code, tests or issues.
- Add a test for each behaviour change.
