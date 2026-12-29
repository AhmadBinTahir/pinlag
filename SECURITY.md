# Security policy

## Reporting a vulnerability

Use **Report a vulnerability** on the repository's Security tab. Please do not open a public issue.
Only the latest release is supported.

In scope, for example:

- an affected reference that is reported as not affected or is not reported at all
- a workflow file that makes `pinlag` run code, hang, or forge its own output
- `--online` contacting a host other than `api.github.com`, or leaking the token

For a vulnerability in one of the scanned actions, contact that action's maintainers.

## Design notes

- Workflow files are untrusted. They are parsed to YAML nodes only; no objects are constructed.
- Text taken from them is escaped before it reaches a terminal or a workflow command.
- The scanner makes no network request unless `--online` is given.
