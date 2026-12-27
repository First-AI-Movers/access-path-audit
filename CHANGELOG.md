# Changelog

## 1.0.0

- Added `--version` flag, `--format sarif` (deterministic SARIF 2.1.0 output), and validated `--top >= 1` (exit 2 on invalid values).
- Made `--output` writes atomic via temporary file and rename, leaving no partial file on failure.
- Fixed `uv tool run <package>` pinning detection (previously stopped at `tool` and inspected `run`).
- Detected container `-e KEY=VALUE`, `--env KEY=VALUE`, and `--env=KEY=VALUE` secret-named and
  secret-shaped literals in server `args` without echoing values.
- Flagged `gitlab:` and `bitbucket:` unpinned Node package specs and non-list `args` entries.
- Expanded pipe-to-shell detection to `dash`, `ash`, `ksh`, and `fish`.
- Reported empty-host `http`/`ws`/`https`/`wss` URLs as `MALFORMED_URL` instead of `REMOTE_NO_TLS`.
- Enforced strict ISO date parsing and recursive secret/value-field scanning in credential declarations.
- Added PEP 561 `py.typed`, `Dockerfile`, and `.dockerignore`.
- Upgraded package metadata to SPDX `Apache-2.0` with `license-files = ["LICENSE", "NOTICE"]`.

## 0.1.0

- First release: MCP configuration audit (secret-shaped and secret-named literals, plaintext remote URLs,
  unpinned launches, shell wrapping, broad environment pass-through), credential declarations
  (`access-path-declaration/v1`), privilege x age ranking with an honest `LAST_USED_UNREAD` state, JSON and
  markdown output, and a refusal of any output that carries a secret shape.
