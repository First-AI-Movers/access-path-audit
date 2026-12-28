Access-path audit as of 2026-12-24 (access-path-audit/v1); names, counts and finding classes only.

- result: FINDINGS
- access paths: 7; by class: api_token 1, browser_connector 1, deploy_key 1, mcp_server 4
- credentials by tier: admin 1, write 1
- MCP and browser surfaces by tier: T1 2, T2 2, T3 1
- findings: 7 (high 1, medium 5, low 1)
- last-used read: 0; `LAST_USED_UNREAD`: 7

Highest by privilege x age (basis shown; `ROTATION_AGE_PROXY` is not idleness):

| # | class | id | source | tier | privilege | age days | basis | findings |
|---|---|---|---|---|---|---|---|---|
| 1 | api_token | `cloud-admin-token` | `cloud-admin-token.json` | admin | 4 | 769 | ROTATION_AGE_PROXY | 1 |
| 2 | deploy_key | `ci-deploy-key` | `ci-deploy-key.json` | write | 2 | 571 | ROTATION_AGE_PROXY | 0 |
| 3 | browser_connector | `web-browser` | `mcp.json` | T3 | 4 | - | NO_AGE_EVIDENCE | 1 |
| 4 | mcp_server | `files` | `mcp.json` | T2 | 2 | - | NO_AGE_EVIDENCE | 2 |
| 5 | mcp_server | `ticket-bridge` | `mcp.json` | T2 | 2 | - | NO_AGE_EVIDENCE | 1 |
| 6 | mcp_server | `reports` | `mcp.json` | T1 | 1 | - | NO_AGE_EVIDENCE | 2 |
| 7 | mcp_server | `docs-search` | `mcp.json` | T1 | 1 | - | NO_AGE_EVIDENCE | 0 |

Findings (class and key name only; a value is never printed in this report):

| severity | class | id | where | key | detail |
|---|---|---|---|---|---|
| high | REMOTE_NO_TLS | `ticket-bridge` | url | - | http |
| medium | BROAD_ENV_PASSTHROUGH | `files` | env | - | env-file-flag |
| medium | PRIVILEGED_LAST_USED_UNREAD | `cloud-admin-token` | declaration | - | admin |
| medium | SECRET_NAMED_LITERAL | `reports` | env | `REPORTS_API_KEY` | - |
| medium | SHELL_WRAPPED | `reports` | command | `bash` | shell-c |
| medium | UNPINNED_LAUNCH | `web-browser` | command | `npx` | latest-tag |
| low | UNPINNED_LAUNCH | `files` | command | `docker` | tag-not-digest |

Unread sources: last-used time; provider-side permissions of each credential; live per-host MCP configuration beyond the files given
