# Developer adoption examples

Copy-paste recipes for integrating `access-path-audit` into local checks and CI. All snippets avoid sending secret values anywhere and keep output deterministic.

## 1. GitHub Code Scanning (SARIF 2.1.0)

```yaml
name: access-path-audit
on:
  pull_request:
  schedule:
    - cron: "0 6 * * 1"

permissions:
  contents: read
  security-events: write

jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4
        with:
          persist-credentials: false
      - uses: actions/setup-python@a26af69be951a213d495a4c3e4e4022e16d87065 # v5
        with:
          python-version: "3.12"
      # The tool itself, from this repository at a commit you have reviewed. It is not on a package index:
      # never install the bare name, because somebody else could register it.
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4
        with:
          repository: OWNER/access-path-audit # the owner of this repository
          ref: FULL_40_CHARACTER_COMMIT_SHA
          path: .access-path-audit
          persist-credentials: false
      - run: python -m pip install ./.access-path-audit
      - run: |
          access-path-audit \
            --mcp .mcp.json \
            --format sarif \
            --output access-path-audit.sarif \
            --fail-on none
      # Exit 5 means the report is written but incomplete. The job fails, and the report is still uploaded.
      - uses: github/codeql-action/upload-sarif@v3 # pin to full commit SHA in production
        if: always()
        with:
          sarif_file: access-path-audit.sarif
          category: access-path-audit
```

## 2. Pre-commit local hook (`.pre-commit-config.yaml`)

```yaml
repos:
  - repo: local
    hooks:
      - id: access-path-audit
        name: Audit MCP configuration (names and structure only)
        entry: access-path-audit --mcp .mcp.json --fail-on high
        language: system
        files: '\.mcp\.json$|mcp.*\.json$'
        pass_filenames: false
```

## 3. Docker one-liner

```sh
docker build -t access-path-audit .
docker run --rm -v "$PWD:/data:ro" access-path-audit \
  --mcp /data/examples/mcp.json \
  --declarations /data/examples/declarations \
  --tiers /data/examples/tiers.json \
  --today 2026-12-24 \
  --format markdown
```

## 4. End-to-end sample command and output

Run this in the folder of the tool itself. In any other repository use the installed command `access-path-audit`:
`python3 -m` would load Python files from the current folder first.

```sh
PYTHONPATH=src python3 -m access_path_audit \
  --mcp examples/mcp.json \
  --declarations examples/declarations \
  --tiers examples/tiers.json \
  --today 2026-12-24 \
  --format markdown
```

Compare the output directly against `examples/expected.md` (pinned by `tests/test_audit.py`).
For machine-readable SARIF 2.1.0 output, replace `--format markdown` with `--format sarif`.
