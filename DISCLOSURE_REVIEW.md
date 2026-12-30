# Disclosure review (before this repository goes public)

Reviewed 2026-12-24 on the staged tree, version 0.1.0, and
repeated on 2026-12-28 on the final tree of version 1.0.0 and on 2026-12-30 on those of versions 1.0.1 and 1.0.2; the table
shows the results of that last review. The review looks for anything that must not become public: host
names and addresses, filesystem paths, references to private trackers, credentials, e-mail addresses and internal
names. A hit is either fixed or explained below.

Each command ran from the repository root over the whole tree, excluding caches, `LICENSE` (standard text) and this file
(it quotes the patterns). `G` stands for:

```bash
G="grep -rInE --exclude-dir=__pycache__ --exclude-dir=.pytest_cache --exclude=DISCLOSURE_REVIEW.md --exclude=LICENSE"
```

| # | Check | Command | Result |
|---|---|---|---|
| 1 | Absolute and home paths | `$G '(/home/\|/Users/\|/root/\|~/\|C:\\\\Users)' .` | 0 hits |
| 2 | Tracker references | `$G -E '(#[0-9]{2,}\|issues?/[0-9]+\|pull/[0-9]+\|\b(Issue\|PR\|Programme\|Mission)\s+[0-9]{3,})' .` | 0 hits |
| 3 | Internal names (organisation, fleet and host names, secret-manager project names) | `$G -i -E '(<the publisher's internal-name list>)' .` | Run on 2026-12-30 with the 50 names of the publisher's version-controlled registries: 0 hits. The copyright line in `NOTICE` and the author line in `pyproject.toml` name the holder and the brand on purpose |
| 4 | Credential shapes | `$G -E '(AKIA[0-9A-Z]{16}\|gh[pousr]_[A-Za-z0-9]{30,}\|github_pat_\|xox[abprs]-\|sk-[A-Za-z0-9_-]{20,}\|eyJ[A-Za-z0-9_-]{10,}\.\|BEGIN [A-Z ]*PRIVATE KEY)' .` | 1 hit, kept: the detection regex itself in `src/access_path_audit/secrets.py` (a pattern, not a value) |
| 5 | E-mail addresses | `$G -E '[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}' .` | 14 lines, all in the tests and kept: 9 in `tests/test_audit.py`, 4 in `tests/test_readings.py`, 1 in `tests/reported-by-0.1.1.json`. They are invented logins, all on the reserved test names `example.test` and `example.com` |
| 6 | Hostnames and addresses | `$G -E '([0-9]{1,3}\.){3}[0-9]{1,3}\|[A-Za-z0-9-]+\.(internal\|local\|lan\|ts\.net\|corp)\b' .` | 4 lines, kept. One in `src/access_path_audit/mcp.py` (`HOST_OF_THE_CONTAINER`): the three public names by which a container of Docker or Podman reaches its own host. Three in the tests (one in `tests/test_readings.py`, two in `tests/reported-by-0.1.1.json`): `0177.0.0.1`, another spelling of this machine |
| 7 | Every URL in the tree | `$G -oE 'https?://[^ )"'"'"'>]+' . \| sort -u` | Reserved test names (`example.test`, `example.com`, `evil.example`), this machine (`localhost`, and `127.` as the start of a default), pieces of test addresses whose host or password is a placeholder, and two real addresses, kept: `https://json.schemastore.org/sarif-2.1.0.json`, the SARIF schema name in `src/access_path_audit/census.py`, and `http://www.w3.org`, which the README names as an example of an address that is no finding (it stood there in 1.0.0 too; this table did not name it) |

Also checked:

- **Secret values in fixtures.** No real one is stored. The tests assemble token-shaped strings from fragments at run
  time; other literals are plainly synthetic, such as the URLs of row 5. The folder `examples/` holds only invented names,
  a placeholder literal and `${VAR}` references.
- **Standard library only.** The package imports nothing outside the Python standard library, so there is no
  dependency to disclose or pin.
- **Hygiene scanner.** The repository-hygiene scanner (`--strict`) over the final tree reported 0 hard findings and 5
  warnings, kept: the word OneDrive, a folder name with spaces on Windows, in a comment of `src/access_path_audit/mcp.py` and in
  four lines of `tests/test_audit.py`.
- **Sources read.** To learn the names of the fields in its settings file, two short parts of the public source code of the editor Zed (`crates/settings_content/src/project.rs` and one migration file) were read. No code was copied; the tool is written in another language, and only the names of the file format are the same.
- **Output safety.** A test feeds a secret-shaped server name and asserts the report is refused and the value is not
  echoed in output or error text.

## Before the first public push

1. Create the public repository from this tree as a fresh history (do not carry the private repository's history).
2. Re-run the seven commands on the final tree and the publisher's internal-name check; the results must match this table.
3. Confirm the `LICENSE`, `NOTICE` holder line and `SECURITY.md` reporting route are the ones intended, and that GitHub
   private vulnerability reporting is enabled on the new repository.
4. Check that every action reference in `.github/workflows/ci.yml` is still pinned to a full commit SHA.
