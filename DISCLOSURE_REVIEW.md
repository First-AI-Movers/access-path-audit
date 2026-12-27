# Disclosure review (before this repository goes public)

Reviewed 2026-12-24 on the staged tree, version 0.1.0, and
repeated on 2026-12-27 for version 1.0.0 (incorporating all 0.1.1 security fixes); the table shows the results of that second review. The review looks for anything that must not become public: host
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
| 3 | Internal names (organisation, fleet and host names, secret-manager project names) | `$G -i -E '(<the publisher's internal-name list>)' .` | Run on 2026-12-26 with 107 terms from the publisher's version-controlled sources; no separate list was found. 3 hits, kept: the copyright line in `NOTICE` and the author line in `pyproject.toml` (the holder and brand are named on purpose), and the README's mention of `.github/workflows/ci.yml` (the standard GitHub folder, whose name is also a repository name on the list) |
| 4 | Credential shapes | `$G -E '(AKIA[0-9A-Z]{16}\|gh[pousr]_[A-Za-z0-9]{30,}\|github_pat_\|xox[abprs]-\|sk-[A-Za-z0-9_-]{20,}\|eyJ[A-Za-z0-9_-]{10,}\.\|BEGIN [A-Z ]*PRIVATE KEY)' .` | 1 hit, kept: the detection regex itself in `src/access_path_audit/secrets.py` (a pattern, not a value) |
| 5 | E-mail addresses | `$G -E '[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}' .` | 10 lines, all in the tests and kept: invented logins in URLs, all on the reserved test name `example.test` |
| 6 | Hostnames and addresses | `$G -E '([0-9]{1,3}\.){3}[0-9]{1,3}\|[A-Za-z0-9-]+\.(internal\|local\|lan\|ts\.net\|corp)\b' .` | 0 hits |
| 7 | Every URL in the tree | `$G -oE 'https?://[^ )"'"'"'>]+' . \| sort -u` | Only reserved test domains (`example.test`) and `localhost`; no real host |

Also checked:

- **Secret values in fixtures.** No real one is stored. The tests assemble token-shaped strings from fragments at run
  time; other literals are plainly synthetic, such as the URLs of row 5. The folder `examples/` holds only invented names,
  a placeholder literal and `${VAR}` references.
- **Standard library only.** The package imports nothing outside the Python standard library, so there is no
  dependency to disclose or pin.
- **Hygiene scanner.** The repository-hygiene scanner (`--strict`) over the staged tree reported 0 hard and 0 warning
  findings.
- **Output safety.** A test feeds a secret-shaped server name and asserts the report is refused and the value is not
  echoed in output or error text.

## Before the first public push

1. Create the public repository from this tree as a fresh history (do not carry the private repository's history).
2. Re-run the seven commands on the final tree and the publisher's internal-name check; the results must match this table.
3. Confirm the `LICENSE`, `NOTICE` holder line and `SECURITY.md` reporting route are the ones intended, and that GitHub
   private vulnerability reporting is enabled on the new repository.
4. Check that every action reference in `.github/workflows/ci.yml` is still pinned to a full commit SHA.
