# Changelog

## 1.0.0

- Incorporates all **0.1.1 security hardening** (zero command words/arguments/addresses echoed, positional tokens `args[2]`/`query[1]`/`setting[1]`, `NAME_WITHHELD` second net with Unicode NFKC folding & URL unquoting, strict duplicate-JSON-key and `NaN`/`Infinity` rejection, bounded reads, recursive declaration refusals, outer `UNEXPECTED_ERROR` guard).
- Added `--format sarif` (deterministic SARIF 2.1.0 output preserving every zero-echo and `NAME_WITHHELD` invariant; with every property GitHub code scanning requires: `$schema`, rule descriptions and help, a region and a stable `partialFingerprints`; a relative input path is kept in `artifactLocation.uri`, an absolute one is cut to the file name).
- Added stream-aware `--version` and atomic `--output` writes via temporary file and rename (refusing symlinks and non-regular files, preserving existing file modes or `0o644 & ~umask`).
- Added PEP 561 `py.typed`, `Dockerfile`, `.dockerignore`, `.gitignore`, SPDX `Apache-2.0` metadata (`license-files = ["LICENSE", "NOTICE"]`), and `examples/adoption.md`.
- Expanded test suite with SARIF 2.1.0 invariants, 500-server scale & determinism, and all 10 secret shapes verified never echoed across JSON, Markdown, and SARIF.

## 0.1.1

- **Security fix.** 0.1.0 could print a password that stood in the start command, as the name of a package or a launcher. See "If you
  used version 0.1.0" in the README.
- The report no longer copies any command word, argument or address. A finding names the position (`args[2]`, `query[1]`,
  `setting[1]`); `launcher` is a well-known launcher, `python` or `other`; `host` is `remote`, `loopback` or `UNRESOLVED_REFERENCE`.
- A declaration's `issuer`, `scope`, `owner` and `expires_at` are listed as declared or not, no longer quoted; an unknown `class` reads `other`.
- A name that holds a stored credential, or looks random, reads `NAME_WITHHELD`.
- A known credential shape is high wherever it stands: in any argument, and in the login, path, query or fragment of a URL. A
  `NAME=value` setting before the command, a `docker -e NAME=value`, a number, and the default in `${VAR:-default}` are audited too.
- The package is found behind `env`, `cmd /c` and `sh -c`, and options of the program are no longer taken for the package. Every
  `--package` and `--with` in front of the program is checked, also after `uv run`, as long as the tool knows the options before it; a program that `uv run` starts from your own project is no longer taken for a package.
- `pnpm exec` is no longer reported as `UNPINNED_LAUNCH`: it runs a program that is installed already and downloads nothing.
- `curl ... | sh` (not `||`, which means "or") is `pipe-to-shell`, high, also behind `env` and `sudo` and inside `sh -c`.
- An error about the command line names the option and no longer quotes the rejected word.
- Exit code 3, and never a traceback, for a file or folder that cannot be read, the same name twice in one block, a wrong type in the
  tiers or a declaration, and any unforeseen error. A declaration is refused for a value-named field at any depth,
  an unknown field, or a date that is not a date.
- A file with `NaN` or `Infinity` is no JSON and is refused. So is a server block that is `null`. The `servers` list of an API description (`openapi`) is not taken for a list of MCP servers.
- An address without encryption behind an option such as `--url=` is found.
- A secret in the query of an address given as an argument is found (for example `?api_key=...` behind `mcp-remote`).
- Several words in one argument that starts with an option, such as `"--port 3000 --api-key ..."`, are searched one by one for passwords and for addresses without encryption. In any other text, for example behind `sh -c` or in `--prompt=some text`, only `NAME=value` is found.
- `args` as one string, `env` or `headers` as a list (reported as `item[2]`), a command with its options in one string, and every URL field are read. A wrong type is `MALFORMED_ENTRY`.

## 0.1.0

- First release: MCP configuration audit (secret-shaped and secret-named literals, plaintext remote URLs,
  unpinned launches, shell wrapping, broad environment pass-through), credential declarations
  (`access-path-declaration/v1`), privilege x age ranking with an honest `LAST_USED_UNREAD` state, JSON and
  markdown output, and a refusal of any output that carries a secret shape.
