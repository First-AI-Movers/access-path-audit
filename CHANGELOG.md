# Changelog

## 1.0.2

- Only the tests change; the audit reads and reports exactly as 1.0.1 does.
- Fixed: on a small computer some tests of 1.0.1 failed although every result was right, because they compared the reading time with a fixed
  number of seconds. They now read the same hard input half as long and whole, on the same computer: twice the input may take up to three
  times as long. In step is about twice; a reading that searches everything again for each part takes four times, and fails on any computer.

## 1.0.1

- Fixed: `--output` with the name of an input replaced that input with the report and ended with exit 0. The tool now refuses with exit 2
  (`USAGE_OUTPUT_IS_INPUT`) and writes nothing when that file is one of the files it reads, also by another path, a link or another case.
- **If you used 1.0.0:** whoever named an input file with `--output` has lost that file; the run ended with exit 0, so nothing told you.
  Restore the file from a backup, and update to 1.0.1.
- Any other file that you name with `--output` is still replaced without asking, also one in an input folder that the tool does not read.

## 1.0.0

- Added a GitHub Action (`action.yml`) and a GitLab CI/CD component (`templates/access-path-audit.yml`). The check runs isolated from the
  repository under test, a failed run never reports an older report as its result, and after an error the counts are empty.
- Incorporates all **0.1.1 security hardening** (zero command words/arguments/addresses echoed, positional tokens `args[2]`/`query[1]`/`setting[1]`, `NAME_WITHHELD` second net with Unicode NFKC folding & URL unquoting, strict duplicate-JSON-key and `NaN`/`Infinity` rejection, bounded reads, recursive declaration refusals, outer `UNEXPECTED_ERROR` guard).
- Added `--format sarif` (deterministic SARIF 2.1.0 output preserving every zero-echo and `NAME_WITHHELD` invariant; with every property GitHub code scanning requires: `$schema`, rule descriptions and help, a region and a stable `partialFingerprints`; a relative input path is kept in `artifactLocation.uri`, an absolute one is cut to the file name).
- Added stream-aware `--version` and atomic `--output` writes via temporary file and rename (refusing symlinks and non-regular files, preserving existing file modes or `0o644 & ~umask`).
- Added PEP 561 `py.typed`, `Dockerfile`, `.dockerignore`, `.gitignore`, SPDX `Apache-2.0` metadata (`license-files = ["LICENSE", "NOTICE"]`), and `examples/adoption.md`.
- **What looks like a server and is not read is told** (the README lists what is not noticed).
  - New exit code 5 and report field `result` (`INCOMPLETE`, `FINDINGS`, `CLEAN`): an object that could start a server and is not read is listed
    (`unread_blocks`, Markdown "Not read", SARIF rule `NOT_READ`).
  - New refusal `NOTHING_TO_AUDIT` (exit 3): no declaration and nothing that could start a server in all inputs. 0.1.1 answered exit 0 with no finding.
  - Zed `context_servers` (both `command` forms) and opencode `mcp.<name>` are read, with `environment` and `enabled`; `{file:...}` is a reference.
  - Every report format counts and names the files without servers, and counts the fields of an entry that are not read and the folder
    entries that are not opened.
- Fixed before release, from the review of the delivered build:
  - A `url` field with no address in it is `MALFORMED_URL`, and an address as the start command is `MALFORMED_ENTRY`.
  - Every object with a `command`, `url`, `serverUrl` or `httpUrl` key, in upper or lower case and with a value that is not empty, is now read, counted in a section that holds no servers, or
    listed as not read, unless its `type` or an OpenAPI file says that it is something else.
  - An item of a list that is no text or number is `MALFORMED_ENTRY` instead of being turned into text.
  - A stored credential typed as a name is withheld also when it is percent-encoded several times, holds invisible or control characters, or is a
    short password inside a connection string.
  - The query of an address of any scheme and a `Password=` in a connection string are read.
  - No two files of a report share a label, apart from files whose name is withheld. Two servers of one file can look the same when their names are withheld, or differ only in a character that the report shows as `?`.
  - An unquoted `C:\Program Files\...\npx.cmd` line behind `cmd /c` is found again, as in 0.1.1, when it stands in the list `args`.
- Fixed before release, from the review of the common version:
  - Ordinary files of the clients no longer read `INCOMPLETE`: sections that hold no MCP servers (hooks, language servers, formatters, tasks, an author's
    address and others, one closed list) are counted and named in every format as not audited (`sections_not_audited`, `not_mcp_servers`).
  - The flat key `"mcp.servers"` of VS Code settings is read.
  - A text is read as a connection string only when its parts are `name=value` (behind a known name also one word or a remark) and one name is a known one; a reference in it is no literal, and a
    password in quotes or braces that holds a `;` is found and withheld whole.
  - `C://nodejs/node.exe` is a program, not an address, and `{{NAME}}` is a reference.
  - A temporary folder that cannot be made ends the Action with exit 3 and `ERROR`, no longer with 1.
- Fixed before release, from an outside review:
  - A password in an address whose user name is a mail address is found, in `env` and `args` too.
  - An address that Node and browsers read in another way (`http:/host`, a `\` in it) is judged in both readings.
  - Every spelling of the option that runs a text is known (`sh -ce`, `bash -c --`, `powershell -e`, `cmd /d/s/c`), and `env -S`, `npx -c` and the
    command of a container are read like a start command.
  - A commit behind `#` or `@` pins only a git address, no longer any archive on a web server.
  - Withheld from names as well: the default inside a longer value, every password of a list of addresses, and a password typed with another separator.
  - The Action refuses a report path through a link that leads back to the repository root, also by way of its parent folder, uses one date for all its runs, and compares the number of
    findings in its reports.
- Fixed before release, from two more reviews:
  - The options of a shell end at its first word that is no option: `bash start.sh -secret VALUE` is a stored secret again, and `-cert` is no `SHELL_WRAPPED`.
  - The text behind `npx -p PACKAGE -c` is read, and so is the command of a container whose `--name` is the name of its image.
  - An address without encryption in a setting such as `MCP_URL` is `REMOTE_NO_TLS` (medium); `localhost.`, `127.1` and the names by which a container reaches its own host are this machine.
  - An option of a shell that the tool does not know no longer hides a command text (`zsh --emulate sh -c`, `pwsh --NoProfile -Command`), `fish -C` is read, and
    so is a shell given as `--entrypoint` of a container.
  - `$Summer$Winter` is a stored value; in the password of an address, in a connection string and in a JSON text, references in a row count as references
    when each has an end, such as `${A}${B}`; elsewhere they are reported.
  - Every case of a list of 272 that 0.1.1 reports is reported, or named there as a false finding with its reason (`tests/reported-by-0.1.1.json`).
  - A remark in a connection string hides no password. `Password=${A}${B}` and `ApiKey ${KEY}` are references.
  - `contributes` in the `package.json` of a VS Code extension holds no server.
  - The Action refuses a backslash in a report path and compares the number of findings in its job summary as well.
- Fixed before release, from two reviews:
  - A secret is found inside a shell script that the server starts, inside a JSON text or a URL query in `env`, `headers` or `args`, and behind `${VAR:-default}`. An
    unpinned launch is found inside such a shell script, not inside a JSON text or a URL query.
  - A password in an address that starts with `$`, `<` or `{` is found, unless it is only references. A `url` whose password is `{name}` or `${A}${B}` is no longer reported.
  - `env` and `headers` as a list of objects, or with an item that is no text, are read.
  - A pipe into `ksh`, `ash`, `fish`, `pwsh`, `powershell`, `cmd`, `iex` or `Invoke-Expression` is high.
  - An `npx`/`npm` option with a path value (`--cafile` and others) no longer hides the package.
  - The value of a `docker run`/`podman run` option is no longer taken for the image; a Windows local path is no registry package.
  - An empty `url` is `MALFORMED_URL`.
  - SARIF: a declaration finding names the declaration file (two files with one name are now `name` and `name#2`), and a Windows path such as `\x\mcp.json` or `C:mcp.json` is no longer written on Windows.
  - A server or file name cannot become a link or a tag in the Markdown report or in a SARIF message.
  - The GitHub Action and the GitLab component write a report to exactly the given path or not at all: a planted folder or link no longer sends it elsewhere.
  - The GitHub Action and the GitLab component make all reports before they put one in place, compare the result they name, remove an older report before the audit,
    refuse a `..` part and an input as report path, and end with one fixed line when a report path cannot be used. The GitLab component clones the tool into a
    fresh folder outside the project. The folder of the tool and the output file are no longer settings that an earlier step could change.
  - Names: two ways past the output guard are closed, and a short, zero-width or `+`-written credential in a name is withheld.
  - A name is withheld too when the whole of it, or a part between two separators, has at least 8 characters and a digit and is at least half of a stored credential.
  - The date of the audit (`as_of`) is always shown.
  - The markdown report now says a value is never *printed* in it (the tool does read values, to classify them).
- The common tokens of GitLab, SendGrid, DigitalOcean, Shopify, Linear, PyPI, HashiCorp Vault and Telegram (the README lists the forms) are known shapes: high in every value that is read, and never printed.
- The README has a section on your responsibility. It explains sections 7 and 8 of the licence and does not change them.
- Expanded test suite with SARIF 2.1.0 invariants, 500-server scale & determinism, and every secret shape verified never echoed across JSON, Markdown, and SARIF.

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
