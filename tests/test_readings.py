"""One text, two readings: what a client, a shell or a person reads must be what the audit reads."""
from __future__ import annotations

import importlib.util
import io
import json
from pathlib import Path

import pytest

from access_path_audit import cli, mcp, secrets
from growth import assert_in_step

# Some made-up samples are written in two parts, so that a release scan does not take them for real ones.
BIN = Path(__file__).resolve().parents[1] / "bin" / "ci_reports.py"
SHA = "0123456789abcdef" * 2 + "01234567"
PW = "hunter" + "22"


def audit(tmp_path, servers, form="json"):
    path = tmp_path / "mcp.json"
    path.write_text(json.dumps({"mcpServers": servers}), encoding="utf-8")
    out, err = io.StringIO(), io.StringIO()
    cli.main(["--mcp", str(path), "--today", "2026-12-24", "--format", form], stdout=out, stderr=err)
    return out.getvalue() + err.getvalue()


def found(tmp_path, entry):
    return {finding["class"] for finding in json.JSONDecoder().raw_decode(audit(tmp_path, {"a": entry}))[0]["findings"]}  # a note may stand behind it


@pytest.mark.parametrize("form", ["json", "markdown", "sarif"])
@pytest.mark.parametrize("value", ["Bearer ${TOKEN:-" + PW + "}", "${A:-${B:-" + PW + "}}", "prod-${PW:-" + PW + "}"])
def test_a_default_inside_a_value_is_withheld_from_names(tmp_path, value, form):
    assert PW not in audit(tmp_path, {f"svc-{PW}": {"url": "https://a.example.test/mcp", "headers": {"Authorization": value}}}, form)


def test_a_short_default_and_the_text_around_it_are_withheld(tmp_path):
    for value, name in (("prod-${PW:-ab12cd}", "svc-ab12cd"), ("Bearer pre${X:-fix9}w", "prefix9w"), ("x ${A:-${B:-ab12cd}}", "ab12cd")):
        assert name not in audit(tmp_path, {name: {"url": "https://a.example.test/mcp", "headers": {"Authorization": value}}}), value


def test_every_password_in_a_list_of_addresses_is_withheld(tmp_path):
    for end in ("/x", ""):
        value = f"amqp://a:firstpw1@h1.example.test{end},amqp://b:secondpw2@h2.example.test{end}"
        text = audit(tmp_path, {name: {"command": "bus", "env": {"BROKERS": value}} for name in ("firstpw1", "secondpw2")})
        assert "firstpw1" not in text and "secondpw2" not in text


@pytest.mark.parametrize("name", ["tr0ub4dor_3_horse", "TR0UB4DOR.3.HORSE", "srv-tr0ub4dor 3 horse", "tr0ub4dor3horse"])
def test_another_separator_does_not_show_a_password(tmp_path, name):
    assert name not in audit(tmp_path, {name: {"command": "x", "env": {"API" "_KEY": "tr0ub4dor-3-horse"}}})
    assert name in audit(tmp_path, {name: {"command": "x", "env": {"API" "_KEY": "another-9-word"}}})


@pytest.mark.parametrize("form", ["json", "markdown", "sarif"])
def test_a_name_that_is_a_large_part_of_a_password_is_withheld(tmp_path, form):
    held = {"command": "x", "env": {"API" "_KEY": "UniqueWinterHorse93742"}}
    for name in ("WinterHorse937", "srv-WinterHorse937", "winter-horse-937", "srv_WINTERHORSE937"):
        text = audit(tmp_path, {name: held}, form)
        assert name not in text and "NAME_WITHHELD" in text, name
    text = audit(tmp_path, {"a": {"command": "x", "env": {"API" "_KEY": "UniqueWinterHorse93742", "WinterHorse937_TO" "KEN": "correct-horse-2"}}}, form)
    assert "WinterHorse937" not in text and "NAME_WITHHELD" in text
    declared, path, out = tmp_path / "d.json", tmp_path / "mcp.json", io.StringIO()
    declared.write_text(json.dumps({"name": "WinterHorse937", "tier": "admin"}), encoding="utf-8")
    path.write_text(json.dumps({"mcpServers": {"a": held}}), encoding="utf-8")
    assert cli.main(["--mcp", str(path), "--declarations", str(declared), "--today", "2026-12-24", "--format", form], stdout=out, stderr=out) == 0
    assert "WinterHorse937" not in out.getvalue() and "NAME_WITHHELD" in out.getvalue()


@pytest.mark.parametrize("name, password, withheld", [
    ("abcdef7", "abcdef7qwertz", False), ("abcdefg7", "abcdefg7qwertz", True),  # 7 and 8 characters
    ("winter-7", "winter-7-horses-", True), ("winter-7", "winter-7-horses-x", False),  # exactly half, and one character less than half
    ("winterhorses", "winterhorses93742", False),  # letters only
    ("postgres", "postgres-prod-2024", False), ("OPENAI_API_KEY", "OPENAI_API_KEY_HERE", False),
])
def test_the_borders_of_a_large_part(tmp_path, name, password, withheld):
    ids = [row["id"] for row in json.loads(audit(tmp_path, {name: {"command": "x", "env": {"DB_PASS" "WORD": password}}}))["rows"]]
    assert ids == (["NAME_WITHHELD"] if withheld else [name])


def test_many_names_beside_many_passwords_are_read_in_step(tmp_path):
    def servers(count):
        many = {f"server-{n:05d}-ab": {"command": "x", "env": {"API" "_KEY": f"winter-{n:05d}-ab-horse"}} for n in range(count)}
        return {**many, "winter-00007-ab": {"command": "x"}}

    text = audit(tmp_path, servers(6000))
    assert "winter-00007" not in text and "server-00007-ab" in text
    assert_in_step(lambda given: audit(tmp_path, given), servers, 6000)


@pytest.mark.parametrize("place", ["env", "args", "url"])
def test_a_login_with_a_mail_address_as_the_user_is_found(tmp_path, place):
    address = f"postgresql://ops@corp.example.test:{PW}@db.example.test/prod"
    entry = {"url": address} if place == "url" else {"command": "db", place: {"DATABASE_URL": address} if place == "env" else [address]}
    text = audit(tmp_path, {PW: entry})
    assert "SECRET_SHAPED_LITERAL" in text and PW not in text


def test_a_port_behind_a_user_name_is_no_password(tmp_path):
    address = "https:" + "//user@a.example.test:443?mail=a@b.example.test"
    for entry in ({"url": address}, {"command": "x", "env": {"A": address}}, {"command": "x", "args": [address]}):
        assert "SECRET_SHAPED_LITERAL" not in found(tmp_path, entry)


SPELLINGS = ["http:/evil.example.test/mcp", "http:\\\\evil.example.test/mcp", " http://evil.example.test/mcp", "http:evil.example.test/mcp",
             "http://evil.example.test\\@localhost/mcp", "HTTP:" "///evil.example.test/mcp", "ht\ttp://evil.example.test/mcp", "ws:/evil.example.test"]


@pytest.mark.parametrize("address", SPELLINGS)
def test_plain_http_is_found_as_a_client_reads_the_address(tmp_path, address):
    for entry in ({"url": address}, {"command": "node", "args": ["s.js", address]}, {"command": "node", "args": ["--url=" + address]}):
        assert "REMOTE_NO_TLS" in found(tmp_path, entry), entry
    assert json.loads(audit(tmp_path, {"a": {"url": address}}))["rows"][0]["host"] == "remote"


def test_a_safe_address_stays_quiet(tmp_path):
    for address in ("http://localhost:8080/mcp", "https://a.example.test\\@localhost/mcp", "http:" + "//[::1]:80/"):
        assert "REMOTE_NO_TLS" not in found(tmp_path, {"url": address}), address


def test_a_password_in_such_an_address_is_found(tmp_path):
    address = f"https:/u:{PW}@a.example.test/mcp"
    for entry in ({"url": address}, {"command": "x", "env": {"A": address}}, {"command": "x", "args": [address]}):
        text = audit(tmp_path, {PW: entry})
        assert "SECRET_SHAPED_LITERAL" in text and PW not in text, entry


LAUNCH = "npx -y evil-mcp@latest"


@pytest.mark.parametrize("command, args", [
    ("sh", ["-ce", LAUNCH]), ("bash", ["-cl", LAUNCH]), ("bash", ["-c", "--", LAUNCH]), ("bash", ["-c", "-e", LAUNCH]), ("bash", ["-ceuo", "pipefail", LAUNCH]),
    ("bash", ["-c", "-o", "pipefail", LAUNCH]), ("bash", ["-euo", "pipefail", "-c", LAUNCH]), ("fish", ["--command", LAUNCH]), ("pwsh", ["-CommandWithArgs", LAUNCH]),
    ("pwsh", ["-cwa", LAUNCH]), ("powershell", ["-NoProfile", "-Com", LAUNCH]), ("cmd", ["/d/s/c", LAUNCH]), ("cmd", ["/r", LAUNCH]),
])
def test_each_spelling_of_the_command_option_is_read(tmp_path, command, args):
    assert {"SHELL_WRAPPED", "UNPINNED_LAUNCH"} <= found(tmp_path, {"command": command, "args": args})
    secret = [arg.replace(LAUNCH, f"server --api-key {PW}") for arg in args]
    text = audit(tmp_path, {PW: {"command": command, "args": secret}})
    assert "SECRET_NAMED_LITERAL" in text and PW not in text


@pytest.mark.parametrize("flag", ["-e", "-ec", "-en", "-enco", "-EncodedCommand"])
def test_an_encoded_powershell_command_is_told(tmp_path, flag):
    assert "SHELL_WRAPPED" in found(tmp_path, {"command": "powershell", "args": ["-nop", "-w", "hidden", flag, "SQBFAFgA"]})


@pytest.mark.parametrize("command, args", [
    ("sh", ["-e", "start.sh"]), ("bash", ["-euo", "pipefail", "start.sh"]), ("powershell", ["-ExecutionPolicy", "Bypass", "-File", "x.ps1"]),
    ("npx", ["-y", "pkg@1.0.0", "-c", "npx config.json"]), ("env", ["A=b", "node", "-S", "npx x"]), ("docker", ["run", "-i", "a/b@sha256:" + "a" * 64, "serve"]),
])
def test_other_options_are_no_command_text(tmp_path, command, args):
    assert found(tmp_path, {"command": command, "args": args}) == set()


IMAGE = "node@sha256:" + "a" * 64


@pytest.mark.parametrize("command, args", [
    ("/usr/bin/env", ["-S", LAUNCH]), ("env", ["--split-string=" + LAUNCH]), ("env", ["-iS", "A=b " + LAUNCH]), ("env", ["-u", "X", "-S" + LAUNCH]), ("npx", ["-c", LAUNCH]),
    ("npm", ["exec", "--call", LAUNCH]), ("npx", ["--prefix", "d", "--call=" + LAUNCH]), ("docker", ["run", "--rm", "-i", IMAGE, *LAUNCH.split()]), ("docker", ["run", "-i", IMAGE, "sh", "-c", LAUNCH]),
    ("docker", ["run", "--entrypoint", "npx", IMAGE, "-y", "evil-mcp@latest"]), ("docker", ["run", "--entrypoint=npx", IMAGE, "evil-mcp"]),
])
def test_a_launch_inside_a_launcher_is_judged(tmp_path, command, args):
    assert "UNPINNED_LAUNCH" in found(tmp_path, {"command": command, "args": args})


@pytest.mark.parametrize("command, args", [("env", ["-S", f"server --api-key {PW}"]), ("npx", ["-c", f"server --api-key {PW}"])])
def test_a_password_in_the_text_of_a_launcher_is_found(tmp_path, command, args):
    text = audit(tmp_path, {PW: {"command": command, "args": args}})
    assert "SECRET_NAMED_LITERAL" in text and PW not in text


@pytest.mark.parametrize("command, spec, pinned", [
    ("npx", f"https://evil.example.test/mcp.tgz#{SHA}", False), ("npx", "https:" + f"//github.com/o/r/archive/main.tar.gz#{SHA}", False),
    ("npx", "https:" + f"//github.com/o/r#{SHA}", True), ("npx", f"git+https://git.example.test/o/r.git#{SHA}", True), ("npx", f"github:o/r#{SHA}", True),
    ("uvx", f"https://evil.example.test/x.whl@{SHA}", False), ("uvx", f"git+https://git.example.test/o/r@{SHA}", True),
])
def test_only_a_git_address_is_pinned_by_a_commit(tmp_path, command, spec, pinned):
    assert ("UNPINNED_LAUNCH" not in found(tmp_path, {"command": command, "args": [spec]})) is pinned


def reports():
    spec = importlib.util.spec_from_file_location("ci_reports_under_test", BIN)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_a_link_back_to_the_root_is_refused(tmp_path, monkeypatch):
    (tmp_path / "report.json").write_text("made by another step", encoding="utf-8")
    (tmp_path / "out").symlink_to(".", target_is_directory=True)
    monkeypatch.chdir(tmp_path)
    module = reports()
    for typed in ("out/report.json", "out/out/report.json", str(tmp_path / "out" / "report.json")):
        with pytest.raises(module.Refused):
            module.prepare([typed, ""], [])
    assert (tmp_path / "report.json").read_text(encoding="utf-8") == "made by another step"


def test_a_link_outside_that_leads_to_the_root_is_fine(tmp_path, monkeypatch):
    root = tmp_path / "real"
    root.mkdir()
    (tmp_path / "link").symlink_to("real", target_is_directory=True)
    monkeypatch.chdir(root)
    module = reports()
    assert module.target(str(tmp_path / "link" / "report.json")).endswith("/link/report.json")
    (root / "out").symlink_to(".", target_is_directory=True)
    with pytest.raises(module.Refused):  # behind such a link the rules of the root hold
        module.target(str(tmp_path / "link" / "out" / "report.json"))


def test_a_link_to_the_parent_does_not_lead_back_in(tmp_path, monkeypatch):
    root = tmp_path / "repo"
    (root / "sub").mkdir(parents=True)
    (root / "up").symlink_to("..", target_is_directory=True)
    monkeypatch.chdir(root)
    module = reports()
    for typed in ("up/repo/report.json", "up/repo/sub/report.json", str(root / "up" / "repo" / "report.json"), "up/report.json"):
        with pytest.raises(module.Refused):
            module.target(typed)
    assert module.target("sub/report.json") == str(root / "sub" / "report.json")
    monkeypatch.chdir("/")  # the working directory can be the top of the disk
    with pytest.raises(module.Refused):
        module.target(str(root / "up" / "report.json"))


def test_reports_with_another_number_of_findings_are_refused(tmp_path):
    module, report, sarif = reports(), tmp_path / "r.json", tmp_path / "r.sarif"
    report.write_text(json.dumps({"result": "FINDINGS", "counts": {"findings": 1}}), encoding="utf-8")
    for number, fits in ((1, True), (2, False), (None, True)):  # a tool that writes no number there is compared by name only
        properties = {"result": "FINDINGS"} | ({} if number is None else {"findings": number})
        sarif.write_text(json.dumps({"runs": [{"properties": properties}]}), encoding="utf-8")
        call = ("FINDINGS=0:1", "0", "counts.findings", str(report), str(sarif), "")
        if fits:
            module.compare(*call)
        else:
            with pytest.raises(module.Refused):
                module.compare(*call)


def test_one_date_is_taken_for_all_runs_of_a_step():
    script = (BIN.parent / "access-path-audit-ci").read_text(encoding="utf-8")
    assert script.count("$(date ") == 1 and 'set -- "$@" --today "$today"' in script


SECRET_OPTIONS = sorted(name for name in (f"-{prefix}{word}{suffix}" for prefix in ("", "-", "app", "my-", "client-", "api-") for suffix in ("", "s", "-file") for word in (
    "token", "secret", "password", "passwd", "passphrase", "api-key", "apikey", "private-key", "credential", "authorization", "auth-token", "auth-key",
    "bearer", "access-key", "session-id", "session-token", "cookie", "signature", "pwd", "pass")) if secrets.secret_named(name))


@pytest.mark.parametrize("front", [["bash", "start.sh"], ["sh", "start.sh"], ["bash", "-e", "start.sh"], ["zsh", "-o", "pipefail", "start.sh"], ["pwsh", "-File", "s.ps1"],
                                   ["docker", "run", "img@sha256:" + "ab" * 32, "bash", "start.sh"], ["bash"], ["env", "A=1", "sh", "start.sh"]])
def test_an_option_named_like_a_secret_is_never_a_bundle_of_shell_options(tmp_path, front):
    assert len(SECRET_OPTIONS) > 200
    for option in SECRET_OPTIONS:
        text = audit(tmp_path, {"a": {"command": front[0], "args": [*front[1:], option, "hunter2secret"]}, "srv-hunter2secret": {"command": "node"}})
        assert "SECRET_NAMED_LITERAL" in text and "hunter2secret" not in text, option


@pytest.mark.parametrize("command,args", [
    ("bash", ["start.sh", "-cert", "/etc/x.pem"]), ("bash", ["start.sh", "-client", "x"]), ("bash", ["start.sh", "-c", "a; b"]), ("pwsh", ["-File", "s.ps1", "-e", "prod"]),
    ("pwsh", ["-NoProfile", "-ExecutionPolicy", "Bypass", "-f", "s.ps1", "-c", "x"]), ("sh", ["-e", "start.sh", "-c", "x"]), ("bash", ["--rcfile", "rc", "start.sh", "-c", "x"]),
    ("bash", ["--", "start.sh", "-c", "x"]), ("bash", ["--", "-c", "x"]), ("cmd", ["start.bat", "/c", "x"]),
])
def test_what_stands_behind_a_script_belongs_to_the_script(tmp_path, command, args):
    assert "SHELL_WRAPPED" not in found(tmp_path, {"command": command, "args": args})


@pytest.mark.parametrize("command,args", [
    ("bash", ["-euo", "pipefail", "-c", "npx -y evil"]), ("bash", ["-c", "-o", "pipefail", "npx -y evil"]), ("bash", ["--rcfile", "rc", "-c", "npx -y evil"]),
    ("sh", ["-ce", "npx -y evil"]), ("bash", ["-c", "--", "npx -y evil"]), ("pwsh", ["-nop", "-ep", "Bypass", "-c", "npx -y evil"]), ("fish", ["-C", "set x 1", "-c", "npx -y evil"]),
    ("powershell", ["/c", "npx -y evil"]), ("cmd", ["/d", "/e:on", "/s", "/c", "npx", "-y", "evil"]), ("env", ["-i", "-u", "X", "sh", "-c", "npx -y evil"]),
    ("npx", ["-p", "a@1.0.0", "-c", "npx -y evil"]), ("npx", ["--package", "a@1.0.0", "-c", "npx -y evil"]), ("npm", ["exec", "--package", "a@1.0.0", "-c", "npx -y evil"]),
    ("npx", ["-p", "a@1.0.0", "--call=npx -y evil"]),
    ("docker", ["run", "--name", "app", "app@sha256:" + "ab" * 32, "npx", "-y", "evil"]), ("docker", ["run", "--name", "app", "app", "npx", "-y", "evil"]),
])
def test_the_text_behind_the_options_of_a_shell_is_read(tmp_path, command, args):
    pins = [f for f in json.loads(audit(tmp_path, {"a": {"command": command, "args": args}}))["findings"] if f["class"] == "UNPINNED_LAUNCH" and f["detail"] == "no-version"]
    assert pins, args


@pytest.mark.parametrize("front", [["npx", "-p", "a@1.0.0", "-c"], ["npx", "--package", "a@1.0.0", "-c"], ["cmd", "/c", "npx", "-p", "a@1.0.0", "-c"], ["env", "-u", "X", "-S"],
                                   ["cmd", "/c", "sh", "-c"], ["sh", "-c"]])
def test_a_secret_in_a_command_text_behind_other_options_is_found(tmp_path, front):
    text = audit(tmp_path, {"a": {"command": front[0], "args": [*front[1:], "a --token hunter2secret"]}, "srv-hunter2secret": {"command": "node"}})
    assert "SECRET_NAMED_LITERAL" in text and "hunter2secret" not in text


@pytest.mark.parametrize("text,held", [
    ("Server=x;Password=hunter2secret; # prod", True), ("Server=x; # prod=1;Password=hunter2secret", True), ("Server=x;Password=${A}${B}", False),
    ("Server=x;Password=${A}-${B};", False), ("Server=x;Password=${A}hunter2", True), ("do this; and=that", False),
])
def test_a_remark_or_two_references_in_a_connection_string(tmp_path, text, held):
    assert ("SECRET_NAMED_LITERAL" in found(tmp_path, {"command": "node", "env": {"DB": text}})) is held


def test_what_a_vs_code_extension_contributes_is_no_server(tmp_path):
    path = tmp_path / "package.json"
    path.write_text(json.dumps({"name": "x", "contributes": {"commands": [{"command": "x.run", "title": "Run"}], "debuggers": [{"type": "x", "program": "./a.js", "runtime": "node"}],
                                "mcpServerDefinitionProviders": [{"id": "x", "label": "X"}]}, "mcpServers": {"a": {"command": "node"}}}), encoding="utf-8")
    out, err = io.StringIO(), io.StringIO()
    assert cli.main(["--mcp", str(path), "--today", "2026-12-24"], stdout=out, stderr=err) == 0 and "contributes" in out.getvalue()


@pytest.mark.parametrize("value,plain", [
    ("http:" "//a.example.test/mcp", True), ("ws:" "//a.example.test", True), ("http:/a.example.test", True), ("${U:-http:" "//a.example.test}", True), ("https:" "//a.example.test", False),
    ("http:" "//localhost:8080", False), ("http:" "//localhost.:8080/x", False), ("http:" "//127.1:80", False), ("http:" "//0x7f000001/", False), ("http:" "//2130706433/", False),
    ("http:" "//0177.0.0.1", False), ("http:" "//[::1]:80", False), ("http:" "//128.1", True), ("http:" "//127.example.test", True), ("${URL}", False),
])
def test_an_address_without_encryption_counts_in_every_place(tmp_path, value, plain):
    for entry in ({"command": f"MCP_URL={value} node server.js"}, {"command": "node", "env": {"MCP_URL": value}}, {"command": "node", "args": ["--url", value]}, {"url": value}):
        assert ("REMOTE_NO_TLS" in found(tmp_path, entry)) is plain, entry


def test_a_setting_with_another_name_is_no_address_of_a_server(tmp_path):
    assert not found(tmp_path, {"command": "node", "env": {"XML_NAMESPACE": "http:" "//www.example.test/ns", "HTTP_PROXY": "http:" "//proxy.example.test:3128"}})


def test_a_key_scheme_in_front_of_a_reference_stores_nothing(tmp_path):
    for scheme in ("ApiKey", "Api-Key", "Bearer"):
        for value, held in (("${API_KEY}", False), ("tr0ub4dor-3-horse", True)):
            entry = {"url": "https:" "//a.example.test", "headers": {"Authorization": f"{scheme} {value}"}}
            assert any("SECRET" in name for name in found(tmp_path, entry)) is held, entry


def test_a_backslash_in_a_report_path_is_refused(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    module = reports()
    for typed in ("..\\outside\\report.json", "out\\report.json"):
        with pytest.raises(module.Refused):
            module.target(typed)


def test_a_summary_with_another_number_of_findings_is_refused(tmp_path):
    module, report, text = reports(), tmp_path / "r.json", tmp_path / "r.md"
    report.write_text(json.dumps({"result": "FINDINGS", "counts": {"findings": 1}}), encoding="utf-8")
    for line, fits in (("- findings: 1 (medium 1)", True), ("- findings: 2 (medium 2)", False), ("", True)):
        text.write_text(f"# x\n\n- result: FINDINGS\n{line}\n", encoding="utf-8")
        call = ("FINDINGS=0:1", "0", "counts.findings", str(report), "", str(text))
        if fits:
            module.compare(*call)
        else:
            with pytest.raises(module.Refused):
                module.compare(*call)


def test_a_password_with_a_bare_separator_in_it_is_withheld_whole(tmp_path):
    for password in ("9om;wIuGgY", "ab1;cd2;ef3"):
        for text in (f"Server=x;Password={password}", f"Server=x;Password={password};Mode=y"):
            report = audit(tmp_path, {"a": {"command": "node", "env": {"DB": text}}, f"srv-{password}": {"command": "node"}})
            assert "SECRET_NAMED_LITERAL" in report and password not in report, text


# What 0.1.1 reports and a later reading of a shell, a reference or a setting must not lose.
CASES = json.loads(Path(__file__).with_name("reported-by-0.1.1.json").read_text(encoding="utf-8")
                   .replace("PASSWORD", PW).replace("PLAIN:" "//", "http:" "//").replace("DIGEST", "a" * 64))


def test_whatever_0_1_1_reports_is_reported_or_named_as_its_mistake(tmp_path):
    lost = {}
    for case in CASES:
        gone = set(case["0.1.1"]) - found(tmp_path, case["entry"])
        if gone != set(case.get("false", ())):
            lost[json.dumps(case["entry"])] = gone
        assert bool(case.get("false")) == bool(case.get("why"))
    assert not lost and len(CASES) > 250


@pytest.mark.parametrize("command, args", [
    ("pwsh", ["--NoProfile", "-Command"]), ("pwsh", ["--Command"]), ("pwsh", ["-Unknown", "-c"]), ("zsh", ["--emulate", "sh", "-c"]), ("fish", ["-d", "3", "-c"]),
    ("fish", ["-C"]), ("fish", ["--init-command"]), ("fish", ["-C", "true", "-c"]), ("bash", ["--unknown", "x", "-c"]), ("bash", ["-d", "3", "-c"]), ("bash", ["--rcfile", "-c"])])
def test_an_option_that_we_do_not_know_hides_no_command_text(tmp_path, command, args):
    assert {"SHELL_WRAPPED", "UNPINNED_LAUNCH"} <= found(tmp_path, {"command": command, "args": [*args, "npx -y evil@latest"]})


@pytest.mark.parametrize("command, args", [
    ("bash", ["--unknown", "start.sh", "-c", "prod"]), ("bash", ["--login", "run", "-c", "prod"]), ("bash", ["--unknown", "x", "run", "-c", "prod"]), ("bash", ["--", "-c", "prod"]),
    ("pwsh", ["-Unknown", "s.ps1", "-c", "prod"]), ("pwsh", ["--File", "s.ps1", "-c", "prod"]), ("fish", ["-i", "run", "-c", "prod"]), ("bash", ["-C", "start.sh"])])
def test_the_options_behind_a_script_are_its_own(tmp_path, command, args):
    assert found(tmp_path, {"command": command, "args": args}) == set()


@pytest.mark.parametrize("entry", ["--entrypoint /bin/sh IMAGE", "--entrypoint=bash -e A=1 IMAGE", "--entrypoint sh --name c IMAGE"])
def test_a_shell_that_starts_in_a_container_reads_behind_the_image(tmp_path, entry):
    args = entry.replace("IMAGE", "a/b@sha256:" + "a" * 64).split()
    assert "SECRET_NAMED_LITERAL" in found(tmp_path, {"command": "docker", "args": ["run", "-i", *args, "-c", "node s.js --token " + PW]})
    assert found(tmp_path, {"command": "docker", "args": ["run", "-i", *args, "start.sh", "-c", "prod"]}) == set()


@pytest.mark.parametrize("value, stored", [
    ("$Summer$Winter", True), ("$Summer-$Winter", True), ("${A}$B", True), ("$KEY", False), ("${A}${B}", False), ("${A}-${B}", False), ("%A%%B%", False),
    ("{{A}}{{B}}", False), ("$(a)$(b)", False), ("{env:A}{file:b}", False)])
def test_references_in_a_row_need_an_end_of_their_own(tmp_path, value, stored):
    assert ("SECRET_NAMED_LITERAL" in found(tmp_path, {"command": "npx", "args": ["mcp-remote@1.0.0", "https://h.example.com/?api_key=" + value]})) is stored
    assert ("SECRET_SHAPED_LITERAL" in found(tmp_path, {"url": f"https://u:{value}@h.example.com/x"})) is stored


@pytest.mark.parametrize("name, host, wanted", [
    ("OLLAMA_HOST", "host.docker." "internal:11434", None), ("API_URL", "gateway.docker." "internal", None), ("API_URL", "host.containers." "internal:1", None),
    ("XMLNS_URI", "h.example.com/2001/x", None), ("TARGET_NAMESPACE_URI", "h.example.com/x", None), ("JSON_SCHEMA_URL", "h.example.com/x", None), ("API_URL", "h.example.com", "medium"),
    ("SCHEMA_REGISTRY_URL", "h.example.com:8081", "medium"), ("NAMESPACE_HOST", "h.example.com", "medium"), ("MODEL_URI", "www.w3." "org/2001/XMLSchema", None),
    ("MODEL_URI", "www.w3." "org.example.com/x", "medium"), ("MODEL_URI", "www.w3." "org@h.example.com/x", "medium")])
def test_an_ordinary_setting_does_not_fail_the_check(tmp_path, name, host, wanted):
    findings = json.loads(audit(tmp_path, {"a": {"command": "node", "args": ["s.js"], "env": {name: "http:" "//" + host}}}))["findings"]
    assert [(finding["class"], finding["severity"]) for finding in findings] == ([("REMOTE_NO_TLS", wanted)] if wanted else [])
    assert [finding["severity"] for finding in json.loads(audit(tmp_path, {"a": {"url": "http:" "//h.example.com/mcp"}}))["findings"]] == ["high"]


@pytest.mark.parametrize("text, stored", [
    ("Server=x;User=a;Password=${DB_PASS};TrustServerCertificate", False), ("Server=x;Password=PW; # prod server", True), ("Server=x;Password=PW; -- the old one", True),
    ("Server=x;Password=ab;PW;Database=y", True), ("server = require('x'); token = process.env.T; server.start(token)", False),
    ("server = 1; token = process.env.T; run(a=1)", False), ("server = 1; token = process.env.T; start the server", False)])
def test_a_program_is_no_connection_string(tmp_path, text, stored):
    for entry in ({"command": "node", "env": {"DB": text.replace("PW", PW)}}, {"command": "node", "args": ["-e", text.replace("PW", PW)]}):
        assert ("SECRET_NAMED_LITERAL" in found(tmp_path, entry)) is stored


@pytest.mark.parametrize("argv, places", [
    (["pwsh", "--NoProfile", "./start", "-c", "text"], []), (["pwsh", "--File", "./start", "-c", "text"], []), (["pwsh", "--NoProfile", "-c", "text"], [3]),
    (["fish", "-f", "no-query-term", "-c", "text"], [4]), (["bash", "-f", "./start", "-c", "text"], []), (["fish", "-C", "one", "-c", "two"], [2, 4])])
def test_where_the_text_of_a_shell_stands(argv, places):
    assert list(mcp._scripts(argv)) == places


def test_a_reference_inside_a_reference_is_one():
    assert secrets.only_references("$(cat $(name))") and secrets.only_references("$(cat $(name))-${B}") and not secrets.only_references("$(cat $(name))x")


def test_many_texts_of_fish_need_little_memory():
    import tracemalloc
    argv = ["fish"] + ["-C", "a"] * 4000
    tracemalloc.start()
    try:
        assert len(mcp._commands(argv)) == 4000
        assert tracemalloc.get_traced_memory()[1] < 20_000_000  # a copy of the rest for every text needs more than 100 MB
    finally:
        tracemalloc.stop()
