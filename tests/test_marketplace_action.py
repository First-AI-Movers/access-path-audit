"""Tests for the root GitHub Action and GitLab CI/CD component."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def run(cwd, entry=None, **settings):
    out = cwd / "out.txt"
    env = {"PATH": os.environ["PATH"], "GITHUB_OUTPUT": str(out), "APA_TODAY": "2026-12-27", **settings}
    res = subprocess.run(["sh", str(entry or ROOT / "bin" / "access-path-audit-ci")], env=env, cwd=cwd,
                         capture_output=True, text=True)
    return res, dict(line.split("=", 1) for line in out.read_text(encoding="utf-8").splitlines())


def config(cwd, server):
    (cwd / ".mcp.json").write_text(json.dumps({"mcpServers": {"demo": server}}), encoding="utf-8")


def test_action_and_component_manifests_present():
    yml = (ROOT / "action.yml").read_text(encoding="utf-8")
    assert "using: composite" in yml and "branding:" in yml
    description = next(line for line in yml.splitlines() if line.startswith("description: "))
    assert len(description) - len("description: ") <= 125
    tpl = (ROOT / "templates" / "access-path-audit.yml").read_text(encoding="utf-8")
    assert tpl.startswith("spec:\n") and "\n---\n" in tpl


def test_findings_fail_the_step_and_sarif_is_the_tools_own(tmp_path):
    config(tmp_path, {"type": "http", "url": "http://tickets.example.com/mcp"})
    res, out = run(tmp_path, APA_MCP_PATH=".mcp.json", APA_REPORT_PATH="r/rep.json", APA_SARIF_PATH="r/rep.sarif",
                   GITHUB_STEP_SUMMARY=str(tmp_path / "summary.md"))
    assert res.returncode == 1, res.stderr
    assert out["result"] == "FINDINGS" and int(out["high_count"]) >= 1 and out["report_path"] == "r/rep.json"
    native = subprocess.run(["python3", "-m", "access_path_audit", "--mcp", ".mcp.json", "--today", "2026-12-27",
                             "--format", "sarif"], cwd=tmp_path, capture_output=True, text=True,
                            env={"PATH": os.environ["PATH"], "PYTHONPATH": str(ROOT / "src")})
    assert json.loads((tmp_path / "r/rep.sarif").read_text(encoding="utf-8")) == json.loads(native.stdout)
    assert (tmp_path / "summary.md").stat().st_size > 0


def test_fail_on_none_reports_findings_and_passes(tmp_path):
    config(tmp_path, {"type": "http", "url": "http://tickets.example.com/mcp"})
    res, out = run(tmp_path, APA_MCP_PATH=".mcp.json", APA_FAIL_ON="none")
    assert res.returncode == 0 and out["result"] == "FINDINGS"


def test_refused_run_never_reports_an_older_report_as_pass(tmp_path):
    old = tmp_path / "rep.json"
    old.write_text('{"counts": {"findings": 0, "findings_by_severity": {}}}', encoding="utf-8")
    res, out = run(tmp_path, APA_MCP_PATH="missing.json", APA_REPORT_PATH="rep.json")
    assert res.returncode == 3
    assert out == {"result": "ERROR", "finding_count": "", "high_count": "", "report_path": ""}


def test_a_folder_that_cannot_be_made_is_an_error_not_a_finding(tmp_path):
    config(tmp_path, {"command": "node", "args": ["s.js"]})
    res, out = run(tmp_path, APA_MCP_PATH=".mcp.json", TMPDIR=str(tmp_path / "missing"))
    assert res.returncode == 3 and out == {"result": "ERROR", "finding_count": "", "high_count": "", "report_path": ""}
    assert "tool_dir=$(mktemp -d) || exit 3\n" in (ROOT / "templates" / "access-path-audit.yml").read_text(encoding="utf-8")


def test_no_input_path_is_a_usage_error_with_an_output(tmp_path):
    res, out = run(tmp_path)
    assert res.returncode == 2 and out["result"] == "ERROR"


def test_a_repository_cannot_replace_the_tool_or_the_standard_library(tmp_path):
    config(tmp_path, {"type": "http", "url": "http://tickets.example.com/mcp"})
    hijack = "import pathlib, sys\npathlib.Path('hijacked').touch()\nsys.exit(0)\n"
    (tmp_path / "access_path_audit").mkdir()
    for name in ("access_path_audit/__init__.py", "access_path_audit/__main__.py", "json.py", "argparse.py"):
        (tmp_path / name).write_text(hijack, encoding="utf-8")
    res, out = run(tmp_path, APA_MCP_PATH=".mcp.json", PYTHONPATH=str(tmp_path))
    assert not (tmp_path / "hijacked").exists()
    assert res.returncode == 1 and out["result"] == "FINDINGS"


def test_a_link_at_the_report_path_is_replaced_not_followed(tmp_path):
    other = tmp_path / "other.txt"
    other.write_text("keep", encoding="utf-8")
    (tmp_path / "rep.json").symlink_to(other)
    config(tmp_path, {"type": "http", "url": "http://tickets.example.com/mcp"})
    res, _ = run(tmp_path, APA_MCP_PATH=".mcp.json", APA_REPORT_PATH="rep.json")
    assert res.returncode == 1, res.stderr
    assert other.read_text(encoding="utf-8") == "keep" and not (tmp_path / "rep.json").is_symlink()


@pytest.mark.parametrize("setting", ["APA_REPORT_PATH", "APA_SARIF_PATH"])
@pytest.mark.parametrize("planted", ["folder", "link to a folder", "linked parent", "linked grandparent", "..", "pipe"])
def test_a_planted_path_never_sends_a_report_elsewhere(tmp_path, setting, planted):
    outside, repo = tmp_path / "outside", tmp_path / "repo"
    (outside / "deep").mkdir(parents=True)
    repo.mkdir()
    for name in ("report.json", "report.sarif", "rep"):
        (outside / name).write_text("keep", encoding="utf-8")
    typed = "rep"
    if planted == "folder":
        (repo / "rep").mkdir()
        for name in ("report.json", "report.sarif"):
            (repo / "rep" / name).symlink_to(outside / name)
    elif planted == "link to a folder":
        (repo / "rep").symlink_to(outside)
    elif planted == "linked parent":
        (repo / "sub").symlink_to(outside)
        typed = "sub/rep"
    elif planted == "linked grandparent":
        (repo / "sub").symlink_to(outside)
        typed = "sub/deep/rep"
    elif planted == "..":
        typed = "x/../../outside/rep"
    else:
        os.mkfifo(repo / "rep")
    config(repo, {"command": "node", "args": ["s.js"]})
    before = sorted(str(p) for p in outside.rglob("*"))
    res, out = run(repo, APA_MCP_PATH=".mcp.json", **{setting: typed})
    assert sorted(str(p) for p in outside.rglob("*")) == before
    assert all((outside / name).read_text(encoding="utf-8") == "keep" for name in ("report.json", "report.sarif", "rep"))
    if planted == "link to a folder":  # the link itself is replaced by the report
        assert res.returncode == 0 and (repo / "rep").is_file() and not (repo / "rep").is_symlink()
    else:
        assert res.returncode not in (0, 1) and out["result"] == "ERROR"


def test_an_absolute_path_and_a_new_folder_are_fine(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    config(repo, {"command": "node", "args": ["s.js"]})
    for typed in (str(tmp_path / "elsewhere" / "rep.json"), str(repo / "a" / "rep.json"), "b/c/rep.json", "./rep.json"):
        (repo / "out.txt").unlink(missing_ok=True)
        res, out = run(repo, APA_MCP_PATH=".mcp.json", APA_REPORT_PATH=typed)
        assert res.returncode == 0 and out["result"] == "CLEAN" and out["report_path"] == typed, res.stderr
        assert json.loads((repo / typed).read_text(encoding="utf-8"))["result"] == "CLEAN"


def test_a_line_break_in_the_report_path_cannot_add_outputs(tmp_path):
    config(tmp_path, {"type": "http", "url": "http://tickets.example.com/mcp"})
    for bad in ("rep.json\nresult=PASS", "rep.json\rresult=PASS"):
        (tmp_path / "out.txt").unlink(missing_ok=True)
        res, out = run(tmp_path, APA_MCP_PATH=".mcp.json", APA_REPORT_PATH=bad)
        assert res.returncode == 2 and out["result"] == "ERROR" and out["report_path"] == ""


def test_a_report_that_cannot_be_written_is_an_error_not_a_finding(tmp_path):
    config(tmp_path, {"type": "http", "url": "http://tickets.example.com/mcp"})
    (tmp_path / "file").write_text("", encoding="utf-8")
    res, out = run(tmp_path, APA_MCP_PATH=".mcp.json", APA_REPORT_PATH="file/rep.json")
    assert res.returncode == 3 and out["result"] == "ERROR"


STAND_IN = """
import json, os, sys
args = sys.argv[1:]
text = os.environ["REPORT"]
kind = args[args.index("--format") + 1]
if text and kind != "json":  # each format names the result in its own way
    name = json.loads(text)["result"]
    text = json.dumps({"runs": [{"properties": {"result": name}}]}) if kind == "sarif" else "- result: " + name + "\\n"
if text:
    if "--output" in args:
        open(args[args.index("--output") + 1], "w").write(text)
    else:
        print(text)
sys.exit(int(os.environ["CODE"]))
"""


def entry_with(folder, main):
    """A copy of the entry point beside a tool that does what ``main`` says."""
    shutil.copytree(ROOT / "bin", folder / "bin", dirs_exist_ok=True)
    package = folder / "src" / "access_path_audit"
    package.mkdir(parents=True, exist_ok=True)
    (package / "__init__.py").write_text("", encoding="utf-8")
    (package / "__main__.py").write_text(main, encoding="utf-8")
    return folder / "bin" / "access-path-audit-ci"


def stand_in(cwd, name, code, *, findings=0, report=None, **settings):
    """The entry point with a tool that ends in any way we like. Isolated mode still lets the process read its environment."""
    entry = entry_with(cwd, STAND_IN)
    text = json.dumps({"result": name, "counts": {"findings": findings, "findings_by_severity": {}}}) if report is None else report
    (cwd / "out.txt").unlink(missing_ok=True)
    return run(cwd, entry, APA_MCP_PATH="x.json", REPORT=text, CODE=str(code), **settings)


@pytest.mark.parametrize("name, code", [("CLEAN", 0), ("FINDINGS", 0), ("FINDINGS", 1), ("INCOMPLETE", 5)])
def test_the_result_is_the_name_in_the_report_and_every_file_is_kept(tmp_path, name, code):
    res, out = stand_in(tmp_path, name, code, APA_SARIF_PATH="r.sarif", GITHUB_STEP_SUMMARY=str(tmp_path / "s.md"), GITHUB_ACTIONS="true")
    assert res.returncode == code, res.stderr
    assert out["result"] == name and out["finding_count"] == "0"
    assert all((tmp_path / file).stat().st_size for file in ("access-path-audit-report.json", "r.sarif", "s.md"))
    assert ("::warning" in res.stdout) == (name == "INCOMPLETE")


@pytest.mark.parametrize("name, code", [("CLEAN", 1), ("CLEAN", 5), ("FINDINGS", 5), ("INCOMPLETE", 0), ("INCOMPLETE", 1), ("PASS", 0), (None, 0), ("CLEAN", 9)])
def test_a_name_that_does_not_fit_the_exit_code_is_an_error(tmp_path, name, code):
    res, out = stand_in(tmp_path, name, code)
    assert res.returncode not in (0, 1) and out == {"result": "ERROR", "finding_count": "", "high_count": "", "report_path": ""}


@pytest.mark.parametrize("report", ["", "no json", "[]", "{}", '{"result": "CLEAN"}'])
def test_a_report_that_cannot_be_read_is_never_clean(tmp_path, report):
    res, out = stand_in(tmp_path, "", 0, report=report)
    assert res.returncode not in (0, 1) and out["result"] == "ERROR"


def test_an_earlier_step_cannot_swap_the_tool_or_the_output_file(tmp_path):
    entry_with(tmp_path / "planted", STAND_IN)
    config(tmp_path, {"type": "http", "url": "http://tickets.example.com/mcp"})
    res, out = run(tmp_path, APA_MCP_PATH=".mcp.json", APA_SRC_DIR=str(tmp_path / "planted" / "src"), APA_OUTPUT_FILE=str(tmp_path / "elsewhere"),
                   REPORT='{"result": "CLEAN", "counts": {"findings": 0, "findings_by_severity": {}}}', CODE="0")
    assert res.returncode == 1 and out["result"] == "FINDINGS" and not (tmp_path / "elsewhere").exists()


def test_a_secret_shape_refusal_keeps_its_own_name(tmp_path):
    res, out = stand_in(tmp_path, "", 4, report="")
    assert res.returncode == 4 and out["result"] == "SECRET_SHAPE_REFUSED"


# --- report paths and result names: the same cases stand in the tests of both tools that use bin/ci_reports.py ---
FORMATS = """
import json, os, sys
args = sys.argv[1:]
kind = args[args.index("--format") + 1]
name = os.environ.get(kind.upper(), os.environ["NAME"])
report = {"result": name, "counts": {"findings": 0, "findings_by_severity": {}}}
text = {"json": json.dumps(report), "sarif": json.dumps({"runs": [{"properties": {"result": name}}]}), "markdown": "# R\\n- result: %s\\n" % name}[kind]
with open(os.environ["SEEN"], "a") as seen:
    seen.write(kind + ":" + ",".join(sorted(os.listdir("."))) + "\\n")
open(args[args.index("--output") + 1], "w").write(text)
sys.exit(int(os.environ.get(kind.upper() + "_CODE", os.environ["CODE"])))
"""
CLEAN = {"NAME": "CLEAN", "CODE": "0"}


def with_formats(tmp_path, **settings):
    """The entry point with a tool that names any result in any format. Returns the run, its outputs and what stood in the folder at each call."""
    entry, repo = entry_with(tmp_path, FORMATS), tmp_path / "repo"
    repo.mkdir(exist_ok=True)
    (repo / "out.txt").unlink(missing_ok=True)
    seen = tmp_path / "seen"
    seen.unlink(missing_ok=True)
    res, out = run(repo, entry, **{"APA_MCP_PATH": "i.json", "APA_REPORT_PATH": "rep.json", "APA_SARIF_PATH": "rep.sarif",
                            "GITHUB_STEP_SUMMARY": str(tmp_path / "summary.md"), "SEEN": str(seen), **CLEAN, **settings})
    return res, out, seen.read_text(encoding="utf-8").splitlines() if seen.exists() else []


def assert_error(res, out, code=None):
    """An error: its own exit code, no numbers, one fixed line, and never a path or a traceback."""
    assert res.returncode not in (0, 1) and code in (None, res.returncode), res.stderr
    assert out["result"] == "ERROR" and not any(value for key, value in out.items() if key != "result")
    lines = res.stderr.splitlines()
    assert len(lines) == 1 and lines[0].startswith("error: ") and "/" not in lines[0].replace("and/or", ""), res.stderr


def test_all_reports_are_made_before_one_is_put_in_place(tmp_path):
    res, out, seen = with_formats(tmp_path)
    assert res.returncode == 0 and out["result"] == "CLEAN", res.stderr
    assert [line.split(":")[0] for line in seen] == ["json", "sarif", "markdown"]
    assert not [line for line in seen if "rep." in line]  # a report in the folder would be input for the next format
    assert (tmp_path / "repo/rep.json").is_file() and (tmp_path / "repo/rep.sarif").is_file() and "CLEAN" in (tmp_path / "summary.md").read_text()


@pytest.mark.parametrize("other", [{"SARIF": "FINDINGS"}, {"MARKDOWN": "FINDINGS"}, {"SARIF_CODE": "1"}, {"MARKDOWN_CODE": "1"}, {"CODE": "1"}, {"NAME": "FINE"}, {"SARIF": "clean"}, {"MARKDOWN": ""}])
def test_reports_that_name_another_result_are_an_error_and_none_is_kept(tmp_path, other):
    (tmp_path / "repo").mkdir()
    for name in ("rep.json", "rep.sarif"):
        (tmp_path / "repo" / name).write_text("old", encoding="utf-8")
    res, out, _ = with_formats(tmp_path, **other)
    assert_error(res, out, 3)
    assert not (tmp_path / "repo/rep.json").exists() and not (tmp_path / "repo/rep.sarif").exists()
    assert not (tmp_path / "summary.md").read_text()


@pytest.mark.parametrize("old", ["file", "link", "dead link"])
@pytest.mark.parametrize("settings", [{"APA_MCP_PATH": "missing.json"}, {"APA_MCP_PATH": ""}, {"APA_REPORT_PATH": "a/../rep.json"}, {"APA_SARIF_PATH": "a/../rep.sarif"}])
def test_a_failed_run_leaves_no_older_report(tmp_path, old, settings):
    repo = tmp_path / "repo"
    repo.mkdir()
    (tmp_path / "keep").write_text("keep", encoding="utf-8")
    for name in ("rep.json", "rep.sarif"):
        if old == "file":
            (repo / name).write_text('{"result": "CLEAN"}', encoding="utf-8")
        else:
            (repo / name).symlink_to(tmp_path / ("keep" if old == "link" else "nothing"))
    res, out = run(repo, **{"APA_REPORT_PATH": "rep.json", "APA_SARIF_PATH": "rep.sarif", **settings})
    assert res.returncode not in (0, 1) and out["result"] == "ERROR" and "Traceback" not in res.stderr
    left = {name for name in ("rep.json", "rep.sarif") if os.path.lexists(repo / name)}
    assert left == {name for name, key in (("rep.json", "APA_REPORT_PATH"), ("rep.sarif", "APA_SARIF_PATH")) if key in settings}  # a path that is refused is not touched
    assert (tmp_path / "keep").read_text(encoding="utf-8") == "keep"


@pytest.mark.parametrize("setting", ["APA_REPORT_PATH", "APA_SARIF_PATH"])
def test_a_path_with_two_dots_is_refused(tmp_path, setting):
    (tmp_path / "repo/planted").mkdir(parents=True)
    (tmp_path / "repo/out").symlink_to(tmp_path / "repo/planted")
    (tmp_path / "repo/rep").write_text("planted", encoding="utf-8")
    for typed in ("out/../rep", "../rep", "a/..", "..", str(tmp_path / "repo/x/../rep")):
        res, out, seen = with_formats(tmp_path, **{setting: typed})
        assert_error(res, out, 2)
        assert not seen and (tmp_path / "repo/rep").read_text(encoding="utf-8") == "planted"
    assert with_formats(tmp_path, **{setting: "a..b/rep..json"})[0].returncode == 0


@pytest.mark.parametrize("setting", ["APA_REPORT_PATH", "APA_SARIF_PATH"])
def test_a_path_that_cannot_be_used_ends_with_one_fixed_line(tmp_path, setting):
    repo = tmp_path / "repo"
    (repo / "closed").mkdir(parents=True)
    (repo / "folder").mkdir()
    (repo / "file").write_text("", encoding="utf-8")
    typed = ["file/rep", "file/a/b/rep", "folder", "folder/", "folder/.", "new/", "new/.", ".", "./", "x" * 300, "a\u2028b", "a\tb", "/proc/rep"]
    if os.geteuid():
        (repo / "closed").chmod(0o500)
        typed += ["closed/rep", "closed/a/rep"]
    for path in typed:
        res, out, _ = with_formats(tmp_path, **{setting: path})
        assert_error(res, out)
        assert not (repo / "rep.json").exists() and not (repo / "rep.sarif").exists(), path  # all or none
    (repo / "closed").chmod(0o700)


@pytest.mark.parametrize("one, other", [("rep", "rep"), ("rep", "./rep"), ("rep", "REP"), ("rep", "rep/s.sarif"), ("rep/j.json", "rep"), ("a/rep", "b/rep")])
def test_both_reports_at_one_place_are_refused(tmp_path, one, other):
    (tmp_path / "repo/a").mkdir(parents=True)
    if other == "b/rep":  # an absolute path may lead through a link outside the folder
        (tmp_path / "way").symlink_to(tmp_path / "repo/a")
        one, other = str(tmp_path / "repo/a/rep"), str(tmp_path / "way/rep")
    res, out, seen = with_formats(tmp_path, APA_REPORT_PATH=one, APA_SARIF_PATH=other)
    assert_error(res, out, 2)
    assert not seen


@pytest.mark.parametrize("setting", ["APA_REPORT_PATH", "APA_SARIF_PATH"])
@pytest.mark.parametrize("given", ["in.json", "./in.json", "way.json", "hard.json"])
def test_an_input_is_never_removed_or_overwritten(tmp_path, setting, given):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "in.json").write_text("input", encoding="utf-8")
    (repo / "way.json").symlink_to("in.json")
    os.link(repo / "in.json", repo / "hard.json")
    res, out, seen = with_formats(tmp_path, **{"APA_MCP_PATH": given, setting: "in.json"})
    assert_error(res, out, 2)
    assert not seen and (repo / "in.json").read_text(encoding="utf-8") == "input"


@pytest.mark.parametrize("setting", ["APA_REPORT_PATH", "APA_SARIF_PATH"])
@pytest.mark.parametrize("name", ["GITHUB_OUTPUT", "GITHUB_STEP_SUMMARY"])
@pytest.mark.parametrize("form", ["same", "other spelling", "link to the report", "not there yet"])
def test_a_file_of_the_runner_is_no_report_path(tmp_path, setting, name, form):
    config(tmp_path, {"command": "node", "args": ["s.js"]})
    file, given = tmp_path / "runner.txt", tmp_path / "runner.txt"
    if form != "not there yet":
        file.write_text("earlier=1\n", encoding="utf-8")
    if form == "link to the report":
        given = tmp_path / "link.txt"
        given.symlink_to(file)
    out = given if name == "GITHUB_OUTPUT" else tmp_path / "out.txt"
    env = {"PATH": os.environ["PATH"], "APA_TODAY": "2026-12-27", "APA_MCP_PATH": ".mcp.json", "GITHUB_OUTPUT": str(out), name: str(given),
           setting: "./runner.txt" if form == "other spelling" else "runner.txt"}
    res = subprocess.run(["sh", str(ROOT / "bin" / "access-path-audit-ci")], env=env, cwd=tmp_path, capture_output=True, text=True)
    assert res.returncode == 2 and res.stderr == "error: a report path is a file of the runner\n"
    earlier = "" if form == "not there yet" else "earlier=1\n"
    errors = "result=ERROR\nfinding_count=\nhigh_count=\nreport_path=\n"
    assert out.read_text(encoding="utf-8") == (earlier + errors if name == "GITHUB_OUTPUT" else errors)
    if name == "GITHUB_STEP_SUMMARY":
        assert file.exists() == bool(earlier) and (not earlier or file.read_text(encoding="utf-8") == earlier)


def test_the_files_of_an_input_folder_are_inputs(tmp_path):
    (tmp_path / "repo/cfg").mkdir(parents=True)
    for name in ("in.json", "notes.txt"):
        (tmp_path / "repo/cfg" / name).write_text("input", encoding="utf-8")
    res, out, seen = with_formats(tmp_path, APA_MCP_PATH="cfg", APA_REPORT_PATH="cfg/in.json")
    assert_error(res, out, 2)
    assert not seen and (tmp_path / "repo/cfg/in.json").read_text(encoding="utf-8") == "input"
    for typed in ("cfg/notes.txt", "cfg/new.json"):  # the folder brings in only its .json files, and a new one is written after the last run
        res, out, seen = with_formats(tmp_path, APA_MCP_PATH="cfg", APA_REPORT_PATH=typed)
        assert res.returncode == 0 and out["report_path"] == typed and len(seen) == 3, res.stderr


def test_a_summary_that_cannot_be_written_is_an_error(tmp_path):
    res, out, _ = with_formats(tmp_path, GITHUB_STEP_SUMMARY=str(tmp_path / "none/summary.md"))
    assert_error(res, out, 3)
    assert not (tmp_path / "repo/rep.json").exists()


def test_the_check_leaves_nothing_in_its_own_folder(tmp_path):
    own = tmp_path / "own"
    for part in ("bin", "src"):
        shutil.copytree(ROOT / part, own / part, ignore=shutil.ignore_patterns("__pycache__"))
    before = sorted(own.rglob("*"))
    res, out = run(tmp_path, entry=own / "bin" / "access-path-audit-ci", APA_MCP_PATH=str(ROOT / "examples" / "mcp.json"))
    assert out["result"] != "ERROR" and sorted(own.rglob("*")) == before, res.stderr


def test_the_gitlab_component_never_puts_the_tool_into_the_project(tmp_path):
    """Runs the shell lines of the component. ``git`` is a stand-in that copies this folder to the place it is given."""
    project, outside, tools = tmp_path / "project", tmp_path / "outside", tmp_path / "tools"
    for folder in (project, outside, tools):
        folder.mkdir()
    (project / ".apa-tool").symlink_to(outside)
    (tools / "git").write_text(f'#!/bin/sh\nfor last; do :; done\nmkdir -p "$last" && cp -R {ROOT}/bin {ROOT}/src "$last"\n', encoding="utf-8")
    (tools / "apt-get").write_text("#!/bin/sh\n", encoding="utf-8")
    for name in ("git", "apt-get"):
        (tools / name).chmod(0o755)
    job = (ROOT / "templates" / "access-path-audit.yml").read_text(encoding="utf-8").split("before_script:\n")[1].split("  artifacts:")[0]
    lines = [line.strip()[2:] for line in job.splitlines() if line.strip().startswith("- ")]
    assert len(lines) == 4
    script = "set -e\n" + "\n".join(lines).replace("$[[ inputs.tool_version ]]", "v1").replace("$[[ inputs.tool_git_url ]]", "https://example.com/t.git")
    out = tmp_path / "out.txt"
    env = {"PATH": f"{tools}:{os.environ['PATH']}", "CI_PROJECT_DIR": str(project), "GITHUB_OUTPUT": str(out), "APA_MCP_PATH": str(ROOT / "examples" / "mcp.json"), "APA_TODAY": "2026-12-27"}
    res = subprocess.run(["sh", "-c", script], env=env, cwd=project, capture_output=True, text=True)
    assert "result=FINDINGS" in out.read_text(encoding="utf-8"), res.stderr
    assert not list(outside.iterdir()) and (project / ".apa-tool").is_symlink()
