"""rulewright detection agent orchestrator.

Runs Claude Code headless with the draft-detection skill for one ATT&CK technique, lets the agent
reach only the two MCP servers plus a few read/write tools, then checks what it produced and opens
a pull request. The model drafts; this script and a human decide what lands.

Usage (from the repo root, on a clean main):
  uv run agent/run.py T1059.001 --window "2026-12-15 14:00-14:30 ET on desktop-kk09osv as noob.two"
  uv run agent/run.py T1059.001 --window "..." --no-pr        # stop after local checks
  uv run agent/run.py T1059.001 --window "..." --model opus

What the agent can do (enforced by --allowedTools / --disallowedTools, not by asking nicely):
  - call every tool on the rulewright-siem and rulewright-intel MCP servers
  - read the repository (Read, Glob, Grep) and load skills (Skill)
  - create or edit files under rules/ and tests/cases/ only
  - no shell, no web, no git, no GitHub, no deploy

What this script then checks before anything is committed:
  - the only changes are NEW files under rules/, tests/cases/ and tests/fixtures/; any edit to an
    existing tracked file aborts the run
  - exactly one new rule, saved as .yml, with status experimental
  - a case file for it that references fixtures which exist
  - `sigma check` passes on the new rule
CI then replays the fixtures on the pull request, and a human reviews, merges and approves the deploy.

Requires: Claude Code logged in (`claude`), GitHub CLI logged in (`gh`), ES_URL and ES_API_KEY in the
environment for the SIEM server.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from datetime import datetime
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parents[1]
REPORTS = REPO / "build" / "agent"
TECHNIQUE = re.compile(r"^T\d{4}(\.\d{3})?$")

ALLOWED_TOOLS = [
    "mcp__rulewright-siem",     # server-level rule: every tool on that server
    "mcp__rulewright-intel",
    "Read", "Glob", "Grep", "Skill",
    "Write(rules/**)", "Edit(rules/**)",
    "Write(tests/cases/**)", "Edit(tests/cases/**)",
]
DISALLOWED_TOOLS = ["Bash", "PowerShell", "WebFetch", "WebSearch", "NotebookEdit"]
# New files the agent's work may legitimately create (fixtures come from the SIEM server's export_fixture).
ALLOWED_NEW = ("rules/", "tests/cases/", "tests/fixtures/")


def sh(*cmd: str, check: bool = True, capture: bool = True) -> subprocess.CompletedProcess:
    exe = shutil.which(cmd[0]) or cmd[0]
    return subprocess.run([exe, *cmd[1:]], cwd=REPO, check=check, text=True, encoding="utf-8",
                          capture_output=capture)


def git(*args: str) -> str:
    return sh("git", *args).stdout.strip()


def fail(msg: str) -> int:
    print(f"ABORT: {msg}", file=sys.stderr)
    return 1


def preflight(no_pr: bool) -> str | None:
    if not shutil.which(os.environ.get("RULEWRIGHT_CLAUDE", "claude")):
        return "Claude Code (`claude`) is not on PATH."
    if not no_pr and not shutil.which("gh"):
        return "GitHub CLI (`gh`) is not on PATH; install it or pass --no-pr."
    for var in ("ES_URL", "ES_API_KEY"):
        if not os.environ.get(var):
            return f"{var} is not set; the SIEM server needs it."
    if not (REPO / ".mcp.json").is_file():
        return ".mcp.json is missing at the repo root (check the leading dot)."
    if not (REPO / ".claude" / "skills" / "draft-detection" / "SKILL.md").is_file():
        return ".claude/skills/draft-detection/SKILL.md is missing (the folder name is the command name)."
    if git("branch", "--show-current") != "main":
        return "start from main (`git switch main`)."
    if git("status", "--porcelain"):
        return "working tree is not clean; commit or stash first."
    return None


def changed_files() -> tuple[list[str], list[str]]:
    """(new untracked files, modified/deleted tracked files), as repo-relative POSIX paths."""
    new, touched = [], []
    out = sh("git", "status", "--porcelain", "--untracked-files=all").stdout   # unstripped: column 1 matters
    for line in out.splitlines():
        code, path = line[:2], line[3:].strip().strip('"')
        (new if code == "??" else touched).append(path.replace("\\", "/"))
    return new, touched


def run_agent(tid: str, window: str, model: str, max_turns: int) -> dict:
    # One line only: on Windows `claude` is a .cmd shim run through cmd.exe, which cuts an argument
    # at its first newline and silently drops every flag after it.
    prompt = (f"/draft-detection {tid} -- Attack run window and context: {window}. "
              f"Today's date: {datetime.now():%Y-%m-%d}. "
              "You are running unattended: if you need a human answer, stop and put the question in "
              "the report's Open questions instead of asking.")
    for bad in '\r\n"%&|<>^':
        prompt = prompt.replace(bad, " ")
    cmd = [
        os.environ.get("RULEWRIGHT_CLAUDE", "claude"), "-p", prompt,
        "--output-format", "json",
        "--model", model,
        "--max-turns", str(max_turns),
        "--mcp-config", ".mcp.json", "--strict-mcp-config",
        "--allowedTools", ",".join(ALLOWED_TOOLS),
        "--disallowedTools", ",".join(DISALLOWED_TOOLS),
    ]
    print(f"Running the agent on {tid} with {model} (up to {max_turns} turns) ...")
    proc = sh(*cmd, check=False)
    # Normally stdout is one JSON object. Tolerate text printed before it (warnings) and pretty-printing.
    text = proc.stdout or ""
    dec = json.JSONDecoder()
    for i in [m for m in range(len(text)) if text[m] == "{"]:
        try:
            out, _ = dec.raw_decode(text[i:])
        except json.JSONDecodeError:
            continue
        if isinstance(out, dict) and "result" in out:
            return out
    return {"is_error": True, "unparsed": True,
            "result": ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()}


def check_outputs(new: list[str]) -> tuple[list[str], str | None]:
    """Return (problems, rule_path)."""
    problems: list[str] = []
    rules = [p for p in new if p.startswith("rules/")]
    cases = [p for p in new if p.startswith("tests/cases/")]
    fixtures = [p for p in new if p.startswith("tests/fixtures/")]
    stray = [p for p in new if not p.startswith(ALLOWED_NEW)]
    if stray:
        problems.append(f"files outside rules/, tests/cases/, tests/fixtures/: {stray}")
    if len(rules) != 1:
        return problems + [f"expected exactly one new rule, got {rules or 'none'}"], None
    rule = rules[0]
    bad_ext = [p for p in rules + cases if not p.endswith(".yml")]
    if bad_ext:
        problems.append(f"rules and cases must use .yml: {bad_ext}")
    doc = yaml.safe_load((REPO / rule).read_text(encoding="utf-8")) or {}
    if str(doc.get("status", "")).lower() != "experimental":
        problems.append(f"{rule}: status must be experimental (a human promotes it)")
    case = f"tests/cases/{Path(rule).stem}.yml"
    if case not in cases:
        problems.append(f"missing case file {case}")
    else:
        cdoc = yaml.safe_load((REPO / case).read_text(encoding="utf-8")) or {}
        if cdoc.get("rule") != rule:
            problems.append(f"{case}: rule should be {rule}, is {cdoc.get('rule')}")
        listed = [f.get("file") for f in cdoc.get("fixtures", [])]
        for f in listed:
            if not (REPO / f).is_file():
                problems.append(f"{case} lists {f}, which does not exist")
        if not any(f and Path(f).name.startswith("attack_") for f in listed):
            problems.append(f"{case} has no attack_ fixture")
        if not any(f and Path(f).name.startswith("benign_") for f in listed):
            problems.append(f"{case} has no benign_ fixture")
        unlisted = [f for f in fixtures if f not in listed]
        if unlisted:
            problems.append(f"fixtures exported but not used by the case: {unlisted}")
    check = sh("uv", "run", "sigma", "check", "--fail-on-issues", "-x", "d3_fendtag", rule, check=False)
    if check.returncode != 0:
        tail = "\n".join((check.stdout + check.stderr).strip().splitlines()[-12:])
        problems.append(f"sigma check failed:\n{tail}")
    return problems, rule


def discard(branch: str, new: list[str]) -> None:
    for p in new:
        (REPO / p).unlink(missing_ok=True)
    git("restore", "--", ".")
    git("switch", "main")
    git("branch", "-D", branch)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("technique", help="ATT&CK technique ID, e.g. T1059.001")
    ap.add_argument("--window", required=True,
                    help="when and where you ran the technique, e.g. '2026-12-15 14:00-14:30 ET on desktop-kk09osv as noob.two'")
    ap.add_argument("--model", default="sonnet")
    ap.add_argument("--max-turns", type=int, default=40)
    ap.add_argument("--no-pr", action="store_true", help="stop after local checks; leave the branch for review")
    args = ap.parse_args()

    tid = args.technique.strip().upper()
    if not TECHNIQUE.match(tid):
        return fail("technique must look like T1059 or T1059.001")
    if problem := preflight(args.no_pr):
        return fail(problem)

    stamp = datetime.now().strftime("%Y%m%d-%H%M")
    branch = f"agent/{tid.lower().replace('.', '-')}-{stamp}"
    git("switch", "-c", branch)

    out = run_agent(tid, args.window, args.model, args.max_turns)
    report = (out.get("result") or "").strip()
    REPORTS.mkdir(parents=True, exist_ok=True)
    report_path = REPORTS / f"{branch.replace('/', '_')}.md"
    report_path.write_text(report + "\n", encoding="utf-8")
    cost = out.get("total_cost_usd")
    print(f"Agent finished: turns={out.get('num_turns')} "
          f"{'cost=$%.2f ' % cost if cost else ''}session={out.get('session_id')}")
    print(f"Report: {report_path.relative_to(REPO).as_posix()}")

    new, touched = changed_files()
    if out.get("unparsed"):
        discard(branch, new)
        return fail("could not read Claude Code's JSON output; raw output is in the report file.")
    if out.get("is_error"):
        discard(branch, new)
        return fail(f"agent run failed: {report[:500]}")
    if touched:
        discard(branch, new)
        return fail(f"the agent changed existing files, which it may not do: {touched}")
    if not new:
        discard(branch, new)
        print("The agent created no files - usually coverage already exists or telemetry is missing. "
              "Read the report.")
        return 0

    problems, rule = check_outputs(new)
    if problems:
        print("\nChecks failed; the branch is kept for you to inspect:")
        for p in problems:
            print(f"  - {p}")
        print(f"\n  git switch main; git branch -D {branch}   # to throw it away")
        return 1

    title = yaml.safe_load((REPO / rule).read_text(encoding="utf-8")).get("title", Path(rule).stem)
    git("add", "--", *new)
    git("commit", "-m", f"Draft detection: {title} ({tid})", "-m",
        f"Drafted by the rulewright detection agent (Claude Code, {args.model}) from live lab telemetry.\n"
        f"Agent report: see the pull request description.")
    print(f"\nCommitted {len(new)} file(s) on {branch}:")
    for p in new:
        print(f"  {p}")
    if args.no_pr:
        print("\n--no-pr: review the branch, then push and open the PR yourself.")
        return 0

    sh("git", "push", "-u", "origin", branch, capture=False)
    body = (f"Drafted by the rulewright detection agent for **{tid}**; status `experimental`, "
            f"so it deploys disabled until a human promotes it.\n\n{report}\n")
    body_path = REPORTS / f"{branch.replace('/', '_')}_pr.md"
    body_path.write_text(body, encoding="utf-8")
    pr = sh("gh", "pr", "create", "--base", "main", "--head", branch,
            "--title", f"Detection: {title} ({tid})", "--body-file", str(body_path))
    print(f"\nPull request: {pr.stdout.strip()}")
    git("switch", "main")
    return 0


if __name__ == "__main__":
    sys.exit(main())