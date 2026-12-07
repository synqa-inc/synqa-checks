#!/usr/bin/env python3
"""Synqa safety: blocks a pull request that adds a known risk, and only then.

1. Secret-bearing files. Blocks adding or changing a real .env file (templates such as
   .env.example or .env.local.example are fine), a key or certificate store (Android's shared
   debug.keystore is fine), an SSH key or a personal AI tool credential. It also blocks a file
   that gains a private key, an npm token or a cloud service-account key it didn't have before.
   A private key means a real key block, as gitleaks reads one: a BEGIN ... PRIVATE KEY line,
   at least 64 characters of base64 and the matching END line. A placeholder doesn't count.
2. Dependencies. When the pull request changes a lockfile or manifest, OSV-Scanner checks the
   dependencies before and after. A known vulnerability the pull request adds, with a severity
   of 7.0 or more (high or critical), blocks; a lower or unscored one is a warning.
3. Workflows. zizmor checks each workflow and action file the pull request changes, before and
   after. A high-severity finding the pull request adds blocks (on Dependabot's pull requests it
   is a warning); other new findings are warnings. A finding was already there when the same
   file had as many findings of the same rule on the same source text before, so editing a
   workflow that already uses actions/checkout@v4 doesn't block, but adding an unpinned action does.
4. Code. Semgrep (its free p/default rules) checks each source file the pull request adds or
   changes. A high-severity finding (Semgrep's ERROR) the pull request adds blocks; a
   medium one (WARNING) is a warning; low ones are left out. A finding was already there when the
   same file had as many findings of the same rule on the same code before, matched the same way
   as zizmor's. Before SEMGREP_BLOCKS_FROM every block is shown as a warning instead, Semgrep
   couldn't run included, so its findings can be checked for noise first. On Dependabot's pull
   requests a finding is a warning. A "nosemgrep" comment on the line or the line above turns a
   new medium finding into a warning the summary lists for an owner, but never clears a high one,
   because the pull request's author writes that comment. A .semgrepignore file in the repo is
   removed from the scanned copy, so it can't hide a file, and a changed file Semgrep reports it
   couldn't read (it can't parse it, or it timed out) counts as Semgrep not running, because
   Semgrep still says "done" for a file it skipped.

"Before" is where the pull request's branch left the base branch (their merge base), "after" is
the pull request's last commit, and both are checked out fresh, so only what the pull request's
own commits add counts. Problems that were there before aren't this check's job: the Security
tab and the Synqa Repo Doctor cover those. Other keys inside files are the org secret scan's job.

Nothing in the pull request can switch the scanners off. zizmor runs without the repo's zizmor
config, and a changed file it can't read as a workflow or action stops it instead of being
skipped; OSV-Scanner runs with an empty config of ours instead of the repo's osv-scanner.toml,
and reads every file, whatever .gitignore says. A scanner that can't run blocks, with a message
saying so. A "zizmor: ignore" comment still turns a new finding into a warning, which the
summary lists for an owner, the way the secret scan lists gitleaks:allow lines.

Standard library only. File names and contents from the pull request are untrusted: they are
never run, and they are escaped before they reach the log or summary.

Try it on your own branch (it checks commits, not uncommitted changes):
    OSV_BIN=osv-scanner ZIZMOR_BIN=zizmor SEMGREP_BIN=semgrep python3 safety.py --local --base origin/main
"""

import argparse
import datetime
import fnmatch
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
from collections import Counter

HIGH = 7.0
TEMPLATE_SUFFIXES = (".example", ".sample", ".template", ".dist")
KEY_STORES = (".p12", ".pfx", ".jks", ".keystore", ".p8", ".ppk")
# React Native and every Android project commit the same public debug key for test builds.
PUBLIC_KEY_STORES = ("debug.keystore",)
SSH_KEYS = ("id_rsa", "id_dsa", "id_ecdsa", "id_ed25519")
# Claude Code keeps its login in .claude/.credentials.json (with the dot); the name without it is kept too.
PERSONAL_CREDENTIALS = (".codex/auth.json", ".claude/.credentials.json", ".claude/credentials.json", ".pypirc",
                        ".netrc", ".git-credentials")
PERSONAL_SETTINGS = (".claude/settings.local.json", "CLAUDE.local.md")
LOCKFILES = {
    "package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock", "deno.lock",
    "poetry.lock", "uv.lock", "Pipfile.lock", "pdm.lock", "go.mod", "go.sum", "Cargo.lock",
    "composer.lock", "Gemfile.lock", "pubspec.lock", "mix.lock", "packages.lock.json",
    "gradle.lockfile", "pom.xml",
}
# A real private key block: the BEGIN line, any "Proc-Type:"-style header lines, at least 64
# base64 characters across lines and the matching END line. A \n written out (a key inside a
# JSON or code string) counts as a line break.
_BREAKS = r"(?:\s|\\[nr])*"
PRIVATE_KEY = re.compile(
    r"-----BEGIN(?P<label>[ A-Z0-9_-]{0,100}PRIVATE KEY(?: BLOCK)?)-----" + _BREAKS
    + r"(?:[A-Za-z][A-Za-z0-9-]*:[^\n\\]*(?:\s|\\[nr])+)*"
    + r"(?:(?:[A-Za-z0-9+/=]|\\/)" + _BREAKS + r"){64,}"
    + r"-----END(?P=label)-----")
NPM_TOKEN = re.compile(r"_authToken\s*=\s*(?!\$\{)[^\s]+")
ZIZMOR_OK = (0, 10, 11, 12, 13, 14)  # 0: no findings; 10 to 14: findings, by highest severity
ZIZMOR_NO_INPUTS = 3                 # none of the files is a workflow or action it can read
OSV_OK = (0, 1)                      # 0: nothing found; 1: vulnerabilities found
OSV_NO_PACKAGES = 128
SEMGREP_OK = (0, 1)                  # 0: done (findings or not); 1: findings, with --error only
# Until this day (UTC) a Semgrep block, Semgrep not running included, shows as a warning.
SEMGREP_BLOCKS_FROM = datetime.date(2026, 12, 14)
SEMGREP_RULES = "p/default"
SEMGREP_HIGH = ("ERROR", "CRITICAL", "HIGH")
SEMGREP_MEDIUM = ("WARNING", "MEDIUM")
CODE_SUFFIXES = (
    ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts", ".vue", ".svelte", ".py", ".go", ".rb",
    ".php", ".java", ".kt", ".kts", ".scala", ".swift", ".rs", ".cs", ".c", ".h", ".cc", ".cpp", ".hpp",
    ".sh", ".bash", ".tf", ".html", ".ex", ".exs", ".dart", ".lua", ".sol",
)
CODE_NAMES = ("Dockerfile",)
NOT_CODE = (".min.js", ".bundle.js", ".d.ts")


# ---------------------------------------------------------------------------
# The rules, as plain functions (tested in test_safety.py)
# ---------------------------------------------------------------------------

def _squash(text):
    return re.sub(r"\s+|\\[nr]", "", text)


def added(pattern, text, before):
    """True when text has a match of pattern that before didn't have (spacing and line breaks aside)."""
    if not text:
        return False
    old = {_squash(m.group(0)) for m in pattern.finditer(before or "")}
    return any(_squash(m.group(0)) not in old for m in pattern.finditer(text))


def secret_file_problem(path, text, before=""):
    """Why this added or changed file must not be in Git, 'warn:<why>' for a softer case, or None.
    before is the file's text where the pull request started ('' for a new file): a key or token
    that was already there isn't this pull request's doing."""
    name = path.rsplit("/", 1)[-1]
    lower = name.lower()
    if lower == ".env" or (lower.startswith(".env.") and not lower.endswith(TEMPLATE_SUFFIXES)):
        return "a real .env file (only templates such as .env.example belong in Git)"
    if any(path == p or path.endswith("/" + p) for p in PERSONAL_CREDENTIALS):
        return "a personal login file"
    if lower in SSH_KEYS:
        return "an SSH private key"
    if lower.endswith(KEY_STORES) and lower not in PUBLIC_KEY_STORES:
        return "a key or certificate store"
    if added(PRIVATE_KEY, text, before):
        # A cloud service-account key file is JSON with the key block written out in a string.
        if lower.endswith(".json") and '"client_email"' in text:
            return "a cloud service-account key"
        return "a file holding a private key"
    if lower == ".npmrc" and added(NPM_TOKEN, text, before):
        return "an .npmrc holding a token (use ${NPM_TOKEN} instead)"
    if any(path == p or path.endswith("/" + p) for p in PERSONAL_SETTINGS):
        return "warn:a personal tool settings file (keep it out of Git)"
    return None


def is_dependency_file(path):
    name = path.rsplit("/", 1)[-1]
    return name in LOCKFILES or fnmatch.fnmatch(name, "requirements*.txt")


def is_workflow_file(path):
    """A workflow (directly in .github/workflows/, the only place GitHub runs them) or an action."""
    folder = ".github/workflows/"
    return ((path.startswith(folder) and "/" not in path[len(folder):] and path.endswith((".yml", ".yaml")))
            or path.rsplit("/", 1)[-1] in ("action.yml", "action.yaml"))


def osv_findings(report):
    """{(ecosystem, package, vulnerability id): (version, severity or None)} from OSV-Scanner JSON."""
    found = {}
    for result in (report or {}).get("results") or []:
        for item in result.get("packages") or []:
            pkg = item.get("package") or {}
            for group in item.get("groups") or []:
                ids = group.get("ids") or []
                if not ids:
                    continue
                try:
                    severity = float(group.get("max_severity") or "")
                except ValueError:
                    severity = None
                key = (pkg.get("ecosystem", ""), pkg.get("name", ""), sorted(ids)[0])
                found[key] = (pkg.get("version", ""), severity)
    return found


def new_vulnerabilities(before, after):
    """What the pull request adds: in after, not in before. Returns (blocking, warning) lists."""
    blocking, warning = [], []
    for key in sorted(set(after) - set(before)):
        ecosystem, name, vid = key
        version, severity = after[key]
        line = f"{name} {version} ({ecosystem}): {vid}, severity {severity if severity is not None else 'unknown'}"
        (blocking if severity is not None and severity >= HIGH else warning).append(line)
    return blocking, warning


def zizmor_items(findings, folder=None):
    """(file, rule, source text, severity, ignored, description, line) for each zizmor finding. The
    source text is what the finding points at, read from the file under folder (zizmor counts in
    bytes); without the file, zizmor's own quote of the surrounding lines."""
    items, files = [], {}
    for f in findings or []:
        locations = f.get("locations") or [{}]
        main = next((l for l in locations if (l.get("symbolic") or {}).get("kind") == "Primary"), locations[0])
        path = (((main.get("symbolic") or {}).get("key") or {}).get("Local") or {}).get("verbatim_path", "")
        concrete = main.get("concrete") or {}
        text = concrete.get("feature", "")
        where = concrete.get("location") or {}
        row = (where.get("start_point") or {}).get("row")
        line = row + 1 if isinstance(row, int) else None
        span = where.get("offset_span") or {}
        start, end = span.get("start"), span.get("end")
        if folder and path and isinstance(start, int) and isinstance(end, int):
            if path not in files:
                try:
                    with open(os.path.join(folder, path), "rb") as fh:
                        files[path] = fh.read()
                except OSError:
                    files[path] = None
            data = files[path]
            if data is not None and 0 <= start <= end <= len(data):
                text = data[start:end].decode("utf-8", errors="replace")
        severity = (f.get("determinations") or {}).get("severity", "Unknown")
        items.append((path, f.get("ident", "finding"), text, severity, bool(f.get("ignored")), f.get("desc", ""),
                      line))
    return items


def new_zizmor_findings(before, after, is_dependabot=False):
    """(blocking, warning) lines for the findings in after that weren't in before: same file, rule
    and source text. They're counted, so a second copy of a finding that was there is new."""
    old = Counter(item[:3] for item in before)
    blocking, warning = [], []
    # Visible findings are matched first, so removing an old ignore comment never reads as new.
    for path, rule, text, severity, ignored, desc, line in sorted(after, key=lambda item: item[4]):
        if old[(path, rule, text)] > 0:
            old[(path, rule, text)] -= 1
            continue
        quote = " ".join(text.split())
        quote = quote if len(quote) <= 60 else quote[:59] + "…"
        message = (f"{path}" + (f" line {line}" if line else "") + f": {rule} ({severity}): {desc}"
                   + (f' at "{quote}"' if quote else ""))
        if ignored:
            warning.append(f"{message} (hidden by a zizmor: ignore comment; an owner checks it's safe)")
        elif severity == "High" and not is_dependabot:
            blocking.append(message)
        else:
            warning.append(message)
    return blocking, warning


def is_code_file(path):
    """A source file Semgrep has rules for. Minified bundles and type declarations aren't."""
    name = path.rsplit("/", 1)[-1]
    if name.endswith(NOT_CODE):
        return False
    return name.endswith(CODE_SUFFIXES) or name in CODE_NAMES or name.startswith("Dockerfile.")


def semgrep_items(report, folder=None):
    """(file, rule, code, severity, ignored, message, line) for each medium or high Semgrep finding.
    The free rules print "requires login" instead of the code, so the code is read from the file
    under folder (Semgrep counts in bytes). ignored: a nosemgrep comment on the line or the one above."""
    items, files = [], {}
    for r in (report or {}).get("results") or []:
        extra = r.get("extra") or {}
        raw = str(extra.get("severity", "")).upper()
        if raw in SEMGREP_HIGH:
            severity = "High"
        elif raw in SEMGREP_MEDIUM:
            severity = "Medium"
        else:
            continue
        path = str(r.get("path", ""))
        while path.startswith("./"):
            path = path[2:]
        start, end = (r.get("start") or {}), (r.get("end") or {})
        line = start.get("line") if isinstance(start.get("line"), int) else None
        text, ignored = "", False
        if folder and path:
            if path not in files:
                try:
                    with open(os.path.join(folder, path), "rb") as fh:
                        files[path] = fh.read()
                except OSError:
                    files[path] = None
            data = files[path]
            if data is not None:
                a, b = start.get("offset"), end.get("offset")
                if isinstance(a, int) and isinstance(b, int) and 0 <= a <= b <= len(data):
                    text = data[a:b].decode("utf-8", errors="replace")
                if line:
                    lines = data.decode("utf-8", errors="replace").split("\n")
                    near = lines[max(0, line - 2):line]
                    ignored = any("nosemgrep" in l for l in near)
        message = str(extra.get("message", "")).split("\n")[0]
        items.append((path, str(r.get("check_id", "finding")), text, severity, ignored, message, line))
    return items


def new_semgrep_findings(before, after, is_dependabot=False):
    """(blocking, warning) lines for the Semgrep findings the pull request adds, matched on file,
    rule and code (spacing aside), counted the same way as zizmor's."""
    old = Counter((p, rule, _squash(text)) for p, rule, text, *_ in before)
    blocking, warning = [], []
    for path, rule, text, severity, ignored, desc, line in sorted(after, key=lambda item: item[4]):
        key = (path, rule, _squash(text))
        if old[key] > 0:
            old[key] -= 1
            continue
        short_rule = rule.rsplit(".", 1)[-1]
        message = f"{path}" + (f" line {line}" if line else "") + f": {short_rule} ({severity}): {desc}"
        if severity == "High" and not is_dependabot:
            # The author writes the nosemgrep comment, so it can't clear their own high finding.
            blocking.append(message + (" (a nosemgrep comment doesn't clear a high finding: fix it, "
                                       "or ask an owner)" if ignored else ""))
        elif ignored:
            warning.append(f"{message} (hidden by a nosemgrep comment; an owner checks it's safe)")
        else:
            warning.append(message)
    return blocking, warning


def semgrep_errors(report, paths):
    """A short reason for each error Semgrep reports on one of these files, or on no file at all
    (the rules or Semgrep itself). Semgrep still exits 0 when it can't parse a file or times out
    on it, so without this a file it skipped would look clean."""
    def plain(path):
        path = str(path or "")
        while path.startswith("./"):
            path = path[2:]
        return path

    wanted = {plain(p) for p in paths}
    problems = []
    for error in (report or {}).get("errors") or []:
        if not isinstance(error, dict):
            continue
        kind = error.get("type")
        while isinstance(kind, list) and kind:
            kind = kind[0]
        spans = error.get("spans") if isinstance(error.get("spans"), list) else []
        first = spans[0] if spans and isinstance(spans[0], dict) else {}
        path = plain(error.get("path") or first.get("file"))
        if path and path not in wanted:
            continue
        problem = f"{path or 'the rules'}: {str(kind or 'error')[:80]}"
        if problem not in problems:
            problems.append(problem)
    return problems


def semgrep_blocks(today=None):
    """True from SEMGREP_BLOCKS_FROM on; before that Semgrep only warns."""
    today = today or datetime.datetime.now(datetime.timezone.utc).date()
    return today >= SEMGREP_BLOCKS_FROM


# ---------------------------------------------------------------------------
# Git and the scanners
# ---------------------------------------------------------------------------

def git(*args):
    result = subprocess.run(["git", *args], capture_output=True, text=True)
    if result.returncode != 0:
        raise RuntimeError(f"git {args[0]} failed: {result.stderr.strip()[:300]}")
    return result.stdout


def changed_files(base, head):
    out = git("diff", "--name-status", "--no-renames", "-z", f"{base}...{head}")
    items = [i for i in out.split("\0") if i != ""]
    return [(items[i][0], items[i + 1]) for i in range(0, len(items) - 1, 2)]


def read_at(rev, path, limit=2_000_000):
    result = subprocess.run(["git", "show", f"{rev}:{path}"], capture_output=True)
    if result.returncode != 0:
        return ""
    return result.stdout[:limit].decode("utf-8", errors="replace")


class Checkouts:
    """Fresh checkouts of commits in temporary folders, made when first needed and removed at the end."""

    def __init__(self):
        self.folders = {}

    def __enter__(self):
        return self

    def get(self, rev):
        if rev not in self.folders:
            self.folders[rev] = folder = tempfile.mkdtemp(prefix="synqa-safety-")
            # Files stored with Git LFS stay as pointers: no check here needs their contents.
            result = subprocess.run(["git", "worktree", "add", "--detach", "-q", folder, rev], capture_output=True,
                                    text=True, env={**os.environ, "GIT_LFS_SKIP_SMUDGE": "1"})
            if result.returncode != 0:
                raise RuntimeError(f"git worktree failed: {result.stderr.strip()[:300]}")
        return self.folders[rev]

    def __exit__(self, *exc):
        for folder in self.folders.values():
            subprocess.run(["git", "worktree", "remove", "--force", folder], capture_output=True)
            shutil.rmtree(folder, ignore_errors=True)
        subprocess.run(["git", "worktree", "prune"], capture_output=True)
        return False


def tool_message(stderr, limit=240):
    """What a scanner said went wrong, on one line: what follows zizmor's "fatal:" line (it names
    the file), or else the last lines of its output. Progress lines and stack traces are left out."""
    lines, fatal = [], False
    for line in (stderr or "").splitlines():
        line = line.strip()
        if line.startswith("Stack backtrace"):
            break
        if line.startswith("fatal:"):
            lines, fatal = [], True
        elif line and line != "Caused by:" and not line.startswith(
                ("INFO", "WARN", "Starting ", "Scanning ", "Scanned ", "End status")):
            lines.append(line)
    return " ".join(lines[:3] if fatal else lines[-3:])[:limit] or "no error message"


def run_osv(binary, folder, config):
    """(OSV-Scanner JSON for one folder, None), or (None, why it couldn't run). config is our empty
    file, used instead of any osv-scanner.toml in the repo; --no-ignore reads past .gitignore."""
    with tempfile.TemporaryDirectory(prefix="synqa-osv-") as tmp:
        target = os.path.join(tmp, "osv.json")
        try:
            with open(target, "w", encoding="utf-8") as f:
                result = subprocess.run([binary, "scan", "source", "--recursive", "--no-ignore", "--config", config,
                                         "--format", "json", folder],
                                        stdout=f, stderr=subprocess.PIPE, text=True, timeout=600)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return None, f"it didn't start or finish: {exc}"
        if result.returncode == OSV_NO_PACKAGES:
            return {"results": []}, None
        if result.returncode not in OSV_OK:
            return None, f"exit code {result.returncode}: {tool_message(result.stderr)}"
        try:
            with open(target, encoding="utf-8") as f:
                return json.load(f), None
        except (OSError, ValueError):
            return None, "its report wasn't valid JSON"


def run_zizmor(binary, folder, paths, strict=True):
    """(zizmor's findings for these files, under folder, None), or (None, why it couldn't run).
    The repo's zizmor config is never read, and findings an ignore comment hides come back marked
    ignored. strict: a file zizmor can't read is an error, not something to skip."""
    if not paths:
        return [], None
    command = [binary, "--offline", "--no-config", "--no-ignores", "--format", "json"]
    if strict:
        command.append("--strict-collection")
    try:
        result = subprocess.run([*command, "--", *paths], cwd=folder, capture_output=True, text=True, timeout=300)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return None, f"it didn't start or finish: {exc}"
    if not strict and result.returncode == ZIZMOR_NO_INPUTS:
        return [], None  # before the pull request, none of these files was a workflow zizmor could read
    if result.returncode not in ZIZMOR_OK:
        return None, f"exit code {result.returncode}: {tool_message(result.stderr)}"
    try:
        findings = json.loads(result.stdout or "[]")
    except ValueError:
        return None, "its report wasn't valid JSON"
    if not isinstance(findings, list):
        return None, "its report wasn't a list of findings"
    return findings, None


def run_semgrep(binary, folder, paths):
    """(Semgrep's JSON report for these files, under folder, None), or (None, why it couldn't run).
    Any .semgrepignore in the copy is removed first and .gitignore isn't read, so the repo can't
    hide a file; nosemgrep comments are reported (marked by semgrep_items) instead of obeyed. Each
    path starts with ./ so a file name is never read as a flag."""
    if not paths:
        return {"results": []}, None
    for root, dirs, names in os.walk(folder):
        dirs[:] = [d for d in dirs if d != ".git"]
        if ".semgrepignore" in names:
            os.remove(os.path.join(root, ".semgrepignore"))
    command = [binary, "scan", "--config", SEMGREP_RULES, "--metrics=off", "--disable-version-check", "--json",
               "--quiet", "--disable-nosem", "--no-git-ignore", "--max-target-bytes", "1000000", "--timeout", "30",
               *("./" + p for p in paths)]
    try:
        result = subprocess.run(command, cwd=folder, capture_output=True, text=True, timeout=600)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return None, f"it didn't start or finish: {exc}"
    if result.returncode not in SEMGREP_OK:
        return None, f"exit code {result.returncode}: {tool_message(result.stderr)}"
    try:
        report = json.loads(result.stdout or "{}")
    except ValueError:
        return None, "its report wasn't valid JSON"
    if not isinstance(report, dict):
        return None, "its report wasn't a JSON object"
    return report, None


def couldnt_run(tool, what, why):
    """A scanner that can't run blocks: otherwise breaking it would be a way past it."""
    return (f"{tool} couldn't run, so {what} weren't checked ({why}). If that names a file in this pull "
            "request, fix the file; otherwise re-run the job, and if it fails again, ask an owner.")


# ---------------------------------------------------------------------------
# Output, escaped (the same shape as PR hygiene's)
# ---------------------------------------------------------------------------

def escape_command(text):
    return text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def clean(text, limit=240):
    text = re.sub(r"[\x00-\x1f\x7f]", " ", str(text))
    text = text.replace("|", "\\|").replace("<", "&lt;").replace(">", "&gt;").replace("`", "'")
    text = text.replace("@", "@​")
    return text if len(text) <= limit else text[: limit - 1] + "…"


def emit(blocks, warnings, notes, local):
    token = secrets.token_hex(16)
    if not local:
        print(f"::stop-commands::{token}")
    for check, detail in blocks:
        print(f"BLOCK  {check}: {detail}")
    for check, detail in warnings:
        print(f"WARN   {check}: {detail}")
    for check, detail in notes:
        print(f"OK     {check}: {detail}")
    if not local:
        print(f"::{token}::")
        for check, detail in blocks:
            print(f"::error title=Synqa safety: {escape_command(check)}::{escape_command(clean(detail))}")
        for check, detail in warnings:
            print(f"::warning title=Synqa safety: {escape_command(check)}::{escape_command(clean(detail))}")
        summary = os.environ.get("GITHUB_STEP_SUMMARY")
        if summary:
            lines = ["## Synqa safety", ""]
            lines.append("**This pull request can't merge yet:** see the rows marked Blocks." if blocks
                         else "This pull request adds no known risk.")
            lines += ["", "| Result | Check | Details |", "|---|---|---|"]
            lines += [f"| Blocks | {clean(c)} | {clean(d)} |" for c, d in blocks]
            lines += [f"| Warning | {clean(c)} | {clean(d)} |" for c, d in warnings]
            lines += [f"| OK | {clean(c)} | {clean(d)} |" for c, d in notes]
            lines += ["", "What to do: secret files, take them out and load values from environment variables "
                      "(a key that reached GitHub must be rotated: \"If a secret leaks\" in Get started of "
                      "the Synqa standards). Vulnerable dependencies: upgrade to the fixed version. "
                      "Workflows: follow zizmor's advice, for example pin actions to a full commit ID. "
                      "Code: fix what Semgrep names (for example, never build a shell command, SQL query "
                      "or HTML from user input). A nosemgrep comment with the reason turns a medium "
                      "finding into a warning an owner sees; it never clears a high one, so fix that "
                      "or ask an owner. "
                      "A scanner that couldn't run: fix the file it names, or re-run the job; if it fails "
                      "again, ask an owner.", ""]
            with open(summary, "a", encoding="utf-8") as f:
                f.write("\n".join(lines) + "\n")
    print(f"\nSynqa safety {'BLOCKED' if blocks else 'PASSED'}: {len(blocks)} blocking, {len(warnings)} warnings.")


# ---------------------------------------------------------------------------
# The checks
# ---------------------------------------------------------------------------

def run_checks(base, head, osv_bin, zizmor_bin, is_dependabot=False, semgrep_bin=None, today=None):
    blocks, warnings, notes = [], [], []
    start = git("merge-base", base, head).strip()  # where the pull request's branch began
    changes = changed_files(start, head)
    touched = [p for s, p in changes if s != "D"]

    # 1. Secret-bearing files
    found = 0
    for path in touched:
        problem = secret_file_problem(path, read_at(head, path), read_at(start, path))
        if problem and problem.startswith("warn:"):
            warnings.append(("Files", f"{path}: {problem[5:]}"))
        elif problem:
            blocks.append(("Secret files", f"{path}: {problem}"))
            found += 1
    if not found:
        notes.append(("Secret files", "none added"))

    with Checkouts() as trees:
        # 2. Dependencies, before and after, only when they change
        if not any(is_dependency_file(p) for _, p in changes):
            notes.append(("Dependencies", "no lockfile or manifest changed"))
        elif not osv_bin:
            warnings.append(("Dependencies", "OSV-Scanner isn't installed, so new vulnerabilities weren't checked"))
        else:
            with tempfile.TemporaryDirectory(prefix="synqa-osv-config-") as config_dir:
                config = os.path.join(config_dir, "osv-scanner.toml")
                open(config, "w", encoding="utf-8").close()
                before, why = run_osv(osv_bin, trees.get(start), config)
                after = None
                if not why:
                    after, why = run_osv(osv_bin, trees.get(head), config)
            if why:
                blocks.append(("Dependencies", couldnt_run("OSV-Scanner", "new vulnerabilities", why)))
            else:
                blocking, warning = new_vulnerabilities(osv_findings(before), osv_findings(after))
                blocks += [("New vulnerable dependency", line) for line in blocking]
                warnings += [("New vulnerable dependency", line) for line in warning]
                if not blocking and not warning:
                    notes.append(("Dependencies", "no new known vulnerabilities"))

        # 3. Workflows the pull request changes, before and after
        workflows = [p for p in touched if is_workflow_file(p)]
        if not workflows:
            notes.append(("Workflows", "none changed"))
        elif not zizmor_bin:
            warnings.append(("Workflows", "zizmor isn't installed, so changed workflows weren't checked"))
        else:
            after_dir, before_dir = trees.get(head), trees.get(start)
            after, why = run_zizmor(zizmor_bin, after_dir, workflows)
            before = []
            if not why:
                existed = [p for p in workflows if os.path.isfile(os.path.join(before_dir, p))]
                before, why = run_zizmor(zizmor_bin, before_dir, existed, strict=False)
            if why:
                hint = (" A file named action.yml or action.yaml is read as a GitHub action; if it isn't one, rename it."
                        if " as action" in why else "")
                blocks.append(("Workflows", couldnt_run("zizmor", "the changed workflows", why) + hint))
            else:
                after_items = zizmor_items(after, after_dir)
                blocking, warning = new_zizmor_findings(zizmor_items(before, before_dir), after_items, is_dependabot)
                blocks += [("Workflow risk", line) for line in blocking]
                warnings += [("Workflow risk", line) for line in warning]
                if not blocking and not warning:
                    there = len(after_items)
                    notes.append(("Workflows", f"{len(workflows)} changed, no new findings"
                                  + (f" ({there} already there before this pull request)" if there else "")))

        # 4. Code the pull request changes, after and (only when needed) before
        code = [p for p in touched if is_code_file(p)]
        enforced = semgrep_blocks(today)
        trial = "" if enforced else f" (shown as a warning until {SEMGREP_BLOCKS_FROM.isoformat()})"
        if not code:
            notes.append(("Code", "no source file changed"))
        elif not semgrep_bin:
            warnings.append(("Code", "Semgrep isn't installed, so changed code wasn't checked"))
        else:
            after_dir = trees.get(head)
            scanned = [p for p in code if os.path.isfile(os.path.join(after_dir, p))]
            after, why = run_semgrep(semgrep_bin, after_dir, scanned)
            problems = semgrep_errors(after, scanned) if not why else []
            if problems:
                why = ("it couldn't read " + "; ".join(problems[:5])
                       + (f" and {len(problems) - 5} more" if len(problems) > 5 else ""))
            after_items = semgrep_items(after, after_dir) if not why else []
            before_items = []
            if not why and after_items:
                # The scan before the pull request only matters when there is something to compare.
                before_dir = trees.get(start)
                existed = [p for p in code if os.path.isfile(os.path.join(before_dir, p))]
                before, why = run_semgrep(semgrep_bin, before_dir, existed)
                before_items = semgrep_items(before, before_dir) if not why else []
            if why:
                line = couldnt_run("Semgrep", "the changed code", why)
                (blocks if enforced else warnings).append(("Code", line + trial))
            else:
                blocking, warning = new_semgrep_findings(before_items, after_items, is_dependabot)
                if enforced:
                    blocks += [("Code risk", line) for line in blocking]
                else:
                    warnings += [("Code risk", line + trial) for line in blocking]
                warnings += [("Code risk", line) for line in warning]
                if not blocking and not warning:
                    there = len(after_items)
                    notes.append(("Code", f"{len(code)} source files changed, no new findings"
                                  + (f" ({there} already there before this pull request)" if there else "")))
    return blocks, warnings, notes


def resolve(binary):
    """A scanner's path that still works once it runs inside a checkout folder."""
    return os.path.abspath(binary) if binary and os.sep in binary else binary


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--local", action="store_true")
    parser.add_argument("--base", default="origin/main")
    parser.add_argument("--head", default="HEAD")
    args = parser.parse_args()
    osv_bin, zizmor_bin = resolve(os.environ.get("OSV_BIN", "")), resolve(os.environ.get("ZIZMOR_BIN", ""))
    semgrep_bin = resolve(os.environ.get("SEMGREP_BIN", ""))
    is_dependabot = False

    if args.local:
        base, head = args.base, args.head
    else:
        if os.environ.get("GITHUB_EVENT_NAME") == "merge_group":
            print("::notice title=Synqa safety::Merge queue run: the pull request was already checked.")
            return 0
        with open(os.environ["GITHUB_EVENT_PATH"], encoding="utf-8") as f:
            pr = json.load(f).get("pull_request") or {}
        if not pr:
            print("::notice title=Synqa safety::Not a pull request event; nothing to check.")
            return 0
        base, head = pr["base"]["sha"], pr["head"]["sha"]
        # Only Dependabot itself opens a pull request as dependabot[bot]; a branch name proves nothing.
        is_dependabot = (pr.get("user") or {}).get("login", "") == "dependabot[bot]"
    try:
        blocks, warnings, notes = run_checks(base, head, osv_bin, zizmor_bin, is_dependabot, semgrep_bin)
    except (RuntimeError, OSError, subprocess.TimeoutExpired) as exc:
        blocks, warnings, notes = [("Reading the pull request",
                                    f"{exc}. Re-run the job; if it fails again, ask an owner.")], [], []
    emit(blocks, warnings, notes, args.local)
    return 1 if blocks else 0


if __name__ == "__main__":
    sys.exit(main())
