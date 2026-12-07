#!/usr/bin/env python3
"""Public text check: blocks a pull request to a public repo that adds internal details.

It reads what the pull request adds (added lines, new file names, commit messages, and the
pull request's title and body) and blocks on:
- links to AI chats or project threads, and AI attribution lines;
- references to internal decision records (ADR and a number);
- private network addresses;
- internal names (internal repos, people's real names). These are kept only as SHA-256 hashes
  in blocked-hashes.txt, so this public repo doesn't list them.

It runs nothing from the pull request and needs no token. Everything it reads is untrusted
text: it goes into the log only escaped, and never into a command. The patterns below are
written so that this file doesn't match them itself (for example `sessio[n]`).
"""
import hashlib
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))

PATTERNS = [
    (re.compile(r"claude\.ai/(?:code|project|chat|share)", re.I), "a link to an AI chat or project thread"),
    (re.compile(r"chatgpt\.com/(?:c|share|g)/", re.I), "a link to an AI chat"),
    (re.compile(r"claude-projects-attributio[n]|claude-sessio[n]:", re.I), "an AI attribution line"),
    (re.compile(r"generated (?:with|by) \[?claude", re.I), "an AI attribution line"),
    (re.compile(r"co-authored-b[y]:[^\n]*(?:claude|anthropic|openai|copilot|cursor|codex)", re.I),
     "an AI attribution line"),
    (re.compile(r"\bADR-\d+\b"), "a reference to an internal decision record"),
    (re.compile(r"\b(?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}\b"),
     "a private network address"),
]

TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")
HASH_FILE = os.path.join(HERE, "blocked-hashes.txt")


def load_hashes(path=HASH_FILE):
    hashes = set()
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.split("#", 1)[0].strip().lower()
            if re.fullmatch(r"[0-9a-f]{64}", line):
                hashes.add(line)
    return hashes


def digest(term):
    return hashlib.sha256(term.strip().lower().encode("utf-8")).hexdigest()


def candidates(text):
    """Each word-like token, without trailing dots, dashes or underscores, and its parts split at dots."""
    for tok in TOKEN.findall(text):
        tok = tok.rstrip("._-")
        if not tok:
            continue
        yield tok
        for part in tok.split("."):
            if part and part != tok:
                yield part


def findings(text, hashes):
    found = [reason for pattern, reason in PATTERNS if pattern.search(text)]
    if any(digest(c) in hashes for c in candidates(text)):
        found.append("an internal name (an internal repo or a person's real name)")
    return found


def git(*args):
    return subprocess.run(["git", *args], check=True, capture_output=True, text=True, errors="replace").stdout


def added_lines(base, head):
    """(file, line number, text) for each line the pull request adds; line 0 is the file's name."""
    out, path, num = [], None, 0
    diff = git("diff", "--unified=0", "--no-color", "--no-ext-diff", "--text", f"{base}...{head}")
    for line in diff.splitlines():
        if line.startswith("+++ "):
            path = line[6:] if line.startswith("+++ b/") else None
            if path:
                out.append((path, 0, path))
        elif line.startswith("@@"):
            m = re.search(r"\+(\d+)", line)
            num = int(m.group(1)) if m else 0
        elif line.startswith("+") and path:
            out.append((path, num, line[1:]))
            num += 1
    return out


def escape(text):
    return (text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
            .replace(":", "%3A").replace(",", "%2C"))


def collect(env, hashes):
    problems = []
    base, head = env.get("BASE", ""), env.get("HEAD", "")
    if base and head:
        for path, num, text in added_lines(base, head):
            for reason in findings(text, hashes):
                problems.append((path, num, reason))
        for sha in git("rev-list", f"{base}..{head}").split():
            for reason in findings(git("log", "-1", "--format=%B", sha), hashes):
                problems.append((None, 0, f"commit {sha[:7]}'s message has {reason}"))
    for field, name in (("PR_TITLE", "title"), ("PR_BODY", "body")):
        for reason in findings(env.get(field, ""), hashes):
            problems.append((None, 0, f"the pull request's {name} has {reason}"))
    return problems


def main(env=os.environ):
    problems = collect(env, load_hashes())
    if not problems:
        print("Public text check: nothing internal found in what this pull request adds.")
        return 0
    for path, num, reason in problems:
        if path is None:
            print(f"::error title=Public text check::{escape(reason)}")
        elif num:
            print(f"::error file={escape(path)},line={num},title=Public text check::{escape(f'{path}:{num} has {reason}')}")
        else:
            print(f"::error file={escape(path)},title=Public text check::{escape(f'the file name {path} has {reason}')}")
    print("This repo is public. Take internal names, internal links, decision record numbers, AI attribution "
          "lines and private addresses out of the files, commit messages, title and body, then push again.")
    return 1


if __name__ == "__main__":
    sys.exit(main())
