"""Tests for public_text.py. Forbidden strings are built from pieces, so this file passes the check itself."""
import os
import subprocess
import tempfile
import unittest

import public_text as pt

INTERNAL_NAME = "zz-internal-" + "example"
HASHES = {pt.digest(INTERNAL_NAME), pt.digest("Zelda" + "person")}


class Findings(unittest.TestCase):
    def check(self, text):
        return pt.findings(text, HASHES)

    def test_clean_text_passes(self):
        self.assertEqual(self.check("Runs the .github/workflows checks on 1.2.3.4 and v10.0.1"), [])

    def test_ai_links_and_attribution_block(self):
        for text in ("see https://claude" + ".ai/code/session_1",
                     "https://chatgpt" + ".com/share/abc",
                     "Co-Authored" + "-By: Claude <noreply@anthropic.com>",
                     "Generated " + "with [Claude Code](https://claude.com)",
                     "<!-- claude-projects-" + "attribution: {} -->"):
            self.assertTrue(self.check(text), text)

    def test_human_co_author_passes(self):
        self.assertEqual(self.check("Co-Authored" + "-By: someone <a@example.com>"), [])

    def test_decision_record_blocks(self):
        self.assertTrue(self.check("as decided in " + "ADR" + "-028"))

    def test_private_addresses_block(self):
        for ip in ("10.0" + ".20.10", "192.168" + ".1.2", "172.20" + ".0.1"):
            self.assertTrue(self.check(f"host {ip}:3000"), ip)

    def test_public_address_passes(self):
        self.assertEqual(self.check("8.8.8.8 and 172.32.0.1"), [])

    def test_hashed_names_block_in_any_case_and_inside_paths(self):
        for text in (INTERNAL_NAME.upper(), f"see {INTERNAL_NAME}/README.md.", f"[{INTERNAL_NAME}](x)",
                     "thanks " + "zelda" + "Person!", f"{INTERNAL_NAME}.git"):
            self.assertTrue(self.check(text), text)

    def test_a_longer_word_containing_a_name_passes(self):
        self.assertEqual(self.check(INTERNAL_NAME + "-2"), [])

    def test_hash_file_loads(self):
        self.assertTrue(all(len(h) == 64 for h in pt.load_hashes()))


class InRepo(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.run_git("init", "-q", "-b", "main")
        self.commit("a.txt", "hello\n", "first")
        self.base = self.run_git("rev-parse", "HEAD").strip()

    def run_git(self, *args):
        return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.com", *args],
                              cwd=self.dir, check=True, capture_output=True, text=True).stdout

    def commit(self, name, text, message):
        with open(os.path.join(self.dir, name), "w", encoding="utf-8") as f:
            f.write(text)
        self.run_git("add", name)
        self.run_git("commit", "-q", "-m", message)

    def collect(self, title="", body=""):
        head = self.run_git("rev-parse", "HEAD").strip()
        cwd = os.getcwd()
        os.chdir(self.dir)
        try:
            return pt.collect({"BASE": self.base, "HEAD": head, "PR_TITLE": title, "PR_BODY": body}, HASHES)
        finally:
            os.chdir(cwd)

    def test_added_line_is_reported_with_its_line(self):
        self.commit("a.txt", "hello\nsee " + INTERNAL_NAME + "\n", "docs: more")
        self.assertEqual([(p, n) for p, n, _ in self.collect()], [("a.txt", 2)])

    def test_removed_line_is_not_reported(self):
        self.commit("b.txt", INTERNAL_NAME + "\n", "add")
        self.base = self.run_git("rev-parse", "HEAD").strip()
        self.commit("b.txt", "clean\n", "remove")
        self.assertEqual(self.collect(), [])

    def test_commit_message_title_and_body_are_checked(self):
        self.commit("c.txt", "ok\n", "fix: x\n\nClaude-" + "Session: https://claude" + ".ai/code/s")
        problems = self.collect(title="fix " + INTERNAL_NAME, body="ADR" + "-1")
        reasons = " ".join(r for _, _, r in problems)
        self.assertIn("commit", reasons)
        self.assertIn("title", reasons)
        self.assertIn("body", reasons)

    def test_clean_pull_request_passes(self):
        self.commit("d.txt", "plain text\n", "docs: plain")
        self.assertEqual(self.collect(title="docs: plain", body="Nothing internal."), [])


if __name__ == "__main__":
    unittest.main()
