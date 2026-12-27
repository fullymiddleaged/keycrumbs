"""Tests for keycrumbs. Run with: python3 test_keycrumbs.py

Builds a fake home folder full of made-up keys, runs the script on it and checks
the report. The keys are random and assembled at run time, so none appear here.
"""
import ast
import hashlib
import json
import os
import random
import shutil
import sqlite3
import string
import subprocess
import sys
import tempfile
import unittest

try:
    from compression import zstd
except ImportError:
    zstd = None
try:
    import pty
except ImportError:     # Windows
    pty = None

SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "keycrumbs.py")
ALNUM = string.ascii_letters + string.digits
rng = random.Random(7)


def rand(length, alphabet=ALNUM):
    return "".join(rng.choice(alphabet) for _ in range(length))


def github():
    return "gh" + "p_" + rand(36)


def chat(text):
    return json.dumps({"type": "user", "message": {"content": text}}) + "\n"


class FakeHome(unittest.TestCase):
    def setUp(self):
        self.home = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.home, ignore_errors=True)

    def write(self, path, content):
        full = os.path.join(self.home, *path.split("/"))
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "wb") as handle:
            handle.write(content if isinstance(content, bytes) else content.encode())
        return full

    def run_script(self, *args, **extra_env):
        env = {k: v for k, v in os.environ.items()
               if k not in ("CLAUDE_CONFIG_DIR", "CODEX_HOME", "CODEX_SQLITE_HOME")}
        env.update(HOME=self.home, USERPROFILE=self.home, **extra_env)
        run = subprocess.run([sys.executable, "-I", SCRIPT] + list(args), env=env,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.assertNotIn(b"Traceback", run.stderr, run.stderr.decode())
        return run.returncode, run.stdout.decode(), run.stderr.decode()

    def snapshot(self):
        state = {}
        for folder, _, names in os.walk(self.home):
            for name in names:
                path = os.path.join(folder, name)
                with open(path, "rb") as handle:
                    state[path] = (os.stat(path).st_mtime_ns,
                                   hashlib.sha256(handle.read()).hexdigest())
        return state

    def assertFound(self, count, output):
        self.assertIn("Likely secrets: %d\n" % count, output)

    # ---- Key formats

    def test_every_key_format(self):
        keys = {
            "Anthropic API key": "sk-" + "ant-api03-" + rand(90),
            "OpenAI API key": "sk-" + "proj-" + rand(60) + "T3Blbk" + "FJ" + rand(60),
            "OpenRouter API key": "sk-" + "or-v1-" + rand(64, "0123456789abcdef"),
            "GitHub token": github(),
            "GitLab token": "gl" + "pat-" + rand(20),
            "AWS access key ID": "AK" + "IA" + rand(16, string.ascii_uppercase + "234567"),
            "Google API key": "AI" + "za" + rand(35),
            "Slack token": "xo" + "xb-" + rand(12, string.digits) + "-" + rand(24),
            "Stripe live key": "sk" + "_live_" + rand(24),
            "SendGrid API key": "S" + "G." + rand(22) + "." + rand(43),
            "npm token": "np" + "m_" + rand(36),
            "PyPI token": "pyp" + "i-AgE" + rand(80),
            "Hugging Face token": "h" + "f_" + rand(34),
        }
        aws, password = rand(40), rand(14)
        webhook = rand(24)
        text = "".join(chat("key:\n" + key + "\nthanks") for key in keys.values())
        text += chat("aws_secret_access_key = " + aws)
        text += chat("postgres://app:%s@db.prod.internal:5432/x" % password)
        text += chat("https://hooks.slack" + ".com/services/T0AB12/B0CD34/" + webhook)
        self.write(".claude/projects/a/s.jsonl", text)
        code, out, _ = self.run_script("--details")
        self.assertEqual(code, 1)
        for name in list(keys) + ["AWS secret key", "Database password", "Slack webhook"]:
            self.assertEqual(sum(l.startswith("  " + name) for l in out.splitlines()), 1, name)
        self.assertFound(16, out)
        for secret in list(keys.values()) + [aws, password, webhook]:
            self.assertNotIn(secret, out)

    def test_private_key_counts_once_however_it_is_stored(self):
        key = ("-----BEGIN OPENSSH PRIVATE" + " KEY-----\n" + "\n".join(rand(70) for _ in range(6))
               + "\n-----END OPENSSH PRIVATE" + " KEY-----")
        self.write(".claude/projects/a/s.jsonl", chat(key))
        self.write(".claude/file-history/x/key@v1", key)
        _, out, _ = self.run_script()
        self.assertFound(1, out)
        self.assertIn("seen 2x in 2 files", out)

    def test_double_escaped_text_and_line_number(self):
        self.write(".claude/projects/a/s.jsonl",
                   chat("hello") + chat(json.dumps({"k": "x\n" + github() + "\n"})))
        _, out, _ = self.run_script("--details")
        self.assertFound(1, out)
        self.assertIn("(line 2)", out)

    def test_noise_is_ignored(self):
        self.write(".claude/history.jsonl", "".join(chat(t) for t in [
            "AK" + "IAIOSFODNN7EXAMPLE",
            "postgres://postgres:postgres@prod.host/x",
            "postgres://u:hunter22xyz@localhost/x",
            "mysql://u:realpass99@db:3306/x",
            "mysql://u:${DB_PASS}@h.example/x",
            "gh" + "p_" + "x" * 36,
            "sk-" + "ant-your-key-here-" + "x" * 30,
            "task-" + rand(40), "desk-" + rand(40),
            "git sha " + rand(40, "0123456789abcdef"),
        ]))
        code, out, _ = self.run_script("--maybe")
        self.assertEqual(code, 0, out)
        self.assertIn("No likely secrets found", out)
        self.assertNotIn("Less certain", out)

    def test_uncertain_matches_are_kept_apart(self):
        self.write(".claude/history.jsonl", chat("API_TOKEN=" + rand(32)))
        code, out, _ = self.run_script()
        self.assertEqual(code, 0)
        self.assertIn("1 less certain", out)
        self.assertIn("check by eye: 1", self.run_script("--maybe")[1])

    # ---- Places

    def test_every_location(self):
        places = [".claude/" + p for p in (
            "projects/a/s.jsonl", "projects/a/s/tool-results/x.txt", "history.jsonl",
            "paste-cache/x.txt", "file-history/s/abc@v1", "shell-snapshots/snap.sh",
            "session-env/s/env", "debug/s.txt", "plans/p.md", "tasks/s/1.json",
            "todos/t.json", "settings.json", "settings.local.json")]
        places += [".codex/" + p for p in (
            "sessions/2026/12/01/rollout-x.jsonl", "archived_sessions/rollout-y.jsonl",
            "history.jsonl", "transcription-history.jsonl", "session_index.jsonl",
            "attachments/a.txt", "memories/m.md", "shell_snapshots/s.sh",
            "log/codex-tui.log", "rules/default.rules")]
        places += [".gemini/tmp/h/chat.json", ".cursor/projects/p/t.jsonl"]
        for place in places:
            self.write(place, chat(github()))
        _, out, _ = self.run_script()
        self.assertFound(len(places), out)

    def test_saved_approvals_in_project_folders(self):
        project = os.path.join(self.home, "code", "my app")
        approval = {"permissions": {"allow": ['Bash(curl -H "Authorization: Bearer %s" x)' % github()]}}
        self.write("code/my app/.claude/settings.local.json", json.dumps(approval))
        self.write(".claude.json", json.dumps({"projects": {
            project: {}, os.path.join(self.home, "deleted"): {}}}))
        _, out, _ = self.run_script("--details")
        self.assertFound(1, out)
        self.assertIn("settings.local.json (line 1)", out)

    def test_login_files_are_left_alone(self):
        for name in (".codex/auth.json", ".codex/config.toml", ".claude/.credentials.json"):
            self.write(name, github())
        self.write(".claude/history.jsonl", chat("hi"))
        self.assertEqual(self.run_script()[0], 0)

    def test_moved_folders(self):
        self.write("elsewhere/claude/history.jsonl", chat(github()))
        self.write("elsewhere/codex/history.jsonl", chat(github()))
        _, out, _ = self.run_script(
            CLAUDE_CONFIG_DIR=os.path.join(self.home, "elsewhere", "claude"),
            CODEX_HOME=os.path.join(self.home, "elsewhere", "codex"))
        self.assertFound(2, out)

    def test_extra_path(self):
        self.write("notes/a.txt", github())
        _, out, _ = self.run_script("--path", os.path.join(self.home, "notes"))
        self.assertFound(1, out)
        self.assertEqual(self.run_script("--path", os.path.join(self.home, "nope"))[0], 2)

    # ---- File types

    def test_databases_including_unmerged_changes(self):
        for path in (".config/Cursor/User/globalStorage/state.vscdb", ".codex/logs_2.sqlite"):
            full = self.write(path, b"")
            db = sqlite3.connect(full)
            self.addCleanup(db.close)
            db.execute("CREATE TABLE t(key TEXT, value BLOB)")
            db.execute("INSERT INTO t VALUES('k', ?)", (chat("a\n" + github()).encode(),))
            db.commit()
            db.execute("PRAGMA journal_mode=wal")
            db.execute("INSERT INTO t VALUES('k2', ?)", (github(),))
            db.commit()     # left open, so this row is only in the -wal file
        before = self.snapshot()
        _, out, _ = self.run_script("--details")
        self.assertFound(4, out)
        self.assertEqual(before, self.snapshot())

    def test_key_across_a_block_boundary(self):
        block = 4 * 1024 * 1024
        for shift in (10, 16 * 1024 + 10):
            key = github().encode()
            start = block - shift
            self.write(".codex/history.jsonl",
                       b" " * (start - 1) + b"\n" + key + b"\n" + b" " * 40000)
            _, out, _ = self.run_script("--details")
            self.assertFound(1, out)
            self.assertIn("seen 1x", out)
            self.assertIn("(line 2)", out)

    @unittest.skipUnless(zstd, "needs Python 3.14")
    def test_compressed_chats(self):
        self.write(".codex/sessions/2026/a.jsonl.zst", zstd.compress(chat(github()).encode()))
        self.write(".codex/sessions/2026/b.jsonl.zst", zstd.compress(chat("x" * 500).encode())[:-9])
        _, out, err = self.run_script()
        self.assertFound(1, out)
        self.assertIn("damaged compressed file", err)

    @unittest.skipIf(zstd, "needs a Python older than 3.14")
    def test_compressed_chats_are_never_called_clean(self):
        self.write(".codex/sessions/2026/a.jsonl.zst", b"\x28\xb5\x2f\xfd" + b"\x00" * 50)
        self.write(".codex/history.jsonl", chat("hi"))
        code, _, err = self.run_script()
        self.assertEqual(code, 2)
        self.assertIn("NOT SCANNED: 1 compressed", err)

    # ---- Spinner

    @unittest.skipUnless(pty, "needs a Unix terminal")
    def test_spinner_shows_in_a_terminal_and_is_cleared(self):
        self.write(".claude/projects/a/s.jsonl", chat(github()))
        env = dict(os.environ, HOME=self.home, TERM="xterm", PYTHONIOENCODING="utf-8")
        ours, theirs = pty.openpty()
        run = subprocess.run([sys.executable, "-I", SCRIPT], env=env,
                             stdout=subprocess.PIPE, stderr=theirs)
        os.close(theirs)
        drawn = os.read(ours, 65536).decode("utf-8", "replace")
        os.close(ours)
        self.assertIn("Checking Claude Code", drawn)
        self.assertRegex(drawn, r"\r +\r$")
        self.assertNotIn(b"Checking", run.stdout)

    def test_no_spinner_when_piped(self):
        self.write(".claude/history.jsonl", chat("hi"))
        _, out, err = self.run_script()
        self.assertNotIn("Checking", out + err)

    # ---- Promises made in the README

    def test_nothing_is_changed_or_created(self):
        self.write(".claude/projects/a/s.jsonl", chat(github()))
        before = self.snapshot()
        self.run_script("--details", "--maybe")
        self.assertEqual(before, self.snapshot())

    def test_empty_home_is_not_called_clean(self):
        code, out, _ = self.run_script()
        self.assertEqual(code, 2)
        self.assertIn("Nothing to scan", out)

    def test_imports_nothing_that_could_reach_the_network(self):
        allowed = {"argparse", "collections", "compression", "datetime", "glob", "json", "math",
                   "os", "re", "shutil", "sqlite3", "sys", "time", "urllib.parse"}
        with open(SCRIPT, encoding="utf-8") as handle:
            tree = ast.parse(handle.read())
        used = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                used.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                used.add(node.module)
        self.assertEqual(used, allowed)


if __name__ == "__main__":
    unittest.main()
