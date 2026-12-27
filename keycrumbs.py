#!/usr/bin/env python3
"""keycrumbs: find API keys and passwords left behind by AI coding tools.

    python3 -I keycrumbs.py              summary
    python3 -I keycrumbs.py --details    also list the files (keep this private)
    python3 -I keycrumbs.py --maybe      also show lower-confidence matches
    python3 -I keycrumbs.py --path DIR   also scan a file or folder (repeatable)

It opens files read-only, writes nothing, starts no other programs and has no
network code. Secrets are never printed in full. Browser data is not read, and
neither are the files where these tools keep their own logins.
Needs Python 3.8+ and nothing else.

Exit code: 0 = nothing found, 1 = something found, 2 = could not scan properly.

Copyright (c) 2026 Pete Salmond (@fullymiddleaged). MIT licence, see LICENSE.
"""

import argparse
import datetime
import glob
import json
import math
import os
import re
import shutil
import sqlite3
import sys
import time
import urllib.parse
from collections import Counter

try:
    from compression import zstd    # Python 3.14+
except ImportError:
    zstd = None

HOME = os.path.expanduser("~")

# ---- Where to look ---------------------------------------------------------

CLAUDE = os.environ.get("CLAUDE_CONFIG_DIR") or "~/.claude"
CODEX = os.environ.get("CODEX_HOME") or "~/.codex"
CODEX_DB = os.environ.get("CODEX_SQLITE_HOME") or CODEX

# Names may contain * wildcards.
LOCATIONS = [
    ("Claude Code", CLAUDE, [
        "projects",             # chats, large tool outputs, auto memory
        "history.jsonl",        # every prompt you typed
        "paste-cache",
        "file-history",         # copies of files from before each edit
        "shell-snapshots",      # your shell setup
        "session-env",
        "debug", "plans", "tasks", "todos",
        "settings.json",        # includes commands approved with "don't ask again"
        "settings.local.json",
    ]),
    ("Codex", CODEX, [
        "sessions", "archived_sessions",
        "history.jsonl", "transcription-history.jsonl", "session_index.jsonl",
        "attachments",
        "memories",
        "shell_snapshots",      # your shell setup
        "log",
        "rules",                # includes commands you approved permanently
    ]),
    ("Codex", CODEX_DB, ["*.sqlite"]),      # state, logs, memories, goals
    ("Gemini CLI", "~/.gemini", ["tmp"]),
    ("Cursor", "~", [
        ".cursor/projects",
        "Library/Application Support/Cursor/User/globalStorage/state.vscdb",
        ".config/Cursor/User/globalStorage/state.vscdb",
        "AppData/Roaming/Cursor/User/globalStorage/state.vscdb",
    ]),
]

# Claude Code also saves approved commands inside each project folder.
PROJECT_SETTINGS = [".claude/settings.local.json", ".claude/settings.json"]

SKIP_DIRS = {"node_modules", ".git"}
SQLITE_MAGIC = b"SQLite format 3\x00"
ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"

# ---- What to look for ------------------------------------------------------
# (name, confident?, literals that must be present, pattern)
# The literals are a fast check that lets us skip the slower pattern.
# If a pattern has a group, the group is the secret. Earlier rules win.

RULES = [
    ("Private key", True, [b"PRIVATE KEY-----"],
     rb"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----[\sA-Za-z0-9+/=:,\-]{60,}?-----END"),
    ("Anthropic API key", True, [b"sk-ant-"],
     rb"sk-ant-[A-Za-z0-9_\-]{30,}"),
    ("OpenAI API key", True, [b"T3BlbkFJ"],
     rb"sk-[A-Za-z0-9_\-]{16,}T3BlbkFJ[A-Za-z0-9_\-]{16,}"),
    ("OpenRouter API key", True, [b"sk-or-"],
     rb"sk-or-v1-[0-9a-f]{64}"),
    ("GitHub token", True, [b"ghp_", b"gho_", b"ghu_", b"ghs_", b"ghr_"],
     rb"gh[pousr]_[A-Za-z0-9]{36,}"),
    ("GitHub token", True, [b"github_pat_"],
     rb"github_pat_[A-Za-z0-9_]{60,}"),
    ("GitLab token", True, [b"glpat-"],
     rb"glpat-[A-Za-z0-9_\-]{20,}"),
    ("AWS secret key", True,
     [b"secret_access_key", b"SECRET_ACCESS_KEY", b"SecretAccessKey"],
     rb"(?i:secret_?access_?key)[\"'\s]*[:=][\"'\s]*([A-Za-z0-9/+]{40})(?![A-Za-z0-9/+=])"),
    ("AWS access key ID", True, [b"AKIA"],
     rb"AKIA[A-Z2-7]{16}(?![A-Za-z0-9])"),
    ("Google API key", True, [b"AIza"],
     rb"AIza[A-Za-z0-9_\-]{35}(?![A-Za-z0-9_\-])"),
    ("Slack token", True, [b"xox"],
     rb"xox[abeoprs]-[A-Za-z0-9\-]{20,}"),
    ("Slack webhook", True, [b"hooks.slack.com/services/"],
     rb"hooks\.slack\.com/services/(T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]{20,})"),
    ("Stripe live key", True, [b"k_live_"],
     rb"[sr]k_live_[A-Za-z0-9]{20,}"),
    ("SendGrid API key", True, [b"SG."],
     rb"SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}"),
    ("npm token", True, [b"npm_"],
     rb"npm_[A-Za-z0-9]{36}(?![A-Za-z0-9])"),
    ("PyPI token", True, [b"pypi-AgE"],
     rb"pypi-AgE[A-Za-z0-9_\-]{50,}"),
    ("Hugging Face token", True, [b"hf_"],
     rb"hf_[A-Za-z0-9]{34,}"),
    ("Database password", True, [b"://"],
     rb"(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?)://"
     rb"[^\s:/@\"'<>]*:([^\s/@\"'<>]{4,200})@"
     rb"(?!(?:localhost|127\.0\.0\.1|0\.0\.0\.0|host|db)(?![A-Za-z0-9.\-]))[A-Za-z0-9]"),
    ("Other sk- key", False, [b"sk-"],
     rb"sk-[A-Za-z0-9]{32,}"),
    ("JWT", False, [b"eyJ"],
     rb"eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{20,}"),
    ("Key-like value", False, [b"=", b":"],
     rb"(?i:api_?key|api-key|secret|token|passwd|password)[\"'\s]{0,6}[:=][\"'\s]{0,6}"
     rb"([A-Za-z0-9_\-+/]{20,200})(?![A-Za-z0-9_\-+/.(\[])"),
]
RULES = [(n, c, h, re.compile(p)) for n, c, h, p in RULES]

# Chat logs are JSON, so a line break before a key is stored as the characters
# "\n", which would otherwise look like part of the key. Blank these out,
# keeping the length the same so that line numbers stay right.
ESCAPES = re.compile(rb"\\+(?:u[0-9a-fA-F]{4}|[nrt\"'])")

PLACEHOLDER = re.compile(
    rb"(?i)example|placeholder|changeme|dummy|redacted|your[_\-]|x{5,}|\*{3,}|\.{3}|\$\{|\{\{|1234567890|abcdefgh")
WEAK_PASSWORDS = {b"password", b"passwd", b"pass", b"postgres", b"secret", b"root", b"mysql",
                  b"redis", b"mongo", b"admin", b"user", b"test", b"guest"}

CHUNK = 4 * 1024 * 1024
OVERLAP = 16 * 1024


def entropy(value):
    total = len(value)
    return -sum(n / total * math.log2(n / total) for n in Counter(value).values())


def is_placeholder(name, value):
    if name == "Private key":
        return False
    if PLACEHOLDER.search(value):
        return True
    if name == "Database password":
        return value.lower() in WEAK_PASSWORDS or value.startswith((b"$", b"%"))
    if name == "Key-like value":
        has_digit = re.search(rb"[0-9]", value)
        has_letter = re.search(rb"[A-Za-z]", value)
        return not (has_digit and has_letter) or entropy(value) < 3.5
    return entropy(value) < 2.8


def find_secrets(data, packed=False):
    """Yield (rule name, confident, start, end, secret) for one block of bytes.

    packed=True is for raw database pages, where fields touch each other, so
    the character before a key means nothing.
    """
    data = ESCAPES.sub(lambda m: b" " * len(m.group()), data)
    taken = []
    for name, confident, hints, pattern in RULES:
        if not any(h in data for h in hints):
            continue
        group = 1 if pattern.groups else 0
        for match in pattern.finditer(data):
            start, end = match.span(group)
            # A key in the middle of a longer word is not a key.
            if (group == 0 and start and data[start - 1:start].isalnum()
                    and not (packed and confident)):
                continue
            if any(start < e and s < end for s, e in taken):
                continue
            taken.append((start, end))
            yield name, confident, start, end, match.group(group)


class Spinner:
    """One line that shows the scan is alive. Only drawn in a real terminal."""

    def __init__(self, stream):
        self.stream = stream
        self.on = stream.isatty() and os.environ.get("TERM") != "dumb"
        self.frames = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"
        try:
            self.frames.encode(stream.encoding or "ascii")
        except UnicodeEncodeError:
            self.frames = "|/-\\"
        self.step = self.width = 0
        self.next = 0.0

    def draw(self, tool, results):
        now = time.monotonic()
        if not self.on or now < self.next:
            return
        self.next = now + 0.08
        text = "%s Checking %s: %d files, %.0f MB" % (
            self.frames[self.step % len(self.frames)], tool,
            sum(results.files.values()), results.bytes / 1e6)
        self.step += 1
        text = text[:shutil.get_terminal_size().columns - 1]
        self.stream.write("\r" + text.ljust(self.width))
        self.stream.flush()
        self.width = len(text)

    def clear(self):
        if self.width:
            self.stream.write("\r" + " " * self.width + "\r")
            self.stream.flush()
            self.width = 0


class Results:
    def __init__(self):
        self.spinner = Spinner(sys.stderr)
        self.found = {}         # (name, secret) -> details
        self.placeholders = 0
        self.files = Counter()  # tool -> files read
        self.bytes = 0
        self.problems = []
        self.compressed = []    # files this Python version cannot unpack

    def add(self, tool, path, where, name, confident, secret):
        if is_placeholder(name, secret):
            self.placeholders += 1
            return
        key = secret
        if name == "Private key":   # ignore layout differences between copies
            key = re.sub(rb"\s+", b"", secret)
        item = self.found.setdefault((name, key), {
            "confident": confident, "count": 0, "tools": set(), "places": {}})
        item["count"] += 1
        item["tools"].add(tool)
        item["places"].setdefault(path, where)


# ---- Reading files ---------------------------------------------------------

def scan_stream(tool, path, handle, results, packed=False):
    """Scan in blocks, holding back the tail so a key on a boundary is not cut."""
    buffer, line, last = b"", 1, False
    while not last:
        results.spinner.draw(tool, results)
        block = handle.read(CHUNK)
        last = not block
        buffer += block
        cut = len(buffer) if last else max(0, len(buffer) - OVERLAP)
        counted, count_from = line, 0
        for name, confident, start, end, secret in sorted(
                find_secrets(buffer, packed), key=lambda hit: hit[2]):
            if start >= cut:
                continue
            counted += buffer.count(b"\n", count_from, start)
            count_from = start
            results.add(tool, path, "line %d" % counted, name, confident, secret)
            cut = max(cut, end)
        line += buffer.count(b"\n", 0, cut)
        results.bytes += cut
        buffer = buffer[cut:]


def scan_sqlite(tool, path, results):
    # immutable=1 stops SQLite from creating lock or journal files.
    uri = "file:%s?mode=ro&immutable=1" % urllib.parse.quote(path.replace(os.sep, "/"))
    db = sqlite3.connect(uri, uri=True)
    try:
        db.text_factory = bytes
        tables = [row[0].decode("utf-8", "replace") for row in db.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")]
        for table in tables:
            for row in db.execute('SELECT * FROM "%s"' % table.replace('"', '""')):
                results.spinner.draw(tool, results)
                for value in row:
                    if isinstance(value, bytes):
                        results.bytes += len(value)
                        for name, confident, _, _, secret in find_secrets(value):
                            results.add(tool, path, "table %s" % table, name, confident, secret)
    finally:
        db.close()


def scan_file(tool, path, results):
    try:
        with open(path, "rb") as handle:
            magic = handle.read(16)
            is_db = magic == SQLITE_MAGIC
            handle.seek(0)
            if magic.startswith(ZSTD_MAGIC):    # Codex compresses older chats
                if zstd is None:
                    results.compressed.append(path)
                    return
                with zstd.open(handle, "rb") as unpacked:
                    scan_stream(tool, path, unpacked, results)
            elif not is_db:
                scan_stream(tool, path, handle, results)
        if is_db:
            try:
                scan_sqlite(tool, path, results)
            except sqlite3.Error as error:
                results.problems.append((path, "database only partly read: %s" % error))
            # Recent changes can still be in the side file, which immutable mode skips.
            if os.path.exists(path + "-wal"):
                with open(path + "-wal", "rb") as handle:
                    scan_stream(tool, path + "-wal", handle, results, packed=True)
        results.files[tool] += 1
    except OSError as error:
        results.problems.append((path, error.strerror or str(error)))
    except (EOFError, zstd.ZstdError if zstd else EOFError) as error:
        results.problems.append((path, "damaged compressed file: %s" % error))


def claude_projects(results):
    """Project folders Claude Code has been used in, from its own list."""
    folders = set()
    for path in (os.path.join(CLAUDE, ".claude.json"), "~/.claude.json"):
        path = os.path.expanduser(path)
        if not os.path.exists(path):
            continue
        try:
            with open(path, encoding="utf-8") as handle:
                folders.update(json.load(handle).get("projects") or {})
        except (OSError, ValueError, AttributeError, TypeError) as error:
            results.problems.append((path, "could not read project list: %s" % error))
    return sorted(folders)


def find_targets(results):
    """Yield (tool, path) for everything in LOCATIONS that exists."""
    for tool, base, names in LOCATIONS:
        base = os.path.expanduser(base)
        for name in names:
            for path in sorted(glob.glob(os.path.join(glob.escape(base), name))):
                yield tool, path
    for project in claude_projects(results):
        for name in PROJECT_SETTINGS:
            path = os.path.join(project, name)
            if os.path.isfile(path):
                yield "Claude Code", path


def files_under(path, results):
    if os.path.isfile(path):
        yield path
        return

    def failed(error):
        results.problems.append((error.filename, error.strerror or str(error)))

    for folder, dirs, names in os.walk(path, onerror=failed):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for name in sorted(names):
            full = os.path.join(folder, name)
            # Regular files only: no symlinks, pipes or sockets.
            if os.path.isfile(full) and not os.path.islink(full):
                yield full


# ---- Output ----------------------------------------------------------------

def clean(text):
    """Stop odd file names from sending control codes to the terminal."""
    if text.startswith(HOME + os.sep):
        text = "~" + text[len(HOME):]
    return "".join(c if c.isprintable() else "?" for c in text)


def masked(name, secret):
    if name in ("Private key", "Database password") or len(secret) < 20:
        return "(hidden)"
    return "...%s" % secret[-4:].decode("ascii", "replace")


def last_changed(paths):
    times = []
    for path in paths:
        try:
            times.append(os.path.getmtime(path))
        except OSError:
            pass
    return datetime.date.fromtimestamp(max(times)).isoformat() if times else "unknown"


def show(items, details):
    for (name, secret), item in items:
        files = len(item["places"])
        print("  %-20s %-9s seen %dx in %d file%s, newest %s  [%s]" % (
            name, masked(name, secret), item["count"], files, "" if files == 1 else "s",
            last_changed(item["places"]), ", ".join(sorted(item["tools"]))))
        if details:
            for path, where in item["places"].items():
                print("      %s (%s)" % (clean(path), clean(where)))


def main():
    parser = argparse.ArgumentParser(
        description="Find API keys and passwords left behind by AI coding tools. "
                    "Read-only, no network.")
    parser.add_argument("--details", action="store_true",
                        help="list the files each secret is in (keep this output private)")
    parser.add_argument("--maybe", action="store_true",
                        help="also show lower-confidence matches")
    parser.add_argument("--path", action="append", default=[], metavar="PATH",
                        help="also scan this file or folder (repeatable)")
    args = parser.parse_args()

    results = Results()
    targets = list(find_targets(results))
    for extra in args.path:
        extra = os.path.abspath(os.path.expanduser(extra))
        if not os.path.exists(extra):
            parser.error("no such file or folder: %s" % clean(extra))
        targets.append(("--path", extra))

    seen = set()
    try:
        for tool, target in targets:
            for path in files_under(target, results):
                real = os.path.realpath(path)
                if real not in seen:
                    seen.add(real)
                    scan_file(tool, path, results)
    finally:
        results.spinner.clear()

    total = sum(results.files.values())
    if total:
        print("Scanned %d file%s (%.1f MB): %s" % (
            total, "" if total == 1 else "s", results.bytes / 1e6,
            ", ".join("%s %d" % pair for pair in results.files.items())))
    else:
        print("Nothing to scan in the places this script knows about.")

    ordered = sorted(results.found.items(), key=lambda kv: (kv[0][0], -kv[1]["count"]))
    sure = [kv for kv in ordered if kv[1]["confident"]]
    maybe = [kv for kv in ordered if not kv[1]["confident"]]

    if sure:
        print("\nLikely secrets: %d" % len(sure))
        show(sure, args.details)
        print("\nReplace these at the service that issued them. Deleting the file is not enough,"
              "\nbecause the text has probably already been sent to the AI provider.")
    elif total:
        print("\nNo likely secrets found. Only known key formats are checked, so this is not proof.")

    if maybe:
        if args.maybe:
            print("\nLess certain, check by eye: %d" % len(maybe))
            show(maybe, args.details)
        else:
            print("\n%d less certain matches not shown (use --maybe)." % len(maybe))
    if results.placeholders:
        print("%d obvious placeholders ignored." % results.placeholders)

    if results.compressed:
        print("\nNOT SCANNED: %d compressed chat file(s), such as %s\n"
              "Run this again with Python 3.14 or later to include them." % (
                  len(results.compressed), clean(results.compressed[0])), file=sys.stderr)
    if results.problems:
        print("\nCould not fully read %d item(s):" % len(results.problems), file=sys.stderr)
        for path, reason in results.problems[:10]:
            print("  %s: %s" % (clean(str(path)), reason), file=sys.stderr)

    if sure:
        return 1
    return 2 if results.problems or results.compressed or not total else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
    except BrokenPipeError:     # output piped to something like head
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        sys.exit(1)
