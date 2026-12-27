# keycrumbs

A single-file Python script to find API keys and passwords left behind by AI coding tools.

Tools like Claude Code, Codex, Cursor, and Gemini CLI keep local records of your sessions—what you typed, which files they opened, and the output of commands they ran. If a secret passed through any of those, it may still be sitting on disk in plain text.

`keycrumbs.py` is small enough to read through before you run it. It's strictly read-only (it won't modify, create, or delete anything), completely offline (no network code, no subprocesses), and has no third-party dependencies. All you need is Python 3.8 or later—though Python 3.14+ is worth using if you run Codex (see [Limitations](#limitations)). Any matches are masked in the output so at most the last four characters of a key are shown.

## Usage

Download `keycrumbs.py` and run it from a regular terminal:

```sh
python3 -I keycrumbs.py
```

On Windows, run `py -I keycrumbs.py` instead. The `-I` flag runs Python in isolated mode so it won't accidentally import other files sitting in the same directory.

A couple of practical notes before you scan: run it in a normal terminal rather than inside an AI coding tool (otherwise the scan results will end up in another chat log), and quit Cursor and Codex first so their SQLite databases aren't changing underneath you. While it runs, you'll see a small spinner that clears when finished and stays off if you pipe the output.

### Options

| Option | Description |
| --- | --- |
| `--details` | Lists the exact files each secret was found in. Keep this output private. |
| `--maybe` | Includes lower-confidence matches. Expect some false alarms. |
| `--path PATH` | Adds an extra file or folder to the scan. Can be passed more than once. |

### Blocking network access at the OS level

If you'd rather not take my word for it being offline, you can run it without network access:

```sh
# macOS
sandbox-exec -p '(version 1)(allow default)(deny network*)' python3 -I keycrumbs.py

# Linux
unshare -rn python3 -I keycrumbs.py
```

### Exit codes

- `0` — nothing found
- `1` — likely secrets found
- `2` — one or more targets couldn't be scanned

## If it finds something

1. Generate a new key with the service that issued the old one.
2. Update whatever depends on it.
3. Revoke the old key.
4. Optionally delete the file where it was found. If that's a settings or rules file, just remove the line containing the key.

Revoking the key is the part that actually protects you. By the time it's in a local session log, it has probably already been sent to the AI provider, so deleting the local file alone isn't enough.

## Where it looks

| Tool | Locations |
| --- | --- |
| **Claude Code** | `~/.claude` (chats, prompt history, pasted text, file history, shell snapshots, session environment, debug logs, plans, tasks, and settings), plus `.claude/settings.json` and `.claude/settings.local.json` in every project Claude Code knows about. |
| **Codex** | `~/.codex` (current and archived sessions, prompt and dictation history, attachments, memories, shell snapshots, logs, rules, and SQLite databases). |
| **Cursor** | `~/.cursor/projects` and the global `state.vscdb` database. |
| **Gemini CLI** | `~/.gemini/tmp` |

Settings and rules files are included because permanently approving a shell command can save the entire command verbatim—secrets and all.

If you've relocated these directories with `CLAUDE_CONFIG_DIR`, `CODEX_HOME`, or `CODEX_SQLITE_HOME`, `keycrumbs` will follow them.

Browser data is deliberately skipped, as are the files where these tools store their own logins and configuration (`auth.json`, `config.toml`, `.credentials.json`). It only reads `~/.claude.json` to get the list of your project folders.

## What it recognises

By default, it looks for keys from Anthropic, OpenAI, OpenRouter, GitHub, GitLab, AWS, Google, Slack, Stripe (live), SendGrid, npm, PyPI, and Hugging Face, along with private keys and passwords embedded in database URLs.

Passing `--maybe` broadens the net to include JWTs, other `sk-` keys, and assignments that look like `API_KEY=...`.

## Limitations

A clean scan isn't a guarantee. `keycrumbs` only recognises the patterns listed above, so a password typed into a normal sentence won't be caught. It also can't tell whether a key is still active, since checking that would require talking to the service.

Two other things to keep in mind:

- Older Codex sessions are compressed and require Python 3.14 or later to read. On older Python versions, `keycrumbs` will tell you how many files it had to skip.
- It doesn't have built-in paths for every AI tool. If you use something like Copilot, Cline, or Windsurf, point `--path` at their data folders.

If you need broader format coverage, live key verification, or automatic clean-up, take a look at [agentsweep](https://pypi.org/project/agentsweep/), [agentscrub](https://github.com/ppravdin/agentscrub), or [TruffleHog](https://github.com/trufflesecurity/trufflehog).

## Tests

```sh
python3 test_keycrumbs.py
```

The test suite creates a temporary home directory populated with random, fake keys and never touches your real files.

## Licence

[MIT](LICENSE). Copyright (c) 2026 Pete Salmond ([@fullymiddleaged](https://github.com/fullymiddleaged)).