# warden

**Catch leaked API keys, tokens and private keys before they reach your git history.**

A zero-dependency CLI for scanning local files, staged Git changes, and committed trees for credentials. It runs on Python 3.10+ and masks detected values in reports.

[![CI](https://github.com/0xpwnd69-py/warden/actions/workflows/ci.yml/badge.svg)](https://github.com/0xpwnd69-py/warden/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776ab.svg)](https://www.python.org/)
[![Dependencies: 0](https://img.shields.io/badge/dependencies-0-34d399)](#why-warden)

```text
$ warden scan .
src/config.env:2:14  CRITICAL  github-token - GitHub token
    GITHUB_TOKEN=ghp_...r8 (40 chars)
    GitHub personal access token or OAuth token

src/config.env:5:17  CRITICAL  openai-api-key - OpenAI API key
    OPENAI_API_KEY=sk-p...b6 (32 chars)
    OpenAI API key

warden: 2 finding(s) in 14 file(s) scanned
```

## Quick start

No install required — run it straight from a clone or vendored copy:

```bash
git clone https://github.com/0xpwnd69-py/warden
cd warden
python -m warden scan /path/to/your/project
```

Install the `warden` command from the current checkout:

```bash
pip install .
warden scan .
```

You can also download a wheel from the [GitHub releases page](https://github.com/0xpwnd69-py/warden/releases) and install it with `python -m pip install <wheel-file>`.

`warden scan` exits `0` when clean and `1` when something is found, so it drops into scripts and CI as-is. Running bare `warden` scans the current directory; `warden --staged` is shorthand for `warden scan --staged`.

## Use it as a pre-commit hook

From inside any git repository (with `warden` installed, or with this repo's folder on `PYTHONPATH`):

```bash
warden hook install
```

Every `git commit` now scans **only the staged content** — exactly what would enter history. If a secret is found the commit is blocked and the findings are listed. An existing foreign `pre-commit` hook is never overwritten unless you pass `--force`; it is backed up and restored by `warden hook uninstall`.

In an emergency: `git commit --no-verify`.

## What it catches

25 built-in rules across four severity levels (`critical`, `high`, `medium`):

| Category | Rules |
|---|---|
| **Cloud & AI** | AWS access key IDs, AWS secret access keys, Google API keys, OpenAI API keys, Anthropic API keys, Twilio API keys |
| **Tokens** | GitHub classic + fine-grained tokens, GitLab tokens, Slack tokens, Stripe live keys + webhook secrets, SendGrid keys, npm tokens, PyPI tokens, Telegram bot tokens, HashiCorp Vault tokens, JWTs |
| **Keys & credentials** | PEM private key blocks, database URLs with passwords (`postgres://`, `mysql://`, `mongodb://`, `redis://`, `amqp://`, …), `https://user:pass@host` URLs, `Authorization: Bearer` headers |
| **Webhooks** | Slack and Discord webhook URLs |
| **Generic** | High-entropy values assigned to secret-looking names (`password`, `api_key`, `token`, `client_secret`, …) |

Run `warden rules` to list every rule with its severity.

Smart filtering keeps the noise down: Shannon-entropy thresholds reject low-entropy values, placeholder detection skips values like `changeme` or `your_api_key_here`, and a finding from a specific rule wins over the generic rule on the same token. The specific rules, not the generic one, get the credit.

## Ignoring things

**One line** — add a comment (any language):

```text
# warden:ignore                  skip all rules on this line
# warden:ignore[generic-secret]  skip only the listed rule(s)
```

**Whole files or folders** — create `.wardenignore` in the directory you run `warden` from. Gitignore-style patterns, including `!` negation:

```gitignore
# .wardenignore
tests/fixtures/
*.lock
!tests/fixtures/keep.env
```

**Accepted findings** — record a baseline so existing findings do not fail new work:

```bash
warden scan . --write-baseline .warden-baseline.json   # exits 0
warden scan .                                          # only reports NEW findings
```

Baselines store a truncated SHA-256 fingerprint per finding (never the secret itself) and are stable when lines move. `.warden-baseline.json` in the current directory is loaded automatically; override with `--baseline PATH`.

By default the scanner skips VCS folders, dependency/build folders (`node_modules`, `.venv`, `dist`, `target`, …), binary files (by extension or NUL-byte sniffing) and files over 2 MB (`--max-bytes` to change). Use `--exclude GLOB` (repeatable) for anything else.

## Scan committed changes

`--git-range BASE HEAD` compares two committed trees. It reports findings in new or updated files whose fingerprint was absent from the corresponding base file. Git-detected renames keep the base file for comparison. Finding locations refer to the head tree. Local edits and staged content do not affect the result.

```bash
warden scan --git-range "$(git merge-base origin/main HEAD)" HEAD --format github
```

The range scan accepts `--exclude`, `--max-bytes` and an explicit `--baseline`. It does not load checkout-local ignore patterns or baselines automatically. Inline ignore markers in the committed content still apply. The scan compares the two snapshots, so it cannot find secrets added and removed between them.

This GitHub Actions example uses Warden's own checkout to scan the proposed merge. In another repository, install a reviewed version of Warden before running the same scan command.

```yaml
name: Review secrets
on: pull_request
permissions:
  contents: read
jobs:
  review:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
          persist-credentials: false
      - uses: actions/setup-python@v5
        with:
          python-version: "3.13"
      - name: Scan proposed merge
        env:
          BASE_SHA: ${{ github.event.pull_request.base.sha }}
        run: python -m warden scan --git-range "$BASE_SHA" "$GITHUB_SHA" --format github
```

## Output formats

| Format | Flag | Use it for |
|---|---|---|
| `text` | `--format text` | Humans (default). Colored on a TTY, respects `NO_COLOR` and `--no-color` |
| `json` | `--format json` | Scripts and dashboards (`summary`, `findings[]`) |
| `sarif` | `--format sarif` | GitHub code scanning / SARIF 2.1.0 viewers |
| `github` | `--format github` | Inline annotations in GitHub Actions logs |

All formats mask every matched secret: only the first 4 and last 2 characters plus the length are shown, and snippets from the same line are masked too.

```yaml
# .github/workflows/warden.yml
name: warden
on: [push, pull_request]
permissions:
  contents: read
  security-events: write
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - run: pip install .
      - run: warden scan . --format sarif --baseline .warden-baseline.json > warden.sarif
      - uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: warden.sarif
```

Filter by severity with `--min-severity {medium,high,critical}`. Exit codes: `0` clean, `1` findings reported, `2` usage or runtime error.

## Why warden?

- **Zero dependencies.** Standard library only — no pip resolver surface to trust, no supply chain to audit.
- **Scans the index, not the working tree.** `--staged` reads `git show :path`, so unstaged fixes cannot hide a secret that is still staged.
- **Never leaks the secret again.** Findings, snippets, baselines, JSON, SARIF and CI annotations all contain masked values only.
- **Fast and boring.** Line-by-line regex scanning with compiled patterns; no ASTs, no daemons, no network access.
- **Tested.** Unit and Git integration tests run against Python 3.10–3.13. CI also runs Warden against its own source.

## Options at a glance

```text
warden scan [PATHS ...] [options]
  --staged                 only scan content staged for commit
  --git-range BASE HEAD    only report new findings between committed trees
  --format {text,json,sarif,github}
  --min-severity {medium,high,critical}
  --baseline PATH          use a fingerprint baseline
  --write-baseline PATH    save current findings as the baseline, exit 0
  --exclude GLOB           skip matching files/directories (repeatable)
  --max-bytes N            skip files larger than N bytes (default 2 MiB)
  --no-color

warden hook install [--force]   install the git pre-commit hook
warden hook uninstall           remove it and restore any backup
warden rules                    list all detection rules
warden --version
```

## Limitations

Regex + entropy scanners are a safety net, not a proof of safety. Minified bundles and binary blobs are skipped, a novel credential format may not match a rule yet, and a committed secret should always be rotated after removal. PRs adding rules are welcome — see `warden/rules.py`, each rule is a few lines plus a positive sample in the tests.

## Development

```bash
python -m unittest discover -s tests -v
python -m warden scan .                   # dogfood: clean
```

Project layout:

```text
warden/
├── warden/
│   ├── cli.py           # argparse CLI, exit codes, commands
│   ├── scanner.py       # scanning engine, ignore rules, staged scan, baselines
│   ├── rules.py         # 25 detection rules + entropy/placeholder helpers
│   ├── formatters.py    # text, JSON, SARIF, GitHub annotations
│   └── hook.py          # pre-commit hook install/uninstall
├── tests/test_warden.py # unittest suite (fake secrets built at runtime)
└── .github/workflows/ci.yml
```

## License

MIT © [0xPwnd](https://github.com/0xpwnd69-py) — see [LICENSE](LICENSE).
