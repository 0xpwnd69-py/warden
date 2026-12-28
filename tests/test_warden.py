"""Unit and integration tests for warden.

Fake credentials are assembled at runtime from short fragments so that this
file itself never contains a literal secret-shaped string.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import random
import shutil
import string
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from warden.cli import main
from warden.formatters import format_github, format_json, format_sarif, format_text
from warden.hook import HOOK_MARKER, HookError, install_hook, uninstall_hook
from warden.rules import RULES, is_placeholder, shannon_entropy
from warden.scanner import (
    fingerprint,
    load_baseline,
    load_ignore_patterns,
    mask_secret,
    scan_commit_range,
    scan_paths,
    scan_staged,
    scan_text,
    write_baseline,
)

ALNUM = string.ascii_letters + string.digits
UPPER_DIGITS = string.ascii_uppercase + string.digits
LOWER_DIGITS = string.ascii_lowercase + string.digits
HEX = "0123456789abcdef"


def _rand(length: int, alphabet: str = ALNUM, seed: int = 0) -> str:
    rng = random.Random(seed)
    return "".join(rng.choice(alphabet) for _ in range(length))


def _gh() -> str:
    return "ghp" + "_" + _rand(36, seed=11)


def _samples() -> list[tuple[str, str]]:
    """One positive sample per detection rule, built from fragments."""
    return [
        ("private-key", "-----BEGIN " + "RSA PRIVATE KEY-----"),
        ("aws-access-key-id", "AKIA" + _rand(16, UPPER_DIGITS, 1)),
        ("aws-secret-access-key", "aws_secret_access_key = " + _rand(40, ALNUM + "/+", 2)),
        ("github-token", _gh()),
        ("github-fine-grained-token", "github" + "_pat" + "_" + _rand(30, seed=3)),
        ("gitlab-token", "glpat" + "-" + _rand(20, ALNUM + "_-", 32)),
        ("slack-token", "xoxb" + "-" + _rand(24, seed=4)),
        (
            "slack-webhook",
            "https://hooks.slack.com" + "/services/" + "T00000000/B00000000/" + _rand(24, seed=7),
        ),
        ("stripe-secret-key", "sk" + "_live_" + _rand(24, seed=8)),
        ("stripe-webhook-secret", "whsec" + "_" + _rand(24, seed=9)),
        ("anthropic-api-key", "sk-ant" + "-" + "api03-" + _rand(28, ALNUM + "_-", 10)),
        ("openai-api-key", "sk" + "-proj-" + _rand(28, ALNUM + "_-", 12)),
        ("google-api-key", "AIza" + _rand(35, ALNUM + "_-", 13)),
        ("sendgrid-api-key", "SG" + "." + _rand(22, ALNUM + "_-", 14) + "." + _rand(30, ALNUM + "_-", 15)),
        ("npm-token", "npm" + "_" + _rand(36, seed=16)),
        ("pypi-token", "pypi-AgEIcHlwaS5vcmc" + _rand(30, ALNUM + "_-", 17)),
        ("twilio-api-key", "SK" + _rand(32, HEX, 18)),
        ("telegram-bot-token", _rand(9, string.digits, 19) + ":" + _rand(35, ALNUM + "_-", 20)),
        (
            "discord-webhook",
            "https://discord.com" + "/api/webhooks/" + _rand(18, string.digits, 21) + "/" + _rand(30, ALNUM + "_-", 22),
        ),
        ("vault-token", "hvs" + "." + _rand(30, ALNUM + "_-", 23)),
        (
            "database-url",
            "postgres" + "://app:" + _rand(18, LOWER_DIGITS, 24) + "@db.internal:5432/prod",
        ),
        ("url-credentials", "https://" + "user:" + _rand(16, ALNUM, 25) + "@internal.example/api"),
        (
            "jwt",
            "eyJ" + _rand(20, ALNUM + "_-", 27) + "." + "eyJ" + _rand(20, ALNUM + "_-", 28) + "." + _rand(20, ALNUM + "_-", 29),
        ),
        ("bearer-token", "Authorization" + ": Bearer " + _rand(30, ALNUM + "._-", 30)),
        ("generic-secret", "API_KEY" + "=" + _rand(24, ALNUM, 31)),
    ]


@contextlib.contextmanager
def _chdir(path: os.PathLike[str] | str):
    previous = os.getcwd()
    os.chdir(path)
    try:
        yield
    finally:
        os.chdir(previous)


def _run_cli(*args: str) -> tuple[int, str, str]:
    out = io.StringIO()
    err = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(list(args))
    return code, out.getvalue(), err.getvalue()


class RuleAndTextTests(unittest.TestCase):
    def test_every_rule_has_a_positive_sample(self):
        sample_ids = [rule_id for rule_id, _ in _samples()]
        self.assertEqual(sorted(sample_ids), sorted(rule.id for rule in RULES))
        self.assertEqual(len(sample_ids), len(set(sample_ids)))

    def test_each_rule_detects_its_sample(self):
        for rule_id, text in _samples():
            with self.subTest(rule=rule_id):
                findings = scan_text(text, "sample.txt")
                self.assertEqual([finding.rule_id for finding in findings], [rule_id])
                self.assertEqual(findings[0].line, 1)
                self.assertEqual(findings[0].path, "sample.txt")
                self.assertEqual(findings[0].severity, dict((r.id, r.severity) for r in RULES)[rule_id])

    def test_placeholder_values_are_ignored(self):
        self.assertEqual(scan_text("api_key = your_api_key_here", "x.env"), [])
        self.assertEqual(scan_text("API_KEY = " + "changeme" + _rand(12, seed=40), "x.env"), [])
        self.assertEqual(scan_text("API_KEY=" + "a" * 24, "x.env"), [])

    def test_low_entropy_values_are_ignored(self):
        self.assertEqual(scan_text("API_KEY=" + "ab" * 12, "x.env"), [])

    def test_placeholder_helper(self):
        self.assertTrue(is_placeholder("changeme"))
        self.assertTrue(is_placeholder("your_api_key_here"))
        self.assertTrue(is_placeholder("a" * 12))
        self.assertTrue(is_placeholder("example"))
        self.assertFalse(is_placeholder(_rand(24, seed=41)))

    def test_shannon_entropy(self):
        self.assertEqual(shannon_entropy(""), 0.0)
        self.assertEqual(shannon_entropy("a" * 8), 0.0)
        self.assertAlmostEqual(shannon_entropy("ab"), 1.0)
        self.assertAlmostEqual(shannon_entropy("abcd"), 2.0)

    def test_inline_ignore_all(self):
        line = "token = " + _gh() + "  # warden:ignore"
        self.assertEqual(scan_text(line, "x.py"), [])

    def test_inline_ignore_specific_rule(self):
        line = "token = " + _gh() + "  # warden:ignore[generic-secret]"
        self.assertEqual([f.rule_id for f in scan_text(line, "x.py")], ["github-token"])
        line2 = "API_KEY" + "=" + _rand(24, seed=42) + "  # warden:ignore[generic-secret]"
        self.assertEqual(scan_text(line2, "x.py"), [])

    def test_secret_is_never_returned_in_clear(self):
        gh = _gh()
        findings = scan_text("token = " + gh, "x.py")
        self.assertEqual([f.rule_id for f in findings], ["github-token"])
        finding = findings[0]
        self.assertNotIn(gh, finding.match)
        self.assertNotIn(gh, finding.snippet)
        self.assertEqual(finding.match, mask_secret(gh))
        self.assertTrue(finding.match.startswith("ghp_"))
        self.assertIn("(40 chars)", finding.match)
        self.assertNotIn(gh, format_text(findings, 1))
        self.assertNotIn(gh, format_json(findings, 1))
        self.assertNotIn(gh, format_sarif(findings))
        self.assertNotIn(gh, format_github(findings))
        self.assertNotIn(gh, json.dumps(finding.to_dict()))

    def test_snippet_masks_every_secret_on_a_line(self):
        gh = _gh()
        second = _rand(24, seed=43)
        line = "token = " + gh + " ; API_KEY" + "=" + second
        findings = scan_text(line, "x.py")
        self.assertEqual(sorted(f.rule_id for f in findings), ["generic-secret", "github-token"])
        for finding in findings:
            self.assertNotIn(gh, finding.snippet)
            self.assertNotIn(second, finding.snippet)
            self.assertIn("...", finding.snippet)

    def test_line_and_column_numbers(self):
        gh = _gh()
        text = "first line\nsecond\n  token = " + gh + "\n"
        [finding] = scan_text(text, "dir/file.txt")
        self.assertEqual(finding.line, 3)
        self.assertEqual(finding.column, len("  token = ") + 1)
        self.assertEqual(finding.length, 40)
        self.assertEqual(finding.severity, "critical")

    def test_fingerprint_is_stable_across_line_moves(self):
        first = scan_text("token = " + _gh(), "src/app.py")[0]
        second = scan_text("line 1\nline 2\ntoken = " + _gh(), "src/app.py")[0]
        self.assertEqual(first.fingerprint, second.fingerprint)
        self.assertEqual(len(first.fingerprint), 20)
        self.assertEqual(first.fingerprint, fingerprint("github-token", "src/app.py", _gh()))
        self.assertNotEqual(first.fingerprint, fingerprint("github-token", "other.py", _gh()))

    def test_mask_secret(self):
        self.assertEqual(mask_secret("short"), "*****")
        self.assertEqual(mask_secret("Zx9Qm2Lp7Rt4Vw8Y"), "Zx9Q...8Y (16 chars)")


class FormatterTests(unittest.TestCase):
    def test_json_shape(self):
        findings = scan_text("API_KEY" + "=" + _rand(24, seed=50), "a.env")
        payload = json.loads(format_json(findings, 3, suppressed=2))
        self.assertEqual(payload["tool"], "warden")
        self.assertEqual(payload["summary"], {"filesScanned": 3, "findings": 1, "suppressed": 2})
        self.assertEqual(payload["findings"][0]["ruleId"], "generic-secret")
        self.assertEqual(payload["findings"][0]["path"], "a.env")

    def test_sarif_shape(self):
        findings = scan_text("token = " + _gh(), "src/a.py")
        payload = json.loads(format_sarif(findings))
        self.assertEqual(payload["version"], "2.1.0")
        run = payload["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "warden")
        self.assertEqual(run["tool"]["driver"]["rules"][0]["id"], "github-token")
        result = run["results"][0]
        self.assertEqual(result["ruleId"], "github-token")
        self.assertEqual(result["level"], "error")
        self.assertEqual(result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], "src/a.py")
        region = result["locations"][0]["physicalLocation"]["region"]
        self.assertEqual(region["startLine"], 1)
        self.assertEqual(region["startColumn"], 9)

    def test_github_annotations(self):
        findings = scan_text("API_KEY" + "=" + _rand(24, seed=51), "config/a,b.env")
        output = format_github(findings)
        self.assertEqual(len(output.splitlines()), 1)
        line = output.splitlines()[0]
        self.assertTrue(line.startswith("::warning "))
        self.assertIn("file=config/a%2Cb.env", line)
        self.assertIn("line=1", line)
        self.assertIn("col=9", line)
        self.assertIn("title=", line)
        self.assertIn("::", line)

    def test_text_clean_and_dirty(self):
        clean = format_text([], 4)
        self.assertIn("no secrets found (4 file(s) scanned)", clean)
        findings = scan_text("token = " + _gh(), "a.py")
        dirty = format_text(findings, 2, suppressed=1)
        self.assertIn("a.py:1:9", dirty)
        self.assertIn("CRITICAL", dirty)
        self.assertIn("github-token", dirty)
        self.assertIn("1 finding(s) in 2 file(s) scanned (1 suppressed by baseline)", dirty)


class FileScannerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="warden-files-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)

    def test_scan_paths_counts_scanned_and_skips_binary(self):
        (self.tmp / "a.txt").write_text("clean\n", encoding="utf-8")
        (self.tmp / "b.env").write_text("API_KEY" + "=" + _rand(24, seed=60) + "\n", encoding="utf-8")
        (self.tmp / "c.txt").write_bytes(b"\x00\x01token = " + _gh().encode("ascii"))
        (self.tmp / "d.bin").write_text("token = " + _gh() + "\n", encoding="utf-8")
        (self.tmp / "empty.txt").write_text("", encoding="utf-8")
        result = scan_paths([str(self.tmp)])
        self.assertEqual(result.files_scanned, 3)
        self.assertEqual([f.rule_id for f in result.findings], ["generic-secret"])
        self.assertEqual(Path(result.findings[0].path).name, "b.env")

    def test_wardenignore_and_exclude(self):
        (self.tmp / "keep.txt").write_text("API_KEY" + "=" + _rand(24, seed=61) + "\n", encoding="utf-8")
        fixtures = self.tmp / "fixtures"
        fixtures.mkdir()
        (fixtures / "sample.txt").write_text("token = " + _gh() + "\n", encoding="utf-8")
        (self.tmp / "skip.lock").write_text("token = " + _gh() + "\n", encoding="utf-8")
        (self.tmp / "other.txt").write_text("token = " + _gh() + "\n", encoding="utf-8")
        (self.tmp / ".wardenignore").write_text("# comment\n\nfixtures/\n*.lock\n", encoding="utf-8")
        patterns = load_ignore_patterns(self.tmp)
        self.assertEqual(patterns, ["fixtures/", "*.lock"])
        result = scan_paths([str(self.tmp)], exclude=["other.txt"], ignore_patterns=patterns)
        self.assertEqual([f.rule_id for f in result.findings], ["generic-secret"])
        self.assertEqual(Path(result.findings[0].path).name, "keep.txt")

    def test_negation_in_ignore_patterns(self):
        (self.tmp / "logs").mkdir()
        (self.tmp / "logs" / "keep.env").write_text("token = " + _gh() + "\n", encoding="utf-8")
        (self.tmp / "logs" / "drop.env").write_text("token = " + _gh() + "\n", encoding="utf-8")
        (self.tmp / ".wardenignore").write_text("logs/\n!logs/keep.env\n", encoding="utf-8")
        result = scan_paths([str(self.tmp)], ignore_patterns=load_ignore_patterns(self.tmp))
        names = [Path(f.path).name for f in result.findings]
        self.assertEqual(names, ["keep.env"])

    def test_missing_path_raises(self):
        with self.assertRaises(FileNotFoundError):
            scan_paths([str(self.tmp / "does-not-exist")])

    def test_explicit_file_is_scanned(self):
        target = self.tmp / "leak.txt"
        target.write_text("token = " + _gh() + "\n", encoding="utf-8")
        result = scan_paths([str(target)])
        self.assertEqual(result.files_scanned, 1)
        self.assertEqual(len(result.findings), 1)

    def test_baseline_write_and_load(self):
        secret_file = self.tmp / "leak.env"
        secret_file.write_text("token = " + _gh() + "\n", encoding="utf-8")
        first = scan_paths([str(self.tmp)])
        self.assertEqual(len(first.findings), 1)
        baseline = self.tmp / "accepted.json"
        write_baseline(baseline, first.findings)
        self.assertEqual(load_baseline(baseline), {first.findings[0].fingerprint})
        raw = baseline.read_text(encoding="utf-8")
        self.assertNotIn(_gh(), raw)
        payload = json.loads(raw)
        self.assertEqual(payload["findings"][0]["ruleId"], "github-token")
        known = load_baseline(baseline)
        second = scan_paths([str(self.tmp)])
        self.assertEqual([f for f in second.findings if f.fingerprint not in known], [])

    def test_invalid_baseline_raises(self):
        bogus = self.tmp / "bogus.json"
        bogus.write_text('{"findings": "nope"}', encoding="utf-8")
        with self.assertRaises(ValueError):
            load_baseline(bogus)


class CliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="warden-cli-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)

    def test_clean_scan_exits_zero(self):
        (self.tmp / "ok.txt").write_text("hello world\n", encoding="utf-8")
        code, out, err = _run_cli("scan", str(self.tmp))
        self.assertEqual(code, 0)
        self.assertIn("no secrets found", out)
        self.assertEqual(err, "")

    def test_finding_exits_one_with_json(self):
        (self.tmp / "leak.env").write_text("token = " + _gh() + "\n", encoding="utf-8")
        code, out, err = _run_cli("scan", str(self.tmp), "--format", "json")
        self.assertEqual(code, 1)
        self.assertEqual(err, "")
        payload = json.loads(out)
        self.assertEqual(payload["findings"][0]["ruleId"], "github-token")
        self.assertEqual(payload["summary"]["findings"], 1)
        self.assertEqual(payload["summary"]["suppressed"], 0)
        self.assertNotIn(_gh(), out)

    def test_implicit_scan_command(self):
        (self.tmp / "leak.env").write_text("token = " + _gh() + "\n", encoding="utf-8")
        code, out, _ = _run_cli(str(self.tmp), "--format", "json")
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(out)["findings"][0]["ruleId"], "github-token")

    def test_sarif_and_github_formats(self):
        (self.tmp / "leak.env").write_text("token = " + _gh() + "\n", encoding="utf-8")
        code, out, _ = _run_cli("scan", str(self.tmp), "--format", "sarif")
        self.assertEqual(code, 1)
        sarif = json.loads(out)
        self.assertEqual(sarif["runs"][0]["results"][0]["ruleId"], "github-token")
        code, out, _ = _run_cli("scan", str(self.tmp), "--format", "github")
        self.assertEqual(code, 1)
        line = out.strip().splitlines()[0]
        self.assertTrue(line.startswith("::error "))
        self.assertIn("title=", line)
        self.assertIn(_gh()[:4], line)
        self.assertNotIn(_gh(), line)

    def test_min_severity_filters_medium(self):
        (self.tmp / "gen.env").write_text("API_KEY" + "=" + _rand(24, seed=70) + "\n", encoding="utf-8")
        code, out, _ = _run_cli("scan", str(self.tmp), "--min-severity", "high", "--format", "json")
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["findings"], [])
        code, out, _ = _run_cli("scan", str(self.tmp), "--min-severity", "medium", "--format", "json")
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(out)["findings"][0]["severity"], "medium")

    def test_exclude_option(self):
        (self.tmp / "leak.env").write_text("token = " + _gh() + "\n", encoding="utf-8")
        code, out, _ = _run_cli("scan", str(self.tmp), "--exclude", "*.env", "--format", "json")
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["findings"], [])

    def test_missing_path_is_exit_two(self):
        code, out, err = _run_cli("scan", str(self.tmp / "nope"))
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("warden:", err)

    def test_baseline_write_then_suppress(self):
        (self.tmp / "leak.env").write_text("token = " + _gh() + "\n", encoding="utf-8")
        baseline = self.tmp / "accepted.json"
        code, out, _ = _run_cli("scan", str(self.tmp), "--write-baseline", str(baseline))
        self.assertEqual(code, 0)
        self.assertIn("saved 1 finding(s)", out)
        code, out, _ = _run_cli("scan", str(self.tmp), "--baseline", str(baseline), "--format", "json")
        self.assertEqual(code, 0)
        payload = json.loads(out)
        self.assertEqual(payload["findings"], [])
        self.assertEqual(payload["summary"]["suppressed"], 1)
        code, out, _ = _run_cli("scan", str(self.tmp), "--baseline", str(baseline), "--format", "text")
        self.assertEqual(code, 0)
        self.assertIn("1 suppressed by baseline", out)

    def test_auto_baseline_from_working_directory(self):
        (self.tmp / "leak.env").write_text("token = " + _gh() + "\n", encoding="utf-8")
        with _chdir(self.tmp):
            code, out, _ = _run_cli("scan", ".", "--write-baseline", ".warden-baseline.json")
            self.assertEqual(code, 0)
            code, out, _ = _run_cli("scan", ".", "--format", "json")
        self.assertEqual(code, 0)
        payload = json.loads(out)
        self.assertEqual(payload["findings"], [])
        self.assertEqual(payload["summary"]["suppressed"], 1)

    def test_rules_listing(self):
        code, out, _ = _run_cli("rules")
        self.assertEqual(code, 0)
        self.assertIn("github-token", out)
        self.assertIn(f"{len(RULES)} rules", out)

    def test_bare_hook_command_is_usage_error(self):
        code, out, err = _run_cli("hook")
        self.assertEqual(code, 2)
        self.assertIn("usage: warden hook", err)


@unittest.skipUnless(shutil.which("git"), "git is required for integration tests")
class GitIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="warden-git-")).resolve()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self._git("init", "-q")

    def _git(self, *args: str) -> None:
        env = dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_CONFIG_NOSYSTEM="1")
        subprocess.run(["git", *args], cwd=self.tmp, check=True, capture_output=True, env=env)

    def _commit(self, label: str) -> None:
        self._git("add", "--all")
        self._git(
            "-c", "user.name=Warden Test", "-c", "user.email=warden@example.invalid",
            "-c", "commit.gpgsign=false", "-c", "core.hooksPath=.git/no-test-hooks",
            "commit", "-qm", label,
        )

    def test_commit_range_reports_new_values_at_head_locations(self):
        old = "token = " + _gh() + "\n"
        new = "token = ghp" + "_" + _rand(36, seed=12) + "\n"
        target = self.tmp / "app settings.env"
        target.write_text(old, encoding="utf-8")
        (self.tmp / "removed.env").write_text(old, encoding="utf-8")
        self._commit("base")

        (self.tmp / "removed.env").unlink()
        target.write_text("# configuration\n" + old + new, encoding="utf-8")
        self._commit("head")
        target.write_text("clean in checkout\n", encoding="utf-8")
        self._git("add", "--all")
        (self.tmp / "nested").mkdir()

        result = scan_commit_range("HEAD~1", "HEAD", str(self.tmp / "nested"))
        self.assertEqual(result.files_scanned, 1)
        self.assertEqual([(item.path, item.line) for item in result.findings], [(target.name, 3)])
        self.assertNotIn(new.strip(), result.findings[0].snippet)

    def test_commit_range_preserves_existing_findings_on_rename_and_checks_new_files(self):
        old = "token = " + _gh() + "\n"
        (self.tmp / "before.env").write_text(old, encoding="utf-8")
        self._commit("base")
        self._git("mv", "before.env", "after.env")
        (self.tmp / "new file.env").write_text("# copied setting\n" + old, encoding="utf-8")
        (self.tmp / "binary").write_bytes(b"\0" + old.encode("utf-8"))
        self._commit("head")

        result = scan_commit_range("HEAD~1", "HEAD", str(self.tmp))
        self.assertEqual(result.files_scanned, 2)
        self.assertEqual([item.path for item in result.findings], ["new file.env"])
        self.assertEqual(
            scan_commit_range("HEAD~1", "HEAD", str(self.tmp), exclude=["new*"]).findings, [],
        )
        result = scan_commit_range("HEAD~1", "HEAD", str(self.tmp), max_bytes=1)
        self.assertEqual(result.files_scanned, 0)

    def test_commit_range_cli_requires_valid_refs_and_ignores_implicit_baseline(self):
        (self.tmp / "clean.txt").write_text("clean\n", encoding="utf-8")
        self._commit("base")
        secret = "token = " + _gh() + "\n"
        (self.tmp / "new.env").write_text(secret, encoding="utf-8")
        write_baseline(self.tmp / ".warden-baseline.json", scan_text(secret, "new.env"))
        self._commit("head")

        with _chdir(self.tmp):
            code, out, _ = _run_cli("scan", "--git-range", "HEAD~1", "HEAD", "--format", "json")
            self.assertEqual(code, 1)
            self.assertEqual(json.loads(out)["findings"][0]["path"], "new.env")
            code, _, err = _run_cli("scan", "--git-range", "missing-ref", "HEAD")
            self.assertEqual(code, 2)
            self.assertIn("git rev-parse failed", err)

    def test_scan_staged_only_reads_the_index(self):
        (self.tmp / "staged.env").write_text("token = " + _gh() + "\n", encoding="utf-8")
        (self.tmp / "unstaged.env").write_text("token = " + _gh() + "\n", encoding="utf-8")
        self._git("add", "staged.env")
        result = scan_staged(str(self.tmp))
        self.assertEqual(result.files_scanned, 1)
        self.assertEqual([f.rule_id for f in result.findings], ["github-token"])
        self.assertEqual(result.findings[0].path, "staged.env")

    def test_scan_staged_uses_index_content_not_worktree(self):
        target = self.tmp / "leak.env"
        target.write_text("token = " + _gh() + "\n", encoding="utf-8")
        self._git("add", "leak.env")
        target.write_text("clean now\n", encoding="utf-8")
        result = scan_staged(str(self.tmp))
        self.assertEqual(len(result.findings), 1)

    def test_cli_staged_scan(self):
        (self.tmp / "leak.env").write_text("token = " + _gh() + "\n", encoding="utf-8")
        self._git("add", "leak.env")
        with _chdir(self.tmp):
            code, out, _ = _run_cli("scan", "--staged", "--format", "json")
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(out)["findings"][0]["path"], "leak.env")

    def test_scan_staged_outside_git_repo(self):
        with self.assertRaises(RuntimeError):
            scan_staged(str(self.tmp / "nested-missing"))

    def test_hook_install_refuses_foreign_and_force_backs_up(self):
        hooks = self.tmp / ".git" / "hooks"
        hooks.mkdir(parents=True, exist_ok=True)
        target = hooks / "pre-commit"
        target.write_text("#!/bin/sh\necho custom\n", encoding="utf-8", newline="\n")
        with self.assertRaises(HookError):
            install_hook(self.tmp)
        message = install_hook(self.tmp, force=True)
        self.assertIn("backed up", message)
        content = target.read_text(encoding="utf-8")
        self.assertIn(HOOK_MARKER, content)
        self.assertIn("scan --staged", content)
        self.assertNotIn("\r\n", content)
        backup = hooks / "pre-commit.pre-warden.bak"
        self.assertTrue(backup.exists())
        self.assertIn("echo custom", backup.read_text(encoding="utf-8"))
        again = install_hook(self.tmp)
        self.assertIn("already installed", again)
        removed = uninstall_hook(self.tmp)
        self.assertIn("restored", removed)
        self.assertIn("echo custom", target.read_text(encoding="utf-8"))
        self.assertFalse(backup.exists())
        with self.assertRaises(HookError):
            uninstall_hook(self.tmp)

    def test_hook_cli_install_and_uninstall(self):
        with _chdir(self.tmp):
            code, out, err = _run_cli("hook", "install")
            self.assertEqual(code, 0, err)
            self.assertIn("installed pre-commit hook", out)
            hook = self.tmp / ".git" / "hooks" / "pre-commit"
            self.assertTrue(hook.exists())
            self.assertIn(HOOK_MARKER, hook.read_text(encoding="utf-8"))
            code, out, _ = _run_cli("hook", "uninstall")
            self.assertEqual(code, 0)
            self.assertFalse(hook.exists())
            code, out, _ = _run_cli("hook", "uninstall")
            self.assertEqual(code, 0)
            self.assertIn("no pre-commit hook installed", out)

    def test_hook_cli_outside_repo_is_exit_two(self):
        plain = Path(tempfile.mkdtemp(prefix="warden-plain-")).resolve()
        self.addCleanup(shutil.rmtree, plain, ignore_errors=True)
        with _chdir(plain):
            code, out, err = _run_cli("hook", "install")
        self.assertEqual(code, 2)
        self.assertIn("warden:", err)


if __name__ == "__main__":
    unittest.main()
