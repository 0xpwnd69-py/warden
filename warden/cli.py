"""Command line interface for warden."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path
from typing import Sequence

from . import __version__
from .formatters import format_github, format_json, format_sarif, format_text
from .hook import HookError, install_hook, uninstall_hook
from .rules import RULES
from .scanner import (
    BASELINE_FILE,
    MAX_FILE_BYTES,
    SEVERITIES,
    SEVERITY_RANK,
    load_baseline,
    load_ignore_patterns,
    scan_commit_range,
    scan_paths,
    scan_staged,
    write_baseline,
)

_COMMANDS = {"scan", "hook", "rules"}
_TOP_OPTIONS = {"-h", "--help", "--version"}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="warden",
        description="Catch leaked API keys, tokens and private keys before they reach your repo.",
    )
    parser.add_argument("--version", action="version", version=f"warden {__version__}")
    sub = parser.add_subparsers(dest="command", metavar="COMMAND")

    scan = sub.add_parser("scan", help="scan files, staged changes, or commits for secrets")
    scan.add_argument(
        "paths",
        nargs="*",
        help="files or directories to scan (default: .)",
    )
    source = scan.add_mutually_exclusive_group()
    source.add_argument("--staged", action="store_true", help="only scan content staged for commit")
    source.add_argument(
        "--git-range",
        nargs=2,
        metavar=("BASE", "HEAD"),
        help="report new findings between two committed trees",
    )
    scan.add_argument(
        "--format",
        choices=("text", "json", "sarif", "github"),
        default="text",
        help="output format (default: text)",
    )
    scan.add_argument(
        "--min-severity",
        choices=SEVERITIES,
        default="medium",
        help="minimum severity to report (default: medium)",
    )
    scan.add_argument(
        "--baseline",
        metavar="PATH",
        help=f"baseline file of accepted findings (auto-loads {BASELINE_FILE} if present)",
    )
    scan.add_argument(
        "--write-baseline",
        metavar="PATH",
        help="save current findings to PATH as the baseline and exit 0",
    )
    scan.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="GLOB",
        help="skip files or directories matching this glob (repeatable)",
    )
    scan.add_argument("--no-color", action="store_true", help="disable ANSI colors in text output")
    scan.add_argument(
        "--max-bytes",
        type=int,
        default=MAX_FILE_BYTES,
        metavar="N",
        help=f"skip files larger than N bytes (default: {MAX_FILE_BYTES})",
    )

    hook = sub.add_parser("hook", help="manage the git pre-commit hook")
    hook_sub = hook.add_subparsers(dest="hook_command", metavar="ACTION")
    hook_install = hook_sub.add_parser("install", help="install the pre-commit hook")
    hook_install.add_argument(
        "--force",
        action="store_true",
        help="back up and replace an existing pre-commit hook",
    )
    hook_sub.add_parser("uninstall", help="remove the pre-commit hook")

    sub.add_parser("rules", help="list all detection rules")
    return parser


def _normalize_argv(argv: Sequence[str]) -> list[str]:
    args = list(argv)
    if not args:
        return ["scan"]
    first = args[0]
    if first in _COMMANDS or first in _TOP_OPTIONS:
        return args
    return ["scan"] + args


def _use_color(no_color: bool) -> bool:
    if no_color or os.environ.get("NO_COLOR") or os.environ.get("TERM") == "dumb":
        return False
    try:
        return bool(sys.stdout.isatty())
    except Exception:
        return False


def _cmd_scan(args: argparse.Namespace) -> int:
    rank = SEVERITY_RANK[args.min_severity]
    try:
        if args.git_range:
            base, head = args.git_range
            result = scan_commit_range(base, head, exclude=args.exclude, max_bytes=args.max_bytes)
        elif args.staged:
            result = scan_staged(".")
        else:
            result = scan_paths(
                args.paths or ["."],
                exclude=args.exclude,
                ignore_patterns=load_ignore_patterns("."),
                max_bytes=args.max_bytes,
            )
    except (FileNotFoundError, RuntimeError) as exc:
        print(f"warden: {exc}", file=sys.stderr)
        return 2

    reported = [item for item in result.findings if SEVERITY_RANK[item.severity] >= rank]

    if args.write_baseline:
        try:
            write_baseline(args.write_baseline, reported)
        except OSError as exc:
            print(f"warden: could not write baseline {args.write_baseline}: {exc}", file=sys.stderr)
            return 2
        print(f"warden: saved {len(reported)} finding(s) to {args.write_baseline}")
        return 0

    baseline_path = args.baseline
    if baseline_path is None and not args.git_range and Path(BASELINE_FILE).is_file():
        baseline_path = BASELINE_FILE
    suppressed = 0
    shown = reported
    if baseline_path:
        try:
            known = load_baseline(baseline_path)
        except (OSError, ValueError) as exc:
            print(f"warden: could not read baseline {baseline_path}: {exc}", file=sys.stderr)
            return 2
        shown = [item for item in reported if item.fingerprint not in known]
        suppressed = len(reported) - len(shown)

    if args.format == "json":
        print(format_json(shown, result.files_scanned, suppressed))
    elif args.format == "sarif":
        print(format_sarif(shown))
    elif args.format == "github":
        output = format_github(shown)
        if output:
            print(output)
    else:
        print(
            format_text(
                shown,
                result.files_scanned,
                suppressed,
                use_color=_use_color(args.no_color),
            )
        )
    return 1 if shown else 0


def _cmd_rules() -> int:
    width = max(len(rule.id) for rule in RULES) + 2
    print(f"{'RULE':<{width}}{'SEVERITY':<10}NAME")
    for rule in RULES:
        print(f"{rule.id:<{width}}{rule.severity:<10}{rule.name}")
    print()
    print(f"{len(RULES)} rules. Inline ignore: add a 'warden:ignore' comment to a line,")
    print("or 'warden:ignore[rule-id]' to skip a specific rule on that line.")
    return 0


def _cmd_hook(args: argparse.Namespace) -> int:
    if args.hook_command == "install":
        try:
            message = install_hook(".", force=args.force)
        except HookError as exc:
            print(f"warden: {exc}", file=sys.stderr)
            return 2
        print(f"warden: {message}")
        return 0
    if args.hook_command == "uninstall":
        try:
            message = uninstall_hook(".")
        except HookError as exc:
            print(f"warden: {exc}", file=sys.stderr)
            return 2
        print(f"warden: {message}")
        return 0
    print("warden: usage: warden hook {install,uninstall}", file=sys.stderr)
    return 2


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point. Returns a process exit code: 0 clean, 1 findings, 2 error."""
    raw = sys.argv[1:] if argv is None else list(argv)
    parser = build_parser()
    args = parser.parse_args(_normalize_argv(raw))
    try:
        if args.command == "scan":
            if args.git_range and args.paths:
                parser.error("--git-range cannot be combined with file paths")
            return _cmd_scan(args)
        if args.command == "rules":
            return _cmd_rules()
        if args.command == "hook":
            return _cmd_hook(args)
        parser.print_help()
        return 0
    except KeyboardInterrupt:
        print("\nwarden: interrupted", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
