"""Git pre-commit hook management for warden."""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
from pathlib import Path

HOOK_MARKER = "Installed by warden"
HOOK_NAME = "pre-commit"
BACKUP_NAME = "pre-commit.pre-warden.bak"

HOOK_SCRIPT = """#!/bin/sh
# Installed by warden - blocks commits that contain secrets.
# Emergency bypass: git commit --no-verify
if command -v warden >/dev/null 2>&1; then
  exec warden scan --staged
elif command -v python3 >/dev/null 2>&1; then
  exec python3 -m warden scan --staged
else
  exec python -m warden scan --staged
fi
"""


class HookError(RuntimeError):
    """Raised when the git hook cannot be installed or removed."""


def _git(args: list[str], cwd: str) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            ["git", *args],
            cwd=cwd,
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError as exc:
        raise HookError(f"could not run git: {exc}") from exc


def hooks_dir(cwd: str | os.PathLike[str] = ".") -> Path:
    """Return the absolute path of the current repository's hooks directory."""
    top = _git(["rev-parse", "--show-toplevel"], str(cwd))
    if top.returncode != 0:
        raise HookError("not a git repository (or git is not installed)")
    repo_root = top.stdout.strip()
    result = _git(["rev-parse", "--git-path", "hooks"], repo_root)
    if result.returncode != 0:
        raise HookError(result.stderr.strip() or "could not locate the git hooks directory")
    raw = result.stdout.strip()
    directory = Path(raw)
    if not directory.is_absolute():
        directory = Path(repo_root) / directory
    return directory.resolve()


def _write_hook(target: Path) -> None:
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        with open(target, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(HOOK_SCRIPT)
        mode = target.stat().st_mode
        os.chmod(target, mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    except OSError as exc:
        raise HookError(f"could not write hook at {target}: {exc}") from exc


def install_hook(cwd: str | os.PathLike[str] = ".", force: bool = False) -> str:
    """Install (or refresh) the warden pre-commit hook. Returns a status message."""
    directory = hooks_dir(cwd)
    target = directory / HOOK_NAME
    backup: Path | None = None
    if target.exists():
        try:
            existing = target.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            raise HookError(f"could not read existing hook at {target}: {exc}") from exc
        if HOOK_MARKER in existing:
            _write_hook(target)
            return f"pre-commit hook already installed (refreshed) at {target}"
        if not force:
            raise HookError(
                f"a pre-commit hook already exists at {target}; "
                "re-run with --force to back it up and replace it"
            )
        candidate = directory / BACKUP_NAME
        counter = 1
        while candidate.exists():
            candidate = directory / f"{BACKUP_NAME}.{counter}"
            counter += 1
        try:
            shutil.copy2(target, candidate)
        except OSError as exc:
            raise HookError(f"could not back up existing hook: {exc}") from exc
        backup = candidate
    _write_hook(target)
    message = f"installed pre-commit hook at {target}"
    if backup is not None:
        message += f" (previous hook backed up to {backup})"
    return message


def uninstall_hook(cwd: str | os.PathLike[str] = ".") -> str:
    """Remove the warden pre-commit hook and restore any backup."""
    directory = hooks_dir(cwd)
    target = directory / HOOK_NAME
    if not target.exists():
        return "no pre-commit hook installed"
    try:
        existing = target.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        raise HookError(f"could not read hook at {target}: {exc}") from exc
    if HOOK_MARKER not in existing:
        raise HookError(
            f"the existing pre-commit hook at {target} was not installed by warden; leaving it untouched"
        )
    try:
        target.unlink()
    except OSError as exc:
        raise HookError(f"could not remove hook at {target}: {exc}") from exc
    backup = directory / BACKUP_NAME
    message = "removed warden pre-commit hook"
    if backup.exists():
        try:
            backup.replace(target)
        except OSError as exc:
            raise HookError(f"hook removed but backup could not be restored: {exc}") from exc
        message += f" and restored the previous hook from {backup}"
    return message
