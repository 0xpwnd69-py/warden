"""Core scanning engine for warden."""

from __future__ import annotations

import fnmatch
import hashlib
import json
import os
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator, Sequence

from .rules import RULES, is_placeholder, shannon_entropy

SEVERITIES = ("medium", "high", "critical")
SEVERITY_RANK = {"medium": 1, "high": 2, "critical": 3}

DEFAULT_SKIP_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        "bower_components",
        "__pycache__",
        ".venv",
        "venv",
        "env",
        ".tox",
        ".nox",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        "dist",
        "build",
        "coverage",
        "htmlcov",
        ".next",
        ".nuxt",
        "target",
        "vendor",
        ".idea",
        ".vscode",
        ".gradle",
    }
)

BINARY_EXTENSIONS = frozenset(
    {
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".webp",
        ".bmp",
        ".ico",
        ".icns",
        ".tif",
        ".tiff",
        ".pdf",
        ".zip",
        ".gz",
        ".tgz",
        ".bz2",
        ".xz",
        ".7z",
        ".rar",
        ".jar",
        ".war",
        ".ear",
        ".class",
        ".pyc",
        ".pyo",
        ".pyd",
        ".so",
        ".dll",
        ".dylib",
        ".exe",
        ".bin",
        ".o",
        ".a",
        ".lib",
        ".mp3",
        ".mp4",
        ".mov",
        ".avi",
        ".mkv",
        ".wav",
        ".ogg",
        ".flac",
        ".webm",
        ".woff",
        ".woff2",
        ".ttf",
        ".otf",
        ".eot",
        ".sqlite",
        ".sqlite3",
        ".db",
        ".psd",
        ".ai",
        ".sketch",
        ".blend",
        ".iso",
        ".dmg",
    }
)

MAX_FILE_BYTES = 2 * 1024 * 1024

IGNORE_FILE = ".wardenignore"
BASELINE_FILE = ".warden-baseline.json"

_IGNORE_DIRECTIVE_RE = re.compile(r"warden:ignore(?:\[([^\]]*)\])?")


@dataclass(frozen=True)
class Finding:
    """A single detected secret. The raw secret value is never stored."""

    rule_id: str
    name: str
    severity: str
    description: str
    path: str
    line: int
    column: int
    match: str
    length: int
    entropy: float | None
    snippet: str
    fingerprint: str

    def to_dict(self) -> dict[str, object]:
        return {
            "ruleId": self.rule_id,
            "name": self.name,
            "severity": self.severity,
            "description": self.description,
            "path": self.path,
            "line": self.line,
            "column": self.column,
            "match": self.match,
            "length": self.length,
            "entropy": self.entropy,
            "snippet": self.snippet,
            "fingerprint": self.fingerprint,
        }


@dataclass
class ScanResult:
    """Outcome of a scan: how many files were inspected and what was found."""

    files_scanned: int
    findings: list[Finding]


@dataclass(frozen=True)
class _RawMatch:
    rule_id: str
    name: str
    severity: str
    description: str
    start: int
    end: int
    secret: str
    entropy: float


def mask_secret(value: str) -> str:
    """Return a short, non-reversible preview of *value*."""
    length = len(value)
    if length <= 8:
        return "*" * length
    return f"{value[:4]}...{value[-2:]} ({length} chars)"


def fingerprint(rule_id: str, path: str, secret: str) -> str:
    """Stable identifier for a finding that does not reveal the secret."""
    digest = hashlib.sha256()
    digest.update(rule_id.encode("utf-8", "replace"))
    digest.update(b"\0")
    digest.update(path.encode("utf-8", "replace"))
    digest.update(b"\0")
    digest.update(secret.encode("utf-8", "replace"))
    return digest.hexdigest()[:20]


def _ignore_directive(line: str) -> set[str] | None:
    """Parse ``warden:ignore`` markers. Returns None when there is no marker."""
    match = _IGNORE_DIRECTIVE_RE.search(line)
    if not match:
        return None
    if match.group(1) is None:
        return {"*"}
    return {part.strip() for part in match.group(1).split(",") if part.strip()}


def _masked_line(line: str, spans: Sequence[tuple[int, int]]) -> tuple[str, dict[tuple[int, int], int]]:
    """Mask every span in *line*, returning the new text and mask offsets."""
    pieces: list[str] = []
    offsets: dict[tuple[int, int], int] = {}
    position = 0
    length = 0
    for start, end in sorted(spans):
        if start < position:
            continue
        before = line[position:start]
        pieces.append(before)
        length += len(before)
        masked = mask_secret(line[start:end])
        offsets[(start, end)] = length
        pieces.append(masked)
        length += len(masked)
        position = end
    pieces.append(line[position:])
    return "".join(pieces), offsets


def _snippet_for(line: str, spans: Sequence[tuple[int, int]], target: tuple[int, int]) -> str:
    masked_line, offsets = _masked_line(line, spans)
    stripped = masked_line.strip()
    limit = 160
    if len(stripped) <= limit:
        return stripped
    leading = len(masked_line) - len(masked_line.lstrip())
    offset = max(0, offsets.get(target, 0) - leading)
    window_start = max(0, min(offset - 40, len(stripped) - limit))
    window_end = window_start + limit
    prefix = "..." if window_start > 0 else ""
    suffix = "..." if window_end < len(stripped) else ""
    return prefix + stripped[window_start:window_end].strip() + suffix


def scan_text(text: str, path: str = "<text>") -> list[Finding]:
    """Scan *text* line by line and return all findings."""
    findings: list[Finding] = []
    display_path = path.replace("\\", "/")
    for line_no, raw_line in enumerate(text.splitlines(), 1):
        line = raw_line.rstrip("\r")
        directive = _ignore_directive(line)
        if directive is not None and "*" in directive:
            continue
        accepted: list[_RawMatch] = []
        for rule in RULES:
            if directive is not None and rule.id in directive:
                continue
            for match in rule.pattern.finditer(line):
                if rule.secret_group:
                    secret = match.group(rule.secret_group)
                    if secret is None or secret == "":
                        continue
                    start, end = match.span(rule.secret_group)
                else:
                    secret = match.group(0)
                    if not secret:
                        continue
                    start, end = match.span(0)
                if any(start < other.end and end > other.start for other in accepted):
                    continue
                if rule.check_placeholder and is_placeholder(secret):
                    continue
                entropy = shannon_entropy(secret)
                if rule.min_entropy and entropy < rule.min_entropy:
                    continue
                accepted.append(
                    _RawMatch(
                        rule_id=rule.id,
                        name=rule.name,
                        severity=rule.severity,
                        description=rule.description,
                        start=start,
                        end=end,
                        secret=secret,
                        entropy=entropy,
                    )
                )
        if not accepted:
            continue
        spans = [(item.start, item.end) for item in accepted]
        for item in accepted:
            findings.append(
                Finding(
                    rule_id=item.rule_id,
                    name=item.name,
                    severity=item.severity,
                    description=item.description,
                    path=display_path,
                    line=line_no,
                    column=item.start + 1,
                    match=mask_secret(item.secret),
                    length=len(item.secret),
                    entropy=round(item.entropy, 2),
                    snippet=_snippet_for(line, spans, (item.start, item.end)),
                    fingerprint=fingerprint(item.rule_id, display_path, item.secret),
                )
            )
    findings.sort(key=lambda f: (f.path, f.line, f.column, f.rule_id))
    return findings


def is_binary_bytes(data: bytes) -> bool:
    """Heuristic: NUL bytes in the first 8 KiB mean binary content."""
    return b"\x00" in data[:8192]


def scan_file(
    path: str | os.PathLike[str],
    display_path: str | None = None,
    max_bytes: int = MAX_FILE_BYTES,
) -> list[Finding] | None:
    """Scan one file. Returns None when the file was skipped."""
    file_path = Path(path)
    if file_path.suffix.lower() in BINARY_EXTENSIONS:
        return None
    try:
        if file_path.stat().st_size > max_bytes:
            return None
        data = file_path.read_bytes()
    except OSError:
        return None
    if is_binary_bytes(data):
        return None
    text = data.decode("utf-8", errors="replace")
    return scan_text(text, display_path or file_path.as_posix())


def load_ignore_patterns(root: str | os.PathLike[str] = ".") -> list[str]:
    """Read patterns from ``.wardenignore`` in *root*."""
    ignore_path = Path(root) / IGNORE_FILE
    if not ignore_path.is_file():
        return []
    patterns: list[str] = []
    try:
        content = ignore_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    for raw in content.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        patterns.append(line)
    return patterns


def _match_pattern(rel_path: str, pattern: str) -> bool:
    """Match *rel_path* against an ignore pattern (gitignore-style, simplified).

    Patterns without a slash match any path component. Patterns with a slash
    match a consecutive run of components; a leading slash anchors the match
    to the start of the path. Anything under a matched directory also matches.
    """
    rel = rel_path.replace("\\", "/").strip("/")
    pat = pattern.replace("\\", "/").strip()
    if not pat:
        return False
    anchored = pat.startswith("/")
    pat_parts = [part for part in pat.strip("/").split("/") if part]
    rel_parts = [part for part in rel.split("/") if part]
    if not pat_parts or not rel_parts:
        return False
    if len(pat_parts) == 1:
        return any(fnmatch.fnmatch(part, pat_parts[0]) for part in rel_parts)
    starts = [0] if anchored else range(0, len(rel_parts) - len(pat_parts) + 1)
    for start in starts:
        window = rel_parts[start : start + len(pat_parts)]
        if len(window) == len(pat_parts) and all(
            fnmatch.fnmatch(part, pat) for part, pat in zip(window, pat_parts)
        ):
            return True
    return False


def _is_ignored(rel_path: str, patterns: Sequence[str]) -> bool:
    ignored = False
    for raw in patterns:
        negated = raw.startswith("!")
        pattern = raw[1:] if negated else raw
        if _match_pattern(rel_path, pattern):
            ignored = not negated
    return ignored


def _display_path(path: Path) -> str:
    try:
        rel = os.path.relpath(path, os.getcwd())
    except ValueError:
        rel = str(path)
    return Path(rel).as_posix()


def collect_files(
    paths: Sequence[str],
    exclude: Sequence[str] = (),
    ignore_patterns: Sequence[str] = (),
) -> Iterator[tuple[Path, str]]:
    """Yield ``(path, display_path)`` for every file that should be scanned."""
    has_negations = any(pat.startswith("!") for pat in ignore_patterns)
    for item in paths:
        root = Path(item)
        if root.is_file():
            yield root, _display_path(root)
            continue
        if not root.is_dir():
            raise FileNotFoundError(str(item))
        for dirpath, dirnames, filenames in os.walk(root):
            kept: list[str] = []
            for name in sorted(dirnames):
                if name in DEFAULT_SKIP_DIRS:
                    continue
                rel_dir = _display_path(Path(dirpath) / name)
                if not has_negations and _is_ignored(rel_dir, ignore_patterns):
                    continue
                if any(fnmatch.fnmatch(name, pat) or fnmatch.fnmatch(rel_dir, pat) for pat in exclude):
                    continue
                kept.append(name)
            dirnames[:] = kept
            for filename in sorted(filenames):
                file_path = Path(dirpath) / filename
                rel = _display_path(file_path)
                if _is_ignored(rel, ignore_patterns):
                    continue
                if any(
                    fnmatch.fnmatch(rel, pat) or fnmatch.fnmatch(filename, pat)
                    for pat in exclude
                ):
                    continue
                yield file_path, rel


def scan_paths(
    paths: Sequence[str],
    exclude: Sequence[str] = (),
    ignore_patterns: Sequence[str] = (),
    max_bytes: int = MAX_FILE_BYTES,
) -> ScanResult:
    """Scan files and directories for secrets."""
    findings: list[Finding] = []
    files_scanned = 0
    for file_path, rel in collect_files(paths, exclude=exclude, ignore_patterns=ignore_patterns):
        result = scan_file(file_path, display_path=rel, max_bytes=max_bytes)
        if result is None:
            continue
        files_scanned += 1
        findings.extend(result)
    findings.sort(key=lambda f: (f.path, f.line, f.column, f.rule_id))
    return ScanResult(files_scanned=files_scanned, findings=findings)


def _run_git(args: Sequence[str], cwd: str) -> subprocess.CompletedProcess[bytes]:
    try:
        return subprocess.run(
            ["git", *args],
            cwd=cwd,
            capture_output=True,
            check=False,
        )
    except OSError as exc:
        raise RuntimeError(f"could not run git: {exc}") from exc


def scan_staged(root: str = ".") -> ScanResult:
    """Scan content staged in the git index (what the next commit would contain)."""
    top = _run_git(["rev-parse", "--show-toplevel"], root)
    if top.returncode != 0:
        raise RuntimeError(f"not a git repository: {root}")
    repo = top.stdout.decode("utf-8", "replace").strip()
    diff = _run_git(
        ["diff", "--cached", "--name-only", "-z", "--diff-filter=ACMR"],
        repo,
    )
    if diff.returncode != 0:
        raise RuntimeError(diff.stderr.decode("utf-8", "replace").strip() or "git diff --cached failed")
    names = [name for name in diff.stdout.decode("utf-8", "replace").split("\0") if name]
    findings: list[Finding] = []
    files_scanned = 0
    for name in names:
        if Path(name).suffix.lower() in BINARY_EXTENSIONS:
            continue
        blob = _run_git(["show", ":" + name], repo)
        if blob.returncode != 0:
            continue
        data = blob.stdout
        if len(data) > MAX_FILE_BYTES or is_binary_bytes(data):
            continue
        files_scanned += 1
        findings.extend(scan_text(data.decode("utf-8", "replace"), name))
    findings.sort(key=lambda f: (f.path, f.line, f.column, f.rule_id))
    return ScanResult(files_scanned=files_scanned, findings=findings)


def _git_output(root: str, *args: str) -> bytes:
    result = _run_git(args, root)
    if result.returncode != 0:
        detail = result.stderr.decode("utf-8", "replace").strip()
        raise RuntimeError(f"git {args[0]} failed: {detail}" if detail else f"git {args[0]} failed")
    return result.stdout


def _commit_id(root: str, ref: str) -> str:
    result = _git_output(root, "rev-parse", "--verify", "--end-of-options", f"{ref}^{{commit}}")
    return result.decode("ascii").strip()


def _scan_blob(root: str, blob: str, path: str, max_bytes: int) -> list[Finding] | None:
    size = int(_git_output(root, "cat-file", "-s", blob))
    if size > max_bytes:
        return None
    data = _git_output(root, "cat-file", "blob", blob)
    if is_binary_bytes(data):
        return None
    return scan_text(data.decode("utf-8", "replace"), path)


def scan_commit_range(
    base: str,
    head: str,
    root: str = ".",
    *,
    exclude: Sequence[str] = (),
    max_bytes: int = MAX_FILE_BYTES,
) -> ScanResult:
    """Report findings present in changed head blobs and absent from their base versions."""
    base_id = _commit_id(root, base)
    head_id = _commit_id(root, head)
    changes = _git_output(
        root, "diff", "--raw", "-z", "--no-abbrev", "--no-relative", "--no-ext-diff",
        "--find-renames", "--diff-filter=AMRT", base_id, head_id, "--",
    )

    fields = iter(changes.split(b"\0")[:-1])
    findings: list[Finding] = []
    files_scanned = 0
    for record in fields:
        mode_before, mode_after, oid_before, oid_after, status = record.decode("ascii").split()
        raw_path = next(fields)
        if status.startswith("R"):
            raw_path = next(fields)
        path = raw_path.decode("utf-8", "replace")
        parts = path.split("/")
        if (
            not mode_after.startswith("100")
            or Path(path).suffix.lower() in BINARY_EXTENSIONS
            or any(part in DEFAULT_SKIP_DIRS for part in parts[:-1])
            or any(fnmatch.fnmatchcase(path, pattern) or fnmatch.fnmatchcase(parts[-1], pattern)
                   for pattern in exclude)
        ):
            continue

        current = _scan_blob(root, oid_after, path, max_bytes)
        if current is None:
            continue
        files_scanned += 1
        if not current:
            continue

        known: set[str] = set()
        if mode_before.startswith(":100"):
            previous = _scan_blob(root, oid_before, path, max_bytes)
            known = {item.fingerprint for item in previous or []}
        findings.extend(item for item in current if item.fingerprint not in known)

    findings.sort(key=lambda item: (item.path, item.line, item.column, item.rule_id))
    return ScanResult(files_scanned=files_scanned, findings=findings)


def load_baseline(path: str | os.PathLike[str]) -> set[str]:
    """Load accepted finding fingerprints from a JSON baseline file."""
    with open(path, "r", encoding="utf-8") as handle:
        data = json.load(handle)
    if isinstance(data, dict):
        items = data.get("findings", [])
    elif isinstance(data, list):
        items = data
    else:
        raise ValueError("baseline must be a JSON object or array")
    if not isinstance(items, list):
        raise ValueError("baseline 'findings' must be a list")
    fingerprints: set[str] = set()
    for item in items:
        if isinstance(item, dict) and isinstance(item.get("fingerprint"), str):
            fingerprints.add(item["fingerprint"])
    return fingerprints


def write_baseline(path: str | os.PathLike[str], findings: Sequence[Finding]) -> None:
    """Write *findings* to a baseline file (fingerprints only, never secrets)."""
    payload = {
        "version": 1,
        "tool": "warden",
        "findings": [
            {"fingerprint": item.fingerprint, "ruleId": item.rule_id, "path": item.path}
            for item in findings
        ],
    }
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(json.dumps(payload, indent=2) + "\n")
