import fnmatch
import os
from pathlib import Path

DEFAULT_SKIP_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "__pycache__",
    "node_modules",
    ".venv",
    "venv",
    "env",
    ".pytest_cache",
    ".mypy_cache",
    "dist",
    "build",
    ".idea",
    ".vscode",
}

LOCKFILE_NAMES = {
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "poetry.lock",
    "pipfile.lock",
    "composer.lock",
    "cargo.lock",
}

BINARY_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico", ".webp", ".svgz",
    ".pdf", ".zip", ".tar", ".gz", ".bz2", ".xz", ".7z", ".rar",
    ".exe", ".dll", ".so", ".dylib", ".bin", ".pyc", ".pyo", ".class",
    ".woff", ".woff2", ".ttf", ".otf", ".mp3", ".mp4", ".wav", ".avi",
    ".sqlite", ".db", ".pkl", ".parquet",
}

INLINE_IGNORE_MARKERS = ("nosecret", "devsec:ignore", "pragma: allowlist secret")
MAX_FILE_BYTES = 2 * 1024 * 1024  # 2 MB


def load_ignore_patterns(root: Path) -> list[str]:
    ignore_file = root / ".devsecignore"
    if not ignore_file.is_file():
        return []
    patterns = []
    for raw in ignore_file.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        patterns.append(line)
    return patterns


def is_ignored(rel_path: str, patterns: list[str]) -> bool:
    norm = rel_path.replace("\\", "/")
    basename = os.path.basename(norm)
    for pat in patterns:
        pat_norm = pat.replace("\\", "/").rstrip("/")
        if fnmatch.fnmatch(norm, pat_norm) or fnmatch.fnmatch(basename, pat_norm):
            return True
        if fnmatch.fnmatch(norm, f"{pat_norm}/*") or f"/{pat_norm}/" in f"/{norm}":
            return True
    return False


def has_inline_ignore(line: str) -> bool:
    lower = line.lower()
    return any(marker in lower for marker in INLINE_IGNORE_MARKERS)


def is_binary_file(path: Path) -> bool:
    if path.suffix.lower() in BINARY_EXTENSIONS:
        return True
    try:
        with path.open("rb") as f:
            chunk = f.read(1024)
        return b"\x00" in chunk
    except OSError:
        return True


def iter_project_files(
    root: Path,
    ignore_patterns: list[str] | None = None,
    skip_lockfiles: bool = False,
    max_bytes: int = MAX_FILE_BYTES,
):
    patterns = ignore_patterns or []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(
            d for d in dirnames
            if d not in DEFAULT_SKIP_DIRS
            and not is_ignored(
                os.path.relpath(os.path.join(dirpath, d), root),
                patterns,
            )
        )
        for filename in sorted(filenames):
            if skip_lockfiles and filename.lower() in LOCKFILE_NAMES:
                continue
            full_path = Path(dirpath) / filename
            rel_path = os.path.relpath(full_path, root).replace("\\", "/")
            if is_ignored(rel_path, patterns):
                continue
            try:
                if full_path.stat().st_size > max_bytes:
                    continue
            except OSError:
                continue
            if is_binary_file(full_path):
                continue
            yield full_path, rel_path
