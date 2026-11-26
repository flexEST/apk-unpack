import os
from collections.abc import Iterator
from pathlib import Path

from .report import Report

WEB_SOURCE = {".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".html", ".htm", ".vue", ".svelte"}
ANDROID_SOURCE = {
    ".java", ".kt", ".kts", ".smali", ".xml", ".json", ".properties", ".txt", ".yml", ".yaml",
}
TEXT_SOURCE = WEB_SOURCE | ANDROID_SOURCE | {".conf", ".ini", ".toml", ".gradle"}
SKIP_DIRS = {".git", ".hg", ".svn", ".venv", "__pycache__", "node_modules"}


def walk_files(root: Path) -> Iterator[Path]:
    if root.is_file():
        yield root
        return
    for directory, folders, files in os.walk(root):
        current = Path(directory)
        folders[:] = sorted(
            name for name in folders if name not in SKIP_DIRS and not (current / name).is_symlink()
        )
        for name in sorted(files):
            path = current / name
            if not path.is_symlink() and path.is_file():
                yield path


def read_text(path: Path, label: str, limit: int, report: Report) -> str | None:
    try:
        with path.open("rb") as source:
            data = source.read(limit + 1)
    except OSError as error:
        report.warnings.append(f"Could not read {label!r} ({error.strerror or 'I/O error'}).")
        return None
    if len(data) > limit:
        report.warnings.append(f"Skipped {label!r} because it exceeds the file size limit.")
        return None
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16", errors="replace")
    return data.decode("utf-8-sig", errors="replace")
