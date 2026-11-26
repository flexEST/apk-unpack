import base64
import binascii
import json
import os
import re
from collections.abc import Iterator
from pathlib import Path
from urllib.parse import unquote, unquote_to_bytes, urlsplit

from .files import WEB_SOURCE, read_text, walk_files
from .report import Report
from .scanner import scan_text

MAP_DIRECTIVE = re.compile(
    r"//[#@][ \t]*sourceMappingURL[ \t]*=[ \t]*(?P<line>[^\s]+)"
    r"|/\*[#@][ \t]*sourceMappingURL[ \t]*=[ \t]*(?P<block>[^\s*]+)[ \t]*\*/"
)


def _safe_name(name: str, fallback: str) -> str:
    basename = name.replace("\\", "/").rsplit("/", 1)[-1].split("?", 1)[0].split("#", 1)[0]
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", basename).strip(".")[:96] or fallback


def _inline_map(reference: str, limit: int) -> str:
    header, separator, body = reference.partition(",")
    if not separator or not header.lower().startswith("data:application/json"):
        raise ValueError("unsupported inline source map")
    data = unquote_to_bytes(body)
    if header.lower().endswith(";base64"):
        data = base64.b64decode(data, validate=True)
    if len(data) > limit:
        raise ValueError("inline source map exceeds the file size limit")
    return data.decode("utf-8-sig")


def _map_sources(mapping: dict, depth: int = 0) -> Iterator[tuple[str, str | None]]:
    if depth >= 32:
        raise ValueError("source map sections are nested too deeply")
    if mapping.get("version") != 3:
        raise ValueError("expected a version 3 source map")
    if "sections" in mapping:
        sections = mapping["sections"]
        if not isinstance(sections, list):
            raise ValueError("invalid source map sections")
        for section in sections:
            if not isinstance(section, dict):
                raise ValueError("invalid source map section")
            if "url" in section:
                yield "external section", None
            else:
                embedded = section.get("map")
                if not isinstance(embedded, dict):
                    raise ValueError("invalid embedded source map")
                yield from _map_sources(embedded, depth + 1)
        return

    sources = mapping.get("sources")
    contents = mapping.get("sourcesContent")
    if not isinstance(sources, list) or (contents is not None and not isinstance(contents, list)):
        raise ValueError("invalid sources or sourcesContent")
    for index, name in enumerate(sources):
        content = contents[index] if contents and index < len(contents) else None
        yield name if isinstance(name, str) else "", content if isinstance(content, str) else None


class WebAudit:
    def __init__(self, source: Path, unpacked: Path, limit: int, report: Report):
        self.source = source
        self.root = source if source.is_dir() else source.parent
        self.unpacked = unpacked
        self.limit = limit
        self.report = report
        self.visited_maps: set[Path] = set()

    def run(self) -> None:
        for path in walk_files(self.source):
            suffix = path.suffix.lower()
            if suffix == ".map":
                self._read_map(path)
            elif suffix in WEB_SOURCE:
                self._read_bundle(path)

    def _read_bundle(self, path: Path) -> None:
        label = path.relative_to(self.root).as_posix()
        content = read_text(path, label, self.limit, self.report)
        if content is None:
            return

        def extract_reference(match: re.Match) -> str:
            reference = match["line"] or match["block"]
            if reference.lower().startswith("data:"):
                try:
                    payload = _inline_map(reference, self.limit)
                except (ValueError, binascii.Error):
                    self.report.warnings.append(f"Could not decode an inline source map in {label!r}.")
                else:
                    self._recover(payload, f"{label} (inline)", f"{path.name}.inline")
            else:
                self._follow_reference(reference, path, label)
            return " " * len(match[0])

        scan_text(MAP_DIRECTIVE.sub(extract_reference, content), label, self.report)

    def _follow_reference(self, reference: str, bundle: Path, label: str) -> None:
        try:
            parts = urlsplit(reference)
            local_path = unquote(parts.path)
            if parts.scheme or parts.netloc or not local_path or local_path.startswith(("/", "\\")):
                raise ValueError
            if "\0" in local_path or "\\" in local_path:
                raise ValueError
            candidate = Path(os.path.abspath(bundle.parent / local_path))
            if not candidate.is_relative_to(self.root) or candidate.resolve() != candidate:
                raise ValueError
        except (OSError, RuntimeError, ValueError):
            self.report.warnings.append(f"Skipped an external or unsafe source map reference in {label!r}.")
            return
        if not candidate.is_file():
            self.report.warnings.append(f"A referenced source map was missing for {label!r}.")
            return
        self._read_map(candidate)

    def _read_map(self, path: Path) -> None:
        if path in self.visited_maps:
            return
        self.visited_maps.add(path)
        label = path.relative_to(self.root).as_posix()
        content = read_text(path, label, self.limit, self.report)
        if content is not None:
            self._recover(content, label, path.name)

    def _recover(self, content: str, label: str, name: str) -> None:
        try:
            mapping = json.loads(content)
            if not isinstance(mapping, dict):
                raise ValueError
            sources = list(_map_sources(mapping))
        except (ValueError, RecursionError):
            self.report.warnings.append(f"Could not read {label!r} as a version 3 source map.")
            return
        self.report.source_maps += 1
        folder = f"{self.report.source_maps:04d}-{_safe_name(name, 'map')}"
        index = {}
        missing = 0
        for number, (original, source) in enumerate(sources, start=1):
            if source is None:
                missing += 1
                continue
            name = f"{number:04d}-{_safe_name(original, 'source')}"
            output = self.unpacked / folder / name
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(source, encoding="utf-8", errors="replace")
            index[name] = original
            self.report.sources_recovered += 1
            scan_text(source, f"{folder}/{name}", self.report)
        if index:
            (self.unpacked / folder / "source-index.json").write_text(
                json.dumps({"source_map": label, "sources": index}, indent=2) + "\n",
                encoding="utf-8",
            )
        if missing:
            self.report.warnings.append(f"{label!r} has {missing} source entries without embedded content.")
