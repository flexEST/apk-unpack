import json
from dataclasses import asdict, dataclass, field


@dataclass(frozen=True, order=True)
class Location:
    file: str
    line: int
    column: int


@dataclass
class Report:
    input_type: str
    tools: list[str] = field(default_factory=list)
    files_scanned: int = 0
    source_maps: int = 0
    sources_recovered: int = 0
    routes: dict[tuple[str, str], set[Location]] = field(default_factory=dict)
    credentials: set[tuple[str, Location]] = field(default_factory=set)
    warnings: list[str] = field(default_factory=list)

    def to_json(self) -> str:
        return json.dumps(
            {
                "schema_version": 1,
                "input_type": self.input_type,
                "tools": self.tools,
                "files_scanned": self.files_scanned,
                "source_maps": self.source_maps,
                "sources_recovered": self.sources_recovered,
                "routes": [
                    {
                        "method": method or None,
                        "route": route,
                        "locations": [asdict(location) for location in sorted(locations)],
                    }
                    for (method, route), locations in sorted(self.routes.items())
                ],
                "credentials": [
                    {"kind": kind, "location": asdict(location)}
                    for kind, location in sorted(self.credentials, key=lambda item: item[1])
                ],
                "warnings": self.warnings,
            },
            indent=2,
        )

    def to_text(self) -> str:
        lines = [f"Scanned {self.files_scanned} files ({self.input_type})."]
        if self.tools:
            lines.append(f"APK tools used: {', '.join(self.tools)}")
        if self.input_type == "web":
            lines.append(
                f"Recovered {self.sources_recovered} sources from {self.source_maps} source maps."
            )
        lines.extend(("", f"Routes and URLs ({len(self.routes)})"))
        for (method, route), locations in sorted(self.routes.items()):
            lines.append(f"  {method or 'UNKNOWN':7} {route}")
            lines.extend(f"    {_location_text(location)}" for location in sorted(locations))
        lines.extend(("", f"Potential embedded credentials ({len(self.credentials)})"))
        for kind, location in sorted(self.credentials, key=lambda item: item[1]):
            lines.append(f"  {kind}  {_location_text(location)}")
        if self.warnings:
            lines.extend(("", "Warnings", *(f"  {warning}" for warning in self.warnings)))
        return "\n".join(lines)


def _location_text(location: Location) -> str:
    # Escape control characters in paths before printing them to a terminal.
    path = json.dumps(location.file, ensure_ascii=True)[1:-1]
    return f"{path}:{location.line}:{location.column}"
