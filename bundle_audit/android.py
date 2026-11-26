import re
import shutil
import stat
import subprocess
from pathlib import Path, PurePosixPath
from zipfile import BadZipFile, ZipFile

from .files import TEXT_SOURCE, read_text, walk_files
from .report import Report
from .scanner import scan_text


def _validate_apk(source: Path) -> None:
    try:
        with ZipFile(source) as archive:
            if "AndroidManifest.xml" not in archive.namelist():
                raise ValueError("The APK has no AndroidManifest.xml.")
            for entry in archive.infolist():
                name = entry.orig_filename
                path = PurePosixPath(name)
                if (
                    path.is_absolute()
                    or ".." in path.parts
                    or "\\" in name
                    or "\0" in name
                    or re.match(r"^[A-Za-z]:", name)
                    or stat.S_ISLNK(entry.external_attr >> 16)
                ):
                    raise ValueError("The APK contains an unsafe archive entry.")
    except BadZipFile as error:
        raise ValueError("The APK is not a readable ZIP archive.") from error


def _run_tool(
    tool: str, executable: str, source: Path, output: Path, timeout: int
) -> str | None:
    work = output.parent.parent
    if tool == "jadx":
        command = [executable, "-d", str(output), str(source)]
    else:
        framework = work / "apktool-framework"
        framework.mkdir()
        command = [executable, "d", "-p", str(framework), "-o", str(output), str(source)]
    try:
        process = subprocess.run(
            command,
            cwd=work,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return f"{tool} timed out after {timeout} seconds."
    except OSError as error:
        return f"Could not run {tool} ({error.strerror or 'I/O error'})."
    if process.returncode:
        return f"{tool} exited with status {process.returncode}."
    return None


def audit_apk(
    source: Path, unpacked: Path, selection: str, timeout: int, limit: int, report: Report
) -> None:
    _validate_apk(source)
    requested = ("jadx", "apktool") if selection in {"auto", "both"} else (selection,)
    executables = {tool: shutil.which(tool) for tool in requested}
    missing = [tool for tool, executable in executables.items() if executable is None]
    if len(missing) == len(requested) or (missing and selection != "auto"):
        raise ValueError(f"Install the APK backend(s) and add them to PATH: {', '.join(missing)}.")

    for tool, executable in executables.items():
        if executable is None:
            continue
        output = unpacked / tool
        warning = _run_tool(tool, str(Path(executable).resolve()), source, output, timeout)
        if warning:
            report.warnings.append(warning)
        if output.is_symlink() or not output.is_dir() or next(walk_files(output), None) is None:
            if not warning:
                report.warnings.append(f"{tool} produced no files.")
            continue
        report.tools.append(tool)
        for path in walk_files(output):
            if path.suffix.lower() not in TEXT_SOURCE:
                continue
            label = path.relative_to(unpacked).as_posix()
            content = read_text(path, label, limit, report)
            if content is not None:
                scan_text(content, label, report)

    if not report.tools:
        raise ValueError("APK extraction produced no files. " + " ".join(report.warnings))
