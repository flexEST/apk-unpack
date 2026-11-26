import argparse
import shutil
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

from .android import audit_apk
from .files import TEXT_SOURCE, WEB_SOURCE, read_text, walk_files
from .report import Report
from .scanner import scan_text
from .web import WebAudit


def _positive_int(value: str) -> int:
    try:
        result = int(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError("expected a positive integer") from error
    if result < 1:
        raise argparse.ArgumentTypeError("expected a positive integer")
    return result


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="bundle-audit", description="Audit local APKs and web bundles.")
    modes = parser.add_subparsers(dest="mode", required=True)
    apk = modes.add_parser("apk", help="decompile and scan a local APK")
    apk.add_argument("input", type=Path, metavar="APK")
    apk.add_argument(
        "--tool", choices=("auto", "jadx", "apktool", "both"), default="auto",
        help="APK backend (default: run each installed backend)",
    )
    apk.add_argument(
        "--timeout", type=_positive_int, default=180, metavar="SECONDS",
        help="time limit per APK backend (default: 180)",
    )
    web = modes.add_parser("web", help="scan a bundle, source map, or build directory")
    web.add_argument("input", type=Path, metavar="FILE_OR_DIR")
    scan = modes.add_parser("scan", help="scan a text file or an already unpacked directory")
    scan.add_argument("input", type=Path, metavar="FILE_OR_DIR")
    for mode in (apk, web):
        mode.add_argument("--unpacked-dir", type=Path, metavar="NEW_DIR", help="keep extracted files")
    for mode in (apk, web, scan):
        mode.add_argument("--format", choices=("text", "json"), default="text", help="report format")
        mode.add_argument(
            "--max-file-mib", type=_positive_int, default=16, metavar="MIB",
            help="maximum file size read by the scanner (default: 16)",
        )
    return parser


def _copy_unpacked(source: Path, destination: Path) -> None:
    def ignore_links(path: str, names: list[str]) -> list[str]:
        return [name for name in names if (Path(path) / name).is_symlink()]

    destination.mkdir()
    try:
        shutil.copytree(source, destination, dirs_exist_ok=True, ignore=ignore_links)
    except OSError:
        shutil.rmtree(destination, ignore_errors=True)
        raise


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        if args.input.is_symlink():
            raise ValueError("Choose a regular file or directory as input.")
        source = args.input.resolve(strict=True)
        if args.mode == "apk":
            if not source.is_file() or source.suffix.lower() != ".apk":
                raise ValueError("Choose a local .apk file.")
        elif not source.is_dir() and not source.is_file():
            raise ValueError("Choose a regular file or directory as input.")
        elif args.mode == "web" and source.is_file() and source.suffix.lower() not in WEB_SOURCE | {".map"}:
            raise ValueError("Choose a JavaScript bundle, source map, or web build directory.")

        destination = getattr(args, "unpacked_dir", None)
        if destination is not None and (destination.exists() or destination.is_symlink()):
            raise ValueError("--unpacked-dir must point to a new directory.")

        report = Report(args.mode)
        limit = args.max_file_mib * 1024 * 1024
        if args.mode == "scan":
            root = source if source.is_dir() else source.parent
            for path in walk_files(source):
                if source.is_file() or path.suffix.lower() in TEXT_SOURCE:
                    label = path.relative_to(root).as_posix()
                    content = read_text(path, label, limit, report)
                    if content is not None:
                        scan_text(content, label, report)
        else:
            with TemporaryDirectory(prefix="bundle-audit-") as work:
                unpacked = Path(work) / "unpacked"
                unpacked.mkdir()
                if args.mode == "apk":
                    audit_apk(source, unpacked, args.tool, args.timeout, limit, report)
                else:
                    WebAudit(source, unpacked, limit, report).run()
                if destination is not None:
                    _copy_unpacked(unpacked, destination)

        print(report.to_json() if args.format == "json" else report.to_text())
        return 0
    except (OSError, RuntimeError, ValueError) as error:
        print(f"bundle-audit: {error}", file=sys.stderr)
        return 1
