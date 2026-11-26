import base64
import contextlib
import io
import json
import os
import shlex
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.parse import quote
from zipfile import ZipFile

from bundle_audit.cli import main
from bundle_audit.report import Location, Report
from bundle_audit.scanner import scan_text


def run_cli(*args: str) -> tuple[int, str, str]:
    stdout = io.StringIO()
    stderr = io.StringIO()
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        status = main(list(args))
    return status, stdout.getvalue(), stderr.getvalue()


def source_map(sources: list[str], contents: list[str | None]) -> dict:
    return {"version": 3, "sources": sources, "sourcesContent": contents, "mappings": ""}


class ScannerTests(unittest.TestCase):
    def test_routes_and_methods(self):
        report = Report("scan")
        scan_text(
            """const client = axios.create({baseURL: "https://api.example.invalid/v2/"});
fetch("/api/items");
fetch('/api/items', {headers:{method:"GET"}, body:JSON.stringify(data), "method":"PATCH"});
fetch("/api/unknown", options);
axios.delete("/notes/123");
request.open("PUT", "/notes/123", true);
@GET("v2/items")
fetch("/api/ping", {method: compute(), headers:{method:"POST"}});
const endpoint = '/graphql';
const escaped = "https:\\/\\/api.example.invalid\\/health";
fetch('/members/' + id);
fetch(\u0060/members/\u0024{id}\u0060);
""",
            "mixed.txt",
            report,
        )
        self.assertEqual(
            set(report.routes),
            {
                ("", "https://api.example.invalid/v2/"),
                ("GET", "/api/items"),
                ("PATCH", "/api/items"),
                ("", "/api/unknown"),
                ("DELETE", "/notes/123"),
                ("PUT", "/notes/123"),
                ("GET", "v2/items"),
                ("", "/api/ping"),
                ("", "/graphql"),
                ("", "https://api.example.invalid/health"),
                ("GET", "/members/{param}"),
            },
        )
        self.assertEqual(report.routes["GET", "/api/items"], {Location("mixed.txt", 2, 8)})

    def test_report_redacts_values(self):
        token = "ghp_" + "A" * 36
        report = Report("scan")
        scan_text(
            f"""const apiKey = "{token}";
const client_secret = "synthetic-value";
const placeholder = {{"password":"YOUR_PASSWORD"}};
fetch("https://someone:pass123@example.invalid/api/{token}?token=query-value#fragment-value");
fetch("/api/synthetic-value");
<string name="auth_token">synthetic-xml-value</string>
-----BEGIN PRIVATE KEY-----
""",
            "secrets.xml",
            report,
        )
        rendered = report.to_text() + report.to_json()
        values = (
            token, "pass123", "someone", "query-value", "fragment-value",
            "synthetic-value", "synthetic-xml-value",
        )
        for value in values:
            self.assertNotIn(value, rendered)
        self.assertIn(("GET", "https://example.invalid/api/{redacted}"), report.routes)
        self.assertIn(("GET", "/api/{redacted}"), report.routes)
        self.assertEqual(
            {kind for kind, _ in report.credentials},
            {"github-token", "credential-literal", "credential-resource", "private-key-header"},
        )


class WebTests(unittest.TestCase):
    def test_local_inline_indexed_and_missing_sources(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            build = root / "build"
            build.mkdir()
            map_file = build / "client.js.map"
            map_file.write_text(
                json.dumps(source_map(["../../escape.ts", "missing.ts"], ["axios.get('/users');", None])),
                encoding="utf-8",
            )
            embedded = source_map(["webpack:///src/app.ts"], ["fetch('/api/embedded');"])
            indexed = {"version": 3, "sections": [{"offset": {"line": 0, "column": 0}, "map": embedded}]}
            encoded = base64.b64encode(json.dumps(indexed).encode()).decode()
            bundle = build / "client.js"
            bundle.write_text(
                "fetch('/api/minified');\n"
                "//# sourceMappingURL=client.js.map\n"
                f"/*# sourceMappingURL=data:application/json;charset=utf-8;base64,{encoded} */\n",
                encoding="utf-8",
            )
            output = root / "sources"
            status, stdout, stderr = run_cli(
                "web", str(build), "--format", "json", "--unpacked-dir", str(output)
            )
            self.assertEqual((status, stderr), (0, ""))
            report = json.loads(stdout)
            self.assertEqual(report["sources_recovered"], 2)
            self.assertEqual(report["source_maps"], 2)
            self.assertEqual(report["files_scanned"], 3)
            self.assertEqual(len(report["warnings"]), 1)
            self.assertEqual(
                {entry["route"] for entry in report["routes"]},
                {"/users", "/api/minified", "/api/embedded"},
            )
            self.assertEqual(len(list(output.glob("*/source-index.json"))), 2)
            self.assertTrue(any(output.glob("*/0001-escape.ts")))
            self.assertFalse((root / "escape.ts").exists())

    def test_external_references_are_never_read(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            build = root / "build"
            build.mkdir()
            external = root / "external.map"
            external.write_text(
                json.dumps(source_map(["outside.ts"], ["fetch('/api/outside');"])),
                encoding="utf-8",
            )
            if os.name == "posix":
                (build / "alias.map").symlink_to(external)
            bundle = build / "bundle.js"
            inline = quote(json.dumps(source_map(["src.js"], ["fetch('/api/inline');"])))
            bundle.write_text(
                "//# sourceMappingURL=%2e%2e/external.map\n"
                "//# sourceMappingURL=https://example.invalid/bundle.js.map\n"
                + ("//# sourceMappingURL=alias.map\n" if os.name == "posix" else "")
                + f"//# sourceMappingURL=data:application/json,{inline}\n",
                encoding="utf-8",
            )
            status, stdout, stderr = run_cli("web", str(bundle), "--format", "json")
            self.assertEqual((status, stderr), (0, ""))
            report = json.loads(stdout)
            self.assertEqual([entry["route"] for entry in report["routes"]], ["/api/inline"])
            self.assertEqual(len(report["warnings"]), 3 if os.name == "posix" else 2)

    def test_scan_skips_files_over_the_limit_and_preserves_existing_output(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            bundle = root / "bundle.js"
            bundle.write_text(" " * (1024 * 1024 + 1), encoding="utf-8")
            status, stdout, _ = run_cli("web", str(bundle), "--max-file-mib", "1", "--format", "json")
            self.assertEqual(status, 0)
            self.assertEqual(json.loads(stdout)["files_scanned"], 0)
            self.assertIn("exceeds the file size limit", stdout)
            status, _, stderr = run_cli("web", str(bundle), "--unpacked-dir", str(root))
            self.assertEqual(status, 1)
            self.assertIn("new directory", stderr)
            self.assertTrue(bundle.is_file())


class AndroidTests(unittest.TestCase):
    @unittest.skipUnless(os.name == "posix", "executable test doubles require POSIX")
    def test_runs_both_backend_commands_and_scans_their_output(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            binary = root / "bin"
            binary.mkdir()
            apk = root / "example with spaces.apk"
            with ZipFile(apk, "w") as archive:
                archive.writestr("AndroidManifest.xml", "<manifest/>")
            body = """
import sys
from pathlib import Path
tool = Path(sys.argv[0]).name
args = sys.argv[1:]
assert Path(args[-1]).is_file()
if tool == "jadx":
    assert args[0] == "-d" and len(args) == 3
    output = Path(args[1])
    code = '@POST("v1/orders")'
else:
    assert args[0:2] == ["d", "-p"] and Path(args[2]).is_dir()
    assert args[3] == "-o" and len(args) == 6
    output = Path(args[4])
    code = '<string name="url">https://example.invalid/api/orders</string>'
output.mkdir()
(output / "output.txt").write_text(code)
sys.exit(7 if tool == "jadx" else 0)
"""
            for tool in ("jadx", "apktool"):
                script = binary / tool
                script.write_text(
                    f"#!/bin/sh\nexec {shlex.quote(sys.executable)} - \"$0\" \"$@\" <<'PYTHON'\n"
                    "import sys\nsys.argv.pop(0)\n" + body + "\nPYTHON\n",
                    encoding="utf-8",
                )
                script.chmod(0o755)
            output = root / "unpacked"
            with patch.dict(os.environ, {"PATH": str(binary)}):
                status, stdout, stderr = run_cli(
                    "apk", str(apk), "--tool", "both", "--format", "json", "--unpacked-dir", str(output)
                )
            self.assertEqual((status, stderr), (0, ""))
            report = json.loads(stdout)
            self.assertEqual(report["tools"], ["jadx", "apktool"])
            self.assertEqual(report["files_scanned"], 2)
            self.assertEqual(report["warnings"], ["jadx exited with status 7."])
            self.assertEqual(len(list(output.glob("*/output.txt"))), 2)
            self.assertEqual(
                {(entry["method"], entry["route"]) for entry in report["routes"]},
                {("POST", "v1/orders"), (None, "https://example.invalid/api/orders")},
            )

    def test_invalid_archive_and_missing_backend_errors(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            apk = root / "example.apk"
            with ZipFile(apk, "w") as archive:
                archive.writestr("AndroidManifest.xml", "<manifest/>")
                archive.writestr("../escape", "bad path")
            status, _, stderr = run_cli("apk", str(apk))
            self.assertEqual(status, 1)
            self.assertIn("unsafe archive entry", stderr)
            with ZipFile(apk, "w") as archive:
                archive.writestr("AndroidManifest.xml", "<manifest/>")
            with patch.dict(os.environ, {"PATH": str(root / "empty")}):
                status, _, stderr = run_cli("apk", str(apk))
            self.assertEqual(status, 1)
            self.assertIn("jadx, apktool", stderr)


if __name__ == "__main__":
    unittest.main()
