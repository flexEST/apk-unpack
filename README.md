# Bundle Audit

Bundle Audit inspects local Android APKs and web build artifacts for API routes, URLs, and potential embedded credentials. It reports matching files and line and column numbers in text or JSON. Use it to review your own builds or artifacts you have permission to inspect.

## Quick start

Run directly from the repository with Python 3.10 or newer.

```bash
python3 -m bundle_audit web ./dist --format json > web-report.json
python3 -m bundle_audit apk ./app.apk --tool auto --format json > apk-report.json
python3 -m bundle_audit scan ./already-unpacked
```

To install the `bundle-audit` command, run `python3 -m pip install .` from the repository. The scanner and web extractor use the Python standard library.

## Android APKs

Install JADX, Apktool, or both and make their commands available on `PATH`. Follow each tool's installation guide for its Java requirements. [JADX](https://github.com/skylot/jadx#install) · [Apktool](https://apktool.org/docs/install/)

```bash
python3 -m bundle_audit apk ./app.apk --tool jadx --unpacked-dir ./android-output
python3 -m bundle_audit apk ./app.apk --tool apktool --timeout 300
```

`--tool auto` uses every installed backend. Use `--tool both` to require both. JADX provides decompiled Java and resources. Apktool provides smali and decoded resources. When a backend exits with an error but leaves output files, the report records a warning and includes those files in the scan. The command fails when no chosen backend produces files.

## Web bundles

Pass a JavaScript bundle, a version 3 source map, or a build directory. Directory scans include JavaScript, TypeScript, HTML, Vue, and Svelte files.

```bash
python3 -m bundle_audit web ./dist/assets/app.js
python3 -m bundle_audit web ./dist/assets/app.js.map --unpacked-dir ./recovered-sources
```

The extractor recovers `sourcesContent` from local source maps, inline JSON data URLs, and embedded indexed sections. It follows relative source-map references inside the input directory, or inside the bundle's parent directory for single-file scans. References to remote maps, external sections, and missing embedded sources appear as warnings. A retained map folder includes a `source-index.json` file that maps exported filenames to their original names.

Both extraction commands use temporary output by default. Pass `--unpacked-dir` with a new directory under an existing parent to keep the raw files. Retained files preserve the source text, which may contain credentials.

## Reading the report

- `routes` groups observations by HTTP method and route. Common patterns include `fetch`, Axios verb calls, XHR-style `open` calls, Retrofit annotations, and API-shaped paths. The JSON method is `null` when only the path or URL is available.
- `credentials` lists the finding type and source location. Checks include common provider token formats, bearer tokens, private-key headers, and literals assigned to credential-like names. URL output omits userinfo, queries, and fragments and masks recognized tokens in path segments.
- `warnings` records skipped files, missing source-map content, and backend failures. `--max-file-mib` sets the per-file read limit, which defaults to 16 MiB.

The scanner uses static text patterns. Runtime-built URLs, renamed client aliases, and uncommon credential formats can escape detection. A finding can also be a sample value or a public identifier. All reported URLs and routes are extracted from local files.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

The test suite uses synthetic bundles and APKs. On POSIX systems it exercises the APK command wrappers with stand-in executables, so the suite runs without Java, JADX, or Apktool installed.
