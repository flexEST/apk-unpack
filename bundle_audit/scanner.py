import re
from array import array
from bisect import bisect_right
from urllib.parse import unquote, urlsplit

from .report import Location, Report

# These patterns identify common build output syntax. They do not evaluate code.
METHODS = r"GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|TRACE"
STRING_START = r"""(?P<quote>['"\x60])(?P<value>"""
STRING_CHARACTER = r"(?:\\[^\r\n]|(?!(?P=quote))[^\\\r\n])"
QUOTED = STRING_START + STRING_CHARACTER + r"*)(?P=quote)"
QUOTED_ROUTE = STRING_START + STRING_CHARACTER + r"{0,2048})(?P=quote)"
ROUTE_END = r"\s*(?=[,)])"
CALLS = (
    (
        "fetch",
        re.compile(r"(?<![\w$])fetch\s*\(\s*" + QUOTED_ROUTE + ROUTE_END),
    ),
    (
        "client",
        re.compile(
            r"(?<![\w$])axios\.(?P<method>" + METHODS + r")\s*\(\s*" + QUOTED_ROUTE + ROUTE_END,
            re.IGNORECASE,
        ),
    ),
    (
        "xhr",
        re.compile(
            r"""\.\s*open\s*\(\s*(['"])(?P<method>""" + METHODS + r""")\1\s*,\s*"""
            + QUOTED_ROUTE + ROUTE_END,
            re.IGNORECASE,
        ),
    ),
    (
        "retrofit",
        re.compile(r"@(?:retrofit2\.http\.)?(?P<method>" + METHODS + r")\s*\(\s*" + QUOTED_ROUTE + ROUTE_END),
    ),
)
OPTIONS_START = re.compile(r"\s*,\s*\{")
METHOD_PROPERTY = re.compile(
    r"""\s*:\s*(['"])(?P<method>""" + METHODS + r""")\1\s*(?=[,}])""",
    re.IGNORECASE,
)
OPTION_TOKEN = re.compile(
    QUOTED_ROUTE + r"|(?P<comment>//[^\r\n]*|/\*.*?\*/)|[a-zA-Z_$][\w$]*|\S",
    re.DOTALL,
)
ABSOLUTE_URL = re.compile(r"""(?i)\bhttps?://[^\s'"<>\\\x60]{1,2048}""")
QUOTED_WEB_URL = re.compile(
    r"""(?P<quote>['"\x60])(?P<value>(?:https?:|\\/\\/|//)(?:\\[^\r\n]|(?!(?P=quote))[^\\\r\n]){1,2048})(?P=quote)""",
    re.IGNORECASE,
)
API_PATH = re.compile(
    r"""(?P<quote>['"\x60])(?P<value>/(?:api|v\d+|graphql|oauth2?|rest|rpc)"""
    r"""(?=[/?#] | (?P=quote))(?:\\[^\r\n]|(?!(?P=quote))[^\\\r\n]){0,2048})(?P=quote)""",
    re.IGNORECASE | re.VERBOSE,
)
SECRET_KEY = (
    r"(?:[\w$-]*[_-])?(?:api[_-]?key|access[_-]?(?:key|token)(?:[_-]?id)?"
    r"|auth[_-]?token|refresh[_-]?token|client[_-]?secret|private[_-]?key"
    r"|secret[_-]?key|passwd|password|secret|token)"
)
SECRET_ASSIGNMENT = re.compile(
    r"""(?<![\w$-])['"]?""" + SECRET_KEY + r"""['"]?\s*(?:=\s*|:\s*(?:\w+[?]?\s*=\s*)?)"""
    + QUOTED,
    re.IGNORECASE,
)
SECRET_XML = re.compile(
    r"""<string\b[^>]*\bname\s*=\s*(['"])""" + SECRET_KEY
    + r"""\1[^>]*>\s*(?P<value>[^<\r\n]+)\s*</string\s*>""",
    re.IGNORECASE,
)
TOKEN_PATTERNS = {
    "aws-access-key-id": re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
    "github-token": re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{30,255}|github_pat_[A-Za-z0-9_]{30,255})\b"),
    "google-api-key": re.compile(r"\bAIza[A-Za-z0-9_-]{35}\b"),
    "slack-token": re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,255}\b"),
    "stripe-secret-key": re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,255}\b"),
    "jwt": re.compile(r"\beyJ[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{8,}\b"),
}
PRIVATE_KEY = re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----")
BEARER = re.compile(r"""(?i)\bBearer[ \t]+(?P<value>[A-Za-z0-9._~+/\-=]{8,})""")
PLACEHOLDER = re.compile(
    r"(?i)(?:x{4,}|your[_ -]?.*|replace[_ -]?.*|example|sample|dummy|placeholder|"
    r"changeme|null|undefined|false|true|\$\{.*\}|<.*>|\*+)"
)
STRING_ESCAPE = re.compile(r"""\\(?:u([A-Fa-f0-9]{4})|x([A-Fa-f0-9]{2})|([\\/'"\x60]))""")
TEMPLATE_EXPRESSION = re.compile(r"\$\{[^{}]*\}")
PATH_SYNTAX = re.compile(r"[\w/:%~!$&()*+,;=@.{}\[\]-]+", re.ASCII)


def _decode_literal(value: str) -> str:
    def decode(match: re.Match) -> str:
        codepoint = match[1] or match[2]
        return chr(int(codepoint, 16)) if codepoint else match[3]

    return STRING_ESCAPE.sub(decode, value)


def _collect_credentials(source: str) -> list[tuple[str, int, int, str]]:
    matches = [
        (kind, match.start(), match.end(), match[0])
        for kind, pattern in TOKEN_PATTERNS.items()
        for match in pattern.finditer(source)
    ]
    matches.extend(
        ("private-key-header", match.start(), match.end(), match[0])
        for match in PRIVATE_KEY.finditer(source)
    )
    inferred = (
        ("credential-literal", SECRET_ASSIGNMENT),
        ("credential-resource", SECRET_XML),
        ("bearer-token", BEARER),
    )
    for kind, pattern in inferred:
        for match in pattern.finditer(source):
            start, end = match.span("value")
            value = _decode_literal(match["value"]).strip()
            if len(value) >= 4 and not PLACEHOLDER.fullmatch(value):
                matches.append((kind, start, end, value))

    # Prefer a provider-specific match when it overlaps a generic credential finding.
    findings = []
    last_end = 0
    for match in sorted(matches, key=lambda item: (item[1], item[0].startswith("credential"), item[2])):
        if match[1] >= last_end:
            findings.append(match)
            last_end = match[2]
    return findings


def _sanitize_route(raw: str, secrets: set[str]) -> str | None:
    value = TEMPLATE_EXPRESSION.sub("{param}", _decode_literal(raw)).strip()
    if not value or not value.isprintable() or any(character.isspace() for character in value):
        return None
    try:
        parts = urlsplit(value)
        if parts.scheme and parts.scheme not in {"https", "http"}:
            return None
        if parts.scheme and not parts.netloc:
            return None
        hostname = parts.hostname or ""
        port = parts.port
    except ValueError:
        return None

    prefix = ""
    if parts.netloc:
        if not re.fullmatch(r"[a-z0-9_.:%-]+", hostname):
            return None
        host = _mask_piece(hostname, secrets)
        if ":" in host:
            host = f"[{host}]"
        prefix = (f"{parts.scheme}://" if parts.scheme else "//") + host
        if port is not None:
            prefix += f":{port}"

    path = parts.path
    if path and not PATH_SYNTAX.fullmatch(path):
        return None
    path = "/".join(_mask_piece(piece, secrets) for piece in path.split("/"))
    return (prefix + path) or None


def _mask_piece(piece: str, secrets: set[str]) -> str:
    decoded = unquote(piece)
    if decoded in secrets or any(pattern.search(decoded) for pattern in TOKEN_PATTERNS.values()):
        return "{redacted}"
    return piece


def _fetch_method(source: str, offset: int) -> str:
    if source[offset : offset + 1] == ")":
        return "GET"
    end = min(len(source), offset + 4096)
    options = OPTIONS_START.match(source, offset, end)
    if not options:
        return ""
    depth = 1
    previous = "{"
    method = ""
    for token in OPTION_TOKEN.finditer(source, options.end(), end):
        if token["comment"]:
            continue
        word = token[0]
        if depth == 1 and previous in {"{", ","} and (token["value"] or word) == "method":
            property_match = METHOD_PROPERTY.match(source, token.end(), end)
            method = property_match["method"].upper() if property_match else ""
        if word in {"{", "[", "("}:
            depth += 1
        elif word in {"}", "]", ")"}:
            depth -= 1
            if depth == 0:
                return method
        previous = word
    return ""


def scan_text(source: str, file: str, report: Report) -> None:
    report.files_scanned += 1
    line_starts = array("Q", [0])
    line_starts.extend(match.end() for match in re.finditer("\n", source))

    def location(offset: int) -> Location:
        line = bisect_right(line_starts, offset)
        return Location(file, line, offset - line_starts[line - 1] + 1)

    credentials = _collect_credentials(source)
    secrets = {value for _, _, _, value in credentials}
    for kind, start, _, _ in credentials:
        report.credentials.add((kind, location(start)))

    starts = set()

    def add_route(raw: str, offset: int, method: str = "") -> None:
        route = _sanitize_route(raw, secrets)
        if route is not None and offset not in starts:
            report.routes.setdefault((method, route), set()).add(location(offset))
            starts.add(offset)

    for kind, pattern in CALLS:
        for match in pattern.finditer(source):
            method = _fetch_method(source, match.end()) if kind == "fetch" else match["method"].upper()
            add_route(match["value"], match.start("value"), method)
    for pattern in (QUOTED_WEB_URL, API_PATH):
        for match in pattern.finditer(source):
            add_route(match["value"], match.start("value"))
    for match in ABSOLUTE_URL.finditer(source):
        add_route(match[0].rstrip(".,);]}"), match.start())
