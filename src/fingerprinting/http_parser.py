"""
Manual HTTP/1.1 request parser — same philosophy as tls_parser.py: parse just
enough of the raw request to extract what JA4H needs, preserving original
header order (a library's normalized header dict would lose that signal).
"""

from typing import Optional


class HTTPRequest:
    def __init__(self) -> None:
        self.method: str = ""
        self.path: str = ""
        self.version: str = ""          # "1.0" | "1.1"
        self.headers: list[tuple[str, str]] = []   # original order, original case
        self.cookies: list[tuple[str, str]] = []   # parsed from the Cookie header, if present


def _parse_cookie_header(value: str) -> list[tuple[str, str]]:
    cookies = []
    for part in value.split(";"):
        part = part.strip()
        if not part:
            continue
        if "=" in part:
            name, _, val = part.partition("=")
            cookies.append((name.strip(), val.strip()))
        else:
            cookies.append((part, ""))
    return cookies


def parse_http_request(raw: bytes) -> Optional[HTTPRequest]:
    """Parse a raw HTTP/1.x request. Returns None if `raw` doesn't start with a
    recognizable request line. Only reads up to the blank line ending the
    header block — body content (if any) is ignored, JA4H doesn't need it."""
    try:
        head, _, _ = raw.partition(b"\r\n\r\n")
        text = head.decode("iso-8859-1")  # header bytes are always ASCII-safe as latin-1
    except Exception:
        return None

    lines = text.split("\r\n")
    if not lines or not lines[0]:
        return None

    request_line = lines[0].split(" ")
    if len(request_line) != 3 or not request_line[2].startswith("HTTP/"):
        return None

    method, path, http_version_token = request_line
    version = http_version_token.split("/", 1)[1] if "/" in http_version_token else ""

    request = HTTPRequest()
    request.method = method
    request.path = path
    request.version = version

    for line in lines[1:]:
        if not line or ":" not in line:
            continue
        name, _, value = line.partition(":")
        name = name.strip()
        value = value.strip()
        request.headers.append((name, value))
        if name.lower() == "cookie":
            request.cookies = _parse_cookie_header(value)

    return request
