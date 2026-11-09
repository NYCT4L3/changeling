"""
Reference table auto-refresh (Week 7).

A refresh must never be able to make things WORSE than not refreshing. So:
  - the new content is fetched, then fully validated BEFORE anything on disk
    is touched;
  - a fetch failure or a malformed payload leaves the existing file exactly
    as it was, and is reported, not raised;
  - a valid payload is written to a temp file and moved into place with an
    atomic os.replace(), so a crash mid-write can't leave a half-written
    table.

`fetch` is a plain callable returning text, so the transport (URL, local
file, a feed you host) is swappable and the whole thing is testable offline.
"""

import os
import tempfile
import urllib.parse
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable, Optional

from changeling.reference.reference_db import ReferenceFormatError, ReferenceTable


@dataclass
class RefreshResult:
    ok: bool
    entry_count: Optional[int]
    error: Optional[str]
    kept_existing: bool


def fetch_from_file(path: Path) -> Callable[[], str]:
    return lambda: Path(path).read_text(encoding="utf-8")


def fetch_from_url(url: str, timeout: float = 10.0) -> Callable[[], str]:
    """Fetch over http(s) only. urllib also accepts file:// and ftp://, which
    would let a misconfigured refresh_source read arbitrary local files."""
    scheme = urllib.parse.urlparse(url).scheme.lower()
    if scheme not in ("http", "https"):
        raise ValueError(f"refusing non-http(s) reference URL scheme: {scheme or '(none)'}")

    def _fetch() -> str:
        with urllib.request.urlopen(url, timeout=timeout) as response:  # noqa: S310 - caller-supplied, https expected
            return response.read().decode("utf-8")
    return _fetch


def refresh_reference_table(
    fetch: Callable[[], str], target: Path, now: Optional[datetime] = None
) -> RefreshResult:
    target = Path(target)
    existing = target.exists()

    try:
        text = fetch()
    except Exception as exc:  # any transport failure: keep what we have
        return RefreshResult(False, None, f"fetch failed: {exc}", kept_existing=existing)

    if not isinstance(text, str):
        return RefreshResult(False, None, f"fetch returned {type(text).__name__}, expected str", kept_existing=existing)

    try:
        table = ReferenceTable.from_json(text)
    except ReferenceFormatError as exc:
        return RefreshResult(False, None, f"validation failed: {exc}", kept_existing=existing)

    table.refreshed_at = (now or datetime.now(timezone.utc)).isoformat()

    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(dir=target.parent, prefix=".reference_", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(table.to_json())
        os.replace(tmp_path, target)
    except Exception as exc:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        return RefreshResult(False, None, f"write failed: {exc}", kept_existing=existing)

    return RefreshResult(True, len(table), None, kept_existing=False)


def is_stale(target: Path, max_age_days: int = 30, now: Optional[datetime] = None) -> bool:
    """True when the table is missing, unreadable, never stamped, or older than
    max_age_days -- i.e. whenever a refresh is due."""
    try:
        table = ReferenceTable.load(target)
    except (OSError, ReferenceFormatError):
        return True
    if not table.refreshed_at:
        return True
    try:
        stamped = datetime.fromisoformat(table.refreshed_at)
    except ValueError:
        return True
    if stamped.tzinfo is None:
        stamped = stamped.replace(tzinfo=timezone.utc)
    return (now or datetime.now(timezone.utc)) - stamped > timedelta(days=max_age_days)