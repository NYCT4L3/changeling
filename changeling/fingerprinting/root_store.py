"""
The trusted root list: the ONE place the public root store enters.

The roots come from the `certifi` package (Mozilla's list, repackaged), a
dependency rather than a file we ship, so the list stays current through an
ordinary `pip install -U certifi` without a release of this project.

This is outside knowledge in the core path, the second piece after
detection/os_stack_table.py, and it is kept just as narrow: `certifi` is
imported in this module and nowhere else (tests/test_root_store.py scans
for that), and this module imports nothing from storage, reference or
explanation. The path builder (cert_chain.py) only ever sees the resulting
`RootStore`; it does not know where the roots came from.

What the caller must know about the list:
  - It is TODAY's list. certifi's version is its date ("2026.07.22"), and
    it is recorded on every flow that gets a chain result (and so in the
    audit log, database and report), because two machines with different
    certifi versions can honestly disagree about the same capture.
  - consistency.check_certificate_chains_to_trusted_root judges a failure
    only when the capture is within a year of that date. When the date
    cannot be read from the version, failures are not judged at all.
  - `load()` returns None when certifi is missing or its file cannot be
    read or parsed. Nothing raises: every flow is then simply left without
    a chain result ("not judged"), and every command keeps working.
"""

import datetime
import re
import warnings
from typing import Optional

from cryptography import x509

from changeling.fingerprinting.cert_chain import RootStore

_VERSION_DATE = re.compile(r"(\d{4})\.(\d{1,2})\.(\d{1,2})(?:\.\d+)?")

_PEM_BLOCK = re.compile(rb"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", re.DOTALL)

_loaded = False
_store: Optional[RootStore] = None


def version_date(version) -> Optional[datetime.date]:
    """certifi's version as a date: "2026.07.22" (a same-day second release
    is "2026.07.22.1"). Anything else gives None -- never a guess, because
    this date decides whether a chain failure is judged."""
    if not isinstance(version, str):
        return None
    match = _VERSION_DATE.fullmatch(version)
    if match is None:
        return None
    try:
        return datetime.date(int(match.group(1)), int(match.group(2)), int(match.group(3)))
    except ValueError:
        return None


def _read() -> Optional[RootStore]:
    try:
        import certifi
    except ImportError:
        return None
    try:
        with open(certifi.where(), "rb") as handle:
            text = handle.read()
    except Exception:           # unreadable or missing file
        return None
    # One certificate at a time, so one root the library refuses does not
    # lose the other ~120 and silently switch the check off. (The real list
    # holds a root with a non-positive serial number, which `cryptography`
    # warns it will reject in a future release.) Its warnings are silenced
    # here: they are about the public roots, nothing the user can act on.
    certificates = []
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        for block in _PEM_BLOCK.findall(text):
            try:
                certificates.append(x509.load_pem_x509_certificate(block))
            except Exception:
                continue
    if not certificates:
        return None
    version = getattr(certifi, "__version__", None)
    version = version if isinstance(version, str) else None
    return RootStore.from_certificates(certificates, version=version, date=version_date(version))


def load() -> Optional[RootStore]:
    """The root store, read once per process (about 120 certificates).
    None when certifi is not installed or its bundle cannot be read."""
    global _loaded, _store
    if not _loaded:
        _store = _read()
        _loaded = True
    return _store


def reset_cache() -> None:
    """Forget the cached store (tests; or after upgrading certifi in-process)."""
    global _loaded, _store
    _loaded, _store = False, None
