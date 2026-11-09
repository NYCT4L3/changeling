"""
OS-vs-stack knowledge table -- the ONE place the core detection path uses
outside knowledge, and why that is not "a fingerprint database".

What it is. A short, hand-written, versioned list of PUBLIC facts about which
operating system produces a given network-stack trait:
  - the TCP SYN option layout each OS kernel emits (JA4T part b),
  - the initial IP TTL each OS family starts at,
  - the OS token a User-Agent header uses for its claimed platform,
  - TLS client stacks that exist on only ONE OS family.
check_client_os_consistent_across_layers (consistency.py) uses it to turn a
fact from one layer into an OS family, so two layers of the SAME flow can be
compared: "the TCP stack is Linux, but the User-Agent / TLS stack claims an
Apple or Windows client". That is how a well-built impersonator (e.g.
curl-impersonate: a perfect browser ClientHello sent from a Linux box) shows
up -- the TLS layer is copied, the kernel's TCP layer is not.

Why this is not a database (the boundary the project defends):
  - It's code, reviewed like code: ~a dozen entries, each with a source.
    Nothing is learned, collected or updated from observed traffic, and the
    results database (changeling/storage) never feeds it.
  - It describes OPERATING SYSTEMS, not clients. It never says "this JA4 is
    Chrome, so it's genuine"; a flow is never judged by resemblance to stored
    examples. The question stays "do this flow's layers agree?" -- the table
    only translates each layer into a comparable OS family.
  - It can only ADD evidence, never invent it: a trait not in the table maps
    to "unknown" and the check is inapplicable (no pass, no fail). A missing
    or outdated entry costs detection, never a false alarm.
  - It's kept deliberately narrow. A trait is listed only if one OS family
    owns it. E.g. FoxIO lists the Windows WinINET (SChannel) TLS 1.2 JA4
    t12d190800_d83cc789557e_7af1ed941c26 -- and the IDENTICAL value for Go's
    TLS library, so "SChannel => Windows" would misfire on every Go client on
    Linux. Chrome/Firefox hellos run on every OS, so they carry no OS
    information and are not listed.

Sources (all FoxIO, `ja4plus-mapping.csv`, github.com/FoxIO-LLC/ja4, read
2026-11-04; JA4+ values are under the FoxIO License 1.1, see
tests/data/foxio_ja4/LICENSE-JA4PLUS):
  JA4T  Windows 10        64240_2-1-3-1-1-4_1460_8
        Ubuntu 22.04      65535_2-4-8-1-3_1460_8
        WSL Ubuntu 22.04  64240_2-4-8-1-3_1460_7
        AWS Linux 2       62727_2-4-8-1-3_8961_7
        Mac OSX/iPhone    65535_2-1-3-1-1-8-4-0-0_1460_6
  JA4   Safari            t13d2014h2_a09f3c656075_14788d8d241b (+ the "i" no-SNI variant)
Only the option LAYOUT (part b) is used from JA4T: window size and MSS change
with the network path (VPN, PPPoE, MSS clamping), the option order is set by
the kernel. Initial TTLs: 64 Linux/Android/macOS/iOS, 128 Windows (the
long-standing OS defaults, also in consistency.COMMON_INITIAL_TTLS).

Known legitimate disagreements (why the check is moderate, never critical):
  - Browsers that lie about their platform on purpose: Tor Browser and
    Firefox with privacy.resistFingerprinting report "Windows" on every OS.
  - A proxy/VPN/carrier box that terminates TCP for the client: the TCP layer
    is then the middlebox's, not the client's (the TLS layer still is).
  - Someone who changed their kernel's TTL (sysctl) -- conflicting TTL band
    and option layout make the TCP OS "unknown" rather than a guess here; the
    conflict itself is its own (minor) warning sign,
    consistency.check_tcp_options_match_ttl.
"""

import re
from typing import Optional

WINDOWS = "windows"
LINUX = "linux"      # incl. Android, ChromeOS, WSL2 (Linux kernel TCP stack)
APPLE = "apple"      # macOS, iOS, iPadOS (XNU kernel TCP stack)

# JA4T part b (TCP option kinds, in order) -> OS family.
TCP_OPTION_LAYOUTS: dict[str, str] = {
    "2-1-3-1-1-4": WINDOWS,          # MSS, NOP, WS, NOP, NOP, SACK-permitted
    "2-4-8-1-3": LINUX,              # MSS, SACK-permitted, Timestamps, NOP, WS
    "2-1-3-1-1-8-4-0-0": APPLE,      # MSS, NOP, WS, NOP, NOP, Timestamps, SACK-permitted, EOL, EOL
}

# Initial TTL -> the OS families that start there.
INITIAL_TTL_FAMILIES: dict[int, frozenset[str]] = {
    64: frozenset({LINUX, APPLE}),
    128: frozenset({WINDOWS}),
}

# User-Agent platform token -> OS family. Whole-word, case-insensitive
# matches, checked IN ORDER: Android UAs also say "Linux", and iPadOS Safari
# says "Macintosh" (still Apple). Whole words matter: "Microsoft NCSI" (the
# Windows connectivity probe) contains "cros", which is ChromeOS's token.
USER_AGENT_PLATFORMS: tuple[tuple[str, str], ...] = (
    ("android", LINUX),
    ("iphone", APPLE),
    ("ipad", APPLE),
    ("macintosh", APPLE),
    ("mac os x", APPLE),
    ("windows nt", WINDOWS),
    ("cros", LINUX),
    ("x11; linux", LINUX),
    ("linux x86_64", LINUX),
)
_UA_PATTERNS = tuple((re.compile(r"\b" + re.escape(token) + r"\b", re.IGNORECASE), family)
                     for token, family in USER_AGENT_PLATFORMS)

# JA4 part b (sorted cipher-suite hash) of TLS stacks that ship on one OS
# family only -> (family, stack name).
SINGLE_OS_TLS_STACKS: dict[str, tuple[str, str]] = {
    "a09f3c656075": (APPLE, "Safari / Apple network stack"),
}


def initial_ttl(observed: int) -> Optional[int]:
    """The OS default a packet started from, given the TTL it arrived with
    (the smallest default at or above it). Above 128 -> 255, which is
    network gear / Solaris, not a client OS this table knows."""
    for start in (64, 128, 255):
        if observed <= start:
            return start
    return None


def tcp_options_vs_ttl(ja4t: Optional[str], ttls: Optional[list[int]]) -> Optional[tuple[str, int, frozenset[str]]]:
    """(OS family of the SYN option layout, initial TTL, OS families of that
    TTL) -- or None when either half is unknown (no JA4T, layout not in the
    table, no TTL, or a 255 start). Both halves are written by the same
    kernel, so they normally agree; consistency.check_tcp_options_match_ttl
    flags it when they don't."""
    if not ja4t or not ttls:
        return None
    parts = ja4t.split("_")
    family = TCP_OPTION_LAYOUTS.get(parts[1]) if len(parts) > 1 else None
    start = initial_ttl(max(ttls))
    band = INITIAL_TTL_FAMILIES.get(start) if start else None
    if family is None or band is None:
        return None
    return family, start, band


def tcp_os_family(ja4t: Optional[str], ttls: Optional[list[int]]) -> tuple[Optional[frozenset[str]], str]:
    """The OS family/families the client's TCP/IP stack belongs to, plus how
    it was decided. TCP: the option layout, corroborated by the TTL band when
    there is one. UDP (QUIC, no SYN): the TTL band alone, which separates
    Windows from Linux/Apple but not Linux from Apple. (None, why) when the
    stack isn't in the table or the two signals disagree."""
    band = None
    if ttls:
        start = initial_ttl(max(ttls))
        band = INITIAL_TTL_FAMILIES.get(start) if start else None
    layout_family = None
    if ja4t:
        parts = ja4t.split("_")
        layout = parts[1] if len(parts) > 1 else ""
        layout_family = TCP_OPTION_LAYOUTS.get(layout)
        if layout_family is None:
            return None, f"TCP option layout {layout!r} is not in the OS table"
    if layout_family and band is not None and layout_family not in band:
        return None, (f"TCP option layout says {layout_family} but initial TTL {initial_ttl(max(ttls))} "
                      f"says {'/'.join(sorted(band))}; not guessing")
    if layout_family:
        return frozenset({layout_family}), "TCP SYN option layout" + (" + TTL band" if band else "")
    if band is not None:
        return band, f"initial TTL {initial_ttl(max(ttls))}"
    return None, "no TCP SYN signature or TTL the OS table knows"


def user_agent_os_family(user_agent: Optional[str]) -> Optional[str]:
    if not user_agent:
        return None
    for pattern, family in _UA_PATTERNS:
        if pattern.search(user_agent):
            return family
    return None


def tls_stack_os_family(ja4: Optional[str]) -> Optional[tuple[str, str]]:
    """(family, stack name) when this ClientHello's cipher list belongs to a
    TLS stack that exists on one OS family only; None otherwise (including
    every cross-platform browser)."""
    if not ja4:
        return None
    parts = ja4.split("_")
    return SINGLE_OS_TLS_STACKS.get(parts[1]) if len(parts) == 3 else None
