#!/usr/bin/env python3
"""
WCAG 2.1 AA contrast check for the GUI's four themes (changeling/gui/static/theme.css).

  python scripts/check_contrast.py            exit 0 = every pair passes, 1 = failures printed

Rules (spec section 2: every theme's text and status colours pass AA):
  * text tokens on --bg and --panel                     >= 4.5  (1.4.3 normal text)
  * --fail-fg on --fail-bg (Matrix-style inverted fail)  >= 4.5
  * chart fills on --panel                               >= 3.0  (1.4.11 non-text contrast)
Only #rrggbb values are understood; the token blocks are
`:root, :root[data-theme="dark"] {...}` and `:root[data-theme="<name>"] {...}`.
"""

import re
import sys
from pathlib import Path

CSS = Path(__file__).resolve().parents[1] / "changeling" / "gui" / "static" / "theme.css"
TEXT_TOKENS = ("--text", "--muted", "--accent", "--ok-text", "--warn-text", "--bad-text", "--unk-text")
FILL_TOKENS = ("--ok", "--warn", "--bad", "--unk", "--mag")
_BLOCK = re.compile(r'((?::root(?:\[data-theme="[a-z]+"\])?\s*,?\s*)+)\{([^}]*)\}')
_THEME = re.compile(r'\[data-theme="([a-z]+)"\]')
_DECL = re.compile(r"(--[a-z0-9-]+)\s*:\s*([^;]+);")


def parse_themes(css_text: str) -> dict[str, dict[str, str]]:
    """theme -> {token: value}, from blocks whose selector names a data-theme
    (later blocks for the same theme add to / override earlier ones)."""
    themes: dict[str, dict[str, str]] = {}
    for selector, body in _BLOCK.findall(css_text):
        names = _THEME.findall(selector)
        if not names:
            continue
        tokens = {k: v.strip() for k, v in _DECL.findall(body)}
        for name in names:
            themes.setdefault(name, {}).update(tokens)
    return themes


def _luminance(hex_color: str) -> float:
    h = hex_color.lstrip("#")
    channels = [int(h[i:i + 2], 16) / 255 for i in (0, 2, 4)]
    lin = [c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4 for c in channels]
    return 0.2126 * lin[0] + 0.7152 * lin[1] + 0.0722 * lin[2]


def contrast(hex_a: str, hex_b: str) -> float:
    la, lb = sorted((_luminance(hex_a), _luminance(hex_b)), reverse=True)
    return (la + 0.05) / (lb + 0.05)


def failures(themes: dict[str, dict[str, str]]) -> list[str]:
    out = []

    def need(theme, fg, bg, minimum):
        t = themes[theme]
        if fg not in t or bg not in t:
            out.append(f"{theme}: missing {fg if fg not in t else bg}")
            return
        ratio = contrast(t[fg], t[bg])
        if ratio < minimum:
            out.append(f"{theme}: {fg} {t[fg]} on {bg} {t[bg]} = {ratio:.2f} < {minimum}")

    for theme in sorted(themes):
        for fg in TEXT_TOKENS:
            need(theme, fg, "--bg", 4.5)
            need(theme, fg, "--panel", 4.5)
        need(theme, "--fail-fg", "--fail-bg", 4.5)
        for fill in FILL_TOKENS:
            need(theme, fill, "--panel", 3.0)
    return out


def main() -> int:
    problems = failures(parse_themes(CSS.read_text(encoding="utf-8")))
    for line in problems:
        print(line)
    print("all themes pass WCAG AA" if not problems else f"{len(problems)} contrast failure(s)")
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
