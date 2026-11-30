#!/usr/bin/env python3
"""Text contrast of Wolf CE's themes (gui/theme.cpp), by WCAG 2 ratio.

Reads the dark and light style sheets, the dark variants (crimson, midnight,
forest) and the accents from gui/theme.cpp, and for every rule that sets a text colour checks it against
that rule's background (or the window's, for a rule without one). Text must
reach 4.5:1; disabled controls are exempt (WCAG 1.4.3), but are listed when
under 3:1. Exit status 1 when a text pair is under 4.5:1.

usage: tools/check-contrast.py [--all]   (--all lists every pair)
"""
import pathlib
import re
import sys

SOURCE = pathlib.Path(__file__).resolve().parent.parent / "gui" / "theme.cpp"


def luminance(hex_color):
    rgb = [int(hex_color[i:i + 2], 16) / 255 for i in (1, 3, 5)]
    lin = [c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4 for c in rgb]
    return 0.2126 * lin[0] + 0.7152 * lin[1] + 0.0722 * lin[2]


def ratio(a, b):
    la, lb = sorted((luminance(a), luminance(b)), reverse=True)
    return (la + 0.05) / (lb + 0.05)


def sheets(text):
    out = {}
    for name in ("kDarkStyleSheet", "kLightStyleSheet"):
        m = re.search(name + r' = R"\((.*?)\)";', text, re.S)
        out[name] = m.group(1)
    subs = {}
    for key, dark, light in re.findall(r'qss\.replace\("%(\w+)%", dark \? "(#\w+)" : "(#\w+)"\)', text):
        subs[key] = (dark, light)
    # The dark variants (k<Name>Map) and the accents (kAccents), as applyTheme() uses them.
    maps = {"dark": {}}
    for name, body in re.findall(r"static const ColorMap k(\w+)Map\[\] = \{(.*?)\n\};", text, re.S):
        maps[name.lower()] = dict(re.findall(r'\{"(#[0-9a-fA-F]{6})", "(#[0-9a-fA-F]{6})"\}', body))
    accents = re.findall(r'\{"(\w+)", "(#[0-9a-fA-F]{6})", "(#[0-9a-fA-F]{6})"\}', text)
    themes = {}
    for theme in list(maps) + ["light"]:
        src, idx = ("kLightStyleSheet", 1) if theme == "light" else ("kDarkStyleSheet", 0)
        for accent_name, accent_dark, accent_light in [("", None, None)] + accents:
            qss = out[src]
            for key, pair in subs.items():
                qss = qss.replace(f"%{key}%", pair[idx])
            swaps = dict(maps.get(theme, {}))
            if accent_name:
                swapped = lambda c: swaps.get(c, c)
                if theme == "light":
                    a = accent_light
                    accent_swaps = {"#2f6fed": a, "#4a7fe0": mix(a, "#ffffff", 0.15), "#2258c9": mix(a, "#000000", 0.15),
                                    "#dbe8fd": mix(a, "#ffffff", 0.83), "#e4ecfb": mix(a, "#ffffff", 0.87),
                                    "#cfe0fb": mix(a, "#ffffff", 0.78), "#f0f5ff": mix(a, "#ffffff", 0.93),
                                    "#dfeafc": mix(a, "#ffffff", 0.85), "#c3d3f5": mix(a, "#ffffff", 0.72)}
                else:
                    a = accent_dark
                    accent_swaps = {swapped("#89b4fa"): a, swapped("#a6c8ff"): mix(a, "#ffffff", 0.25),
                                    swapped("#74a0e8"): mix(a, "#000000", 0.2), swapped("#3a4463"): mix(a, swapped("#1e1e2e"), 0.7)}
                if swaps:
                    swaps = {k: accent_swaps.get(v, v) for k, v in swaps.items()}
                else:
                    swaps = accent_swaps
            qss = re.sub(r"#[0-9a-fA-F]{6}\b", lambda m: swaps.get(m.group(0).lower(), m.group(0)), qss)
            themes[theme + ("+" + accent_name if accent_name else "")] = qss
    return themes


def mix(a, b, t):
    """a moved toward b by t, per channel, halves rounded up (mixColor in theme.cpp)."""
    import math
    ca = [int(a[i:i + 2], 16) for i in (1, 3, 5)]
    cb = [int(b[i:i + 2], 16) for i in (1, 3, 5)]
    return "#" + "".join(f"{math.floor(x + (y - x) * t + 0.5):02x}" for x, y in zip(ca, cb))


def rules(qss):
    for selector, body in re.findall(r"([^{}]+)\{([^{}]*)\}", qss):
        props = dict((k.strip(), v.strip()) for k, v in re.findall(r"([\w-]+)\s*:\s*([^;]+);?", body))
        yield " ".join(selector.split()), props


def color_of(value):
    m = re.match(r"(#[0-9a-fA-F]{6})\b", value or "")
    return m.group(1) if m else None


def main():
    show_all = "--all" in sys.argv
    failures = 0
    for theme, qss in sheets(SOURCE.read_text()).items():
        window = None
        for selector, props in rules(qss):
            if selector.split(",")[0].split()[-1:] == ["QWidget"] and color_of(props.get("background-color")):
                window = window or color_of(props.get("background-color"))
        for selector, props in rules(qss):
            fg = color_of(props.get("color"))
            if not fg:
                continue
            bg = color_of(props.get("background-color") or props.get("background")) or window
            r = ratio(fg, bg)
            disabled = ":disabled" in selector
            bad = r < (3.0 if disabled else 4.5)
            if bad and not disabled:
                failures += 1
            if bad or show_all:
                note = "disabled, exempt" if disabled else "UNDER 4.5"
                print(f"{theme:16} {r:5.2f}  {fg} on {bg}  {selector}" + (f"  ({note})" if bad else ""))
    print("CONTRAST " + ("OK" if not failures else f"FAILED ({failures})"))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
