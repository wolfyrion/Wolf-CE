#!/usr/bin/env python3
"""Drive a private X display (default :7; XD_DISPLAY picks another): used for
recordings and by tools/check-gui-asan.sh (test/gui_asan/game.sh).

Commands (several may be chained with ' ; '):
  shot FILE [scale]         save a PNG of the whole screen
  move X Y [secs]           glide the pointer to X,Y
  click X Y [button]        glide there and click
  dclick X Y                double click
  rclick X Y                right click
  drag X1 Y1 X2 Y2          drag with the left button
  scroll X Y N              wheel N steps (negative = up)
  type TEXT                 type text like a person
  key COMBO                 e.g. ctrl+alt+shift+1, Return, Tab
  sleep SECS
  wins                      list top-level windows with name and geometry
  place NAME X Y W H        move/resize the first window whose title contains NAME
  raise NAME                raise that window and focus it
  bg FILE                   paint FILE (1920x1080 PNG) as the root background
"""
import math
import os
import random
import subprocess
import sys
import time

from Xlib import X, XK, display
from Xlib.ext import xtest

DISP = os.environ.get("XD_DISPLAY", ":7")
d = display.Display(DISP)
root = d.screen().root


def pointer():
    p = root.query_pointer()
    return p.root_x, p.root_y


def glide(x, y, secs=None):
    x0, y0 = pointer()
    dist = math.hypot(x - x0, y - y0)
    if secs is None:
        secs = min(0.55, 0.12 + dist / 2600)
    steps = max(2, int(secs * 90))
    for i in range(1, steps + 1):
        t = i / steps
        e = t * t * (3 - 2 * t)
        xtest.fake_input(d, X.MotionNotify, x=int(x0 + (x - x0) * e), y=int(y0 + (y - y0) * e))
        d.sync()
        time.sleep(secs / steps)


def button(b, down):
    xtest.fake_input(d, X.ButtonPress if down else X.ButtonRelease, b)
    d.sync()


def click(x, y, b=1, n=1):
    glide(x, y)
    time.sleep(0.06)
    for _ in range(n):
        button(b, True)
        time.sleep(0.04)
        button(b, False)
        time.sleep(0.07)


SHIFTED = '~!@#$%^&*()_+{}|:"<>?'
NAMES = {
    " ": "space", "\n": "Return", "\t": "Tab", "-": "minus", "=": "equal", "[": "bracketleft",
    "]": "bracketright", "\\": "backslash", ";": "semicolon", "'": "apostrophe", ",": "comma",
    ".": "period", "/": "slash", "`": "grave", "~": "asciitilde", "!": "exclam", "@": "at",
    "#": "numbersign", "$": "dollar", "%": "percent", "^": "asciicircum", "&": "ampersand",
    "*": "asterisk", "(": "parenleft", ")": "parenright", "_": "underscore", "+": "plus",
    "{": "braceleft", "}": "braceright", "|": "bar", ":": "colon", '"': "quotedbl",
    "<": "less", ">": "greater", "?": "question",
}
MODS = {"ctrl": "Control_L", "control": "Control_L", "alt": "Alt_L", "shift": "Shift_L",
        "super": "Super_L", "meta": "Super_L"}


def keycode(name):
    ks = XK.string_to_keysym(name)
    if ks == 0 and len(name) == 1:
        ks = ord(name)
    kc = d.keysym_to_keycode(ks)
    if kc == 0:
        raise SystemExit(f"no keycode for {name!r}")
    return kc, ks


def needs_shift(kc, ks):
    return d.keycode_to_keysym(kc, 0) != ks and d.keycode_to_keysym(kc, 1) == ks


def press_combo(combo):
    parts = combo.split("+") if combo != "+" else ["plus"]
    mods = [MODS[p.lower()] for p in parts[:-1]]
    main = parts[-1]
    kc, ks = keycode(main)
    held = [keycode(m)[0] for m in mods]
    if needs_shift(kc, ks) and keycode("Shift_L")[0] not in held:
        held.append(keycode("Shift_L")[0])
    for m in held:
        xtest.fake_input(d, X.KeyPress, m)
    xtest.fake_input(d, X.KeyPress, kc)
    d.sync()
    time.sleep(0.03)
    xtest.fake_input(d, X.KeyRelease, kc)
    for m in reversed(held):
        xtest.fake_input(d, X.KeyRelease, m)
    d.sync()


def type_text(text):
    for ch in text:
        if ch.isalnum() and ch.isascii():
            press_combo(ch)
        else:
            press_combo(NAMES.get(ch, ch))
        time.sleep(random.uniform(0.035, 0.085))


def windows():
    out = []
    for w in root.query_tree().children:
        try:
            a = w.get_attributes()
            if a.map_state != X.IsViewable:
                continue
            g = w.get_geometry()
            name = w.get_wm_name() or ""
            if not name:
                nm = w.get_full_property(d.intern_atom("_NET_WM_NAME"), d.intern_atom("UTF8_STRING"))
                name = nm.value.decode() if nm else ""
            out.append((w, name, g.x, g.y, g.width, g.height))
        except Exception:
            pass
    return out


def find(name):
    exact = name.startswith("=")
    for w, n, *_ in reversed(windows()):
        if (n == name[1:]) if exact else (name.lower() in n.lower()):
            return w
    raise SystemExit(f"no window {name!r}")


def shot(path, scale=1.0):
    vf = [] if float(scale) == 1.0 else ["-vf", f"scale=iw*{scale}:-1"]
    subprocess.run(["ffmpeg", "-v", "error", "-y", "-f", "x11grab", "-draw_mouse", "1",
                    "-video_size", "1920x1080", "-i", DISP, "-frames:v", "1", *vf, path], check=True)


def bg(path):
    from PIL import Image
    im = Image.open(path).convert("RGB").resize((1920, 1080))
    pm = root.create_pixmap(1920, 1080, d.screen().root_depth)
    gc = pm.create_gc()
    data = im.tobytes("raw", "BGRX")
    rows = 30
    for y in range(0, 1080, rows):
        chunk = data[y * 1920 * 4:(y + rows) * 1920 * 4]
        pm.put_image(gc, 0, y, 1920, min(rows, 1080 - y), X.ZPixmap, 24, 0, chunk)
    root.change_attributes(background_pixmap=pm)
    root.clear_area()
    d.sync()


def run(cmd):
    a = cmd.split()
    if not a:
        return
    c = a[0]
    if c == "shot":
        shot(a[1], a[2] if len(a) > 2 else 1.0)
    elif c == "move":
        glide(int(a[1]), int(a[2]), float(a[3]) if len(a) > 3 else None)
    elif c == "click":
        click(int(a[1]), int(a[2]), int(a[3]) if len(a) > 3 else 1)
    elif c == "dclick":
        click(int(a[1]), int(a[2]), 1, 2)
    elif c == "rclick":
        click(int(a[1]), int(a[2]), 3)
    elif c == "drag":
        glide(int(a[1]), int(a[2]))
        button(1, True)
        glide(int(a[3]), int(a[4]), 0.6)
        button(1, False)
    elif c == "scroll":
        glide(int(a[1]), int(a[2]))
        n = int(a[3])
        b = 5 if n > 0 else 4
        for _ in range(abs(n)):
            button(b, True)
            button(b, False)
            time.sleep(0.05)
    elif c == "type":
        type_text(cmd.split(" ", 1)[1])
    elif c == "key":
        press_combo(a[1])
    elif c == "hold":
        kc = keycode(a[1])[0]
        xtest.fake_input(d, X.KeyPress, kc)
        d.sync()
        time.sleep(float(a[2]))
        xtest.fake_input(d, X.KeyRelease, kc)
        d.sync()
    elif c == "sleep":
        time.sleep(float(a[1]))
    elif c == "wins":
        for w, n, x, y, ww, hh in windows():
            print(hex(w.id), repr(n), x, y, ww, hh)
    elif c == "place":
        w = find(a[1].replace("_", " "))
        w.configure(x=int(a[2]), y=int(a[3]), width=int(a[4]), height=int(a[5]))
        d.sync()
    elif c == "border":
        w = find(a[1].replace("_", " "))
        w.change_attributes(border_pixel=int(a[3], 16) if len(a) > 3 else 0x8a8a8a)
        w.configure(border_width=int(a[2]))
        d.sync()
    elif c == "raise":
        w = find(a[1].replace("_", " "))
        w.configure(stack_mode=X.Above)
        w.set_input_focus(X.RevertToParent, X.CurrentTime)
        d.sync()
    elif c == "top":
        w = find(a[1].replace("_", " "))
        w.configure(stack_mode=X.Above)
        d.sync()
    elif c == "focus":
        w = find(a[1].replace("_", " "))
        w.set_input_focus(X.RevertToParent, X.CurrentTime)
        d.sync()
    elif c == "close":
        from Xlib.protocol import event
        w = find(a[1].replace("_", " "))
        proto = d.intern_atom("WM_PROTOCOLS")
        ev = event.ClientMessage(window=w, client_type=proto,
                                 data=(32, [d.intern_atom("WM_DELETE_WINDOW"), X.CurrentTime, 0, 0, 0]))
        w.send_event(ev)
        d.sync()
    elif c == "pid":
        w = find(a[1].replace("_", " "))
        p = w.get_full_property(d.intern_atom("_NET_WM_PID"), 0)
        print(p.value[0] if p else 0)
    elif c == "bg":
        bg(a[1])
    else:
        raise SystemExit(f"unknown command {c}")


if __name__ == "__main__":
    for part in " ".join(sys.argv[1:]).split(" ; "):
        run(part.strip())
