#!/usr/bin/env python3
"""A Ren'Py game through the CLI, Lua and the GUI.

usage: renpy_game_gate.py WOLFCE_DIR SDK [SDK...] [--report JSON]

Runs inside test/emulators/bios/Containerfile (tools/check-engines.sh) with
CAP_SYS_PTRACE. Each SDK is an official Ren'Py SDK unpacked from renpy.org;
it runs test/engines/renpy_game (store variables of each kind and a counter
that moves) under Xvfb. Wolf CE must find the interpreter and the store,
read the variables (wolfce-cli python, Lua pythonVariables), see the counter
move, write the float skin_tone in place, show the store in the Ren'Py /
Python browser and find skin_tone with the Appearance Finder
(gui_engines_smoke --renpy). Refused: a process without Python, a module
that is not there.
"""
import argparse
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import time

HERE = pathlib.Path(__file__).resolve().parent


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("wolfce", type=pathlib.Path, help="installed Wolf CE (bin/wolfce-cli, bin/gui_engines_smoke)")
    parser.add_argument("sdks", type=pathlib.Path, nargs="+")
    parser.add_argument("--report", type=pathlib.Path)
    args = parser.parse_args()
    cli = str(args.wolfce / "bin" / "wolfce-cli")
    results, failures = [], 0
    xvfb = subprocess.Popen(["Xvfb", ":6", "-screen", "0", "1024x768x24"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(1)

    def run(*argv, timeout=180):
        done = subprocess.run([cli, *map(str, argv)], capture_output=True, text=True, timeout=timeout)
        return done.returncode, done.stdout + done.stderr

    def variables(pid):
        code, out = run("python", pid, "store")
        found = {}
        for line in out.splitlines():
            m = re.match(r"^  (\S+)\s+(\S+)\s+(.*?)(?:  \(double at (0x[0-9a-f]+)\))?$", line)
            if m:
                found[m.group(1)] = (m.group(2), m.group(3).strip(), m.group(4))
        return code, out, found

    for sdk in args.sdks:
        name = sdk.name
        checks = {}

        def check(title, ok, detail=""):
            nonlocal failures
            checks[title] = bool(ok)
            print(f"  {name}: {title}: {'OK' if ok else 'FAILED'}", flush=True)
            if not ok:
                failures += 1
                if detail:
                    print(detail[-2500:], flush=True)

        work = pathlib.Path(tempfile.mkdtemp(prefix="wolfce-renpy-"))
        shutil.copytree(HERE / "engines" / "renpy_game", work / "game_dir")
        env = dict(os.environ, DISPLAY=":6", HOME=str(work), SDL_AUDIODRIVER="dummy")
        game = subprocess.Popen([str(sdk / "renpy.sh"), str(work / "game_dir")], env=env,
                                stdout=open(work / "renpy.log", "w"), stderr=subprocess.STDOUT)
        try:
            pid, found, out = None, {}, ""
            deadline = time.time() + 120
            while time.time() < deadline and game.poll() is None:
                time.sleep(3)
                listing = subprocess.run(["pgrep", "-f", f"{sdk}/lib/.*/renpy"], capture_output=True, text=True).stdout.split()
                pid = int(listing[0]) if listing else None
                if pid:
                    code, out, found = variables(pid)
                    if "frames" in found:
                        break
            want = {"money": ("int", "1234"), "affection": ("int", "7"), "has_key": ("bool", "True"),
                    "wolf_marker": ("int", "31337")}
            # Ren'Py 7 (Python 2) keeps the script's text as unicode objects.
            check("wolfce-cli python reads the store: ints, a string, a bool and a float",
                  all(found.get(k, ("", ""))[:2] == v for k, v in want.items()) and found.get("skin_tone", ("",))[0] == "float" and
                  found.get("hair_color", ("", ""))[:2] in (("str", "auburn"), ("unicode", "auburn")), out)
            first = int(found.get("frames", ("", "0"))[1] or 0)
            time.sleep(2)
            _, out2, later = variables(pid)
            check("a counter the game changes is read as it moves", int(later.get("frames", ("", "0"))[1] or 0) > first, out2)
            def logged(pattern, seconds=20):
                end = time.time() + seconds
                while time.time() < end:
                    if re.search(pattern, (work / "renpy.log").read_text(errors="replace"), re.M):
                        return True
                    time.sleep(0.3)
                return False
            code, out = run("python", pid, "store", "--set", "skin_tone", "0.25")
            check("wolfce-cli python --set changes the float in place and the game shows it (skin_tone 0.5 to 0.25)",
                  code == 0 and logged(r"^SKIN 0\.25$"), out)
            refused = run("python", pid, "store", "--set", "money", "5")
            _, _, kept = variables(pid)
            check("an int is refused with the reason (shared, immutable) and keeps its value",
                  refused[0] != 0 and "immutable" in refused[1] and kept.get("money", ("", ""))[1] == "1234", refused[1])
            lua = subprocess.run([cli, "lua", "-e",
                f"assert(openProcess({pid}))\nlocal names = {{}}\nfor _, m in ipairs(pythonModules()) do names[m.Name] = true end\n"
                "assert(names.store, 'no store')\nlocal v = {}\nfor _, x in ipairs(pythonVariables('store')) do v[x.Name] = x end\n"
                "assert(v.money.Value == '1234' and v.hair_color.Value == 'auburn' and v.skin_tone.Address, 'values')\n"
                "local ok, none = pcall(pythonVariables, 'no_such_module')\nassert(not ok or none == nil or #none == 0, 'missing module')\n"
                "assert(pythonSetValue('store', 'skin_tone', 0.75))\n"
                "local no, why = pythonSetValue('store', 'hair_color', 1)\n"
                "assert(no == nil and tostring(why):find('immutable'), tostring(why))\n"
                "print('LUA_OK')"], capture_output=True, text=True, timeout=300)
            check("Lua pythonModules and pythonVariables read the store, pythonSetValue changes the float (the game "
                  "shows it) and refuses a string", "LUA_OK" in lua.stdout and logged(r"^SKIN 0\.75$"), lua.stdout + lua.stderr)
            missing = run("python", pid, "no_such_module")
            sleeper = subprocess.Popen(["sleep", "30"])
            nopython = run("python", sleeper.pid)
            sleeper.kill()
            check("a module that is not there and a process without Python are refused",
                  missing[0] != 0 and nopython[0] != 0 and "no Python" in nopython[1], missing[1] + nopython[1])
            gui = subprocess.run([str(args.wolfce / "bin" / "gui_engines_smoke"), "--renpy", str(pid)], capture_output=True, text=True,
                                 timeout=600, env=dict(os.environ, QT_QPA_PLATFORM="offscreen",
                                          LD_LIBRARY_PATH=f"{args.wolfce / 'lib'}:{args.wolfce / 'lib64'}"))
            check("the Ren'Py / Python browser shows the store and the Appearance Finder finds and changes skin_tone",
                  gui.returncode == 0 and "RENPY_GUI OK" in gui.stdout, gui.stdout + gui.stderr)
        except Exception as error:
            check("the gate completes", False, repr(error))
        finally:
            game.kill()
            game.wait()
            subprocess.run(["pkill", "-f", f"{sdk}/lib/"], capture_output=True)
            shutil.rmtree(work, ignore_errors=True)
        results.append({"sdk": name, "checks": checks})
    xvfb.kill()
    if args.report:
        args.report.write_text(json.dumps(results, indent=2) + "\n")
    print("RENPY_GATE " + ("OK" if not failures else f"FAILED ({failures})"))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
