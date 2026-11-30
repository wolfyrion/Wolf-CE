#!/usr/bin/env python3
"""Console RAM in the emulators of consoles that need a BIOS or firmware.

usage: bios_emulator_gate.py WOLFCE_CLI EMULATORS PROGRAMS [--report JSON]

Runs inside test/emulators/bios/Containerfile (tools/check-bios-emulators.sh)
with CAP_SYS_PTRACE. EMULATORS holds each emulator's official Linux build,
unpacked; PROGRAMS the test programs of test/bios_emulator_programs.py. No
BIOS, firmware, keys or games are used, so most emulators are checked on
their own startup: Wolf CE must recognize the emulator, and where it keeps
the console's RAM from startup, find it and read and write it by console
address. Dolphin boots wolfce.dol without the console's IPL, so there the
program's marker, counter and copied byte are checked by console address.
"""
import argparse
import json
import os
import pathlib
import subprocess
import sys
import time


def cli(tool, *args):
    done = subprocess.run([tool, "console-ram", *map(str, args)], capture_output=True, text=True, timeout=60)
    return done.returncode, (done.stdout + done.stderr).strip()


def number(text):
    word = text.split()[0] if text.split() else ""
    try:
        return int(word, 0)
    except ValueError:
        return None


# name, command (relative to EMULATORS), library folder, what console-ram must say
CASES = [
    ("duckstation", ["x-duckstation/usr/bin/duckstation-qt"], "x-duckstation/usr/lib", "PlayStation RAM: console 0x80000000"),
    ("pcsx2", ["x-pcsx2/usr/bin/pcsx2-qt"], "x-pcsx2/usr/lib", "PlayStation 2 EE RAM: console 0x0-0x1ffffff"),
    ("rpcs3", ["x-rpcs3/usr/bin/rpcs3"], "x-rpcs3/usr/lib", "PlayStation 3 main memory: console 0x0"),
    ("cemu", ["x-cemu/usr/bin/Cemu"], "x-cemu/usr/lib", "Cemu has no console memory until a game runs"),
    ("xemu", ["x-xemu/usr/bin/xemu"], "x-xemu/usr/lib", "xemu (Xbox): Wolf CE recognizes it"),
    ("azahar", ["x-azahar/usr/bin/azahar", "{programs}/wolfce.3dsx"], "x-azahar/usr/lib", "Nintendo 3DS FCRAM (physical addresses): console 0x20000000"),
    ("eden", ["x-eden/shared/bin/eden"], "x-eden/shared/lib", "Nintendo Switch DRAM: console 0x80000000"),
    ("dolphin", ["/usr/bin/dolphin-emu", "-b", "-v", "Null", "-e", "{programs}/wolfce.dol"], None,
     "GameCube / Wii MEM1: console 0x80000000-0x817fffff"),
]
# Where a value can be written and read back at startup (an address no
# emulator uses before a game runs).
SCRATCH = {"duckstation": 0x801FF000, "pcsx2": 0x01FFF000, "eden": 0x80001000}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("cli")
    parser.add_argument("emulators")
    parser.add_argument("programs")
    parser.add_argument("--report")
    parser.add_argument("--only", nargs="*")
    args = parser.parse_args()
    emulators = pathlib.Path(args.emulators)
    home = pathlib.Path("/tmp/bios-home")
    home.mkdir(exist_ok=True)
    xvfb = subprocess.Popen(["Xvfb", ":7", "-screen", "0", "1280x800x24"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(1)
    results, failed = [], 0
    for name, command, libs, expect in CASES:
        if args.only and name not in args.only:
            continue
        argv = [part.format(programs=args.programs) for part in command]
        if not argv[0].startswith("/"):
            argv[0] = str(emulators / argv[0])
        if not pathlib.Path(argv[0]).exists():
            results.append({"emulator": name, "ok": False, "detail": "not unpacked"})
            failed += 1
            print(f"  {name}: FAILED (not unpacked)")
            continue
        env = dict(os.environ, DISPLAY=":7", HOME=str(home), QT_QPA_PLATFORM="xcb", LIBGL_ALWAYS_SOFTWARE="1")
        if libs:
            env["LD_LIBRARY_PATH"] = str(emulators / libs)
        log = open(f"/tmp/{name}.log", "w")
        game = subprocess.Popen(argv, env=env, stdout=log, stderr=subprocess.STDOUT)
        detail, ok = "", False
        try:
            deadline = time.time() + 40
            out = ""
            while time.time() < deadline and game.poll() is None:
                time.sleep(2)
                code, out = cli(args.cli, game.pid)
                if expect in out:
                    break
            ok = expect in out
            detail = out.splitlines()[0] if out else "no answer"
            if ok and name in SCRATCH:
                at = SCRATCH[name]
                w, _ = cli(args.cli, game.pid, "write", hex(at), "0x1234ABCD", "u32")
                r, back = cli(args.cli, game.pid, "read", hex(at), "u32")
                ok = w == 0 and r == 0 and number(back) == 0x1234ABCD
                detail += f"; write and read back at {hex(at)}: {back}"
            if ok and name == "dolphin":
                _, marker = cli(args.cli, game.pid, "read", "0x80100000", "u32")
                _, first = cli(args.cli, game.pid, "read", "0x80100004", "u32")
                time.sleep(0.5)
                _, later = cli(args.cli, game.pid, "read", "0x80100004", "u32")
                cli(args.cli, game.pid, "write", "0x80100010", "0x7b", "u8")
                time.sleep(0.5)
                _, copied = cli(args.cli, game.pid, "read", "0x80100018", "u8")
                outside, _ = cli(args.cli, game.pid, "read", "0x81800000", "u32")
                ok = (number(marker) == 0x5A5A1234 and number(later) != number(first) and number(copied) == 0x7B and
                      outside != 0)
                detail += f"; marker {marker}, counter {first} -> {later}, copied {copied}"
                # Gecko codes on the running program, in spare RAM: a 32-bit write, a 16-bit fill, and a
                # condition on the marker that holds (and one that does not) until the terminator.
                def read(at, kind):
                    return number(cli(args.cli, game.pid, "read", hex(at), kind)[1])
                cli(args.cli, game.pid, "write", "0x80100060", "0", "u32")
                cli(args.cli, game.pid, "write", "0x80100070", "0", "u32")
                c1, _ = cli(args.cli, game.pid, "cheat", "04100060 00000077+02100064 0002ABCD")
                _, held = cli(args.cli, game.pid, "cheat", "20100000 00000000+04100070 00000055+E0000000 80008000")
                back = read(0x80100070, "u32")
                c2, _ = cli(args.cli, game.pid, "cheat", "20100000 5A5A1234+04100070 00000099+E0000000 80008000")
                gecko = (c1 == 0 and read(0x80100060, "u32") == 0x77 and
                         [read(0x80100064 + 2 * i, "u16") for i in range(3)] == [0xABCD] * 3 and
                         "not written" in held and back == 0 and c2 == 0 and read(0x80100070, "u32") == 0x99)
                detail += f"; Gecko codes {'applied' if gecko else 'FAILED'}"
                # The AI agents' tools on the same program.
                lines = ['{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}']
                calls = [("attach", {"target": str(game.pid)}), ("console_ram", {}),
                         ("console_scan", {"value": "0x5A5A1234", "type": "u32"}),
                         ("console_cheat", {"code": "04100078 00000042", "apply": True}),
                         ("console_read", {"address": "80100078", "type": "u32"})]
                for index, (tool_name, arguments) in enumerate(calls, 2):
                    lines.append(json.dumps({"jsonrpc": "2.0", "id": index, "method": "tools/call",
                                             "params": {"name": tool_name, "arguments": arguments}}))
                served = subprocess.run([args.cli, "mcp", "--allow-writes"], input="\n".join(lines) + "\n", capture_output=True,
                                        text=True, timeout=120)
                answers = {}
                for line in served.stdout.splitlines():
                    try:
                        reply = json.loads(line)
                        answers[reply.get("id")] = json.loads(reply["result"]["content"][0]["text"])
                    except (ValueError, KeyError, IndexError, TypeError):
                        continue
                agents = ("0x80100000" in answers.get(4, {}).get("addresses", []) and answers.get(5, {}).get("written") == 1 and
                          answers.get(6, {}).get("value") == 0x42)
                detail += f"; agent tools {'OK' if agents else 'FAILED: ' + json.dumps(answers)[-300:]}"
                ok = ok and gecko and agents
            if ok and name == "azahar":
                # FCRAM by physical address: the program's data page is found
                # by its marker, then its counter and copied byte are checked.
                _, hits = cli(args.cli, game.pid, "scan", "0x5A5A1234", "u32")
                ok = False
                for line in hits.splitlines():
                    at = number(line)
                    if at is None or line.endswith("found"):
                        continue
                    _, first = cli(args.cli, game.pid, "read", hex(at + 4), "u32")
                    time.sleep(0.3)
                    _, later = cli(args.cli, game.pid, "read", hex(at + 4), "u32")
                    if number(first) is None or number(first) == number(later):
                        continue
                    cli(args.cli, game.pid, "write", hex(at + 0x10), "0x7b", "u8")
                    time.sleep(0.5)
                    _, copied = cli(args.cli, game.pid, "read", hex(at + 0x18), "u8")
                    ok = number(copied) == 0x7B
                    detail += f"; marker at {hex(at)}, counter {first} -> {later}, copied {copied}"
                    break
                if not ok:
                    detail += f"; scan: {hits[:200]}"
            if game.poll() is not None and not ok:
                detail += f" (the emulator ended: {game.returncode})"
        finally:
            game.kill()
            game.wait()
        print(f"  {name}: {'OK' if ok else 'FAILED'} ({detail})")
        results.append({"emulator": name, "ok": ok, "detail": detail})
        failed += 0 if ok else 1
    xvfb.kill()
    if args.report:
        pathlib.Path(args.report).write_text(json.dumps(results, indent=2))
    print("BIOS_EMULATORS " + ("OK" if not failed else f"FAILED ({failed})"))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
