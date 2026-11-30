#!/usr/bin/env python3
"""A running Unity IL2CPP game through the CLI, Lua and GUI, with failure cases.

usage: il2cpp_game_gate.py BUILD --pid PID --class Ns.Class --field Name [--gui] [--watch-field] [--report JSON]
       il2cpp_game_gate.py BUILD --rehearse [--gui] [--report JSON]

For the coverage matrix's IL2CPP row (docs/COMPATIBILITY.md): every
capability through the frontends a user has, each with a refusal or a
restore. A game cannot be driven from here, so the gate asks the person in
front of it to change the field in the game (pick up a coin) when a step
needs a write, and waits for Enter. Run it with the game in a level where
that is quick. Before it ends it puts the field's first value back.

The field comes from the game's own classes (Lua unityInstances and
unityFields, the way the Unity browser finds it), so the gate also checks
that Wolf CE reads the IL2CPP runtime. Its type is 4 bytes (System.Int32 or
System.Single); the steps compare raw 4-byte values, so a float field works
the same way.

--rehearse runs the same steps on test/static_fixture.c (built here), with
the writes made by the program instead of a person, to check the gate
itself without a game.
"""
import argparse
import json
import os
import pathlib
import re
import select
import signal
import shutil
import struct
import subprocess
import sys
import tempfile
import time

HERE = pathlib.Path(__file__).resolve().parent


class Game:
    """A game the person drives: change() waits for them."""

    def __init__(self, pid, watch=False):
        self.pid = pid
        self.watch = watch      # --watch-field: go on when the field changes, no Enter
        self.read = None        # reads the field's raw bytes, set once its address is known

    def change(self, what):
        if self.watch and self.read:
            print(f"\n>>> {what}: change the field in the game now (for example pick up a coin); waiting for it to change.", flush=True)
            before = self.read()
            deadline = time.time() + 600
            while time.time() < deadline and self.read() == before:
                time.sleep(0.5)
            return
        print(f"\n>>> {what}: change the field in the game now (for example pick up a coin), then press Enter.", flush=True)
        sys.stdin.readline()

    def busy(self, on):
        pass   # a running game always has threads in its own code

    def close(self):
        pass


class Rehearsal:
    """test/static_fixture.c: 'b' runs its writer (value + 1)."""

    def __init__(self, build, scratch):
        binary = pathlib.Path(scratch) / "static_fixture"
        subprocess.run(["gcc", "-O1", "-pthread", "-o", str(binary), str(HERE / "static_fixture.c")], check=True)
        self.process = subprocess.Popen([str(binary)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1)
        header = self.process.stdout.readline().split()
        self.pid, self.value, self.writer = int(header[1]), int(header[2], 16), int(header[4], 16)

    def change(self, what):
        self.process.stdin.write("b")
        self.process.stdin.flush()
        self.process.stdout.readline()

    def busy(self, on):
        # 's'/'x': a thread spinning in the program's own code, which a call borrows.
        self.process.stdin.write("s" if on else "x")
        self.process.stdin.flush()
        self.process.stdout.readline()

    def close(self):
        self.process.kill()
        self.process.wait()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("build", type=pathlib.Path)
    parser.add_argument("--pid", type=int)
    parser.add_argument("--class", dest="klass", default="PlayerOptionsData")
    parser.add_argument("--field", default="Coins")
    parser.add_argument("--rehearse", action="store_true")
    parser.add_argument("--gui", action="store_true")
    parser.add_argument("--watch-field", action="store_true",
                        help="go on by itself when the field changes (someone is playing; nobody is at the keyboard)")
    parser.add_argument("--report", type=pathlib.Path)
    args = parser.parse_args()
    if not args.rehearse and not args.pid:
        parser.error("give --pid of the running game, or --rehearse")
    cescan = str((args.build / "wolfce-cli").resolve())
    scratch = tempfile.mkdtemp(prefix="ce-il2cpp-gate-")
    checks, failures = {}, 0

    def check(title, ok, detail=""):
        nonlocal failures
        checks[title] = bool(ok)
        print(f"IL2CPP_GATE_CHECK {'OK' if ok else 'FAILED'}: {title}", flush=True)
        if not ok:
            failures += 1
            if detail:
                print(detail[-3000:], flush=True)

    def run(*argv, timeout=300, expect=0):
        result = subprocess.run([cescan, *map(str, argv)], capture_output=True, text=True, timeout=timeout)
        if expect is not None and result.returncode != expect:
            raise RuntimeError(f"wolfce-cli {argv[0]} exited {result.returncode}: {result.stdout}{result.stderr}")
        return result.stdout + result.stderr

    def lua(script, timeout=300):
        return subprocess.run([cescan, "lua", "-e", script], capture_output=True, text=True, timeout=timeout)

    def raw(address):
        text = run("read", pid, hex(address), 4, "--type", "aob").split(":", 1)[-1].split()
        return bytes(int(b, 16) for b in text[:4])

    def as_int(data):
        return struct.unpack("<i", data)[0]

    game = Rehearsal(args.build, scratch) if args.rehearse else Game(args.pid, args.watch_field)
    pid = game.pid
    original = None
    value = None
    try:
        # C1: the game, its runtime and its class.
        info = run("info", pid)
        check("C1 wolfce-cli info identifies the game", re.search(r"^(pid|abi|program)", info, re.M | re.I) is not None, info)
        if args.rehearse:
            value = game.value
            check("C1 Lua openProcess and getTargetInfo", lua(f"assert(openProcess({pid}))\nassert(getTargetInfo().live)\nprint('OK')").stdout.strip() == "OK")
        else:
            found = lua(f"""
assert(openProcess({pid}))
assert(getTargetInfo().live, 'target info')
local objects = unityInstances('{args.klass}', 4)
assert(objects and #objects > 0, 'no live object of {args.klass}')
local offset
for _, f in ipairs(unityFields('{args.klass}')) do if f.Name == '{args.field}' and not f.Static then offset = f.Offset end end
assert(offset, 'no field {args.field}')
print(string.format('FIELD %x', objects[1] + offset))
""")
            match = re.search(r"FIELD ([0-9a-f]+)", found.stdout)
            check(f"C1 Lua reads the IL2CPP runtime: {args.klass}.{args.field} of a live object", match is not None,
                  found.stdout + found.stderr)
            if not match:
                return 1
            value = int(match.group(1), 16)
            game.read = lambda: raw(value)
        original = raw(value)

        # C2: writes through the CLI and Lua; a write to unmapped memory refused.
        run("write", pid, hex(value), 13572468, "--type", "i32")
        cli_write = as_int(raw(value)) == 13572468
        lw = lua(f"assert(openProcess({pid}))\nassert(writeInteger({value}, 24681357))\nassert(readInteger({value}) == 24681357)\n"
                 "assert(not writeInteger(0x10, 5), 'unmapped write')\nprint('OK')")
        bad = subprocess.run([cescan, "write", str(pid), "0x10", "5", "--type", "i32"], capture_output=True, text=True, timeout=60)
        check("C2 typed writes through the CLI and Lua reach the field; writes to unmapped memory are refused",
              cli_write and "OK" in lw.stdout and bad.returncode != 0 and as_int(raw(value)) == 24681357, lw.stdout + lw.stderr)

        # C3: first scan, a change by the game, next scan; an absent value not listed.
        first = run("scan", pid, "--type", "i32", "--value", 24681357)
        snapshot = re.search(r"^Results: (.+)$", first, re.M)
        game.change("C3 next scan")
        now = as_int(raw(value))
        # 0 (a new run resets the coins) matches most of memory: wait for a real value.
        for _ in range(600):
            if now != 0 or args.rehearse:
                break
            time.sleep(0.5)
            now = as_int(raw(value))
        narrowed = run("scan", pid, "--type", "i32", "--value", now, "--previous", snapshot.group(1)) if snapshot else ""
        absent = run("scan", pid, "--type", "i32", "--value", 987654321)
        ls = lua(f"assert(openProcess({pid}))\nlocal s = createMemScan()\nassert(s:firstScan(0, 2, '{now}', 0, 0xffffffffffff, 4))\n"
                 f"local ok = false\nfor i = 0, s:getFoundCount() - 1 do if s:getAddress(i) == {value} then ok = true end end\nassert(ok)\nprint('OK')")
        check("C3 the CLI's first and next scans and a Lua memory scan find the field; an absent value is not listed",
              f"{value:#x}" in narrowed.lower() and "OK" in ls.stdout and f"{value:#x}" not in absent.lower() and now != 24681357,
              narrowed[-1500:] + ls.stdout + ls.stderr)

        # C4: pointer paths to the field (heap objects: any base); none to an address nothing points at.
        paths = run("pointerscan", pid, hex(value), 4, 2048, "--all", timeout=900)
        # An address nothing points at: in a big game the first guess can be
        # another object by chance, so a few are tried.
        none = lua(f"assert(openProcess({pid}))\nfor _, far in ipairs({{0x100000, 0x317008, 0x52A010, 0x73D018}}) do\n"
                   f"  local p = pointerScan({value} + far, 1, 256, {{staticOnly=false}}) or {{}}\n"
                   "  if #p == 0 then print('OK') return end\nend\nerror('every control address has a pointer to it')", timeout=900)
        check("C4 a pointer scan finds paths to the field; none to an address nothing points at",
              f"-> {value:#x}" in paths.lower() and "OK" in none.stdout, paths[-1500:] + none.stdout + none.stderr)

        # C8: find what writes, with a change during the watch; an unmapped watch refused.
        # The watch waits as long as the person needs (a coin can take a
        # while to reach) and is ended once they confirm the change.
        watch = subprocess.Popen([cescan, "watch", str(pid), hex(value), "--duration", "20" if args.rehearse else "300"],
                                 stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        time.sleep(2)
        game.change("C8 find what writes")
        if not args.rehearse:
            time.sleep(1)
            watch.send_signal(signal.SIGINT)   # Ctrl-C: the watch prints what it has
        output = watch.communicate(timeout=400)[0]
        writer_match = re.search(r"^\s*\d+ x\s+(0x[0-9a-f]+)\s", output, re.M)
        unmapped = subprocess.run([cescan, "watch", str(pid), "0x10", "--duration", "1"], capture_output=True, text=True, timeout=60)
        check("C8 find-what-writes names the instruction that writes the field; an unmapped address is refused",
              writer_match is not None and unmapped.returncode != 0, output)
        writer = int(writer_match.group(1), 16) if writer_match else (game.writer if args.rehearse else 0)

        # C5 and C6: disassembly, a broken script refused, an injection template
        # at the writer enabled and disabled (the bytes come back).
        if writer:
            disasm = run("disasm", pid, hex(writer), 4)
            before = raw(writer) + raw(writer + 4)
            template = lua(f"assert(openProcess({pid}))\nio.write(assert(generateCodeInjectionScript({writer})))").stdout
            hook_path = pathlib.Path(scratch) / "hook.aa"
            hook_path.write_text(template)
            broken = lua(f"assert(openProcess({pid}))\nassert(not autoAssemble('[ENABLE]\\n{writer:#x}:\\nnosuchinstruction eax\\n[DISABLE]\\n'))\nprint('OK')")
            check("C5 the writer disassembles, its injection template is made, a broken script is refused unchanged",
                  len(disasm.strip().splitlines()) >= 2 and "[ENABLE]" in template and "OK" in broken.stdout and
                  raw(writer) + raw(writer + 4) == before, disasm + broken.stdout + broken.stderr)
            hook = subprocess.Popen([cescan, "autoasm", str(pid), str(hook_path), "--disable-after", "30"],
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            time.sleep(3)
            during = raw(writer)
            start = raw(value)
            game.change("C6 the field written through the hook")
            changed = raw(value) != start
            hook_output = hook.communicate(timeout=120)[0]
            after = raw(writer) + raw(writer + 4)
            check("C6 the template hooks the writer (a jump there), the game still writes the field, disabling restores the bytes",
                  during[0] == 0xE9 and changed and "Disabled" in hook_output and after == before, hook_output)
        else:
            template = ""

        # C7: a call inside the game; a missing library refused.
        game.busy(True)
        if args.rehearse:
            call = lua(f"assert(openProcess({pid}))\nassert(executeCode(getAddress('getpid')))\nprint('OK')")
        else:
            call = lua(f"assert(openProcess({pid}))\nlocal f = getAddress('GameAssembly.dll!il2cpp_domain_get') or getAddress('il2cpp_domain_get')\n"
                       "assert(f and f ~= 0, 'il2cpp_domain_get')\nlocal d = executeCodeEx(0, nil, f)\nassert(d and d ~= 0, 'no domain')\nprint('OK')")
        missing = subprocess.run([cescan, "inject", str(pid), "/nonexistent/ce-probe.so"], capture_output=True, text=True, timeout=60)
        game.busy(False)
        check("C7 a function runs inside the game and returns; a missing library is refused",
              "OK" in call.stdout and missing.returncode != 0, call.stdout + call.stderr + missing.stdout + missing.stderr)

        # C9: a Lua breakpoint at the writer, hit when the game writes.
        if writer:
            session = subprocess.Popen([cescan, "lua", "-e",
                f"assert(openProcess({pid}))\nlocal hit\nfunction debugger_onBreakpoint() hit = RIP; return 1 end\n"
                f"assert(debug_setBreakpoint({writer}))\nprint('SESSION_READY'); io.flush()\n"
                "for i = 1, 600 do debug_pumpEvents(100); if hit then break end end\n"
                f"debug_removeBreakpoint({writer})\nprint('SESSION_HIT ' .. tostring(hit)); io.flush()\n"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1)
            ready = select.select([session.stdout], [], [], 120)[0] and session.stdout.readline().strip() == "SESSION_READY"
            if ready:
                game.change("C9 a breakpoint at the writer")
            out, err = session.communicate(timeout=120)
            check("C9 a Lua breakpoint at the writer stops when the game writes and the game goes on",
                  ready and f"SESSION_HIT {writer}" in out and pathlib.Path(f"/proc/{pid}").exists(), out + err)

        # C10: the GUI over the same field (scan, edit, pointer scan, hook,
        # find what writes, debugger), each step answered by the game.
        if args.gui and writer:
            run("write", pid, hex(value), 24681357, "--type", "i32")
            env = dict(os.environ, QT_QPA_PLATFORM="offscreen", WOLFCE_GATE_FIND_WRITES="1", WOLFCE_GATE_POINTER_SCAN="all",
                       WOLFCE_GATE_HOOK_SCRIPT=str(hook_path), WOLFCE_GATE_HOOK_KEEPS=hex(writer), WOLFCE_GATE_HOOK_ANY_CHANGE="1")
            if not args.rehearse:
                env["WOLFCE_GATE_DEBUGGER_WAIT"] = "300"
            smoke = subprocess.Popen([str((args.build / "gui_lifecycle_smoke").resolve()), "--target", str(pid), hex(value), hex(writer)],
                                     stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1, env=env)
            lines = []
            for line in smoke.stdout:
                lines.append(line)
                print(line, end="", flush=True)
                if line.startswith(("GUI_TARGET_HOOKED", "GUI_TARGET_UNHOOKED", "GUI_TARGET_WATCH")):
                    game.change("GUI " + line.strip())
                    if smoke.poll() is not None:
                        raise RuntimeError(f"the GUI check ended early with status {smoke.returncode} after {line.strip()}")
                    smoke.stdin.write("go\n")
                    smoke.stdin.flush()
                elif line.startswith("GUI_TARGET_ARMED"):
                    # The breakpoint stops the game before it writes the field,
                    # so with --watch-field there is no change to wait for:
                    # the window waits for the stop itself.
                    if args.rehearse or not args.watch_field:
                        game.change("GUI debugger breakpoint")
                    else:
                        print("\n>>> GUI debugger breakpoint: change the field in the game now (for example pick up a coin).", flush=True)
            smoke.wait(timeout=600)
            output = "".join(lines)
            check("C10 the GUI scans, edits, pointer-scans, hooks, finds the writer and debugs the game",
                  smoke.returncode == 0 and "GUI_TARGET_RESULT=PASSED" in output, output)
    except Exception as error:
        check("the gate completes", False, repr(error))
    finally:
        if original is not None and value is not None and pathlib.Path(f"/proc/{pid}").exists():
            subprocess.run([cescan, "write", str(pid), hex(value), str(struct.unpack("<i", original)[0]), "--type", "i32"],
                           capture_output=True, timeout=60)
        game.close()
    # An ended process is refused (a short program of our own: the game keeps running).
    ended = subprocess.Popen(["sleep", "0.1"])
    ended.wait()
    gone = subprocess.run([cescan, "info", str(ended.pid)], capture_output=True, text=True, timeout=60)
    lua_gone = lua(f"print(openProcess({ended.pid}) and 'OPENED' or 'REFUSED')")
    check("C1 an ended process is refused by wolfce-cli info and Lua openProcess",
          gone.returncode != 0 and "REFUSED" in lua_gone.stdout, gone.stdout + gone.stderr + lua_gone.stdout)
    shutil.rmtree(scratch, ignore_errors=True)
    status = "failed" if failures else "passed"
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(json.dumps({"target": "rehearsal" if args.rehearse else f"{args.klass}.{args.field}",
                                           "status": status, "checks": checks}, indent=2) + "\n")
    print(f"IL2CPP_GATE_RESULT={status.upper()} checks={len(checks)} failed={failures}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
