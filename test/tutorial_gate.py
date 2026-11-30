#!/usr/bin/env python3
"""Finish Wolf CE's tutorials (wolfce-tutorial, wolfce-gtutorial) with our own tools.

Two players complete all nine lessons of the tutorial and the three levels of
the graphical tutorial, each on fresh games in text mode:

  cli    what a terminal user types: wolfce-cli scan, write, watch, accessed,
         freeze and autoasm, plus a Lua pointer scan;
  agent  an AI agent's tool calls over MCP (wolfce-cli mcp), scripted the way a
         model would use them.

Neither player knows where anything is: they find every value, pointer and
instruction by scanning and watching, as the tutorial asks.

Usage: test/tutorial_gate.py <build-dir> [--player cli|agent|both] [--seed N] [--report file.json]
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
import threading
import time

TUTORIAL = "wolfce-tutorial"
GRAPHICAL = "wolfce-gtutorial"
LAST_WOLF = "Ash (rivals)"   # the last field lesson 9 prints
FIGHT_END = r"wins.*|win\..*|Nobody won.*"
FIELD = re.compile(r"^  (.+?): (.*)$")


class Tutorial:
    """The tutorial in text mode, driven over its stdin and stdout."""

    def __init__(self, binary, seed):
        self.proc = subprocess.Popen([str(binary), "--text", "--seed", str(seed)], stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
        self.pid = self.proc.pid
        self.lines = []
        self.completed = set()
        self.changed = threading.Condition()
        threading.Thread(target=self._read, daemon=True).start()
        self.wait_for(r"^Lesson 1 of 9")

    def _read(self):
        for line in self.proc.stdout:
            line = line.rstrip("\n")
            with self.changed:
                self.lines.append(line)
                if m := re.match(r"^Lesson (\d) complete\.", line):
                    self.completed.add(int(m.group(1)))
                self.changed.notify_all()

    def send(self, command):
        self.proc.stdin.write(command + "\n")
        self.proc.stdin.flush()

    def wait_for(self, pattern, start=0, timeout=10):
        regex = re.compile(pattern)
        deadline = time.time() + timeout
        with self.changed:
            while True:
                for i in range(start, len(self.lines)):
                    if m := regex.search(self.lines[i]):
                        return i, m
                left = deadline - time.time()
                if left <= 0:
                    raise TimeoutError(f"no line matching {pattern!r}; last lines: {self.lines[-6:]}")
                self.changed.wait(left)

    def mark(self):
        with self.changed:
            return len(self.lines)

    def action(self, command, last_field):
        """Run a step's button. Returns the message and the values shown after it."""
        start = self.mark()
        self.send(command)
        end, _ = self.wait_for(r"^  " + re.escape(last_field) + ": ", start)
        with self.changed:
            block = self.lines[start:end + 1]
        message = next((l for l in block if not l.startswith("  ") and not re.match(r"^Lesson \d complete", l)), "")
        values = {m.group(1): m.group(2) for l in block if (m := FIELD.match(l))}
        return message, values

    def values(self, last_field):
        return self.action("values", last_field)[1]

    def wait_complete(self, step, timeout=3.0):
        deadline = time.time() + timeout
        with self.changed:
            while step not in self.completed:
                left = deadline - time.time()
                if left <= 0:
                    return False
                self.changed.wait(left)
        return True

    def next(self, step):
        start = self.mark()
        self.send("next")
        self.wait_for(rf"^Lesson {step} of 9|^Finished$", start)

    def close(self):
        try:
            self.send("quit")
            self.proc.wait(timeout=5)
        except Exception:
            self.proc.kill()
            self.proc.wait()


class GraphicalTutorial:
    """The graphical tutorial in text mode: hold keys for a while, read the status."""

    def __init__(self, binary, seed):
        self.inner = Tutorial.__new__(Tutorial)
        t = self.inner
        t.proc = subprocess.Popen([str(binary), "--text", "--seed", str(seed)], stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
        t.pid, t.lines, t.completed, t.changed = t.proc.pid, [], set(), threading.Condition()
        threading.Thread(target=self._read, daemon=True).start()
        self.pid = t.pid
        t.wait_for(r"^Level 1 of 3")

    def _read(self):
        t = self.inner
        for line in t.proc.stdout:
            with t.changed:
                t.lines.append(line.rstrip("\n"))
                if m := re.match(r"^Level (\d) complete\.", line):
                    t.completed.add(int(m.group(1)))
                t.changed.notify_all()

    def press(self, keys, ms):
        """Hold keys (or nothing) for ms. Returns the status shown after: bars as
        percentages, other fields as text."""
        start = self.inner.mark()
        self.inner.send(f"press {keys} {ms}" if keys else f"wait {ms}")
        end, _ = self.inner.wait_for(r"^Level \d of 3|^Finished", start, timeout=ms / 1000 + 10)
        status = {}
        with self.inner.changed:
            for line in self.inner.lines[end + 1:end + 4]:
                if m := re.match(r"^  (\w[\w ]*): \[([#.]+)\]", line):
                    status[m.group(1)] = 100 * m.group(2).count("#") / len(m.group(2))
                elif m := re.match(r"^  (\w[\w ]*): (.*)$", line):
                    status[m.group(1)] = m.group(2)
        return status

    def back_to_bank(self):
        """Level 1: swim back left until the wolf stands on the near bank, so the
        next swim starts from the same place."""
        status = self.press("left", 500)
        for _ in range(5):
            if status.get("Wolf") == "on the bank":
                break
            status = self.press("left", 150)
        return status

    def warm_enough(self):
        """Level 2: when the warmth is low, wait until the cold restarts the
        night (warmth 90 again), so no scan sees that jump. True when it waited."""
        warmth = self.press("", 0).get("Warmth", 100)
        if warmth >= 45:
            return False
        start = self.inner.mark()
        self.inner.wait_for(r"too cold", start, timeout=10)
        time.sleep(0.2)
        return True

    @staticmethod
    def warmth_range(percent):
        """The warmth a bar stands for; it keeps falling (15 a second) while we scan."""
        return str(max(0.0, percent - 12)), str(percent + 6)

    @staticmethod
    def around(percent, full=100):
        """The range a bar of this length stands for (full = the value of a full
        bar), with room for what changed since. Whole numbers, for integer scans."""
        return str(int(max(0.0, percent - 6) * full / 100)), str(int((percent + 6) * full / 100 + 1))

    def wait_complete(self, level, timeout=3.0):
        return self.inner.wait_complete(level, timeout)

    def next(self, level):
        start = self.inner.mark()
        self.inner.send("next")
        self.inner.wait_for(rf"^Level {level} of 3|^Finished$", start)

    def close(self):
        self.inner.close()


def instruction_operand(text):
    """Base register and displacement of an instruction's [reg + disp] operand."""
    m = re.search(r"\[([a-z0-9]+)\s*(?:([+-])\s*(0x[0-9a-f]+|\d+))?\]", text)
    if not m:
        return None, 0
    disp = int(m.group(3), 0) if m.group(3) else 0
    return m.group(1), -disp if m.group(2) == "-" else disp


# ── The terminal player ──

class CliPlayer:
    name = "cli"

    def __init__(self, build, tutorial, work, check):
        self.cli = str(build / "wolfce-cli")
        self.tut = tutorial
        self.pid = str(tutorial.pid)
        self.work = work
        self.check = check
        self.scan_dirs = []

    def run(self, *args, timeout=120, ok=True):
        result = subprocess.run([self.cli, *map(str, args)], capture_output=True, text=True, timeout=timeout)
        if ok and result.returncode != 0:
            raise RuntimeError(f"wolfce-cli {' '.join(map(str, args))} failed: {result.stdout[-400:]} {result.stderr[-400:]}")
        return result.stdout

    def background(self, *args, allow_file_writes=False):
        # The gate's own Lua signals progress through files, which needs the
        # file-write opt-in a table would need too.
        env = dict(os.environ, WOLFCE_LUA_ALLOW_UNSAFE="1") if allow_file_writes else None
        return subprocess.Popen([self.cli, *map(str, args)], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                text=True, env=env)

    def scan(self, *args, previous=None):
        out = self.run("scan", self.pid, *args, *(["--previous", previous] if previous else []))
        count = int(re.search(r"^Found: (\d+) results", out, re.M).group(1))
        results = re.search(r"^Results: (.+)$", out, re.M).group(1)
        self.scan_dirs.append(pathlib.Path(results).parent)
        rows = re.findall(r"^\s+(0x[0-9a-f]+) = (.*)$", out, re.M)
        return count, results, rows

    def narrow(self, scan_type, field, command, last_field=None, limit=2, rounds=8):
        """First scan for the shown value, then change it in the game and scan again."""
        last_field = last_field or field
        value = self.tut.values(last_field)[field]
        count, results, rows = self.scan("--type", scan_type, "--value", value)
        for _ in range(rounds):
            if count <= limit:
                break
            _, values = self.tut.action(command, last_field)
            count, results, rows = self.scan("--type", scan_type, "--value", values[field], previous=results)
        return rows

    def write_until_complete(self, step, rows, value, scan_type="i32"):
        for address, _ in rows:
            self.run("write", self.pid, address, value, "--type", scan_type)
            if self.tut.wait_complete(step, 1.0):
                return address
        return None

    def watch(self, address, command, last_field, *options):
        """Find what writes (or accesses) an address while a button runs."""
        watcher = self.background("watch", self.pid, address, "--duration", 2, *options)
        time.sleep(1.0)
        self.tut.action(command, last_field)
        out, _ = watcher.communicate(timeout=30)
        hits = re.findall(r"^\s+\d+ x\s+(0x[0-9a-f]+)\s+(.+?)(?:   ; .*)?$", out, re.M)
        return hits, out

    def watch_alone(self, address, seconds=3):
        """Find what writes an address the game changes by itself."""
        out = self.run("watch", self.pid, address, "--duration", seconds, timeout=60)
        return re.findall(r"^\s+\d+ x\s+(0x[0-9a-f]+)\s+(.+?)(?:   ; .*)?$", out, re.M), out

    def instruction_length(self, address):
        first = re.search(r"^[0-9a-f]{8,}  ((?:[0-9a-f]{2} )+)", self.run("disasm", self.pid, address, 1), re.M)
        return len(first.group(1).split())

    def freeze_path(self, path, value, step, command, last_field):
        """Freeze a pointer path, press the button that moves the object, and wait."""
        freezer = self.background("freeze", self.pid, path, value, "--interval", 50)
        time.sleep(0.5)
        message, _ = self.tut.action(command, last_field)
        done = self.tut.wait_complete(step, 5.0)
        freezer.terminate()
        freezer.communicate(timeout=10)
        return done, message

    def play(self):
        tut, check = self.tut, self.check
        tut.next(2)

        # Lesson 2: an exact value that Hunt raises.
        rows = self.narrow("i32", "Meat", "hunt")
        check("lesson 2: scanning narrows the meat to a few addresses", 0 < len(rows) <= 2, rows)
        self.write_until_complete(2, rows, 500)
        check("lesson 2: writing 500 completes the lesson", tut.wait_complete(2), tut.lines[-4:])
        tut.next(3)

        # Lesson 3: a hidden 2 byte value; unknown first scan, then increased by the amount shown.
        count, results, rows = self.scan("--type", "i16", "--compare", "unknown")
        for _ in range(12):
            message, _ = tut.action("howl", "Howl")
            grew = re.search(r"grew by (\d+)", message).group(1)
            count, results, rows = self.scan("--type", "i16", "--compare", "increasedby", "--value", grew, previous=results)
            if count <= 3:
                break
            time.sleep(0.2)
            count, results, rows = self.scan("--type", "i16", "--compare", "unchanged", previous=results)
        check("lesson 3: unknown value and increased-by scans find the howl", 0 < count <= 3, (count, rows))
        self.write_until_complete(3, rows, 30000, "i16")
        check("lesson 3: writing 30000 completes the lesson", tut.wait_complete(3), tut.lines[-4:])
        tut.next(4)

        # Lesson 4: a double and a float, scanned by the rounded value shown.
        speed = self.narrow("double", "Speed", "run", last_field="Scent")
        scent = self.narrow("float", "Scent", "sniff", last_field="Scent")
        check("lesson 4: double and float scans match the rounded values", speed and scent, (speed, scent))
        # A rounded scan can also match a constant in read-only memory (a shared
        # library's data); the write there is refused, and the lesson still has
        # to complete from the game's own values.
        for address, _ in speed:
            self.run("write", self.pid, address, 150, "--type", "double", ok=False)
        for address, _ in scent:
            self.run("write", self.pid, address, 150, "--type", "float", ok=False)
        check("lesson 4: both at 150 completes the lesson", tut.wait_complete(4), tut.lines[-4:])
        tut.next(5)

        # Lesson 5: the fullness drains by itself. Unknown, decreased while waiting,
        # increased after Eat; then find what writes it and NOP that instruction.
        count, results, rows = self.scan("--type", "i32", "--compare", "unknown")
        for _ in range(10):
            time.sleep(1.2)
            count, results, rows = self.scan("--type", "i32", "--compare", "decreased", previous=results)
            if count <= 2:
                break
            tut.action("eat", "Fullness")
            count, results, rows = self.scan("--type", "i32", "--compare", "increased", previous=results)
            if count <= 2:
                break
        check("lesson 5: decreased and increased scans find the fullness", 0 < count <= 2, (count, rows))
        hits, out = self.watch_alone(rows[0][0])
        check("lesson 5: watch finds the sub that lowers the fullness", len(hits) == 1 and hits[0][1].startswith("sub"), out)
        writer = hits[0][0]
        self.run("write", self.pid, writer, " ".join(["90"] * self.instruction_length(writer)), "--type", "aob")
        check("lesson 5: with the sub NOPed, the fullness stops falling", tut.wait_complete(5, 6.0), tut.lines[-3:])
        tut.next(6)

        # Lesson 6: the pointer, from the register the writer used, then a frozen pointer path.
        rows = self.narrow("i32", "Pups", "count", limit=1)
        pups = rows[0][0]
        hits, out = self.watch(pups, "count", "Pups", "--regs")
        register, offset = instruction_operand(hits[0][1]) if hits else (None, 0)
        base = re.search(rf"\b{register}=([0-9a-f]+)", out) if register else None
        check("lesson 6: watch --regs shows the pointer in the writer's base register",
              base and int(base.group(1), 16) + offset == int(pups, 16), out[-600:])
        pointer = hex(int(base.group(1), 16))
        count, _, holders = self.scan("--type", "pointer", "--value", pointer)
        statics = [a for a, _ in holders if self.in_module(a)]
        check("lesson 6: a pointer scan finds the static address that holds the den", len(statics) == 1, holders)
        done, message = self.freeze_path(f"[{statics[0]}]+{offset:x}", 12, 6, "move", "Pups")
        check("lesson 6: 12 pups frozen through the pointer survive Move the den", done, (message, tut.lines[-3:]))
        tut.next(7)

        # Lesson 7: the add that brings the catch; a code cave that adds 100 instead.
        rows = self.narrow("i32", "Meat", "hunt", limit=1)
        hits, out = self.watch(rows[0][0], "hunt", "Meat")
        check("lesson 7: watch finds the add that brings the catch", hits and hits[0][1].startswith("add"), out)
        writer = hits[0][0]
        register, offset = instruction_operand(hits[0][1])
        length = self.instruction_length(writer)
        original = self.read_bytes(writer, length).hex(" ")
        script = self.work / "lesson7.cea"
        script.write_text(f"""[ENABLE]
alloc(newmem,64,{writer})
label(return)
newmem:
  add dword ptr [{register}+{offset:X}],64
  jmp return
{writer}:
  jmp newmem
""" + "  nop\n" * (length - 5) + f"""return:
[DISABLE]
{writer}:
  db {original}
dealloc(newmem)
""")
        out = self.run("autoasm", self.pid, script)
        message, _ = tut.action("hunt", "Meat")
        check("lesson 7: the injected add makes one hunt bring 100", tut.wait_complete(7) and "SUCCESS" in out, (out, message))
        tut.next(8)

        # Lesson 8: four levels. A Lua script pointer scans (four levels, offsets up to 0x400),
        # waits while the pack moves, then keeps the paths that lead to the new value.
        rows = self.narrow("i32", "Bones", "count", limit=1)
        ready, moved = self.work / "scanned", self.work / "moved"
        lua = self.work / "pointers.lua"
        lua.write_text(f"""openProcess({self.pid})
local paths = pointerScan({rows[0][0]}, 4, 0x400)
writeFile('{ready}', tostring(#paths))
while not fileExists('{moved}') do sleep(50) end
local value = tonumber(readFile('{moved}'))
for _, p in ipairs(paths) do
  local at = getAddressFromName(p.path)
  if at and readInteger(at) == value then print('KEEP ' .. p.path) end
end
""")
        script = self.background("lua", lua, allow_file_writes=True)
        deadline = time.time() + 120
        while not ready.exists() and time.time() < deadline and script.poll() is None:
            time.sleep(0.1)
        count = int(ready.read_text() or 0) if ready.exists() else 0
        check("lesson 8: the Lua pointer scan finds paths", count > 0, count)
        _, values = tut.action("move", "Bones")
        moved.write_text(values["Bones"])
        out, _ = script.communicate(timeout=300)
        kept = re.findall(r"^KEEP (.+)$", out, re.M)
        check("lesson 8: rescanning by the new value keeps the four-level path",
              any(path.count("[") == 4 for path in kept), (count, kept[:5], out[-300:]))
        path = next(p for p in kept if p.count("[") == 4)
        done, message = self.freeze_path(path, 777, 8, "move", "Bones")
        check("lesson 8: 777 bones frozen through four pointers survive Move the pack", done, (message, path))
        tut.next(9)

        # Lesson 9: shared code. Find Luna and Fang, the shared writer, every wolf it
        # touches, the pack field, and skip the write for our pack.
        count, results, _ = self.scan("--type", "float", "--value", "100")
        start = tut.mark()
        tut.send("fight")
        tut.wait_for(FIGHT_END, start, timeout=30)
        count, results, ours = self.scan("--type", "float", "--compare", "decreased", previous=results)
        check("lesson 9: Luna's and Fang's health found (they lost the fight)", count == 2, ours)
        hits, out = self.watch(ours[0][0], "fight", LAST_WOLF)
        writer = hits[0][0] if hits else None
        register, offset = instruction_operand(hits[0][1]) if hits else (None, 0)
        check("lesson 9: watch finds the store that writes health", writer and "movss" in hits[0][1], out)
        accessed = self.background("accessed", self.pid, writer, "--duration", 3)
        time.sleep(1.0)
        tut.send("fight")
        out, _ = accessed.communicate(timeout=30)
        addresses = re.findall(r"^\s+\d+ x\s+(0x[0-9a-f]+)", out, re.M)
        check("lesson 9: the instruction writes all four wolves", len(addresses) == 4, out)
        our_addresses = {int(a, 16) for a, _ in ours}
        dumps = {int(a, 16): self.read_bytes(hex(int(a, 16) - offset), 32) for a in addresses}
        group1 = [d for a, d in dumps.items() if a in our_addresses]
        group2 = [d for a, d in dumps.items() if a not in our_addresses]
        pack_offset = None
        for field in range(0, 32, 4):
            v1 = {int.from_bytes(d[field:field + 4], "little") for d in group1}
            v2 = {int.from_bytes(d[field:field + 4], "little") for d in group2}
            if len(v1) == 1 and len(v2) == 1 and v1 != v2 and max(v1 | v2) < 100:
                pack_offset, pack = field, v1.pop()
                break
        check("lesson 9: comparing the structures finds the pack field", pack_offset is not None,
              {hex(a): d.hex() for a, d in dumps.items()})
        original = self.read_bytes(writer, 5).hex(" ")
        script = self.work / "lesson9.cea"
        script.write_text(f"""[ENABLE]
alloc(newmem,64,{writer})
label(return)
label(skip)
newmem:
  cmp dword ptr [{register}+{pack_offset:X}],{pack}
  je skip
  {hits[0][1]}
skip:
  jmp return
{writer}:
  jmp newmem
return:
[DISABLE]
{writer}:
  db {original}
dealloc(newmem)
""")
        out = self.run("autoasm", self.pid, script)
        start = tut.mark()
        tut.send("fight")
        _, result = tut.wait_for(FIGHT_END, start, timeout=30)
        check("lesson 9: with our pack spared, our pack wins", tut.wait_complete(9) and "SUCCESS" in out,
              (out[-300:], result.group(0)))
        tut.next(10)
        check("the tutorial is finished", tut.wait_for(r"^Finished$")[1] is not None)

    def play_graphical(self, game):
        check = self.check
        self.pid = str(game.pid)
        # Level 1: stamina seen only as a bar. It falls while swimming and comes
        # back after resting on the bank.
        count, results, rows = self.scan("--type", "i32", "--compare", "unknown")
        for _ in range(8):
            game.press("right", 800)
            count, results, rows = self.scan("--type", "i32", "--compare", "decreased", previous=results)
            status = game.back_to_bank()
            low, high = game.around(status["Stamina"], 600)
            count, results, rows = self.scan("--type", "i32", "--compare", "between", "--value", low, "--value2", high,
                                             previous=results)
            game.press("", 2600)
            count, results, rows = self.scan("--type", "i32", "--compare", "increased", previous=results)
            if count <= 3:
                break
        check("graphical level 1: decreased and increased scans find the stamina", 0 < count <= 3, rows)
        for address, _ in rows:
            self.run("write", self.pid, address, 100000)
        game.press("right", 8000)
        check("graphical level 1: with 100000 stamina the wolf swims across", game.wait_complete(1), game.inner.lines[-3:])
        game.next(2)

        # Level 2: warmth, a float seen as a bar, frozen at 100 until dawn.
        count, results, rows = self.scan("--type", "float", "--compare", "unknown")
        for _ in range(8):
            if game.warm_enough():
                count, results, rows = self.scan("--type", "float", "--compare", "changed", previous=results)
            game.press("fire", 300)
            count, results, rows = self.scan("--type", "float", "--compare", "increased", previous=results)
            low, high = game.warmth_range(game.press("", 1500)["Warmth"])
            count, results, rows = self.scan("--type", "float", "--compare", "between", "--value", low, "--value2", high,
                                             previous=results)
            time.sleep(0.2)   # a scan can take less than one game tick (1/60 s)
            count, results, rows = self.scan("--type", "float", "--compare", "decreased", previous=results)
            if count <= 3:
                break
        check("graphical level 2: increased and decreased float scans find the warmth", 0 < count <= 3, rows)
        freezers = [self.background("freeze", self.pid, address, 100, "--type", "float", "--interval", 20)
                    for address, _ in rows]
        game.press("", 17000)
        check("graphical level 2: with the warmth frozen, dawn comes", game.wait_complete(2), game.inner.lines[-3:])
        for freezer in freezers:
            freezer.terminate()
            freezer.communicate(timeout=10)
        game.next(3)

        # Level 3: a setting in static memory.
        count, _, rows = self.scan("--type", "float", "--value", "380", "--writable")
        statics = [a for a, _ in rows if self.in_module(a, GRAPHICAL)]
        check("graphical level 3: the leap power is found in static memory", len(statics) == 1, rows)
        self.run("write", self.pid, statics[0], 900, "--type", "float")
        game.press("right", 2600)
        game.press("right+jump", 2500)
        check("graphical level 3: a stronger leap reaches the den", game.wait_complete(3), game.inner.lines[-3:])
        game.next(4)
        check("the graphical tutorial is finished", game.inner.wait_for(r"^Finished$")[1] is not None)

    def read_bytes(self, address, size):
        """Bytes from wolfce-cli read's hex dump (address, 16 hex bytes, text)."""
        data = b""
        for m in re.finditer(r"^[0-9a-f]+  ((?:[0-9a-f]{2} ?){1,16})", self.run("read", self.pid, address, size), re.M):
            data += bytes.fromhex(m.group(1))
        return data[:size]

    def in_module(self, address, module=TUTORIAL):
        """True when the address is in the tutorial's own image (a static address)."""
        for m in re.finditer(r"^([0-9a-f]+)\s+(\d+)\s+(\S+)$", self.run("modules", self.pid), re.M):
            if m.group(3) == module and int(m.group(1), 16) <= int(address, 16) < int(m.group(1), 16) + int(m.group(2)):
                return True
        return False

    def cleanup(self):
        for d in self.scan_dirs:
            shutil.rmtree(d, ignore_errors=True)


# ── The agent player ──

class AgentPlayer:
    name = "agent"

    def __init__(self, build, tutorial, work, check):
        self.tut = tutorial
        self.work = work
        self.check = check
        self.server = subprocess.Popen([str(build / "wolfce-cli"), "mcp", "--allow-writes"], stdin=subprocess.PIPE,
                                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.next_id = 0
        self.calls = 0

    def send(self, name, **arguments):
        self.next_id += 1
        self.calls += 1
        message = {"jsonrpc": "2.0", "id": self.next_id, "method": "tools/call",
                   "params": {"name": name, "arguments": arguments}}
        self.server.stdin.write(json.dumps(message) + "\n")
        self.server.stdin.flush()
        return self.next_id

    def receive(self, request_id):
        reply = json.loads(self.server.stdout.readline())
        assert reply.get("id") == request_id, reply
        result = reply["result"]
        return result.get("isError", False), json.loads(result["content"][0]["text"])

    def tool(self, name, **arguments):
        return self.receive(self.send(name, **arguments))

    def while_playing(self, command, last_field, name, **arguments):
        """A watching tool call, with the user pressing a button meanwhile."""
        request = self.send(name, **arguments)
        time.sleep(1.0)
        self.tut.action(command, last_field)
        return self.receive(request)

    def find(self, scan_type, field, command, last_field=None, limit=1, rounds=8):
        last_field = last_field or field
        value = self.tut.values(last_field)[field]
        error, result = self.tool("first_scan", type=scan_type, value=value)
        for _ in range(rounds):
            if error or result["count"] <= limit:
                break
            _, values = self.tut.action(command, last_field)
            error, result = self.tool("next_scan", value=values[field])
        return [c["address"] for c in result.get("candidates", [])]

    def write_until_complete(self, step, addresses, scan_type, value):
        for address in addresses:
            self.tool("write", address=address, type=scan_type, value=value)
            if self.tut.wait_complete(step, 1.0):
                return True
        return False

    def rescan_after_move(self, field):
        """After the object moved: find the value again and keep the paths that still lead to it."""
        found = self.find("i32", field, "count", limit=2)
        for address in found:
            error, rescanned = self.tool("pointer_rescan", address=address)
            if not error and rescanned["count"]:
                return rescanned["paths"], found
        return [], found

    def freeze_record(self, path, value, description, step, command, field):
        error, record = self.tool("add_record", address=path, type="i32", description=description)
        error2, frozen = self.tool("set_frozen", index=record.get("index", -1), frozen=True, value=value)
        message, _ = self.tut.action(command, field)
        done = not error and not error2 and record.get("follows_pointer") and self.tut.wait_complete(step, 5.0)
        self.tool("set_frozen", index=record.get("index", -1), frozen=False)
        return done, (record, frozen, message)

    def play(self):
        tut, check, tool = self.tut, self.check, self.tool
        error, attached = tool("attach", target=str(tut.pid))
        check("attach to the tutorial", not error and attached["pid"] == tut.pid, attached)
        tut.next(2)

        # Lesson 2, first the guided way: hunt_value needs no type, only what the game shows.
        error, hunt = tool("hunt_value", action="start", value=tut.values("Meat")["Meat"])
        for _ in range(8):
            if error or hunt["count"] <= 2:
                break
            _, values = tut.action("hunt", "Meat")
            error, hunt = tool("hunt_value", action="refine", value=values["Meat"])
        hunted = [c for c in hunt.get("candidates", [])] if not error else []
        check("hunt_value narrows Meat to a few places of a 4-byte integer, with a next step",
              not error and 1 <= hunt["count"] <= 2 and all(c["type"] == "i32" for c in hunted) and hunt.get("next_step"),
              hunt)
        # Lesson 2, then as before: the same value found with first_scan and next_scan.
        found = self.find("i32", "Meat", "hunt", limit=2)
        check("hunt_value and first_scan find the same place", any(c["address"] in found for c in hunted), (hunted, found))
        self.write_until_complete(2, found, "i32", "500")
        check("lesson 2: first_scan, next_scan and write complete the lesson", tut.wait_complete(2), found)
        tut.next(3)

        # Lesson 3.
        error, result = tool("first_scan", type="i16", compare="unknown")
        for _ in range(12):
            message, _ = tut.action("howl", "Howl")
            error, result = tool("next_scan", compare="increased_by", value=re.search(r"grew by (\d+)", message).group(1))
            if error or result["count"] <= 3:
                break
            time.sleep(0.2)
            error, result = tool("next_scan", compare="unchanged")
        candidates = [c["address"] for c in result.get("candidates", [])]
        self.write_until_complete(3, candidates, "i16", "30000")
        check("lesson 3: unknown and increased_by scans of a 2 byte value complete the lesson", tut.wait_complete(3), result)
        tut.next(4)

        # Lesson 4.
        speed = self.find("double", "Speed", "run", last_field="Scent", limit=2)
        scent = self.find("float", "Scent", "sniff", limit=2)
        for address in speed:
            tool("write", address=address, type="double", value="150")
        for address in scent:
            tool("write", address=address, type="float", value="150")
        check("lesson 4: double and float scans complete the lesson", tut.wait_complete(4), (speed, scent))
        tut.next(5)

        # Lesson 5: a value the game lowers by itself; a script without the sub.
        error, result = tool("first_scan", type="i32", compare="unknown")
        for _ in range(10):
            time.sleep(1.2)
            error, result = tool("next_scan", compare="decreased")
            if error or result["count"] <= 2:
                break
            tut.action("eat", "Fullness")
            error, result = tool("next_scan", compare="increased")
            if error or result["count"] <= 2:
                break
        found = [c["address"] for c in result.get("candidates", [])]
        check("lesson 5: decreased and increased scans find the fullness", 0 < len(found) <= 2, result)
        error, writers = tool("find_what_writes", address=found[0], seconds=2.5)
        instructions = writers.get("instructions", [])
        check("lesson 5: find_what_writes finds the sub", not error and len(instructions) == 1
              and instructions[0].get("instruction", "").startswith("sub"), writers)
        error, template = tool("aa_template", address=instructions[0]["address"])
        script = template.get("script", "")
        edited, changes = re.subn(r"(\ncode:\n)  sub[^\n]*\n", r"\1  // the pack no longer gets hungry\n", script, count=1)
        error, enabled = tool("aa_enable", script=edited, description="No hunger")
        check("lesson 5: an injection without the sub completes the lesson",
              changes == 1 and not error and tut.wait_complete(5, 6.0), (script, enabled))
        tut.next(6)

        # Lesson 6: pointer_scan, the den moves, pointer_rescan, freeze the path.
        found = self.find("i32", "Pups", "count")
        error, writers = self.while_playing("count", "Pups", "find_what_writes", address=found[0], seconds=2)
        hint = writers.get("instructions", [{}])[0]
        check("lesson 6: find_what_writes reports the pointer the game followed",
              not error and "pointer" in hint and int(hint["pointer"], 16) + int(hint["offset"], 16) == int(found[0], 16), writers)
        error, scanned = tool("pointer_scan", address=found[0])
        check("lesson 6: pointer_scan finds paths", not error and scanned["count"] >= 1, scanned)
        tut.action("move", "Pups")
        survivors, result = self.rescan_after_move("Pups")
        check("lesson 6: pointer_rescan keeps the path to the moved den", survivors, result)
        done, detail = self.freeze_record(survivors[0], "12", "Pups", 6, "move", "Pups")
        check("lesson 6: a frozen pointer record survives Move the den", done, detail)
        tut.next(7)

        # Lesson 7: an injection that adds 100 instead of the catch.
        found = self.find("i32", "Meat", "hunt")
        error, writers = self.while_playing("hunt", "Meat", "find_what_writes", address=found[0], seconds=2)
        writer = writers["instructions"][0]
        error, template = tool("aa_template", address=writer["address"])
        script = template.get("script", "")
        edited, changes = re.subn(r"\n  add (dword ptr \[[^\]]+\]),\s*esi\n", r"\n  add \1,64\n", script, count=1)
        error, checked = tool("aa_check", script=edited)
        error2, enabled = tool("aa_enable", script=edited, description="Hunts bring 100")
        message, _ = tut.action("hunt", "Meat")
        check("lesson 7: the edited injection makes one hunt bring 100",
              changes == 1 and not error and not error2 and tut.wait_complete(7), (script, checked, enabled, message))
        error, record = tool("add_record", description="Hunts bring 100", script=edited)
        check("lesson 7: add_record saves the enabled script", not error and record.get("kind") == "script", record)
        tut.next(8)

        # Lesson 8: four pointer levels.
        found = self.find("i32", "Bones", "count")
        error, scanned = tool("pointer_scan", address=found[0], max_depth=4)
        check("lesson 8: pointer_scan finds four-level paths", not error and scanned["count"] >= 1, scanned)
        tut.action("move", "Bones")
        survivors, result = self.rescan_after_move("Bones")
        check("lesson 8: pointer_rescan keeps only four-level paths",
              survivors and all(p.count("[") == 4 for p in survivors), (survivors, result))
        done, detail = self.freeze_record(survivors[0], "777", "Bones", 8, "move", "Bones")
        check("lesson 8: a frozen four-level pointer record survives Move the pack", done, detail)
        tut.next(9)

        # Lesson 9: shared code.
        error, result = tool("first_scan", type="float", value="100")
        start = tut.mark()
        tut.send("fight")
        tut.wait_for(FIGHT_END, start, timeout=30)
        error, result = tool("next_scan", compare="decreased")
        ours = [c["address"] for c in result.get("candidates", [])]
        check("lesson 9: Luna's and Fang's health found", len(ours) == 2, result)
        request = self.send("find_what_writes", address=ours[0], seconds=2)
        time.sleep(1.0)
        tut.send("fight")
        error, writers = self.receive(request)
        writer = writers.get("instructions", [{}])[0]
        check("lesson 9: find_what_writes finds the shared store", not error and "movss" in writer.get("instruction", ""), writers)
        request = self.send("find_accessed_addresses", address=writer["address"], seconds=3)
        time.sleep(1.0)
        tut.send("fight")
        error, accessed = self.receive(request)
        addresses = [a["address"] for a in accessed.get("addresses", [])]
        check("lesson 9: find_accessed_addresses shows all four wolves", not error and len(addresses) == 4, accessed)
        offset = int(writer.get("offset", "0x0"), 16)
        group1 = [hex(int(a, 16) - offset) for a in addresses if a in ours]
        group2 = [hex(int(a, 16) - offset) for a in addresses if a not in ours]
        error, compared = tool("compare_structures", group1=group1, group2=group2, size=32)
        fields = [f for f in compared.get("fields", []) if f.get("differs_between_groups") and f["type"] == "i32"]
        check("lesson 9: compare_structures finds the pack field", not error and len(fields) == 1, compared)
        pack_offset, pack = int(fields[0]["offset"], 16), fields[0]["values"][0]
        register, _ = instruction_operand(writer["instruction"])
        error, template = tool("aa_template", address=writer["address"])
        script = template["script"]
        edited = script.replace("label(return)\n", "label(return)\nlabel(skip)\n", 1)
        edited, changes = re.subn(r"(\ncode:\n)(  movss[^\n]*\n)",
                                  rf"\1  cmp dword ptr [{register}+{pack_offset:X}],{pack}\n  je skip\n\2skip:\n",
                                  edited, count=1)
        error, checked = tool("aa_check", script=edited)
        error2, enabled = tool("aa_enable", script=edited, description="Our pack takes no bites")
        start = tut.mark()
        tut.send("fight")
        _, result = tut.wait_for(FIGHT_END, start, timeout=30)
        check("lesson 9: an injection that checks the pack makes our pack win",
              changes == 1 and not error and not error2 and tut.wait_complete(9), (checked, enabled, result.group(0)))
        error, record = tool("add_record", description="Our pack takes no bites", script=edited)
        check("lesson 9: add_record saves the enabled script", not error and record.get("kind") == "script", record)
        tut.next(10)

        table = self.work / "tutorial.CT"
        error, saved = tool("save_table", path=str(table))
        text = table.read_text() if table.exists() else ""
        check("save_table keeps the pointer paths and scripts", not error and saved.get("records") == 4
              and text.count("<Offsets>") == 2 and "Hunts bring 100" in text and "Our pack takes no bites" in text, saved)
        check(f"the agent finished the tutorial in {self.calls} tool calls", tut.wait_for(r"^Finished$")[1] is not None)

    def play_graphical(self, game):
        check, tool = self.check, self.tool
        error, attached = tool("attach", target=str(game.pid))
        check("attach to the graphical tutorial", not error, attached)
        # Level 1.
        error, result = tool("first_scan", type="i32", compare="unknown")
        for _ in range(8):
            game.press("right", 800)
            tool("next_scan", compare="decreased")
            low, high = game.around(game.back_to_bank()["Stamina"], 600)
            tool("next_scan", compare="between", value=low, value2=high)
            game.press("", 2600)
            error, result = tool("next_scan", compare="increased")
            if error or result["count"] <= 3:
                break
        for candidate in result.get("candidates", []):
            tool("write", address=candidate["address"], type="i32", value="100000")
        game.press("right", 8000)
        check("graphical level 1: the stamina found and raised to 100000", game.wait_complete(1), result)
        game.next(2)
        # Level 2.
        error, result = tool("first_scan", type="float", compare="unknown")
        for _ in range(8):
            if game.warm_enough():
                tool("next_scan", compare="changed")
            game.press("fire", 300)
            tool("next_scan", compare="increased")
            low, high = game.warmth_range(game.press("", 1500)["Warmth"])
            tool("next_scan", compare="between", value=low, value2=high)
            time.sleep(0.2)   # a scan can take less than one game tick (1/60 s)
            error, result = tool("next_scan", compare="decreased")
            if error or result["count"] <= 3:
                break
        for candidate in result.get("candidates", []):
            error, record = tool("add_record", address=candidate["address"], type="float", description="Warmth")
            tool("set_frozen", index=record["index"], frozen=True, value="100")
        game.press("", 17000)
        check("graphical level 2: frozen warmth lasts until dawn", game.wait_complete(2), result)
        game.next(3)
        # Level 3.
        error, result = tool("first_scan", type="float", value="380")
        statics = [c["address"] for c in result.get("candidates", []) if c.get("location", "").startswith(GRAPHICAL + "+")]
        check("graphical level 3: the leap power is in static memory", len(statics) == 1, result)
        tool("write", address=statics[0], type="float", value="900")
        game.press("right", 2600)
        game.press("right+jump", 2500)
        check("graphical level 3: a stronger leap reaches the den", game.wait_complete(3), game.inner.lines[-3:])
        game.next(4)
        check("the agent finished the graphical tutorial", game.inner.wait_for(r"^Finished$")[1] is not None)

    def cleanup(self):
        self.server.stdin.close()
        try:
            self.server.wait(timeout=15)
        except subprocess.TimeoutExpired:
            self.server.kill()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("build")
    parser.add_argument("--player", choices=["cli", "agent", "both"], default="both")
    parser.add_argument("--seed", type=int, default=20261013, help="the games' random numbers")
    parser.add_argument("--report")
    args = parser.parse_args()
    build = pathlib.Path(args.build).resolve()
    results = []

    for player_class in [CliPlayer, AgentPlayer]:
        if args.player not in ("both", player_class.name):
            continue
        prefix = player_class.name

        def check(name, ok, detail="", prefix=prefix):
            results.append({"check": f"{prefix}: {name}", "ok": bool(ok), "detail": str(detail)[:600]})
            print(f"TUTORIAL_GATE_CHECK {'OK' if ok else 'FAILED'}: {prefix}: {name}" + ("" if ok else f" ({str(detail)[:600]})"),
                  flush=True)
            if not ok:
                raise AssertionError(name)
            return ok

        with tempfile.TemporaryDirectory(prefix=f"wolfce-tutorial-{prefix}-") as work:
            tutorial = Tutorial(build / TUTORIAL, seed=args.seed)
            player = player_class(build, tutorial, pathlib.Path(work), check)
            try:
                player.play()
                tutorial.close()
                tutorial = GraphicalTutorial(build / GRAPHICAL, seed=args.seed)
                player.play_graphical(tutorial)
            except AssertionError:
                pass
            except Exception as error:   # a crash in the player is a failed check, not a gate crash
                results.append({"check": f"{prefix}: no unexpected error", "ok": False, "detail": repr(error)[:600]})
                print(f"TUTORIAL_GATE_CHECK FAILED: {prefix}: unexpected error ({error!r})", flush=True)
            finally:
                player.cleanup()
                tutorial.close()

    failed = [r for r in results if not r["ok"]]
    print(f"TUTORIAL_GATE_RESULT={'FAILED' if failed else 'PASSED'} checks={len(results)} failed={len(failed)}")
    if args.report:
        pathlib.Path(args.report).parent.mkdir(parents=True, exist_ok=True)
        pathlib.Path(args.report).write_text(json.dumps({"checks": results}, indent=2))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
