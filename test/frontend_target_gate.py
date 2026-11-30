#!/usr/bin/env python3
"""Drive real programs through the CLI, Lua and (optionally) GUI frontends.

usage: frontend_target_gate.py BUILD FIXTURE [FIXTURE...]
           [--launcher CMD | --wine-launcher CMD] [--gui] [--report JSON]

Every check goes through the user-facing frontends: `cescan` info/modules,
typed write and read, first/next scans, pointer scan, an Auto Assembler hook
with a code cave and disable, find-what-writes, a `cescan lua` debugger
breakpoint session, and with --gui the Qt main and debugger windows
(`gui_lifecycle_smoke --target`).

Two fixture kinds share that flow:

* libc programs (test/static_fixture.c): glibc or musl, static or dynamic,
  x86-64 or i386. `--launcher` runs each inside a sandbox (bubblewrap,
  `flatpak run`, Podman); the program then reports its namespaced PID and the
  gate operates on the host PID of that process, as a user picking it from
  the host's process list would.
* Windows PE programs (test/wine_fixture.py) under `--wine-launcher` (`wine`,
  or a Proton launcher script). Their native-call frontends must refuse with
  the explicit Wine reason, since Wine-safe loader calls have no backend.
"""
import argparse
import json
import os
import pathlib
import re
import select
import signal
import shlex
import struct
import subprocess
import sys
import tempfile
import time


# One of Wine's own DLLs, for library injection into Windows programs (a
# 32-bit program under WoW64 gets the 32-bit one through Wine's redirection).
WINE_DLL = "C:\\windows\\system32\\version.dll"


def start_time(pid):
    stat = open(f"/proc/{pid}/stat").read()
    return int(stat[stat.rfind(")") + 2:].split()[19])


def parent(pid):
    return int(re.search(r"^PPid:\s+(\d+)", open(f"/proc/{pid}/status").read(), re.M).group(1))


def descends(pid, ancestor):
    for _ in range(64):
        if pid == ancestor:
            return True
        try:
            pid = parent(pid)
        except (OSError, AttributeError):
            return False
        if pid <= 1:
            return False
    return False


def host_pid(launcher_pid, matches):
    """The launcher's descendant accepted by `matches(pid)`.

    Container engines (Podman's conmon) and Wine reparent the workload away
    from the launcher; then accept the single match started after it.
    """
    launched = start_time(launcher_pid)
    for _ in range(200):
        later = []
        for entry in os.listdir("/proc"):
            if not entry.isdigit():
                continue
            pid = int(entry)
            try:
                if not matches(pid):
                    continue
                if descends(pid, launcher_pid):
                    return pid
                if start_time(pid) >= launched:
                    later.append(pid)
            except OSError:
                continue
        if len(later) == 1:
            return later[0]
        time.sleep(0.05)
    raise RuntimeError("the launched program has no identifiable host process")


class Fixture:
    def __init__(self, command):
        self.process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0)

    def receive(self, count, timeout=15):
        data = b""
        deadline = time.monotonic() + timeout
        while len(data) < count:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not select.select([self.process.stdout], [], [], remaining)[0]:
                raise RuntimeError("the program did not answer")
            chunk = os.read(self.process.stdout.fileno(), count - len(data))
            if not chunk:
                raise RuntimeError("the program closed its output")
            data += chunk
        return data

    def line(self, timeout=60):
        text = b""
        while not text.endswith(b"\n"):
            text += self.receive(1, timeout)
        return text.decode().strip()

    def send(self, letter):
        self.process.stdin.write(letter.encode())
        self.process.stdin.flush()

    def command(self, letter):
        self.send(letter)
        return self.reply()

    def close(self):
        self.process.kill()
        self.process.wait()


class LibcFixture(Fixture):
    windows = False

    def __init__(self, path, launcher):
        super().__init__([*launcher, str(path)])
        header = self.line().split()
        # An optional sixth field names the writer's symbol (Go: main.ce_writer).
        if len(header) not in (5, 6) or header[0] != "CE_STATIC" or (not launcher and int(header[1]) != self.process.pid):
            raise RuntimeError(f"unexpected fixture header {header}")
        namespaced = int(header[1])

        def matches(pid):
            nspid = re.search(r"^NSpid:\s+(.*)$", open(f"/proc/{pid}/status").read(), re.M)
            comm = open(f"/proc/{pid}/comm").read().strip()
            return nspid and int(nspid.group(1).split()[-1]) == namespaced and path.name.startswith(comm)

        self.pid = host_pid(self.process.pid, matches) if launcher else self.process.pid
        self.namespaced = self.pid != namespaced
        with open(path, "rb") as elf:
            header_bytes = elf.read(20)
        self.bits = 32 if header_bytes[4] == 1 else 64
        # e_machine: EM_AARCH64 0xB7, EM_RISCV 0xF3, EM_ARM 0x28, else x86.
        self.machine = int.from_bytes(header_bytes[18:20], "little")
        self.arm64 = self.machine == 0xB7
        self.value, self.pointer, self.writer = (int(field, 16) for field in header[2:5])
        self.hook = header[5] if len(header) == 6 else "ce_writer"   # a process symbol names the hook point

    def reply(self):
        return int(self.line(timeout=15))


class WineFixture(Fixture):
    windows = True

    def __init__(self, path, launcher):
        super().__init__([*launcher, str(path)])
        header = self.line().split()
        if len(header) != 5 or header[0] != "CE_WINE":
            raise RuntimeError(f"unexpected fixture header {header}")
        self.bits = int(header[1]) * 8
        self.machine = None
        self.arm64 = False
        self.value, self.pointer, self.writer = (int(field, 16) for field in header[2:])
        prefix = os.environ.get("WINEPREFIX", "")

        def matches(pid):
            if path.name not in open(f"/proc/{pid}/maps").read():
                return False
            environ = open(f"/proc/{pid}/environ", "rb").read()
            return not prefix or f"WINEPREFIX={prefix}\0".encode() in environ

        self.pid = host_pid(self.process.pid, matches)
        self.namespaced = False
        self.hook = f"{self.writer:#x}"   # PE fixtures carry no symbols

    def reply(self):
        return struct.unpack("<I", self.receive(4))[0]


def loadable_library(pid, maps):
    """A real shared library the dynamically linked program can load: libm
    beside glibc's libc, or zlib beside musl's loader (Alpine ships it)."""
    libc = re.search(r"(/\S*/libc\.so\.6)$", maps, re.M)
    if libc:
        return pathlib.Path(libc.group(1)).with_name("libm.so.6")
    if re.search(r"/ld-musl-[^/\s]*\.so\.1$", maps, re.M):
        for candidate in ("/lib/libz.so.1", "/usr/lib/libz.so.1"):
            if pathlib.Path(f"/proc/{pid}/root{candidate}").is_file():
                return pathlib.Path(candidate)
    return None


def pipe_lines(process, deadline):
    """The lines a child writes, read from the raw pipe as they come: a
    buffered readline would keep later lines where select() cannot see them."""
    pending = b""
    while time.monotonic() < deadline:
        while b"\n" in pending:
            line, pending = pending.split(b"\n", 1)
            yield line.decode(errors="replace") + "\n"
        if not select.select([process.stdout], [], [], 1)[0]:
            continue
        chunk = os.read(process.stdout.fileno(), 65536)
        if not chunk:
            break
        pending += chunk
    if pending:
        yield pending.decode(errors="replace")


def hook_script(fixture, site, original, define=True):
    """A code cave that stores 1000 into the value and returns 1000."""
    hook = "hook" if define else site
    if fixture.arm64:
        value = fixture.value
        body = (f"movz x1, #{value & 0xffff:#x}\n" +
                "".join(f"movk x1, #{(value >> shift) & 0xffff:#x}, lsl #{shift}\n" for shift in (16, 32, 48)) +
                "mov w0, #1000\nstr w0, [x1]\nret\n")
        jump = "b newmem"
    elif fixture.machine in (0xF3, 0x28):
        # RISC-V and 32-bit ARM: no allocation (or RISC-V assembler) backend,
        # so the script is refused before it assembles anything.
        body = "db 00\n"
        jump = "db 00"
    else:
        reg = "ecx" if fixture.bits == 32 else "rcx"
        body = f"mov {reg},{fixture.value:#x}\nmov eax,#1000\nmov [{reg}],eax\nret\n"
        jump = "jmp newmem"
    return ((f"[ENABLE]\ndefine(hook,{site})\n" if define else "[ENABLE]\n") +
            f"alloc(newmem,256,{site})\nnewmem:\n{body}{hook}:\n{jump}\n"
            f"[DISABLE]\n{hook}:\ndb {original}\ndealloc(newmem)\n")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("build", type=pathlib.Path)
    parser.add_argument("fixtures", type=pathlib.Path, nargs="+")
    launchers = parser.add_mutually_exclusive_group()
    launchers.add_argument("--launcher", default="",
                           help="sandbox command to prefix; {dir} expands to the fixture's directory")
    launchers.add_argument("--wine-launcher", default="",
                           help="Wine or Proton command that runs the PE fixtures")
    parser.add_argument("--gui", action="store_true",
                        help="also drive the Qt main and debugger windows (gui_lifecycle_smoke --target)")
    parser.add_argument("--ceserver", action="store_true",
                        help="also drive the program remotely: cescan ceserver plus a Lua ceserver client")
    parser.add_argument("--report", type=pathlib.Path)
    args = parser.parse_args()
    cescan = str((args.build / "cescan").resolve())
    report = {"targets": [], "status": "failed"}
    failures = 0

    def run(*argv, timeout=60, expect=0):
        result = subprocess.run([cescan, *map(str, argv)], capture_output=True, text=True, timeout=timeout)
        if expect is not None and result.returncode != expect:
            raise RuntimeError(f"cescan {argv[0]} exited {result.returncode}: {result.stdout}{result.stderr}")
        return result.stdout + result.stderr

    def aob(pid, address):
        # `read --type aob` prints "ADDRESS: BYTES"; keep only the bytes.
        return run("read", pid, address, 5, "--type", "aob").split(":", 1)[-1].strip()

    for path in args.fixtures:
        path = path.resolve()
        template = args.wine_launcher or args.launcher
        launcher = [part.replace("{dir}", str(path.parent)) for part in shlex.split(template)]
        entry = {"fixture": path.name, "launcher": launcher, "checks": {}}
        report["targets"].append(entry)
        fixture = (WineFixture if args.wine_launcher else LibcFixture)(path, launcher)
        if launcher:
            print(f"launched {path.name}: host PID {fixture.pid}, namespaced: {fixture.namespaced}", flush=True)

        def check(name, ok, detail=""):
            nonlocal failures
            entry["checks"][name] = bool(ok)
            print(f"FRONTEND_TARGET_CHECK {'OK' if ok else 'FAILED'}: {path.name}: {name}", flush=True)
            if not ok:
                failures += 1
                if detail:
                    print(detail[-3000:], flush=True)

        try:
            pid = fixture.pid
            info = run("info", pid)
            # The capabilities `info` lists: a feature this target has no
            # backend for is checked as a refusal that names that reason.
            caps = {m.group(1).strip(): (m.group(2), m.group(3).strip()) for m in re.finditer(
                r"^  (\S.*?)\s{2,}(available|partial|unsupported|blocked|unknown)\b *(.*)$", info, re.M)}

            def refused(feature):
                return caps.get(feature, ("available", ""))[0] in ("unsupported", "blocked", "unknown")

            def says_why(feature, text):
                return refused(feature) and caps[feature][1] != "" and caps[feature][1] in text

            patch_refused = refused("allocate memory") or refused("assemble")
            watch_refused = refused("hardware watchpoint")
            debug_refused = refused("debugger")
            trace_refused = refused("instruction trace")
            call_refused = not fixture.windows and refused("create remote thread")
            inject_refused = not fixture.windows and refused("inject library")
            if fixture.windows:
                abi = "Windows i386" if fixture.bits == 32 else "Windows x64"
                check(f"info identifies a Wine-hosted {abi} program", abi in info and "wine:     yes" in info, info)
            else:
                arch, abi = {0xB7: ("ARM64", "Linux AArch64"),
                             0xF3: ("RISC-V64", "Linux RISC-V") if fixture.bits == 64 else ("RISC-V32", "Linux RISC-V"),
                             0x28: ("ARM32", "Linux ARM EABI")}.get(
                    fixture.machine, ("x86-32", "Linux i386") if fixture.bits == 32 else ("x86-64", "Linux x86-64"))
                check(f"info identifies an {arch} Linux program", arch in info and abi in info, info)
                symbols = run("symbols", pid, "e_writer") + run("symbols", pid, "eValue") + run("symbols", pid, "ce_value")
                check("the symbol table names the writer", "ce_writer" in symbols and ("ce_value" in symbols or "ceValue" in symbols),
                      symbols[:2000])
            modules = run("modules", pid)
            check("the executable is its own module", path.name in modules, modules)

            run("write", pid, hex(fixture.value), 7654321, "--type", "i32")
            read = run("read", pid, hex(fixture.value), "--type", "i32")
            check("typed write reaches the program and reads back", fixture.command("r") == 7654321 and "7654321" in read, read)

            first = run("scan", pid, "--type", "i32", "--value", 7654321)
            snapshot = re.search(r"^Results: (.+)$", first, re.M)
            check("a whole-process first scan finds the value", f"{fixture.value:#x}" in first.lower() and snapshot, first[-2000:])
            run("write", pid, hex(fixture.value), 7654322, "--type", "i32")
            nxt = run("scan", pid, "--type", "i32", "--value", 7654322, "--previous", snapshot.group(1)) if snapshot else ""
            check("a next scan follows the changed value", f"{fixture.value:#x}" in nxt.lower(), nxt[-2000:])

            if True:   # Linux and Windows programs alike
                # Lua over the same memory (C1 to C3), then the refusals: a write
                # to memory the program has not mapped, and a value it does not hold.
                lua_memory = subprocess.run([cescan, "lua", "-e",
                    f"assert(openProcess({pid}))\n"
                    "local info = getTargetInfo()\n"
                    "assert(info and info.live and info.transport == 'local', 'target info')\n"
                    f"assert(writeInteger({fixture.value}, 2468), 'writeInteger')\n"
                    f"assert(readInteger({fixture.value}) == 2468, 'readInteger')\n"
                    "local scan = createMemScan()\n"
                    "assert(scan:firstScan(0, 2, '2468', 0, 0xffffffffffff, 4))\n"
                    f"local found = false\nfor i = 0, scan:getFoundCount() - 1 do if scan:getAddress(i) == {fixture.value} then found = true end end\n"
                    "assert(found, 'memscan')\n"
                    "assert(not writeInteger(0x10, 5), 'a write to unmapped memory reported success')\n"
                    "print('LUA_MEMORY_OK')\n"], capture_output=True, text=True, timeout=120)
                check("Lua reads the target, writes it and finds the value with a memory scan",
                      lua_memory.returncode == 0 and "LUA_MEMORY_OK" in lua_memory.stdout and fixture.command("r") == 2468,
                      lua_memory.stdout + lua_memory.stderr)
                bad_write = subprocess.run([cescan, "write", str(pid), "0x10", "5", "--type", "i32"],
                                           capture_output=True, text=True, timeout=60)
                absent = run("scan", pid, "--type", "i32", "--value", 987654321)
                check("a write to unmapped memory fails and a scan for an absent value does not list the field",
                      bad_write.returncode != 0 and fixture.command("r") == 2468 and f"{fixture.value:#x}" not in absent.lower(),
                      bad_write.stdout + bad_write.stderr + absent[-1000:])
                run("write", pid, hex(fixture.value), 7654322, "--type", "i32")

            pointers = run("pointerscan", pid, hex(fixture.value), 1, 64)
            check("a pointer scan finds the static pointer path",
                  path.name in pointers and f"-> {fixture.value:#x}" in pointers.lower(), pointers[-2000:])
            lua_pointers = subprocess.run([cescan, "lua", "-e", f"""
assert(openProcess({pid}))
local resolved = false
for _, path in ipairs(pointerScan({fixture.value}, 1, 64) or {{}}) do
  if path.moduleBase + path.baseOffset == {fixture.pointer} then resolved = true end
end
assert(resolved, 'Lua pointerScan missed the static path')
local none = pointerScan({fixture.value} + 0x100000, 1, 64) or {{}}
assert(#none == 0, 'a path to an address nothing points at')
print('LUA_POINTERS_OK')
"""], capture_output=True, text=True, timeout=600)
            check("Lua pointerScan finds the static path and none to an address nothing points at",
                  lua_pointers.returncode == 0 and "LUA_POINTERS_OK" in lua_pointers.stdout,
                  lua_pointers.stdout + lua_pointers.stderr)

            original = aob(pid, fixture.hook)
            if patch_refused:
                # No allocation or assembler backend: the CLI and Lua refuse
                # the code cave with the capability's reason and change nothing.
                with tempfile.TemporaryDirectory() as directory:
                    script = pathlib.Path(directory) / "hook.aa"
                    script.write_text(hook_script(fixture, fixture.hook, original))
                    cli_hook = subprocess.run([cescan, "autoasm", str(pid), str(script)], capture_output=True, text=True,
                                              timeout=60)
                lua_hook = subprocess.run([cescan, "lua", "-e", f"""
assert(openProcess({pid}))
local ok, why = autoAssemble([==[{hook_script(fixture, fixture.hook, original)}]==])
assert(not ok and why, 'a code cave was accepted')
print('LUA_HOOK_REFUSED ' .. tostring(why))
"""], capture_output=True, text=True, timeout=60)
                reason_feature = "allocate memory" if refused("allocate memory") else "assemble"
                cli_text = cli_hook.stdout + cli_hook.stderr
                check(f"an Auto Assembler code cave is refused with the reason ({caps[reason_feature][1]}) and the code is unchanged",
                      cli_hook.returncode != 0 and says_why(reason_feature, cli_text) and aob(pid, fixture.hook) == original and
                      fixture.command("b") == 7654323, cli_text)
                check("Lua autoAssemble refuses the code cave with the reason and changes nothing",
                      "LUA_HOOK_REFUSED" in lua_hook.stdout and says_why(reason_feature, lua_hook.stdout) and
                      aob(pid, fixture.hook) == original, lua_hook.stdout + lua_hook.stderr)
                run("write", pid, hex(fixture.value), 1001, "--type", "i32")   # as the later checks expect
            else:
                with tempfile.TemporaryDirectory() as directory:
                    script = pathlib.Path(directory) / "hook.aa"
                    script.write_text(hook_script(fixture, fixture.hook, original))
                    hook = subprocess.Popen([cescan, "autoasm", str(pid), str(script), "--disable-after", "4"],
                                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
                    time.sleep(2)
                    hooked = fixture.command("b")
                    output = hook.communicate(timeout=30)[0]
                restored = aob(pid, fixture.hook)
                check("an Auto Assembler hook with a code cave changes the program's behavior", hooked == 1000, output)
                check("disabling the hook restores the original bytes and behavior",
                      restored == original and fixture.command("b") == 1001 and "Disabled" in output, output)

                if True:   # Linux and Windows programs alike
                    # Lua: the same hook through autoAssemble, undone with its
                    # disable info; a script that does not assemble changes nothing.
                    lua_script = hook_script(fixture, fixture.hook, original)
                    local_hook = subprocess.Popen([cescan, "lua", "-e", f"""
    assert(openProcess({pid}))
    local script = [==[{lua_script}]==]
    local site = getAddress('{fixture.hook}')
    local before = table.concat(readBytes(site, 5, true), ',')
    local bad, why = autoAssemble("[ENABLE]\\n{fixture.hook}:\\nnosuchinstruction eax\\n[DISABLE]\\n")
    assert(not bad, 'a broken script assembled')
    assert(table.concat(readBytes(site, 5, true), ',') == before, 'a broken script changed the code')
    print('LUA_BROKEN_REFUSED'); io.flush()
    local ok, info = autoAssemble(script)
    assert(ok, 'enable: ' .. tostring(info))
    print('LUA_HOOKED'); io.flush()
    io.read()
    assert(autoAssemble(script, info), 'disable')
    print('LUA_UNHOOKED'); io.flush()
    """], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
                    seen, lua_hooked = [], None
                    for line in pipe_lines(local_hook, time.monotonic() + 120):
                        seen.append(line)
                        if line.startswith("LUA_HOOKED"):
                            lua_hooked = fixture.command("b")
                            local_hook.stdin.write("go\n")
                            local_hook.stdin.flush()
                    local_hook.wait(timeout=30)
                    output = "".join(seen)
                    after = fixture.command("b")
                    check("Lua autoAssemble hooks the program, its disable info undoes it, a broken script changes nothing",
                          lua_hooked == 1000 and "LUA_BROKEN_REFUSED" in output and "LUA_UNHOOKED" in output and
                          aob(pid, fixture.hook) == original and after == 1001,
                          output + f"hooked={lua_hooked} after={after}")

            if watch_refused:
                refusal = subprocess.run([cescan, "watch", str(pid), hex(fixture.value), "--duration", "1"],
                                         capture_output=True, text=True, timeout=60)
                written = fixture.command("b")
                check("find-what-writes is refused with the reason (no hardware watchpoint backend)",
                      refusal.returncode != 0 and says_why("hardware watchpoint", refusal.stderr) and written == 1002,
                      refusal.stdout + refusal.stderr)
            else:
                watch = subprocess.Popen([cescan, "watch", str(pid), hex(fixture.value), "--duration", "4"],
                                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
                time.sleep(2)
                written = fixture.command("b")
                output = watch.communicate(timeout=30)[0]
                check("find-what-writes names the writer instruction",
                      written == 1002 and re.search(r"ce_writer|" + f"{fixture.writer:x}", output.lower()) is not None, output)
            if fixture.windows:
                # A write on a thread the program starts after the watch began:
                # the default main-thread watch misses it (and says so); with
                # WOLFCE_WINE_WATCH_ALL_THREADS=1 every thread is watched.
                outputs = []
                for opt_in in (False, True):
                    env = dict(os.environ)
                    env.pop("WOLFCE_WINE_WATCH_ALL_THREADS", None)
                    if opt_in:
                        env["WOLFCE_WINE_WATCH_ALL_THREADS"] = "1"
                    watch = subprocess.Popen([cescan, "watch", str(pid), hex(fixture.value), "--duration", "4"],
                                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env)
                    time.sleep(2)
                    written = fixture.command("t")
                    outputs.append((written, watch.communicate(timeout=30)[0]))
                (missed_value, missed), (caught_value, caught) = outputs
                check("find-what-writes on Wine: the main-thread watch misses another thread's write and says so; "
                      "WOLFCE_WINE_WATCH_ALL_THREADS=1 catches it",
                      missed_value == 1003 and "WOLFCE_WINE_WATCH_ALL_THREADS" in missed and
                      caught_value == 1004 and re.search(f"{fixture.writer:x}", caught.lower()) is not None and
                      fixture.command("r") == 1004, missed + "\n----\n" + caught)
                run("write", pid, hex(fixture.value), 1002, "--type", "i32")   # as the later checks expect
            if True:   # Linux and Windows programs alike
                unmapped = subprocess.run([cescan, "watch", str(pid), "0x10", "--duration", "1"],
                                          capture_output=True, text=True, timeout=60)
                check("find-what-writes refuses an address the program has not mapped",
                      unmapped.returncode != 0 and fixture.command("r") == 1002, unmapped.stdout + unmapped.stderr)

            if debug_refused:
                # debug_setBreakpoint returns its id and, as a second result, why
                # no real breakpoint exists.
                code = subprocess.run([cescan, "lua", "-e", f"assert(openProcess({pid}))\n"
                                       f"local id, why = debug_setBreakpoint({fixture.writer})\n"
                                       "assert(why, 'no reason for a breakpoint that cannot stop')\n"
                                       "print('BREAKPOINT_REFUSED ' .. why)\n"], capture_output=True, text=True, timeout=60)
                check("a Lua debugger breakpoint says why it cannot stop (no debugger backend) and the program runs on",
                      "BREAKPOINT_REFUSED" in code.stdout and says_why("debugger", code.stdout) and fixture.command("b") == 1003,
                      code.stdout + code.stderr)
            else:
                script = (f"assert(openProcess({pid}))\n"
                          "local hit = nil\n"
                          "function debugger_onBreakpoint() hit = BPAddress; return 1 end\n"
                          f"assert(debug_setBreakpoint({fixture.writer}))\n"
                          "print('SESSION_READY'); io.flush()\n"
                          "for i = 1, 100 do debug_pumpEvents(100); if hit then break end end\n"
                          f"assert(hit == {fixture.writer}, 'breakpoint did not stop at the writer: ' .. tostring(hit))\n"
                          f"debug_removeBreakpoint({fixture.writer})\n"
                          "print('SESSION_HIT'); io.flush()\n")
                debugger = subprocess.Popen([cescan, "lua", "-e", script], stdout=subprocess.PIPE,
                                            stderr=subprocess.PIPE, text=True, bufsize=1)
                ready = select.select([debugger.stdout], [], [], 15)[0] and debugger.stdout.readline().strip() == "SESSION_READY"
                if ready:
                    fixture.send("b")
                output, error = debugger.communicate(timeout=30)
                check("a Lua debugger breakpoint stops at the writer and the call completes",
                      ready and debugger.returncode == 0 and "SESSION_HIT" in output and fixture.reply() == 1003,
                      output + error)
            if fixture.windows:
                # A Linux library cannot load into a Windows program: refused
                # with the reason. executeCode, executeCodeEx and injectDLL run
                # on Wolf CE's in-game Windows thread (the value goes back
                # after), also for a 32-bit program in a 32-bit Linux process.
                calls = (f"local before = readInteger({fixture.value})\n"
                         f"local ran, why = executeCode({fixture.writer})\n"
                         "assert(ran, 'executeCode: ' .. tostring(why))\n"
                         f"assert(readInteger({fixture.value}) == before + 1, 'the writer did not run')\n"
                         f"local ex, exWhy = executeCodeEx(0, nil, {fixture.writer})\n"
                         "assert(ex, 'executeCodeEx: ' .. tostring(exWhy))\n"
                         f"assert(readInteger({fixture.value}) == before + 2, 'executeCodeEx did not run the writer')\n"
                         f"writeInteger({fixture.value}, before)\n"
                         "local d, dWhy = injectDLL([[" + WINE_DLL + "]])\n"
                         "assert(d, 'injectDLL: ' .. tostring(dWhy))\n"
                         "local m, mWhy = injectDLL([[C:\\nowhere\\ce-probe.dll]])\n"
                         "assert(not m and mWhy, 'a missing DLL was accepted')\n")
                native = subprocess.run([cescan, "lua", "-e",
                    f"assert(openProcess({pid}))\n"
                    "local a, e = injectLibrary('/nonexistent/ce-probe.so')\n"
                    "assert(a == nil and tostring(e):find('Wine', 1, true), 'injectLibrary: ' .. tostring(e))\n"
                    + calls +
                    "print('NATIVE_OK')\n"], capture_output=True, text=True, timeout=90)
                check("executeCode, executeCodeEx and injectDLL work (a missing DLL and a Linux library are refused)",
                      native.returncode == 0 and "NATIVE_OK" in native.stdout, native.stdout + native.stderr)
                injected = run("inject", pid, WINE_DLL, expect=None)
                modules = run("modules", pid)
                check("cescan inject loads a Windows DLL into the program",
                      "Loaded" in injected and "version.dll" in modules.lower(), injected + modules[-1500:])
            expected = 1003
            if not fixture.windows:
                def lua(script):
                    result = subprocess.run([cescan, "lua", "-e", f"assert(openProcess({pid}))\n" + script],
                                            capture_output=True, text=True, timeout=60)
                    return result.returncode, result.stdout + result.stderr
                # Symbols resolve as soon as the process is open, as in CE.
                code, output = lua(f"assert(getAddress('{fixture.hook}') == {fixture.writer}, tostring(getAddress('{fixture.hook}')))\n"
                                   "print('SYMBOL_OK')\n")
                check("Lua resolves the program's own symbol right after openProcess", code == 0 and "SYMBOL_OK" in output, output)
                if watch_refused and trace_refused:
                    # No watchpoint or trace backend: Lua and the CLI refuse
                    # with the reason, and the program is never stopped.
                    code, output = lua(f"local hits, why = findWhatWrites({fixture.value}, 1)\n"
                                       "assert(hits == nil and why, 'findWhatWrites without a backend')\n"
                                       "print('WATCH_REFUSED ' .. why)\n"
                                       f"local steps, traceWhy = breakAndTrace({fixture.writer}, 8)\n"
                                       "assert(steps == nil and traceWhy, 'breakAndTrace without a backend')\n"
                                       "print('TRACE_REFUSED ' .. traceWhy)\n")
                    check("Lua findWhatWrites and breakAndTrace are refused with the reason",
                          code == 0 and says_why("hardware watchpoint", output) and says_why("instruction trace", output), output)
                    traced = subprocess.run([cescan, "trace", str(pid), hex(fixture.writer), "6"],
                                            capture_output=True, text=True, timeout=60)
                    stopped = subprocess.run([cescan, "break", str(pid), hex(fixture.writer)],
                                             capture_output=True, text=True, timeout=60)
                    unmapped = subprocess.run([cescan, "break", str(pid), "0x10"], capture_output=True, text=True, timeout=30)
                    check("cescan trace and break are refused with the reason; an unmapped address is refused as not mapped",
                          traced.returncode != 0 and says_why("instruction trace", traced.stderr) and
                          stopped.returncode != 0 and (says_why("instruction trace", stopped.stderr) or
                                                       says_why("debugger", stopped.stderr)) and
                          unmapped.returncode != 0 and "not mapped" in unmapped.stderr and fixture.command("r") == expected,
                          traced.stderr + stopped.stderr + unmapped.stderr)
                else:
                    # Lua's findWhatWrites and breakAndTrace on the local program,
                    # each while the program calls its writer; an unmapped address
                    # reports nothing (the same checks as over ceserver below).
                    debugging = subprocess.Popen([cescan, "lua", "-e", f"""
    assert(openProcess({pid}))
    print('LOCAL_WATCHING'); io.flush()
    local hits, why = findWhatWrites({fixture.value}, 4)
    assert(hits, 'findWhatWrites: ' .. tostring(why))
    local seen = false
    for _, h in ipairs(hits) do if h.address >= {fixture.writer} and h.address < {fixture.writer} + 0x100 then seen = true end end
    assert(seen, 'findWhatWrites did not list the writer (' .. #hits .. ' hits)')
    print('LOCAL_WRITES_FOUND'); io.flush()
    local none, noneWhy = findWhatWrites(0x10, 1)
    assert(none == nil or #none == 0, 'a watch on unmapped memory reported writes')
    print('LOCAL_UNMAPPED_WATCH ' .. tostring(noneWhy)); io.flush()
    print('LOCAL_TRACING'); io.flush()
    local steps, traceWhy = breakAndTrace({fixture.writer}, 8)
    assert(steps and #steps > 0, 'breakAndTrace: ' .. tostring(traceWhy))
    assert(steps[1].address == {fixture.writer}, string.format('the trace starts at %x', steps[1].address))
    print('LOCAL_TRACED ' .. #steps); io.flush()
    """], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
                    seen_lines, calls = [], 0
                    deadline = time.monotonic() + 120
                    while time.monotonic() < deadline and select.select([debugging.stdout], [], [], 1):
                        line = debugging.stdout.readline()
                        if not line:
                            break
                        seen_lines.append(line)
                        if line.startswith("LOCAL_WATCHING") or line.startswith("LOCAL_TRACING"):
                            time.sleep(1.5)
                            calls += 1
                            if line.startswith("LOCAL_TRACING"):
                                fixture.send("b")      # stopped at the writer until the trace ends
                            else:
                                fixture.command("b")
                    debugging.wait(timeout=60)
                    if calls == 2:
                        fixture.reply()                # the traced call completes once the trace ends
                    expected += calls
                    output = "".join(seen_lines)
                    check("Lua findWhatWrites names the writer, and a watch on unmapped memory reports nothing",
                          "LOCAL_WRITES_FOUND" in output and "LOCAL_UNMAPPED_WATCH" in output, output)
                    check("Lua breakAndTrace steps the program from its writer", "LOCAL_TRACED" in output, output)
                    # The CLI's break and trace: each waits for the program's next
                    # call of its writer; an unmapped address and a trace no
                    # thread reaches are refused with their reason.
                    def cli_stop(kind, extra):
                        stopper = subprocess.Popen([cescan, kind, str(pid), hex(fixture.writer)] + extra,
                                                   stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
                        got, sent = [], False
                        deadline = time.monotonic() + 60
                        while time.monotonic() < deadline and select.select([stopper.stdout], [], [], 1):
                            line = stopper.stdout.readline()
                            if not line:
                                break
                            got.append(line)
                            if "waiting for a thread" in line and not sent:
                                fixture.send("b")      # stopped at the writer until the command lets it go
                                sent = True
                        stopper.wait(timeout=60)
                        if sent:
                            fixture.reply()
                        return stopper.returncode, "".join(got), sent
                    code, traced, sent = cli_stop("trace", ["6"])
                    expected += 1 if sent else 0
                    check("cescan trace single-steps the program from its writer",
                          code == 0 and "6 step(s) traced" in traced and hex(fixture.writer)[2:] in traced.split("\n", 2)[1],
                          traced)
                    code, stopped, sent = cli_stop("break", [])
                    expected += 1 if sent else 0
                    unmapped = subprocess.run([cescan, "break", str(pid), "0x10"], capture_output=True, text=True, timeout=30)
                    unreached = subprocess.run([cescan, "trace", str(pid), hex(fixture.writer), "--timeout", "1"],
                                               capture_output=True, text=True, timeout=30)
                    check("cescan break stops at the writer with its registers; unmapped and unreached addresses are refused",
                          code == 0 and "stopped at " + hex(fixture.writer) in stopped and "the program runs on" in stopped and
                          unmapped.returncode == 2 and "not mapped" in unmapped.stderr and unreached.returncode == 3 and
                          "no thread reached" in unreached.stderr and fixture.command("r") == expected,
                          stopped + unmapped.stderr + unreached.stderr)
                maps = open(f"/proc/{pid}/maps").read()
                dynamic = re.search(r"/(ld-linux[^/\s]*|ld-musl[^/\s]*|libc\.so\.6)$", maps, re.M) is not None
                if call_refused:
                    # No native call backend: a new thread, a call on one of
                    # the program's threads and createRemoteThread say why.
                    code, output = lua(f"local r, e = executeCode({fixture.writer})\n"
                                       "assert(r == nil and e, 'executeCode without a backend')\n"
                                       f"local x, xe = executeCodeEx(0, nil, {fixture.writer})\n"
                                       "assert(x == nil and xe, 'executeCodeEx without a backend')\n"
                                       f"local ok, te = pcall(createRemoteThread, {fixture.writer})\n"
                                       "print('CALLS_REFUSED ' .. tostring(e) .. ' | ' .. tostring(xe) .. ' | ' .. tostring(te))\n")
                    called = subprocess.run([cescan, "call", str(pid), hex(fixture.writer)], capture_output=True, text=True,
                                            timeout=60)
                    check("native calls (executeCode, executeCodeEx, cescan call) are refused with the reason",
                          code == 0 and "CALLS_REFUSED" in output and says_why("create remote thread", output) and
                          called.returncode != 0 and says_why("create remote thread", called.stderr) and
                          fixture.command("r") == expected, output + called.stderr)
                elif dynamic:
                    # Every thread blocked in a system call: refused with the reason.
                    code, output = lua(f"local r, e = executeCode({fixture.writer})\n"
                                       "assert(r == nil and tostring(e):find('blocked in a system call', 1, true), tostring(e))\n"
                                       "print('PARKED_REFUSED')\n")
                    check("a native call into a wholly syscall-parked program is refused with its reason",
                          code == 0 and "PARKED_REFUSED" in output, output)
                    # A thread executing user code (like a game loop) hosts the call.
                    spinning = fixture.command("s") == 1
                    code, output = lua(f"assert(executeCode({fixture.writer}))\nprint('CALLED')\n")
                    stopped = fixture.command("x") == 0
                    expected += 1
                    check("executeCode runs the program's own function on a new thread",
                          spinning and stopped and code == 0 and "CALLED" in output and fixture.command("r") == expected, output)
                elif fixture.hook.startswith("main."):
                    # A Go program: its functions take Go's register ABI and
                    # need a goroutine, so a new thread is refused, and a call
                    # on its own thread runs only with WOLFCE_GO_CALLS=1.
                    code, output = lua(f"local r, e = executeCode({fixture.writer})\n"
                                       "assert(r == nil and tostring(e):find('Go function', 1, true), tostring(e))\n"
                                       "print('GO_THREAD_REFUSED')\n")
                    spinning = fixture.command("s") == 1
                    unflagged = subprocess.run([cescan, "call", str(pid), "main.ce_add", "3", "4"], capture_output=True,
                                               text=True, timeout=60)
                    check("a Go program refuses a new thread for a Go function, and a call without WOLFCE_GO_CALLS=1, "
                          "with the reason", code == 0 and "GO_THREAD_REFUSED" in output and unflagged.returncode != 0 and
                          "WOLFCE_GO_CALLS" in unflagged.stderr and fixture.command("r") == expected,
                          output + unflagged.stdout + unflagged.stderr)
                    go_env = dict(os.environ, WOLFCE_GO_CALLS="1")
                    results = [subprocess.run([cescan, "call", str(pid), "main.ce_add", "3", "4"], capture_output=True,
                                              text=True, timeout=60, env=go_env) for _ in range(10)]
                    ran = subprocess.run([cescan, "lua", "-e", f"assert(openProcess({pid}))\n"
                                          f"print('GO_ON_THREAD ' .. assert(executeCodeEx(0, nil, {fixture.writer})))\n"],
                                         capture_output=True, text=True, timeout=60, env=go_env)
                    stopped = fixture.command("x") == 0
                    expected += 10 * 12 + 1
                    finals = [int(r.stdout.split()[0]) for r in results if r.returncode == 0 and r.stdout.split()]
                    check("with WOLFCE_GO_CALLS=1, cescan call passes Go's register arguments (ten calls) and Lua "
                          "executeCodeEx runs a Go function on the program's own thread",
                          spinning and stopped and len(finals) == 10 and finals == sorted(finals) and
                          "GO_ON_THREAD" in ran.stdout and fixture.command("r") == expected,
                          "".join(r.stdout + r.stderr for r in results) + ran.stdout + ran.stderr)
                else:
                    # Static programs carry only the thread functions they use.
                    code, output = lua(f"local r, e = executeCode({fixture.writer})\n"
                                       "assert(r == nil and tostring(e):find('static program', 1, true), tostring(e))\n"
                                       "print('STATIC_REFUSED')\n")
                    check("a static program without pthread_detach refuses native calls with that reason",
                          code == 0 and "STATIC_REFUSED" in output, output)
                    # A call on one of the program's own threads needs no thread
                    # functions: the CLI and Lua run its writer on the thread
                    # that executes user code. (Go programs are checked above:
                    # their functions take Go's registers.)
                    if not fixture.windows and fixture.hook == "ce_writer":
                        spinning = fixture.command("s") == 1
                        called = subprocess.run([cescan, "call", str(pid), hex(fixture.writer)], capture_output=True, text=True,
                                                timeout=60)
                        code, output = lua(f"local v = assert(executeCodeEx(0, nil, {fixture.writer}))\nprint('ON_THREAD ' .. v)\n")
                        stopped = fixture.command("x") == 0
                        expected += 2
                        check("a static program: cescan call and Lua executeCodeEx run its function on its own thread",
                              spinning and stopped and called.returncode == 0 and code == 0 and "ON_THREAD" in output and
                              fixture.command("r") == expected, called.stdout + called.stderr + output)
                library = loadable_library(pid, maps)
                if inject_refused:
                    code, output = lua(f"local h, e = injectLibrary('{library or '/nonexistent/ce-probe.so'}')\n"
                                       "assert(h == nil and e, 'injectLibrary without a backend')\n"
                                       "print('INJECT_REFUSED ' .. e)\n")
                    injected = subprocess.run([cescan, "inject", str(pid), str(library or "/nonexistent/ce-probe.so")],
                                              capture_output=True, text=True, timeout=60)
                    check("library injection (Lua injectLibrary, cescan inject) is refused with the reason",
                          code == 0 and says_why("inject library", output) and injected.returncode != 0 and
                          says_why("inject library", injected.stdout + injected.stderr), output + injected.stdout + injected.stderr)
                # The library must be one the program itself can open (a sandbox
                # sharing the host's /usr, like bwrap --ro-bind / /, can).
                elif library and pathlib.Path(f"/proc/{pid}/root{library}").is_file():
                    fixture.command("s")
                    code, output = lua(f"local h, e = injectLibrary('{library}')\nassert(h, tostring(e))\nprint('LOADED')\n")
                    fixture.command("x")
                    check("injectLibrary loads a real shared library into the program",
                          code == 0 and "LOADED" in output and str(library) in open(f"/proc/{pid}/maps").read(), output)
                    # The CLI: a function call and a library load on a running
                    # thread, and the explicit refusals.
                    fixture.command("s")
                    called = run("call", pid, "getpid", expect=None)
                    injected = run("inject", pid, library, expect=None)
                    # Lua: a call on the program's thread, and a shared block
                    # mapped into it and into Wolf CE.
                    code_shared, shared = lua("local t = createRemoteThread(getAddress('getpid'))\n"
                                              "print('THREAD_RESULT=' .. t.Result, t.waitForThread())\n"
                                              f"local there, why = allocateSharedMemory('gate{pid}', 8192)\n"
                                              # A sandbox with its own /dev (bwrap --dev) cannot see the block: refused.
                                              "if not there then assert(tostring(why):find('container', 1, true), why) else\n"
                                              f"local here = assert(allocateSharedMemoryLocal('gate{pid}'))\n"
                                              "assert(writeInteger(there, 424242))\n"
                                              "assert(readIntegerLocal(here) == 424242, 'shared block') end\n"
                                              "assert(not pcall(allocateSharedMemory, 'bad/name'), 'a bad name')\n"
                                              "print('SHARED_OK')\n")
                    fixture.command("x")
                    try:
                        os.unlink(f"/dev/shm/wolfce-gate{pid}")
                    except OSError:
                        pass
                    missing = subprocess.run([cescan, "inject", str(pid), "/nonexistent/ce-probe.so"], capture_output=True, text=True, timeout=60)
                    unknown = subprocess.run([cescan, "call", str(pid), "no_such_function_anywhere"], capture_output=True, text=True, timeout=60)
                    own_pid = int(re.search(r"^NSpid:\s+(.*)$", open(f"/proc/{pid}/status").read(), re.M).group(1).split()[-1])
                    check("cescan call runs a function on the program's thread and prints its result",
                          called.split()[0:1] == [str(own_pid)], called)
                    check("Lua createRemoteThread and a shared block mapped into the program and into Wolf CE",
                          code_shared == 0 and f"THREAD_RESULT={own_pid}" in shared and "SHARED_OK" in shared, shared)
                    check("cescan inject loads a library; a missing library and an unknown function are refused",
                          "Loaded" in injected and missing.returncode != 0 and unknown.returncode != 0 and
                          "no function" in unknown.stderr, injected + missing.stderr + unknown.stderr)
                elif "ld-musl" not in maps and "libc.so.6" not in maps:
                    code, output = lua("local h, e = injectLibrary('/nonexistent/ce-probe.so')\n"
                                       # musl static has no dlopen; glibc static has one but
                                       # this idle program has no thread to host the call.
                                       "assert(h == nil and tostring(e):find('dlopen', 1, true), tostring(e))\n"
                                       "print('NO_LOADER')\n")
                    check("a static program refuses library injection with an explicit reason",
                          code == 0 and "NO_LOADER" in output, output)
            check("the program keeps running after every frontend detached", fixture.command("r") == expected)
            if args.gui:
                run("write", pid, hex(fixture.value), 24681357, "--type", "i32")
                maps = open(f"/proc/{pid}/maps").read()
                gui_library = loadable_library(pid, maps) if not fixture.windows else None
                gui_library = str(gui_library) if gui_library and pathlib.Path(f"/proc/{pid}/root{gui_library}").is_file() else ""
                if inject_refused:
                    gui_library = ""
                if fixture.windows:
                    # A Windows program: one of Wine's own DLLs, through LoadLibraryW.
                    gui_library = WINE_DLL
                # A target without a backend for a window's feature (RISC-V,
                # 32-bit ARM) runs the scan, edit and pointer windows; the
                # debugger window must refuse it with the reason.
                gui_env = dict(os.environ, QT_QPA_PLATFORM="offscreen", WOLFCE_GATE_POINTER_SCAN="1")
                if not watch_refused:
                    gui_env["WOLFCE_GATE_FIND_WRITES"] = "1"
                if debug_refused:
                    gui_env["WOLFCE_GATE_DEBUGGER_REFUSED"] = caps["debugger"][1]
                hook_file = None
                if not patch_refused:
                    hook_file = tempfile.NamedTemporaryFile("w", suffix=".aa", delete=False)
                    hook_file.write(hook_script(fixture, fixture.hook, aob(pid, fixture.hook)))
                    hook_file.close()
                    gui_env["WOLFCE_GATE_HOOK_SCRIPT"] = hook_file.name
                # Call Function Here... from the Memory Viewer.
                # A Go program's function is called with WOLFCE_GO_CALLS=1 (Go's
                # register ABI, on a thread in Go code).
                gui_call = not fixture.windows and not call_refused and fixture.hook in ("ce_writer", "main.ce_writer")
                if gui_call:
                    gui_env["WOLFCE_GATE_GUI_CALL"] = "1"
                    if fixture.hook.startswith("main."):
                        gui_env["WOLFCE_GO_CALLS"] = "1"
                call_before = call_after = None
                call_line = ""
                smoke = subprocess.Popen([str((args.build / "gui_lifecycle_smoke").resolve()), "--target", str(pid),
                                          hex(fixture.value), hex(fixture.writer)] + ([gui_library] if gui_library else []),
                                         stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                                         bufsize=1, env=gui_env)
                lines = []
                deadline = time.monotonic() + (150 if gui_library else 60)
                # Lines from the raw pipe: a buffered readline would keep later
                # lines (GUI_TARGET_SPIN) where select() cannot see them.
                pending, ended, writes = b"", False, 0
                while time.monotonic() < deadline and not ended:
                    if b"\n" not in pending:
                        if not select.select([smoke.stdout], [], [], 1)[0]:
                            continue
                        chunk = os.read(smoke.stdout.fileno(), 65536)
                        if not chunk:
                            ended = True
                        pending += chunk
                        if b"\n" not in pending:
                            continue
                    raw, pending = pending.split(b"\n", 1)
                    line = raw.decode(errors="replace") + "\n"
                    lines.append(line)
                    if os.environ.get("WOLFCE_GATE_DEBUG"): print("GUI>", line.rstrip(), flush=True)
                    if line.startswith("GUI_TARGET_ARMED"):
                        fixture.send("b")
                    elif line.startswith("GUI_TARGET_SPIN"):     # a thread running user code for the GUI's native call
                        if not fixture.windows:   # Wolf CE's in-game thread serves a Windows program
                            fixture.command("s")
                        smoke.stdin.write("go\n"); smoke.stdin.flush()
                    elif line.startswith("GUI_TARGET_INJECTED"):
                        if not fixture.windows:
                            fixture.command("x")
                        smoke.stdin.write("stopped\n"); smoke.stdin.flush()
                    elif line.startswith("GUI_TARGET_HOOKED") or line.startswith("GUI_TARGET_UNHOOKED"):
                        fixture.command("b")
                        smoke.stdin.write("go\n"); smoke.stdin.flush()
                    elif line.startswith("GUI_TARGET_CALL_SPIN"):
                        call_before = fixture.command("r")
                        fixture.command("s")
                        smoke.stdin.write("go\n"); smoke.stdin.flush()
                    elif line.startswith("GUI_TARGET_CALLED"):
                        call_line = line
                        fixture.command("x")
                        call_after = fixture.command("r")
                        if "ran=1" in line:
                            writes += 1
                        smoke.stdin.write("stopped\n"); smoke.stdin.flush()
                    elif line.startswith("GUI_TARGET_WATCH"):     # also _STOPPED: one write of the field each
                        writes += 1
                        fixture.command("b")
                        smoke.stdin.write("written\n"); smoke.stdin.flush()
                rest = smoke.communicate(timeout=30)[0]
                output = "".join(lines) + pending.decode(errors="replace") + rest
                called = fixture.reply() if "GUI_TARGET_ARMED" in output else None
                window_checks = (3 + (1 if debug_refused else 3) + 2 + (0 if watch_refused else 2) +
                                 (2 if hook_file else 0) + (2 if gui_library else 0) + (1 if gui_call else 0))
                if gui_call:
                    check("Memory Viewer > Tools > Call Function Here... runs the program's function on its own thread",
                          "ran=1" in call_line and call_before is not None and call_after == call_before + 1,
                          call_line + f" counter {call_before} -> {call_after}")
                if hook_file:
                    os.unlink(hook_file.name)
                if debug_refused:
                    check(f"the GUI scans, edits and pointer-scans the target, and its debugger window refuses it with the reason "
                          f"({window_checks} window checks)",
                          smoke.returncode == 0 and f"GUI_TARGET_RESULT=PASSED checks={window_checks}" in output, output)
                else:
                    check(f"the GUI scans, edits, hooks, injects, finds the writer and debugs the target ({window_checks} window checks)",
                          smoke.returncode == 0 and f"GUI_TARGET_RESULT=PASSED checks={window_checks}" in output, output)
                    check("the program's GUI-interrupted call completes after detach", called == 13580 + writes, output)
            if args.ceserver and not fixture.windows:
                server = subprocess.Popen([cescan, "ceserver", "--port", "0"], stdout=subprocess.PIPE,
                                          stderr=subprocess.STDOUT, text=True, bufsize=1)
                port = None
                try:
                    listening = select.select([server.stdout], [], [], 10)[0] and server.stdout.readline()
                    port = re.search(r"127\.0\.0\.1:(\d+)", listening or "")
                    check("cescan ceserver listens on loopback", port is not None, listening or "")
                    original = aob(pid, hex(fixture.writer))
                    hook = hook_script(fixture, f"{fixture.writer:#x}", original, define=False)
                    remote = subprocess.Popen([cescan, "lua", "-e", f"""
assert(connectToCeserver('127.0.0.1', {port.group(1) if port else 1}, {pid}))
local info = getTargetInfo()
assert(info.transport == 'ceserver', 'transport ' .. tostring(info.transport))
assert(writeInteger({fixture.value}, 4242))
print('REMOTE_WRITTEN'); io.flush()
-- 48-bit user space: ARM64 PIE programs load near 0xaaaaaaaa0000.
local scan = createMemScan()
assert(scan:firstScan(0, 2, '4242', 0, 0xffffffffffff, 4))
local function has(s) for i = 0, s:getFoundCount() - 1 do if s:getAddress(i) == {fixture.value} then return true end end end
assert(has(scan), 'first scan over ceserver missed the value')
assert(writeInteger({fixture.value}, 4243))
assert(scan:nextScan(0, 2, '4243', 0, 0xffffffffffff, 4))
assert(has(scan), 'next scan over ceserver missed the value')
print('REMOTE_SCANNED'); io.flush()
local resolved = false
for _, path in ipairs(pointerScan({fixture.value}, 1, 64) or {{}}) do
  if path.moduleBase + path.baseOffset == {fixture.pointer} then resolved = true end
end
assert(resolved, 'pointer scan over ceserver missed the static path')
print('REMOTE_POINTERS'); io.flush()
local hook = [[{hook}]]
local ok, disable = autoAssemble(hook)
if {'true' if fixture.arm64 or patch_refused else 'false'} then
  -- Remote ARM and RISC-V code writes have no backend yet: refused explicitly.
  -- (Wolf CE's server cannot allocate in an ARM32 or RISC-V program; the
  -- reason is the server's own error or the capability's.)
  assert(not ok and disable and tostring(disable) ~= '', tostring(disable))
  print('REMOTE_HOOK_REFUSED'); io.flush()
else
  assert(ok, tostring(disable))
  print('REMOTE_HOOKED'); io.flush()
  io.read('l')
  local undone, err = autoAssemble(hook, disable)
  assert(undone, tostring(err))
  print('REMOTE_UNHOOKED'); io.flush()
end
-- A native call through the server's createThread: a dynamic program
-- runs its writer on a new thread (the gate keeps a thread running user code
-- meanwhile); a program without thread functions is refused with a reason.
print('REMOTE_CALL_READY'); io.flush()
io.read('l')
local r, e = executeCode({fixture.writer})
if r then print('REMOTE_CALLED') else print('REMOTE_CALL_REFUSED ' .. tostring(e)) end
io.flush()
io.read('l')
-- A script that does not assemble is refused before it changes the program.
local before = readBytes({fixture.writer}, 8, true)
local bad, badWhy = autoAssemble("[ENABLE]\\n" .. string.format("%X", {fixture.writer}) .. ":\\nnot_an_instruction\\n[DISABLE]\\n")
local now = readBytes({fixture.writer}, 8, true)
for i = 1, 8 do assert(before[i] == now[i], 'a refused script changed the code') end
assert(not bad and badWhy, 'a script that does not assemble was accepted over ceserver')
-- The failure cases over the remote link: a write to memory the program has
-- not mapped is refused, and a value it does not hold is not found.
assert(not writeInteger(0x10, 1), 'a write to unmapped memory over ceserver was accepted')
local absent = createMemScan()
assert(absent:firstScan(0, 2, '1987654321', 0, 0xffffffffffff, 4))
for i = 0, absent:getFoundCount() - 1 do assert(absent:getAddress(i) ~= {fixture.value}, 'an absent value was found') end
print('REMOTE_FAILURES_OK'); io.flush()
"""], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
                    seen, hooked, spinning_remote = [], None, False
                    value_before_call = value_after_call = None
                    deadline = time.monotonic() + 120
                    while time.monotonic() < deadline and select.select([remote.stdout], [], [], 1):
                        line = remote.stdout.readline()
                        if not line:
                            break
                        seen.append(line)
                        if line.startswith("REMOTE_HOOKED"):
                            hooked = fixture.command("b")
                            remote.stdin.write("go\n")
                            remote.stdin.flush()
                        elif line.startswith("REMOTE_CALL_READY"):
                            value_before_call = fixture.command("r")
                            spinning_remote = fixture.command("s") == 1
                            remote.stdin.write("go\n")
                            remote.stdin.flush()
                        elif line.startswith("REMOTE_CALLED") or line.startswith("REMOTE_CALL_REFUSED"):
                            fixture.command("x")
                            value_after_call = fixture.command("r")
                            remote.stdin.write("go\n")
                            remote.stdin.flush()
                    remote.wait(timeout=30)
                    output = "".join(seen)
                    check("a Lua client writes the program through cescan ceserver",
                          "REMOTE_WRITTEN" in output, output)
                    check("first and next scans run over the ceserver transport", "REMOTE_SCANNED" in output, output)
                    check("a pointer scan over ceserver finds the static path", "REMOTE_POINTERS" in output, output)
                    if fixture.arm64 or patch_refused:
                        check("remote ARM and RISC-V code patches are refused with an explicit reason",
                              "REMOTE_HOOK_REFUSED" in output and
                              fixture.command("b") == 4244 + (1 if "REMOTE_CALLED" in output else 0), output)
                    else:
                        check("an Auto Assembler hook applied over ceserver changes the program", hooked == 1000, output)
                        check("autoAssemble(script, disableInfo) undoes it over ceserver",
                              "REMOTE_UNHOOKED" in output and
                              fixture.command("b") == 1001 + (1 if "REMOTE_CALLED" in output else 0), output)
                    remote_maps = open(f"/proc/{pid}/maps").read()
                    if call_refused:
                        check("executeCode over ceserver is refused with a reason (no native call backend)",
                              "REMOTE_CALL_REFUSED " in output and "REMOTE_CALL_REFUSED nil" not in output and
                              value_after_call == value_before_call, output + f" value {value_before_call} -> {value_after_call}")
                    elif re.search(r"/(ld-linux[^/\s]*|libc\.so\.6)$", remote_maps, re.M):
                        check("executeCode over ceserver runs the program's function on a new thread (the server's createThread)",
                              "REMOTE_CALLED" in output and spinning_remote and value_after_call == value_before_call + 1,
                              output + f" value {value_before_call} -> {value_after_call}")
                    else:
                        check("native calls over ceserver into a program without thread functions are refused with a reason",
                              "REMOTE_CALL_REFUSED" in output, output)
                    check("over ceserver an unmapped write is refused and an absent value is not found",
                          "REMOTE_FAILURES_OK" in output, output)
                    if port and (watch_refused or trace_refused):
                        # The server has no watch or trace backend for this
                        # architecture either: refused with a reason.
                        remote_refused = subprocess.run([cescan, "lua", "-e", f"""
assert(connectToCeserver('127.0.0.1', {port.group(1)}, {pid}))
local hits, why = findWhatWrites({fixture.value}, 1)
assert(hits == nil and why, 'findWhatWrites over ceserver without a backend')
local steps, traceWhy = breakAndTrace({fixture.writer}, 8)
assert(steps == nil and traceWhy, 'breakAndTrace over ceserver without a backend')
print('REMOTE_DEBUG_REFUSED ' .. why .. ' | ' .. traceWhy)
"""], capture_output=True, text=True, timeout=60)
                        check("Lua findWhatWrites and breakAndTrace over ceserver are refused with a reason",
                              "REMOTE_DEBUG_REFUSED" in remote_refused.stdout, remote_refused.stdout + remote_refused.stderr)
                    elif port and not fixture.arm64:
                        # The server's own debugger: Lua's findWhatWrites and
                        # breakAndTrace over ceserver run the watch and the
                        # steps there (RemoteDebugger), each one while the
                        # program calls its writer; an unmapped address is refused.
                        debugging = subprocess.Popen([cescan, "lua", "-e", f"""
assert(connectToCeserver('127.0.0.1', {port.group(1)}, {pid}))
print('REMOTE_WATCHING'); io.flush()
local hits, why = findWhatWrites({fixture.value}, 4)
assert(hits, 'findWhatWrites over ceserver: ' .. tostring(why))
local seen = false
for _, h in ipairs(hits) do if h.address >= {fixture.writer} and h.address < {fixture.writer} + 0x100 then seen = true end end
assert(seen, 'findWhatWrites over ceserver did not list the writer (' .. #hits .. ' hits)')
print('REMOTE_WRITES_FOUND'); io.flush()
local none, noneWhy = findWhatWrites(0x10, 1)
assert(none == nil or #none == 0, 'a watch on unmapped memory reported writes')
print('REMOTE_UNMAPPED_WATCH ' .. tostring(noneWhy)); io.flush()
print('REMOTE_TRACING'); io.flush()
local steps, traceWhy = breakAndTrace({fixture.writer}, 8)
assert(steps and #steps > 0, 'breakAndTrace over ceserver: ' .. tostring(traceWhy))
assert(steps[1].address == {fixture.writer}, string.format('the trace starts at %x', steps[1].address))
print('REMOTE_TRACED ' .. #steps); io.flush()
"""], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
                        seen, calls = [], 0
                        deadline = time.monotonic() + 120
                        while time.monotonic() < deadline and select.select([debugging.stdout], [], [], 1):
                            line = debugging.stdout.readline()
                            if not line:
                                break
                            seen.append(line)
                            if line.startswith("REMOTE_WATCHING") or line.startswith("REMOTE_TRACING"):
                                time.sleep(1.5)
                                calls += 1
                                if line.startswith("REMOTE_TRACING"):
                                    fixture.send("b")      # stopped at the writer until the trace ends
                                else:
                                    fixture.command("b")
                        debugging.wait(timeout=60)
                        if calls == 2:
                            fixture.reply()                # the traced call completes once the trace ends
                        output = "".join(seen)
                        check("Lua findWhatWrites over ceserver names the writer, and a watch on unmapped memory reports nothing",
                              "REMOTE_WRITES_FOUND" in output and "REMOTE_UNMAPPED_WATCH" in output, output)
                        check("Lua breakAndTrace over ceserver steps the program from its writer",
                              "REMOTE_TRACED" in output, output)
                    if args.gui and port:
                        run("write", pid, hex(fixture.value), 24681357, "--type", "i32")
                        # The pointer scan window too, for a program with a static pointer.
                        pointer_env = {"WOLFCE_GATE_POINTER_SCAN": "static"} if fixture.pointer else {}
                        remote_debug = not (fixture.arm64 or watch_refused or trace_refused)
                        no_disassembler = refused("disassemble")
                        env = dict(os.environ, QT_QPA_PLATFORM="offscreen", **pointer_env)
                        if no_disassembler:
                            env["WOLFCE_GATE_NO_DISASSEMBLER"] = "1"
                        if remote_debug:
                            env["WOLFCE_GATE_REMOTE_DEBUG"] = "1"
                        env["WOLFCE_GATE_GUI_CALL"] = "1"
                        remote_call_line, remote_before, remote_after = "", None, None
                        gui = subprocess.Popen([str((args.build / "gui_lifecycle_smoke").resolve()), "--ceserver-target",
                                                port.group(1), str(pid), hex(fixture.value), hex(fixture.writer)],
                                               stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                               text=True, bufsize=1, env=env)
                        gui_lines, traced_call = [], False
                        gui_deadline = time.monotonic() + 600
                        while time.monotonic() < gui_deadline and select.select([gui.stdout], [], [], 1):
                            line = gui.stdout.readline()
                            if not line:
                                break
                            gui_lines.append(line)
                            if line.startswith("GUI_CESERVER_CALL_SPIN"):
                                remote_before = fixture.command("r")
                                fixture.command("s")
                                gui.stdin.write("go\n"); gui.stdin.flush()
                            elif line.startswith("GUI_CESERVER_CALLED"):
                                remote_call_line = line
                                fixture.command("x")
                                remote_after = fixture.command("r")
                                gui.stdin.write("stopped\n"); gui.stdin.flush()
                            elif line.startswith("GUI_CESERVER_WATCH"):          # also _STOPPED
                                fixture.command("b")
                                gui.stdin.write("written\n"); gui.stdin.flush()
                            elif line.startswith("GUI_CESERVER_TRACING"):
                                time.sleep(1)
                                fixture.send("b")      # stopped at the writer until the trace ends
                                traced_call = True
                        gui.wait(timeout=60)
                        if traced_call:
                            fixture.reply()
                        gui_output = "".join(gui_lines)
                        wanted_extra = 3 if remote_debug else 0
                        callable_remote = re.search(r"/(ld-linux[^/\s]*|libc\.so\.6)$", open(f"/proc/{pid}/maps").read(),
                                                    re.M) is not None
                        if call_refused:
                            check("the GUI's Call Function Here... over ceserver says why it cannot call (no native call backend)",
                                  "ran=0" in remote_call_line and remote_after == remote_before, remote_call_line)
                        elif callable_remote:
                            check("the GUI's Call Function Here... over ceserver runs the program's function (createThread)",
                                  "ran=1" in remote_call_line and remote_before is not None and remote_after == remote_before + 1,
                                  remote_call_line + f" counter {remote_before} -> {remote_after}")
                        else:
                            check("the GUI's Call Function Here... over ceserver into a program without thread functions says why",
                                  "ran=0" in remote_call_line and remote_after == remote_before, remote_call_line)
                        wanted = (8 if pointer_env else 6) + wanted_extra - (1 if no_disassembler else 0)
                        check(f"the GUI scans, edits, {'' if no_disassembler else 'disassembles, '}runs an Auto Assembler script{' and pointer-scans' if pointer_env else ''}"
                              f"{', finds what writes and traces' if remote_debug else ''} through ceserver ({wanted} window checks)",
                              gui.returncode == 0 and f"GUI_CESERVER_RESULT=PASSED checks={wanted}" in gui_output, gui_output)
                        expected = 13579
                    expected = 1001
                finally:
                    server.terminate()
                    server.wait(timeout=10)
                if port:
                    # Once the server has ended, connecting is refused with a reason.
                    gone = subprocess.run([cescan, "lua", "-e",
                        f"local ok, e = connectToCeserver('127.0.0.1', {port.group(1)}, {pid})\n"
                        "assert(not ok and e, 'a connection to an ended server was accepted')\n"
                        "print('SERVER_GONE_REFUSED ' .. tostring(e))\n"], capture_output=True, text=True, timeout=60)
                    check("a Lua client is refused with a reason once the server has ended",
                          "SERVER_GONE_REFUSED" in gone.stdout, gone.stdout + gone.stderr)
        except Exception as error:  # report and continue with the next fixture
            check("the workflow completes", False, repr(error))
        finally:
            fixture.close()
        # Once the program has ended, every frontend says so instead of
        # reading something else (C1's failure case).
        if True:
            # A launcher (Proton, a sandbox) can leave the program itself
            # running when it ends: end the program, which this gate started.
            try:
                os.kill(fixture.pid, signal.SIGKILL)
            except OSError:
                pass
            for _ in range(200):
                try:
                    state = open(f"/proc/{fixture.pid}/stat").read().rsplit(")", 1)[1].split()[0]
                except OSError:
                    break
                if state in ("Z", "X"):
                    break
                time.sleep(0.05)
            ended = subprocess.run([cescan, "info", str(fixture.pid)], capture_output=True, text=True, timeout=60)
            lua_ended = subprocess.run([cescan, "lua", "-e", f"print(openProcess({fixture.pid}) and 'OPENED' or 'REFUSED')"],
                                       capture_output=True, text=True, timeout=60)
            check("an ended program is refused by cescan info and Lua openProcess",
                  ended.returncode != 0 and "REFUSED" in lua_ended.stdout, ended.stdout + ended.stderr + lua_ended.stdout + lua_ended.stderr)
    report["status"] = "failed" if failures else "passed"
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(json.dumps(report, indent=2) + "\n")
    total = sum(len(entry["checks"]) for entry in report["targets"])
    print(f"FRONTEND_TARGET_RESULT={report['status'].upper()} checks={total} failed={failures}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
