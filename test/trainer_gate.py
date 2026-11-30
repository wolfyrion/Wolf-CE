#!/usr/bin/env python3
"""Program trainers end to end: build a signed trainer from a table with
wolfce-cli trainer-build, check it with trainer-verify, run it in a
pseudo-terminal against test/trainer_game.c and watch the game's memory
(a byte patch on and off, a value kept, a value behind a pointer kept, the
code put back on quit), then change one byte and check that trainer-verify
and the runner itself refuse it.

Usage: test/trainer_gate.py BUILD_DIR
"""
import os, pty, re, select, subprocess, sys, tempfile, time, pathlib

def main():
    build = pathlib.Path(sys.argv[1]).resolve()
    CLI = str(build / "wolfce-cli")
    with tempfile.TemporaryDirectory(prefix="wolfce-trainer-gate-") as D:
        subprocess.run(["gcc", "-O1", "-no-pie", "-o", D + "/wolfgame",
                        str(pathlib.Path(__file__).resolve().parent / "trainer_game.c")], check=True)
        return gate(D, CLI)

def gate(D, CLI):
    game = subprocess.Popen([D + "/wolfgame"], stdout=subprocess.PIPE, text=True)
    health, player, hurt = [int(x, 16) for x in game.stdout.readline().split()]
    base = 0x400000
    def read(addr, n):
        out = subprocess.run([CLI, "read", str(game.pid), hex(addr), str(n)], capture_output=True, text=True).stdout
        return bytes(int(h, 16) for line in out.splitlines() for h in re.findall(r"\b[0-9a-f]{2}\b", line.split("  ")[1] if "  " in line else ""))[:n]
    def i32(addr):
        return int.from_bytes(read(addr, 4), "little", signed=True)
    code = read(hurt, 8)
    pat = " ".join("%02X" % b for b in code)
    script = f"[ENABLE]\naobscanmodule(HURT,wolfgame,{pat})\nHURT:\n  db C3\n[DISABLE]\nHURT:\n  db {code[0]:02X}\n"
    def entry(i, name, extra):
        return f'<CheatEntry><ID>{i}</ID><Description>"{name}"</Description>{extra}</CheatEntry>'
    ct = ('<?xml version="1.0" encoding="utf-8"?>\n<CheatTable CheatEngineTableVersion="45"><CheatEntries>'
          + entry(1, "Health", f"<VariableType>4 Bytes</VariableType><Address>wolfgame+{health-base:X}</Address><Value>500</Value>")
          + entry(2, "Ammo", f"<VariableType>4 Bytes</VariableType><Address>wolfgame+{player-base:X}</Address><Offsets><Offset>C</Offset></Offsets><Value>77</Value>")
          + entry(3, "No damage", f"<VariableType>Auto Assembler Script</VariableType><AssemblerScript>{script}</AssemblerScript>")
          + entry(4, "God mode", "<VariableType>Auto Assembler Script</VariableType><AssemblerScript>[ENABLE]\nalloc(x,10)\n[DISABLE]\n</AssemblerScript>")
          + "</CheatEntries></CheatTable>")
    open(D + "/t.CT", "w").write(ct)
    def run(*a):
        r = subprocess.run([CLI, *a], capture_output=True, text=True)
        print("$ wolfce-cli", " ".join(a[:2]), "->", r.returncode); print(r.stdout.strip()); print(r.stderr.strip()) if r.stderr.strip() else None
        return r
    for f in ("key.txt", "trainer", "bad"):
        if os.path.exists(D + "/" + f): os.remove(D + "/" + f)
    run("trainer-key", "new", D + "/key.txt", "--author", "wolf")
    run("trainer-build", D + "/t.CT", D + "/trainer", "--title", "Wolf Game", "--program", "wolfgame", "--key", D + "/key.txt")
    v = run("trainer-verify", D + "/trainer")
    # Run it in a terminal: answer y, then press 3 (No damage), 3, 1 (Health), 2 (Ammo), Ctrl+C.
    pid, fd = pty.fork()
    if pid == 0:
        os.execv(D + "/trainer", [D + "/trainer"])
    out = b""
    def pump(t):
        nonlocal out
        end = time.time() + t
        while time.time() < end:
            r, _, _ = select.select([fd], [], [], 0.05)
            if r:
                try: out += os.read(fd, 65536)
                except OSError: return
    pump(1.0); os.write(fd, b"y\n"); pump(1.0)
    results = {}
    os.write(fd, b"3"); pump(0.5)
    h1 = i32(health); time.sleep(0.4); h2 = i32(health)
    results["patch on: code is ret"] = read(hurt, 1) == b"\xc3"
    results["patch on: health stops falling"] = h1 == h2
    os.write(fd, b"3"); pump(0.5)
    results["patch off: code restored"] = read(hurt, 8) == code
    h1 = i32(health); time.sleep(0.3); h2 = i32(health)
    results["patch off: health falls again"] = h2 < h1
    os.write(fd, b"1"); os.write(fd, b"2"); pump(0.6)
    results["freeze: health kept at 500"] = abs(i32(health) - 500) <= 2
    ptr = int.from_bytes(read(player, 8), "little")
    results["freeze: ammo behind the pointer is 77"] = i32(ptr + 0xC) == 77
    os.write(fd, b"3"); pump(0.4)
    os.write(fd, b"\x03"); pump(1.0)
    results["quit puts the code back"] = read(hurt, 8) == code
    screen = out.decode(errors="replace")
    results["screen: signed, what it changes, God mode left out"] = ("Signed by key" in screen and "It changes the memory of: wolfgame" in screen
                                                                    and "God mode" not in screen)
    # Tamper with one byte of the data: the check and the runner refuse.
    data = bytearray(open(D + "/trainer", "rb").read())
    i = data.rfind(b'"name":"Health"'); data[i + 9] = ord("X")
    open(D + "/bad", "wb").write(data); os.chmod(D + "/bad", 0o755)
    bad = run("trainer-verify", D + "/bad")
    results["tampered: verify says changed"] = bad.returncode == 1 and "CHANGED AFTER SIGNING" in bad.stdout
    pid2, fd2 = pty.fork()
    if pid2 == 0:
        os.execv(D + "/bad", [D + "/bad"])
    time.sleep(1.0)
    try: tout = os.read(fd2, 65536).decode(errors="replace")
    except OSError: tout = ""
    _, status = os.waitpid(pid2, 0)
    results["tampered: runner refuses to start"] = "CHANGED AFTER SIGNING" in tout and os.waitstatus_to_exitcode(status) == 4
    results["genuine: verify exit 0"] = v.returncode == 0
    game.kill()
    failed = 0
    for k, ok in results.items():
        print(("TRAINER_GATE_CHECK OK: " if ok else "TRAINER_GATE_CHECK FAILED: ") + k)
        failed += not ok
    print("TRAINER_GATE_RESULT=%s checks=%d failed=%d" % ("PASSED" if not failed else "FAILED", len(results), failed))
    return 1 if failed else 0

if __name__ == "__main__":
    sys.exit(main())
