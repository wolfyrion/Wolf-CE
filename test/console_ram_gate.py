#!/usr/bin/env python3
"""Console RAM in real emulators, by console address (wolfce-cli console-ram).

usage: console_ram_gate.py WOLFCE_CLI ROMDIR [--report JSON]

Runs inside the emulator container (test/emulators/Containerfile, started by
tools/check-emulators.sh) as root with CAP_SYS_PTRACE. For each RetroArch core
it starts the core on its test program (test/emulator_roms.py) under Xvfb and
requires that Wolf CE finds the console's RAM through the core, reads the
marker 0x5A5A1234 by console address, sees the program's counter move, and
that a byte written at +0 is copied by the console program to +8. A console
address outside the RAM must be refused.
"""
import argparse
import json
import re
import os
import pathlib
import signal
import subprocess
import sys
import time

CASES = [
    # core, program, console address of the marker, console
    ("snes9x", "wolfce.sfc", 0x7E0000, "SNES"),
    # bsnes answers only for save RAM through the libretro interface: the
    # tool must say so rather than guess.
    ("bsnes", "wolfce.sfc", 0x7E0000, "SNES", "reports no system RAM"),
    ("mupen64plus_next", "wolfce.z64", 0x80100000, "Nintendo 64"),
    ("genesis_plus_gx", "wolfce.md", 0xFF0000, "Mega Drive"),
    ("genesis_plus_gx", "wolfce.sms", 0xC000, "Master System"),
    ("nestopia", "wolfce.nes", 0x0010, "NES"),
    ("mgba", "wolfce.gba", 0x02000000, "Game Boy Advance"),
    ("gambatte", "wolfce.gb", 0xC000, "Game Boy"),
    ("mednafen_pce_fast", "wolfce.pce", 0x1F0000, "PC Engine"),
    ("melonds", "wolfce.nds", 0x02200000, "Nintendo DS"),
    ("ppsspp", "wolfce.elf", 0x08900000, "PSP"),
    ("flycast", "wolfce-dc.elf", 0x0C100000, "Dreamcast"),
    # The Saturn from a CD image, with Yabause's own BIOS stand-in (CORE_OPTIONS).
    # Yabause gives no RAM through the libretro interface: it is placed by the
    # marker. (Kronos stops without a BIOS file.)
    ("yabause", "wolfce-saturn.iso", 0x06080000, "Sega Saturn"),
    # Play! runs a PlayStation 2 program without a BIOS (PCSX2 needs one).
    ("play", "wolfce-ps2.elf", 0x00200000, "PlayStation 2"),
    # A second core for a console: the same program, another emulator's memory.
    ("mesen-s", "wolfce.sfc", 0x7E0000, "SNES"),
    ("parallel_n64", "wolfce.z64", 0x80100000, "Nintendo 64"),
    ("picodrive", "wolfce.md", 0xFF0000, "Mega Drive"),
    ("picodrive", "wolfce.sms", 0xC000, "Master System"),
    # A 32X program: the SH-2s' SDRAM first, the Mega Drive's 68K RAM after it.
    ("picodrive", "wolfce.32x", 0x06020000, "Sega 32X"),
    ("blastem", "wolfce.md", 0xFF0000, "Mega Drive"),
    ("mesen", "wolfce.nes", 0x0010, "NES"),
    ("sameboy", "wolfce.gb", 0xC000, "Game Boy"),
    # (mGBA runs Game Boy games too, but does not take the test program for
    # one; how it tells the two consoles apart is checked in cecore_test.)
    ("mednafen_pce", "wolfce.pce", 0x1F0000, "PC Engine"),
    ("mednafen_supergrafx", "wolfce.pce", 0x1F0000, "PC Engine"),
    ("desmume", "wolfce.nds", 0x02200000, "Nintendo DS"),
    # Dolphin as a RetroArch core (the standalone Dolphin is in
    # test/bios_emulator_gate.py), and bsnes-hd, which answers as bsnes does.
    ("dolphin", "wolfce-gc.dol", 0x80100000, "GameCube / Wii"),
    ("bsnes_hd_beta", "wolfce.sfc", 0x7E0000, "SNES", "reports no system RAM"),
    ("mupen64plus", "wolfce.z64", 0x80100000, "Nintendo 64"),   # standalone
    # Standalone emulators with no interface to ask: the RAM is placed by the
    # marker, found by a scan of the emulator as a user would find a value.
    ("snes9x-standalone", "wolfce.sfc", 0x7E0000, "SNES"),
    ("desmume-cli", "wolfce.nds", 0x02200000, "Nintendo DS"),
    ("dosbox", "wolfce.com", 0x90000, "DOS PC"),
    # VICE's C64 with a .prg it starts by itself (its own ROMs come with it).
    ("vice", "wolfce.prg", 0xC000, "Commodore 64"),
    # Hatari's Atari ST, running a GEMDOS program without a TOS ROM.
    ("hatari", "WOLFST.TOS", 0xC0000, "Atari ST"),
    # FS-UAE's Amiga 500 with its own AROS ROM, booting a floppy's boot block.
    ("fs-uae", "wolfce.adf", 0x60000, "Amiga"),
    # Stella, the Atari 2600 emulator, with a cartridge that keeps the marker in RAM.
    ("stella-standalone", "wolfce.a26", 0x80, "Atari 2600"),
]
MARKER = 0x5A5A1234
# Where each test program's code runs in console RAM (None: found by its first
# bytes), its first instruction's mnemonic, and an instruction to assemble.
# Emulators that map the console RAM twice and write it through the other
# mapping (fast memory): a watchpoint never sees the writer, and the tools
# must say so.
DOUBLE_MAPPED = {"melonds", "dolphin"}
CODE = {
    "Nintendo 64": (0x80000400, "lui", "addiu $t0, $t0, 1"),
    "PSP": (0x08804000, "lui", "addiu $t0, $t0, 1"),
    "PlayStation 2": (0x00100000, "lui", "addiu $t0, $t0, 1"),
    "Nintendo DS": (0x02004000, "mov", "mov r0, #1"),
    "Dreamcast": (0x0C010000, "mov.l", None),
    "Sega Saturn": (None, "mov.l", None),
    "Sega 32X": (0x06000100, "mov.l", None),
    "DOS PC": (None, "mov", "inc ax"),
    "Commodore 64": (0x080E, "lda", None),
    "Atari ST": (None, "lea.l", None),
    "Amiga": (None, "move.w", None),   # Capstone names the 68000 size   # after the sei, which has no operand
}
CONFIG = ('video_driver = "gl"\naudio_driver = "null"\ninput_driver = "x"\nmidi_driver = "null"\n'
          'config_save_on_exit = "false"\nmenu_driver = "rgui"\n'
          'core_options_path = "/tmp/wolfce-ra-options.cfg"\n')
# Core options: the Saturn cores boot a disc without a BIOS file.
CORE_OPTIONS = 'yabause_force_hle_bios = "enabled"\nkronos_force_hle_bios = "enabled"\n'


def cli_raw(tool, *args):
    done = subprocess.run([tool, "console-ram", *map(str, args)], capture_output=True, text=True, timeout=60)
    return done.returncode, (done.stdout + done.stderr).strip()


def live(pid):
    try:
        return pathlib.Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0] != "Z"
    except OSError:
        return False


def runs(pid, program):
    try:
        return os.path.basename(os.readlink(f"/proc/{pid}/exe")) == program
    except OSError:
        return False


def value(text):
    return int(text.split()[0]) if text and text.split()[0].isdigit() else None


STANDALONE = {
    # emulator command (the program's path is added), process name, console
    "mupen64plus": (["mupen64plus", "--noosd", "--gfx", "dummy", "--audio", "dummy", "--input", "dummy",
                     "--rsp", "mupen64plus-rsp-hle"], "mupen64plus"),
    "snes9x-standalone": (["snes9x"], "snes9x"),
    "desmume-cli": (["desmume-cli"], "desmume-cli"),
    "dosbox": (["dosbox"], "dosbox"),
    "vice": (["x64sc", "-default", "+sound", "-autostartprgmode", "1", "-autostart"], "x64sc"),
    "hatari": (["hatari", "--tos", "none", "--sound", "off", "--confirm-quit", "false"], "hatari"),
    # (an argument ending in "=" takes the program's path)
    "fs-uae": (["fs-uae", "--amiga_model=A500", "--floppy_drive_speed=0", "--uae_sound_output=none", "--fullscreen=0",
                "--floppy_drive_0="], "fs-uae"),
    "stella-standalone": (["stella", "-audio.enabled", "0"], "stella"),
}
PLACED = {"snes9x-standalone", "desmume-cli", "dosbox", "yabause", "vice", "hatari", "fs-uae", "stella-standalone"}
# How the marker's bytes sit in the emulator's memory, when not as a little-endian word.
# Consoles whose RAM is kept as big-endian 16-bit words in host order (swizzle 1):
# a 32-bit value spans two stored words, so watches and the window take 16 bits.
SWAPPED16 = {"Mega Drive", "Sega Saturn", "Sega 32X"}
# The first bytes of a test program whose place in RAM is not known (CODE's None).
CODE_BYTES = {"DOS PC": "b8 00 90 8e d8", "Sega Saturn": "d1 04 d2 05 21 22", "Atari ST": "41 f9 00 0c 00 00",
              "Amiga": "33 fc 7f ff 00 df f0 9a"}
MARKER_BYTES = {"Sega Saturn": bytes([0x5A, 0x5A, 0x34, 0x12]), "Atari ST": bytes([0x5A, 0x5A, 0x12, 0x34]),
                "Amiga": bytes([0x5A, 0x5A, 0x12, 0x34])}   # big-endian words, bytes swapped in each


def host_hits(pid, data):
    """Host addresses of `data` in the emulator's writable memory (a value scan)."""
    hits = []
    if not live(pid):   # the emulator has quit: nothing to place
        return hits
    with open(f"/proc/{pid}/maps") as maps, open(f"/proc/{pid}/mem", "rb", 0) as mem:
        for line in maps:
            fields = line.split()
            low, high = (int(x, 16) for x in fields[0].split("-"))
            if "rw" not in fields[1] or high - low > 1 << 30:
                continue
            try:
                mem.seek(low)
                block = mem.read(high - low)
            except (OSError, ValueError):
                continue
            at = block.find(data)
            while at >= 0:
                hits.append(low + at)
                at = block.find(data, at + 1)
    return hits


def run_case(tool, roms, core, program, marker_at, console, expected_refusal=None):
    prefix = []   # for an emulator with no interface: place <console> <address> <host>

    def cli(tool_, pid_=None, *args):   # console-ram commands, with the placement first
        return cli_raw(tool_, pid_, *prefix, *args) if pid_ is not None else cli_raw(tool_)
    config = pathlib.Path("/tmp/wolfce-ra.cfg")
    config.write_text(CONFIG)
    pathlib.Path("/tmp/wolfce-ra-options.cfg").write_text(CORE_OPTIONS)
    if core in STANDALONE:
        command, process = STANDALONE[core]
        # (Stella stops on xvfb-run's 640x480 screen)
        screen = ["-s", "-screen 0 1280x1024x24"]
        command = ["xvfb-run", "-a", *screen, *command[:-1], command[-1] + str(roms / program)] if command[-1].endswith("=") \
            else ["xvfb-run", "-a", *screen, *command, str(roms / program)]
    else:
        library = f"/usr/lib/libretro/{core}_libretro.so"
        if not os.path.exists(library):
            return {"core": core, "status": "skipped", "why": "core not installed"}
        command = ["xvfb-run", "-a", "retroarch", "--config", str(config), "-L", library, str(roms / program)]
        process = "retroarch"
    emulator = subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
    result = {"core": core, "console": console, "program": program, "status": "failed", "checks": {}}
    try:
        pid = None
        for _ in range(60):
            time.sleep(0.5)
            # By the program it runs: PPSSPP renames RetroArch's main thread.
            found = [int(p) for p in subprocess.run(["pgrep", "-f", process], capture_output=True,
                                                     text=True).stdout.split() if live(int(p)) and runs(int(p), process)]
            if found:
                pid = max(found)   # the one just started (an earlier run's is gone or a zombie)
                break
        if not pid:
            result["why"] = "RetroArch did not start"
            return result
        time.sleep(4)
        if core in PLACED:
            # The marker's host copies: the RAM is the one where the console
            # program sees a write (it copies +0 to +8). DeSmuME keeps a second,
            # read-only copy that counts too, so the counter alone is not enough.
            # An Amiga boots its disk for a few seconds first, and the marker's
            # bytes are in its program too: look again until one copy follows.
            for _ in range(10):
                for host in host_hits(pid, MARKER_BYTES.get(console, MARKER.to_bytes(4, "little"))):
                    place = ["place", console, hex(marker_at), hex(host)]
                    if cli_raw(tool, pid, *place, "write", hex(marker_at), "0x3C", "u8")[0] != 0:
                        continue
                    time.sleep(0.5)
                    followed = value(cli_raw(tool, pid, *place, "read", hex(marker_at + 8), "u8")[1]) == 0x3C
                    cli_raw(tool, pid, *place, "write", hex(marker_at), hex(MARKER), "u32")
                    if followed:
                        prefix[:] = place
                        break
                if prefix or not live(pid):
                    break
                time.sleep(2)
            result["placed"] = prefix[3] if prefix else None
        code, listing = cli(tool, pid)
        result["listing"] = listing
        if expected_refusal:
            result["checks"] = {"clear refusal": code != 0 and expected_refusal in listing}
            result["status"] = "passed" if all(result["checks"].values()) else "failed"
            return result
        checks = result["checks"]
        checks["found"] = code == 0 and console in listing
        if console == "Sega 32X":
            checks["68k-ram-too"] = "Mega Drive system RAM" in listing and listing.index("Sega 32X") < listing.index("Mega Drive")
        checks["marker"] = value(cli(tool, pid, "read", hex(marker_at), "u32")[1]) == MARKER
        first = value(cli(tool, pid, "read", hex(marker_at + 4), "u32")[1])
        time.sleep(1)
        second = value(cli(tool, pid, "read", hex(marker_at + 4), "u32")[1])
        checks["counter"] = first is not None and second is not None and first != second
        write_code, _ = cli(tool, pid, "write", hex(marker_at), "0x11", "u8")
        time.sleep(1)
        checks["write-followed"] = write_code == 0 and value(cli(tool, pid, "read", hex(marker_at + 8), "u8")[1]) == 0x11
        checks["outside-refused"] = cli(tool, pid, "read", hex(marker_at + 0x10000000), "u32")[0] != 0
        # Freeze: hold the byte at +0 at 7; a write of 9 there is undone, and the
        # console program copies the held 7 to +8.
        freezer = subprocess.Popen([tool, "console-ram", str(pid), *prefix, "freeze", hex(marker_at), "7", "u8", "400"],
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(1)
        cli(tool, pid, "write", hex(marker_at), "9", "u8")
        time.sleep(0.3)
        checks["freeze"] = value(cli(tool, pid, "read", hex(marker_at), "u8")[1]) == 7 and \
            value(cli(tool, pid, "read", hex(marker_at + 8), "u8")[1]) == 7
        freezer.wait(timeout=60)
        cli(tool, pid, "write", hex(marker_at), hex(MARKER), "u32")   # the marker back for the next checks
        # Cheat codes with a condition and codes for a row of addresses, applied once
        # (wolfce-cli console-ram cheat), in spare RAM the console program leaves alone.
        spare = marker_at + 0x60

        def read(at, kind):
            return value(cli(tool, pid, "read", hex(at), kind)[1])

        def cheat(code_text):
            return cli(tool, pid, "cheat", code_text)
        if console == "Nintendo 64":
            low = marker_at & 0xFFFFFF   # GameShark addresses leave out the 0x80
            cli(tool, pid, "write", hex(spare), "0", "u32")
            # The marker's first byte is 5A: a condition on 00 holds the write back, one on 5A lets it through.
            _, held = cheat(f"D0{low:06X} 0000+80{low + 0x60:06X} 0077")
            back = read(spare, "u8")
            cheat(f"D0{low:06X} 005A+80{low + 0x60:06X} 0077")
            checks["cheat-condition"] = "not written" in held and back == 0 and read(spare, "u8") == 0x77
            # A repeat code: three bytes, two apart, each one higher.
            code, _ = cheat(f"50000302 0001+80{low + 0x64:06X} 0010")
            checks["cheat-repeat"] = code == 0 and [read(spare + 4 + 2 * i, "u8") for i in range(3)] == [0x10, 0x11, 0x12]
        elif console == "Game Boy Advance":
            cli(tool, pid, "write", hex(spare), "0", "u32")
            # The marker's low 16 bits are 1234: "unless 1234" holds the write back, "while 1234" lets it through.
            _, held = cheat(f"A{marker_at:07X} 1234+3{spare:07X} 0055")
            back = read(spare, "u8")
            cheat(f"7{marker_at:07X} 1234+3{spare:07X} 0077")
            checks["cheat-condition"] = "not written" in held and back == 0 and read(spare, "u8") == 0x77
            # A slide code: three 16-bit values, four bytes apart, from 0100 up.
            code, _ = cheat(f"4{spare + 4:07X} 0100+00010003 0004")
            checks["cheat-slide"] = code == 0 and [read(spare + 4 + 4 * i, "u16") for i in range(3)] == [0x100, 0x101, 0x102]
        elif console == "Nintendo DS":
            # Action Replay DS: a 32-bit condition on the marker covers the codes until D2.
            cli(tool, pid, "write", hex(spare), "0", "u32")
            cli(tool, pid, "write", hex(spare + 8), "0", "u32")
            _, held = cheat(f"5{marker_at:07X} 00000000+0{spare:07X} 00000055+D2000000 00000000")
            back = read(spare, "u32")
            code, _ = cheat(f"5{marker_at:07X} {MARKER:08X}+0{spare:07X} 00000077+1{spare + 4:07X} 00001234+D2000000 00000000+2{spare + 8:07X} 00000099")
            checks["cheat-condition"] = "not written" in held and back == 0 and code == 0 and read(spare, "u32") == 0x77 and \
                read(spare + 4, "u16") == 0x1234 and read(spare + 8, "u8") == 0x99
            # The offset register: D3 sets it, writes add it, DC adds to it, D2 clears it.
            cli(tool, pid, "write", hex(spare + 0xC), "0", "u32")
            cli(tool, pid, "write", hex(spare + 0x10), "0", "u32")
            code, _ = cheat(f"D3000000 {spare:08X}+0000000C 000000AB+DC000000 00000004+1000000C 0000BEEF+D2000000 00000000")
            checks["cheat-offset"] = code == 0 and read(spare + 0xC, "u32") == 0xAB and read(spare + 0x10, "u16") == 0xBEEF
        elif console == "PSP":
            # CWCheat: addresses count from 0x08800000; a 16-bit condition for the next code; a two-line series.
            low = marker_at - 0x08800000
            cli(tool, pid, "write", hex(spare), "0", "u32")
            _, held = cheat(f"_L 0xD{low:07X} 0x00000000+_L 0x2{low + 0x60:07X} 0x00000055")
            back = read(spare, "u32")
            cheat(f"_L 0xD{low:07X} 0x00001234+_L 0x2{low + 0x60:07X} 0x00000077")
            checks["cheat-condition"] = "not written" in held and back == 0 and read(spare, "u32") == 0x77
            code, _ = cheat(f"_L 0x8{low + 0x64:07X} 0x00030002+_L 0x00000010 0x00000001")
            checks["cheat-series"] = code == 0 and [read(spare + 4 + 2 * i, "u8") for i in range(3)] == [0x10, 0x11, 0x12]
        elif console == "PlayStation 2":
            # Raw codes as PCSX2 reads them: a 16-bit condition for the next code,
            # 16-bit and 8-bit writes, and a .pnach line.
            cli(tool, pid, "write", hex(spare), "0", "u32")
            _, held = cheat(f"D{marker_at:07X} 00000000+2{spare:07X} 00000055")
            back = read(spare, "u32")
            cheat(f"D{marker_at:07X} 00001234+2{spare:07X} 00000077")
            code, _ = cheat(f"1{spare + 4:07X} 0000ABCD+0{spare + 8:07X} 000000EF")
            checks["cheat-condition"] = "not written" in held and back == 0 and read(spare, "u32") == 0x77
            checks["cheat-writes"] = code == 0 and read(spare + 4, "u16") == 0xABCD and read(spare + 8, "u8") == 0xEF
            code, _ = cheat(f"patch=1,EE,2{spare + 0xC:07X},extended,0000BEEF")
            checks["cheat-pnach"] = code == 0 and read(spare + 0xC, "u32") == 0xBEEF
        elif console == "GameCube / Wii":
            # Gecko: 32-bit and 16-bit writes by the address without its 0x80,
            # and an "if equal" that holds and one that does not.
            cli(tool, pid, "write", hex(spare), "0", "u32")
            low = spare & 0x00FFFFFF
            code, _ = cheat(f"04{low:06X} 0000BEEF+02{low + 4:06X} 0000ABCD")
            checks["cheat-writes"] = code == 0 and read(spare, "u32") == 0xBEEF and read(spare + 4, "u16") == 0xABCD
            mark = marker_at & 0x00FFFFFF
            cheat(f"20{mark:06X} 00000000+04{low + 8:06X} 00000055+E0000000 80008000")
            back = read(spare + 8, "u32")
            cheat(f"20{mark:06X} 5A5A1234+04{low + 8:06X} 00000077+E0000000 80008000")
            checks["cheat-condition"] = back != 0x55 and read(spare + 8, "u32") == 0x77
        elif console == "Dreamcast":
            # CodeBreaker: the address without its 0x8C; a 16-bit condition for the next code.
            low = marker_at & 0xFFFFFF
            cli(tool, pid, "write", hex(spare), "0", "u32")
            _, held = cheat(f"0D{low:06X} 00000000+02{low + 0x60:06X} 00000055")
            back = read(spare, "u32")
            cheat(f"0D{low:06X} 00001234+02{low + 0x60:06X} 00000077")
            code, _ = cheat(f"01{low + 0x64:06X} 0000ABCD+00{low + 0x68:06X} 000000EF")
            checks["cheat-condition"] = "not written" in held and back == 0 and read(spare, "u32") == 0x77
            checks["cheat-writes"] = code == 0 and read(spare + 4, "u16") == 0xABCD and read(spare + 8, "u8") == 0xEF
        elif console == "Sega Saturn":
            # Pro Action Replay: 1 (16 bits), 3 (8 bits), D (a 16-bit condition for the next code).
            cli(tool, pid, "write", hex(spare), "0", "u32")
            _, held = cheat(f"D{marker_at:07X} 0000+1{spare:07X} 0055")
            back = read(spare, "u16")
            cheat(f"D{marker_at:07X} 5A5A+1{spare:07X} 0077")
            code, _ = cheat(f"1{spare + 4:07X} ABCD+3{spare + 8:07X} 00EF")
            checks["cheat-condition"] = "not written" in held and back == 0 and read(spare, "u16") == 0x77
            checks["cheat-writes"] = code == 0 and read(spare + 4, "u16") == 0xABCD and read(spare + 8, "u8") == 0xEF
        elif console == "Sega 32X":
            # A 32X game's Pro Action Replay codes are the Mega Drive's: they go to its 68K RAM.
            cli(tool, pid, "write", "0xff0100", "0", "u16")
            code, _ = cheat("FF0100:1234")
            checks["cheat-68k-ram"] = code == 0 and read(0xFF0100, "u16") == 0x1234
        elif console == "Commodore 64":
            # BASIC POKEs, decimal and $hex, two joined with ':'.
            code, _ = cheat(f"POKE {spare},99:POKE ${spare + 1:04X},7")
            checks["cheat-poke"] = code == 0 and read(spare, "u8") == 99 and read(spare + 1, "u8") == 7
        elif console == "Master System":
            # Pro Action Replay 00AAAA:VV, also by the mirror of RAM at $E000.
            code, _ = cheat(f"00{spare:04X}:63")
            mirror, _ = cheat(f"00{spare + 4 + 0x2000:04X}-44")
            checks["cheat-write"] = code == 0 and mirror == 0 and read(spare, "u8") == 0x63 and read(spare + 4, "u8") == 0x44
        elif console == "SNES":
            code, _ = cheat(f"{spare:06X}63")   # Pro Action Replay
            checks["cheat-write"] = code == 0 and read(spare, "u8") == 0x63
        # AI agents (wolfce-cli mcp): the console's RAM found or placed, the marker found by a scan,
        # a byte written by console address and read back, a write refused without --allow-writes.
        def agent(allow, calls):
            lines = ['{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}']
            for number, (name, arguments) in enumerate(calls, 2):
                lines.append(json.dumps({"jsonrpc": "2.0", "id": number, "method": "tools/call",
                                         "params": {"name": name, "arguments": arguments}}))
            done = subprocess.run([tool, "mcp"] + (["--allow-writes"] if allow else []), input="\n".join(lines) + "\n",
                                  capture_output=True, text=True, timeout=120)
            answers = {}
            for line in done.stdout.splitlines():
                try:
                    reply = json.loads(line)
                    answers[reply.get("id")] = json.loads(reply["result"]["content"][0]["text"])
                except (ValueError, KeyError, IndexError, TypeError):
                    continue
            return answers
        find = {"console": console, "console_address": hex(marker_at), "host_address": prefix[3]} if prefix else {}
        byte_at = marker_at + 0x70
        answers = agent(True, [("attach", {"target": str(pid)}), ("console_ram", find),
                               ("console_scan", {"value": hex(MARKER), "type": "u32"}),
                               ("console_write", {"address": hex(byte_at), "value": "66", "type": "u8"}),
                               ("console_read", {"address": hex(byte_at), "type": "u8"}),
                               ("console_cheat", {"code": f"{byte_at:X}:41", "apply": True}),
                               ("console_read", {"address": hex(byte_at), "type": "u8"})])
        denied = agent(False, [("attach", {"target": str(pid)}), ("console_ram", find),
                               ("console_write", {"address": hex(byte_at), "value": "1", "type": "u8"}),
                               ("console_read", {"address": hex(byte_at), "type": "u8"})])
        checks["agent-tools"] = bool(answers.get(3, {}).get("regions")) and answers[3]["regions"][0].get("console") == console and \
            hex(marker_at).upper().replace("0X", "0x") in answers.get(4, {}).get("addresses", []) and \
            answers.get(6, {}).get("value") == 66 and answers.get(7, {}).get("written") == 1 and answers.get(8, {}).get("value") == 0x41 and \
            "writes are disabled" in denied.get(4, {}).get("error", "") and denied.get(5, {}).get("value") == 0x41
        if not checks["agent-tools"]:
            result["agent-tools"] = json.dumps([answers, denied])[-600:]
        code, listing = cli(tool, pid, "scan", hex(MARKER), "u32")
        checks["cli-scan"] = code == 0 and hex(marker_at) in listing.lower().split()
        # The marker as bytes in the console's order (a text or byte-pattern scan).
        pattern = MARKER.to_bytes(4, "big" if console in ("Nintendo 64", "Mega Drive", "GameCube / Wii", "Sega Saturn", "Sega 32X", "Atari ST", "Amiga") else "little").hex(" ")
        code, listing = cli(tool, pid, "scan", pattern, "bytes")
        checks["bytes-scan"] = code == 0 and hex(marker_at) in listing.lower().split()
        # Lua: getConsoleRam() (or placeConsoleRam()) reports the region and registers CONSOLE_RAM.
        lua_find = f"placeConsoleRam('{console}', {marker_at}, {prefix[3]})" if prefix else "getConsoleRam()"
        lua = subprocess.run([tool, "lua", "-e",
                              f"assert(openProcess({pid})); local r = assert({lua_find}); "
                              f"assert(r[1].console == '{console}' and r[1].consoleAddress <= {marker_at}); "
                              "assert(getAddress('CONSOLE_RAM') == r[1].address); "
                              f"assert(readConsoleRam({marker_at}, 4) == {MARKER}, 'read'); "
                              f"assert(writeConsoleRam({marker_at}, 1, 0x22)); sleep(1000); "
                              f"assert(readConsoleRam({marker_at + 8}, 1) == 0x22, 'write followed'); "
                              f"assert(readConsoleRam({marker_at + 0x10000000}, 1) == nil, 'outside'); "
                              f"writeConsoleRam({marker_at}, 4, {MARKER}); "
                              f"local hits = scanConsoleRam({MARKER}, 4); local seen = false; "
                              f"for _, a in ipairs(hits) do seen = seen or a == {marker_at} end; assert(seen, 'scan'); "
                              f"local b = scanConsoleRam('{pattern}', 'bytes'); local seenb = false; "
                              f"for _, a in ipairs(b) do seenb = seenb or a == {marker_at} end; assert(seenb, 'bytes scan'); "
                              f"writeConsoleRam({marker_at}, 4, 0x13572468); sleep(500); "
                              f"local next = scanConsoleRam(0x13572468, 4, hits); "
                              f"assert(#next >= 1 and #next < #hits + 1 and next[1] == {marker_at}, 'next scan'); "
                              f"writeConsoleRam({marker_at}, 4, {MARKER}); "
                              "print('LUA_CONSOLE_RAM=PASSED')"],
                             capture_output=True, text=True, timeout=120)
        checks["lua"] = "LUA_CONSOLE_RAM=PASSED" in lua.stdout
        if not checks["lua"]:
            result["lua"] = (lua.stdout + lua.stderr)[-300:]
        # Pointer scans: a pointer in the console's own form planted at +0x20
        # names +0x10, so [+0x20]+0x4 leads to +0x14; then it is moved to name
        # +0x18 and a rescan for +0x1C keeps the path.
        small = console in ("NES", "SNES", "Game Boy", "PC Engine", "Atari 2600")

        def pointer_to(address):
            if console == "SNES":
                return address & 0xFFFF
            if console == "PC Engine":
                return 0x2000 + (address - 0x1F0000)
            if console == "DOS PC":
                return ((address >> 4) << 16) | (address & 0xF)
            return address
        holder, kind = marker_at + 0x20, "u16" if small else "u32"
        cli(tool, pid, "write", hex(holder), hex(pointer_to(marker_at + 0x10)), kind)
        path = f"[0x{holder:X}]+0x4"
        code, listing = cli(tool, pid, "pointerscan", hex(marker_at + 0x14), "1")
        checks["pointer-scan"] = code == 0 and path.lower() in listing.lower().split()
        paths_file = pathlib.Path(f"/tmp/wolfce-paths-{core}.txt")
        paths_file.write_text(listing)
        cli(tool, pid, "write", hex(holder), hex(pointer_to(marker_at + 0x18)), kind)
        code, kept = cli(tool, pid, "rescan", str(paths_file), hex(marker_at + 0x1C))
        checks["pointer-rescan"] = code == 0 and path.lower() in kept.lower().split()
        lua = subprocess.run([tool, "lua", "-e",
                              f"assert(openProcess({pid})); assert({lua_find}); "
                              f"local seen = false; for _, p in ipairs(pointerScanConsoleRam({marker_at + 0x1C}, 1)) do "
                              f"seen = seen or p == '{path}' end; assert(seen, 'lua pointer scan'); "
                              f"assert(resolveConsolePointer('{path}') == {marker_at + 0x1C}, 'resolve'); "
                              "print('LUA_CONSOLE_POINTERS=PASSED')"],
                             capture_output=True, text=True, timeout=120)
        checks["lua-pointers"] = "LUA_CONSOLE_POINTERS=PASSED" in lua.stdout
        if not checks["lua-pointers"]:
            result["lua-pointers"] = (lua.stdout + lua.stderr)[-300:]
        cli(tool, pid, "write", hex(holder), hex(pointer_to(marker_at + 0x10)), kind)   # for the window
        # Find what writes: the counter at +4 is written all the time, so the
        # emulator's host instructions show up (a Mega Drive long spans two
        # stored words: watch its low word).
        watch_at, watch_type = (marker_at + 6, "u16") if console in SWAPPED16 else (marker_at + 4, "u32")
        code, writers = cli(tool, pid, "watch", hex(watch_at), "2", watch_type)
        found = re.search(r"(\d+) host instruction", writers)
        checks["find-writes"] = code == 0 and found is not None and int(found.group(1)) > 0
        if core in DOUBLE_MAPPED:
            # melonDS writes its RAM through a second (fast-memory) mapping:
            # the tool must say so rather than report no writer.
            checks["find-writes"] = code != 0 and "maps the console RAM twice" in writers
        if not checks["find-writes"]:
            result["find-writes"] = writers[-300:]
        checks["find-writes-outside"] = cli(tool, pid, "watch", hex(marker_at + 0x10000000), "1")[0] != 0
        lua = subprocess.run([tool, "lua", "-e",
                              f"assert(openProcess({pid})); assert({lua_find}); "
                              f"local w = assert(findWhatWritesConsoleRam({watch_at}, 2, {2 if watch_type == 'u16' else 4})); "
                              "assert(#w > 0 and w[1].hitCount > 0, 'no writers'); print('LUA_CONSOLE_WRITERS=PASSED')"]
                             if core not in DOUBLE_MAPPED else
                             [tool, "lua", "-e", f"assert(openProcess({pid})); assert({lua_find}); "
                              f"local w, why = findWhatWritesConsoleRam({watch_at}, 1, 4); "
                              "assert(w == nil and why:find('twice'), tostring(why)); print('LUA_CONSOLE_WRITERS=PASSED')"],
                             capture_output=True, text=True, timeout=120)
        checks["lua-find-writes"] = "LUA_CONSOLE_WRITERS=PASSED" in lua.stdout
        # The console's own code in its CPU: the program's first instruction
        # disassembles, and an instruction assembled into spare RAM reads back.
        code_at = None
        if console in CODE:
            code_at, mnemonic, instruction = CODE[console]
            if code_at is None:
                _, hits = cli(tool, pid, "scan", CODE_BYTES[console], "bytes")
                code_at = next((int(h, 16) for h in hits.split() if h.startswith("0x")), None)
            code, listing = cli(tool, pid, "disasm", hex(code_at or 0), "4")
            first = listing.splitlines()[0].split(None, 2)[-1] if code == 0 and listing else ""
            checks["disasm"] = first.startswith(mnemonic + " ")
            if not checks["disasm"]:
                result["disasm"] = listing[-200:]
            if instruction:
                spare = marker_at + 0x40
                code, _ = cli(tool, pid, "asm", hex(spare), instruction)
                code2, back = cli(tool, pid, "disasm", hex(spare), "1")
                checks["asm"] = code == 0 and code2 == 0 and instruction.split()[0] in back
            lua = subprocess.run([tool, "lua", "-e",
                                  f"assert(openProcess({pid})); assert({lua_find}); "
                                  f"local c = assert(disassembleConsoleRam({code_at or 0}, 1)); "
                                  f"assert(c[1].text:sub(1, {len(mnemonic) + 1}) == '{mnemonic} ', c[1].text); "
                                  "print('LUA_CONSOLE_CODE=PASSED')"],
                                 capture_output=True, text=True, timeout=120)
            checks["lua-disasm"] = "LUA_CONSOLE_CODE=PASSED" in lua.stdout
        elif console == "Game Boy Advance":
            # The program runs from the cartridge, but RAM takes ARM code too.
            code, _ = cli(tool, pid, "asm", hex(marker_at + 0x40), "mov r0, #1")
            code2, back = cli(tool, pid, "disasm", hex(marker_at + 0x40), "1")
            checks["asm"] = code == 0 and code2 == 0 and "mov r0, #1" in back
        else:
            # No assembler here: refused with the reason.
            code, why = cli(tool, pid, "asm", hex(marker_at + 0x40), "nop")
            checks["asm-refused"] = code != 0 and "no assembler" in why
        # The window (Emulators > Find Console RAM...): put the marker back,
        # then add it by console address and read it through the table address.
        window = pathlib.Path(tool).with_name("gui_guest_scan_smoke")
        if window.exists():
            cli(tool, pid, "write", hex(marker_at), hex(MARKER), "u32")
            env = dict(os.environ, QT_QPA_PLATFORM="offscreen", WOLFCE_CONSOLE_POINTERS="1",
                       WOLFCE_CONSOLE_CODE=f"{hex(code_at)}:{CODE[console][1]}" if code_at else "",
                       WOLFCE_CONSOLE_SECOND_CODE="FF0100:1234" if console == "Sega 32X" else "",
                       WOLFCE_CONSOLE_WRITERS=f"{hex(watch_at)}:{2 if watch_type == 'u16' else 4}" if core not in DOUBLE_MAPPED else "",
                       LD_LIBRARY_PATH=str(pathlib.Path(tool).parent.parent / "lib"))
            # A Mega Drive 32-bit value spans two stored words, so the window
            # (rightly) offers it 16 bits at a time: check the high half there.
            size, expected = (2, MARKER >> 16) if console in SWAPPED16 else (4, MARKER)
            place = ["--place", console, prefix[3]] if prefix else []
            done = subprocess.run([str(window), "--console-ram", str(pid), hex(marker_at), hex(expected), str(size), *place],
                                  capture_output=True, text=True, timeout=120, env=env)
            result["window"] = (done.stdout + done.stderr).strip()[-300:]
            checks["window"] = "GUI_CONSOLE_RAM_RESULT=PASSED" in done.stdout
            if console == "Sega 32X":
                checks["window-68k-ram"] = "WINDOW_SECOND_RAM=PASSED" in done.stdout
        # Break and trace on the emulator's writer of the counter (last: it
        # stops the emulator and steps it, which a JIT core may not survive
        # unscathed). melonDS must refuse: its writer is never seen.
        code, traced = cli(tool, pid, "trace", hex(watch_at), "8", watch_type)
        steps = re.search(r"(\d+) step\(s\) traced", traced)
        if core in DOUBLE_MAPPED:
            checks["trace"] = code != 0 and "maps the console RAM twice" in traced
        else:
            checks["trace"] = code == 0 and steps is not None and int(steps.group(1)) > 0
            if not checks["trace"]:
                result["trace"] = traced[-300:]
            lua = subprocess.run([tool, "lua", "-e",
                                  f"assert(openProcess({pid})); assert({lua_find}); "
                                  f"local t = assert(traceConsoleWriter({watch_at}, 4, {2 if watch_type == 'u16' else 4})); "
                                  "assert(t.writer > 0 and #t.steps > 0, 'no steps'); print('LUA_CONSOLE_TRACE=PASSED')"],
                                 capture_output=True, text=True, timeout=120)
            checks["lua-trace"] = "LUA_CONSOLE_TRACE=PASSED" in lua.stdout
            if window.exists():
                done = subprocess.run([str(window), "--console-trace", str(pid), hex(watch_at),
                                       "2" if watch_type == "u16" else "4", console, prefix[3] if prefix else ""],
                                      capture_output=True, text=True, timeout=120, env=env)
                checks["window-trace"] = "GUI_CONSOLE_TRACE_RESULT=PASSED" in done.stdout
                if not checks["window-trace"]:
                    result["window-trace"] = (done.stdout + done.stderr).strip()[-300:]
        result["status"] = "passed" if all(checks.values()) else "failed"
        return result
    finally:
        os.killpg(emulator.pid, signal.SIGKILL)
        emulator.wait()
        # The emulator's own processes only (by program: this gate's command
        # line may name the process too).
        for other in subprocess.run(["pgrep", "-f", process], capture_output=True, text=True).stdout.split():
            if runs(int(other), process):
                subprocess.run(["kill", "-9", other])
        time.sleep(1)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli")
    parser.add_argument("roms", type=pathlib.Path)
    parser.add_argument("--report", type=pathlib.Path)
    parser.add_argument("--only", nargs="+", metavar="CORE", help="run only these cases")
    args = parser.parse_args()
    results = []
    for case in CASES:
        if args.only and case[0] not in args.only:
            continue
        result = run_case(args.cli, args.roms, *case)
        if result["status"] == "failed":
            # Once more before failing: an emulator that did not start, or a
            # timing check, on a PC busy with other work (the weekly check).
            first = result
            result = run_case(args.cli, args.roms, *case)
            result["retried"] = {k: v for k, v in first.get("checks", {}).items() if not v} or first.get("why", "")
        results.append(result)
    for r in results:
        print(f"{r['core']:<20} {r['status']:<8} {json.dumps(r.get('checks', r.get('why', '')))}")
    report = {"suite": "console-ram", "results": results,
              "status": "passed" if all(r["status"] in ("passed", "skipped") for r in results) else "failed"}
    if args.report:
        args.report.write_text(json.dumps(report, indent=2))
    print("CONSOLE_RAM_RESULT=" + report["status"].upper())
    return 0 if report["status"] == "passed" else 1


if __name__ == "__main__":
    sys.exit(main())
