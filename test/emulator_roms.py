#!/usr/bin/env python3
"""Test programs for console emulators, written here (no game data, no console
maker's code): each stores the marker 0x5A5A1234 at the start of a work-RAM
area, counts at +4, and keeps copying +0 to +8, so a host write to +0 shows up
at +8 when the console program is running.

usage: emulator_roms.py OUTDIR   (writes one program per console)
"""
import pathlib
import struct
import sys

def snes():
    """SNES, 32 KiB LoROM: WRAM $7E0000."""
    rom = bytearray(b"\xff" * 0x8000)
    code = bytes([
        0x78, 0x18, 0xFB,             # sei; clc; xce (native mode)
        0xC2, 0x30,                   # rep #$30: 16-bit A, X, Y
        0xA9, 0x34, 0x12,             # lda #$1234
        0x8F, 0x00, 0x00, 0x7E,       # sta $7E0000
        0xA9, 0x5A, 0x5A,             # lda #$5A5A
        0x8F, 0x02, 0x00, 0x7E,       # sta $7E0002
        # loop:
        0xAF, 0x04, 0x00, 0x7E,       # lda $7E0004
        0x1A,                         # inc a
        0x8F, 0x04, 0x00, 0x7E,       # sta $7E0004
        0xAF, 0x00, 0x00, 0x7E,       # lda $7E0000
        0x8F, 0x08, 0x00, 0x7E,       # sta $7E0008
        0xAF, 0x02, 0x00, 0x7E,       # lda $7E0002
        0x8F, 0x0A, 0x00, 0x7E,       # sta $7E000A
    ])
    loop = 19
    code += bytes([0x80, (loop - (len(code) + 2)) & 0xFF])   # bra loop
    rom[0:len(code)] = code
    hdr = 0x7FC0
    rom[hdr:hdr + 21] = b"WOLFCE COVERAGE      "
    rom[hdr + 0x15] = 0x20   # LoROM
    rom[hdr + 0x16] = 0x00   # ROM only
    rom[hdr + 0x17] = 0x05   # 32 KiB
    rom[hdr + 0x18] = 0x00   # no SRAM
    rom[hdr + 0x19] = 0x01   # region
    rom[hdr + 0x1A] = 0x00
    rom[hdr + 0x1B] = 0x00
    rom[hdr + 0x1C:hdr + 0x20] = b"\xff\xff\x00\x00"
    for v in (0x7FEA, 0x7FFA): rom[v:v + 2] = b"\x00\x80"   # NMI vectors (unused)
    rom[0x7FFC:0x7FFE] = b"\x00\x80"   # emulation-mode reset vector: $8000
    s = sum(rom) & 0xFFFF
    rom[hdr + 0x1C:hdr + 0x1E] = ((s ^ 0xFFFF) & 0xFFFF).to_bytes(2, "little")
    rom[hdr + 0x1E:hdr + 0x20] = s.to_bytes(2, "little")
    s = sum(rom) & 0xFFFF
    rom[hdr + 0x1C:hdr + 0x1E] = ((s ^ 0xFFFF) & 0xFFFF).to_bytes(2, "little")
    rom[hdr + 0x1E:hdr + 0x20] = s.to_bytes(2, "little")
    return bytes(rom)


def n64():
    """N64, 1 MiB .z64 with its own boot code: RDRAM 0x80100000."""
    rom = bytearray(1 << 20)
    rom[0:4] = bytes.fromhex("80371240")
    struct.pack_into(">I", rom, 0x04, 0x0000000F)       # clock rate
    struct.pack_into(">I", rom, 0x08, 0x80000400)       # entry point
    rom[0x20:0x34] = b"WOLFCE COVERAGE     "
    rom[0x3B:0x3F] = b"NWCE"
    # Boot code at 0x40 (run from 0xA4000040): copy 1 KiB from the cartridge
    # (0xB0001000) to 0x80000400 and jump there.
    boot = [0x3C08B000, 0x35081000, 0x3C098000, 0x35290400, 0x240A0100,
            0x8D0B0000, 0xAD2B0000, 0x25080004, 0x25290004, 0x254AFFFF,
            0x1540FFFA, 0x00000000, 0x3C0C8000, 0x358C0400, 0x01800008, 0x00000000]
    for i, word in enumerate(boot):
        struct.pack_into(">I", rom, 0x40 + 4 * i, word)
    code = [0x3C088010, 0x3C095A5A, 0x35291234, 0xAD090000,       # t0 = 0x80100000; store marker
            0x8D0A0004, 0x254A0001, 0xAD0A0004,                   # loop: count at +4
            0x8D0B0000, 0xAD0B0008,                               # copy +0 to +8
            0x08000104, 0x00000000]                               # j loop; nop
    for i, word in enumerate(code):
        struct.pack_into(">I", rom, 0x1000 + 4 * i, word)
    return bytes(rom)


def mega_drive():
    """Mega Drive: 68K RAM 0xFF0000."""
    rom = bytearray(0x10000)
    struct.pack_into(">II", rom, 0, 0x00FFFE00, 0x00000200)       # stack, entry
    rom[0x100:0x110] = b"SEGA MEGA DRIVE "
    rom[0x150:0x170] = b"WOLFCE COVERAGE".ljust(32)
    struct.pack_into(">II", rom, 0x1A0, 0, len(rom) - 1)          # ROM range
    struct.pack_into(">II", rom, 0x1A8, 0xFF0000, 0xFFFFFF)       # RAM range
    rom[0x1F0:0x1F3] = b"JUE"
    code = bytes.fromhex(
        "41F9 00FF 0000"      # lea $FF0000,a0
        " 20BC 5A5A 1234"     # move.l #$5A5A1234,(a0)
        " 52A8 0004"          # loop: addq.l #1,4(a0)
        " 2150 0008"          # move.l (a0),8(a0)
        " 60F6".replace(" ", ""))   # bra.s loop
    rom[0x200:0x200 + len(code)] = code
    return bytes(rom)


def nes():
    """NES, iNES mapper 0: RAM $0010."""
    prg = bytearray(b"\xEA" * 0x4000)
    code = bytes([
        0x78, 0xD8,                    # sei; cld
        0xA9, 0x34, 0x85, 0x10,        # lda #$34; sta $10
        0xA9, 0x12, 0x85, 0x11,
        0xA9, 0x5A, 0x85, 0x12, 0x85, 0x13,
        # loop ($C010):
        0xE6, 0x14,                    # inc $14
        0xA5, 0x10, 0x85, 0x18,        # copy 4 bytes $10 -> $18
        0xA5, 0x11, 0x85, 0x19,
        0xA5, 0x12, 0x85, 0x1A,
        0xA5, 0x13, 0x85, 0x1B,
        0x4C, 0x10, 0xC0,              # jmp loop
    ])
    prg[0:len(code)] = code
    prg[0x3FFA:0x4000] = bytes([0x00, 0xC0, 0x00, 0xC0, 0x00, 0xC0])   # NMI, RESET, IRQ -> $C000
    header = b"NES\x1a" + bytes([1, 1, 0, 0]) + bytes(8)
    return header + prg + bytes(0x2000)


def gba():
    """Game Boy Advance: EWRAM 0x02000000 (ARM code, as test/emulator_target_gate.py)."""
    code = bytes.fromhex(
        "0204a0e3 5a14a0e3 5a1881e3 121c81e3 341081e3 001080e5"   # r0 = EWRAM; build marker; str
        " 0020a0e3 012082e2 042080e5 003090e5 083080e5 faffffea"    # loop: count, copy +0 to +8
        .replace(" ", ""))
    rom = bytearray(0x200)
    rom[0:4] = bytes.fromhex("2e0000ea")          # b 0x080000c0
    rom[0xA0:0xAC] = b"WOLFCE TEST "
    rom[0xAC:0xB0] = b"WCET"
    rom[0xB2] = 0x96
    rom[0xBD] = (-(sum(rom[0xA0:0xBD]) + 0x19)) & 0xFF
    rom[0xC0:0xC0 + len(code)] = code
    return bytes(rom)


def game_boy():
    """Game Boy, 32 KiB ROM only: WRAM 0xC000."""
    rom = bytearray(0x8000)
    rom[0x100:0x104] = bytes([0x00, 0xC3, 0x50, 0x01])        # nop; jp $0150
    rom[0x134:0x143] = b"WOLFCE TEST".ljust(15, b"\0")
    code = [0x21, 0x00, 0xC0,                                   # ld hl,$C000
            0x36, 0x34, 0x23, 0x36, 0x12, 0x23, 0x36, 0x5A, 0x23, 0x36, 0x5A]
    loop = 0x150 + len(code)
    code += [0x21, 0x04, 0xC0, 0x34]                            # inc ($C004)
    for i in range(4):                                         # copy $C000.. to $C008..
        code += [0xFA, i, 0xC0, 0xEA, 8 + i, 0xC0]
    code += [0xC3, loop & 0xFF, loop >> 8]                      # jp loop
    rom[0x150:0x150 + len(code)] = bytes(code)
    check = 0
    for b in rom[0x134:0x14D]:
        check = (check - b - 1) & 0xFF
    rom[0x14D] = check
    return bytes(rom)


def master_system():
    """Master System, 32 KiB ROM with a TMR SEGA header: RAM 0xC000 (Z80 code)."""
    rom = bytearray(0x8000)
    code = [0xF3, 0x31, 0xF0, 0xDF,                             # di; ld sp,$DFF0
            0x21, 0x00, 0xC0,                                   # ld hl,$C000
            0x36, 0x34, 0x23, 0x36, 0x12, 0x23, 0x36, 0x5A, 0x23, 0x36, 0x5A]
    loop = len(code)
    code += [0x21, 0x04, 0xC0, 0x34]                            # inc ($C004)
    for i in range(4):                                         # copy $C000.. to $C008..
        code += [0x3A, i, 0xC0, 0x32, 8 + i, 0xC0]
    code += [0xC3, loop & 0xFF, loop >> 8]                      # jp loop
    rom[0:len(code)] = bytes(code)
    rom[0x7FF0:0x7FF8] = b"TMR SEGA"
    rom[0x7FFA:0x7FFC] = struct.pack("<H", sum(rom[:0x7FF0]) & 0xFFFF)   # the checksum of the first 32 KiB but the header
    rom[0x7FFF] = 0x4C                                          # export Master System, 32 KiB
    return bytes(rom)


def pc_engine():
    """PC Engine HuCard, 8 KiB: RAM bank $F8 (0x1F0000), seen at $2000."""
    rom = bytearray(b"\xEA" * 0x2000)
    code = [0x78, 0xD8, 0xA9, 0xF8, 0x53, 0x02]                # sei; cld; lda #$F8; tam #2
    for i, byte in enumerate((0x34, 0x12, 0x5A, 0x5A)):
        code += [0xA9, byte, 0x8D, i, 0x20]                    # lda #b; sta $200i
    loop = 0xE000 + len(code)
    code += [0xEE, 0x04, 0x20]                                  # inc $2004
    for i in range(4):
        code += [0xAD, i, 0x20, 0x8D, 8 + i, 0x20]             # copy $2000.. to $2008..
    code += [0x4C, loop & 0xFF, loop >> 8]                      # jmp loop
    rom[0:len(code)] = bytes(code)
    rom[0x1FF6:0x2000] = bytes([0x00, 0xE0] * 5)                # every vector: $E000
    return bytes(rom)


def crc16(data):
    crc = 0xFFFF
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ 0xA001 if crc & 1 else crc >> 1
    return crc


def nintendo_ds():
    """Nintendo DS, direct boot: main RAM 0x02200000 (ARM9 code at 0x02004000)."""
    arm9 = bytes.fromhex(
        "0204a0e3 020680e2"                                       # r0 = 0x02200000
        " 5a14a0e3 5a1881e3 121c81e3 341081e3 001080e5"           # build and store the marker
        " 0020a0e3 012082e2 042080e5 003090e5 083080e5 faffffea"  # loop: count, copy +0 to +8
        .replace(" ", ""))
    arm7 = bytes.fromhex("feffffea")                              # b . (the ARM7 waits)
    rom = bytearray(0x10000)   # the binaries past the secure area (0x4000-0x7FFF)
    rom[0:12] = b"WOLFCE TEST "
    rom[12:16] = b"WCET"
    struct.pack_into("<IIII", rom, 0x20, 0x8000, 0x02004000, 0x02004000, len(arm9))
    struct.pack_into("<IIII", rom, 0x30, 0x9000, 0x037F8000, 0x037F8000, len(arm7))
    struct.pack_into("<I", rom, 0x80, len(rom))                   # used ROM size
    struct.pack_into("<I", rom, 0x84, 0x4000)                     # header size
    rom[0x8000:0x8000 + len(arm9)] = arm9
    rom[0x9000:0x9000 + len(arm7)] = arm7
    struct.pack_into("<H", rom, 0x15E, crc16(rom[0:0x15E]))
    return bytes(rom)


def psp():
    """PSP, a plain ELF with a module info section: user RAM 0x08900000."""
    base = 0x08804000
    code = [0x3C080890, 0x3C095A5A, 0x35291234, 0xAD090000,       # t0 = 0x08900000; store marker
            0x8D0A0004, 0x254A0001, 0xAD0A0004,                   # loop: count at +4
            0x8D0B0000, 0xAD0B0008,                               # copy +0 to +8
            0x08000000 | (((base + 16) >> 2) & 0x3FFFFFF), 0x00000000]   # j loop; nop
    body = b"".join(struct.pack("<I", w) for w in code)
    module_info = struct.pack("<HH28sIIIII", 0, 0x0101, b"wolfce", 0, 0, 0, 0, 0)
    text = body + bytes(64 - len(body)) + module_info
    names = b"\0.text\0.rodata.sceModuleInfo\0.shstrtab\0"
    offset = 0x100
    section_headers = offset + len(text) + len(names)
    elf = bytearray(b"\x7fELF" + bytes([1, 1, 1, 0]) + bytes(8))
    elf += struct.pack("<HHIIIIIHHHHHH", 2, 8, 1, base, 52, section_headers, 0x10A23000, 52, 32, 1, 40, 4, 3)
    elf += struct.pack("<IIIIIIII", 1, offset, base, base + 64, len(text), len(text), 7, 0x10)
    elf += bytes(offset - len(elf)) + text
    names_at = len(elf)
    elf += names
    def section(name, kind, flags, address, at, size):
        return struct.pack("<IIIIIIIIII", name, kind, flags, address, at, size, 0, 0, 4, 0)
    elf += section(0, 0, 0, 0, 0, 0)
    elf += section(1, 1, 6, base, offset, 64)
    elf += section(7, 1, 2, base + 64, offset + 64, len(module_info))
    elf += section(30, 3, 0, 0, names_at, len(names))
    return bytes(elf)


def playstation2():
    """PlayStation 2, a plain MIPS ELF at 0x00100000: main RAM from 0, the marker at 0x00200000.
    The Play! core runs it without a BIOS."""
    base = 0x00100000
    code = [0x3C080020, 0x3C095A5A, 0x35291234, 0xAD090000,       # t0 = 0x00200000; store marker
            0x8D0A0004, 0x254A0001, 0xAD0A0004,                   # loop: count at +4
            0x8D0B0000, 0xAD0B0008,                               # copy +0 to +8
            0x08000000 | (((base + 16) >> 2) & 0x3FFFFFF), 0x00000000]   # j loop; nop
    text = b"".join(struct.pack("<I", w) for w in code)
    text += bytes(64 - len(text))
    offset = 0x100
    elf = bytearray(b"\x7fELF" + bytes([1, 1, 1, 0]) + bytes(8))
    elf += struct.pack("<HHIIIIIHHHHHH", 2, 8, 1, base, 52, 0, 0x20924001, 52, 32, 1, 40, 0, 0)
    elf += struct.pack("<IIIIIIII", 1, offset, base, base, len(text), len(text), 7, 0x10)
    elf += bytes(offset - len(elf)) + text
    return bytes(elf)


def gamecube():
    """GameCube, a .dol at 0x80003100 (Dolphin starts it without the console's IPL): RAM 0x80100000."""
    code = [0x3C608010,   # lis  r3, 0x8010
            0x3C805A5A,   # lis  r4, 0x5A5A
            0x60841234,   # ori  r4, r4, 0x1234
            0x90830000,   # stw  r4, 0(r3)
            0x80A30004,   # loop: lwz r5, 4(r3)
            0x38A50001,   # addi r5, r5, 1
            0x90A30004,   # stw  r5, 4(r3)
            0x80C30000,   # lwz  r6, 0(r3)
            0x90C30008,   # stw  r6, 8(r3)
            0x4BFFFFEC]   # b    loop
    text = b"".join(struct.pack(">I", word) for word in code)
    text += b"\0" * (-len(text) % 32)
    header = bytearray(0x100)
    struct.pack_into(">I", header, 0x00, 0x100)        # text 0: file offset
    struct.pack_into(">I", header, 0x48, 0x80003100)   # text 0: address
    struct.pack_into(">I", header, 0x90, len(text))    # text 0: size
    struct.pack_into(">I", header, 0xE0, 0x80003100)   # entry point
    return bytes(header) + text


def dreamcast():
    """Dreamcast, a plain SH-4 ELF at 0x8C010000 (Flycast boots it with its own
    BIOS replacement): system RAM 0x0C100000, used through 0x8C100000."""
    base = 0x8C010000
    code = [0xD104,            # mov.l @(lit0),r1   r1 = 0x8C100000
            0xD205,            # mov.l @(lit1),r2   r2 = marker
            0x2122,            # mov.l r2,@r1
            0x5311,            # loop: mov.l @(4,r1),r3
            0x7301,            # add #1,r3
            0x1131,            # mov.l r3,@(4,r1)
            0x6412,            # mov.l @r1,r4
            0x1142,            # mov.l r4,@(8,r1)
            0xAFF9,            # bra loop
            0x0009]            # nop (delay slot)
    text = b"".join(struct.pack("<H", w) for w in code) + struct.pack("<II", 0x8C100000, 0x5A5A1234)
    names = b"\0.text\0.shstrtab\0"
    offset = 0x100
    section_headers = offset + len(text) + len(names)
    elf = bytearray(b"\x7fELF" + bytes([1, 1, 1, 0]) + bytes(8))
    elf += struct.pack("<HHIIIIIHHHHHH", 2, 42, 1, base, 52, section_headers, 0, 52, 32, 1, 40, 3, 2)
    elf += struct.pack("<IIIIIIII", 1, offset, base, base, len(text), len(text), 7, 4)
    elf += bytes(offset - len(elf)) + text
    names_at = len(elf)
    elf += names
    def section(name, kind, flags, address, at, size):
        return struct.pack("<IIIIIIIIII", name, kind, flags, address, at, size, 0, 0, 4, 0)
    elf += section(0, 0, 0, 0, 0, 0)
    elf += section(1, 1, 6, base, offset, len(text))
    elf += section(7, 3, 0, 0, names_at, len(names))
    return bytes(elf)


def dos():
    """DOS .COM program (DOSBox): conventional memory at linear 0x90000."""
    return bytes([0xB8, 0x00, 0x90,                    # mov ax, 0x9000
                  0x8E, 0xD8,                          # mov ds, ax
                  0xC7, 0x06, 0x00, 0x00, 0x34, 0x12,  # mov word [0], 0x1234
                  0xC7, 0x06, 0x02, 0x00, 0x5A, 0x5A,  # mov word [2], 0x5A5A
                  0xFF, 0x06, 0x04, 0x00,              # loop: inc word [4]
                  0xA1, 0x00, 0x00, 0xA3, 0x08, 0x00,  # copy [0] to [8]
                  0xA1, 0x02, 0x00, 0xA3, 0x0A, 0x00,  # copy [2] to [10]
                  0xEB, 0xEE])                         # jmp loop


PROGRAMS = {"wolfce-gc.dol": gamecube,
            "wolfce.sfc": snes, "wolfce.z64": n64, "wolfce.md": mega_drive, "wolfce.nes": nes,
            "wolfce.gba": gba, "wolfce.gb": game_boy, "wolfce.pce": pc_engine, "wolfce.nds": nintendo_ds,
            "wolfce.elf": psp, "wolfce-ps2.elf": playstation2, "wolfce-dc.elf": dreamcast, "wolfce.com": dos, "wolfce.sms": master_system}

if __name__ == "__main__":
    folder = pathlib.Path(sys.argv[1])
    folder.mkdir(parents=True, exist_ok=True)
    for name, make in PROGRAMS.items():
        (folder / name).write_bytes(make())
