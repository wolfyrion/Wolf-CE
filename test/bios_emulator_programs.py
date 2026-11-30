#!/usr/bin/env python3
"""Test programs for the BIOS emulators' gate (test/bios_emulator_gate.py),
written here byte by byte: no BIOS, firmware, keys or games are involved.

usage: bios_emulator_programs.py OUTDIR

wolfce.dol: a GameCube program (DOL) that Dolphin boots without the
console's IPL. It stores the marker 0x5A5A1234 at 0x80100000, then loops:
a counter at 0x80100004 goes up, and the byte at 0x80100010 is copied to
0x80100018, so a write Wolf CE makes is seen by the console program.

wolfce.3dsx: the same for the Nintendo 3DS (a homebrew 3DSX, which Azahar
runs without the console's system files): marker at 0x00101000, counter at
+4, the byte at +0x10 copied to +0x18 (the program's own data page).
"""
import pathlib
import struct
import sys

CODE = [
    0x3C608010,  # lis   r3, 0x8010
    0x3C805A5A,  # lis   r4, 0x5A5A
    0x60841234,  # ori   r4, r4, 0x1234
    0x90830000,  # stw   r4, 0(r3)
    0x38A00000,  # li    r5, 0
    0x38A50001,  # loop: addi r5, r5, 1
    0x90A30004,  # stw   r5, 4(r3)
    0x88C30010,  # lbz   r6, 0x10(r3)
    0x98C30018,  # stb   r6, 0x18(r3)
    0x4BFFFFF0,  # b     loop
]


def dol():
    text = b"".join(struct.pack(">I", word) for word in CODE)
    text += b"\0" * (-len(text) % 32)
    header = bytearray(0x100)
    struct.pack_into(">I", header, 0x00, 0x100)        # text 0: file offset
    struct.pack_into(">I", header, 0x48, 0x80003100)   # text 0: address
    struct.pack_into(">I", header, 0x90, len(text))    # text 0: size
    struct.pack_into(">I", header, 0xE0, 0x80003100)   # entry point
    return bytes(header) + text


ARM = [
    0xE59F0028,  # ldr  r0, [pc, #0x28]   (data: 0x00101000)
    0xE59F1028,  # ldr  r1, [pc, #0x28]   (marker)
    0xE5801000,  # str  r1, [r0]
    0xE3A02000,  # mov  r2, #0
    0xE2822001,  # loop: add r2, r2, #1
    0xE5802004,  # str  r2, [r0, #4]
    0xE5D03010,  # ldrb r3, [r0, #0x10]
    0xE5C03018,  # strb r3, [r0, #0x18]
    0xEAFFFFFA,  # b    loop
    0xE320F000,  # nop
    0xE320F000,  # nop
    0xE320F000,  # nop
    0x00101000,  # data address
    0x5A5A1234,  # marker
]


def three_dsx():
    code = b"".join(struct.pack("<I", word) for word in ARM)
    code += b"\0" * (-len(code) % 0x1000)
    data = b"\0" * 0x1000             # the program's data page, right after its code
    header = struct.pack("<4sHHIIIIII", b"3DSX", 0x20, 8, 0, 0, len(code), 0, len(data), 0)
    relocs = struct.pack("<II", 0, 0) * 3   # no relocations in code, rodata or data
    return header + relocs + code + data


def main():
    out = pathlib.Path(sys.argv[1])
    out.mkdir(parents=True, exist_ok=True)
    (out / "wolfce.dol").write_bytes(dol())
    (out / "wolfce.3dsx").write_bytes(three_dsx())


if __name__ == "__main__":
    main()
