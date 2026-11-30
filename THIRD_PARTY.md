# Third-party software

Wolf CE itself is under the MIT licence (`LICENSE`). It uses the software
below. "In the packages" says whether a release download carries a copy;
where it does not, your distribution's own package is used.

| Software | Version | Licence | Used for | In the packages |
| --- | --- | --- | --- | --- |
| [Capstone](https://github.com/capstone-engine/capstone) | 5.0.1 (commit `097c04d`) | BSD 3-Clause; parts from LLVM under the University of Illinois/NCSA licence | the disassembler | yes, built into `libcecore` |
| [Keystone](https://github.com/keystone-engine/keystone) | 0.9.2 (commit `dc7932e`), with the small build fixes of `cmake/patch_keystone.cmake` | GPL 2, with Keystone's FOSS License Exception; parts from LLVM under the University of Illinois/NCSA licence | the assembler (Auto Assembler, console code) | yes, as `libkeystone` |
| [Lua](https://www.lua.org) | 5.3.0, in `third_party/lua` | MIT | table and autorun scripts | yes, built in |
| [TinyXML-2](https://github.com/leethomason/tinyxml2) | 11.0.0, in `third_party/tinyxml2` | zlib | reading and writing `.CT` tables | yes, built in |
| [Qt](https://www.qt.io) 6 (Base: Widgets, Network, D-Bus) | your system's, or the build's in the AppImage and the portable folder | LGPL 3 | the windows | AppImage and portable folder only, as separate shared libraries you can replace |
| [elfutils](https://sourceware.org/elfutils/) `libdw`, `libelf` | your system's | LGPL 3 or later, or GPL 2 or later (used here under the LGPL) | debug information (DWARF) | AppImage and portable folder only |
| [OpenSSL](https://www.openssl.org) `libcrypto` | your system's, 3.x | Apache 2.0 | protected trainers, signatures, checksums | AppImage and portable folder only |
| [zlib](https://zlib.net) | your system's | zlib | files embedded in tables | AppImage and portable folder only |
| X11 client libraries, the Vulkan loader | your system's | MIT and similar | cheat keys on X11, the in-game overlay | no |

## Keystone

Keystone is licensed under the GPL, version 2. Its authors add a FOSS
License Exception (`EXCEPTIONS-CLIENT` in Keystone's source) that lets a
free and open source program under one of the licences it lists, the MIT
licence among them, be distributed together with the Keystone libraries
while keeping its own licence. Wolf CE is distributed under that exception:

- Keystone itself stays under the GPL 2: its licence and the exception are
  in the packages (`share/licenses/wolfce/keystone`), and its source is the
  upstream commit named above with the changes that
  `cmake/patch_keystone.cmake` makes to it at build time.
- Wolf CE's own source, under the MIT licence, is in this repository, and
  the packages are built from it.
- Wolf CE includes no other software that is under the GPL alone.

A build can use your system's Keystone instead of a bundled copy (the
default when one is installed).

## Names and numbers taken from interfaces

Wolf CE opens Cheat Engine's table files and runs their Lua and Auto
Assembler scripts, so it uses the same file formats, function names,
class and member names, and named numbers (`clRed`, `bsNone`, `vtDword`
and the like, with the values those names have in Cheat Engine's Lua and
in the Lazarus and Windows interfaces behind it). No source code,
artwork or documentation of Cheat Engine is part of Wolf CE. Wolf CE is
not affiliated with Cheat Engine.

Wolf CE started from cheat-engine-linux 1.1.0 by Taceddin Sancak and its
contributors, under the MIT licence; their copyright line is in `LICENSE`.

## Test programs

The console programs the emulator checks run (`test/emulator_roms.py`,
`test/bios_emulator_programs.py`) are a few dozen bytes each, written for
those checks. They contain no game data and no console maker's code.
