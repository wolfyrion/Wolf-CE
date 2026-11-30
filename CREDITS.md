# Credits

Wolf CE stands on other people's work. Thank you to all of them.

## Where it came from

- **cheat-engine-linux** by Taceddin Sancak and its contributors, an
  MIT-licensed memory scanner for Linux, written from scratch in C++ and
  Qt. It is a separate project and not Cheat Engine itself. Wolf CE began
  as that project and has been rewritten and extended since; its copyright
  line is in [LICENSE](LICENSE).
- **Cheat Engine** by Eric "Dark Byte" Heijnen, the program that defined
  this kind of tool. Wolf CE reads its table files (`.CT`, `.CETRAINER`)
  and offers the Lua functions and Auto Assembler syntax its tables use, so
  that tables written for it work here. Wolf CE is not affiliated with
  Cheat Engine and contains none of its code, its name or its artwork.
  On Windows and macOS, use Cheat Engine.

## What it is built with

Qt, Capstone, Keystone, Lua, TinyXML-2, elfutils, OpenSSL and zlib. Their
versions and licences are in [THIRD_PARTY.md](THIRD_PARTY.md).

## What it is tested on

Wine and Proton, QEMU, the RetroArch cores (among them Snes9x, mGBA,
melonDS, PPSSPP, Flycast, Genesis Plus GX and Mupen64Plus-Next), Dolphin,
DuckStation and PCSX2, and the sanitizers and libFuzzer of GCC and LLVM.
None of these projects is affiliated with Wolf CE.

## How it is made

Wolf CE is written by Wolfyrion with heavy use of an AI coding assistant
(Claude, by Anthropic). The tests, the fuzzers and the checks on real games
listed in the [README](README.md) are what stand behind the code.
