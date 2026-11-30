#pragma once
/// Windows Unity (Mono) patterns rewritten for the same game under Proton.
///
/// Wine places Mono's static data below 4 GiB, so the JIT compiler emits the
/// 32-bit forms of a few instructions where Windows gets 64-bit ones. A table
/// pattern copied from Windows code then never matches under Proton. These
/// rules rewrite such a pattern (see docs/UNITY.md):
///
///   48 B8 imm64            mov rax, imm64          ->  B8 imm32
///   48 B8 imm64 0F B6 ..   + movzx eax, byte [rax] ->  B8 imm32 48 0F B6 ..
///   48 B8 imm64 48 8B 00   mov rax, imm64; mov rax,[rax]  ->  48 8B 04 25 disp32
///   48 BA imm64            mov rdx, imm64          ->  BA imm32
///   49 B8 imm64            mov r8, imm64           ->  41 B8 imm32
///   48 B9 imm64            mov rcx, imm64          ->  B9 imm32
///
/// "imm64" is eight wildcards in the pattern. The result also drops alignment
/// padding the Windows code had before a jump target (66 66 90 and similar),
/// which the shorter code no longer needs; jump distances inside the code
/// change too, so a script's fixed offsets (INJECT+183) still need checking.

#include <functional>
#include <string>
#include <utility>
#include <vector>

namespace ce {

struct ProtonPatternRewrite {
    std::string pattern;               // the rewritten pattern ("" when unchanged)
    std::vector<std::string> changes;  // what was rewritten, for the user
};

/// Rewrites a CE AOB pattern ("55 48 8B EC 48 B8 ?? ?? ...") for Proton.
ProtonPatternRewrite protonPattern(const std::string& windowsPattern);

class ProcessHandle;
struct CheatTable;

/// One aobscan of a table checked against the running game.
struct TablePatternCheck {
    std::string description;   // the table entry
    std::string symbol;        // the aobscan's symbol (INJECT)
    std::string pattern;       // as written in the table
    long matches = 0;          // -1: not a valid pattern
    ProtonPatternRewrite proton;   // for a pattern that found nothing
    long protonMatches = -1;   // matches of proton.pattern (-1: none tried)
};

/// Every aobscan, aobscanmodule and aobscanregion pattern of the table's
/// scripts, counted in the game; a pattern that finds nothing also gets its
/// Proton form counted. `progress(done, total)` returning false stops early.
/// (cescan aobcheck and Table > Make a Proton Copy...)
std::vector<TablePatternCheck> checkTablePatterns(ProcessHandle& proc, const CheatTable& table,
                                                  const std::function<bool(size_t, size_t)>& progress = {});

/// The table file's text with each `from` pattern replaced by its `to` on the
/// lines that hold an aobscan; `replaced` counts them. Everything else in the
/// file stays byte for byte.
std::string rewriteTablePatterns(const std::string& tableText,
                                 const std::vector<std::pair<std::string, std::string>>& replacements,
                                 size_t* replaced = nullptr);

/// Where the Proton copy of `tablePath` goes: "<dir>/<Name> (Proton).CT", or
/// the file itself when it already is one.
std::string protonCopyPath(const std::string& tablePath);

} // namespace ce
