#include "core/console_cheats.hpp"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <map>

namespace ce {

namespace {

constexpr size_t kMaxCodeLength = 4096, kMaxWrites = 256, kMaxCheats = 4096, kMaxChtText = 1 << 20;

std::string trim(std::string_view text) {
    size_t a = 0, b = text.size();
    while (a < b && std::isspace(static_cast<unsigned char>(text[a]))) ++a;
    while (b > a && std::isspace(static_cast<unsigned char>(text[b - 1]))) --b;
    return std::string(text.substr(a, b - a));
}

bool allHex(std::string_view text) {
    return !text.empty() && std::all_of(text.begin(), text.end(), [](char c) { return std::isxdigit(static_cast<unsigned char>(c)); });
}

uint64_t hexValue(std::string_view text) {
    uint64_t v = 0;
    for (char c : text) v = (v << 4) | static_cast<uint64_t>(std::isdigit(static_cast<unsigned char>(c)) ? c - '0' : (std::tolower(c) - 'a' + 10));
    return v;
}

// Only hex digits, separators dropped; "-" kept so a Game Genie code shows.
std::string compact(std::string_view code, bool keepColon) {
    std::string out;
    for (char c : code) {
        if (std::isxdigit(static_cast<unsigned char>(c)) || c == '-' || (keepColon && c == ':')) out += c;
    }
    return out;
}

std::string lower(std::string text) {
    for (auto& c : text) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return text;
}

using Result = std::expected<std::vector<ConsoleCheatWrite>, std::string>;

Result one(uint64_t address, unsigned size, uint64_t value) { return std::vector<ConsoleCheatWrite>{{address, size, value, {}}}; }

// In a carrier's `value`: the first line of a CodeBreaker slide code (its
// start value in the low 16 bits); a repeat code's value stays below it.
constexpr uint64_t kSlideTag = 1ull << 60;

std::expected<ConsoleCheatWrite, std::string> plain(std::string_view code);
Result gameGenie();
Result condition(uint64_t address, unsigned size, uint64_t value, ConsoleCheatCondition::Compare compare);

// A condition that covers every code after it until an end code (Action
// Replay DS, Gecko) or for a number of codes (PlayStation 2 E codes): a
// carrier like condition()'s, tagged, with the number of codes in its
// address (0: until the end code).
constexpr uint64_t kBlockTag = 1ull << 61, kEndTag = 1ull << 62, kNextLineTag = 1ull << 59;

Result blockCondition(uint64_t address, unsigned size, uint64_t value, ConsoleCheatCondition::Compare compare, uint64_t codes = 0) {
    ConsoleCheatWrite carrier;
    carrier.size = 0;
    carrier.address = codes;
    carrier.value = kBlockTag;
    const uint64_t mask = size == 1 ? 0xFF : size == 2 ? 0xFFFF : 0xFFFFFFFFull;
    carrier.when = ConsoleCheatCondition{address, size, value & mask, compare};
    return std::vector<ConsoleCheatWrite>{carrier};
}

Result blockEnd() {
    ConsoleCheatWrite carrier;
    carrier.size = 0;
    carrier.value = kEndTag;
    return std::vector<ConsoleCheatWrite>{carrier};
}

// The first line of a code whose second line is data (CWCheat's multi
// writes): kept until that line comes. `address` and `value` are the
// first line's two words.
Result needsNextLine(uint64_t first, uint64_t second) {
    ConsoleCheatWrite carrier;
    carrier.size = 0;
    carrier.address = first;
    carrier.value = kNextLineTag | (second & 0xFFFFFFFFull);
    return std::vector<ConsoleCheatWrite>{carrier};
}

// The same value `count` times, each `step` bytes further and `increment` higher.
Result series(uint64_t address, unsigned size, uint64_t value, uint64_t count, uint64_t step, uint64_t increment) {
    if (count == 0) return std::unexpected("a multi-write code with a count of 0");
    if (count > kMaxWrites) return std::unexpected("a multi-write code of more than 256 writes");
    const uint64_t mask = size == 1 ? 0xFF : size == 2 ? 0xFFFF : 0xFFFFFFFFull;
    std::vector<ConsoleCheatWrite> out;
    for (uint64_t i = 0; i < count; ++i) out.push_back({address + i * step, size, (value + i * increment) & mask, {}});
    return out;
}

// Two 8-digit hex words ("0XXXXXXX YYYYYYYY", with or without 0x and a
// "_L" in front): the form of the codes for the newer consoles.
bool twoWords(std::string_view code, uint64_t& first, uint64_t& second) {
    std::string text = trim(code);
    if (text.rfind("_L", 0) == 0 || text.rfind("_l", 0) == 0) text = trim(std::string_view(text).substr(2));
    std::string digits;
    for (size_t i = 0; i < text.size(); ++i) {
        if (text[i] == '0' && i + 1 < text.size() && (text[i + 1] == 'x' || text[i + 1] == 'X') &&
            (i == 0 || std::isspace(static_cast<unsigned char>(text[i - 1])))) { ++i; continue; }
        if (std::isspace(static_cast<unsigned char>(text[i]))) continue;
        if (!std::isxdigit(static_cast<unsigned char>(text[i]))) return false;
        digits += text[i];
    }
    if (digits.size() != 16) return false;
    first = hexValue(std::string_view(digits).substr(0, 8));
    second = hexValue(std::string_view(digits).substr(8));
    return true;
}

constexpr ConsoleCheatCondition::Compare kEqual = ConsoleCheatCondition::Compare::Equal, kNotEqual = ConsoleCheatCondition::Compare::NotEqual,
                                         kLess = ConsoleCheatCondition::Compare::Less, kGreater = ConsoleCheatCondition::Compare::Greater;

// Nintendo DS, Action Replay: 0/1/2 write 32, 16 and 8 bits; 3-6 and 7-A
// are conditions on 32 and 16 bits that hold until D0 or D2. The offset
// register: D3 sets it, DC adds to it, D2 clears it; writes add it to
// their address, and a condition at address 0 reads at the offset.
Result nintendoDs(std::string_view code, uint64_t& offset) {
    uint64_t a = 0, b = 0;
    if (!twoWords(code, a, b)) {
        auto p = plain(code);
        if (!p) return std::unexpected("expected an Action Replay code, XXXXXXXX YYYYYYYY");
        return std::vector<ConsoleCheatWrite>{*p};
    }
    const unsigned type = static_cast<unsigned>(a >> 28);
    const uint64_t address = a & 0x0FFFFFFF;
    if (type == 0) return one((address + offset) & 0xFFFFFFFFull, 4, b);
    if (type == 1) return one((address + offset) & 0xFFFFFFFFull, 2, b & 0xFFFF);
    if (type == 2) return one((address + offset) & 0xFFFFFFFFull, 1, b & 0xFF);
    if (type >= 3 && type <= 0xA) {
        const uint64_t at = address ? address : offset;
        if (at == 0) return std::unexpected("an Action Replay condition on the offset register (address 0) with no offset set");
        // "If the code's value is greater than the memory's" is the memory's being less, and so on.
        static const ConsoleCheatCondition::Compare kinds[4] = {kLess, kGreater, kEqual, kNotEqual};
        if (type <= 6) return blockCondition(at, 4, b, kinds[type - 3]);
        if ((b >> 16) != 0) return std::unexpected("an Action Replay condition with a bit mask (only whole 16-bit values are compared)");
        return blockCondition(at, 2, b & 0xFFFF, kinds[type - 7]);
    }
    if (a == 0xD0000000) return blockEnd();
    if (a == 0xD2000000) { offset = 0; return blockEnd(); }   // the end of the codes, and the offset back to 0
    if (a == 0xD3000000) { offset = b; return std::vector<ConsoleCheatWrite>{}; }
    if (a == 0xDC000000) { offset = (offset + b) & 0xFFFFFFFFull; return std::vector<ConsoleCheatWrite>{}; }
    if (type == 0xB) return std::unexpected("an Action Replay pointer code (B: the address is read from the game while it runs); use a pointer record instead");
    if (type == 0xC) return std::unexpected("an Action Replay loop code (C)");
    if (type == 0xD) return std::unexpected("an Action Replay code that works on its data register (D1, D4 to DB)");
    if (type == 0xE) return std::unexpected("an Action Replay patch code (E: it writes a block of bytes from the lines after it)");
    return std::unexpected("an Action Replay memory copy code (F)");
}

// PSP, CWCheat: "_L 0xTAAAAAAA 0xVVVVVVVV" with the address counted from
// 0x08800000. 0/1/2 write 8, 16 and 32 bits; 4 and 8 write a series (their
// second line gives the value and its increment); D is a condition for the
// next code.
Result psp(std::string_view code) {
    uint64_t a = 0, b = 0;
    if (!twoWords(code, a, b)) {
        auto p = plain(code);
        if (!p) return std::unexpected("expected a CWCheat code, _L 0xTAAAAAAA 0xVVVVVVVV");
        return std::vector<ConsoleCheatWrite>{*p};
    }
    const unsigned type = static_cast<unsigned>(a >> 28);
    const uint64_t address = 0x08800000 + (a & 0x0FFFFFFF);
    if (type == 0) return one(address, 1, b & 0xFF);
    if (type == 1) return one(address, 2, b & 0xFFFF);
    if (type == 2) return one(address, 4, b);
    if (type == 4 || type == 8) return needsNextLine(a, b);
    if (type == 0xD) {
        const unsigned kind = static_cast<unsigned>(b >> 28), test = static_cast<unsigned>((b >> 20) & 0xF);
        if (kind == 1 || kind == 3) return std::unexpected("a CWCheat joker code (it waits for buttons)");
        if (test > 3 || (kind != 0 && kind != 2)) return std::unexpected("a CWCheat condition this build does not read");
        static const ConsoleCheatCondition::Compare kinds[4] = {kEqual, kNotEqual, kLess, kGreater};
        return kind == 0 ? condition(address, 2, b & 0xFFFF, kinds[test]) : condition(address, 1, b & 0xFF, kinds[test]);
    }
    if (type == 0xE) return std::unexpected("a CWCheat condition over several lines (E)");
    if (type == 6) return std::unexpected("a CWCheat pointer code (6: the address is read from the game while it runs); use a pointer record instead");
    if (type == 3 || type == 7) return std::unexpected("a CWCheat code that adds to or changes bits of a value (3 or 7), which a record cannot do");
    return std::unexpected("a CWCheat code type this build does not read");
}

// The second line of a CWCheat multi write: 4 writes 32 bits (value,
// increment); 8 writes 16 bits when its first word starts with 1, else 8.
// The first line gave the address, the count and the step in units.
Result pspSecondLine(const ConsoleCheatWrite& first, std::string_view code) {
    uint64_t c = 0, d = 0;
    if (!twoWords(code, c, d)) return std::unexpected("the second line of a multi-write code is two 8-digit words");
    const unsigned type = static_cast<unsigned>(first.address >> 28);
    const uint64_t address = 0x08800000 + (first.address & 0x0FFFFFFF), second = first.value & 0xFFFFFFFFull;
    const uint64_t count = second >> 16, step = second & 0xFFFF;
    if (type == 4) return series(address, 4, c, count, step * 4, d);
    if ((c >> 28) == 1) return series(address, 2, c & 0xFFFF, count, step * 2, d & 0xFFFF);
    return series(address, 1, c & 0xFF, count, step, d & 0xFF);
}

// PlayStation 2, raw codes as PCSX2 reads them (also as a .pnach line,
// "patch=1,EE,2AAAAAAA,extended,VVVVVVVV"): 0/1/2 write 8, 16 and 32 bits;
// D is a condition for the next code, E for a number of codes.
Result playStation2(std::string_view code) {
    std::string text = trim(code);
    if (lower(text).rfind("patch=", 0) == 0) {
        // patch=<when>,<cpu>,<address>,<type>,<value>
        std::vector<std::string> fields;
        size_t start = 6;
        while (start <= text.size()) {
            size_t end = text.find(',', start);
            if (end == std::string::npos) end = text.size();
            fields.push_back(trim(std::string_view(text).substr(start, end - start)));
            start = end + 1;
        }
        if (fields.size() != 5 || !allHex(fields[2]) || !allHex(fields[4]) || fields[2].size() > 8 || fields[4].size() > 16)
            return std::unexpected("expected patch=1,EE,ADDRESS,TYPE,VALUE");
        if (lower(fields[1]) != "ee") return std::unexpected("a patch for the PlayStation 2's second processor (IOP), not the game's memory");
        const std::string kind = lower(fields[3]);
        const uint64_t address = hexValue(fields[2]), value = hexValue(fields[4]);
        if (kind == "extended") { text = fields[2] + " " + fields[4]; }
        else if (kind == "byte") return one(address & 0x01FFFFFF, 1, value & 0xFF);
        else if (kind == "short") return one(address & 0x01FFFFFF, 2, value & 0xFFFF);
        else if (kind == "word") return one(address & 0x01FFFFFF, 4, value & 0xFFFFFFFFull);
        else return std::unexpected("a patch of a type this build does not read (" + kind.substr(0, 16) + ")");
    }
    uint64_t a = 0, b = 0;
    if (!twoWords(text, a, b)) {
        auto p = plain(text);
        if (!p) return std::unexpected("expected a raw code, TAAAAAAA VVVVVVVV");
        return std::vector<ConsoleCheatWrite>{*p};
    }
    const unsigned type = static_cast<unsigned>(a >> 28);
    const uint64_t address = a & 0x01FFFFFF;
    static const ConsoleCheatCondition::Compare kinds[4] = {kEqual, kNotEqual, kLess, kGreater};
    if (type == 0) return one(address, 1, b & 0xFF);
    if (type == 1) return one(address, 2, b & 0xFFFF);
    if (type == 2) return one(address, 4, b);
    if (type == 0xD) {
        // Daaaaaaa nnt0dddd (16 bits) or nnt100dd (8 bits): the next nn codes (0: one) only while it holds.
        const uint64_t codes = (b >> 24) & 0xFF;
        const unsigned test = static_cast<unsigned>((b >> 20) & 0xF), narrow = static_cast<unsigned>((b >> 16) & 0xF);
        if (test > 3 || narrow > 1) return std::unexpected("a condition this build does not read");
        return blockCondition(address, narrow ? 1 : 2, narrow ? b & 0xFF : b & 0xFFFF, kinds[test], codes ? codes : 1);
    }
    if (type == 0xE) {
        // Ezyyvvvv taaaaaaa: z 0 is 16 bits, 1 is 8; the next yy codes only while it holds.
        const unsigned narrow = static_cast<unsigned>((a >> 24) & 0xF), test = static_cast<unsigned>(b >> 28);
        const uint64_t codes = (a >> 16) & 0xFF;
        if (test > 3 || narrow > 1 || codes == 0) return std::unexpected("a condition this build does not read");
        return blockCondition(b & 0x01FFFFFF, narrow ? 1 : 2, narrow ? a & 0xFF : a & 0xFFFF, kinds[test], codes);
    }
    if (type == 6) return std::unexpected("a pointer code (6: the address is read from the game while it runs); use a pointer record instead");
    if (type == 3 || type == 7) return std::unexpected("a code that adds to or changes bits of a value (3 or 7), which a record cannot do");
    if (type == 9 || type == 0xF) return std::unexpected("a master or enable code, which acts before the game starts");
    return std::unexpected("a raw code type this build does not read");
}

// GameCube and Wii, Gecko codes: 00/02/04 write 8, 16 and 32 bits at
// 0x80000000 plus the address (01/03/05: 0x01000000 further); 20-2E are
// conditions that hold until an E0 or E2 line.
Result gecko(std::string_view code) {
    uint64_t a = 0, b = 0;
    if (!twoWords(code, a, b)) {
        auto p = plain(code);
        if (!p) return std::unexpected("expected a Gecko code, TTAAAAAA VVVVVVVV");
        return std::vector<ConsoleCheatWrite>{*p};
    }
    const unsigned type = static_cast<unsigned>(a >> 24);
    if ((type & 0xF0) == 0xE0) return blockEnd();   // E0 full terminator, E2 end if
    if (type & 0x10) return std::unexpected("a Gecko code relative to its pointer (the address is read from the game while it runs); use a pointer record instead");
    const uint64_t address = 0x80000000ull + (a & 0x00FFFFFF) + ((type & 1) ? 0x01000000 : 0);
    switch (type & 0xFE) {
        case 0x00: return series(address, 1, b & 0xFF, (b >> 16) + 1, 1, 0);        // the byte, YYYY+1 times
        case 0x02: return series(address, 2, b & 0xFFFF, (b >> 16) + 1, 2, 0);
        case 0x04: return one(address, 4, b);
        case 0x20: return blockCondition(address, 4, b, kEqual);
        case 0x22: return blockCondition(address, 4, b, kNotEqual);
        case 0x24: return blockCondition(address, 4, b, kGreater);
        case 0x26: return blockCondition(address, 4, b, kLess);
        case 0x28: case 0x2A: case 0x2C: case 0x2E: {
            if ((b >> 16) != 0) return std::unexpected("a Gecko condition with a bit mask (only whole 16-bit values are compared)");
            static const ConsoleCheatCondition::Compare kinds[4] = {kEqual, kNotEqual, kGreater, kLess};
            return blockCondition(address, 2, b & 0xFFFF, kinds[((type & 0xFE) - 0x28) / 2]);
        }
        case 0xC0: case 0xC2: case 0xC6: return std::unexpected("a Gecko code that inserts program code (C0, C2, C6); assemble it with Auto Assembler instead");
        case 0x06: return std::unexpected("a Gecko string write (06: it writes a block of bytes from the lines after it)");
        default: return std::unexpected("a Gecko code type this build does not read");
    }
}

// GameCube and Wii, Action Replay (decrypted, as Dolphin's [ActionReplay]
// holds them): the first word is the kind (bits 30-31), the type (27-29),
// the size (25-26) and the address from 0x80000000 (0-24). Type 0 writes
// (8 and 16 bits as a fill, NN+1 values in a row); types 1, 2, 5 and 6
// compare (equal, not equal, below, above) and skip one line, two lines
// or every line until "00000000 40000000".
Result gameCubeActionReplay(std::string_view code) {
    uint64_t a = 0, b = 0;
    if (!twoWords(code, a, b)) {
        auto p = plain(code);
        if (!p) return std::unexpected("expected an Action Replay code, AAAAAAAA VVVVVVVV");
        return std::vector<ConsoleCheatWrite>{*p};
    }
    if (a == 0) {
        const unsigned zero = static_cast<unsigned>(b >> 29);
        if (zero == 0 || zero == 2) return blockEnd();   // the end of the codes, or of a condition's lines
        if (zero == 3) return std::unexpected("an Action Replay code that runs the next code once only (00000000 60000000)");
        return std::unexpected("an Action Replay fill and slide or memory copy code (it takes data from the line after it)");
    }
    const unsigned kind = static_cast<unsigned>((a >> 30) & 3), type = static_cast<unsigned>((a >> 27) & 7), size = static_cast<unsigned>((a >> 25) & 3);
    const uint64_t address = 0x80000000ull | (a & 0x01FFFFFF);
    if (type == 0) {
        if (kind == 1) return std::unexpected("an Action Replay pointer code (the address is read from the game while it runs); use a pointer record instead");
        if (kind == 2) return std::unexpected("an Action Replay code that adds to a value, which a record cannot do");
        if (kind == 3) return std::unexpected("an Action Replay master code, which acts before the game starts");
        if (size == 0) return series(address, 1, b & 0xFF, (b >> 8) + 1, 1, 0);
        if (size == 1) return series(address, 2, b & 0xFFFF, (b >> 16) + 1, 2, 0);
        return one(address, 4, b);   // 32 bits, or a float written as its 32 bits
    }
    if (type == 3 || type == 4) return std::unexpected("an Action Replay condition on a signed value (3, 4); only unsigned ones (5, 6) are read");
    if (type == 7) return std::unexpected("an Action Replay condition on some bits of a value (7)");
    if (size == 3) return std::unexpected("an Action Replay condition on a float");
    if (kind == 3) return std::unexpected("an Action Replay condition that stops every code while it does not hold");
    static const ConsoleCheatCondition::Compare kinds[7] = {kEqual, kEqual, kNotEqual, kLess, kGreater, kLess, kGreater};
    const unsigned bytes = size == 0 ? 1 : size == 1 ? 2 : 4;
    return blockCondition(address, bytes, b, kinds[type], kind == 0 ? 1 : kind == 1 ? 2 : 0);
}

// Master System and Game Gear, Pro Action Replay: 00AAAA:VV (often written
// 00AA-AAVV), RAM from 0xC000 (0xE000-0xFFFF mirrors it). Game Genie codes
// (XXX-XXX, XXX-XXX-XXX) patch the cartridge.
Result masterSystem(std::string_view code) {
    std::string c = compact(code, true);
    std::string digits = c;
    std::erase(digits, '-');
    std::erase(digits, ':');
    if (c.find('-') != std::string::npos && (digits.size() == 6 || digits.size() == 9)) return gameGenie();
    uint64_t address = 0, value = 0;
    unsigned size = 1;
    const size_t colon = c.find(':');
    if (digits.size() == 8 && allHex(digits) && (colon == std::string::npos || colon == 6)) {
        if (digits.substr(0, 2) != "00") return std::unexpected("a Pro Action Replay code starts with 00");
        address = hexValue(std::string_view(digits).substr(2, 4));
        value = hexValue(std::string_view(digits).substr(6));
    } else {
        auto p = plain(code);
        if (!p) return std::unexpected("expected a Pro Action Replay code, 00AAAA:VV");
        address = p->address;
        value = p->value;
        size = p->size;
    }
    if (address >= 0xE000 && address <= 0xFFFF) address -= 0x2000;
    if (address < 0xC000 || address > 0xDFFF) return std::unexpected("not a Master System RAM address ($C000-$DFFF): a cartridge ROM patch");
    return one(address, size, value);
}

// Dreamcast, CodeBreaker: 00/01/02 write 8, 16 and 32 bits at 0x8C000000
// plus the address (console RAM is listed from 0x0C000000); 0D is a
// 16-bit condition for the next code.
Result dreamcast(std::string_view code) {
    uint64_t a = 0, b = 0;
    if (!twoWords(code, a, b)) {
        auto p = plain(code);
        if (!p) return std::unexpected("expected a CodeBreaker code, TTAAAAAA VVVVVVVV");
        return std::vector<ConsoleCheatWrite>{*p};
    }
    const unsigned type = static_cast<unsigned>(a >> 24);
    const uint64_t address = 0x0C000000 + (a & 0x00FFFFFF);
    if (type == 0x00) return one(address, 1, b & 0xFF);
    if (type == 0x01) return one(address, 2, b & 0xFFFF);
    if (type == 0x02) return one(address, 4, b);
    if (type == 0x0D) return condition(address, 2, b & 0xFFFF, kEqual);
    return std::unexpected("a CodeBreaker code type other than 00, 01, 02 (writes) and 0D (condition)");
}

// Sega Saturn, Pro Action Replay: 1AAAAAAA VVVV writes 16 bits, 3AAAAAAA
// 00VV 8 bits, DAAAAAAA VVVV holds the next code until 16 bits there equal
// VVVV. The address is the console's (high work RAM from 0x06000000).
Result saturn(std::string_view code) {
    std::string digits;
    bool hex = true;
    for (char c : code) {
        if (std::isspace(static_cast<unsigned char>(c))) continue;
        if (!std::isxdigit(static_cast<unsigned char>(c))) hex = false;
        digits += c;
    }
    const uint64_t a = hex && digits.size() == 12 ? hexValue(std::string_view(digits).substr(0, 8)) : 0;
    const uint64_t b = hex && digits.size() == 12 ? hexValue(std::string_view(digits).substr(8, 4)) : 0;
    if (!hex || digits.size() != 12) {
        auto p = plain(code);
        if (!p) return std::unexpected("expected a Pro Action Replay code, TAAAAAAA VVVV");
        return std::vector<ConsoleCheatWrite>{*p};
    }
    const unsigned type = static_cast<unsigned>(a >> 28);
    const uint64_t address = a & 0x0FFFFFFF;
    if (type == 0x1) return one(address, 2, b);
    if (type == 0x3) return one(address, 1, b & 0xFF);
    if (type == 0xD) return condition(address, 2, b, kEqual);
    if (type == 0xF) return std::unexpected("a master code (F): it starts the cartridge's handler, nothing to write");
    return std::unexpected("a Pro Action Replay code type other than 1, 3 (writes) and D (condition)");
}

// A repeat code by itself (GameShark 50): a write of size 0 without a
// condition that carries the count in `address` and the two steps in `value`
// (address step << 32 | value step) for the code after it.
Result repeat(unsigned count, unsigned addressStep, uint64_t valueStep) {
    if (count == 0) return std::unexpected("a GameShark repeat code (50) with a count of 0");
    ConsoleCheatWrite carrier;
    carrier.size = 0;
    carrier.address = count;
    carrier.value = (static_cast<uint64_t>(addressStep) << 32) | (valueStep & 0xFFFF);
    return std::vector<ConsoleCheatWrite>{carrier};
}

// A conditional code by itself: a write of size 0 that only carries the
// condition for the code after it (parseConsoleCheat joins them).
Result condition(uint64_t address, unsigned size, uint64_t value, ConsoleCheatCondition::Compare compare) {
    ConsoleCheatWrite carrier;
    carrier.size = 0;
    carrier.when = ConsoleCheatCondition{address, size, size == 1 ? value & 0xFF : value & 0xFFFF, compare};
    return std::vector<ConsoleCheatWrite>{carrier};
}

// "ADDRESS:VALUE" or "ADDRESS VALUE" (hex): the value's width from its digits.
std::expected<ConsoleCheatWrite, std::string> plain(std::string_view code) {
    std::string text = trim(code);
    const size_t split = text.find_first_of(": ");
    if (split == std::string::npos) return std::unexpected("expected ADDRESS:VALUE");
    std::string address = trim(text.substr(0, split)), value = trim(text.substr(split + 1));
    if (address.rfind("0x", 0) == 0 || address.rfind("0X", 0) == 0) address = address.substr(2);
    if (value.rfind("0x", 0) == 0 || value.rfind("0X", 0) == 0) value = value.substr(2);
    if (!allHex(address) || !allHex(value) || address.size() > 16 || value.size() > 8) return std::unexpected("expected hex ADDRESS:VALUE");
    const unsigned size = value.size() <= 2 ? 1 : value.size() <= 4 ? 2 : 4;
    return ConsoleCheatWrite{hexValue(address), size, hexValue(value), {}};
}

// Commodore 64: POKE address,value as in BASIC (decimal, or hex after $),
// several joined with ':' ("POKE 53280,0:POKE 53281,0"). Values are bytes.
Result commodore64(std::string_view code) {
    std::vector<ConsoleCheatWrite> writes;
    const std::string all = trim(code);
    if (lower(all).rfind("poke", 0) != 0) {
        auto p = plain(all);   // ADDRESS:VALUE in hex, as RetroArch's .cht writes it
        if (!p) return std::unexpected("expected POKE address,value");
        if (p->address > 0xFFFF || p->value > 0xFF) return std::unexpected("not a Commodore 64 RAM byte");
        return one(p->address, 1, p->value);
    }
    size_t start = 0;
    while (start <= all.size()) {
        size_t end = all.find(':', start);
        if (end == std::string::npos) end = all.size();
        std::string part = trim(std::string_view(all).substr(start, end - start));
        start = end + 1;
        if (part.empty()) continue;
        if (lower(part).rfind("poke", 0) != 0) return std::unexpected("expected POKE address,value after ':'");
        part = trim(std::string_view(part).substr(4));
        const size_t comma = part.find(',');
        if (comma == std::string::npos) return std::unexpected("expected POKE address,value");
        auto number = [](std::string text, uint64_t& out) {
            text = trim(text);
            if (text.empty() || text.size() > 6) return false;
            if (text[0] == '$') return text.size() > 1 && allHex(text.substr(1)) && (out = hexValue(text.substr(1)), true);
            if (!std::all_of(text.begin(), text.end(), [](char ch) { return ch >= '0' && ch <= '9'; })) return false;
            out = std::stoull(text);
            return true;
        };
        uint64_t address = 0, value = 0;
        if (!number(part.substr(0, comma), address) || !number(part.substr(comma + 1), value))
            return std::unexpected("expected POKE address,value (decimal, or hex after $)");
        if (address > 0xFFFF) return std::unexpected("a POKE address is 0 to 65535");
        if (value > 0xFF) return std::unexpected("a POKE value is 0 to 255");
        writes.push_back({address, 1, value, {}});
        if (writes.size() > 256) return std::unexpected("too many POKEs in one code");
    }
    if (writes.empty()) return std::unexpected("expected POKE address,value");
    return writes;
}

Result gameGenie() {
    return std::unexpected("a Game Genie code patches the cartridge ROM, not RAM; this build applies RAM codes only");
}

Result snes(std::string_view code) {
    const std::string c = compact(code, true);
    if (c.find('-') != std::string::npos) return gameGenie();
    uint64_t address = 0, value = 0;
    if (c.size() == 8 && allHex(c)) {   // Pro Action Replay: AAAAAAVV
        address = hexValue(std::string_view(c).substr(0, 6));
        value = hexValue(std::string_view(c).substr(6));
    } else {
        auto p = plain(code);
        if (!p) return std::unexpected(p.error());
        address = p->address;
        value = p->value;
        if (p->size != 1) return one(address, p->size, value);
    }
    // Banks $00-$3F and $80-$BF see the first 8 KiB of WRAM at $0000-$1FFF.
    const uint64_t bank = address >> 16, offset = address & 0xFFFF;
    if (((bank <= 0x3F) || (bank >= 0x80 && bank <= 0xBF)) && offset < 0x2000) address = 0x7E0000 + offset;
    if (address < 0x7E0000 || address > 0x7FFFFF) return std::unexpected("not a SNES work-RAM address (a ROM or register address)");
    return one(address, 1, value);
}

Result n64(std::string_view code) {
    std::string c = compact(code, false);
    if (c.size() != 12 || !allHex(c)) {
        auto p = plain(code);
        if (!p) return std::unexpected("expected a GameShark code, TTAAAAAA VVVV");
        return one(0x80000000 | (p->address & 0xFFFFFF), p->size, p->value);
    }
    const unsigned type = static_cast<unsigned>(hexValue(std::string_view(c).substr(0, 2)));
    const uint64_t address = 0x80000000 | hexValue(std::string_view(c).substr(2, 6));
    const uint64_t value = hexValue(std::string_view(c).substr(8));
    switch (type) {
        case 0x80: case 0xA0: case 0x88: return one(address, 1, value & 0xFF);
        case 0x81: case 0xA1: case 0x89: return one(address, 2, value);
        // The next code only while a value is (D0, D1) or is not (D2, D3) this one: 8-bit, 16-bit.
        case 0xD0: return condition(address, 1, value, ConsoleCheatCondition::Compare::Equal);
        case 0xD1: return condition(address, 2, value, ConsoleCheatCondition::Compare::Equal);
        case 0xD2: return condition(address, 1, value, ConsoleCheatCondition::Compare::NotEqual);
        case 0xD3: return condition(address, 2, value, ConsoleCheatCondition::Compare::NotEqual);
        // 5000NNSS VVVV: the next code NN times, the address SS further and the value VVVV higher each time.
        case 0x50: return repeat(static_cast<unsigned>((address >> 8) & 0xFF), static_cast<unsigned>(address & 0xFF), value);
        case 0xDE: case 0xF0: case 0xF1: case 0xEE: case 0xFF:
            return std::unexpected("a GameShark boot or enabler code, which acts before the game starts");
        default: return std::unexpected("an unknown GameShark code type");
    }
}

Result megaDrive(std::string_view code) {
    std::string c = compact(code, true);
    if (c.find('-') != std::string::npos) return gameGenie();
    std::erase(c, ':');
    if (c.size() == 10 && allHex(c)) {   // Pro Action Replay: AAAAAA:VVVV
        const uint64_t address = hexValue(std::string_view(c).substr(0, 6)), value = hexValue(std::string_view(c).substr(6));
        if (address < 0xFF0000) return std::unexpected("a cartridge ROM address: a Pro Action Replay ROM patch");
        if (address & 1) return std::unexpected("a 16-bit write at an odd address");
        return one(address, 2, value);
    }
    auto p = plain(code);
    if (!p) return std::unexpected(p.error());
    if (p->address < 0xFF0000) p->address |= 0xFF0000;
    return std::vector<ConsoleCheatWrite>{*p};
}

Result nes(std::string_view code) {
    // A Game Genie code: 6 or 8 of its 16 letters (APZLGITYEOXUKSVN).
    const std::string raw = trim(code);
    const bool genie = (raw.size() == 6 || raw.size() == 8) && std::all_of(raw.begin(), raw.end(), [](char ch) {
        return std::string_view("APZLGITYEOXUKSVN").find(static_cast<char>(std::toupper(static_cast<unsigned char>(ch)))) != std::string_view::npos;
    });
    if (genie || raw.find('-') != std::string::npos) return gameGenie();
    auto p = plain(code);
    if (!p) return std::unexpected(p.error());
    if (p->address >= 0x2000) return std::unexpected("not an NES RAM address ($0000-$07FF)");
    return one(p->address & 0x7FF, 1, p->value & 0xFF);
}

Result gameBoy(std::string_view code) {
    const std::string c = compact(code, false);
    if (c.find('-') != std::string::npos) return gameGenie();
    if (c.size() == 8 && allHex(c)) {   // GameShark: TT VV LL HH
        const unsigned type = static_cast<unsigned>(hexValue(std::string_view(c).substr(0, 2)));
        const uint64_t value = hexValue(std::string_view(c).substr(2, 2));
        const uint64_t address = hexValue(std::string_view(c).substr(6, 2)) << 8 | hexValue(std::string_view(c).substr(4, 2));
        if (type != 0x01 && (type & 0xF0) != 0x90 && (type & 0xF0) != 0x80)
            return std::unexpected("an unknown Game Boy GameShark code type");
        return one(address, 1, value);
    }
    auto p = plain(code);
    if (!p) return std::unexpected(p.error());
    return std::vector<ConsoleCheatWrite>{*p};
}

Result gba(std::string_view code) {
    const std::string c = compact(code, false);
    if (c.size() == 12 && allHex(c)) {   // CodeBreaker (decrypted): TAAAAAAA VVVV
        const unsigned type = static_cast<unsigned>(hexValue(std::string_view(c).substr(0, 1)));
        const uint64_t address = hexValue(std::string_view(c).substr(1, 7)), value = hexValue(std::string_view(c).substr(8));
        if (type == 3) return one(address, 1, value & 0xFF);
        if (type == 8) return one(address, 2, value);
        // The next code only while a 16-bit value is (7) or is not (A) this one.
        if (type == 7) return condition(address, 2, value, ConsoleCheatCondition::Compare::Equal);
        if (type == 0xA) return condition(address, 2, value, ConsoleCheatCondition::Compare::NotEqual);
        // A slide code: this line holds the first address and value, the next line the steps and the count.
        if (type == 4) {
            ConsoleCheatWrite carrier;
            carrier.size = 0;
            carrier.address = address;
            carrier.value = kSlideTag | (value & 0xFFFF);
            return std::vector<ConsoleCheatWrite>{carrier};
        }
        if (type == 6) return std::unexpected("a CodeBreaker AND code (6: it changes bits of a value, which a record cannot do)");
        if (type == 0 || type == 1 || type == 9) return std::unexpected("a CodeBreaker master or encryption code, which acts before the game starts");
        return std::unexpected("a CodeBreaker code type this build does not read, or an encrypted code");
    }
    auto p = plain(code);
    if (!p) return std::unexpected(p.error());
    return std::vector<ConsoleCheatWrite>{*p};
}

Result playStation(std::string_view code) {
    const std::string c = compact(code, false);
    if (c.size() == 12 && allHex(c)) {   // GameShark: TTAAAAAA VVVV
        const unsigned type = static_cast<unsigned>(hexValue(std::string_view(c).substr(0, 2)));
        const uint64_t address = 0x80000000 | hexValue(std::string_view(c).substr(2, 6)), value = hexValue(std::string_view(c).substr(8));
        if (type == 0x30) return one(address, 1, value & 0xFF);
        if (type == 0x80) return one(address, 2, value);
        if (type == 0x50) return repeat(static_cast<unsigned>((address >> 8) & 0xFF), static_cast<unsigned>(address & 0xFF), value);
        // The next code only while a value equals, differs from, is below or is above this one:
        // D0-D3 compare 16 bits, E0-E3 8 bits.
        if (type >= 0xD0 && type <= 0xD3)
            return condition(address, 2, value, static_cast<ConsoleCheatCondition::Compare>(type - 0xD0));
        if (type >= 0xE0 && type <= 0xE3)
            return condition(address, 1, value, static_cast<ConsoleCheatCondition::Compare>(type - 0xE0));
        if ((type & 0xF0) == 0xD0 || (type & 0xF0) == 0xE0) return std::unexpected("a GameShark code type D4-DF or E4-EF (a button or joker code this build does not read)");
        return std::unexpected("a GameShark code type other than 30 (8-bit) or 80 (16-bit) write");
    }
    auto p = plain(code);
    if (!p) return std::unexpected(p.error());
    p->address = 0x80000000 | (p->address & 0x1FFFFF);
    return std::vector<ConsoleCheatWrite>{*p};
}

}  // namespace

std::expected<std::vector<ConsoleCheatWrite>, std::string> parseConsoleCheat(std::string_view console, std::string_view code) {
    if (code.size() > kMaxCodeLength) return std::unexpected("the code is too long");
    std::vector<ConsoleCheatWrite> writes;
    std::optional<ConsoleCheatCondition> pending;   // of a conditional code, for the next code
    std::string pendingText;
    std::optional<ConsoleCheatWrite> repeating;      // of a repeat code (50), for the next code
    std::string repeatText;
    std::optional<ConsoleCheatWrite> sliding;        // the first line of a slide code, for its second line
    std::string slideText;
    std::optional<ConsoleCheatCondition> block;      // a condition over the codes after it (Action Replay DS, Gecko, PS2)
    uint64_t blockCodes = 0;                         // how many codes it still covers (0: until an end code)
    bool blockCounted = false;
    std::optional<ConsoleCheatWrite> awaiting;       // the first line of a code whose second line is data (CWCheat)
    std::string awaitingText;
    uint64_t dsOffset = 0;                           // the Action Replay DS offset register (D3, DC, D2)
    // "AR:" in front: GameCube and Wii Action Replay codes, not Gecko codes (both are two 8-digit words).
    const std::string head = lower(trim(code).substr(0, 3));
    const bool actionReplay = head == "ar:";
    // Several codes may come joined with '+' (RetroArch) or on separate lines.
    std::string all = actionReplay ? trim(code).substr(3) : std::string(code);
    std::replace(all.begin(), all.end(), '\n', '+');
    size_t start = 0;
    while (start <= all.size()) {
        size_t end = all.find('+', start);
        if (end == std::string::npos) end = all.size();
        const std::string part = trim(std::string_view(all).substr(start, end - start));
        start = end + 1;
        if (part.empty()) continue;
        if (sliding) {
            // The second line of a slide code is data, not a code: ZZZZXXXX IIII, the value
            // step, the count and the address step.
            const std::string c = compact(part, false);
            if (c.size() != 12 || !allHex(c)) return std::unexpected("'" + part + "': the second line of a slide code is ZZZZXXXX IIII");
            const uint64_t valueStep = hexValue(std::string_view(c).substr(0, 4)), count = hexValue(std::string_view(c).substr(4, 4)),
                           addressStep = hexValue(std::string_view(c).substr(8));
            if (count == 0) return std::unexpected("'" + part + "': a slide code with a count of 0");
            if (count > kMaxWrites || writes.size() + count > kMaxWrites) return std::unexpected("too many codes in one cheat");
            for (uint64_t i = 0; i < count; ++i) {
                ConsoleCheatWrite w;
                w.address = sliding->address + i * addressStep;
                w.size = 2;
                w.value = ((sliding->value & 0xFFFF) + i * valueStep) & 0xFFFF;
                w.when = pending;
                writes.push_back(w);
            }
            sliding.reset();
            pending.reset();
            continue;
        }
        if (awaiting) {
            Result second = pspSecondLine(*awaiting, part);
            if (!second) return std::unexpected("'" + part + "': " + second.error());
            awaiting.reset();
            if (pending) { for (auto& w : *second) w.when = pending; pending.reset(); }
            if (block) for (auto& w : *second) if (!w.when) w.when = block;
            writes.insert(writes.end(), second->begin(), second->end());
            if (writes.size() > kMaxWrites) return std::unexpected("too many codes in one cheat");
            continue;
        }
        Result r = console == "Nintendo DS"      ? nintendoDs(part, dsOffset)
                 : console == "GameCube / Wii" && actionReplay ? gameCubeActionReplay(part)
                 : console == "Master System" || console == "Game Gear" ? masterSystem(part)
                 : console == "SNES"             ? snes(part)
                 : console == "Nintendo 64"      ? n64(part)
                 : console == "Mega Drive" || console == "Sega 32X" ? megaDrive(part)   // a 32X game's codes are the Mega Drive's
                 : console == "NES"              ? nes(part)
                 : console == "Game Boy"         ? gameBoy(part)
                 : console == "Game Boy Advance" ? gba(part)
                 : console == "PlayStation"      ? playStation(part)
                 : console == "PSP"              ? psp(part)
                 : console == "PlayStation 2"    ? playStation2(part)
                 : console == "GameCube / Wii"   ? gecko(part)
                 : console == "Dreamcast"        ? dreamcast(part)
                 : console == "Sega Saturn"      ? saturn(part)
                 : console == "Commodore 64"     ? commodore64(part)
                 : [&]() -> Result {
                       auto p = plain(part);
                       if (!p) return std::unexpected(p.error());
                       return std::vector<ConsoleCheatWrite>{*p};
                   }();
        if (!r) return std::unexpected("'" + part + "': " + r.error());
        if (r->empty()) continue;   // a code that only sets the offset register
        if (r->size() == 1 && r->front().size == 0 && (r->front().value & kEndTag)) {   // the end of a condition's codes
            block.reset();
            continue;
        }
        if (r->size() == 1 && r->front().size == 0 && r->front().when && (r->front().value & kBlockTag)) {
            if (block || pending) return std::unexpected("'" + part + "': a condition inside another (only one condition per code is read)");
            block = r->front().when;
            blockCodes = r->front().address;
            blockCounted = blockCodes != 0;
            continue;
        }
        if (r->size() == 1 && r->front().size == 0 && !r->front().when && (r->front().value & kNextLineTag)) {
            awaiting = r->front();
            awaitingText = part;
            continue;
        }
        if (r->size() == 1 && r->front().size == 0 && !r->front().when && (r->front().value & kSlideTag)) {
            if (repeating) return std::unexpected("'" + part + "': a repeat code before a slide code");
            sliding = r->front();
            slideText = part;
            continue;
        }
        if (r->size() == 1 && r->front().size == 0 && !r->front().when) {   // a repeat code: for the code after it
            if (repeating) return std::unexpected("'" + part + "': two repeat codes in a row");
            repeating = r->front();
            repeatText = part;
            continue;
        }
        if (repeating && !(r->size() == 1 && r->front().size == 0)) {
            // The one code after it, count times: each further by the address step, higher by the value step.
            if (r->size() != 1) return std::unexpected("'" + part + "': a repeat code needs one plain code after it");
            const ConsoleCheatWrite first = r->front();
            const uint64_t count = repeating->address, addressStep = repeating->value >> 32, valueStep = repeating->value & 0xFFFF;
            const uint64_t mask = first.size == 1 ? 0xFF : first.size == 2 ? 0xFFFF : 0xFFFFFFFFull;
            r->clear();
            for (uint64_t i = 0; i < count; ++i) {
                ConsoleCheatWrite w = first;
                w.address = first.address + i * addressStep;
                w.value = (first.value + i * valueStep) & mask;
                r->push_back(w);
            }
            repeating.reset();
        }
        if (r->size() == 1 && r->front().size == 0) {   // a conditional code: for the code after it
            if (pending) return std::unexpected("'" + part + "': two conditional codes in a row (only one condition per code is read)");
            pending = r->front().when;
            pendingText = part;
            continue;
        }
        if (pending) {
            if (block) return std::unexpected("'" + part + "': a condition inside another (only one condition per code is read)");
            for (auto& w : *r) w.when = pending;
            pending.reset();
        }
        if (block) {
            for (auto& w : *r) w.when = block;
            if (blockCounted && --blockCodes == 0) block.reset();
        }
        writes.insert(writes.end(), r->begin(), r->end());
        if (writes.size() > kMaxWrites) return std::unexpected("too many codes in one cheat");
    }
    if (pending) return std::unexpected("'" + pendingText + "': a conditional code with no code after it");
    if (repeating) return std::unexpected("'" + repeatText + "': a repeat code with no code after it");
    if (sliding) return std::unexpected("'" + slideText + "': a slide code without its second line");
    if (awaiting) return std::unexpected("'" + awaitingText + "': a multi-write code without its second line");
    if (writes.empty()) return std::unexpected("no code");
    return writes;
}

bool ConsoleCheatCondition::holds(uint64_t current) const {
    const uint64_t mask = size == 1 ? 0xFF : size == 2 ? 0xFFFF : 0xFFFFFFFFull;
    const uint64_t a = current & mask, b = value & mask;
    switch (compare) {
        case Compare::Equal: return a == b;
        case Compare::NotEqual: return a != b;
        case Compare::Less: return a < b;
        case Compare::Greater: return a > b;
    }
    return false;
}

namespace {
const char* compareText(ConsoleCheatCondition::Compare c, bool lua) {
    switch (c) {
        case ConsoleCheatCondition::Compare::Equal: return "==";
        case ConsoleCheatCondition::Compare::NotEqual: return lua ? "~=" : "!=";
        case ConsoleCheatCondition::Compare::Less: return "<";
        case ConsoleCheatCondition::Compare::Greater: return ">";
    }
    return "==";
}
std::string hexText(uint64_t v) {
    char text[24];
    std::snprintf(text, sizeof text, "0x%llX", static_cast<unsigned long long>(v));
    return text;
}
}  // namespace

std::string ConsoleCheatCondition::text() const {
    return "[" + hexText(address) + "] " + compareText(compare, false) + " " + hexText(value) + " (" + std::to_string(size) +
           (size == 1 ? " byte)" : " bytes)");
}

std::string consoleCheatScript(const std::vector<ConsoleCheatWrite>& writes, const std::string& key) {
    std::string name = "wolfCode_";
    for (const unsigned char c : key)   // ASCII only, whatever the locale says a letter is
        if (name.size() < 64 && c < 0x80 && (std::isalnum(c) || c == '_')) name += static_cast<char>(c);
    // Numbers only go into the script, never text from the code: nothing to escape.
    std::string body;
    for (const auto& w : writes) {
        const std::string write = "writeConsoleRam(" + hexText(w.address) + ", " + std::to_string(w.size) + ", " + hexText(w.value) + ")";
        if (w.when)
            body += "    if (readConsoleRam(" + hexText(w.when->address) + ", " + std::to_string(w.when->size) + ") or -1) " +
                    compareText(w.when->compare, true) + " " + hexText(w.when->value) + " then " + write + " end\n";
        else
            body += "    " + write + "\n";
    }
    return "{$lua}\n[ENABLE]\nif syntaxcheck then return end\n"
           "getConsoleRam()\n"
           "if " + name + " then " + name + ".destroy() end\n" +
           name + " = createTimer(nil, false)\n" +
           name + ".Interval = 50\n" +
           name + ".OnTimer = function()\n"
           "  pcall(function()\n" + body + "  end)\n"
           "end\n" +
           name + ".Enabled = true\n"
           "[DISABLE]\nif syntaxcheck then return end\n"
           "if " + name + " then " + name + ".destroy() " + name + " = nil end\n";
}

std::expected<std::vector<RetroArchCheat>, std::string> parseRetroArchCht(std::string_view text) {
    if (text.size() > kMaxChtText) return std::unexpected("the cheat file is larger than 1 MiB");
    std::map<size_t, RetroArchCheat> byIndex;
    size_t pos = 0;
    while (pos < text.size()) {
        size_t end = text.find('\n', pos);
        if (end == std::string_view::npos) end = text.size();
        const std::string line = trim(text.substr(pos, end - pos));
        pos = end + 1;
        const size_t eq = line.find('=');
        if (line.rfind("cheat", 0) != 0 || eq == std::string::npos) continue;
        const std::string key = lower(trim(std::string_view(line).substr(0, eq)));
        std::string value = trim(std::string_view(line).substr(eq + 1));
        if (value.size() >= 2 && value.front() == '"' && value.back() == '"') value = value.substr(1, value.size() - 2);
        const size_t underscore = key.find('_');
        if (underscore == std::string::npos || underscore <= 5) continue;
        const std::string number = key.substr(5, underscore - 5);
        if (number.empty() || number.size() > 5 || !std::all_of(number.begin(), number.end(), ::isdigit)) continue;
        const size_t index = std::stoul(number);
        if (index >= kMaxCheats) return std::unexpected("more than 4096 cheats");
        auto& cheat = byIndex[index];
        const std::string field = key.substr(underscore + 1);
        if (field == "desc") cheat.description = value;
        else if (field == "code") cheat.code = value;
        else if (field == "enable") cheat.enabled = lower(value) == "true";
    }
    std::vector<RetroArchCheat> out;
    for (auto& [index, cheat] : byIndex)
        if (!cheat.code.empty()) out.push_back(std::move(cheat));
    if (out.empty()) return std::unexpected("no cheats with codes in the file");
    return out;
}

namespace {
std::vector<std::string> linesOf(std::string_view text) {
    std::vector<std::string> lines;
    size_t pos = 0;
    while (pos < text.size()) {
        size_t end = text.find('\n', pos);
        if (end == std::string_view::npos) end = text.size();
        lines.push_back(trim(text.substr(pos, end - pos)));
        pos = end + 1;
    }
    return lines;
}

// Adds `line` to the codes of the cheat being read.
void addCode(RetroArchCheat& cheat, const std::string& line) {
    if (!cheat.code.empty()) cheat.code += '+';
    cheat.code += line;
}

std::string cutName(std::string name) {
    name = trim(name);
    if (name.size() > 200) name.resize(200);
    return name;
}

// PCSX2 .pnach: "[Name]" sections, or "//Name" (or "comment=") before the patch= lines.
std::vector<RetroArchCheat> pnachCheats(const std::vector<std::string>& lines) {
    std::vector<RetroArchCheat> out;
    RetroArchCheat cheat;
    std::string comment;
    bool section = false;   // the cheat is named by a "[Name]" line: comments do not rename it
    auto flush = [&] {
        if (!cheat.code.empty() && out.size() < kMaxCheats) out.push_back(cheat);
        cheat = RetroArchCheat{};
    };
    for (const auto& line : lines) {
        const std::string low = lower(line);
        if (line.size() >= 2 && line.front() == '[' && line.back() == ']') {
            flush();
            cheat.description = cutName(line.substr(1, line.size() - 2));
            section = true;
        } else if (low.rfind("patch=", 0) == 0) {
            if (cheat.description.empty()) cheat.description = comment.empty() ? "Patch" : comment;
            addCode(cheat, line);
        } else if (line.rfind("//", 0) == 0 || low.rfind("comment=", 0) == 0) {
            // A comment after codes starts the next cheat (the older files have no sections).
            const std::string text = cutName(line.substr(line.rfind("//", 0) == 0 ? 2 : 8));
            if (text.empty() || section) continue;
            if (!cheat.code.empty()) flush();
            comment = text;
            cheat.description = comment;   // the last comment before the codes names them
        }
    }
    flush();
    return out;
}

// PPSSPP's CWCheat file: "_C0 Name" (off) or "_C1 Name" (on), then "_L 0x... 0x..." lines.
std::vector<RetroArchCheat> cwCheats(const std::vector<std::string>& lines) {
    std::vector<RetroArchCheat> out;
    RetroArchCheat cheat;
    auto flush = [&] {
        if (!cheat.code.empty() && out.size() < kMaxCheats) out.push_back(cheat);
        cheat = RetroArchCheat{};
    };
    for (const auto& line : lines) {
        if (line.size() >= 3 && line[0] == '_' && (line[1] == 'C' || line[1] == 'c')) {
            flush();
            cheat.enabled = line[2] == '1';
            cheat.description = cutName(line.substr(3));
        } else if (line.size() > 2 && line[0] == '_' && (line[1] == 'L' || line[1] == 'l')) {
            if (cheat.description.empty()) cheat.description = "Cheat";
            addCode(cheat, line);
        }
    }
    flush();
    return out;
}

// A Dolphin game settings file: the cheats of [Gecko] and [ActionReplay]
// ("$Name [author]", then code lines; "*" lines are notes), those named in
// [Gecko_Enabled] and [ActionReplay_Enabled] on. Action Replay cheats get
// "AR:" in front of their codes, which tells parseConsoleCheat their kind.
std::vector<RetroArchCheat> dolphinCheats(const std::vector<std::string>& lines) {
    std::vector<RetroArchCheat> out;
    std::vector<std::string> enabledGecko, enabledAr;
    std::vector<bool> isAr;
    RetroArchCheat cheat;
    std::string section;
    auto flush = [&] {
        if (!cheat.code.empty() && out.size() < kMaxCheats) {
            const bool ar = section == "actionreplay";
            if (ar) cheat.code = "AR:" + cheat.code;
            out.push_back(cheat);
            isAr.push_back(ar);
        }
        cheat = RetroArchCheat{};
    };
    auto nameOf = [](const std::string& line) {   // without the "$" and a trailing "[author]"
        std::string name = line.substr(1);
        if (const size_t bracket = name.rfind(" ["); bracket != std::string::npos && !name.empty() && name.back() == ']') name.resize(bracket);
        return cutName(name);
    };
    for (const auto& line : lines) {
        if (line.size() >= 2 && line.front() == '[' && line.back() == ']') {
            flush();
            section = lower(line.substr(1, line.size() - 2));
            continue;
        }
        if (line.empty()) continue;
        if (section == "gecko_enabled" || section == "actionreplay_enabled") {
            auto& list = section == "gecko_enabled" ? enabledGecko : enabledAr;
            if (line[0] == '$' && list.size() < kMaxCheats) list.push_back(nameOf(line));
        } else if (section == "gecko" || section == "actionreplay") {
            if (line[0] == '$') { flush(); cheat.description = nameOf(line); }
            else if (line[0] != '*' && !cheat.description.empty()) addCode(cheat, line);
        }
    }
    flush();
    for (size_t i = 0; i < out.size(); ++i) {
        const auto& list = isAr[i] ? enabledAr : enabledGecko;
        out[i].enabled = std::find(list.begin(), list.end(), out[i].description) != list.end();
    }
    return out;
}
}  // namespace

std::expected<std::vector<RetroArchCheat>, std::string> parseConsoleCheatFile(std::string_view text, std::string* kind) {
    if (text.size() > kMaxChtText) return std::unexpected("the cheat file is larger than 1 MiB");
    const std::vector<std::string> lines = linesOf(text);
    bool pnach = false, cw = false, gecko = false, ar = false, cht = false;
    for (const auto& line : lines) {
        const std::string low = lower(line);
        if (low.rfind("patch=", 0) == 0) pnach = true;
        else if (low.rfind("_l ", 0) == 0) cw = true;
        else if (low == "[gecko]") gecko = true;
        else if (low == "[actionreplay]") ar = true;
        else if (low.rfind("cheat", 0) == 0 && low.find("_code") != std::string::npos) cht = true;
    }
    std::vector<RetroArchCheat> out;
    const char* what = "";
    if (cht) {
        if (kind) *kind = "RetroArch cheats";
        return parseRetroArchCht(text);
    }
    if (gecko || ar) {
        out = dolphinCheats(lines);
        what = gecko && ar ? "Dolphin Gecko and Action Replay codes" : gecko ? "Dolphin Gecko codes" : "Dolphin Action Replay codes";
    }
    else if (cw) { out = cwCheats(lines); what = "CWCheat (PPSSPP)"; }
    else if (pnach) { out = pnachCheats(lines); what = "PCSX2 patches"; }
    else return std::unexpected("not a cheat file this build reads (RetroArch .cht, PCSX2 .pnach, a PPSSPP CWCheat file or a Dolphin game settings file with [Gecko] or [ActionReplay])");
    if (out.empty()) return std::unexpected("no cheats with codes in the file");
    if (kind) *kind = what;
    return out;
}

}  // namespace ce
