#include "analysis/python_reader.hpp"
#include <charconv>
#include <cstdlib>
#include <cerrno>

#include "platform/process_api.hpp"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <map>
#include <set>

namespace ce {

namespace {

constexpr size_t kChunk = size_t(1) << 20;

std::optional<uint64_t> readU64(ProcessHandle& p, uintptr_t address) {
    uint64_t v = 0;
    auto r = p.read(address, &v, sizeof v);
    if (!r || *r != sizeof v) return std::nullopt;
    return v;
}

bool readBytes(ProcessHandle& p, uintptr_t address, void* out, size_t size) {
    auto r = p.read(address, out, size);
    return r && *r == size;
}

// A short NUL-terminated ASCII name (tp_name).
std::optional<std::string> readCName(ProcessHandle& p, uintptr_t address, size_t max = 64) {
    if (address < 0x1000) return std::nullopt;
    char buffer[65] = {};
    auto r = p.read(address, buffer, std::min(max, sizeof buffer - 1));
    if (!r || *r == 0) return std::nullopt;
    std::string out;
    for (size_t i = 0; i < *r; ++i) {
        const unsigned char c = static_cast<unsigned char>(buffer[i]);
        if (c == 0) return out.empty() ? std::nullopt : std::optional<std::string>(out);
        if (c < 0x20 || c > 0x7e) return std::nullopt;
        out += static_cast<char>(c);
    }
    return std::nullopt;   // no end within max
}

// The ranges to scan: the options' ranges, or every readable and writable
// committed region.
std::vector<std::pair<uintptr_t, uintptr_t>> scanRanges(ProcessHandle& p, const PythonFindOptions& options) {
    if (!options.ranges.empty()) return options.ranges;
    // The interpreter's own data (the built-in types) is in a mapped file:
    // the program or its libpython (Ren'Py's librenpython.so). Those regions
    // come first, so a game whose heap and textures fill the byte budget
    // before the library's data (Ren'Py 8.6) is still found.
    std::vector<std::pair<uintptr_t, uintptr_t>> files, rest;
    for (const auto& region : p.queryRegions())
        if (region.state == MemState::Committed && (region.protection & MemProt::Read) && (region.protection & MemProt::Write))
            (region.path.empty() || region.path[0] == '[' ? rest : files).emplace_back(region.base, region.base + region.size);
    // Then the objects: Python's allocator takes small arenas (256 KiB to
    // 1 MiB); a game's large buffers (textures, audio, a software renderer's
    // frames) come last, so they do not use up the byte budget first.
    std::stable_sort(rest.begin(), rest.end(), [](const auto& a, const auto& b) { return a.second - a.first < b.second - b.first; });
    files.insert(files.end(), rest.begin(), rest.end());
    return files;
}

// Calls f(address, value) for each 8-byte-aligned word in the ranges, up to
// maxBytes; f returns false to stop.
template <typename F>
void forEachWord(ProcessHandle& p, const std::vector<std::pair<uintptr_t, uintptr_t>>& ranges, size_t maxBytes, F&& f) {
    std::vector<uint64_t> buffer(kChunk / 8);
    size_t scanned = 0;
    for (auto [begin, end] : ranges) {
        begin = (begin + 7) & ~uintptr_t(7);
        for (uintptr_t at = begin; at < end && scanned < maxBytes;) {
            const size_t want = std::min<size_t>({kChunk, end - at, maxBytes - scanned}) & ~size_t(7);
            if (want == 0) break;
            auto r = p.read(at, buffer.data(), want);
            if (!r || *r < 8) { at += want; scanned += want; continue; }
            const size_t words = *r / 8;
            for (size_t i = 0; i < words; ++i)
                if (!f(at + i * 8, buffer[i])) return;
            at += words * 8;
            scanned += words * 8;
        }
    }
}

bool isType(ProcessHandle& p, uintptr_t object, uintptr_t type) {
    auto t = readU64(p, object + 8);
    return t && *t == type;
}

struct DictEntry { uintptr_t key = 0, value = 0; };

// The entries of a combined (not split) dict, in insertion order.
// Python 2.7's dict: ma_fill, ma_used, ma_mask, then ma_table, an open
// table of mask + 1 entries (hash, key, value); empty and deleted slots
// have no value.
std::optional<std::vector<DictEntry>> dictEntries2(ProcessHandle& p, uintptr_t dict, size_t limit) {
    uint64_t head[6] = {};
    if (!readBytes(p, dict, head, sizeof head)) return std::nullopt;
    const int64_t used = static_cast<int64_t>(head[3]), mask = static_cast<int64_t>(head[4]);
    const uintptr_t table = head[5];
    if (used < 0 || mask < 7 || mask > (int64_t(1) << 22) || ((mask + 1) & mask) != 0 || used > mask || table < 0x1000)
        return std::nullopt;
    const size_t slots = static_cast<size_t>(mask) + 1;
    std::vector<uint64_t> raw(slots * 3);
    if (!readBytes(p, table, raw.data(), raw.size() * 8)) return std::nullopt;
    std::vector<DictEntry> out;
    for (size_t i = 0; i < slots && out.size() < limit; ++i)
        if (raw[i * 3 + 1] && raw[i * 3 + 2]) out.push_back({raw[i * 3 + 1], raw[i * 3 + 2]});
    return out;
}

std::optional<std::vector<DictEntry>> dictEntries(ProcessHandle& p, uintptr_t dict, size_t limit, bool python2 = false) {
    if (python2) return dictEntries2(p, dict, limit);
    uint64_t head[6] = {};
    if (!readBytes(p, dict, head, sizeof head)) return std::nullopt;
    const int64_t used = static_cast<int64_t>(head[2]);
    const uintptr_t keys = head[4], values = head[5];
    if (used < 0 || used > (int64_t(1) << 24) || keys < 0x1000 || values != 0) return std::nullopt;
    uint8_t k[48] = {};
    if (!readBytes(p, keys, k, sizeof k)) return std::nullopt;
    auto at64 = [&](size_t off) { int64_t v; std::memcpy(&v, k + off, 8); return v; };
    uintptr_t entries = 0;
    size_t entrySize = 24, keyAt = 8, valueAt = 16;
    int64_t nentries = 0;
    const uint8_t log2 = k[8], log2Index = k[9], kind = k[10];
    if (log2 >= 3 && log2 <= 30 && log2Index >= log2 && log2Index <= log2 + 3 && kind <= 2 && at64(24) >= 0 &&
        at64(24) <= (int64_t(1) << log2)) {
        // 3.11 and later.
        nentries = at64(24);
        entries = keys + 32 + (uintptr_t(1) << log2Index);
        if (kind != 0) { entrySize = 16; keyAt = 0; valueAt = 8; }
    } else {
        // 3.6 to 3.10: dk_size, dk_lookup, dk_usable, dk_nentries, then the indices.
        const int64_t size = at64(8);
        if (size < 8 || size > (int64_t(1) << 30) || (size & (size - 1)) != 0) return std::nullopt;
        nentries = at64(32);
        if (nentries < 0 || nentries > size) return std::nullopt;
        const size_t width = size <= 0xff ? 1 : size <= 0xffff ? 2 : size <= 0xffffffffLL ? 4 : 8;
        entries = keys + 40 + static_cast<uintptr_t>(size) * width;
    }
    if (used > nentries) return std::nullopt;
    std::vector<DictEntry> out;
    const size_t count = std::min(static_cast<size_t>(nentries), limit);
    std::vector<uint8_t> raw(count * entrySize);
    if (count && !readBytes(p, entries, raw.data(), raw.size())) return std::nullopt;
    for (size_t i = 0; i < count; ++i) {
        DictEntry e;
        std::memcpy(&e.key, raw.data() + i * entrySize + keyAt, 8);
        std::memcpy(&e.value, raw.data() + i * entrySize + valueAt, 8);
        if (e.key && e.value) out.push_back(e);   // deleted entries have a NULL value
    }
    return out;
}

std::string utf8(uint32_t c) {
    std::string out;
    if (c < 0x80) out += static_cast<char>(c);
    else if (c < 0x800) { out += static_cast<char>(0xC0 | (c >> 6)); out += static_cast<char>(0x80 | (c & 0x3F)); }
    else if (c < 0x10000) {
        out += static_cast<char>(0xE0 | (c >> 12)); out += static_cast<char>(0x80 | ((c >> 6) & 0x3F));
        out += static_cast<char>(0x80 | (c & 0x3F));
    } else {
        out += static_cast<char>(0xF0 | (c >> 18)); out += static_cast<char>(0x80 | ((c >> 12) & 0x3F));
        out += static_cast<char>(0x80 | ((c >> 6) & 0x3F)); out += static_cast<char>(0x80 | (c & 0x3F));
    }
    return out;
}

}  // namespace

std::optional<std::string> pythonTypeName(ProcessHandle& process, uintptr_t type) {
    auto name = readU64(process, type + 24);
    if (!name) return std::nullopt;
    return readCName(process, *name);
}

namespace {
// The string and int layouts, from the first module's "__name__" key: an
// ASCII str's text is 40 bytes in from 3.12 (where ints use lv_tag), 48 before.
void learnLayout(ProcessHandle& process, PythonRuntime& rt, const std::vector<std::pair<uintptr_t, uintptr_t>>& ranges,
                 size_t maxBytes) {
    forEachWord(process, ranges, maxBytes, [&](uintptr_t at, uint64_t value) {
        if (value != rt.moduleType || at < 8) return true;
        auto dict = readU64(process, at - 8 + 16);
        if (!dict || *dict < 0x1000) return true;
        auto entries = dictEntries(process, *dict, 512);
        if (!entries) return true;
        for (const auto& e : *entries)
            for (size_t offset : {size_t(40), size_t(48)}) {
                PythonRuntime trial = rt;
                trial.strData = offset;
                if (pythonString(process, trial, e.key) == std::optional<std::string>("__name__")) {
                    rt.strData = offset;
                    rt.longTag = offset == 40;
                    return false;
                }
            }
        return true;
    });
}
}  // namespace

std::optional<PythonRuntime> findPythonRuntime(ProcessHandle& process, const PythonFindOptions& options) {
    const auto ranges = scanRanges(process, options);
    PythonRuntime rt;
    // PyType_Type: its ob_type is itself.
    forEachWord(process, ranges, options.maxBytes, [&](uintptr_t at, uint64_t value) {
        if (value != at - 8 || at < 8) return true;
        const uintptr_t type = at - 8;
        if (pythonTypeName(process, type) == std::optional<std::string>("type")) { rt.typeType = type; return false; }
        return true;
    });
    if (!rt.typeType) return std::nullopt;
    // Without file-backed mappings (a memory image), any address may hold them.
    bool anyFileMapped = false;
    for (const auto& region : process.queryRegions()) anyFileMapped = anyFileMapped || !region.path.empty();
    const std::map<std::string, uintptr_t*> wanted = {{"dict", &rt.dictType}, {"str", &rt.strType}, {"int", &rt.intType},
                                                      {"float", &rt.floatType}, {"bool", &rt.boolType},
                                                      {"module", &rt.moduleType}, {"long", &rt.longType},
                                                      {"unicode", &rt.unicodeType}};
    size_t found = 0;
    forEachWord(process, ranges, options.maxBytes, [&](uintptr_t at, uint64_t value) {
        if (value != rt.typeType || at < 8 || at - 8 == rt.typeType) return true;
        auto name = pythonTypeName(process, at - 8);
        if (!name) return true;
        auto it = wanted.find(*name);
        if (it != wanted.end() && *it->second == 0) {
            // The built-in types are in the interpreter's own data (a mapped
            // file); a class named "str" made in Python is on the heap.
            auto region = process.queryRegion(at - 8);
            if (!region || !region->path.empty() || !anyFileMapped) {
                *it->second = at - 8;
                ++found;
            }
        }
        return found < wanted.size();
    });
    if (!rt.dictType || !rt.strType || !rt.moduleType) return std::nullopt;
    // Python 2 has a "unicode" type; Python 3 calls it str.
    rt.python2 = rt.unicodeType != 0;
    if (rt.python2) rt.longTag = false;
    else learnLayout(process, rt, ranges, options.maxBytes);
    return rt;
}

std::optional<std::string> pythonString(ProcessHandle& process, const PythonRuntime& runtime, uintptr_t object) {
    if (runtime.python2) {
        // str: ob_size, ob_shash, ob_sstate, then the bytes (36 in) and a NUL.
        if (isType(process, object, runtime.strType)) {
            int64_t length = 0;
            if (!readBytes(process, object + 16, &length, sizeof length) || length < 0 || length > (int64_t(1) << 20))
                return std::nullopt;
            std::string out(static_cast<size_t>(length) + 1, '\0');
            if (!readBytes(process, object + 36, out.data(), out.size()) || out.back() != '\0') return std::nullopt;
            out.pop_back();
            return out;
        }
        // unicode: length, then a pointer to the text, UCS-4 (most Linux
        // builds) or UCS-2 (Ren'Py 7's own Python): both end in a NUL
        // character, which tells them apart.
        if (runtime.unicodeType && isType(process, object, runtime.unicodeType)) {
            uint64_t head[2] = {};
            if (!readBytes(process, object + 16, head, sizeof head)) return std::nullopt;
            const int64_t length = static_cast<int64_t>(head[0]);
            if (length < 0 || length > (int64_t(1) << 20) || head[1] < 0x1000) return std::nullopt;
            const size_t n = static_cast<size_t>(length);
            std::string out;
            std::vector<uint32_t> wide(n + 1);
            if (readBytes(process, head[1], wide.data(), wide.size() * 4) && wide[n] == 0 &&
                std::all_of(wide.begin(), wide.end() - 1, [](uint32_t c) { return c != 0 && c <= 0x10FFFF; })) {
                for (size_t i = 0; i < n; ++i) out += utf8(wide[i]);
                return out;
            }
            std::vector<uint16_t> narrow(n + 1);
            if (!readBytes(process, head[1], narrow.data(), narrow.size() * 2) || narrow[n] != 0) return std::nullopt;
            for (size_t i = 0; i < n; ++i) {
                uint32_t c = narrow[i];
                if (c >= 0xD800 && c < 0xDC00 && i + 1 < n && narrow[i + 1] >= 0xDC00 && narrow[i + 1] < 0xE000)
                    c = 0x10000 + ((c - 0xD800) << 10) + (narrow[++i] - 0xDC00);
                else if (c >= 0xD800 && c < 0xE000) return std::nullopt;
                out += utf8(c);
            }
            return out;
        }
        return std::nullopt;
    }
    if (!isType(process, object, runtime.strType)) return std::nullopt;
    uint64_t head[4] = {};   // refcnt, type, length, hash
    uint32_t state = 0;
    if (!readBytes(process, object, head, sizeof head) || !readBytes(process, object + 32, &state, sizeof state))
        return std::nullopt;
    const int64_t length = static_cast<int64_t>(head[2]);
    if (length < 0 || length > (int64_t(1) << 20)) return std::nullopt;
    const unsigned kind = (state >> 2) & 7, compact = (state >> 5) & 1, ascii = (state >> 6) & 1;
    if (!compact || (kind != 1 && kind != 2 && kind != 4)) return std::nullopt;
    // ASCII text right after PyASCIIObject; other compact text after
    // PyCompactUnicodeObject (utf8_length and utf8, and wstr_length before 3.12).
    const size_t base = runtime.strData;
    const size_t data = ascii ? base : base + (base == 40 ? 16 : 24);
    std::vector<uint8_t> raw(static_cast<size_t>(length) * kind + kind);
    if (!readBytes(process, object + data, raw.data(), raw.size())) return std::nullopt;
    std::string out;
    for (int64_t i = 0; i < length; ++i) {
        uint32_t c = 0;
        std::memcpy(&c, raw.data() + i * kind, kind);
        if (ascii && c > 0x7f) return std::nullopt;
        out += utf8(c);
    }
    uint32_t terminator = 0;
    std::memcpy(&terminator, raw.data() + length * kind, kind);
    if (terminator != 0) return std::nullopt;
    return out;
}

std::optional<int64_t> pythonInt(ProcessHandle& process, const PythonRuntime& runtime, uintptr_t object) {
    if (runtime.python2) {
        auto type = readU64(process, object + 8);
        if (type && (*type == runtime.intType || *type == runtime.boolType)) {   // PyIntObject: a C long
            int64_t value = 0;
            if (!readBytes(process, object + 16, &value, sizeof value)) return std::nullopt;
            return value;
        }
        // long: ob_size and 30-bit digits, as Python 3 before 3.12.
    }
    uint64_t sizeOrTag = 0;
    if (!readBytes(process, object + 16, &sizeOrTag, sizeof sizeOrTag)) return std::nullopt;
    uint64_t ndigits;
    bool negative;
    if (runtime.longTag) {
        ndigits = sizeOrTag >> 3;
        const unsigned sign = sizeOrTag & 3;
        if (sign == 1) return 0;
        if (sign == 3) return std::nullopt;
        negative = sign == 2;
    } else {
        const int64_t size = static_cast<int64_t>(sizeOrTag);
        negative = size < 0;
        ndigits = static_cast<uint64_t>(negative ? -size : size);
        if (ndigits == 0) return 0;
    }
    if (ndigits == 0 || ndigits > 3) return std::nullopt;
    uint32_t digits[3] = {};
    if (!readBytes(process, object + 24, digits, ndigits * 4)) return std::nullopt;
    // 30-bit digits, least significant first; three hold up to 90 bits, so
    // the top one must leave the value within 64 (no __int128 on 32-bit builds).
    for (size_t i = 0; i < ndigits; ++i)
        if (digits[i] >= (1u << 30)) return std::nullopt;
    if (ndigits == 3 && digits[2] >= (1u << 4)) return std::nullopt;
    uint64_t value = 0;
    for (size_t i = ndigits; i-- > 0;) value = (value << 30) | digits[i];
    const uint64_t limit = static_cast<uint64_t>(INT64_MAX) + (negative ? 1 : 0);
    if (value > limit) return std::nullopt;
    if (negative) return value == limit ? INT64_MIN : -static_cast<int64_t>(value);
    return static_cast<int64_t>(value);
}

std::vector<PythonVariable> pythonDictVariables(ProcessHandle& process, const PythonRuntime& runtime, uintptr_t dict,
                                                size_t limit) {
    std::vector<PythonVariable> out;
    auto entries = dictEntries(process, dict, limit, runtime.python2);
    if (!entries) return out;
    std::map<uintptr_t, std::string> typeNames;
    for (const auto& e : *entries) {
        auto key = pythonString(process, runtime, e.key);
        if (!key) continue;
        PythonVariable v;
        v.name = *key;
        v.object = e.value;
        auto type = readU64(process, e.value + 8);
        if (!type) continue;
        if (!typeNames.count(*type)) typeNames[*type] = pythonTypeName(process, *type).value_or("?");
        v.type = typeNames[*type];
        const bool whole = *type == runtime.intType || (runtime.longType && *type == runtime.longType);
        if (whole || (runtime.boolType && *type == runtime.boolType)) {
            if (auto n = pythonInt(process, runtime, e.value)) {
                v.value = *type == runtime.boolType ? (*n ? "True" : "False") : std::to_string(*n);
            } else if (whole) {
                v.value = "(a large int)";
            }
        } else if (*type == runtime.floatType) {
            double d = 0;
            if (readBytes(process, e.value + 16, &d, sizeof d)) {
                // The shortest text that reads back as the same double, as
                // Python's repr prints it (0.6, not 0.59999999999999998).
                char text[64];
                auto [end, error] = std::to_chars(text, text + sizeof text, d);
                v.value = error == std::errc() ? std::string(text, end) : std::to_string(d);
                v.valueAddress = e.value + 16;
            }
        } else if (*type == runtime.strType || (runtime.unicodeType && *type == runtime.unicodeType)) {
            if (auto s = pythonString(process, runtime, e.value)) v.value = *s;
        }
        out.push_back(std::move(v));
    }
    return out;
}

std::vector<PythonModule> pythonModules(ProcessHandle& process, const PythonRuntime& runtime,
                                        const PythonFindOptions& options, size_t limit) {
    std::vector<PythonModule> out;
    std::set<uintptr_t> seen;
    std::vector<uintptr_t> candidates;
    forEachWord(process, scanRanges(process, options), options.maxBytes, [&](uintptr_t at, uint64_t value) {
        if (value == runtime.moduleType && at >= 8) candidates.push_back(at - 8);
        // Many words hold the module type (a module's own, and its subclasses'
        // and references in the interpreter's data), so look well past the limit.
        return candidates.size() < limit * 64;
    });
    // Ren'Py 8 keeps each store ("store", "store.mystore") as a StoreModule
    // object over a StoreDict, not as a module: such a dict counts as the
    // module of its __name__.
    // Heap types are with the other objects, after the game's small buffers;
    // a game's GPU and texture memory can come first, so this pass may read
    // four times the usual budget.
    uintptr_t storeDictType = 0;
    forEachWord(process, scanRanges(process, options), options.maxBytes * 4, [&](uintptr_t at, uint64_t value) {
        if (value != runtime.typeType || at < 8 || at - 8 == runtime.typeType) return true;
        if (pythonTypeName(process, at - 8) == std::optional<std::string>("StoreDict")) { storeDictType = at - 8; return false; }
        return true;
    });
    std::set<uintptr_t> storeDicts;
    if (storeDictType)
        forEachWord(process, scanRanges(process, options), options.maxBytes, [&](uintptr_t at, uint64_t value) {
            if (value == storeDictType && at >= 8) storeDicts.insert(at - 8);
            return storeDicts.size() < limit;
        });
    for (uintptr_t dict : storeDicts) {
        if (out.size() >= limit) break;
        auto entries = dictEntries(process, dict, 65536, runtime.python2);
        if (!entries) continue;
        for (const auto& e : *entries)
            if (pythonString(process, runtime, e.key) == std::optional<std::string>("__name__")) {
                auto name = pythonString(process, runtime, e.value);
                if (name && !name->empty()) out.push_back({*name, dict, dict});
                break;
            }
    }
    for (uintptr_t module : candidates) {
        if (out.size() >= limit || !seen.insert(module).second) continue;
        auto dict = readU64(process, module + 16);
        if (!dict || *dict < 0x1000) continue;
        // A dict, or a subclass of one with its layout (Ren'Py's StoreDict):
        // its type is a type object, and it reads as a dict.
        auto dictType = readU64(process, *dict + 8);
        if (!dictType || (*dictType != runtime.dictType && !isType(process, *dictType, runtime.typeType))) continue;
        auto entries = dictEntries(process, *dict, 65536, runtime.python2);
        if (!entries) continue;
        std::optional<std::string> name;
        for (const auto& e : *entries)
            if (pythonString(process, runtime, e.key) == std::optional<std::string>("__name__")) {
                name = pythonString(process, runtime, e.value);
                break;
            }
        if (!name || name->empty()) continue;
        out.push_back({*name, module, *dict});
    }
    return out;
}


std::expected<void, std::string> writePythonFloat(ProcessHandle& process, const PythonRuntime& runtime,
                                                  uintptr_t object, std::string_view text) {
    uint64_t type = 0;
    if (!object || !runtime.floatType) return std::unexpected("not a Python object");
    if (auto got = process.read(object + 8, &type, sizeof type); !got || *got != sizeof type)
        return std::unexpected("the object cannot be read (the game may have replaced it: read the variables again)");
    if (type != runtime.floatType)
        return std::unexpected("only a float changes in place: ints, strings and bools are shared, immutable objects");
    std::string number(text);
    char* end = nullptr;
    errno = 0;
    const double value = std::strtod(number.c_str(), &end);
    if (number.empty() || !end || *end != '\0' || errno == ERANGE) return std::unexpected("a number is needed");
    auto wrote = process.write(object + 16, &value, sizeof value);
    if (!wrote || *wrote != sizeof value) return std::unexpected("the value cannot be written");
    return {};
}

}  // namespace ce
