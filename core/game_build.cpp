// Checking a table against the running game version: see game_build.hpp.
#include "core/game_build.hpp"

#include "core/ct_file.hpp"
#include "analysis/pe_exports.hpp"
#include "core/text_util.hpp"
#include "core/script_safety.hpp"
#include "platform/process_api.hpp"
#include "scanner/memory_scanner.hpp"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <span>
#include <fstream>
#include <set>
#include <sys/stat.h>

namespace ce {
namespace {

using text::lower;
using text::trim;

std::string unquote(std::string s) {
    s = trim(s);
    if (s.size() >= 2 && (s.front() == '"' || s.front() == '\'') && s.back() == s.front()) s = s.substr(1, s.size() - 2);
    return s;
}

// Calls fn(data, got, starts, address) over the memory in [start, stop) that
// `wanted` accepts, in chunks that overlap by length - 1 bytes: every place a
// pattern of `length` bytes can start is one of the `starts` first offsets of
// exactly one chunk, with the whole pattern inside that chunk.
// Returns the number of bytes read.
size_t forEachChunk(ProcessHandle& proc, uintptr_t start, uintptr_t stop, size_t length,
                    const std::function<bool(const MemoryRegion&)>& wanted,
                    const std::function<void(const uint8_t*, size_t, size_t, uintptr_t)>& fn) {
    constexpr size_t kChunk = size_t(16) << 20;
    size_t total = 0;
    std::vector<uint8_t> buffer;
    for (const auto& region : proc.queryRegions()) {
        if (region.state != MemState::Committed || !(region.protection & MemProt::Read) || !wanted(region)) continue;
        const uintptr_t from = std::max(region.base, start), to = std::min(region.base + region.size, stop);
        if (to <= from || to - from < length) continue;
        for (uintptr_t chunk = from; chunk < to;) {
            const size_t want = std::min<uintptr_t>(kChunk + length - 1, to - chunk);
            buffer.resize(want);
            auto got = proc.read(chunk, buffer.data(), buffer.size());
            if (!got || *got < length) break;
            total += *got;
            fn(buffer.data(), *got, std::min(kChunk, *got - length + 1), chunk);
            if (*got < want) break;
            chunk += kChunk;
        }
    }
    return total;
}

// Count matches of the pattern in [start, stop), only in regions `wanted` accepts;
// -2 when none of that memory could be read.
long countIn(ProcessHandle& proc, uintptr_t start, uintptr_t stop, const ScanConfig& cfg,
             const std::function<bool(const MemoryRegion&)>& wanted, uintptr_t* first = nullptr) {
    const auto& pattern = cfg.byteArray;
    const auto& mask = cfg.byteArrayMask;
    if (pattern.empty()) return -1;
    long matches = 0;
    const size_t read = forEachChunk(proc, start, stop, pattern.size(), wanted, [&](const uint8_t* data, size_t, size_t starts, uintptr_t at) {
        for (size_t off = 0; off < starts; ++off) {
            bool hit = true;
            for (size_t i = 0; i < pattern.size() && hit; ++i) {
                const uint8_t m = i < mask.size() ? mask[i] : 0xFF;
                hit = (data[off + i] & m) == (pattern[i] & m);
            }
            if (hit) {
                if (!matches && first) *first = at + off;
                ++matches;
            }
        }
    });
    return read ? matches : -2;
}

// The closest place to a pattern, over one or more blocks of memory.
class NearScan {
public:
    NearScan(const std::vector<uint8_t>& pattern, const std::vector<uint8_t>& mask) : pattern_(pattern), mask_(mask) {
        mask_.resize(pattern_.size(), 0xFF);
        for (uint8_t m : mask_) if (m) ++specified_;
        // Runs of four fully specified bytes, not overlapping, at most eight of them spread over the pattern.
        std::vector<size_t> runs;
        for (size_t k = 0; k + 4 <= pattern_.size();) {
            if (mask_[k] == 0xFF && mask_[k + 1] == 0xFF && mask_[k + 2] == 0xFF && mask_[k + 3] == 0xFF) { runs.push_back(k); k += 4; }
            else ++k;
        }
        const size_t step = runs.size() > 8 ? (runs.size() + 7) / 8 : 1;
        for (size_t i = 0; i < runs.size(); i += step) anchors_.push_back(runs[i]);
    }

    void feed(const uint8_t* data, size_t size, size_t starts, uintptr_t address) {
        const size_t n = pattern_.size();
        if (anchors_.empty() || size < n) return;
        std::vector<size_t> places;
        for (size_t k : anchors_) {
            size_t found = 0;
            const uint8_t* from = data;
            while (const void* hit = memmem(from, size - static_cast<size_t>(from - data), pattern_.data() + k, 4)) {
                const size_t pos = static_cast<size_t>(static_cast<const uint8_t*>(hit) - data);
                from = data + pos + 1;
                if (pos >= k && pos - k < starts) places.push_back(pos - k);
                if (++found > 4096) break;   // four bytes that common say little
            }
        }
        std::sort(places.begin(), places.end());
        places.erase(std::unique(places.begin(), places.end()), places.end());
        for (size_t s : places) {
            int same = 0;
            for (size_t i = 0; i < n; ++i)
                if (mask_[i] && ((data[s + i] ^ pattern_[i]) & mask_[i]) == 0) ++same;
            if (same > best_) {
                second_ = best_;
                best_ = same;
                bestAt_ = address + s;
                changed_.clear();
                for (size_t i = 0; i < n; ++i)
                    if (mask_[i] && ((data[s + i] ^ pattern_[i]) & mask_[i]) != 0) changed_.push_back(static_cast<int>(i));
            } else if (same > second_) {
                second_ = same;
            }
        }
    }

    std::optional<NearMatch> result() const {
        if (specified_ < 8 || best_ < 0 || best_ >= specified_ || best_ <= second_) return std::nullopt;
        if (best_ * 10 < specified_ * 6 || specified_ - best_ > 16) return std::nullopt;
        return NearMatch{static_cast<size_t>(bestAt_), best_, specified_, changed_};
    }

private:
    std::vector<uint8_t> pattern_, mask_;
    std::vector<size_t> anchors_;
    int specified_ = 0, best_ = -1, second_ = -1;
    uintptr_t bestAt_ = 0;
    std::vector<int> changed_;
};

} // namespace

std::optional<uintptr_t> placeOffset(const std::string& place, const std::string& symbol) {
    const std::string p = lower(trim(place)), sym = lower(symbol);
    if (p == sym) return 0;
    if (p.size() <= sym.size() + 1 || p.compare(0, sym.size(), sym) != 0 || p[sym.size()] != '+') return std::nullopt;
    const std::string rest = trim(p.substr(sym.size() + 1));
    if (rest.empty() || rest.size() > 8 || !std::all_of(rest.begin(), rest.end(), [](char c) { return std::isxdigit(static_cast<unsigned char>(c)); }))
        return std::nullopt;
    return static_cast<uintptr_t>(std::stoull(rest, nullptr, 16));
}

std::optional<NearMatch> nearestMatch(const uint8_t* data, size_t size, const std::vector<uint8_t>& pattern,
                                      const std::vector<uint8_t>& mask) {
    if (pattern.empty() || size < pattern.size()) return std::nullopt;
    NearScan near(pattern, mask);
    near.feed(data, size, size - pattern.size() + 1, 0);
    return near.result();
}

std::string formatPattern(const std::vector<uint8_t>& bytes, const std::vector<uint8_t>& mask) {
    static const char* digits = "0123456789ABCDEF";
    std::string out;
    for (size_t i = 0; i < bytes.size(); ++i) {
        const uint8_t m = i < mask.size() ? mask[i] : 0xFF;
        if (i) out += ' ';
        out += (m & 0xF0) ? digits[bytes[i] >> 4] : '?';
        out += (m & 0x0F) ? digits[bytes[i] & 0x0F] : '?';
    }
    return out;
}

std::optional<ModuleInfo> gameProgram(const std::vector<ModuleInfo>& modules) {
    static const std::set<std::string> wine = {"start.exe", "services.exe", "explorer.exe", "rpcss.exe", "plugplay.exe",
                                               "winedevice.exe", "conhost.exe", "steam.exe", "svchost.exe", "tabtip.exe"};
    for (const auto& m : modules) {
        const std::string n = lower(m.name);
        if (n.size() < 5 || n.compare(n.size() - 4, 4, ".exe") != 0) continue;
        if (n.rfind("wine", 0) == 0 || wine.count(n)) continue;
        return m;
    }
    if (modules.empty()) return std::nullopt;
    return modules.front();
}

bool isGameHelperProcess(const std::string& name) {
    static const char* const reporters[] = {"crashreportclient.exe", "crashreportclienteditor.exe",
                                            "unitycrashhandler64.exe", "unitycrashhandler32.exe",
                                            "crashpad_handler.exe", "crashpad_handler", "werfault.exe", "xalia.exe"};
    const std::string n = lower(name);
    if (n.empty()) return false;
    for (const char* reporter : reporters) {
        const std::string r = reporter;
        // The kernel keeps 15 characters of a process name.
        if (n == r || (n.size() >= 15 && r.compare(0, n.size(), n) == 0)) return true;
    }
    return false;
}

std::optional<GameBuild> gameBuild(ProcessHandle& proc) {
    auto program = gameProgram(proc.modules());
    if (!program || program->path.empty()) return std::nullopt;
    struct stat st {};
    if (::stat(program->path.c_str(), &st) != 0) return std::nullopt;
    std::ifstream f(program->path, std::ios::binary);
    char head[65536];
    f.read(head, sizeof head);
    const auto got = static_cast<size_t>(std::max<std::streamsize>(f.gcount(), 0));
    uint64_t h = 1469598103934665603ull;
    for (size_t i = 0; i < got; ++i) { h ^= static_cast<unsigned char>(head[i]); h *= 1099511628211ull; }
    char id[96];
    std::snprintf(id, sizeof id, "%lld-%lld-%016llx", static_cast<long long>(st.st_size), static_cast<long long>(st.st_mtime),
                  static_cast<unsigned long long>(h));
    GameBuild build{program->name, id, {}, {}};
    // A Windows program says more: its version and the day it was linked.
    if (const auto pe = parsePEHeaderInfo(std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(head), got))) {
        build.version = gameVersionOf(parsePEVersionStrings(program->path));
        // Linkers that make the same file every time write a hash here: only a plausible day counts.
        const std::time_t linked = static_cast<std::time_t>(pe->timestamp);
        if (linked >= 946684800 && linked <= std::time(nullptr) + 86400) {   // from the year 2000 to tomorrow
            std::tm day {};
            char text[16];
            if (gmtime_r(&linked, &day) && std::strftime(text, sizeof text, "%Y-%m-%d", &day)) build.built = text;
        }
    }
    return build;
}

std::string GameBuild::label() const {
    if (version.empty()) return built.empty() ? "" : "built " + built;
    return "version " + version + (built.empty() ? "" : ", built " + built);
}

std::string versionForFileName(const std::string& version) {
    std::string out;
    for (const unsigned char c : version) {
        if (out.size() >= 40) break;
        if (std::isalnum(c) || c == '.' || c == '-' || c == '_') out += static_cast<char>(c);
        else if (c == ' ' && !out.empty() && out.back() != ' ') out += ' ';
    }
    while (!out.empty() && (out.back() == ' ' || out.back() == '.')) out.pop_back();
    while (!out.empty() && out.front() == '.') out.erase(out.begin());   // never a hidden file or ".."
    return out;
}

size_t tableForBuild(const std::vector<TableBuildRecord>& tables, size_t preferred, const std::string& build) {
    if (build.empty() || preferred >= tables.size()) return preferred;
    const auto& mine = tables[preferred];
    if (mine.checkedBuild != build || mine.broken <= 0) return preferred;
    for (size_t i = 0; i < tables.size(); ++i)
        if (i != preferred && tables[i].checkedBuild == build && tables[i].broken == 0) return i;
    return preferred;
}

std::string gameVersionOf(const std::vector<std::pair<std::string, std::string>>& versionStrings) {
    for (const char* key : {"ProductVersion", "FileVersion"})
        for (const auto& [name, value] : versionStrings) {
            if (name != key) continue;
            const std::string text = trim(value);
            if (text.empty() || text.size() > 64) continue;
            // An engine's branch, not the game's version.
            if (text.find("+UE") != std::string::npos || text.find("-CL-") != std::string::npos) continue;
            // Some digit other than 0, and nothing a message should not carry.
            const bool counts = std::any_of(text.begin(), text.end(), [](char c) { return c >= '1' && c <= '9'; });
            const bool plain = std::all_of(text.begin(), text.end(), [](unsigned char c) { return c >= 0x20 && c != 0x7f; });
            if (counts && plain) return text;
        }
    return {};
}

std::vector<BuildPatternCheck> checkTableInGame(ProcessHandle& proc, const CheatTable& table,
                                                const std::function<bool(size_t, size_t)>& progress) {
    std::vector<BuildPatternCheck> out;
    for (const auto& e : table.entries) {
        const std::string script = text::stripAaComments(e.autoAsmScript);  // a pattern in a comment is not one
        const std::string low = lower(script);
        for (size_t at = low.find("aobscan"); at != std::string::npos; at = low.find("aobscan", at + 7)) {
            if (at > 0 && (std::isalnum(static_cast<unsigned char>(low[at - 1])) || low[at - 1] == '_')) continue;
            const size_t open = low.find('(', at);
            const size_t close = open == std::string::npos ? open : low.find(')', open);
            if (close == std::string::npos) break;
            const std::string kind = trim(low.substr(at, open - at));
            if (kind != "aobscan" && kind != "aobscanmodule" && kind != "aobscanregion") continue;
            std::vector<std::string> args;
            const std::string inside = script.substr(open + 1, close - open - 1);
            for (size_t p = 0, q; p <= inside.size(); p = q + 1) {
                q = inside.find(',', p);
                if (q == std::string::npos) q = inside.size();
                args.push_back(unquote(inside.substr(p, q - p)));
            }
            BuildPatternCheck c;
            c.recordId = e.id;
            c.cheat = e.description;
            c.symbol = args.empty() ? "" : args[0];
            if (kind == "aobscanmodule" && args.size() >= 3) { c.module = args[1]; c.pattern = args.back(); }
            else if (kind == "aobscan" && args.size() >= 2) c.pattern = args.back();
            else if (kind == "aobscanregion" && args.size() >= 4) c.pattern = args.back();
            else continue;
            out.push_back(std::move(c));
        }
    }
    const auto modules = proc.modules();
    for (size_t i = 0; i < out.size(); ++i) {
        if (progress && !progress(i, out.size())) { out.resize(i); break; }
        auto& c = out[i];
        ScanConfig cfg;
        cfg.valueType = ValueType::ByteArray;
        if (!cfg.parseAOB(c.pattern) || cfg.byteArray.empty()) { c.matches = -1; continue; }
        // An aobscanmodule searches its module; a plain aobscan all memory, where code is executable memory.
        uintptr_t from = 0, to = UINTPTR_MAX;
        std::function<bool(const MemoryRegion&)> wanted = [](const MemoryRegion& r) { return (r.protection & MemProt::Exec) != 0; };
        if (!c.module.empty()) {
            // $process: the game's own program, as the Auto Assembler reads it.
            std::string wantedModule = c.module;
            if (lower(wantedModule) == "$process")
                if (auto program = gameProgram(modules)) wantedModule = program->name;
            auto m = std::find_if(modules.begin(), modules.end(), [&](const ModuleInfo& x) { return lower(x.name) == lower(wantedModule); });
            if (m == modules.end()) { c.otherGame = true; continue; }
            from = m->base;
            to = m->base + m->size;
            wanted = [](const MemoryRegion&) { return true; };
        }
        c.matches = countIn(proc, from, to, cfg, wanted, &c.address);
        if (c.matches == -2) { c.matches = 0; c.unreadable = true; continue; }
        if (c.matches != 0) continue;
        // Not found: the closest place, and a pattern that finds it (and only it).
        NearScan near(cfg.byteArray, cfg.byteArrayMask);
        forEachChunk(proc, from, to, cfg.byteArray.size(), wanted,
                     [&](const uint8_t* data, size_t got, size_t starts, uintptr_t at) { near.feed(data, got, starts, at); });
        const auto best = near.result();
        if (!best) continue;
        std::vector<uint8_t> now(cfg.byteArray.size());
        auto got = proc.read(best->offset, now.data(), now.size());
        if (!got || *got != now.size()) continue;
        auto mask = cfg.byteArrayMask;
        mask.resize(cfg.byteArray.size(), 0xFF);
        // First the changed bytes as wildcards (it keeps working if they change again), else as they are now.
        for (int round = 0; round < 2 && c.suggested.empty(); ++round) {
            ScanConfig tryCfg = cfg;
            tryCfg.byteArrayMask = mask;
            for (int k : best->changed) {
                if (round == 0) tryCfg.byteArrayMask[k] = 0;
                else { tryCfg.byteArrayMask[k] = 0xFF; tryCfg.byteArray[k] = now[k]; }
            }
            uintptr_t found = 0;
            if (countIn(proc, from, to, tryCfg, wanted, &found) == 1 && found == best->offset) {
                c.suggested = formatPattern(tryCfg.byteArray, tryCfg.byteArrayMask);
                c.suggestedAt = found;
                c.changedBytes = best->changed;
                c.sameBytes = best->same;
                c.patternBytes = best->specified;
            }
        }
    }
    // [DISABLE] bytes against the game's, at a place found exactly once (or the closest place).
    for (auto& c : out) {
        const uintptr_t at = c.matches == 1 ? c.address : c.suggestedAt;
        if (!at) continue;
        const auto it = std::find_if(table.entries.begin(), table.entries.end(), [&](const CheatEntry& e) { return e.id == c.recordId; });
        if (it == table.entries.end()) continue;
        for (const auto& r : disableRestores(it->autoAsmScript)) {
            const auto offset = placeOffset(r.place, c.symbol);
            if (!offset || r.bytes.empty()) continue;
            std::vector<uint8_t> now(r.bytes.size());
            auto got = proc.read(at + *offset, now.data(), now.size());
            if (!got || *got != now.size()) continue;
            if (now[0] == 0xE9 || now[0] == 0xFF) continue;   // the script is on now: its jump is there
            if (now == r.bytes) continue;
            // An in-place patch that is on now: the game holds the bytes
            // [ENABLE] writes there. Reported as a wrong restore, a repair
            // would have written the cheat's bytes into [DISABLE].
            bool patchedNow = false;
            for (const auto& e : enablePatches(it->autoAsmScript))
                if (e.place == r.place && e.bytes == now) { patchedNow = true; break; }
            if (patchedNow) continue;
            auto hex = [](const std::vector<uint8_t>& b) {
                std::string s;
                char x[4];
                for (size_t i = 0; i < b.size(); ++i) { std::snprintf(x, sizeof x, "%s%02X", i ? " " : "", b[i]); s += x; }
                return s;
            };
            c.restoreDiffers = true;
            c.restoreWritten = hex(r.bytes);
            c.gameBytes = hex(now);
            c.restorePlace = r.place;
            break;
        }
    }
    if (progress) progress(out.size(), out.size());
    return out;
}

std::vector<std::string> wrongRestoreCheats(const std::vector<BuildPatternCheck>& checks) {
    std::vector<std::string> out;
    for (const auto& c : checks)
        if (c.restoreDiffers && std::find(out.begin(), out.end(), c.cheat) == out.end()) out.push_back(c.cheat);
    return out;
}

std::vector<std::string> brokenCheats(const std::vector<BuildPatternCheck>& checks) {
    std::vector<std::string> out;
    for (const auto& c : checks)
        if (!c.otherGame && !c.unreadable && c.matches == 0 && std::find(out.begin(), out.end(), c.cheat) == out.end())
            out.push_back(c.cheat);
    return out;
}

} // namespace ce
