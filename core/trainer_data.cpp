// The data part of a program trainer: see trainer_data.hpp.
#include "core/trainer_data.hpp"

#include "core/json.hpp"

#include <cctype>
#include <cerrno>
#include <climits>
#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace ce {
namespace {

using json::Value;

std::string hexBytes(const std::vector<uint8_t>& bytes) {
    static const char* d = "0123456789abcdef";
    std::string s;
    for (uint8_t b : bytes) { s += d[b >> 4]; s += d[b & 15]; }
    return s;
}

bool parseHexBytes(const std::string& s, std::vector<uint8_t>& out, size_t limit) {
    if (s.size() % 2 || s.size() / 2 > limit) return false;
    out.clear();
    for (size_t i = 0; i < s.size(); i += 2) {
        int v = 0;
        for (int k = 0; k < 2; ++k) {
            const char c = static_cast<char>(std::tolower(static_cast<unsigned char>(s[i + k])));
            const int d = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
            if (d < 0) return false;
            v = v * 16 + d;
        }
        out.push_back(static_cast<uint8_t>(v));
    }
    return true;
}

std::string hexNumber(uint64_t v) {
    char b[24];
    std::snprintf(b, sizeof b, "%llx", static_cast<unsigned long long>(v));
    return b;
}

std::string signedHex(int64_t v) {
    return v < 0 ? "-" + hexNumber(0 - static_cast<uint64_t>(v)) : hexNumber(static_cast<uint64_t>(v));
}

bool parseHexNumber(const std::string& s, uint64_t& out) {
    if (s.empty() || s.size() > 16) return false;
    for (char c : s) if (!std::isxdigit(static_cast<unsigned char>(c))) return false;
    out = std::strtoull(s.c_str(), nullptr, 16);
    return true;
}

bool parseSignedHex(const std::string& s, int64_t& out) {
    const bool minus = !s.empty() && s[0] == '-';
    uint64_t v = 0;
    if (!parseHexNumber(minus ? s.substr(1) : s, v) || v > static_cast<uint64_t>(INT64_MAX)) return false;
    out = minus ? -static_cast<int64_t>(v) : static_cast<int64_t>(v);
    return true;
}

// Text the runner prints to a terminal and Wolf CE shows: control
// characters (a terminal's escape sequences, line breaks, C1 codes) and the
// marks that reverse text direction become spaces, so a trainer's names
// cannot rewrite the screen that says who signed it and what it changes.
// Cut at `limit` bytes without splitting a character.
std::string shownText(const std::string& in, size_t limit) {
    std::string out;
    for (size_t i = 0; i < in.size();) {
        const auto c = static_cast<unsigned char>(in[i]);
        size_t len = c < 0x80 ? 1 : (c & 0xE0) == 0xC0 ? 2 : (c & 0xF0) == 0xE0 ? 3 : (c & 0xF8) == 0xF0 ? 4 : 1;
        if (i + len > in.size()) len = 1;
        const auto b1 = len > 1 ? static_cast<unsigned char>(in[i + 1]) : 0, b2 = len > 2 ? static_cast<unsigned char>(in[i + 2]) : 0;
        const bool control = c < 0x20 || c == 0x7F || (c == 0xC2 && b1 >= 0x80 && b1 <= 0x9F) ||                 // C0, DEL, C1
                             (c == 0xE2 && b1 == 0x80 && ((b2 >= 0x8E && b2 <= 0x8F) || (b2 >= 0xAA && b2 <= 0xAE))) ||  // LRM, RLM, LRE..RLO
                             (c == 0xE2 && b1 == 0x81 && b2 >= 0xA6 && b2 <= 0xA9);                               // LRI..PDI
        if (out.size() + (control ? 1 : len) > limit) break;
        if (control) out += ' ';
        else out.append(in, i, len);
        i += len;
    }
    return out;
}

std::string str(const Value& o, const char* key, size_t limit) {
    const Value* v = o.get(key);
    if (!v || !v->isString()) return {};
    return shownText(v->stringValue, limit);
}

void putLE(uint8_t* p, uint64_t v) { for (int i = 0; i < 8; ++i) p[i] = static_cast<uint8_t>(v >> (8 * i)); }
uint64_t getLE(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 7; i >= 0; --i) v = (v << 8) | p[i];
    return v;
}

} // namespace

bool TrainerFooter::isSigned() const {
    for (uint8_t b : publicKey) if (b) return true;
    return false;
}

std::array<uint8_t, kTrainerFooterSize> encodeFooter(const TrainerFooter& f) {
    std::array<uint8_t, kTrainerFooterSize> out{};
    std::memcpy(out.data(), kTrainerMagic, 16);
    putLE(out.data() + 16, f.runnerSize);
    putLE(out.data() + 24, f.dataSize);
    std::memcpy(out.data() + 32, f.publicKey.data(), 32);
    std::memcpy(out.data() + 64, f.signature.data(), 64);
    return out;
}

bool decodeFooter(const uint8_t* bytes, TrainerFooter& f) {
    if (std::memcmp(bytes, kTrainerMagic, 16) != 0) return false;
    f.runnerSize = getLE(bytes + 16);
    f.dataSize = getLE(bytes + 24);
    std::memcpy(f.publicKey.data(), bytes + 32, 32);
    std::memcpy(f.signature.data(), bytes + 64, 64);
    return true;
}

std::vector<uint8_t> trainerSignedMessage(const std::array<uint8_t, 32>& runnerSha256, const std::string& data) {
    std::vector<uint8_t> m(kTrainerSignaturePrefix, kTrainerSignaturePrefix + std::strlen(kTrainerSignaturePrefix));
    m.insert(m.end(), runnerSha256.begin(), runnerSha256.end());
    m.insert(m.end(), data.begin(), data.end());
    return m;
}

std::string writeTrainerData(const TrainerData& d) {
    Value root = Value::object();
    root.set("format", Value::string("wolfce-trainer")).set("version", Value::number(static_cast<int64_t>(1)));
    root.set("title", Value::string(d.title)).set("author", Value::string(d.author)).set("made", Value::string(d.made))
        .set("wolfce", Value::string(d.wolfce));
    Value programs = Value::array();
    for (const auto& p : d.programs) programs.push(Value::string(p));
    root.set("programs", programs);
    Value cheats = Value::array();
    for (const auto& c : d.cheats) {
        Value o = Value::object();
        o.set("name", Value::string(c.name));
        if (!c.hotkey.empty()) o.set("hotkey", Value::string(c.hotkey));
        if (c.key) {
            Value k = Value::array();
            for (int v : {c.key->code, int(c.key->ctrl), int(c.key->shift), int(c.key->alt)}) k.push(Value::number(static_cast<int64_t>(v)));
            o.set("key", k);
        }
        if (c.freeze) {
            const auto& f = *c.freeze;
            Value fz = Value::object();
            fz.set("module", Value::string(f.module)).set("offset", Value::string(hexNumber(f.offset)));
            Value path = Value::array();
            for (int64_t p : f.path) path.push(Value::string(signedHex(p)));
            fz.set("path", path).set("bytes", Value::string(hexBytes(f.bytes)));
            if (f.direction) fz.set("compare", Value::string(f.compare)).set("direction", Value::number(static_cast<int64_t>(f.direction)));
            o.set("freeze", fz);
        }
        if (c.patch) {
            Value scans = Value::array(), writes = Value::array();
            for (const auto& s : c.patch->scans)
                scans.push(Value::object().set("module", Value::string(s.module)).set("pattern", Value::string(hexBytes(s.pattern)))
                               .set("mask", Value::string(hexBytes(s.mask))));
            for (const auto& w : c.patch->writes)
                writes.push(Value::object().set("scan", Value::number(static_cast<int64_t>(w.scan))).set("module", Value::string(w.module))
                                .set("offset", Value::string(hexNumber(w.offset))).set("bytes", Value::string(hexBytes(w.bytes))));
            o.set("patch", Value::object().set("scans", scans).set("writes", writes));
        }
        cheats.push(o);
    }
    root.set("cheats", cheats);
    return json::dump(root);
}

bool readTrainerData(const std::string& text, TrainerData& out, std::string& error) {
    if (text.size() > kTrainerMaxData) { error = "the trainer's data is too large"; return false; }
    Value root;
    if (!json::parse(text, root) || !root.isObject()) { error = "the trainer's data is not valid"; return false; }
    if (str(root, "format", 64) != "wolfce-trainer") { error = "not Wolf CE trainer data"; return false; }
    if (root.getInt("version").value_or(0) != 1) { error = "trainer data from a newer Wolf CE"; return false; }
    TrainerData d;
    d.title = str(root, "title", 200);
    d.author = str(root, "author", 100);
    d.made = str(root, "made", 40);
    d.wolfce = str(root, "wolfce", 40);
    if (const Value* p = root.get("programs"); p && p->isArray())
        for (const auto& v : p->arrayValue)
            if (v.isString() && !v.stringValue.empty() && v.stringValue.size() <= 260 && d.programs.size() < 8) d.programs.push_back(shownText(v.stringValue, 260));
    const Value* cheats = root.get("cheats");
    if (!cheats || !cheats->isArray() || cheats->arrayValue.size() > 64) { error = "the trainer has no cheat list, or too many cheats"; return false; }
    for (const auto& c : cheats->arrayValue) {
        if (!c.isObject()) { error = "a cheat is not an object"; return false; }
        TrainerDataCheat cheat;
        cheat.name = str(c, "name", 200);
        cheat.hotkey = str(c, "hotkey", 60);
        if (const Value* k = c.get("key"); k && k->isArray() && k->arrayValue.size() == 4) {
            int v[4] = {0, 0, 0, 0};
            bool ok = true;
            for (int i = 0; i < 4; ++i) {
                const Value& n = k->arrayValue[i];
                char* end = nullptr;
                errno = 0;
                const long x = n.isNumber() ? std::strtol(n.stringValue.c_str(), &end, 10) : -1;
                ok = ok && n.isNumber() && !errno && end && !*end && x >= 0 && x <= (i ? 1 : 767);
                v[i] = static_cast<int>(x);
            }
            if (ok && v[0]) cheat.key = TrainerKey{v[0], v[1] != 0, v[2] != 0, v[3] != 0};
        }
        if (const Value* f = c.get("freeze"); f && f->isObject()) {
            TrainerFreeze fz;
            fz.module = str(*f, "module", 260);
            if (!parseHexNumber(str(*f, "offset", 20), fz.offset)) { error = "a cheat's address is not valid"; return false; }
            if (const Value* p = f->get("path"); p && p->isArray()) {
                if (p->arrayValue.size() > 32) { error = "a cheat's pointer path is too deep"; return false; }
                for (const auto& o : p->arrayValue) {
                    int64_t v = 0;
                    if (!o.isString() || !parseSignedHex(o.stringValue, v)) { error = "a cheat's pointer path is not valid"; return false; }
                    fz.path.push_back(v);
                }
            }
            if (!parseHexBytes(str(*f, "bytes", 8200), fz.bytes, 4096) || fz.bytes.empty()) { error = "a cheat's value is not valid"; return false; }
            const auto direction = f->getInt("direction").value_or(0);
            if (direction) {
                fz.compare = str(*f, "compare", 8);
                static const char* types[] = {"u8", "i16", "i32", "u32", "i64", "f32", "f64"};
                static const size_t widths[] = {1, 2, 4, 4, 8, 4, 8};
                bool known = false;
                for (int i = 0; i < 7; ++i) if (fz.compare == types[i] && fz.bytes.size() == widths[i]) known = true;
                if (!known || (direction != 1 && direction != -1)) { error = "a cheat's freeze direction is not valid"; return false; }
                fz.direction = static_cast<int>(direction);
            }
            cheat.freeze = std::move(fz);
        } else if (const Value* p = c.get("patch"); p && p->isObject()) {
            TrainerPatch patch;
            const Value* scans = p->get("scans");
            const Value* writes = p->get("writes");
            if (!scans || !scans->isArray() || !writes || !writes->isArray() || scans->arrayValue.size() > 16 ||
                writes->arrayValue.empty() || writes->arrayValue.size() > 64) { error = "a cheat's patch is not valid"; return false; }
            for (const auto& s : scans->arrayValue) {
                if (!s.isObject()) { error = "a cheat's pattern is not valid"; return false; }
                TrainerScan scan;
                scan.module = str(s, "module", 260);
                if (!parseHexBytes(str(s, "pattern", 600), scan.pattern, 256) || scan.pattern.empty() ||
                    !parseHexBytes(str(s, "mask", 600), scan.mask, 256) || scan.mask.size() != scan.pattern.size()) {
                    error = "a cheat's pattern is not valid";
                    return false;
                }
                patch.scans.push_back(std::move(scan));
            }
            size_t total = 0;
            for (const auto& w : writes->arrayValue) {
                if (!w.isObject()) { error = "a cheat's patch is not valid"; return false; }
                TrainerWrite wr;
                const auto scan = w.getInt("scan").value_or(-2);
                if (scan < -1 || scan >= static_cast<int64_t>(patch.scans.size())) { error = "a cheat's patch names no pattern"; return false; }
                wr.scan = static_cast<int>(scan);
                wr.module = str(w, "module", 260);
                if (!parseHexNumber(str(w, "offset", 20), wr.offset) || !parseHexBytes(str(w, "bytes", 8200), wr.bytes, 4096) || wr.bytes.empty()) {
                    error = "a cheat's patch is not valid";
                    return false;
                }
                total += wr.bytes.size();
                if (total > 4096) { error = "a cheat's patch is too large"; return false; }
                patch.writes.push_back(std::move(wr));
            }
            cheat.patch = std::move(patch);
        } else {
            error = "a cheat neither keeps a value nor patches code";
            return false;
        }
        d.cheats.push_back(std::move(cheat));
    }
    out = std::move(d);
    return true;
}

std::string trainerSignatureLine(TrainerSignature state, const std::string& fingerprint, const std::string& author) {
    switch (state) {
        case TrainerSignature::Valid:
            return "Signed by key " + fingerprint + (author.empty() ? "" : " (calls itself '" + author + "')") + ", unchanged since signing.";
        case TrainerSignature::Invalid:
            return "CHANGED AFTER SIGNING: this trainer is not what its author signed. It will not run.";
        case TrainerSignature::CannotCheck:
            return "Not signed, as far as this system can tell: it has no OpenSSL to check the signature it carries, so anyone could have "
                   "made or changed it. Check it with Wolf CE first.";
        case TrainerSignature::None:
            break;
    }
    return "Not signed: anyone could have made or changed it.";
}

std::vector<std::string> describeTrainerCheats(const TrainerData& d) {
    std::vector<std::string> out;
    auto place = [](const std::string& module, uint64_t offset) {
        char b[24];
        std::snprintf(b, sizeof b, "%llX", static_cast<unsigned long long>(offset));
        return module.empty() ? std::string("the fixed address ") + b : module + "+" + b;
    };
    for (const auto& c : d.cheats) {
        std::string s = "'" + c.name + "'" + (c.hotkey.empty() ? "" : " (" + c.hotkey + ")") + ": ";
        if (c.freeze) {
            const auto& f = *c.freeze;
            s += std::string(f.direction > 0 ? "keeps it from going below " : f.direction < 0 ? "keeps it from going above " : "keeps ") +
                 std::to_string(f.bytes.size()) + " byte(s) (" + hexBytes(std::vector<uint8_t>(f.bytes.begin(), f.bytes.begin() + std::min<size_t>(f.bytes.size(), 16))) +
                 (f.bytes.size() > 16 ? "..." : "") + ") at " + place(f.module, f.offset);
            if (!f.path.empty()) {
                s += ", then the pointer path";
                for (size_t i = 0; i < f.path.size(); ++i) s += (i ? ", " : " ") + signedHex(f.path[i]);
            }
        } else if (c.patch) {
            size_t bytes = 0;
            for (const auto& w : c.patch->writes) bytes += w.bytes.size();
            s += "changes " + std::to_string(bytes) + " byte(s) of code";
            for (const auto& w : c.patch->writes)
                if (w.scan >= 0) {
                    const auto& scan = c.patch->scans[static_cast<size_t>(w.scan)];
                    s += " found by a pattern in " + (scan.module.empty() ? std::string("the game's code") : scan.module);
                    break;
                } else {
                    s += " at " + place(w.module, w.offset);
                    break;
                }
            s += ", and puts them back when switched off";
        }
        out.push_back(s + ".");
    }
    return out;
}

} // namespace ce
