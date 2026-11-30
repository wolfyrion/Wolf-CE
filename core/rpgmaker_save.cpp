#include "core/rpgmaker_save.hpp"

#include <zlib.h>

#include <algorithm>
#include <cstring>
#include <map>
#include <string_view>
#include <unordered_map>

namespace ce {

namespace {

constexpr size_t kMaxFile = size_t(64) << 20;
const char kBase64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=";

// UTF-8 <-> UTF-16 code units, as a JavaScript string holds them.
std::u16string toUtf16(const std::string& s) {
    std::u16string out;
    for (size_t i = 0; i < s.size();) {
        const unsigned char c = static_cast<unsigned char>(s[i]);
        uint32_t cp = 0;
        size_t n = 0;
        if (c < 0x80) { cp = c; n = 1; }
        else if ((c >> 5) == 6) { cp = c & 0x1F; n = 2; }
        else if ((c >> 4) == 14) { cp = c & 0x0F; n = 3; }
        else if ((c >> 3) == 30) { cp = c & 0x07; n = 4; }
        else { out += u'�'; ++i; continue; }
        if (i + n > s.size()) { out += u'�'; break; }
        for (size_t k = 1; k < n; ++k) cp = (cp << 6) | (static_cast<unsigned char>(s[i + k]) & 0x3F);
        i += n;
        if (cp >= 0x10000) {
            cp -= 0x10000;
            out += static_cast<char16_t>(0xD800 + (cp >> 10));
            out += static_cast<char16_t>(0xDC00 + (cp & 0x3FF));
        } else {
            out += static_cast<char16_t>(cp);
        }
    }
    return out;
}

void appendUtf8(std::string& out, uint32_t cp) {
    if (cp < 0x80) out += static_cast<char>(cp);
    else if (cp < 0x800) { out += static_cast<char>(0xC0 | (cp >> 6)); out += static_cast<char>(0x80 | (cp & 0x3F)); }
    else if (cp < 0x10000) {
        out += static_cast<char>(0xE0 | (cp >> 12)); out += static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
        out += static_cast<char>(0x80 | (cp & 0x3F));
    } else {
        out += static_cast<char>(0xF0 | (cp >> 18)); out += static_cast<char>(0x80 | ((cp >> 12) & 0x3F));
        out += static_cast<char>(0x80 | ((cp >> 6) & 0x3F)); out += static_cast<char>(0x80 | (cp & 0x3F));
    }
}

std::string toUtf8(const std::u16string& s) {
    std::string out;
    for (size_t i = 0; i < s.size(); ++i) {
        uint32_t cp = s[i];
        if (cp >= 0xD800 && cp < 0xDC00 && i + 1 < s.size() && s[i + 1] >= 0xDC00 && s[i + 1] < 0xE000) {
            cp = 0x10000 + ((cp - 0xD800) << 10) + (s[i + 1] - 0xDC00);
            ++i;
        }
        appendUtf8(out, cp);
    }
    return out;
}

// LZString's _compress, with its bit order.
std::string lzCompress(const std::u16string& input, int bitsPerChar, const char* alphabet) {
    std::unordered_map<std::u16string, int> dictionary;
    std::unordered_map<std::u16string, bool> toCreate;
    std::u16string w;
    int enlargeIn = 2, dictSize = 3, numBits = 2;
    std::string data;
    int dataVal = 0, dataPosition = 0;
    auto bit = [&](int b) {
        dataVal = (dataVal << 1) | (b & 1);
        if (dataPosition == bitsPerChar - 1) { dataPosition = 0; data += alphabet[dataVal]; dataVal = 0; }
        else ++dataPosition;
    };
    auto bitsLow = [&](int value, int count) { for (int i = 0; i < count; ++i) { bit(value & 1); value >>= 1; } };
    auto enlarge = [&] { if (--enlargeIn == 0) { enlargeIn = 1 << numBits; ++numBits; } };
    auto emitW = [&] {
        if (toCreate.count(w)) {
            const int code = w[0];
            if (code < 256) { bitsLow(0, numBits); bitsLow(code, 8); }
            else { bitsLow(1, numBits); bitsLow(code, 16); }
            enlarge();
            toCreate.erase(w);
        } else {
            bitsLow(dictionary[w], numBits);
        }
        enlarge();
    };
    for (char16_t ch : input) {
        const std::u16string c(1, ch);
        if (!dictionary.count(c)) { dictionary[c] = dictSize++; toCreate[c] = true; }
        std::u16string wc = w + c;
        if (dictionary.count(wc)) { w = std::move(wc); continue; }
        emitW();
        dictionary[wc] = dictSize++;
        w = c;
    }
    if (!w.empty()) emitW();
    bitsLow(2, numBits);
    for (;;) {
        dataVal <<= 1;
        if (dataPosition == bitsPerChar - 1) { data += alphabet[dataVal]; break; }
        ++dataPosition;
    }
    return data;
}

// LZString's _decompress for Base64 input.
std::optional<std::u16string> lzDecompress(const std::string& input, size_t maxUnits) {
    auto valueAt = [&](size_t index) -> int {
        if (index >= input.size()) return 0;
        const char* p = std::strchr(kBase64, input[index]);
        return p && *p ? static_cast<int>(p - kBase64) : 0;
    };
    const size_t length = input.size();
    const int resetValue = 32;
    std::vector<std::u16string> dictionary = {u"\0", u"\1", u"\2"};
    int enlargeIn = 4, numBits = 3;
    int val = valueAt(0), position = resetValue;
    size_t index = 1;
    auto readBits = [&](int count) {
        int bits = 0, power = 1;
        for (int i = 0; i < count; ++i) {
            const int resb = val & position;
            position >>= 1;
            if (position == 0) { position = resetValue; val = valueAt(index++); }
            bits |= (resb > 0 ? 1 : 0) * power;
            power <<= 1;
        }
        return bits;
    };
    std::u16string c;
    switch (readBits(2)) {
        case 0: c = std::u16string(1, static_cast<char16_t>(readBits(8))); break;
        case 1: c = std::u16string(1, static_cast<char16_t>(readBits(16))); break;
        case 2: return std::u16string();
        default: return std::nullopt;
    }
    dictionary.push_back(c);
    std::u16string w = c, result = c;
    for (;;) {
        if (index > length) return std::nullopt;
        if (numBits > 30) return std::nullopt;
        int code = readBits(numBits);
        switch (code) {
            case 0:
                dictionary.emplace_back(1, static_cast<char16_t>(readBits(8)));
                code = static_cast<int>(dictionary.size()) - 1;
                --enlargeIn;
                break;
            case 1:
                dictionary.emplace_back(1, static_cast<char16_t>(readBits(16)));
                code = static_cast<int>(dictionary.size()) - 1;
                --enlargeIn;
                break;
            case 2:
                return result;
            default:
                break;
        }
        if (enlargeIn == 0) { enlargeIn = 1 << numBits; ++numBits; }
        std::u16string entry;
        if (static_cast<size_t>(code) < dictionary.size()) entry = dictionary[static_cast<size_t>(code)];
        else if (static_cast<size_t>(code) == dictionary.size()) entry = w + w[0];
        else return std::nullopt;
        result += entry;
        if (result.size() > maxUnits) return std::nullopt;
        dictionary.push_back(w + entry[0]);
        --enlargeIn;
        w = std::move(entry);
        if (enlargeIn == 0) { enlargeIn = 1 << numBits; ++numBits; }
    }
}

std::optional<std::string> inflate(const std::string& bytes, size_t maxSize) {
    z_stream z{};
    if (inflateInit(&z) != Z_OK) return std::nullopt;
    z.next_in = reinterpret_cast<Bytef*>(const_cast<char*>(bytes.data()));
    z.avail_in = static_cast<uInt>(bytes.size());
    std::string out;
    char buffer[65536];
    int rc = Z_OK;
    while (rc == Z_OK) {
        z.next_out = reinterpret_cast<Bytef*>(buffer);
        z.avail_out = sizeof buffer;
        rc = ::inflate(&z, Z_NO_FLUSH);
        out.append(buffer, sizeof buffer - z.avail_out);
        if (out.size() > maxSize) { rc = Z_MEM_ERROR; break; }
    }
    inflateEnd(&z);
    if (rc != Z_STREAM_END) return std::nullopt;
    return out;
}

std::string deflateLevel1(const std::string& bytes) {
    uLongf size = compressBound(static_cast<uLong>(bytes.size()));
    std::string out(size, '\0');
    if (compress2(reinterpret_cast<Bytef*>(out.data()), &size, reinterpret_cast<const Bytef*>(bytes.data()),
                  static_cast<uLong>(bytes.size()), 1) != Z_OK)
        return {};
    out.resize(size);
    return out;
}

// A "binary string" file (each code point one byte) back to its bytes; nothing
// when a code point is above 0xFF or the UTF-8 is broken.
std::optional<std::string> binaryStringBytes(const std::string& utf8) {
    std::string out;
    for (size_t i = 0; i < utf8.size();) {
        const unsigned char c = static_cast<unsigned char>(utf8[i]);
        if (c < 0x80) { out += static_cast<char>(c); ++i; continue; }
        if ((c >> 5) != 6 || i + 1 >= utf8.size()) return std::nullopt;
        const uint32_t cp = ((c & 0x1F) << 6) | (static_cast<unsigned char>(utf8[i + 1]) & 0x3F);
        if (cp > 0xFF) return std::nullopt;
        out += static_cast<char>(cp);
        i += 2;
    }
    return out;
}

std::string bytesAsBinaryString(const std::string& bytes) {
    std::string out;
    for (unsigned char c : bytes) appendUtf8(out, c);
    return out;
}

std::string trimmed(const std::string& s) {
    size_t a = 0, b = s.size();
    while (a < b && std::isspace(static_cast<unsigned char>(s[a]))) ++a;
    while (b > a && std::isspace(static_cast<unsigned char>(s[b - 1]))) --b;
    return s.substr(a, b - a);
}

std::optional<int64_t> asInt(const json::Value* v) {
    if (!v || !v->isNumber()) return std::nullopt;
    try {
        size_t used = 0;
        const long long n = std::stoll(v->stringValue, &used);
        if (used != v->stringValue.size()) return std::nullopt;
        return n;
    } catch (...) { return std::nullopt; }
}

const json::Value* member(const json::Value* v, const char* key) { return v ? v->get(key) : nullptr; }

// A JsonEx array: a JSON array, or an object holding one as "@a".
const json::Value* arrayOf(const json::Value* v) {
    if (!v) return nullptr;
    if (v->isArray()) return v;
    if (auto* a = v->get("@a"); a && a->isArray()) return a;
    return nullptr;
}

std::vector<std::pair<int, int64_t>> counts(const json::Value* v) {
    std::vector<std::pair<int, int64_t>> out;
    if (!v || !v->isObject()) return out;
    for (const auto& key : v->objectOrder) {
        if (key.empty() || key[0] == '@') continue;
        auto n = asInt(v->get(key));
        int id = 0;
        try { id = std::stoi(key); } catch (...) { continue; }
        if (n) out.emplace_back(id, *n);
    }
    return out;
}

bool isIndex(const std::string& s) {
    return !s.empty() && s.size() < 10 && std::all_of(s.begin(), s.end(), [](char c) { return c >= '0' && c <= '9'; });
}

}  // namespace

std::string lzStringCompressToBase64(const std::string& utf8) {
    std::string out = lzCompress(toUtf16(utf8), 6, kBase64);
    switch (out.size() % 4) {
        case 1: out += "==="; break;
        case 2: out += "=="; break;
        case 3: out += "="; break;
        default: break;
    }
    return out;
}

std::optional<std::string> lzStringDecompressFromBase64(const std::string& base64, size_t maxSize) {
    if (base64.empty()) return std::string();
    auto units = lzDecompress(base64, maxSize);
    if (!units) return std::nullopt;
    return toUtf8(*units);
}

std::optional<RpgMakerSave> parseRpgMakerSave(const std::string& bytes, std::string* error) {
    auto fail = [&](const char* why) -> std::optional<RpgMakerSave> { if (error) *error = why; return std::nullopt; };
    if (bytes.size() > kMaxFile) return fail("the file is larger than 64 MiB");
    RpgMakerSave save;
    std::optional<std::string> text;
    if (!bytes.empty() && static_cast<unsigned char>(bytes[0]) == 0x78) {
        if ((text = inflate(bytes, kMaxFile))) save.format = RpgMakerSaveFormat::MZRawZlib;
    }
    if (!text) {
        if (auto raw = binaryStringBytes(bytes); raw && !raw->empty() && static_cast<unsigned char>((*raw)[0]) == 0x78)
            if ((text = inflate(*raw, kMaxFile))) save.format = RpgMakerSaveFormat::MZ;
    }
    if (!text) {
        const std::string line = trimmed(bytes);
        if (!line.empty() && line.find_first_not_of(kBase64) == std::string::npos)
            if ((text = lzStringDecompressFromBase64(line, kMaxFile))) save.format = RpgMakerSaveFormat::MV;
    }
    if (!text || text->empty()) return fail("not an RPG Maker MV (.rpgsave) or MZ (.rmmzsave) save");
    if (!json::parse(*text, save.contents) || !save.contents.isObject()) return fail("the save's contents are not JSON");
    return save;
}

std::string writeRpgMakerSave(const RpgMakerSave& save) {
    const std::string text = json::dump(save.contents);
    switch (save.format) {
        case RpgMakerSaveFormat::MV: return lzStringCompressToBase64(text);
        case RpgMakerSaveFormat::MZ: return bytesAsBinaryString(deflateLevel1(text));
        case RpgMakerSaveFormat::MZRawZlib: return deflateLevel1(text);
    }
    return {};
}

RpgMakerSummary summarizeRpgMakerSave(const RpgMakerSave& save) {
    RpgMakerSummary s;
    const json::Value& c = save.contents;
    const json::Value* party = c.get("party");
    s.gold = asInt(member(party, "_gold"));
    s.items = counts(member(party, "_items"));
    s.weapons = counts(member(party, "_weapons"));
    s.armors = counts(member(party, "_armors"));
    s.steps = asInt(member(party, "_steps"));
    if (auto* members = arrayOf(member(party, "_actors")))
        for (const auto& m : members->arrayValue) if (auto id = asInt(&m)) s.partyMembers.push_back(static_cast<int>(*id));
    if (auto* actors = arrayOf(member(c.get("actors"), "_data"))) {
        for (size_t i = 0; i < actors->arrayValue.size(); ++i) {
            const json::Value& a = actors->arrayValue[i];
            if (!a.isObject()) continue;
            RpgMakerActor actor;
            actor.id = static_cast<int>(asInt(a.get("_actorId")).value_or(static_cast<int64_t>(i)));
            actor.name = a.getString("_name").value_or("");
            actor.level = asInt(a.get("_level")).value_or(0);
            actor.hp = asInt(a.get("_hp")).value_or(0);
            actor.mp = asInt(a.get("_mp")).value_or(0);
            actor.tp = asInt(a.get("_tp")).value_or(0);
            s.actors.push_back(std::move(actor));
        }
    }
    if (auto* vars = arrayOf(member(c.get("variables"), "_data")))
        for (size_t i = 0; i < vars->arrayValue.size(); ++i) {
            const auto& v = vars->arrayValue[i];
            if (v.isNull() || (v.isNumber() && v.stringValue == "0")) continue;
            s.variables.emplace_back(static_cast<int>(i), json::dump(v));
        }
    if (auto* switches = arrayOf(member(c.get("switches"), "_data")))
        for (size_t i = 0; i < switches->arrayValue.size(); ++i)
            if (switches->arrayValue[i].isBool() && switches->arrayValue[i].boolValue) s.switchesOn.push_back(static_cast<int>(i));
    s.mapId = asInt(member(c.get("map"), "_mapId"));
    s.playerX = asInt(member(c.get("player"), "_x"));
    s.playerY = asInt(member(c.get("player"), "_y"));
    s.playtimeFrames = asInt(member(c.get("system"), "_framesOnSave"));
    return s;
}

namespace {
std::vector<std::string> splitPath(const std::string& path) {
    std::vector<std::string> parts;
    size_t at = 0;
    while (at <= path.size()) {
        const size_t dot = path.find('.', at);
        parts.push_back(path.substr(at, dot == std::string::npos ? std::string::npos : dot - at));
        if (dot == std::string::npos) break;
        at = dot + 1;
    }
    return parts;
}

json::Value* step(json::Value* v, const std::string& part) {
    if (!v) return nullptr;
    if (v->isObject()) {
        auto it = v->objectValue.find(part);
        if (it != v->objectValue.end()) return &it->second;
        if (auto a = v->objectValue.find("@a"); a != v->objectValue.end() && a->second.isArray()) v = &a->second;
        else return nullptr;
    }
    if (v->isArray() && isIndex(part)) {
        const size_t i = std::stoul(part);
        return i < v->arrayValue.size() ? &v->arrayValue[i] : nullptr;
    }
    return nullptr;
}
}  // namespace

const json::Value* rpgMakerValue(const RpgMakerSave& save, const std::string& path) {
    json::Value* v = const_cast<json::Value*>(&save.contents);
    for (const auto& part : splitPath(path)) if (!(v = step(v, part))) return nullptr;
    return v;
}

bool setRpgMakerValue(RpgMakerSave& save, const std::string& path, const std::string& jsonText, std::string* error) {
    auto fail = [&](const std::string& why) { if (error) *error = why; return false; };
    json::Value value;
    if (!json::parse(jsonText, value)) return fail("not a JSON value: " + jsonText);
    auto parts = splitPath(path);
    if (parts.empty() || parts.back().empty()) return fail("no path");
    const std::string last = parts.back();
    parts.pop_back();
    json::Value* container = &save.contents;
    for (const auto& part : parts) if (!(container = step(container, part))) return fail("no value at " + part + " in " + path);
    if (container->isObject()) {
        if (auto a = container->objectValue.find("@a"); a != container->objectValue.end() && a->second.isArray() && isIndex(last))
            container = &a->second;
        else { container->set(last, std::move(value)); return true; }
    }
    if (!container->isArray() || !isIndex(last)) return fail("not an array index or member: " + last);
    const size_t i = std::stoul(last);
    if (i > 100000) return fail("index too large: " + last);
    while (container->arrayValue.size() <= i) container->arrayValue.push_back(json::Value());
    container->arrayValue[i] = std::move(value);
    return true;
}

}  // namespace ce
