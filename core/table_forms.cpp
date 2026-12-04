#include "core/table_forms.hpp"

#include "core/table_files.hpp"
#include "third_party/tinyxml2/tinyxml2.h"

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <cstdlib>
#include <unordered_set>
#include <vector>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstring>

namespace ce {

std::vector<TableForm> tableFormsFromXml(const std::string& rawFormsXml) {
    std::vector<TableForm> forms;
    if (rawFormsXml.find('<') == std::string::npos) return forms;
    tinyxml2::XMLDocument doc;
    const std::string wrapped = "<Forms>" + rawFormsXml + "</Forms>";
    if (doc.Parse(wrapped.c_str(), wrapped.size()) != tinyxml2::XML_SUCCESS) return forms;
    for (auto* form = doc.RootElement()->FirstChildElement(); form; form = form->NextSiblingElement()) {
        TableForm f;
        f.name = form->Name();
        if (const char* cls = form->Attribute("Class")) f.className = cls;
        if (const char* encoding = form->Attribute("Encoding")) f.encoding = encoding;
        if (const char* text = form->GetText()) f.text = text;
        forms.push_back(std::move(f));
    }
    return forms;
}

namespace {

// The value kinds of a Lazarus (Free Pascal) form stream, TValueType.
enum : uint8_t {
    vaNull, vaList, vaInt8, vaInt16, vaInt32, vaExtended, vaString, vaIdent, vaFalse, vaTrue, vaBinary,
    vaSet, vaLString, vaNil, vaCollection, vaSingle, vaCurrency, vaDate, vaWString, vaInt64,
    vaUTF8String, vaUString, vaQWord
};

constexpr int kMaxDepth = 64;

class FormReader {
public:
    FormReader(const std::string& s, size_t maxText) : s_(s), maxText_(maxText) {}

    bool run(std::string& out, std::string& error) {
        if (s_.compare(0, 4, "TPF0") != 0) { error = "not a form stream (no TPF0)"; return false; }
        at_ = 4;
        if (!object(0) || !fail_.empty()) { error = fail_.empty() ? "the form stream is damaged" : fail_; return false; }
        out = std::move(out_);
        return true;
    }

private:
    const std::string& s_;
    size_t maxText_;
    size_t at_ = 0;
    std::string out_, fail_;

    bool bad(const char* why) { if (fail_.empty()) fail_ = why; return false; }
    bool have(size_t n) const { return n <= s_.size() - at_; }
    bool emit(const std::string& text) {
        if (out_.size() + text.size() > maxText_) return bad("the form's text is too large");
        out_ += text;
        return true;
    }
    bool byte(uint8_t& v) { if (!have(1)) return bad("the form stream ends early"); v = static_cast<uint8_t>(s_[at_++]); return true; }
    bool peek(uint8_t& v) { if (!have(1)) return bad("the form stream ends early"); v = static_cast<uint8_t>(s_[at_]); return true; }
    bool little(int bytes, uint64_t& v) {
        if (!have(static_cast<size_t>(bytes))) return bad("the form stream ends early");
        v = 0;
        for (int i = bytes - 1; i >= 0; --i) v = v << 8 | static_cast<uint8_t>(s_[at_ + static_cast<size_t>(i)]);
        at_ += static_cast<size_t>(bytes);
        return true;
    }
    bool shortString(std::string& v) {
        uint8_t n = 0;
        if (!byte(n)) return false;
        if (!have(n)) return bad("the form stream ends early");
        v.assign(s_, at_, n);
        at_ += n;
        return true;
    }
    bool longBytes(size_t unit, std::string& v) {
        uint64_t n = 0;
        if (!little(4, n)) return false;
        if (n > (s_.size() - at_) / unit) return bad("a text in the form is longer than the stream");
        v.assign(s_, at_, n * unit);
        at_ += n * unit;
        return true;
    }

    static std::string utf16ToUtf8(const std::string& bytes) {
        std::string out;
        for (size_t i = 0; i + 1 < bytes.size(); i += 2) {
            uint32_t c = static_cast<uint8_t>(bytes[i]) | static_cast<uint8_t>(bytes[i + 1]) << 8;
            if (c >= 0xD800 && c < 0xDC00 && i + 3 < bytes.size()) {
                const uint32_t low = static_cast<uint8_t>(bytes[i + 2]) | static_cast<uint8_t>(bytes[i + 3]) << 8;
                if (low >= 0xDC00 && low < 0xE000) { c = 0x10000 + ((c - 0xD800) << 10) + (low - 0xDC00); i += 2; }
            }
            if (c >= 0xD800 && c < 0xE000) c = 0xFFFD;
            if (c < 0x80) out += static_cast<char>(c);
            else if (c < 0x800) { out += static_cast<char>(0xC0 | c >> 6); out += static_cast<char>(0x80 | (c & 0x3F)); }
            else if (c < 0x10000) {
                out += static_cast<char>(0xE0 | c >> 12); out += static_cast<char>(0x80 | (c >> 6 & 0x3F));
                out += static_cast<char>(0x80 | (c & 0x3F));
            } else {
                out += static_cast<char>(0xF0 | c >> 18); out += static_cast<char>(0x80 | (c >> 12 & 0x3F));
                out += static_cast<char>(0x80 | (c >> 6 & 0x3F)); out += static_cast<char>(0x80 | (c & 0x3F));
            }
        }
        return out;
    }
    // 'text' with '' for a quote and #nn for control characters.
    static std::string quoted(const std::string& text) {
        if (text.empty()) return "''";
        std::string out;
        bool open = false;
        for (unsigned char c : text) {
            if (c < 32 || c == 127) {
                if (open) { out += '\''; open = false; }
                out += '#' + std::to_string(c);
                continue;
            }
            if (!open) { out += '\''; open = true; }
            out += static_cast<char>(c);
            if (c == '\'') out += '\'';
        }
        if (open) out += '\'';
        return out;
    }
    static std::string number(double v) {
        if (!std::isfinite(v)) return "0";
        char text[40];
        std::snprintf(text, sizeof text, "%.17g", v);
        return text;
    }
    // An 80-bit x87 extended number (the stream's vaExtended).
    static double extended(const std::string& s, size_t at) {
        uint64_t mantissa = 0;
        for (int i = 7; i >= 0; --i) mantissa = mantissa << 8 | static_cast<uint8_t>(s[at + static_cast<size_t>(i)]);
        const unsigned top = static_cast<uint8_t>(s[at + 8]) | static_cast<uint8_t>(s[at + 9]) << 8;
        const int exponent = static_cast<int>(top & 0x7FFF);
        if (exponent == 0x7FFF) return 0;
        const double v = std::ldexp(static_cast<double>(mantissa), exponent - 16383 - 63);
        return (top & 0x8000) ? -v : v;
    }

    bool integer(uint8_t kind, std::string& text) {
        uint64_t v = 0;
        switch (kind) {
        case vaInt8: if (!little(1, v)) return false; text = std::to_string(static_cast<int8_t>(v)); return true;
        case vaInt16: if (!little(2, v)) return false; text = std::to_string(static_cast<int16_t>(v)); return true;
        case vaInt32: if (!little(4, v)) return false; text = std::to_string(static_cast<int32_t>(v)); return true;
        default: return bad("expected a number in the form stream");
        }
    }

    bool value(int depth, const std::string& indent) {
        if (depth > kMaxDepth) return bad("the form is nested too deeply");
        uint8_t kind = 0;
        if (!byte(kind)) return false;
        uint64_t v = 0;
        std::string text;
        switch (kind) {
        case vaNull: return emit("nil");
        case vaList: {
            if (!emit("(")) return false;
            while (true) {
                uint8_t next = 0;
                if (!peek(next)) return false;
                if (next == vaNull) { ++at_; break; }
                if (!emit("\n" + indent + "  ") || !value(depth + 1, indent + "  ")) return false;
            }
            return emit(")");
        }
        case vaInt8: case vaInt16: case vaInt32:
            return integer(kind, text) && emit(text);
        case vaExtended:
            if (!have(10)) return bad("the form stream ends early");
            text = number(extended(s_, at_));
            at_ += 10;
            return emit(text);
        case vaSingle: {
            if (!little(4, v)) return false;
            float f;
            const uint32_t bits = static_cast<uint32_t>(v);
            std::memcpy(&f, &bits, 4);
            return emit(number(f));
        }
        case vaCurrency: case vaDate: {
            if (!little(8, v)) return false;
            if (kind == vaCurrency) return emit(number(static_cast<double>(static_cast<int64_t>(v)) / 10000.0));
            double d;
            std::memcpy(&d, &v, 8);
            return emit(number(d));
        }
        case vaInt64: if (!little(8, v)) return false; return emit(std::to_string(static_cast<int64_t>(v)));
        case vaQWord: if (!little(8, v)) return false; return emit(std::to_string(v));
        case vaString: return shortString(text) && emit(quoted(text));
        case vaLString: case vaUTF8String: return longBytes(1, text) && emit(quoted(text));
        case vaWString: case vaUString: return longBytes(2, text) && emit(quoted(utf16ToUtf8(text)));
        case vaIdent:
            if (!shortString(text)) return false;
            for (char c : text)
                if (!(std::isalnum(static_cast<unsigned char>(c)) || c == '_' || c == '.')) return bad("an identifier in the form has other characters");
            if (!text.empty() && std::isdigit(static_cast<unsigned char>(text[0]))) return bad("an identifier in the form starts with a digit");
            return emit(text.empty() ? "nil" : text);
        case vaFalse: return emit("False");
        case vaTrue: return emit("True");
        case vaNil: return emit("nil");
        case vaBinary: {
            if (!longBytes(1, text)) return false;
            static const char hex[] = "0123456789ABCDEF";
            std::string out;
            out.reserve(text.size() * 2 + 2);
            out += '{';
            for (unsigned char c : text) { out += hex[c >> 4]; out += hex[c & 15]; }
            out += '}';
            return emit(out);
        }
        case vaSet: {
            std::string out = "[";
            for (bool first = true;; first = false) {
                if (!shortString(text)) return false;
                if (text.empty()) break;
                for (char c : text)
                    if (!(std::isalnum(static_cast<unsigned char>(c)) || c == '_')) return bad("a set in the form holds a value that is not a name");
                if (!first) out += ", ";
                out += text;
            }
            return emit(out + "]");
        }
        case vaCollection: {
            if (!emit("<")) return false;
            while (true) {
                uint8_t next = 0;
                if (!peek(next)) return false;
                if (next == vaNull) { ++at_; break; }
                if (next == vaInt8 || next == vaInt16 || next == vaInt32) {   // the item's order: not kept
                    ++at_;
                    if (!integer(next, text)) return false;
                }
                if (!byte(next)) return false;
                if (next != vaList) return bad("a collection item in the form has no property list");
                if (!emit("\n" + indent + "  item") || !properties(depth + 1, indent + "    ")) return false;
                if (!emit("\n" + indent + "  end")) return false;
            }
            return emit(">");
        }
        default: return bad("unknown value in the form stream");
        }
    }

    // name = value lines until an empty name.
    bool properties(int depth, const std::string& indent) {
        while (true) {
            std::string name;
            if (!shortString(name)) return false;
            if (name.empty()) return true;
            for (char c : name)
                if (!(std::isalnum(static_cast<unsigned char>(c)) || c == '_' || c == '.')) return bad("a property name in the form has other characters");
            if (!emit("\n" + indent + name + " = ") || !value(depth + 1, indent)) return false;
        }
    }

    bool object(int depth) {
        if (depth > kMaxDepth) return bad("the form is nested too deeply");
        const std::string indent(static_cast<size_t>(depth) * 2, ' ');
        uint8_t flags = 0;
        std::string position;
        if (!peek(flags)) return false;
        if ((flags & 0xF0) == 0xF0) {
            ++at_;
            if (flags & 2) {   // ffChildPos: the child's position in its parent
                uint8_t kind = 0;
                if (!byte(kind) || !integer(kind, position)) return false;
                position = " [" + position + "]";
            }
        } else {
            flags = 0;
        }
        std::string cls, name;
        if (!shortString(cls) || !shortString(name)) return false;
        for (const std::string* word : {&cls, &name})
            for (char c : *word)
                if (!(std::isalnum(static_cast<unsigned char>(c)) || c == '_')) return bad("a name in the form has other characters");
        if (cls.empty()) return bad("an object in the form has no class");
        const char* kind = (flags & 1) ? "inherited " : (flags & 4) ? "inline " : "object ";
        if (!emit((depth ? "\n" : "") + indent + kind + name + ": " + cls + position)) return false;
        if (!properties(depth, indent + "  ")) return false;
        while (true) {
            uint8_t next = 0;
            if (!peek(next)) return false;
            if (next == 0) { ++at_; break; }
            if (!object(depth + 1)) return false;
        }
        return emit("\n" + indent + "end" + (depth ? "" : "\n"));
    }
};

} // namespace

std::optional<std::string> formStreamToText(const std::string& stream, std::string* error, size_t maxText) {
    std::string out, why;
    if (!FormReader(stream, maxText).run(out, why)) {
        if (error) *error = why;
        return std::nullopt;
    }
    return out;
}

std::optional<std::string> tableFormText(const TableForm& form, std::string* error) {
    if (!form.encoding.empty() && form.encoding != "Ascii85") {
        if (error) *error = "the form's encoding " + form.encoding + " is not known";
        return std::nullopt;
    }
    if (form.encoding.empty()) {
        // Tables of Cheat Engine 5 and 6 kept a form as XML elements.
        if (error) *error = "the form is in the old XML layout of Cheat Engine 5 and 6, which is not read";
        return std::nullopt;
    }
    const auto stream = decodeTableFile({form.name, form.encoding, form.text});
    if (!stream) {
        if (error) *error = "the form's data cannot be decoded";
        return std::nullopt;
    }
    return formStreamToText(*stream, error);
}

// ── Lazarus form text to the binary form stream ──

namespace {

struct LfmValue;
using LfmProperties = std::vector<std::pair<std::string, LfmValue>>;
struct LfmValue {
    enum Kind { Int, Float, Str, Ident, True, False, Nil, Set, List, Binary, Collection } kind = Nil;
    int64_t integer = 0;
    bool qword = false;                  // integer holds a number above INT64_MAX (vaQWord)
    double number = 0;
    std::string text;                    // Str and Ident, or Binary's bytes
    std::vector<std::string> set;
    std::vector<LfmValue> list;
    std::vector<LfmProperties> items;    // a collection's items
};
struct LfmNode {
    uint8_t flags = 0;                   // 1 inherited, 2 a child position, 4 inline
    int64_t position = 0;
    std::string name, cls;
    LfmProperties properties;
    std::vector<LfmNode> children;
};

class LfmTextParser {
public:
    explicit LfmTextParser(const std::string& s) : s_(s) {}

    bool run(LfmNode& root, std::string& error) {
        const bool ok = object(root, 0);
        skip();
        if (ok && at_ < s_.size()) bad("text after the form's last end");
        if (!fail_.empty()) {
            error = fail_ + " (line " + std::to_string(line()) + ")";
            return false;
        }
        return true;
    }

private:
    const std::string& s_;
    size_t at_ = 0;
    std::string fail_;

    bool bad(const std::string& why) { if (fail_.empty()) fail_ = why; return false; }
    size_t line() const { return 1 + static_cast<size_t>(std::count(s_.begin(), s_.begin() + static_cast<std::ptrdiff_t>(std::min(at_, s_.size())), '\n')); }
    void skip() { while (at_ < s_.size() && std::isspace(static_cast<unsigned char>(s_[at_]))) ++at_; }
    bool peekChar(char c) { skip(); return at_ < s_.size() && s_[at_] == c; }
    bool expect(char c) {
        if (!peekChar(c)) return bad(std::string("expected '") + c + "'");
        ++at_;
        return true;
    }
    static bool wordChar(char c, bool dots) { return std::isalnum(static_cast<unsigned char>(c)) || c == '_' || (dots && c == '.'); }
    std::string word(bool dots) {
        skip();
        const size_t start = at_;
        while (at_ < s_.size() && wordChar(s_[at_], dots)) ++at_;
        return s_.substr(start, at_ - start);
    }
    static bool same(const std::string& a, const char* b) {
        if (a.size() != std::strlen(b)) return false;
        for (size_t i = 0; i < a.size(); ++i)
            if (std::tolower(static_cast<unsigned char>(a[i])) != b[i]) return false;
        return true;
    }
    static void utf8(uint32_t c, std::string& out) {
        if (c < 0x80) out += static_cast<char>(c);
        else if (c < 0x800) { out += static_cast<char>(0xC0 | c >> 6); out += static_cast<char>(0x80 | (c & 0x3F)); }
        else if (c < 0x10000) {
            out += static_cast<char>(0xE0 | c >> 12); out += static_cast<char>(0x80 | (c >> 6 & 0x3F));
            out += static_cast<char>(0x80 | (c & 0x3F));
        } else {
            out += static_cast<char>(0xF0 | c >> 18); out += static_cast<char>(0x80 | (c >> 12 & 0x3F));
            out += static_cast<char>(0x80 | (c >> 6 & 0x3F)); out += static_cast<char>(0x80 | (c & 0x3F));
        }
    }
    // 'text' pieces and #nn characters, joined by + across lines.
    bool string(std::string& out) {
        while (true) {
            skip();
            if (at_ < s_.size() && s_[at_] == '\'') {
                ++at_;
                while (true) {
                    if (at_ >= s_.size() || s_[at_] == '\n') return bad("a text in the form is not closed");
                    if (s_[at_] == '\'') {
                        if (at_ + 1 < s_.size() && s_[at_ + 1] == '\'') { out += '\''; at_ += 2; continue; }
                        ++at_;
                        break;
                    }
                    out += s_[at_++];
                }
            } else if (at_ < s_.size() && s_[at_] == '#') {
                ++at_;
                uint32_t c = 0;
                size_t digits = 0;
                while (at_ < s_.size() && std::isdigit(static_cast<unsigned char>(s_[at_])) && digits < 8) {
                    c = c * 10 + static_cast<uint32_t>(s_[at_++] - '0');
                    ++digits;
                }
                if (!digits || c > 0x10FFFF) return bad("a #character in the form is not a number");
                if (c < 256 && c < 0x80) out += static_cast<char>(c);
                else utf8(c, out);
            } else {
                return true;
            }
            // 'a'#13'b' joins directly; across lines a + joins. Without
            // either the text ends (the next item of a list follows).
            if (at_ < s_.size() && (s_[at_] == '\'' || s_[at_] == '#')) continue;
            const size_t end = at_;
            skip();
            if (at_ < s_.size() && s_[at_] == '+') {
                ++at_;
                skip();
                if (at_ >= s_.size() || (s_[at_] != '\'' && s_[at_] != '#')) return bad("a + in the form is not followed by a text");
            } else {
                at_ = end;
                return true;
            }
        }
    }
    bool number(LfmValue& v) {
        skip();
        const size_t start = at_;
        if (at_ < s_.size() && (s_[at_] == '-' || s_[at_] == '+')) ++at_;
        if (at_ < s_.size() && s_[at_] == '$') {
            ++at_;
            const size_t digits = at_;
            while (at_ < s_.size() && std::isxdigit(static_cast<unsigned char>(s_[at_]))) ++at_;
            if (at_ == digits || at_ - digits > 16) return bad("a hexadecimal number in the form is not valid");
            const uint64_t u = std::stoull(s_.substr(digits, at_ - digits), nullptr, 16);
            v.kind = LfmValue::Int;
            v.integer = s_[start] == '-' ? -static_cast<int64_t>(u) : static_cast<int64_t>(u);
            return true;
        }
        bool real = false;
        while (at_ < s_.size()) {
            const char c = s_[at_];
            if (std::isdigit(static_cast<unsigned char>(c))) { ++at_; continue; }
            if (c == '.' || c == 'e' || c == 'E') { real = true; ++at_; continue; }
            if ((c == '-' || c == '+') && real && (s_[at_ - 1] == 'e' || s_[at_ - 1] == 'E')) { ++at_; continue; }
            break;
        }
        const std::string text = s_.substr(start, at_ - start);
        if (text.empty() || text == "-" || text == "+") return bad("expected a value");
        errno = 0;
        char* end = nullptr;
        if (real) {
            v.kind = LfmValue::Float;
            v.number = std::strtod(text.c_str(), &end);
            if (errno == ERANGE) errno = 0;   // a tiny or huge number: kept as near as it goes
        } else {
            v.kind = LfmValue::Int;
            v.integer = std::strtoll(text.c_str(), &end, 10);
            if (errno == ERANGE && text[0] != '-') {   // above INT64_MAX: a QWord
                errno = 0;
                v.integer = static_cast<int64_t>(std::strtoull(text.c_str(), &end, 10));
                v.qword = true;
            }
        }
        if (errno || !end || *end) return bad("a number in the form is not valid");
        return true;
    }
    bool properties(LfmProperties& out, int depth) {
        if (depth > kMaxDepth) return bad("the form is nested too deeply");
        // name = value lines until a word that is not followed by '='.
        while (true) {
            skip();
            const size_t back = at_;
            const std::string name = word(true);
            if (name.empty()) return true;
            if (!peekChar('=')) { at_ = back; return true; }
            ++at_;
            if (name.size() > 255) return bad("a property name in the form is too long");
            LfmValue v;
            if (!value(v, depth + 1)) return false;
            out.emplace_back(name, std::move(v));
        }
    }
    bool value(LfmValue& v, int depth) {
        if (depth > kMaxDepth) return bad("the form is nested too deeply");
        skip();
        if (at_ >= s_.size()) return bad("the form ends early");
        const char c = s_[at_];
        if (c == '\'' || c == '#') { v.kind = LfmValue::Str; return string(v.text); }
        if (c == '[') {
            ++at_;
            v.kind = LfmValue::Set;
            if (peekChar(']')) { ++at_; return true; }
            while (true) {
                const std::string item = word(false);
                if (item.empty() || item.size() > 255) return bad("a set in the form holds a value that is not a name");
                v.set.push_back(item);
                if (peekChar(',')) { ++at_; continue; }
                return expect(']');
            }
        }
        if (c == '(') {
            ++at_;
            v.kind = LfmValue::List;
            while (!peekChar(')')) {
                if (at_ >= s_.size()) return bad("a list in the form is not closed");
                LfmValue item;
                if (!value(item, depth + 1)) return false;
                v.list.push_back(std::move(item));
            }
            ++at_;
            return true;
        }
        if (c == '{') {
            ++at_;
            v.kind = LfmValue::Binary;
            int half = -1;
            while (true) {
                skip();
                if (at_ >= s_.size()) return bad("binary data in the form is not closed");
                const char h = s_[at_++];
                if (h == '}') break;
                if (!std::isxdigit(static_cast<unsigned char>(h))) return bad("binary data in the form is not hexadecimal");
                const int nibble = std::isdigit(static_cast<unsigned char>(h)) ? h - '0' : std::tolower(static_cast<unsigned char>(h)) - 'a' + 10;
                if (half < 0) half = nibble;
                else { v.text += static_cast<char>(half << 4 | nibble); half = -1; }
            }
            if (half >= 0) return bad("binary data in the form has an odd number of digits");
            return true;
        }
        if (c == '<') {
            ++at_;
            v.kind = LfmValue::Collection;
            while (!peekChar('>')) {
                const std::string item = word(false);
                if (!same(item, "item")) return bad("expected item in a collection");
                if (peekChar('[')) { LfmValue order; ++at_; if (!number(order) || !expect(']')) return false; }
                LfmProperties props;
                if (!properties(props, depth + 1)) return false;
                if (!same(word(false), "end")) return bad("expected end after a collection item");
                v.items.push_back(std::move(props));
            }
            ++at_;
            return true;
        }
        if (std::isdigit(static_cast<unsigned char>(c)) || c == '-' || c == '+' || c == '$') return number(v);
        const std::string ident = word(true);
        if (ident.empty()) return bad(std::string("unexpected '") + c + "' in the form");
        if (ident.size() > 255) return bad("a name in the form is too long");
        if (same(ident, "true")) v.kind = LfmValue::True;
        else if (same(ident, "false")) v.kind = LfmValue::False;
        else if (same(ident, "nil")) v.kind = LfmValue::Nil;
        else { v.kind = LfmValue::Ident; v.text = ident; }
        return true;
    }
    bool object(LfmNode& node, int depth) {
        if (depth > kMaxDepth) return bad("the form is nested too deeply");
        const std::string kind = word(false);
        if (same(kind, "inherited")) node.flags = 1;
        else if (same(kind, "inline")) node.flags = 4;
        else if (!same(kind, "object")) return bad("expected object");
        node.name = word(false);
        if (peekChar(':')) { ++at_; node.cls = word(false); }
        else { node.cls = node.name; node.name.clear(); }   // object TClass (no name)
        if (node.cls.empty()) return bad("an object in the form has no class");
        if (node.cls.size() > 255 || node.name.size() > 255) return bad("a name in the form is too long");
        if (peekChar('[')) {
            ++at_;
            LfmValue position;
            if (!number(position) || position.kind != LfmValue::Int || !expect(']')) return bad("a child position in the form is not a number");
            node.flags |= 2;
            node.position = position.integer;
        }
        if (!properties(node.properties, depth)) return false;
        while (true) {
            skip();
            const size_t back = at_;
            const std::string next = word(false);
            if (same(next, "end")) return true;
            if (next.empty()) return bad("expected end");
            at_ = back;
            node.children.emplace_back();
            if (!object(node.children.back(), depth + 1)) return false;
        }
    }
};

class FormWriter {
public:
    explicit FormWriter(size_t max) : max_(max) {}
    bool run(const LfmNode& root, std::string& out, std::string& error) {
        out_ = "TPF0";
        object(root);
        if (!fail_.empty()) { error = fail_; return false; }
        out = std::move(out_);
        return true;
    }

private:
    size_t max_;
    std::string out_, fail_;

    void put(const std::string& bytes) {
        if (!fail_.empty()) return;
        if (out_.size() + bytes.size() > max_) { fail_ = "the form stream is too large"; return; }
        out_ += bytes;
    }
    void byte(uint8_t b) { put(std::string(1, static_cast<char>(b))); }
    void little(uint64_t v, int bytes) {
        std::string b;
        for (int i = 0; i < bytes; ++i) b += static_cast<char>(v >> (8 * i));
        put(b);
    }
    void shortString(const std::string& s) { byte(static_cast<uint8_t>(s.size())); put(s); }
    void integer(int64_t v) {
        if (v >= INT8_MIN && v <= INT8_MAX) { byte(vaInt8); little(static_cast<uint64_t>(v), 1); }
        else if (v >= INT16_MIN && v <= INT16_MAX) { byte(vaInt16); little(static_cast<uint64_t>(v), 2); }
        else if (v >= INT32_MIN && v <= INT32_MAX) { byte(vaInt32); little(static_cast<uint64_t>(v), 4); }
        else { byte(vaInt64); little(static_cast<uint64_t>(v), 8); }
    }
    void extended(double v) {
        byte(vaExtended);
        if (v == 0 || !std::isfinite(v)) { little(0, 8); little(0, 2); return; }
        int exponent = 0;
        const double m = std::frexp(std::fabs(v), &exponent);   // [0.5, 1)
        const uint64_t mantissa = static_cast<uint64_t>(std::ldexp(m, 64));
        little(mantissa, 8);
        little(static_cast<uint64_t>((exponent - 1 + 16383) & 0x7FFF) | (v < 0 ? 0x8000u : 0u), 2);
    }
    void properties(const LfmProperties& props) {
        for (const auto& [name, v] : props) { shortString(name); value(v); }
        byte(0);
    }
    void value(const LfmValue& v) {
        switch (v.kind) {
        case LfmValue::Int:
            if (v.qword) { byte(vaQWord); little(static_cast<uint64_t>(v.integer), 8); }
            else integer(v.integer);
            break;
        case LfmValue::Float: extended(v.number); break;
        case LfmValue::Str: {
            const bool ascii = std::all_of(v.text.begin(), v.text.end(), [](char c) { return static_cast<unsigned char>(c) < 0x80; });
            if (ascii && v.text.size() < 256) { byte(vaString); shortString(v.text); }
            else { byte(ascii ? vaLString : vaUTF8String); little(v.text.size(), 4); put(v.text); }
            break;
        }
        case LfmValue::Ident: byte(vaIdent); shortString(v.text); break;
        case LfmValue::True: byte(vaTrue); break;
        case LfmValue::False: byte(vaFalse); break;
        case LfmValue::Nil: byte(vaNil); break;
        case LfmValue::Set: byte(vaSet); for (const auto& item : v.set) shortString(item); byte(0); break;
        case LfmValue::List: byte(vaList); for (const auto& item : v.list) value(item); byte(vaNull); break;
        case LfmValue::Binary: byte(vaBinary); little(v.text.size(), 4); put(v.text); break;
        case LfmValue::Collection:
            byte(vaCollection);
            for (const auto& item : v.items) { byte(vaList); properties(item); }
            byte(vaNull);
            break;
        }
    }
    void object(const LfmNode& node) {
        if (node.flags) {
            byte(static_cast<uint8_t>(0xF0 | node.flags));
            if (node.flags & 2) integer(node.position);
        }
        shortString(node.cls);
        shortString(node.name);
        properties(node.properties);
        for (const auto& child : node.children) object(child);
        byte(0);
    }
};

bool parseFormText(const std::string& text, LfmNode& root, std::string& error) {
    return LfmTextParser(text).run(root, error);
}

// The state a form's saveToFile writes (or leaves out when it is the
// default): the design's value of these is not kept.
bool stateProperty(const std::string& name) {
    static const char* const names[] = {"Left", "Top", "Width", "Height", "ClientWidth", "ClientHeight", "Visible",
                                        "Enabled", "Caption", "Text", "Checked", "Hint", "Lines.Strings",
                                        "Items.Strings", "ItemIndex", "Min", "Max", "Position", "Interval"};
    for (const char* n : names)
        if (name == n) return true;
    return false;
}

void namesIn(const LfmNode& node, std::unordered_set<std::string>& out) {
    if (!node.name.empty()) out.insert(node.name);
    for (const auto& child : node.children) namesIn(child, out);
}

void mergeNode(LfmNode& now, const LfmNode& design, const std::unordered_set<std::string>& named) {
    for (const auto& [name, v] : design.properties) {
        if (stateProperty(name)) continue;
        const bool has = std::any_of(now.properties.begin(), now.properties.end(), [&](const auto& p) { return p.first == name; });
        if (!has) now.properties.emplace_back(name, v);
    }
    for (const auto& child : design.children) {
        auto it = std::find_if(now.children.begin(), now.children.end(), [&](const LfmNode& c) { return !c.name.empty() && c.name == child.name; });
        if (it != now.children.end()) mergeNode(*it, child, named);
        else if (child.name.empty() || !named.count(child.name)) now.children.push_back(child);
    }
}

} // namespace

std::optional<std::string> formTextToStream(const std::string& text, std::string* error, size_t maxStream) {
    LfmNode root;
    std::string why, out;
    if (!parseFormText(text, root, why) || !FormWriter(maxStream).run(root, out, why)) {
        if (error) *error = why;
        return std::nullopt;
    }
    return out;
}

std::optional<std::string> mergeFormDesign(const std::string& text, const std::string& design, std::string* error) {
    LfmNode now, stored;
    std::string why;
    if (!parseFormText(text, now, why)) { if (error) *error = "the form: " + why; return std::nullopt; }
    if (!parseFormText(design, stored, why)) { if (error) *error = "the stored design: " + why; return std::nullopt; }
    std::unordered_set<std::string> named;
    namesIn(now, named);
    mergeNode(now, stored, named);
    std::string stream;
    if (!FormWriter(64u << 20).run(now, stream, why)) { if (error) *error = why; return std::nullopt; }
    return formStreamToText(stream, error);
}

std::optional<std::string> withTableForm(const std::string& rawFormsXml, const std::string& name,
                                         const std::string& className, const std::string& text, std::string* error) {
    auto fail = [&](const std::string& why) -> std::optional<std::string> { if (error) *error = why; return std::nullopt; };
    const bool isName = !name.empty() && !std::isdigit(static_cast<unsigned char>(name[0])) &&
        std::all_of(name.begin(), name.end(), [](char c) { return std::isalnum(static_cast<unsigned char>(c)) || c == '_'; });
    if (!isName) return fail("the form's name is not a name a table can keep");
    tinyxml2::XMLDocument doc;
    const std::string wrapped = "<Forms>" + rawFormsXml + "</Forms>";
    if (doc.Parse(wrapped.c_str(), wrapped.size()) != tinyxml2::XML_SUCCESS) return fail("the table's forms are not valid XML");
    auto* root = doc.RootElement();
    auto* element = root->FirstChildElement(name.c_str());
    std::string current = text;
    if (element) {
        TableForm stored;
        stored.name = name;
        if (const char* encoding = element->Attribute("Encoding")) stored.encoding = encoding;
        if (const char* t = element->GetText()) stored.text = t;
        if (auto design = tableFormText(stored)) {
            std::string why;
            auto merged = mergeFormDesign(text, *design, &why);
            if (!merged) return fail(why);
            current = *merged;
        }
    }
    std::string why;
    const auto stream = formTextToStream(current, &why);
    if (!stream) return fail(why);
    const auto encoded = encodeTableFile(*stream);
    if (!encoded) return fail("the form could not be compressed");
    if (!element) {
        element = root->InsertNewChildElement(name.c_str());
        element->SetAttribute("Class", className.empty() ? "TCEForm" : className.c_str());
    }
    element->SetAttribute("Encoding", "Ascii85");
    element->DeleteChildren();
    element->SetText(encoded->c_str());
    std::string out;
    for (auto* node = root->FirstChild(); node; node = node->NextSibling()) {
        tinyxml2::XMLPrinter printer(nullptr, true);
        node->Accept(&printer);
        out += printer.CStr();
    }
    return out;
}

} // namespace ce
