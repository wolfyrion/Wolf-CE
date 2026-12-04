#include "core/table_forms.hpp"

#include "core/table_files.hpp"
#include "third_party/tinyxml2/tinyxml2.h"

#include <cctype>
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

} // namespace ce
