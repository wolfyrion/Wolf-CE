#include "analysis/rtti.hpp"

#include "analysis/pe_exports.hpp"
#include "core/value_io.hpp"
#include "scanner/memory_scanner.hpp"   // isDeviceMapping
#include <algorithm>
#include <cctype>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cxxabi.h>
#include <fstream>
#include <span>
#include <cmath>
#include <optional>
#include <memory>
#include <string_view>
#include <unordered_map>
#include <unordered_set>

namespace ce {

namespace {
constexpr size_t kMaxBases = 64;

bool printable(const std::string& text) {
    return !text.empty() && std::all_of(text.begin(), text.end(), [](unsigned char c) { return c >= 0x20 && c < 0x7f; });
}
} // namespace

namespace {
// The part of the MSVC name grammar that type names use: qualified names
// with templates, anonymous namespaces and back references; as template
// arguments classes, structs, unions and enums, the built-in types,
// pointers and references to them, and integer constants. Anything else
// (function types, arrays, pointers to members, addresses of objects) makes
// the whole name fail, and the caller keeps it as the compiler wrote it.
class MsvcTypeNameParser {
public:
    explicit MsvcTypeNameParser(std::string_view text) : text_(text) {}

    // ".?AVPlayerIns@CS@@" -> "CS::PlayerIns"; false when not understood.
    bool parse(std::string& out) {
        if (text_.size() > 4096 || (!eat(".?A") && !eat("?A"))) return false;
        if (eat("W4")) {} else if (peek() == 'V' || peek() == 'U' || peek() == 'T') ++at_; else return false;
        if (!qualifiedName(out)) return false;
        return at_ == text_.size();
    }

private:
    char peek() const { return at_ < text_.size() ? text_[at_] : '\0'; }
    bool eat(std::string_view prefix) {
        if (text_.substr(at_, prefix.size()) != prefix) return false;
        at_ += prefix.size();
        return true;
    }
    // `key` is what the compiler compares (the text as written), `shown` what is printed for it.
    void remember(const std::string& key, const std::string& shown) {
        if (names_.size() >= 10) return;
        for (const auto& entry : names_) if (entry.first == key) return;
        names_.emplace_back(key, shown);
    }
    void remember(const std::string& name) { remember(name, name); }
    bool simpleName(std::string& out, bool keep) {
        const size_t end = text_.find('@', at_);
        if (end == std::string_view::npos || end == at_) return false;
        out.assign(text_.substr(at_, end - at_));
        for (unsigned char c : out)
            if (!(std::isalnum(c) || c == '_' || c == '$' || c == '<' || c == '>' || c == '-' || c == '`' || c == '\'' || c == ' ')) return false;
        at_ = end + 1;
        if (keep) remember(out);
        return true;
    }
    // "?$Name@args@": its own table of back references, then remembered whole.
    bool templateName(std::string& out, bool keep) {
        if (!eat("?$") || ++depth_ > 32) return false;
        std::vector<std::pair<std::string, std::string>> outer;
        std::vector<std::string> outerParameters;
        outer.swap(names_);
        outerParameters.swap(parameters_);
        std::string name, args;
        const bool ok = simpleName(name, true) && templateArguments(args);
        names_.swap(outer);
        parameters_.swap(outerParameters);
        --depth_;
        if (!ok) return false;
        out = name + "<" + args + ">";
        if (keep) remember(out);
        return true;
    }
    // One piece of a qualified name: a back reference, a template, an
    // anonymous namespace or a plain name.
    bool namePiece(std::string& out, bool first, bool keepTemplate = true) {
        const char c = peek();
        if (std::isdigit(static_cast<unsigned char>(c))) {
            const size_t index = static_cast<size_t>(c - '0');
            if (index >= names_.size()) return false;
            out = names_[index].second;
            ++at_;
            return true;
        }
        if (text_.substr(at_, 2) == "?$") return templateName(out, keepTemplate);
        if (!first && text_.substr(at_, 2) == "?A") {
            const size_t end = text_.find('@', at_);
            if (end == std::string_view::npos) return false;
            out = "`anonymous namespace'";
            remember(std::string(text_.substr(at_, end - at_)), out);
            at_ = end + 1;
            return true;
        }
        // A class local to a function: "?1??f@Scope@@QEAAXXZ@" is the second
        // scope of Scope::f, written "`public: void __cdecl Scope::f(void)'::`2'".
        if (!first && c == '?' && at_ + 1 < text_.size() && text_[at_ + 1] != '$' && text_[at_ + 1] != 'A' && text_[at_ + 1] != '?') {
            ++at_;
            std::string scope, function;
            if (!number(scope) || !eat("?")) return false;
            if (peek() != '?' || !symbol(function)) return false;
            out = "`" + function + "'::`" + scope + "'";
            return true;
        }
        if (c == '?') return false;   // operators and other special names
        return simpleName(out, true);
    }
    // "Name@Scope@Outer@@" -> "Outer::Scope::Name".
    // `ofSymbol`: the name of a function, whose own template arguments are
    // not something a later name refers back to (a type's are).
    bool qualifiedName(std::string& out, bool ofSymbol = false) {
        std::vector<std::string> pieces;
        std::string piece;
        if (!namePiece(piece, true, !ofSymbol)) return false;
        pieces.push_back(piece);
        while (peek() != '@') {
            if (at_ >= text_.size() || pieces.size() > 64 || !namePiece(piece, false)) return false;
            // The compiler names an anonymous namespace and then refers back
            // to it: one "anonymous namespace" is enough to read.
            if (piece == "`anonymous namespace'" && pieces.back() == piece) continue;
            pieces.push_back(piece);
        }
        ++at_;
        out.clear();
        for (auto it = pieces.rbegin(); it != pieces.rend(); ++it) {
            if (!out.empty()) out += "::";
            out += *it;
        }
        return true;
    }
    bool number(std::string& out) {
        const bool negative = eat("?");
        uint64_t value = 0;
        const char c = peek();
        if (c >= '0' && c <= '9') {
            value = static_cast<uint64_t>(c - '0') + 1;
            ++at_;
        } else {
            size_t digits = 0;
            for (; peek() >= 'A' && peek() <= 'P'; ++at_, ++digits) {
                if (digits >= 16) return false;
                value = (value << 4) | static_cast<uint64_t>(peek() - 'A');
            }
            if (!eat("@")) return false;
        }
        out = negative ? "-" + std::to_string(value) : std::to_string(value);
        return true;
    }
    static const char* qualifierText(char c) {
        switch (c) {
        case 'A': return "";
        case 'B': return " const";
        case 'C': return " volatile";
        case 'D': return " const volatile";
        default: return nullptr;
        }
    }
    static const char* callingConvention(char c) {
        switch (c) {
        case 'A': return "__cdecl";
        case 'C': return "__pascal";
        case 'E': return "__thiscall";
        case 'G': return "__stdcall";
        case 'I': return "__fastcall";
        case 'Q': return "__vectorcall";
        default: return nullptr;
        }
    }
    // After the kind of function: calling convention, return type, the
    // parameters and the end mark. `result` is the return type ("void"),
    // `convention` "__cdecl", `parameters` "int, char *".
    bool signature(std::string& result, std::string& convention, std::string& parameters) {
        const char* name = callingConvention(peek());
        if (!name) return false;
        convention = name;
        ++at_;
        if (peek() == '@') return false;   // constructors and destructors: no return type
        if (!type(result)) return false;
        parameters.clear();
        if (eat("X")) {
            parameters = "void";
        } else {
            size_t count = 0;
            while (peek() != '@' && peek() != 'Z') {
                if (at_ >= text_.size() || ++count > 64) return false;
                std::string parameter;
                if (std::isdigit(static_cast<unsigned char>(peek()))) {
                    const size_t index = static_cast<size_t>(peek() - '0');
                    if (index >= parameters_.size()) return false;
                    parameter = parameters_[index];
                    ++at_;
                } else {
                    const size_t before = at_;
                    if (!type(parameter)) return false;
                    if (at_ - before > 1 && parameters_.size() < 10) parameters_.push_back(parameter);
                }
                if (!parameters.empty()) parameters += ", ";
                parameters += parameter;
            }
            if (eat("@")) {}
            else if (eat("Z")) parameters += parameters.empty() ? "..." : ", ...";
            else return false;
        }
        return eat("Z") || eat("_E");   // no exception list, or noexcept
    }
    // "?f@Scope@@QEAAXXZ": a function as its symbol names it, with its
    // access and kind: "public: void __cdecl Scope::f(void)". Data symbols
    // and special member functions are not read.
    bool symbol(std::string& out) {
        // "??$f@H@@..." is a function template; "??0", "??R" and the like are
        // constructors and operators, which are not read.
        if (!eat("?") || (peek() == '?' && text_.substr(at_, 2) != "?$") || ++depth_ > 32) return false;
        struct Leave { int& depth; ~Leave() { --depth; } } leave{depth_};
        std::string name;
        if (!qualifiedName(name, true)) return false;
        const char kind = peek();
        const char* prefix = nullptr;
        bool member = false;
        switch (kind) {
        case 'A': prefix = "private: "; member = true; break;
        case 'C': prefix = "private: static "; break;
        case 'E': prefix = "private: virtual "; member = true; break;
        case 'I': prefix = "protected: "; member = true; break;
        case 'K': prefix = "protected: static "; break;
        case 'M': prefix = "protected: virtual "; member = true; break;
        case 'Q': prefix = "public: "; member = true; break;
        case 'S': prefix = "public: static "; break;
        case 'U': prefix = "public: virtual "; member = true; break;
        case 'Y': prefix = ""; break;
        default: return false;
        }
        ++at_;
        const char* thisQualifier = "";
        if (member) {
            while (peek() == 'E' || peek() == 'I' || peek() == 'F') ++at_;
            thisQualifier = qualifierText(peek());
            if (!thisQualifier) return false;   // reference-qualified members are not read
            ++at_;
        }
        std::string result, convention, parameters;
        if (!signature(result, convention, parameters)) return false;
        out = std::string(prefix) + result + " " + convention + " " + name + "(" + parameters + ")" + thisQualifier;
        return true;
    }

    bool type(std::string& out) {
        if (++depth_ > 32) return false;
        struct Leave { int& depth; ~Leave() { --depth; } } leave{depth_};
        // A value with qualifiers: "$$CB" + type, or "?B" + type.
        if (eat("$$C") || (peek() == '?' && at_ + 1 < text_.size() && qualifierText(text_[at_ + 1]) && ++at_)) {
            const char* qualifier = qualifierText(peek());
            if (!qualifier) return false;
            ++at_;
            if (!type(out)) return false;
            out += qualifier;
            return true;
        }
        if (eat("$$A6")) {   // a function type: "void __cdecl(void)"
            std::string result, convention, parameters;
            if (!signature(result, convention, parameters)) return false;
            out = result + " " + convention + "(" + parameters + ")";
            return true;
        }
        const char c = peek();
        if (c == 'V' || c == 'U' || c == 'T') { ++at_; return qualifiedName(out); }
        if (eat("W4")) return qualifiedName(out);
        // Pointers and references to data.
        const bool rvalue = eat("$$Q");
        if (rvalue || c == 'P' || c == 'Q' || c == 'R' || c == 'S' || c == 'A' || c == 'B') {
            const char kind = rvalue ? '&' : c;
            if (!rvalue) ++at_;
            // A pointer or reference to a function ("P6A...") or to a member
            // function ("P8Class@@EAA..."): "void (__cdecl *)(int)",
            // "int (__cdecl Class::*)(int) const".
            if (peek() == '6' || peek() == '8') {
                const bool ofMember = peek() == '8';
                ++at_;
                std::string owner;
                const char* thisQualifier = "";
                if (ofMember) {
                    if (!qualifiedName(owner)) return false;
                    while (peek() == 'E' || peek() == 'I' || peek() == 'F') ++at_;
                    thisQualifier = qualifierText(peek());
                    if (!thisQualifier) return false;
                    ++at_;
                }
                std::string result, convention, parameters;
                if (!signature(result, convention, parameters)) return false;
                const char* mark = rvalue ? "&&" : kind == 'A' ? "&" : kind == 'P' ? "*" : kind == 'Q' ? "*const" : nullptr;
                if (!mark) return false;
                out = result + " (" + convention + " " + (ofMember ? owner + "::" : std::string()) + mark + ")(" + parameters + ")" + thisQualifier;
                return true;
            }
            bool restricted = false;
            for (; peek() == 'E' || peek() == 'I' || peek() == 'F'; ++at_) restricted = restricted || peek() == 'I';   // 64-bit, restrict, unaligned
            const char* pointee = qualifierText(peek());
            if (!pointee) return false;   // members of data ('Q'...), and what else is not read
            ++at_;
            if (!type(out)) return false;
            // A pointer or reference to a pointer to a function goes inside
            // its brackets: "void (__cdecl C::*&)(int)".
            if (const size_t open = out.find(" (__"); open != std::string::npos) {
                const size_t close = out.find(")(", open);
                if (close != std::string::npos && close > 0 && (out[close - 1] == '*' || out[close - 1] == '&' || (close >= 5 && out.compare(close - 5, 5, "const") == 0))) {
                    std::string mark = rvalue ? "&&" : kind == 'A' ? "&" : kind == 'P' ? "*" : kind == 'Q' ? "*const" : "";
                    if (mark.empty() || *pointee) return false;
                    out.insert(close, mark);
                    return true;
                }
            }
            // A const pointer referred to as const is const once: "T *const &".
            if (!(std::string_view(pointee) == " const" && out.size() >= 5 && out.compare(out.size() - 5, 5, "const") == 0)) out += pointee;
            if (out.empty() || out.back() != '*') out += ' ';   // "char **" and "T *&", not "char * *"
            if (rvalue) out += "&&";
            else if (kind == 'A' || kind == 'B') out += kind == 'A' ? "&" : "&volatile";
            else out += kind == 'P' ? "*" : kind == 'Q' ? "*const" : kind == 'R' ? "*volatile" : "*const volatile";
            if (restricted) out += " __restrict";
            return true;
        }
        static const struct { const char* code; const char* name; } kBuiltin[] = {
            {"_N", "bool"}, {"_J", "__int64"}, {"_K", "unsigned __int64"}, {"_W", "wchar_t"}, {"_S", "char16_t"},
            {"_U", "char32_t"}, {"_Q", "char8_t"}, {"$$T", "std::nullptr_t"},
            {"C", "signed char"}, {"D", "char"}, {"E", "unsigned char"}, {"F", "short"}, {"G", "unsigned short"},
            {"H", "int"}, {"I", "unsigned int"}, {"J", "long"}, {"K", "unsigned long"}, {"M", "float"},
            {"N", "double"}, {"O", "long double"}, {"X", "void"},
        };
        for (const auto& builtin : kBuiltin)
            if (eat(builtin.code)) { out = builtin.name; return true; }
        return false;
    }
    bool templateArguments(std::string& out) {
        out.clear();
        size_t count = 0;
        while (peek() != '@') {
            if (at_ >= text_.size() || ++count > 64) return false;
            if (eat("$$V") || eat("$$$V") || eat("$$Z") || eat("$S")) continue;   // an empty parameter pack
            std::string argument;
            if (eat("$0")) { if (!number(argument)) return false; }
            else if (text_.substr(at_, 3) == "$1?") {   // the address of a function
                at_ += 2;
                std::string function;
                if (!symbol(function)) return false;
                argument = "&" + function;
            }
            else if (peek() == '$' && text_.substr(at_, 3) != "$$C" && text_.substr(at_, 3) != "$$Q" && text_.substr(at_, 3) != "$$T" &&
                     text_.substr(at_, 3) != "$$A")
                return false;   // addresses of objects, floating point values, member pointers
            else if (!type(argument)) return false;
            if (!out.empty()) out += ", ";
            out += argument;
        }
        ++at_;
        return true;
    }

    std::string_view text_;
    size_t at_ = 0;
    int depth_ = 0;
    std::vector<std::pair<std::string, std::string>> names_;
    std::vector<std::string> parameters_;   // parameter types a later parameter refers back to
};
} // namespace

std::string demangleMsvcTypeName(const std::string& decorated) {
    // Templates and anonymous namespaces need the grammar; a name it does
    // not understand falls through to the simple reading, and then stays as
    // the compiler wrote it.
    if (decorated.find('?', 1) != std::string::npos || decorated.find_first_of("0123456789") != std::string::npos) {
        std::string full;
        if (MsvcTypeNameParser(decorated).parse(full) && !full.empty()) return full;
    }
    // ".?AV" class, ".?AU" struct; the name parts follow, innermost first,
    // each ended by '@', and the list by a second '@'.
    std::string body = decorated;
    for (const char* prefix : {".?AV", ".?AU", "?AV", "?AU"}) {
        const size_t n = std::strlen(prefix);
        if (body.compare(0, n, prefix) == 0) { body = body.substr(n); break; }
    }
    if (body.size() < 3 || body.compare(body.size() - 2, 2, "@@") != 0) return decorated;
    body.resize(body.size() - 2);
    std::vector<std::string> parts;
    size_t start = 0;
    while (start <= body.size()) {
        const size_t at = body.find('@', start);
        std::string part = body.substr(start, at == std::string::npos ? std::string::npos : at - start);
        // Templates (?$), back references (digits) and anonymous namespaces
        // need the full MSVC grammar: keep the decorated name.
        if (part.empty() || part[0] == '?' || std::isdigit(static_cast<unsigned char>(part[0]))) return decorated;
        parts.push_back(std::move(part));
        if (at == std::string::npos) break;
        start = at + 1;
    }
    std::string name;
    for (auto it = parts.rbegin(); it != parts.rend(); ++it) {
        if (!name.empty()) name += "::";
        name += *it;
    }
    return name;
}

std::optional<std::string> demangleItaniumTypeName(const std::string& mangled) {
    std::string text = mangled;
    if (!text.empty() && text[0] == '*') text.erase(0, 1);   // GCC marks types local to a unit with '*'
    if (text.empty() || text.size() > 1024) return std::nullopt;
    // Demangled as the symbol of its type_info name ("_ZTS" + the type), which
    // the demangler reads for every type, also a plain one like "8PlayerIns".
    static const std::string kPrefix = "typeinfo name for ";
    int status = 0;
    const std::string symbol = "_ZTS" + text;
    std::unique_ptr<char, void (*)(void*)> out(abi::__cxa_demangle(symbol.c_str(), nullptr, nullptr, &status), std::free);
    if (status != 0 || !out) return std::nullopt;
    std::string name(out.get());
    if (name.compare(0, kPrefix.size(), kPrefix) != 0 || name.size() == kPrefix.size()) return std::nullopt;
    return name.substr(kPrefix.size());
}

RttiReader::RttiReader(ProcessHandle& process) : process_(process) {
    pointerSize_ = process_.pointerWidth() == 4 ? 4 : 8;   // 32-bit games, WoW64 included
    for (const auto& region : process_.queryRegions()) {
        // GPU memory holds no vtables, and reading it can crash the game.
        if (region.state != MemState::Committed || !(region.protection & MemProt::Read) || !region.size ||
            isDeviceMapping(region)) continue;
        readable_.push_back({region.base, region.base + region.size});
    }
    std::sort(readable_.begin(), readable_.end());
}

bool RttiReader::readable(uintptr_t address, size_t size) const {
    if (!address || address + size < address) return false;
    auto it = std::upper_bound(readable_.begin(), readable_.end(), std::make_pair(address, UINTPTR_MAX));
    if (it == readable_.begin()) return false;
    --it;
    return address >= it->first && address + size <= it->second;
}

std::optional<uintptr_t> RttiReader::readPointer(uintptr_t address) const {
    if (!readable(address, pointerSize_)) return std::nullopt;
    uint64_t value = 0;
    auto read = process_.read(address, &value, pointerSize_);
    if (!read || *read != pointerSize_) return std::nullopt;
    return static_cast<uintptr_t>(pointerSize_ == 4 ? (value & 0xffffffffu) : value);
}

std::optional<uint32_t> RttiReader::readU32(uintptr_t address) const {
    if (!readable(address, 4)) return std::nullopt;
    uint32_t value = 0;
    auto read = process_.read(address, &value, 4);
    if (!read || *read != 4) return std::nullopt;
    return value;
}

std::optional<std::string> RttiReader::readCString(uintptr_t address, size_t maxLength) const {
    std::string out;
    char buffer[64];
    while (out.size() < maxLength) {
        const size_t want = std::min(sizeof(buffer), maxLength - out.size());
        size_t got = 0;
        // Read up to the end of the readable range only.
        while (got < want && readable(address + out.size() + got, 1)) ++got;
        if (!got) return std::nullopt;
        auto read = process_.read(address + out.size(), buffer, got);
        if (!read || !*read) return std::nullopt;
        for (size_t i = 0; i < *read; ++i) {
            if (!buffer[i]) return out;
            out.push_back(buffer[i]);
        }
    }
    return std::nullopt;   // no terminator: not a name
}

std::optional<RttiClass> RttiReader::msvc(uintptr_t vtable, uintptr_t locator) const {
    auto signature = readU32(locator), offset = readU32(locator + 4);
    if (!signature || !offset) return std::nullopt;
    // x64 locators (signature 1) hold offsets from the image base, which pSelf gives.
    uintptr_t imageBase = 0;
    auto at = [&](uintptr_t field) -> std::optional<uintptr_t> {
        if (*signature == 1) {
            auto rva = readU32(field);
            if (!rva || !*rva) return std::nullopt;
            return imageBase + *rva;
        }
        auto pointer = readU32(field);
        if (!pointer || !*pointer) return std::nullopt;
        return static_cast<uintptr_t>(*pointer);
    };
    if (*signature == 1) {
        auto self = readU32(locator + 0x14);
        if (!self || *self > locator) return std::nullopt;
        imageBase = locator - *self;
    } else if (*signature != 0 || pointerSize_ != 4) {
        return std::nullopt;
    }
    const size_t nameOffset = *signature == 1 ? 0x10 : 0x08;   // TypeDescriptor: pVFTable, spare, name
    auto typeDescriptor = at(locator + 0x0C);
    if (!typeDescriptor) return std::nullopt;
    auto decorated = readCString(*typeDescriptor + nameOffset);
    if (!decorated || decorated->size() < 5 || decorated->compare(0, 3, ".?A") != 0 || !printable(*decorated))
        return std::nullopt;
    RttiClass out;
    out.abi = RttiAbi::Msvc;
    out.vtable = vtable;
    out.decorated = *decorated;
    out.name = demangleMsvcTypeName(*decorated);
    out.offset = static_cast<int32_t>(*offset);
    // ClassHierarchyDescriptor: signature, attributes, numBaseClasses,
    // pBaseClassArray. The array's first entry is the class itself.
    if (auto hierarchy = at(locator + 0x10)) {
        auto count = readU32(*hierarchy + 8);
        auto array = at(*hierarchy + 0x0C);
        if (count && array && *count > 1 && *count <= kMaxBases) {
            for (uint32_t i = 1; i < *count; ++i) {
                auto descriptor = at(*array + i * 4);
                if (!descriptor) break;
                auto baseType = at(*descriptor);
                if (!baseType) break;
                auto baseName = readCString(*baseType + nameOffset);
                if (!baseName || !printable(*baseName)) break;
                out.bases.push_back(demangleMsvcTypeName(*baseName));
            }
        }
    }
    return out;
}

std::optional<std::string> RttiReader::itaniumName(uintptr_t typeInfo) const {
    // std::type_info: its own vtable pointer, then const char* __name.
    auto typeInfoVtable = readPointer(typeInfo);
    auto namePointer = readPointer(typeInfo + pointerSize_);
    if (!typeInfoVtable || !readable(*typeInfoVtable, pointerSize_) || !namePointer) return std::nullopt;
    auto mangled = readCString(*namePointer);
    if (!mangled || !printable(*mangled)) return std::nullopt;
    return mangled;
}

void RttiReader::itaniumBases(uintptr_t typeInfo, std::vector<std::string>& bases, int depth) const {
    if (depth > 8 || bases.size() >= kMaxBases) return;
    // Which type_info class this is: the name in the type_info of its own vtable.
    auto vtable = readPointer(typeInfo);
    auto own = vtable ? readPointer(*vtable - pointerSize_) : std::nullopt;
    auto kind = own ? itaniumName(*own) : std::nullopt;
    if (!kind) return;
    auto addBase = [&](uintptr_t base) {
        auto mangled = itaniumName(base);
        auto name = mangled ? demangleItaniumTypeName(*mangled) : std::nullopt;
        if (!name) return;
        bases.push_back(*name);
        itaniumBases(base, bases, depth + 1);   // its bases follow it, nearest first
    };
    if (*kind == "N10__cxxabiv120__si_class_type_infoE") {
        if (auto base = readPointer(typeInfo + 2 * pointerSize_)) addBase(*base);
    } else if (*kind == "N10__cxxabiv121__vmi_class_type_infoE") {
        // __flags, __base_count, then __base_info[]: { const __class_type_info*, long __offset_flags }.
        auto count = readU32(typeInfo + 2 * pointerSize_ + 4);
        if (!count || *count > kMaxBases) return;
        const uintptr_t array = typeInfo + 2 * pointerSize_ + 8;
        for (uint32_t i = 0; i < *count && bases.size() < kMaxBases; ++i)
            if (auto base = readPointer(array + i * 2 * pointerSize_)) addBase(*base);
    }
}

std::optional<RttiClass> RttiReader::itanium(uintptr_t vtable, uintptr_t typeInfo) const {
    auto mangled = itaniumName(typeInfo);
    if (!mangled) return std::nullopt;
    auto name = demangleItaniumTypeName(*mangled);
    if (!name) return std::nullopt;
    RttiClass out;
    out.abi = RttiAbi::Itanium;
    out.vtable = vtable;
    out.decorated = *mangled;
    out.name = *name;
    itaniumBases(typeInfo, out.bases, 0);
    return out;
}

std::optional<RttiClass> RttiReader::classOfVtable(uintptr_t vtable) {
    if (auto cached = vtables_.find(vtable); cached != vtables_.end()) return cached->second;
    std::optional<RttiClass> found;
    if (vtable >= pointerSize_ && vtable % pointerSize_ == 0) {
        if (auto before = readPointer(vtable - pointerSize_)) {
            found = msvc(vtable, *before);
            if (!found) found = itanium(vtable, *before);
        }
    }
    if (vtables_.size() > 65536) vtables_.clear();
    vtables_.emplace(vtable, found);
    return found;
}

std::optional<RttiClass> RttiReader::classOf(uintptr_t address) {
    auto vtable = readPointer(address);
    if (!vtable) return std::nullopt;
    return classOfVtable(*vtable);
}

std::vector<RttiClass> listRttiClasses(ProcessHandle& process,
                                       const std::vector<std::pair<uintptr_t, uintptr_t>>& ranges, size_t limit) {
    const size_t width = process.pointerWidth() == 4 ? 4 : 8;
    // A local copy of the image: every check before the reader's own runs on it.
    struct Piece { uintptr_t base; std::vector<uint8_t> bytes; };
    std::vector<Piece> pieces;
    size_t total = 0;
    constexpr size_t kMaxImage = size_t(1) << 30, kChunk = size_t(4) << 20;
    for (const auto& [begin, end] : ranges) {
        if (end <= begin || total >= kMaxImage) continue;
        // One buffer per range, so a locator or a name is never cut in two;
        // what cannot be read (a guard page) stays zero.
        Piece piece{begin, std::vector<uint8_t>(static_cast<size_t>(std::min<uintptr_t>(end - begin, kMaxImage - total)), 0)};
        size_t got = 0;
        for (size_t at = 0; at < piece.bytes.size(); at += kChunk) {
            const size_t want = std::min(kChunk, piece.bytes.size() - at);
            auto read = process.read(begin + at, piece.bytes.data() + at, want);
            if (read && *read == want) { got = at + want; continue; }
            // A short read: what came is kept (the tail of a Wine image is
            // often reserved and unreadable; dropping the whole range here
            // lost every class of a running 64-bit program), the rest is
            // tried page by page.
            if (read && *read) got = at + *read;
            for (size_t page = read ? (*read & ~size_t(4095)) : 0; page < want; page += 4096) {
                auto part = process.read(begin + at + page, piece.bytes.data() + at + page, std::min<size_t>(4096, want - page));
                if (part && *part) got = at + page + *part;
            }
        }
        if (!got) continue;
        piece.bytes.resize(got);
        total += got;
        pieces.push_back(std::move(piece));
    }
    std::sort(pieces.begin(), pieces.end(), [](const Piece& a, const Piece& b) { return a.base < b.base; });
    auto local = [&](uintptr_t address, size_t size) -> const uint8_t* {
        auto it = std::upper_bound(pieces.begin(), pieces.end(), address, [](uintptr_t value, const Piece& piece) { return value < piece.base; });
        if (it == pieces.begin()) return nullptr;
        --it;
        if (address - it->base >= it->bytes.size() || it->bytes.size() - (address - it->base) < size) return nullptr;
        return it->bytes.data() + (address - it->base);
    };
    auto word = [&](const uint8_t* at) -> uintptr_t {
        uint64_t value = 0;
        std::memcpy(&value, at, width);
        return static_cast<uintptr_t>(value);
    };
    auto u32 = [](const uint8_t* at) { uint32_t value; std::memcpy(&value, at, 4); return value; };
    auto typeName = [&](uintptr_t at) {   // ".?A" starts every MSVC type name
        const uint8_t* text = local(at, 4);
        return text && text[0] == '.' && text[1] == '?' && text[2] == 'A';
    };
    // Whether the word can be what stands before a vtable.
    auto candidate = [&](uintptr_t value) {
        const uint8_t* target = local(value, 0x18);
        if (!target) return false;
        const uint32_t signature = u32(target);
        if (width == 8 && signature == 1) {   // MSVC x64 locator: image offsets, pSelf names the image base
            const uint32_t self = u32(target + 0x14), type = u32(target + 0x0C);
            return self && type && self <= value && typeName(value - self + type + 0x10);
        }
        if (width == 4 && signature == 0) {   // MSVC x86 locator: plain pointers
            const uint32_t type = u32(target + 0x0C);
            if (type && typeName(type + 0x08)) return true;
        }
        // Itanium std::type_info: its own vtable, then the name.
        const uintptr_t infoVtable = word(target), name = word(target + width);
        if (!infoVtable || !name) return false;
        const uint8_t* text = local(name, 2);
        return text && (std::isalnum(text[0]) || text[0] == '*') && std::isalnum(text[1]);
    };
    RttiReader reader(process);
    std::vector<RttiClass> classes;
    std::unordered_map<std::string, size_t> seen;   // one entry per class: its first main vtable
    for (const auto& piece : pieces) {
        size_t at = (width - piece.base % width) % width;
        for (; at + width <= piece.bytes.size() && classes.size() < limit; at += width) {
            const uintptr_t value = word(piece.bytes.data() + at);
            if (value < 0x10000 || !candidate(value)) continue;
            auto found = reader.classOfVtable(piece.base + at + width);
            if (!found || found->offset != 0 || found->name.empty()) continue;
            // GCC and Clang: a class's type_info also holds pointers to its
            // bases' type_infos, which look like the slot before a vtable.
            // A real main vtable has the offset to the top of the object, 0,
            // in the slot before that; in a type_info that slot is the name
            // or the count of bases, never 0. Without this a base class got
            // the address after such a pointer as its vtable, and no object
            // of it was found.
            if (found->abi == RttiAbi::Itanium && (at < width || word(piece.bytes.data() + at - width) != 0)) continue;
            if (seen.emplace(found->decorated, classes.size()).second) classes.push_back(std::move(*found));
        }
    }
    std::sort(classes.begin(), classes.end(), [](const RttiClass& a, const RttiClass& b) { return a.name < b.name; });
    return classes;
}

std::vector<uintptr_t> findRttiObjects(ProcessHandle& process, const std::vector<uintptr_t>& vtables, size_t limit) {
    std::vector<uintptr_t> found;
    if (vtables.empty() || !limit) return found;
    const size_t width = process.pointerWidth() == 4 ? 4 : 8;
    std::vector<uintptr_t> wanted = vtables;
    std::sort(wanted.begin(), wanted.end());
    constexpr size_t kChunk = size_t(4) << 20;
    // Objects live in heaps. A single region of more than 16 GiB is a
    // reservation (a sanitizer's shadow memory is terabytes, an emulator's
    // guest memory tens of gigabytes): reading it takes minutes and finds
    // nothing. A game's own heap can be larger than 4 GiB: Sekiro under
    // Proton keeps its characters in one 4.4 GiB mapping. 32 GiB in all is
    // the most that is searched.
    constexpr uint64_t kMaxRegion = uint64_t(16) << 30, kMaxTotal = uint64_t(32) << 30;
    uint64_t searched = 0;
    std::vector<uint8_t> buffer(kChunk);
    for (const auto& region : process.queryRegions()) {
        if (found.size() >= limit || searched >= kMaxTotal) break;
        if (region.state != MemState::Committed || !(region.protection & MemProt::Read) ||
            !(region.protection & MemProt::Write) || !region.size || isDeviceMapping(region)) continue;
        if (region.size > kMaxRegion) continue;
        searched += region.size;
        for (uintptr_t at = region.base; at < region.base + region.size && found.size() < limit; at += kChunk) {
            const size_t want = static_cast<size_t>(std::min<uintptr_t>(kChunk, region.base + region.size - at));
            auto read = process.read(at, buffer.data(), want);
            if (!read || *read < width) continue;
            size_t offset = (width - at % width) % width;
            for (; offset + width <= *read && found.size() < limit; offset += width) {
                uint64_t value = 0;
                std::memcpy(&value, buffer.data() + offset, width);
                if (value < wanted.front() || value > wanted.back()) continue;
                if (std::binary_search(wanted.begin(), wanted.end(), static_cast<uintptr_t>(value))) found.push_back(at + offset);
            }
        }
    }
    return found;
}

std::vector<RttiStaticPointer> findStaticPointersTo(ProcessHandle& process,
                                                    const std::vector<std::pair<uintptr_t, uintptr_t>>& ranges,
                                                    const std::vector<uintptr_t>& objects, size_t limit) {
    std::vector<RttiStaticPointer> found;
    if (objects.empty() || !limit) return found;
    const size_t width = process.pointerWidth() == 4 ? 4 : 8;
    std::vector<uintptr_t> wanted = objects;
    std::sort(wanted.begin(), wanted.end());
    const auto modules = process.modules();
    uintptr_t lowest = UINTPTR_MAX;
    for (const auto& range : ranges) lowest = std::min(lowest, range.first);
    constexpr size_t kChunk = size_t(4) << 20;
    constexpr uint64_t kMaxTotal = uint64_t(2) << 30;
    uint64_t searched = 0;
    std::vector<uint8_t> buffer(kChunk);
    for (const auto& [begin, end] : ranges) {
        for (uintptr_t at = begin; at < end && found.size() < limit && searched < kMaxTotal; at += kChunk) {
            const size_t want = static_cast<size_t>(std::min<uintptr_t>(kChunk, end - at));
            searched += want;
            auto read = process.read(at, buffer.data(), want);
            size_t got = read ? *read : 0;
            if (got < want) {
                // A hole in the range: page by page, what cannot be read stays zero.
                std::fill(buffer.begin() + static_cast<std::ptrdiff_t>(got & ~size_t(4095)), buffer.begin() + static_cast<std::ptrdiff_t>(want), 0);
                for (size_t page = got & ~size_t(4095); page < want; page += 4096)
                    (void)process.read(at + page, buffer.data() + page, std::min<size_t>(4096, want - page));
                got = want;
            }
            for (size_t offset = (width - at % width) % width; offset + width <= got && found.size() < limit; offset += width) {
                uint64_t value = 0;
                std::memcpy(&value, buffer.data() + offset, width);
                if (value < wanted.front() || value > wanted.back() ||
                    !std::binary_search(wanted.begin(), wanted.end(), static_cast<uintptr_t>(value))) continue;
                RttiStaticPointer hit;
                hit.address = at + offset;
                hit.object = static_cast<uintptr_t>(value);
                for (const auto& module : modules)
                    if (hit.address >= module.base && hit.address - module.base < module.size) {
                        hit.module = module.name;
                        hit.offset = hit.address - module.base;
                        break;
                    }
                // Memory right after a module's image (its zero-filled data under Wine).
                if (hit.module.empty() && lowest != UINTPTR_MAX)
                    for (const auto& module : modules)
                        if (module.base == lowest) { hit.module = module.name; hit.offset = hit.address - module.base; break; }
                found.push_back(std::move(hit));
            }
        }
    }
    return found;
}

std::vector<RttiPointerPath> findOneStepPathsTo(ProcessHandle& process,
                                                const std::vector<std::pair<uintptr_t, uintptr_t>>& ranges,
                                                const std::vector<uintptr_t>& objects, size_t limit, uint32_t maxOffset) {
    std::vector<RttiPointerPath> paths;
    if (objects.empty() || !limit) return paths;
    const size_t width = process.pointerWidth() == 4 ? 4 : 8;
    // The places in the heaps that hold an object's address (the search for
    // first words finds any word that equals one of the values).
    const std::vector<uintptr_t> places = findRttiObjects(process, objects, 256);
    // Each place read as a field of a holder that begins up to maxOffset
    // bytes before it: holder -> (place's object, offset), smallest offset kept.
    std::unordered_map<uintptr_t, std::pair<uintptr_t, uint32_t>> holders;
    for (const uintptr_t place : places) {
        uint64_t value = 0;
        auto read = process.read(place, &value, width);
        if (!read || *read != width) continue;
        for (uint32_t offset = 0; offset <= maxOffset && offset <= place; offset += static_cast<uint32_t>(width)) {
            const uintptr_t holder = place - offset;
            auto [it, added] = holders.emplace(holder, std::make_pair(static_cast<uintptr_t>(value), offset));
            if (!added && offset < it->second.second) it->second = {static_cast<uintptr_t>(value), offset};
        }
    }
    if (holders.empty()) return paths;
    std::vector<uintptr_t> candidates;
    candidates.reserve(holders.size());
    for (const auto& entry : holders) candidates.push_back(entry.first);
    // A holder at the object itself is not a step: that is the object's own field.
    const std::unordered_set<uintptr_t> wanted(objects.begin(), objects.end());
    auto statics = findStaticPointersTo(process, ranges, candidates, 4096);
    statics.erase(std::remove_if(statics.begin(), statics.end(), [&](const RttiStaticPointer& p) { return wanted.count(p.object) != 0; }),
                  statics.end());
    std::stable_sort(statics.begin(), statics.end(), [&](const RttiStaticPointer& a, const RttiStaticPointer& b) {
        const uint32_t oa = holders[a.object].second, ob = holders[b.object].second;
        if (oa != ob) return oa < ob;
        return a.module.empty() < b.module.empty();
    });
    RttiReader reader(process);
    reader.setPointerSize(width);
    for (const auto& pointer : statics) {
        if (paths.size() >= limit) break;
        RttiPointerPath path;
        path.base = pointer;
        path.object = holders[pointer.object].first;
        path.offset = holders[pointer.object].second;
        if (auto cls = reader.classOf(pointer.object)) path.holderClass = cls->name;
        paths.push_back(std::move(path));
    }
    return paths;
}

std::string rttiPathText(const RttiPointerPath& path) {
    char text[160];
    if (path.base.module.empty())
        std::snprintf(text, sizeof text, "[0x%lX]+%X", static_cast<unsigned long>(path.base.address), path.offset);
    else
        std::snprintf(text, sizeof text, "[%.100s+%lX]+%X", path.base.module.c_str(), static_cast<unsigned long>(path.base.offset), path.offset);
    return text;
}

std::vector<uintptr_t> objectsWithStaticPointersFirst(const std::vector<uintptr_t>& objects, const std::vector<RttiStaticPointer>& statics) {
    std::vector<uintptr_t> ordered = objects;
    std::stable_partition(ordered.begin(), ordered.end(), [&](uintptr_t object) {
        return std::any_of(statics.begin(), statics.end(), [&](const RttiStaticPointer& pointer) { return pointer.object == object; });
    });
    return ordered;
}

RttiObjectSet rttiObjectsOfClass(ProcessHandle& process, const std::vector<RttiClass>& all, const RttiClass& cls,
                                 const std::vector<std::pair<uintptr_t, uintptr_t>>& ranges, size_t limit) {
    RttiObjectSet set;
    std::vector<uintptr_t> found = findRttiObjects(process, {cls.vtable}, limit);
    std::vector<std::pair<uintptr_t, const RttiClass*>> derived;   // vtable -> class
    if (found.empty()) {
        // The classes built on this one (their main vtables), at most 64.
        std::vector<uintptr_t> vtables;
        for (const auto& other : all) {
            if (other.offset != 0 || other.vtable == cls.vtable || !other.vtable) continue;
            if (std::find(other.bases.begin(), other.bases.end(), cls.name) == other.bases.end()) continue;
            derived.emplace_back(other.vtable, &other);
            vtables.push_back(other.vtable);
            if (vtables.size() >= 64) break;
        }
        if (!vtables.empty()) found = findRttiObjects(process, vtables, limit);
        set.fromDerived = !found.empty();
    }
    set.statics = findStaticPointersTo(process, ranges, found, 400);
    set.objects = objectsWithStaticPointersFirst(found, set.statics);
    // No place in the program points to any of them (a game that keeps its
    // player in a manager object, or by handle): one step through a holder.
    if (set.statics.empty() && !found.empty()) {
        set.paths = findOneStepPathsTo(process, ranges, found, 8);
        std::stable_partition(set.objects.begin(), set.objects.end(), [&](uintptr_t object) {
            return std::any_of(set.paths.begin(), set.paths.end(), [&](const RttiPointerPath& path) { return path.object == object; });
        });
    }
    set.classNames.resize(set.objects.size());
    if (set.fromDerived) {
        const size_t width = process.pointerWidth() == 4 ? 4 : 8;
        for (size_t i = 0; i < set.objects.size(); ++i) {
            uint64_t vtable = 0;
            auto read = process.read(set.objects[i], &vtable, width);
            if (!read || *read != width) continue;
            for (const auto& [address, other] : derived)
                if (address == vtable) { set.classNames[i] = other->name; break; }
        }
    }
    return set;
}

std::optional<std::string> rttiValueChange(const std::string& before, const std::string& now) {
    auto number = [](const std::string& text) -> std::optional<double> {
        if (text.empty()) return std::nullopt;
        char* end = nullptr;
        errno = 0;
        const double value = std::strtod(text.c_str(), &end);
        while (end && *end == ' ') ++end;
        if (errno || !end || *end || !std::isfinite(value)) return std::nullopt;
        return value;
    };
    const auto a = number(before), b = number(now);
    if (!a || !b || *a == *b) return std::nullopt;
    const double change = *b - *a;
    if (!std::isfinite(change)) return std::nullopt;
    char text[64];
    if (change == std::floor(change) && std::fabs(change) < 1e15) std::snprintf(text, sizeof text, "%lld", static_cast<long long>(change));
    else std::snprintf(text, sizeof text, "%.6g", change);
    return std::string(text);
}

RttiValueQuery rttiValueQuery(const std::string& number, const std::string& type) {
    RttiValueQuery query;
    if (!type.empty()) {
        if (const auto valueType = parseValueType(type))
            if (auto bytes = encodeTypedValue(*valueType, number)) query.encodings.emplace_back(type, std::move(*bytes));
        return query;
    }
    if (auto bytes = encodeTypedValue(ValueType::Int32, number)) {
        query.encodings.emplace_back("i32", std::move(*bytes));
        // A whole number: the floats that are shown as it. The exact float is in the range.
        char* end = nullptr;
        const double value = std::strtod(number.c_str(), &end);
        if (end && end != number.c_str() && std::isfinite(value) && std::fabs(value) < 1e9)
            query.roundedFloat = {value - 0.5, value + 0.5};
    } else if (auto asFloat = encodeTypedValue(ValueType::Float, number)) {
        query.encodings.emplace_back("float", std::move(*asFloat));
    }
    return query;
}

std::vector<RttiValueHit> findValueInObjects(ProcessHandle& process, const std::vector<uintptr_t>& objects,
                                             const std::vector<std::pair<std::string, std::vector<uint8_t>>>& encodings,
                                             size_t objectBytes, size_t innerBytes, size_t limit,
                                             std::optional<std::pair<double, double>> roundedFloat) {
    std::vector<RttiValueHit> hits;
    if (objects.empty() || (encodings.empty() && !roundedFloat) || !limit) return hits;
    const size_t width = process.pointerWidth() == 4 ? 4 : 8;
    objectBytes = std::clamp<size_t>(objectBytes, width, size_t(1) << 20);
    innerBytes = std::min<size_t>(innerBytes, size_t(1) << 16);
    RttiReader reader(process);
    // As much of an object as can be read: whole, else page by page up to
    // the first page that cannot.
    auto readObject = [&](uintptr_t address, size_t want, std::vector<uint8_t>& out) {
        out.assign(want, 0);
        auto all = process.read(address, out.data(), want);
        size_t got = all ? *all : 0;
        if (got < want) {
            got = 0;
            while (got < want) {
                const size_t step = std::min<size_t>(want - got, 4096 - (address + got) % 4096);
                auto part = process.read(address + got, out.data() + got, step);
                if (!part || *part != step) break;
                got += step;
            }
        }
        out.resize(got);
    };
    static const std::string kFloat = "float";
    auto search = [&](const std::vector<uint8_t>& bytes, const auto& found) {
        for (const auto& [name, value] : encodings) {
            if (value.empty() || value.size() > 16) continue;
            for (size_t at = 0; at + value.size() <= bytes.size(); at += value.size())
                if (std::memcmp(bytes.data() + at, value.data(), value.size()) == 0 && !found(static_cast<uint32_t>(at), name)) return false;
        }
        if (roundedFloat)
            for (size_t at = 0; at + 4 <= bytes.size(); at += 4) {
                float value;
                std::memcpy(&value, bytes.data() + at, 4);
                if (value >= roundedFloat->first && value < roundedFloat->second && !found(static_cast<uint32_t>(at), kFloat)) return false;
            }
        return true;
    };
    // One address is reported once: its first way in (an object reached
    // from several others would come once for each of them).
    std::unordered_map<uintptr_t, bool> reported;
    auto add = [&](RttiValueHit&& hit) {
        if (reported.emplace(hit.address(), true).second) hits.push_back(std::move(hit));
        return hits.size() < limit;
    };
    std::vector<uint8_t> outer, inner;
    for (uintptr_t object : objects) {
        if (hits.size() >= limit) break;
        readObject(object, objectBytes, outer);
        if (outer.size() < width) continue;
        // The object itself.
        if (!search(outer, [&](uint32_t at, const std::string& name) {
                RttiValueHit hit;
                hit.object = object; hit.offset = at; hit.type = name;
                return add(std::move(hit));
            })) break;
        // The objects it points to (not itself, each once).
        std::vector<uintptr_t> seen{object};
        for (size_t at = width; innerBytes && at + width <= outer.size() && hits.size() < limit && seen.size() < 512; at += width) {
            uint64_t target = 0;
            std::memcpy(&target, outer.data() + at, width);
            if (target < 0x10000 || target % width || std::find(seen.begin(), seen.end(), static_cast<uintptr_t>(target)) != seen.end()) continue;
            auto cls = reader.classOf(static_cast<uintptr_t>(target));
            if (!cls) continue;
            seen.push_back(static_cast<uintptr_t>(target));
            readObject(static_cast<uintptr_t>(target), innerBytes, inner);
            search(inner, [&](uint32_t innerAt, const std::string& name) {
                RttiValueHit hit;
                hit.object = object; hit.offset = static_cast<uint32_t>(at);
                hit.inner = static_cast<uintptr_t>(target); hit.innerOffset = innerAt;
                hit.innerClass = cls->name; hit.type = name;
                return add(std::move(hit));
            });
        }
    }
    return hits;
}

namespace {
// A PE file laid out in memory at its preferred base: only reads.
class PeImageProcess final : public ProcessHandle {
public:
    PeImageProcess(uintptr_t base, std::vector<uint8_t> image, bool wide) : base_(base), image_(std::move(image)), wide_(wide) {}
    pid_t pid() const override { return 0; }
    bool is64bit() const override { return wide_; }
    size_t pointerWidth(uintptr_t) override { return wide_ ? 8 : 4; }
    Result<size_t> read(uintptr_t address, void* buffer, size_t size) override {
        if (address < base_ || address - base_ >= image_.size()) return std::unexpected(std::make_error_code(std::errc::bad_address));
        const size_t n = std::min(size, image_.size() - static_cast<size_t>(address - base_));
        std::memcpy(buffer, image_.data() + (address - base_), n);
        return n;
    }
    Result<size_t> write(uintptr_t, const void*, size_t) override { return std::unexpected(std::make_error_code(std::errc::permission_denied)); }
    std::vector<MemoryRegion> queryRegions() override {
        MemoryRegion region;
        region.base = base_;
        region.size = image_.size();
        region.protection = MemProt::Read;
        region.type = MemType::Image;
        region.state = MemState::Committed;
        return {region};
    }
    std::optional<MemoryRegion> queryRegion(uintptr_t address) override {
        if (address < base_ || address - base_ >= image_.size()) return std::nullopt;
        return queryRegions().front();
    }
    Result<uintptr_t> allocate(size_t, MemProt, uintptr_t) override { return std::unexpected(std::make_error_code(std::errc::not_supported)); }
    Result<void> free(uintptr_t, size_t) override { return std::unexpected(std::make_error_code(std::errc::not_supported)); }
    Result<void> protect(uintptr_t, size_t, MemProt) override { return std::unexpected(std::make_error_code(std::errc::not_supported)); }
    std::vector<ModuleInfo> modules() override { return {}; }
    std::vector<ThreadInfo> threads() override { return {}; }

private:
    uintptr_t base_;
    std::vector<uint8_t> image_;
    bool wide_;
};
} // namespace

namespace {
constexpr uintptr_t kElfBase = 0x10000000;

// Little-endian fields of an ELF file, bounds-checked: 0 outside the file.
struct ElfBytes {
    std::span<const uint8_t> data;
    bool wide = false;
    uint64_t at(uint64_t offset, size_t size) const {
        if (offset > data.size() || data.size() - offset < size) return 0;
        uint64_t value = 0;
        std::memcpy(&value, data.data() + offset, size);
        return value;
    }
    uint64_t word(uint64_t offset) const { return at(offset, wide ? 8 : 4); }
};
} // namespace

std::vector<RttiClass> listRttiClassesInELFBytes(std::span<const uint8_t> file, std::string* error, size_t limit) {
    auto fail = [&](const char* why) { if (error) *error = why; return std::vector<RttiClass>{}; };
    constexpr uint64_t kMax = uint64_t(1) << 30;
    if (file.size() < 0x34 || file.size() > kMax) return fail("the file is empty or larger than 1 GiB");
    if (std::memcmp(file.data(), "\x7f" "ELF", 4) != 0) return fail("not a Linux program (no ELF header)");
    const bool wide = file[4] == 2;
    if ((file[4] != 1 && file[4] != 2) || file[5] != 1) return fail("an ELF file of a kind that is not read (not little-endian)");
    const ElfBytes elf{file, wide};
    const uint16_t machine = static_cast<uint16_t>(elf.at(0x12, 2));
    if (machine != 62 && machine != 3) return fail("an ELF file for a processor that is not read (x86-64 and i386 are)");
    const size_t width = wide ? 8 : 4;
    // A program built without PIE (ET_EXEC: older games, and some
    // distributions' builds) holds absolute addresses and has no relative
    // relocations: its image is read where it says it loads. Others
    // (ET_DYN) are placed at a base of the reader's choosing.
    const uintptr_t elfBase = elf.at(0x10, 2) == 2 ? 0 : kElfBase;
    const uint64_t headers = elf.word(wide ? 0x20 : 0x1C);
    const uint64_t headerSize = elf.at(wide ? 0x36 : 0x2A, 2), headerCount = elf.at(wide ? 0x38 : 0x2C, 2);
    if (!headerCount || headerCount > 256 || headerSize < (wide ? 56u : 32u)) return fail("the ELF file has no program headers");
    struct Segment { uint64_t offset, address, fileSize, memorySize; };
    std::vector<Segment> segments;
    uint64_t dynamicOffset = 0, dynamicSize = 0, top = 0;
    for (uint64_t i = 0; i < headerCount; ++i) {
        const uint64_t header = headers + i * headerSize;
        const uint32_t kind = static_cast<uint32_t>(elf.at(header, 4));
        const uint64_t offset = elf.word(header + (wide ? 8 : 4)), address = elf.word(header + (wide ? 16 : 8));
        const uint64_t fileSize = elf.word(header + (wide ? 32 : 16)), memorySize = elf.word(header + (wide ? 40 : 20));
        if (kind == 1) {   // PT_LOAD
            if (address > kMax || memorySize > kMax || fileSize > memorySize) return fail("the ELF file's segments are out of range");
            segments.push_back({offset, address, fileSize, memorySize});
            top = std::max(top, address + memorySize);
        } else if (kind == 2) {   // PT_DYNAMIC
            dynamicOffset = offset;
            dynamicSize = fileSize;
        }
    }
    if (segments.empty() || !top || top > kMax) return fail("the ELF file has nothing to load, or more than 1 GiB");
    // Zero-filled data makes an image larger than its file, but not by this
    // much: a small file that claims a gigabyte is not a program.
    if (top > uint64_t(file.size()) * 64 + (uint64_t(16) << 20)) return fail("the ELF file's segments are far larger than the file");
    // The image, with one more page for the stand-ins of the C++ runtime's classes.
    const uint64_t extra = (top + 0xfff) & ~uint64_t(0xfff);
    std::vector<uint8_t> image(static_cast<size_t>(extra + 0x1000), 0);
    for (const auto& segment : segments) {
        if (segment.offset >= file.size()) continue;
        const size_t count = static_cast<size_t>(std::min<uint64_t>(segment.fileSize, file.size() - segment.offset));
        std::memcpy(image.data() + segment.address, file.data() + segment.offset, count);
    }
    auto put = [&](uint64_t address, uint64_t value) {
        if (address <= image.size() && image.size() - address >= width) std::memcpy(image.data() + address, &value, width);
    };
    auto get = [&](uint64_t address) -> uint64_t {
        uint64_t value = 0;
        if (address <= image.size() && image.size() - address >= width) std::memcpy(&value, image.data() + address, width);
        return value;
    };
    // Stand-ins: for each of the runtime's type_info classes a vtable whose
    // slot before the first function points to a type_info naming the class.
    static const char* const kRuntime[3] = {"N10__cxxabiv117__class_type_infoE", "N10__cxxabiv120__si_class_type_infoE",
                                            "N10__cxxabiv121__vmi_class_type_infoE"};
    uint64_t standIn[3];
    for (int k = 0; k < 3; ++k) {
        const uint64_t table = extra + static_cast<uint64_t>(k) * 0x100, info = table + 0x40, name = table + 0x60;
        standIn[k] = table;                                   // where the symbol _ZTV... would be
        put(table + width, elfBase + info);                   // [offset to top][type_info]; functions follow
        put(info, elfBase + table + 2 * width);               // the type_info's own vtable: any readable place
        put(info + width, elfBase + name);
        std::memcpy(image.data() + name, kRuntime[k], std::strlen(kRuntime[k]) + 1);
    }
    // The dynamic section: where the relocations, the symbols and their names are.
    uint64_t rela = 0, relaSize = 0, rel = 0, relSize = 0, relr = 0, relrSize = 0, symbols = 0, strings = 0, stringsSize = 0;
    const uint64_t entry = wide ? 16 : 8;
    for (uint64_t at = dynamicOffset; dynamicSize >= entry && at <= dynamicOffset + dynamicSize - entry && at - dynamicOffset < (uint64_t(1) << 20); at += entry) {
        const uint64_t tag = elf.word(at), value = elf.word(at + width);
        if (!tag) break;
        switch (tag) {
        case 7: rela = value; break;
        case 8: relaSize = value; break;
        case 17: rel = value; break;
        case 18: relSize = value; break;
        case 36: relr = value; break;       // DT_RELR: packed relative relocations
        case 35: relrSize = value; break;   // DT_RELRSZ
        case 6: symbols = value; break;
        case 5: strings = value; break;
        case 10: stringsSize = value; break;
        default: break;
        }
    }
    std::unordered_map<std::string, uint64_t> outside;   // stand-ins made for type_infos of other libraries
    // A symbol's address in the image: its own when the file defines it, a
    // stand-in for the runtime's three classes or for another library's
    // type_info, else 0.
    // A symbol's name, empty when it has none within reach.
    auto symbolName = [&](uint64_t index) -> std::string {
        const uint64_t symbol = symbols + index * (wide ? 24 : 16);
        if (!symbols || !strings || symbol >= image.size() || image.size() - symbol < (wide ? 24u : 16u)) return {};
        uint32_t nameOffset = 0;
        std::memcpy(&nameOffset, image.data() + symbol, 4);
        const uint64_t name = strings + nameOffset;
        if (nameOffset >= stringsSize || name >= image.size()) return {};
        const size_t most = static_cast<size_t>(std::min<uint64_t>(image.size() - name, 300));
        const size_t length = strnlen(reinterpret_cast<const char*>(image.data() + name), most);
        if (length >= most) return {};
        return std::string(reinterpret_cast<const char*>(image.data() + name), length);
    };
    auto symbolAddress = [&](uint64_t index) -> uint64_t {
        const uint64_t symbol = symbols + index * (wide ? 24 : 16);
        if (!symbols || symbol >= image.size() || image.size() - symbol < (wide ? 24u : 16u)) return 0;
        uint32_t nameOffset = 0;
        std::memcpy(&nameOffset, image.data() + symbol, 4);
        uint16_t section = 0;
        std::memcpy(&section, image.data() + symbol + (wide ? 6 : 14), 2);
        const uint64_t value = get(symbol + (wide ? 8 : 4));
        if (section != 0) return value ? elfBase + value : 0;
        const uint64_t name = strings + nameOffset;
        if (!strings || nameOffset >= stringsSize || name >= image.size()) return 0;
        const size_t most = static_cast<size_t>(std::min<uint64_t>(image.size() - name, 300));
        const std::string text(reinterpret_cast<const char*>(image.data() + name),
                               strnlen(reinterpret_cast<const char*>(image.data() + name), most));
        if (text.size() >= most) return 0;   // no end within reach: not a name
        for (int k = 0; k < 3; ++k)
            if (text == std::string("_ZTV") + kRuntime[k]) return elfBase + standIn[k];
        // The type_info of a class of another library (a base class from Qt,
        // from the engine's own library): a stand-in that carries its name,
        // so the base is named. "_ZTI" + the name the type_info would hold.
        if (text.size() > 5 && text.compare(0, 4, "_ZTI") == 0 && outside.size() < 20000) {
            if (auto known = outside.find(text); known != outside.end()) return known->second;
            const uint64_t info = image.size();
            image.resize(image.size() + 2 * width + text.size() - 4 + 1 + 16, 0);
            put(info, elfBase + standIn[0] + 2 * width);          // as a plain class: no bases of its own are known
            put(info + width, elfBase + info + 2 * width);
            std::memcpy(image.data() + info + 2 * width, text.c_str() + 4, text.size() - 4);
            outside.emplace(text, elfBase + info);
            return elfBase + info;
        }
        return 0;
    };
    auto relocate = [&](uint64_t table, uint64_t size, bool withAddend) {
        const uint64_t each = withAddend ? (wide ? 24 : 12) : (wide ? 16 : 8);
        if (!table || table >= image.size()) return;
        size = std::min<uint64_t>(size, image.size() - table);
        for (uint64_t at = table; at + each <= table + size; at += each) {
            const uint64_t place = get(at), info = get(at + width);
            const uint64_t addend = withAddend ? get(at + 2 * width) : get(place);
            const uint32_t kind = wide ? static_cast<uint32_t>(info) : static_cast<uint32_t>(info & 0xff);
            const uint64_t symbol = wide ? info >> 32 : info >> 8;
            if (kind == 8) {                                   // R_X86_64_RELATIVE, R_386_RELATIVE
                put(place, elfBase + addend);
            } else if (kind == 1 || kind == 6) {               // a symbol's address: _64 or _32, and GLOB_DAT
                if (const uint64_t target = symbolAddress(symbol)) put(place, target + (kind == 1 ? addend : 0));
            } else if (kind == 5) {                            // COPY: the runtime's vtable is copied to here
                // The copy's symbol is defined in the program itself (at the
                // copy), so it is known by its name, not by where it points.
                const std::string name = symbolName(symbol);
                for (int k = 0; k < 3; ++k)
                    if (name == std::string("_ZTV") + kRuntime[k]) put(place + width, get(standIn[k] + width));
            }
        }
    };
    relocate(rela, relaSize, true);
    relocate(rel, relSize, false);
    // Packed relative relocations (-z pack-relative-relocs, the default of
    // some distributions' compilers, Fedora 44's among them): an even word
    // is an address to relocate, an odd word a bitmap of the words after
    // the last one. The value already in place is the addend.
    if (relr && relr < image.size()) {
        const uint64_t end = relr + std::min<uint64_t>(relrSize, image.size() - relr);
        const uint64_t bits = 8 * width - 1;
        uint64_t next = 0;
        for (uint64_t at = relr; at + width <= end; at += width) {
            const uint64_t word = get(at);
            if (!(word & 1)) {
                put(word, elfBase + get(word));
                next = word + width;
            } else {
                for (uint64_t bit = 1; bit <= bits; ++bit)
                    if ((word >> bit) & 1) put(next + (bit - 1) * width, elfBase + get(next + (bit - 1) * width));
                next += bits * width;
            }
        }
    }
    // Only the file's own image is searched: the stand-ins after it are
    // there to be read, not to be listed as classes.
    PeImageProcess process(elfBase, std::move(image), wide);
    auto classes = listRttiClasses(process, {{elfBase, elfBase + static_cast<uintptr_t>(extra)}}, limit);
    if (classes.empty() && error) *error = "no classes with RTTI in the file (built without it, or not C++)";
    return classes;
}

std::vector<RttiClass> listRttiClassesInFile(const std::string& path, std::string* error, size_t limit) {
    std::ifstream file(path, std::ios::binary | std::ios::ate);
    const auto end = file ? file.tellg() : std::ifstream::pos_type(-1);
    if (!file || end <= 0 || static_cast<uint64_t>(end) > (uint64_t(1) << 30)) {
        if (error) *error = !file ? "the file cannot be opened" : "the file is empty or larger than 1 GiB";
        return {};
    }
    std::vector<uint8_t> raw(static_cast<size_t>(end));
    file.seekg(0);
    if (!file.read(reinterpret_cast<char*>(raw.data()), static_cast<std::streamsize>(raw.size()))) {
        if (error) *error = "the file cannot be read";
        return {};
    }
    if (raw.size() >= 4 && std::memcmp(raw.data(), "\x7f" "ELF", 4) == 0) return listRttiClassesInELFBytes(raw, error, limit);
    return listRttiClassesInPEBytes(raw, error, limit);
}

std::vector<RttiClass> listRttiClassesInPE(const std::string& path, std::string* error, size_t limit) {
    std::ifstream file(path, std::ios::binary | std::ios::ate);
    const auto end = file ? file.tellg() : std::ifstream::pos_type(-1);
    if (!file || end <= 0 || static_cast<uint64_t>(end) > (uint64_t(1) << 30)) {
        if (error) *error = !file ? "the file cannot be opened" : "the file is empty or larger than 1 GiB";
        return {};
    }
    std::vector<uint8_t> raw(static_cast<size_t>(end));
    file.seekg(0);
    if (!file.read(reinterpret_cast<char*>(raw.data()), static_cast<std::streamsize>(raw.size()))) {
        if (error) *error = "the file cannot be read";
        return {};
    }
    return listRttiClassesInPEBytes(raw, error, limit);
}

std::vector<RttiClass> listRttiClassesInPEBytes(std::span<const uint8_t> raw, std::string* error, size_t limit) {
    auto fail = [&](const char* why) { if (error) *error = why; return std::vector<RttiClass>{}; };
    constexpr uint64_t kMax = uint64_t(1) << 30;
    if (raw.empty() || raw.size() > kMax) return fail("the file is empty or larger than 1 GiB");
    auto header = parsePEHeaderInfo(raw.first(std::min<size_t>(raw.size(), 0x10000)));
    if (!header) return fail("not a Windows program (no PE header)");
    // The image as the loader lays it out: every section at its address.
    uint64_t size = header->sizeOfImage;
    for (const auto& section : header->sections)
        size = std::max<uint64_t>(size, uint64_t(section.rva) + std::max(section.virtualSize, section.rawSize));
    if (!size || size > kMax) return fail("the program's image is larger than 1 GiB");
    std::vector<uint8_t> image(static_cast<size_t>(size), 0);
    std::memcpy(image.data(), raw.data(), std::min<size_t>({raw.size(), image.size(), size_t(header->sizeOfHeaders)}));
    for (const auto& section : header->sections) {
        if (section.rawOffset >= raw.size() || section.rva >= image.size()) continue;
        size_t count = std::min<size_t>(section.rawSize, raw.size() - section.rawOffset);
        if (section.virtualSize) count = std::min<size_t>(count, section.virtualSize);
        count = std::min<size_t>(count, image.size() - section.rva);
        std::memcpy(image.data() + section.rva, raw.data() + section.rawOffset, count);
    }
    // A 32-bit image keeps plain pointers, valid at its preferred base only.
    const uintptr_t base = static_cast<uintptr_t>(header->imageBase ? header->imageBase : 0x10000);
    if (base + size < base) return fail("the program's image base is out of range");
    PeImageProcess process(base, std::move(image), header->pe32Plus);
    auto classes = listRttiClasses(process, {{base, base + static_cast<uintptr_t>(size)}}, limit);
    if (classes.empty() && error) *error = "no classes with RTTI in the file (built without it, not C++, or its data is packed)";
    return classes;
}

} // namespace ce
