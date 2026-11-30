#pragma once
/// Small text helpers shared by the table, script and game checks.

#include <cctype>
#include <string>

namespace ce::text {

inline std::string lower(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

/// Without leading and trailing white space.
inline std::string trim(const std::string& s) {
    size_t a = 0, b = s.size();
    while (a < b && std::isspace(static_cast<unsigned char>(s[a]))) ++a;
    while (b > a && std::isspace(static_cast<unsigned char>(s[b - 1]))) --b;
    return s.substr(a, b - a);
}

inline bool endsWith(const std::string& s, const std::string& tail) {
    return s.size() >= tail.size() && s.compare(s.size() - tail.size(), tail.size(), tail) == 0;
}

/// An Auto Assembler script without its comments: {...} blocks (but not the
/// {$lua}/{$asm} directives) and // to the end of the line. Line breaks inside
/// a removed block are kept, so line numbers stay the same.
inline std::string stripAaComments(const std::string& script) {
    std::string out;
    out.reserve(script.size());
    for (size_t i = 0; i < script.size();) {
        if (script[i] == '{' && (i + 1 >= script.size() || script[i + 1] != '$')) {
            const size_t end = script.find('}', i);
            if (end == std::string::npos) break;
            for (size_t k = i; k < end; ++k) if (script[k] == '\n') out += '\n';
            i = end + 1;
        } else if (script.compare(i, 2, "//") == 0) {
            while (i < script.size() && script[i] != '\n') ++i;
        } else {
            out += script[i++];
        }
    }
    return out;
}

/// The script with its comments (as stripAaComments() sees them) replaced by
/// spaces, so every position still points at the same place in the script.
inline std::string blankAaComments(const std::string& script) {
    std::string out = script;
    for (size_t i = 0; i < out.size();) {
        if (out[i] == '{' && (i + 1 >= out.size() || out[i + 1] != '$')) {
            const size_t end = out.find('}', i);
            const size_t stop = end == std::string::npos ? out.size() : end + 1;
            for (size_t k = i; k < stop; ++k) if (out[k] != '\n' && out[k] != '\r') out[k] = ' ';
            i = stop;
        } else if (out.compare(i, 2, "//") == 0) {
            while (i < out.size() && out[i] != '\n' && out[i] != '\r') out[i++] = ' ';
        } else {
            ++i;
        }
    }
    return out;
}

} // namespace ce::text
