#include "core/table_search.hpp"

#include <cctype>
#include <cstdio>

namespace ce {

std::string urlQueryEncode(const std::string& text) {
    std::string out;
    for (unsigned char c : text) {
        if (std::isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~') out += static_cast<char>(c);
        else if (c == ' ') out += '+';
        else {
            char hex[4];
            std::snprintf(hex, sizeof hex, "%%%02X", c);
            out += hex;
        }
    }
    return out;
}

std::string tableSearchName(const std::string& titleOrProgram) {
    std::string name = titleOrProgram;
    if (const size_t slash = name.find_last_of("/\\"); slash != std::string::npos) name = name.substr(slash + 1);
    auto lower = [](std::string s) { for (auto& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c))); return s; };
    for (const char* ext : {".exe", ".x86_64", ".x86", ".bin", ".sh", ".appimage"})
        if (std::string l = lower(name); l.size() > std::string(ext).size() && l.ends_with(ext)) name.resize(name.size() - std::string(ext).size());
    // Unreal's and other engines' build suffixes say nothing about the game.
    for (const char* suffix : {"-win64-shipping", "-wingdk-shipping", "-linux-shipping", "-shipping", "_x64"})
        if (std::string l = lower(name); l.size() > std::string(suffix).size() && l.ends_with(suffix))
            name.resize(name.size() - std::string(suffix).size());
    for (auto& c : name) if (c == '_' || c == '-') c = ' ';
    // Collapse spaces and trim.
    std::string out;
    for (char c : name) {
        if (c == ' ' && (out.empty() || out.back() == ' ')) continue;
        out += c;
    }
    while (!out.empty() && out.back() == ' ') out.pop_back();
    return out;
}

std::vector<TableSearchLink> tableSearchLinks(const std::string& game) {
    if (game.empty()) return {};
    const std::string q = urlQueryEncode(game);
    return {
        {"FearLess Cheat Engine forum", "https://fearlessrevolution.com/search.php?keywords=" + q + "&terms=all&sf=titleonly"},
        {"GitHub (.CT files)", "https://github.com/search?type=code&q=" + urlQueryEncode("\"" + game + "\" extension:CT")},
        {"Web search", "https://duckduckgo.com/?q=" + urlQueryEncode(game + " cheat engine table")},
    };
}

} // namespace ce
