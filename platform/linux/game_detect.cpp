#include "platform/linux/game_detect.hpp"

#include <iterator>
#include <cstdio>
#include <cctype>
#include <algorithm>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <sstream>

namespace ce::os {

namespace fs = std::filesystem;

namespace {

// The value of `"key"  "value"` on a VDF/ACF line, or nullopt.
std::optional<std::pair<std::string, std::string>> vdfPair(const std::string& line) {
    std::vector<std::string> quoted;
    size_t i = 0;
    while (quoted.size() < 2 && (i = line.find('"', i)) != std::string::npos) {
        std::string text;
        for (++i; i < line.size() && line[i] != '"'; ++i) {
            if (line[i] == '\\' && i + 1 < line.size()) ++i;
            text += line[i];
        }
        if (i >= line.size()) break;
        ++i;
        quoted.push_back(std::move(text));
    }
    if (quoted.size() != 2) return std::nullopt;
    return std::make_pair(quoted[0], quoted[1]);
}

std::vector<std::string> steamRoots() {
    std::vector<std::string> roots;
    const char* home = std::getenv("HOME");
    if (!home || !*home) return roots;
    for (const char* rel : {"/.local/share/Steam", "/.steam/steam", "/.steam/root",
                            "/.var/app/com.valvesoftware.Steam/.local/share/Steam"}) {
        std::error_code ec;
        const std::string root = std::string(home) + rel;
        if (fs::is_directory(root + "/steamapps", ec)) roots.push_back(root);
    }
    return roots;
}

} // namespace

std::string GameInfo::label() const {
    std::string out = title;
    auto add = [&](const std::string& part) {
        if (part.empty()) return;
        if (!out.empty()) out += " · ";
        out += part;
    };
    add(launcher);
    add(proton ? "Proton" : wine ? "Wine" : "");
    return out;
}

std::vector<std::string> steamLibraryFolders(const std::string& vdf) {
    std::vector<std::string> folders;
    std::ifstream in(vdf);
    std::string line;
    while (std::getline(in, line))
        if (auto pair = vdfPair(line); pair && pair->first == "path" && !pair->second.empty())
            folders.push_back(pair->second);
    return folders;
}

std::string steamManifestName(const std::string& acf) {
    std::ifstream in(acf);
    std::string line;
    while (std::getline(in, line))
        if (auto pair = vdfPair(line); pair && pair->first == "name") return pair->second;
    return {};
}

std::string steamGameName(const std::string& appId) {
    if (appId.empty() || appId.find_first_not_of("0123456789") != std::string::npos) return {};
    static std::mutex mutex;
    static std::map<std::string, std::string> cache;
    std::lock_guard lock(mutex);
    if (auto it = cache.find(appId); it != cache.end()) return it->second;
    std::vector<std::string> libraries;
    for (const auto& root : steamRoots()) {
        libraries.push_back(root);
        for (auto& folder : steamLibraryFolders(root + "/steamapps/libraryfolders.vdf")) libraries.push_back(folder);
    }
    std::string name;
    for (const auto& library : libraries) {
        name = steamManifestName(library + "/steamapps/appmanifest_" + appId + ".acf");
        if (!name.empty()) break;
    }
    cache[appId] = name;
    return name;
}

std::optional<GameInfo> gameFromEnvironment(const std::map<std::string, std::string>& env,
                                            std::string (*steamName)(const std::string&)) {
    auto get = [&](const char* key) -> std::string {
        auto it = env.find(key);
        return it == env.end() ? std::string() : it->second;
    };
    GameInfo info;
    // SteamAppId is the game; SteamGameId is the same for Steam games and a
    // large shortcut ID for a non-Steam game added to the library.
    std::string appId = get("SteamAppId");
    if (appId.empty() || appId == "0") appId = get("STEAM_COMPAT_APP_ID");
    if (appId.empty() || appId == "0") appId = get("SteamGameId");
    if (!appId.empty() && appId != "0") {
        info.launcher = "Steam";
        info.appId = appId;
        if (steamName) info.title = steamName(appId);
    }
    const std::string compat = get("STEAM_COMPAT_DATA_PATH");
    if (!compat.empty()) {
        info.proton = info.wine = true;
        info.prefix = compat + "/pfx";
    }
    if (const std::string prefix = get("WINEPREFIX"); !prefix.empty()) {
        info.wine = true;
        if (info.prefix.empty()) info.prefix = prefix;
    }
    if (!get("WINELOADER").empty() || !get("WINESERVER").empty()) info.wine = true;
    if (info.launcher.empty() && !info.wine) return std::nullopt;
    return info;
}

std::optional<GameInfo> detectGame(pid_t pid) {
    std::ifstream in("/proc/" + std::to_string(pid) + "/environ", std::ios::binary);
    if (!in) return std::nullopt;
    std::map<std::string, std::string> env;
    std::string entry;
    size_t total = 0;
    while (std::getline(in, entry, '\0') && (total += entry.size()) < (4u << 20)) {
        const size_t eq = entry.find('=');
        if (eq != std::string::npos) env.emplace(entry.substr(0, eq), entry.substr(eq + 1));
    }
    auto info = gameFromEnvironment(env, steamGameName);
    // Steam passes its compatibility variables to native games too (the
    // Linux runtime's container): a process is under Wine only when Wine runs
    // it. Hollow Knight's native build showed as "Proton" otherwise.
    if (info && info->wine && !runsUnderWine(pid)) {
        info->wine = info->proton = false;
        info->prefix.clear();
        if (info->launcher.empty()) return std::nullopt;
    }
    return info;
}

bool runsUnderWine(pid_t pid) {
    std::error_code ec;
    const std::string exe = std::filesystem::read_symlink("/proc/" + std::to_string(pid) + "/exe", ec).filename().string();
    if (exe.find("wine") != std::string::npos) return true;
    // Proton and Wine map their ntdll (ntdll.so, and ntdll.dll into the game).
    std::ifstream maps("/proc/" + std::to_string(pid) + "/maps");
    std::string line;
    for (size_t n = 0; std::getline(maps, line) && n < 200000; ++n)
        if (line.find("/ntdll.so") != std::string::npos || line.find("/ntdll.dll") != std::string::npos) return true;
    return false;
}

std::string otherTrainerNamedBy(const std::string& text) {
    std::string lower(text.size(), '\0');
    std::transform(text.begin(), text.end(), lower.begin(), [](unsigned char c) { return char(std::tolower(c)); });
    struct Known { const char* word; const char* name; };
    // Names seen in a game's maps or in the command line that started it.
    static const Known known[] = {
        {"cheathappens", "Aurora (Cheat Happens)"}, {"ch_helper", "Aurora (Cheat Happens)"},
        {"ch_overlay", "Aurora (Cheat Happens)"},   {"auroralauncher", "Aurora (Cheat Happens)"},
        {"wemod", "WeMod"},                         {"plitch", "PLITCH"},
        {"vehdebug-", "Cheat Engine"},              {"cheatengine-", "Cheat Engine"},
    };
    for (const auto& k : known)
        if (lower.find(k.word) != std::string::npos) return k.name;
    return {};
}

std::string otherTrainerIn(pid_t pid) {
    {
        std::ifstream maps("/proc/" + std::to_string(pid) + "/maps");
        std::string line;
        for (size_t n = 0; std::getline(maps, line) && n < 200000; ++n) {
            const size_t path = line.find('/');
            if (path == std::string::npos) continue;
            if (auto name = otherTrainerNamedBy(line.substr(path)); !name.empty()) return name;
        }
    }
    // The parents: a launcher that starts the game with its trainer.
    pid_t at = pid;
    for (int depth = 0; depth < 12 && at > 1; ++depth) {
        std::ifstream stat("/proc/" + std::to_string(at) + "/stat");
        std::string text((std::istreambuf_iterator<char>(stat)), std::istreambuf_iterator<char>());
        const size_t close = text.rfind(')');
        if (close == std::string::npos) break;
        long parent = 0;
        char state = 0;
        if (std::sscanf(text.c_str() + close + 1, " %c %ld", &state, &parent) != 2 || parent <= 1) break;
        at = static_cast<pid_t>(parent);
        std::ifstream cmd("/proc/" + std::to_string(at) + "/cmdline", std::ios::binary);
        std::string line((std::istreambuf_iterator<char>(cmd)), std::istreambuf_iterator<char>());
        // The program only, not its arguments: a shell whose command text
        // mentions a trainer is not one.
        line.resize(std::min(line.find('\0'), std::min<size_t>(line.size(), 4096)));
        if (auto name = otherTrainerNamedBy(line); !name.empty()) return name;
    }
    return {};
}

std::vector<std::string> processProgramNames(pid_t pid) {
    std::vector<std::string> names;
    auto add = [&](std::string name) {
        if (const size_t slash = name.find_last_of("/\\"); slash != std::string::npos) name.erase(0, slash + 1);
        while (!name.empty() && (name.back() == '\n' || name.back() == ' ')) name.pop_back();
        if (name.size() > 200) name.resize(200);
        if (!name.empty() && std::find(names.begin(), names.end(), name) == names.end()) names.push_back(std::move(name));
    };
    const std::string base = "/proc/" + std::to_string(pid);
    std::error_code ec;
    const auto exe = std::filesystem::read_symlink(base + "/exe", ec);
    if (!ec) {
        std::string path = exe.string();
        if (const size_t deleted = path.rfind(" (deleted)"); deleted != std::string::npos && deleted + 10 == path.size()) path.resize(deleted);
        add(path);
    }
    {
        std::ifstream in(base + "/cmdline", std::ios::binary);
        std::string first;
        std::getline(in, first, '\0');
        add(first);
    }
    {
        std::ifstream in(base + "/comm");
        std::string comm;
        std::getline(in, comm);
        add(comm);
    }
    return names;
}

} // namespace ce::os
