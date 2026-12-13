#include "analysis/unity_player.hpp"

#include <algorithm>
#include <string>
#include <cctype>
#include <initializer_list>

namespace ce {

std::vector<std::string> nameWords(std::string_view name) {
    std::vector<std::string> out;
    std::string word;
    auto flush = [&] { if (!word.empty()) out.push_back(word); word.clear(); };
    for (size_t i = 0; i < name.size(); ++i) {
        const unsigned char c = static_cast<unsigned char>(name[i]);
        if (!std::isalnum(c)) { flush(); continue; }
        const bool upper = std::isupper(c), digit = std::isdigit(c);
        if (!word.empty()) {
            const unsigned char prev = static_cast<unsigned char>(name[i - 1]);
            const bool nextLower = i + 1 < name.size() && std::islower(static_cast<unsigned char>(name[i + 1]));
            if ((upper && (std::islower(prev) || std::isdigit(prev))) || (upper && std::isupper(prev) && nextLower) ||
                (digit != bool(std::isdigit(prev))))
                flush();
        }
        word += char(std::tolower(c));
    }
    flush();
    return out;
}

namespace {
std::vector<std::string> words(std::string_view name) { return nameWords(name); }
bool among(const std::string& word, std::initializer_list<const char*> list) {
    for (const char* entry : list) if (word == entry) return true;
    return false;
}
} // namespace

int playerClassScore(std::string_view fullName) {
    // The class's own name: after the namespace and any outer class.
    const size_t cut = fullName.find_last_of("./+$");
    const std::string_view own = cut == std::string_view::npos ? fullName : fullName.substr(cut + 1);
    if (own.empty() || own.front() == '<') return 0;   // compiler-made classes
    // The engine's and the runtime's own classes are never the game's
    // (UnityEngine.CharacterInfo, System.Xml.XmlCharacterData, TMPro...).
    // So are the classes of libraries games ship with: Rewired.Player is an
    // input library's player (ranked first on Blasphemous), not the game's.
    for (const char* engine : {"UnityEngine.", "Unity.", "System.", "Mono.", "Microsoft.", "TMPro", "InControl.", "Steamworks.",
                               "Rewired.", "Photon.", "ExitGames.", "Mirror.", "Fusion.", "DG.Tweening.", "Sirenix.", "Cinemachine.",
                               "FMOD.", "FMODUnity.", "Spine.", "PlayFab.", "Zenject.", "UniRx.", "Cysharp.", "Newtonsoft.",
                               "Febucci.", "Coffee.", "Lean.", "Pathfinding.", "AK.", "CodeStage.", "I2.",
                               // Online services and stores: on Disco Elysium the Epic Online
                               // Services classes ranked above the game's PlayerCharacterState.
                               "Epic.", "PlayEveryWare.", "Galaxy.", "Discord.", "Facepunch.", "GooglePlayGames.",
                               "Firebase.", "Google.", "Facebook.", "Oculus.", "Valve.", "Sony.", "XGamingRuntime."})
        if (fullName.starts_with(engine)) return 0;
    // A class named Player inside a namespace of operations, options or
    // targets is a choice in some list, not the player (Skul:
    // Characters.Operations.FindOptions.Player was ranked first), and one
    // under Tutorials, Demo or Examples is not the game's own.
    if (cut != std::string_view::npos) {
        std::string_view rest = fullName.substr(0, cut);
        while (!rest.empty()) {
            const size_t dot = rest.find_last_of("./+$");
            const std::string_view segment = dot == std::string_view::npos ? rest : rest.substr(dot + 1);
            for (const auto& word : words(segment))
                if (among(word, {"operations", "operation", "options", "option", "targets", "tutorials", "tutorial",
                                 "demo", "demos", "example", "examples", "sample", "samples", "editor", "tests",
                                 "test", "testing", "events", "triggers", "shots"}))
                    return 0;
            rest = dot == std::string_view::npos ? std::string_view{} : rest.substr(0, dot);
        }
    }
    // An interface (IPlayerActions): no object of its own.
    if (own.size() > 1 && own[0] == 'I' && std::isupper(static_cast<unsigned char>(own[1]))) return 0;
    const auto parts = words(own);
    if (parts.empty()) return 0;
    std::string joined;
    for (const auto& part : parts) joined += part;
    int score = 0;
    for (const auto& part : parts) {
        int value = 0;
        if (part == "player") value = 50;
        else if (part == "hero") value = 45;
        else if (among(part, {"character", "avatar", "protagonist", "pc"})) value = 30;
        score = std::max(score, value);
    }
    if (!score && among(joined, {"gamemanager", "gamedata", "savedata", "gamestate"})) score = 25;
    if (!score) return 0;
    if (parts.size() == 1 && (parts[0] == "player" || parts[0] == "hero")) score += 35;
    // Classes that keep the state itself.
    const std::string& last = parts.back();
    if (parts.size() > 1) {
        if (among(last, {"data", "stats", "status", "state", "info", "attributes", "save", "profile"})) score += 30;
        else if (among(last, {"controller", "health", "inventory", "wallet", "manager", "character", "vitals"})) score += 15;
    }
    // Classes about the player but holding none of its values.
    for (const auto& part : parts)
        if (among(part, {"ui", "menu", "hud", "input", "camera", "cam", "audio", "sound", "sfx", "anim", "animator",
                         "animation", "effect", "effects", "fx", "vfx", "editor", "prefs", "spawn", "spawner", "event",
                         "events", "button", "panel", "view", "display", "text", "label", "icon", "prefab", "trigger",
                         "detector", "test", "tests", "debug", "tutorial", "achievement", "network", "net", "config",
                         "settings", "loader", "pool", "selection", "select", "creation", "utils", "util", "helper",
                         "extensions", "portrait", "preview", "demo", "example", "sample", "index", "list",
                         // controller and platform profiles (InControl's NexusPlayerAndroidUnityProfile),
                         // transitions, caches and cleanup helpers
                         "android", "ios", "mac", "windows", "linux", "remote", "native", "device", "gamepad",
                         "transition", "cleanup", "cache", "cached", "guitar", "vibration", "rumble",
                         // a walk over characters of text (CharacterIterator)
                         "iterator", "iter"}))
            return 0;
    // Longer names are usually narrower helpers.
    score -= static_cast<int>(std::min<size_t>(own.size(), 40) / 8);
    return std::max(score, 0);
}

std::vector<size_t> likelyPlayerClasses(const std::vector<std::string>& fullNames, size_t limit) {
    std::vector<std::pair<int, size_t>> ranked;
    for (size_t i = 0; i < fullNames.size(); ++i)
        if (int score = playerClassScore(fullNames[i]); score > 0) ranked.emplace_back(score, i);
    std::stable_sort(ranked.begin(), ranked.end(), [](const auto& a, const auto& b) { return a.first > b.first; });
    if (ranked.size() > limit) ranked.resize(limit);
    std::vector<size_t> out;
    for (const auto& [score, index] : ranked) out.push_back(index);
    return out;
}

int cppPlayerClassScore(std::string_view fullName) {
    // Templates and names the demangler left as written.
    if (fullName.empty() || fullName.front() == '.' || fullName.front() == '?' ||
        fullName.find('<') != std::string_view::npos || fullName.find('$') != std::string_view::npos) return 0;
    // Middleware: physics and animation (Havok), interface (Scaleform),
    // sound and video (CRI, Wwise, FMOD, Bink), and the C++ library.
    for (const char* library : {"hk", "bhk", "std::", "boost::", "Cri", "GFx", "Scaleform::", "AK::", "Ak", "FMOD", "Bink",
                                "physx::", "Nv", "NVSDK", "Steam", "ISteam", "google::", "Concurrency::", "Microsoft::", "Windows::",
                                "MF", "IMF", "DL::", "DLUI", "Epic::", "EOS", "Modio::", "nlohmann::", "tbb::", "ATL::",
                                // Text (ICU, in Unreal) and images (OpenEXR): icu_64::CharacterIterator
                                "icu_", "Iex_", "Imf_", "Imath_"})
        if (fullName.starts_with(library) && fullName.size() > std::char_traits<char>::length(library) &&
            (library[std::char_traits<char>::length(library) - 1] == ':' ||
             library[std::char_traits<char>::length(library) - 1] == '_' ||
             std::isupper(static_cast<unsigned char>(fullName[std::char_traits<char>::length(library)])) ||
             std::islower(static_cast<unsigned char>(library[0]))))
            return 0;
    // The scorer reads namespaces as dots.
    std::string dotted;
    dotted.reserve(fullName.size());
    for (size_t i = 0; i < fullName.size(); ++i) {
        if (fullName[i] == ':' && i + 1 < fullName.size() && fullName[i + 1] == ':') { dotted += '.'; ++i; }
        else dotted += fullName[i];
    }
    int score = playerClassScore(dotted);
    if (!score) return 0;
    const size_t cut = dotted.find_last_of('.');
    // A namespace of network code holds the player as others see it, or a
    // message about it (FromNet::FNPlayer, Frpg2RequestMessage::PlayerStatus).
    if (cut != std::string::npos)
        for (const auto& word : nameWords(std::string_view(dotted).substr(0, cut)))
            if (among(word, {"net", "network", "online", "request", "message", "messages", "protocol", "rpc", "steam", "replication"}))
                return 0;
    const auto parts = nameWords(cut == std::string::npos ? std::string_view(dotted) : std::string_view(dotted).substr(cut + 1));
    // An engine's prefix before the name ("idPlayer", "CPlayer", "CR4Player",
    // "APlayerCharacter"): what follows it is the class's name.
    size_t first = 0;
    while (first + 1 < parts.size() && parts[first].size() <= 2) ++first;
    const size_t named = parts.size() - first;
    if (first > 0 && named == 1 && (parts[first] == "player" || parts[first] == "hero")) score += 35;
    if (named == 2 && parts[first] == "player" && parts[first + 1] == "character") score += 20;
    // FromSoftware: PlayerIns, ChrIns are the instances in the world; in
    // REDengine a character in the world is a puppet (PlayerPuppet).
    if (parts.size() > 1 && (parts.back() == "ins" || parts.back() == "puppet")) score += 30;
    // A class nested in another ("idTarget_PlayerStatus::FCS_...") is a helper of it.
    if (std::count(dotted.begin(), dotted.end(), '.') > 1) score -= 10;
    return std::max(score, 0);
}

std::vector<size_t> likelyCppPlayerClasses(const std::vector<std::string>& fullNames, size_t limit) {
    std::vector<std::pair<int, size_t>> ranked;
    for (size_t i = 0; i < fullNames.size(); ++i)
        if (int score = cppPlayerClassScore(fullNames[i]); score > 0) ranked.emplace_back(score, i);
    std::stable_sort(ranked.begin(), ranked.end(), [&](const auto& a, const auto& b) {
        return a.first != b.first ? a.first > b.first : fullNames[a.second].size() < fullNames[b.second].size();
    });
    if (ranked.size() > limit) ranked.resize(limit);
    std::vector<size_t> out;
    for (const auto& [score, index] : ranked) out.push_back(index);
    return out;
}

} // namespace ce
