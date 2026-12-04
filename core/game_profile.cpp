#include "analysis/rtti.hpp"
#include "core/game_profile.hpp"
#include "analysis/pe_exports.hpp"

#include "analysis/appearance.hpp"
#include "platform/process_api.hpp"
#include "platform/linux/game_detect.hpp"

#include <algorithm>
#include <deque>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <cctype>

namespace ce {

namespace {

constexpr size_t kMaxText = 4000, kMaxItems = 200;

std::string lower(std::string_view s) {
    std::string out(s);
    for (char& c : out) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return out;
}

// Valid UTF-8 of at most kMaxText bytes: each byte of a broken sequence
// becomes U+FFFD, and the cut falls between characters. (Cutting first and
// cleaning when written let a cleaned file grow past the cap, so reading it
// back cut it again: fuzz_game_profile.)
std::string cleanText(std::string_view in) {
    std::string out;
    out.reserve(std::min(in.size(), kMaxText));
    for (size_t i = 0; i < in.size();) {
        const auto c = static_cast<unsigned char>(in[i]);
        size_t length = c < 0x80 ? 1 : (c >> 5) == 0x6 ? 2 : (c >> 4) == 0xE ? 3 : (c >> 3) == 0x1E ? 4 : 0;
        bool valid = length > 0 && i + length <= in.size();
        for (size_t k = 1; valid && k < length; ++k)
            valid = (static_cast<unsigned char>(in[i + k]) & 0xC0) == 0x80;
        if (valid && length > 1) {
            // Overlong forms, surrogates and code points past U+10FFFF.
            uint32_t cp = c & (0x7F >> length);
            for (size_t k = 1; k < length; ++k) cp = (cp << 6) | (static_cast<unsigned char>(in[i + k]) & 0x3F);
            valid = cp >= (length == 2 ? 0x80u : length == 3 ? 0x800u : 0x10000u) && cp <= 0x10FFFF &&
                    !(cp >= 0xD800 && cp <= 0xDFFF);
        }
        const std::string_view piece = valid ? in.substr(i, length) : std::string_view("\xEF\xBF\xBD", 3);
        if (out.size() + piece.size() > kMaxText) break;
        out.append(piece);
        i += valid ? length : 1;
    }
    return out;
}

std::string text(const json::Value& object, const char* key) {
    auto value = object.getString(key);
    if (!value) return {};
    return cleanText(*value);
}

std::vector<std::string> strings(const json::Value& object, const char* key) {
    std::vector<std::string> out;
    const auto* list = object.get(key);
    if (!list || !list->isArray()) return out;
    for (const auto& item : list->arrayValue) {
        if (out.size() >= kMaxItems) break;
        if (item.isString() && !item.stringValue.empty()) out.push_back(cleanText(item.stringValue));
    }
    return out;
}

json::Value stringArray(const std::vector<std::string>& items) {
    json::Value out = json::Value::array();
    for (const auto& item : items) out.push(json::Value::string(item));
    return out;
}

// The profiles that come with Wolf CE. Facts here are what the games are
// known for; none was checked on the game with Wolf CE yet, so every one is
// "untested" until someone does.
const char* const kBuiltin[] = {
R"P({"format":"wolfce-game-profile","version":1,"id":"elden-ring","name":"Elden Ring","engine":"FromSoftware engine",
"status":"untested","executables":["eldenring.exe"],"steam":[1245620],
"anti_cheat":"Easy Anti-Cheat guards online play.",
"offline":"Only use Wolf CE in offline play, and never take a changed character online: FromSoftware bans accounts for changed memory. Wolf CE does not work around anti-cheat.",
"where_to_change":"The mirror in the Roundtable Hold changes the whole appearance.",
"finder":"changes",
"tools":[{"name":"Cheat Engine tables for the game","kind":"tool","note":"Many are offline only; open them with Wolf CE."}],
"notes":["Open the mirror, start Spot What Changed, then change one slider or colour at a time."]})P",

R"P({"format":"wolfce-game-profile","version":1,"id":"dark-souls-remastered","name":"Dark Souls Remastered","engine":"FromSoftware engine",
"status":"untested","executables":["DarkSoulsRemastered.exe","DARKSOULS.exe"],"steam":[570940],
"anti_cheat":"Online play is watched for changed characters.",
"offline":"Play offline (disconnect from the network in the game's settings) and never take a changed character online. Wolf CE does not work around anti-cheat.",
"where_to_change":"The look is set when the character is made; start Spot What Changed in the character creation screen.",
"finder":"changes"})P",

R"P({"format":"wolfce-game-profile","version":1,"id":"dark-souls-2","name":"Dark Souls II: Scholar of the First Sin","engine":"FromSoftware engine",
"status":"untested","executables":["DarkSoulsII.exe"],"steam":[335300],
"anti_cheat":"Online play is watched for changed characters.",
"offline":"Play offline and never take a changed character online. Wolf CE does not work around anti-cheat.",
"where_to_change":"The character creation screen; use Spot What Changed there.",
"finder":"changes"})P",

R"P({"format":"wolfce-game-profile","version":1,"id":"dark-souls-3","name":"Dark Souls III","engine":"FromSoftware engine",
"status":"untested","executables":["DarkSoulsIII.exe"],"steam":[374320],
"anti_cheat":"Online play is watched for changed characters.",
"offline":"Start the game in offline mode and never take a changed character online. Wolf CE does not work around anti-cheat.",
"where_to_change":"Rosaria's Bed Chamber offers Rebirth, which reopens the appearance screen.",
"finder":"changes"})P",

R"P({"format":"wolfce-game-profile","version":1,"id":"sekiro","name":"Sekiro: Shadows Die Twice","engine":"FromSoftware engine",
"status":"untested","executables":["sekiro.exe"],"steam":[814380],
"where_to_change":"The protagonist's look is fixed; outfits come with the game's later updates. Use Spot What Changed while switching an outfit.",
"finder":"changes"})P",

R"P({"format":"wolfce-game-profile","version":1,"id":"skyrim-special-edition","name":"The Elder Scrolls V: Skyrim","engine":"Creation Engine",
"status":"untested","executables":["SkyrimSE.exe","TESV.exe"],"steam":[489830,72850],
"where_to_change":"The console command showracemenu reopens character creation.",
"finder":"changes",
"tools":[{"name":"SKSE (Skyrim Script Extender)","kind":"loader"},{"name":"RaceMenu","kind":"mod","note":"More sliders, presets and overlays."}],
"notes":["Save before showracemenu: changing the race resets skills."]})P",

R"P({"format":"wolfce-game-profile","version":1,"id":"fallout-4","name":"Fallout 4","engine":"Creation Engine",
"status":"untested","executables":["Fallout4.exe"],"steam":[377160],
"where_to_change":"The console command showlooksmenu player 1 reopens the face and body editor.",
"finder":"changes",
"tools":[{"name":"F4SE (Fallout 4 Script Extender)","kind":"loader"},{"name":"LooksMenu","kind":"mod"}]})P",

R"P({"format":"wolfce-game-profile","version":1,"id":"the-witcher-3","name":"The Witcher 3: Wild Hunt","engine":"REDengine 3",
"status":"untested","executables":["witcher3.exe"],"steam":[292030],
"where_to_change":"Barbers in the towns change Geralt's hair and beard.",
"finder":"changes",
"tools":[{"name":"Script mods (the game's mods folder)","kind":"loader"}]})P",

R"P({"format":"wolfce-game-profile","version":1,"id":"cyberpunk-2077","name":"Cyberpunk 2077","engine":"REDengine 4",
"status":"untested","executables":["Cyberpunk2077.exe"],"steam":[1091500],
"where_to_change":"The mirrors in V's apartments reopen the appearance editor.",
"finder":"changes",
"tools":[{"name":"Cyber Engine Tweaks","kind":"loader"},{"name":"REDmod","kind":"loader","note":"The official mod tools."}]})P",

R"P({"format":"wolfce-game-profile","version":1,"id":"baldurs-gate-3","name":"Baldur's Gate 3","engine":"Divinity Engine 4",
"status":"untested","executables":["bg3.exe","bg3_dx11.exe"],"steam":[1086940],
"offline":"Change the look in a single-player save only; other players in a multiplayer game see the change.",
"where_to_change":"The Magic Mirror at camp reopens the appearance editor.",
"finder":"changes",
"tools":[{"name":"BG3 Script Extender","kind":"loader"},{"name":"The official mod manager","kind":"loader"}]})P",

R"P({"format":"wolfce-game-profile","version":1,"id":"stardew-valley","name":"Stardew Valley","engine":".NET (MonoGame)",
"status":"untested","executables":["Stardew Valley","StardewValley","Stardew Valley.exe","StardewModdingAPI","StardewModdingAPI.exe"],"steam":[413150],
"where_to_change":"The Shrine of Illusions in the Wizard's Tower changes the farmer's look.",
"finder":"both",
"tools":[{"name":"SMAPI","kind":"loader","note":"Content Patcher and Fashion Sense build on it."},{"name":"Fashion Sense","kind":"mod"}]})P",

R"P({"format":"wolfce-game-profile","version":1,"id":"hollow-knight","name":"Hollow Knight","engine":"Unity (Mono)",
"status":"untested","executables":["hollow_knight.x86_64","hollow_knight.exe"],"steam":[367520],
"where_to_change":"The Knight's look is fixed; charms change some of it. Skins come from mods.",
"finder":"both",
"tools":[{"name":"Hollow Knight Modding API","kind":"loader"},{"name":"Custom Knight","kind":"mod","note":"Skins for the Knight."}]})P",

R"P({"format":"wolfce-game-profile","version":1,"id":"remnant-from-the-ashes","name":"Remnant: From the Ashes","engine":"Unreal Engine 4",
"status":"untested","executables":["Remnant-Win64-Shipping.exe"],"steam":[617290],
"offline":"Change the look in single-player only; in a hosted game other players see it.",
"where_to_change":"The look is chosen when the character is made; armour sets change it later.",
"finder":"both",
"tools":[{"name":"UE4SS","kind":"loader","note":"Lua mods for Unreal Engine games."}]})P",

R"P({"format":"wolfce-game-profile","version":1,"id":"oblivion","name":"The Elder Scrolls IV: Oblivion","engine":"Gamebryo",
"status":"untested","executables":["Oblivion.exe"],"steam":[22330],
"where_to_change":"The console command showracemenu reopens character creation.",
"finder":"changes",
"tools":[{"name":"OBSE (Oblivion Script Extender)","kind":"loader"}]})P",

R"P({"format":"wolfce-game-profile","version":1,"id":"fallout-3","name":"Fallout 3","engine":"Gamebryo",
"status":"untested","executables":["Fallout3.exe"],"steam":[22370],
"where_to_change":"The console command showracemenu reopens the face editor.",
"finder":"changes",
"tools":[{"name":"FOSE (Fallout Script Extender)","kind":"loader"}]})P",

R"P({"format":"wolfce-game-profile","version":1,"id":"fallout-new-vegas","name":"Fallout: New Vegas","engine":"Gamebryo",
"status":"untested","executables":["FalloutNV.exe"],"steam":[22380],
"where_to_change":"The console command showracemenu reopens the face editor.",
"finder":"changes",
"tools":[{"name":"xNVSE (New Vegas Script Extender)","kind":"loader"}]})P",

R"P({"format":"wolfce-game-profile","version":1,"id":"gta-san-andreas","name":"Grand Theft Auto: San Andreas","engine":"RenderWare",
"status":"untested","executables":["gta_sa.exe","gta-sa.exe"],"steam":[12120],
"where_to_change":"Barbers, tattoo parlours and clothes shops change CJ's look; eating and the gym change his body (fat and muscle).",
"finder":"changes",
"tools":[{"name":"CLEO","kind":"loader","note":"Script mods for the original release."}],
"notes":["Fat and muscle are numbers that change slowly: use Changed after a meal or a gym session."]})P",// Games of 2026-11-28: programs, Steam ids and the anti-cheat as found in installed copies
// (wolfce-cli game-profile); where the look is changed from the games themselves.
R"P({"format":"wolfce-game-profile","version":1,"id":"nier-automata","name":"NieR:Automata","engine":"PlatinumGames engine","status":"untested","executables":["NieRAutomata.exe"],"steam":[524220],"where_to_change":"There is no character editor: the look changes with outfits and accessories.","finder":"changes","notes":["Checked with Wolf CE on 2026-11-28 for values and code (HP, money, damage), not for the look."]})P",
R"P({"format":"wolfce-game-profile","version":1,"id":"lies-of-p","name":"Lies of P","engine":"Unreal Engine 4","status":"untested","executables":["LOP-Win64-Shipping.exe"],"steam":[1627720],"where_to_change":"There is no character editor: costumes and accessories (hats, masks, glasses) are worn from the equipment menu.","finder":"both","tools":[{"name":"UE4SS","kind":"loader","note":"Lua mods for Unreal Engine games."}]})P",
R"P({"format":"wolfce-game-profile","version":1,"id":"black-myth-wukong","name":"Black Myth: Wukong","engine":"Unreal Engine 5","status":"untested","executables":["b1-Win64-Shipping.exe"],"steam":[2358720],"where_to_change":"There is no character editor: the look is the armour worn, changed in the equipment menu.","finder":"both","tools":[{"name":"UE4SS","kind":"loader","note":"Lua mods for Unreal Engine games."}]})P",
R"P({"format":"wolfce-game-profile","version":1,"id":"hogwarts-legacy","name":"Hogwarts Legacy","engine":"Unreal Engine 4","status":"untested","executables":["HogwartsLegacy.exe"],"steam":[990080],"where_to_change":"The character is made at the start of a new game; Madam Snelling's Tress Emporium in Hogsmeade changes hair and face later, and the gear menu changes how worn gear looks.","finder":"both","tools":[{"name":"UE4SS","kind":"loader","note":"Lua mods for Unreal Engine games."}]})P",
R"P({"format":"wolfce-game-profile","version":1,"id":"clair-obscur-expedition-33","name":"Clair Obscur: Expedition 33","engine":"Unreal Engine 5","status":"untested","executables":["SandFall-Win64-Shipping.exe"],"steam":[1903340],"where_to_change":"There is no character editor: each character's outfit and haircut are chosen in the character menu, from the ones found.","finder":"both","tools":[{"name":"UE4SS","kind":"loader","note":"Lua mods for Unreal Engine games."}]})P",
R"P({"format":"wolfce-game-profile","version":1,"id":"stellar-blade","name":"Stellar Blade","engine":"Unreal Engine 4","status":"untested","executables":["SB-Win64-Shipping.exe"],"steam":[3489700],"where_to_change":"There is no character editor: outfits and accessories are worn from the equipment menu, and the hair salon in Xion changes the hair.","finder":"both","tools":[{"name":"UE4SS","kind":"loader","note":"Lua mods for Unreal Engine games."}]})P",
R"P({"format":"wolfce-game-profile","version":1,"id":"lords-of-the-fallen-2023","name":"Lords of the Fallen","engine":"Unreal Engine 5","status":"untested","executables":["LOTF2-Win64-Shipping.exe"],"steam":[1501750],"anti_cheat":"Easy Anti-Cheat is installed with the game and guards online play.","offline":"Play offline and never take a changed character into co-op or invasions. Wolf CE does not work around anti-cheat.","where_to_change":"The character is made at the start of a new game; armour and tincts change the look later.","finder":"both","tools":[{"name":"UE4SS","kind":"loader","note":"Lua mods for Unreal Engine games."}]})P",
R"P({"format":"wolfce-game-profile","version":1,"id":"god-of-war","name":"God of War","engine":"Santa Monica Studio engine","status":"untested","executables":["GoW.exe"],"steam":[1593500],"where_to_change":"There is no character editor: the look is the armour worn, changed in the armour menu.","finder":"changes"})P",
R"P({"format":"wolfce-game-profile","version":1,"id":"ghost-of-tsushima","name":"Ghost of Tsushima Director's Cut","engine":"Sucker Punch engine","status":"untested","executables":["GhostOfTsushima.exe"],"steam":[2215430],"offline":"Legends is the online mode: keep changes to the single-player story.","where_to_change":"There is no character editor: armour, dyes, headbands and masks are chosen in the gear menu; dyes come from merchants.","finder":"changes"})P",
R"P({"format":"wolfce-game-profile","version":1,"id":"horizon-zero-dawn","name":"Horizon Zero Dawn","engine":"Decima","status":"untested","executables":["HorizonZeroDawn.exe"],"steam":[1151640],"where_to_change":"There is no character editor: the look is the outfit worn, changed in the inventory.","finder":"changes"})P",
R"P({"format":"wolfce-game-profile","version":1,"id":"assassins-creed-odyssey","name":"Assassin's Creed Odyssey","engine":"AnvilNext 2.0","status":"untested","executables":["ACOdyssey.exe"],"steam":[812140],"where_to_change":"The hero is chosen at the start; the inventory's visual customisation changes how worn gear looks.","finder":"changes"})P",
R"P({"format":"wolfce-game-profile","version":1,"id":"dead-space-2023","name":"Dead Space","engine":"Frostbite","status":"untested","executables":["Dead Space.exe"],"steam":[1693980],"where_to_change":"There is no character editor: the look is the suit worn, changed at a store.","finder":"changes"})P",
R"P({"format":"wolfce-game-profile","version":1,"id":"shadow-of-the-tomb-raider","name":"Shadow of the Tomb Raider","engine":"Foundation engine","status":"untested","executables":["SOTTR.exe"],"steam":[750920],"where_to_change":"There is no character editor: outfits are changed at a base camp.","finder":"changes"})P",
R"P({"format":"wolfce-game-profile","version":1,"id":"dying-light","name":"Dying Light","engine":"Chrome Engine 6","status":"untested","executables":["DyingLightGame.exe"],"steam":[239140],"offline":"Change the look in single-player only; in co-op other players see it.","where_to_change":"There is no character editor: outfits are chosen at the player stash.","finder":"changes"})P",
R"P({"format":"wolfce-game-profile","version":1,"id":"bayonetta","name":"Bayonetta","engine":"PlatinumGames engine","status":"untested","executables":["Bayonetta.exe"],"steam":[460790],"where_to_change":"There is no character editor: costumes are bought at the Gates of Hell and chosen there.","finder":"changes"})P",
};

} // namespace

std::string profileIdOf(std::string_view name) {
    std::string out;
    for (char c : name) {
        const unsigned char u = static_cast<unsigned char>(c);
        if (std::isalnum(u)) out += static_cast<char>(std::tolower(u));
        else if (c == '\'') continue;
        else if (!out.empty() && out.back() != '-') out += '-';
    }
    while (!out.empty() && out.back() == '-') out.pop_back();
    return out.substr(0, 80);
}

std::expected<GameProfile, std::string> parseGameProfile(const std::string& input) {
    if (input.size() > kMaxProfileBytes) return std::unexpected("the profile is larger than 256 KiB");
    json::Value root;
    if (!json::parse(input, root) || !root.isObject()) return std::unexpected("not a JSON object");
    if (root.getString("format").value_or("") != "wolfce-game-profile") return std::unexpected("not a Wolf CE game profile");
    if (root.getInt("version").value_or(1) > 1) return std::unexpected("made by a newer Wolf CE (version " +
                                                                       std::to_string(*root.getInt("version")) + ")");
    GameProfile p;
    p.name = text(root, "name");
    if (p.name.empty()) return std::unexpected("the profile has no game name");
    p.id = profileIdOf(text(root, "id").empty() ? p.name : text(root, "id"));
    p.engine = text(root, "engine");
    p.status = text(root, "status") == "tested" ? "tested" : "untested";
    p.executables = strings(root, "executables");
    if (const auto* steam = root.get("steam"); steam && steam->isArray())
        for (const auto& id : steam->arrayValue) {
            if (!id.isNumber() || p.steamIds.size() >= 20) continue;
            const long long n = std::atoll(id.stringValue.c_str());
            if (n > 0 && n < 0xFFFFFFFFll) p.steamIds.push_back(static_cast<uint32_t>(n));
        }
    p.antiCheat = text(root, "anti_cheat");
    p.offline = text(root, "offline");
    p.whereToChange = text(root, "where_to_change");
    const std::string finder = text(root, "finder");
    p.finder = finder == "names" || finder == "both" ? finder : "changes";
    if (const auto* looks = root.get("looks"); looks && looks->isArray())
        for (const auto& item : looks->arrayValue) {
            if (!item.isObject() || p.looks.size() >= kMaxItems) continue;
            ProfileLook look{text(item, "part"), text(item, "label"), text(item, "class"), text(item, "field"), text(item, "note")};
            if (look.field.empty()) continue;
            if (!parseLookPart(look.part)) look.part = "preset";
            p.looks.push_back(std::move(look));
        }
    if (const auto* tools = root.get("tools"); tools && tools->isArray())
        for (const auto& item : tools->arrayValue) {
            if (!item.isObject() || p.tools.size() >= kMaxItems) continue;
            ProfileTool tool{text(item, "name"), text(item, "kind"), text(item, "note")};
            if (!tool.name.empty()) p.tools.push_back(std::move(tool));
        }
    p.notes = strings(root, "notes");
    return p;
}

std::string writeGameProfile(const GameProfile& p) {
    json::Value root = json::Value::object();
    root.set("format", json::Value::string("wolfce-game-profile")).set("version", json::Value::number(1))
        .set("id", json::Value::string(p.id.empty() ? profileIdOf(p.name) : p.id))
        .set("name", json::Value::string(p.name)).set("engine", json::Value::string(p.engine))
        .set("status", json::Value::string(p.tested() ? "tested" : "untested"))
        .set("executables", stringArray(p.executables));
    json::Value steam = json::Value::array();
    for (uint32_t id : p.steamIds) steam.push(json::Value::number(static_cast<uint64_t>(id)));
    root.set("steam", steam);
    if (!p.antiCheat.empty()) root.set("anti_cheat", json::Value::string(p.antiCheat));
    if (!p.offline.empty()) root.set("offline", json::Value::string(p.offline));
    if (!p.whereToChange.empty()) root.set("where_to_change", json::Value::string(p.whereToChange));
    root.set("finder", json::Value::string(p.finder));
    json::Value looks = json::Value::array();
    for (const auto& look : p.looks) {
        json::Value item = json::Value::object();
        item.set("part", json::Value::string(look.part)).set("label", json::Value::string(look.label))
            .set("class", json::Value::string(look.className)).set("field", json::Value::string(look.field));
        if (!look.note.empty()) item.set("note", json::Value::string(look.note));
        looks.push(std::move(item));
    }
    root.set("looks", looks);
    json::Value tools = json::Value::array();
    for (const auto& tool : p.tools) {
        json::Value item = json::Value::object();
        item.set("name", json::Value::string(tool.name)).set("kind", json::Value::string(tool.kind));
        if (!tool.note.empty()) item.set("note", json::Value::string(tool.note));
        tools.push(std::move(item));
    }
    root.set("tools", tools).set("notes", stringArray(p.notes));
    return json::dump(root) + "\n";
}

const std::vector<GameProfile>& builtinGameProfiles() {
    static const std::vector<GameProfile> profiles = [] {
        std::vector<GameProfile> out;
        for (const char* source : kBuiltin)
            if (auto profile = parseGameProfile(source)) out.push_back(std::move(*profile));
        return out;
    }();
    return profiles;
}

const GameProfile* matchGameProfile(const std::vector<GameProfile>& profiles, std::string_view executable) {
    const size_t slash = executable.find_last_of("/\\");
    const std::string file = lower(slash == std::string_view::npos ? executable : executable.substr(slash + 1));
    if (file.empty()) return nullptr;
    for (const auto& profile : profiles)
        for (const auto& name : profile.executables)
            if (lower(name) == file) return &profile;
    return nullptr;
}

const GameProfile* matchGameProfile(const std::vector<GameProfile>& profiles, ProcessHandle& proc) {
    const auto modules = proc.modules();
    if (!modules.empty())
        if (const auto* found = matchGameProfile(profiles, modules.front().path)) return found;
    // The program is not always the first module: a .NET game lists its
    // assemblies first, and a Wine game its loader. Any module with a
    // profile's executable name is the game.
    for (const auto& module : modules)
        if (const auto* found = matchGameProfile(profiles, module.path)) return found;
    return nullptr;
}

std::string engineFromCppClassNames(const std::vector<std::string>& names) {
    size_t fromSoftware = 0, idDecl = 0;
    bool red3 = false, creation = false, creationPlayer = false, decima = false, decimaObject = false;
    for (const std::string& name : names) {
        if (name.rfind("DLRF::", 0) == 0 || name.rfind("FD4::", 0) == 0 || name.rfind("DLNRD::", 0) == 0) ++fromSoftware;
        else if (name.rfind("idDecl", 0) == 0) ++idDecl;
        else if (name == "CR4Game" || name == "CR4Player") red3 = true;
        else if (name == "TESForm") creation = true;
        else if (name == "PlayerCharacter") creationPlayer = true;
        else if (name == "RTTIRefObject") decima = true;
        else if (name == "RTTIObject") decimaObject = true;
    }
    if (fromSoftware >= 50) return "FromSoftware engine";
    if (red3) return "REDengine 3";
    if (creation && creationPlayer) return "Creation Engine";
    if (idDecl >= 50) return "id Tech";
    if (decima && decimaObject) return "Decima";
    return names.size() >= 200 ? "C++ (class names in the program)" : "";
}

GameFolderFacts gameFolderFacts(const std::string& folder) {
    namespace fs = std::filesystem;
    GameFolderFacts facts;
    std::error_code ec;
    if (folder.empty() || !fs::is_directory(folder, ec)) return facts;
    auto endsWith = [](const std::string& s, std::string_view tail) {
        return s.size() >= tail.size() && s.compare(s.size() - tail.size(), tail.size(), tail) == 0;
    };
    // Programs that come with a game and are not the game.
    auto helper = [&](const std::string& low) {
        for (const char* word : {"crash", "unins", "setup", "redist", "dxsetup", "dotnet", "installer", "createdump",
                                 "start_protected_game", "easyanticheat", "beservice", "cleanup", "touchup", "handler",
                                 "prereq", "notification_helper", "quicksfv", "reporter", "compat", "launcher",
                                 "benchmark", "splash", "register", "repair", "webhelper", "unrealcef", "bssndrpt",
                                 "bugsplat", "crs-", "7za", "runtime", "vpk_", "clean", "stateobjectcompiler", "djinni",
                                 // Seen beside real games: driver checks, test programs, a server, extras.
                                 "checker", "testapp", "d3dconfig", "replication-server", "artbook", "adventure guide",
                                 "digitalcomic", "soundtrack"})
            if (low.find(word) != std::string::npos) return true;
        return false;
    };
    auto letters = [](const std::string& text) {
        std::string out;
        for (char c : text) if (std::isalnum(static_cast<unsigned char>(c))) out += static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        return out;
    };
    struct Program { std::string name, dir; int depth; uintmax_t size; bool shipping, native; };
    struct Marker { std::string what, dir; int depth; };
    std::vector<Program> programs;
    std::vector<Marker> markers;
    // Level by level, so the names near the top are all seen before the cap
    // is reached in a game with a hundred thousand data files (God of War).
    size_t seen = 0;
    std::deque<std::pair<fs::path, int>> queue{{fs::path(folder), 0}};
    while (!queue.empty() && seen < kMaxFolderEntries) {
        const auto [current, depth] = queue.front();
        queue.pop_front();
        std::error_code walk;
        for (fs::directory_iterator it(current, fs::directory_options::skip_permission_denied, walk), end;
             !walk && it != end && seen < kMaxFolderEntries; it.increment(walk)) {
        ++seen;
        const fs::directory_entry& entry = *it;
        std::error_code local;
        if (entry.is_symlink(local)) continue;
        const std::string name = entry.path().filename().string();
        const std::string low = lower(name);
        const std::string dir = entry.path().parent_path().lexically_relative(folder).generic_string();
        auto mark = [&](const char* what) { markers.push_back({what, dir == "." ? "" : dir, depth}); };
        if (entry.is_directory(local)) {
            if (depth < 4) queue.emplace_back(entry.path(), depth + 1);
            if (low == "easyanticheat" || low == "easyanticheat_eos") mark("ac:Easy Anti-Cheat");
            else if (low == "battleye") mark("ac:BattlEye");
            else if (low == "gameguard") mark("ac:nProtect GameGuard");
            else if (low == "xigncode") mark("ac:XIGNCODE3");
            else if (low == "il2cpp_data") mark("il2cpp");
            else if (low == "renpy") mark("renpy");
            else if (low == "engine" && depth == 0) mark("unreal-engine");
            // A game linked into one program at the top (Ace Combat 7) still keeps <Project>/Content/Paks.
            else if (low == "paks" && lower(entry.path().parent_path().filename().string()) == "content") mark("unreal-paks");
            continue;
        }
        if (low == "unityplayer.dll" || low == "unityplayer.so") mark("unity");
        else if (low == "gameassembly.dll" || low == "gameassembly.so") mark("il2cpp");
        else if (low.rfind("re_chunk_000.pak", 0) == 0) mark("re");
        else if (low == "data.win" || low == "game.unx") mark("gamemaker");
        // REDengine 4 (Cyberpunk 2077) keeps its compiled scripts in r6/cache.
        else if (low == "final.redscripts" && lower(entry.path().parent_path().filename().string()) == "cache") mark("red4");
        else if (low == "rpg_core.js" || low == "rmmz_core.js") mark("rpgmaker");
        // The older, Ruby-based RPG Makers pack the game into one archive beside the program.
        else if (endsWith(low, ".rgss3a")) mark("rgss3");
        else if (endsWith(low, ".rgss2a")) mark("rgss2");
        else if (endsWith(low, ".rgssad")) mark("rgss1");
        // Valve's Source keeps its engine beside the launcher in bin/, Source 2 in bin/<platform>/.
        else if ((low == "engine.so" || low == "engine.dll") && lower(entry.path().parent_path().filename().string()) == "bin") mark("source");
        else if (low == "engine2.dll" || low == "libengine2.so") mark("source2");
        // Frostbite (Dead Space 2023, Battlefield) indexes its data in Data/layout.toc.
        else if (low == "layout.toc" && lower(entry.path().parent_path().filename().string()) == "data") mark("frostbite");
        // Techland's Chrome Engine (Dying Light) ships as engine_x64_rwdi.dll beside the game.
        else if (low == "engine_x64_rwdi.dll") mark("chrome");
        else if (low == "monogame.framework.dll") mark("monogame");
        else if (low == "fna.dll") mark("fna");
        else if (endsWith(low, ".pck")) markers.push_back({"godot:" + low.substr(0, low.size() - 4), dir == "." ? "" : dir, depth});
        else if (endsWith(low, ".love")) mark("love");
        else if (low.rfind("easyanticheat", 0) == 0) mark("ac:Easy Anti-Cheat");
        else if (low.rfind("beservice", 0) == 0) mark("ac:BattlEye");
        else if (low.rfind("eaanticheat", 0) == 0) mark("ac:EA anticheat");
        if (helper(low)) continue;
        const bool windows = endsWith(low, ".exe"), linuxNamed = endsWith(low, ".x86_64") || endsWith(low, ".x86");
        // A Linux program without an ending: a file its owner may run, with no dot in its name.
        const bool plain = !windows && !linuxNamed && depth <= 1 && low.find('.') == std::string::npos &&
                           (entry.status(local).permissions() & fs::perms::owner_exec) != fs::perms::none;
        if (!windows && !linuxNamed && !plain) continue;
        const bool shipping = low.find("-shipping") != std::string::npos;
        if (!shipping && depth > 3) continue;
        programs.push_back({name, dir == "." ? "" : dir, depth, entry.file_size(local), shipping, plain});
        }
    }
    // The game's own program: an Unreal game's -Shipping one, else the one named
    // like the folder, else the one nearest the top, the largest first. Games
    // ship other programs too (Elden Ring an art book made with Unity).
    const std::string wanted = letters(fs::path(folder).filename().string());
    const bool named = std::any_of(programs.begin(), programs.end(), [](const Program& p) { return !p.native; });
    auto score = [&](const Program& p) {
        const std::string stem = letters(fs::path(p.name).stem().string());
        int points = p.shipping ? 100 : 0;
        if (!stem.empty() && stem == wanted) points += 50;
        else if (stem.size() >= 4 && (wanted.find(stem) != std::string::npos || stem.find(wanted) != std::string::npos)) points += 30;
        if (p.native && named) points -= 40;   // a start script's helper next to a real program
        return points - 5 * p.depth;
    };
    std::stable_sort(programs.begin(), programs.end(), [&](const Program& a, const Program& b) {
        const int sa = score(a), sb = score(b);
        return sa != sb ? sa > sb : a.size > b.size;
    });
    for (const auto& p : programs) {
        if (facts.executables.size() >= 4) break;
        if (p.native && named) continue;
        if (std::find(facts.executables.begin(), facts.executables.end(), p.name) == facts.executables.end())
            facts.executables.push_back(p.name);
    }
    // What stands in the main program's folder (or below it, or at the top) names the engine.
    const std::string home = programs.empty() ? "" : programs.front().dir;
    auto mine = [&](const Marker& m) {
        if (m.depth == 0 || home.empty()) return true;
        return m.dir == home || m.dir.rfind(home + "/", 0) == 0;
    };
    auto has = [&](const char* what) {
        return std::any_of(markers.begin(), markers.end(), [&](const Marker& m) { return m.what == what && mine(m); });
    };
    // Unreal: the -Shipping program, or an Engine folder at the top and the program under Binaries.
    const bool unreal = !programs.empty() && (programs.front().shipping ||
        (has("unreal-engine") && std::any_of(programs.begin(), programs.end(), [&](const Program& p) {
            return lower(p.dir).find("binaries/") != std::string::npos; })) ||
        (has("unreal-engine") && std::any_of(markers.begin(), markers.end(), [](const Marker& m) {
            return m.what == "unreal-paks"; })));
    // Godot exports the game as <name>.exe with <name>.pck beside it (other engines use .pck for sound).
    const bool godot = !programs.empty() && std::any_of(markers.begin(), markers.end(), [&](const Marker& m) {
        return m.what == "godot:" + lower(fs::path(programs.front().name).stem().string()) && m.dir == programs.front().dir; });
    // Unreal writes its version into the program ("++UE5+Release-5.5-CL-...", or
    // the file version of a licensee's build); only that file is opened.
    std::string unrealName = "Unreal Engine";
    if (unreal && !has("re")) {
        const auto& main = programs.front();
        const fs::path file = fs::path(folder) / main.dir / main.name;
        if (const std::string version = unrealVersionOfProgram(parsePEVersionInfo(file.string())); !version.empty())
            unrealName = version;
        else if (const std::string text = unrealVersionInProgramText(file.string()); !text.empty())
            unrealName = text;
    }
    const bool red4 = std::any_of(markers.begin(), markers.end(), [](const Marker& m) { return m.what == "red4"; });
    facts.engine = has("re") ? "RE Engine" : unreal ? unrealName : red4 ? "REDengine 4" : has("il2cpp") ? "Unity (IL2CPP)"
                 : has("unity") ? "Unity (Mono)" : godot ? "Godot" : has("renpy") ? "Ren'Py"
                 : has("gamemaker") ? "GameMaker" : has("rpgmaker") ? "RPG Maker"
                 : has("rgss3") ? "RPG Maker VX Ace" : has("rgss2") ? "RPG Maker VX" : has("rgss1") ? "RPG Maker XP" : has("monogame") ? ".NET (MonoGame)"
                 : has("fna") ? ".NET (FNA)" : has("love") ? "LÖVE" : has("source2") ? "Source 2" : has("source") ? "Source"
                 : has("frostbite") ? "Frostbite" : has("chrome") ? "Chrome Engine" : "";
    // No engine by its files: a C++ game may still name its classes in its
    // program (RTTI), and those names tell some engines apart. Only the main
    // program is read, and only when it is a Windows one of ordinary size.
    if (facts.engine.empty() && !programs.empty() && !programs.front().native && programs.front().size <= (uintmax_t(512) << 20) &&
        endsWith(lower(programs.front().name), ".exe")) {
        const auto& main = programs.front();
        std::vector<std::string> names;
        for (const auto& cls : listRttiClassesInPE((fs::path(folder) / main.dir / main.name).string(), nullptr, 200000)) names.push_back(cls.name);
        facts.cppClasses = names.size();
        facts.engine = engineFromCppClassNames(names);
    }
    for (const char* known : {"Unity", "Unreal", "Godot", "Ren'Py", ".NET", "LÖVE"})
        if (facts.engine.find(known) != std::string::npos) facts.finder = "names";
    // An Unreal game keeps its anti-cheat beside the project, not under Binaries.
    for (const auto& m : markers)
        if (m.what.rfind("ac:", 0) == 0 && facts.antiCheat.empty() && (unreal || mine(m))) facts.antiCheat = m.what.substr(3);
    return facts;
}

std::string gameFolderPicture(const std::vector<std::string>& folders, const std::string& programName) {
    namespace fs = std::filesystem;
    auto letters = [](const std::string& text) {
        std::string out;
        for (char c : text) if (std::isalnum(static_cast<unsigned char>(c))) out += static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        return out;
    };
    const std::string stem = letters(fs::path(programName).stem().string());
    auto picture = [](const std::string& low) {
        for (const char* ending : {".png", ".jpg", ".jpeg", ".ico", ".webp"})
            if (low.size() > std::strlen(ending) && low.compare(low.size() - std::strlen(ending), std::strlen(ending), ending) == 0) return true;
        return false;
    };
    for (const std::string& folder : folders) {
        std::error_code ec;
        if (folder.empty() || !fs::is_directory(folder, ec)) continue;
        // Known places first, the most telling one first.
        for (const char* known : {"sce_sys/icon0.png", "cover.png", "cover.jpg", "icon.png", "logo.png", "banner.png", "banner.jpg",
                                  "support/icon.png", "data/noarch/support/icon.png", "game/gui/window_icon.png", "icon.ico"})
            if (fs::is_regular_file(fs::path(folder) / known, ec)) return (fs::path(folder) / known).string();
        // Then the folder's own pictures: named like the program, a GOG icon, a Unity player icon.
        std::string named, gog, any;
        size_t seen = 0, pictures = 0;
        for (fs::directory_iterator it(folder, fs::directory_options::skip_permission_denied, ec), end; !ec && it != end && seen < 2000; it.increment(ec)) {
            ++seen;
            std::error_code local;
            const std::string name = it->path().filename().string();
            const std::string low = lower(name);
            if (it->is_directory(local)) {
                const fs::path unity = it->path() / "Resources" / "UnityPlayer.png";
                if (low.size() > 5 && low.compare(low.size() - 5, 5, "_data") == 0 && fs::is_regular_file(unity, local)) named = unity.string();
                continue;
            }
            if (!picture(low) || !it->is_regular_file(local)) continue;
            ++pictures;
            const std::string own = letters(fs::path(name).stem().string());
            if (!stem.empty() && own.size() >= 3 && (own == stem || stem.find(own) != std::string::npos || own.find(stem) != std::string::npos)) {
                if (named.empty()) named = it->path().string();
            } else if (low.rfind("goggame-", 0) == 0) gog = it->path().string();
            else if (any.empty() && low.size() > 4 && low.compare(low.size() - 4, 4, ".ico") == 0) any = it->path().string();
        }
        if (!named.empty()) return named;
        if (!gog.empty()) return gog;
        if (!any.empty() && pictures <= 3) return any;   // the one icon beside a program, not one of a folder of art
    }
    return {};
}

std::string gameFolderOf(const std::string& programPath) {
    namespace fs = std::filesystem;
    const std::string marker = "/steamapps/common/";
    if (const size_t at = programPath.find(marker); at != std::string::npos) {
        const size_t start = at + marker.size(), stop = programPath.find('/', start);
        if (stop != std::string::npos) return programPath.substr(0, stop);
    }
    fs::path dir = fs::path(programPath).parent_path();
    // <game>/<Project>/Binaries/Win64/<Project>-Win64-Shipping.exe
    if (lower(dir.parent_path().filename().string()) == "binaries" && dir.parent_path().parent_path().has_parent_path())
        dir = dir.parent_path().parent_path().parent_path();
    return dir.string();
}

GameProfile profileFromFolder(const std::string& folder, const std::string& name, uint32_t steamId) {
    const GameFolderFacts facts = gameFolderFacts(folder);
    GameProfile p;
    p.name = cleanText(name.empty() ? std::filesystem::path(folder).filename().string() : name);
    p.id = profileIdOf(p.name);
    p.engine = facts.engine;
    p.executables = facts.executables;
    if (steamId) p.steamIds.push_back(steamId);
    p.antiCheat = facts.antiCheat.empty() ? "" : facts.antiCheat + " is installed with the game (found in its folder)";
    if (!facts.antiCheat.empty())
        p.offline = "Use Wolf CE in offline or single-player play only. Wolf CE does not work around anti-cheat.";
    p.finder = facts.finder;
    if (facts.engine == "REDengine 4")
        p.notes.push_back("The game's program has no C++ class names; its script bundle names the classes and their fields: "
                          "the C++ classes window reads it by itself, or "
                          "wolfce-cli redscripts <game folder>/r6/cache/final.redscripts --class PlayerPuppet.");
    if (facts.cppClasses >= 200)
        p.notes.push_back("The game's program names " + std::to_string(facts.cppClasses) +
                          " C++ classes: Game Engines > C++ classes... lists them with the game running, the likely player classes first.");
    p.notes.push_back("Made by Wolf CE from the names of the game's files; nothing here was checked in the game yet.");
    return p;
}

std::optional<GameProfile> profileFromProcess(ProcessHandle& proc) {
    // The game's program among the modules: under a Steam library, else the
    // first that is not Wine's or the system's.
    std::string program;
    for (const auto& module : proc.modules()) {
        const std::string low = lower(module.path);
        if (module.path.empty() || module.path[0] != '/') continue;
        if (low.find("/steamapps/common/") != std::string::npos && low.find("/proton") == std::string::npos &&
            low.find("steamlinuxruntime") == std::string::npos) { program = module.path; break; }
        const bool system = low.rfind("/usr/", 0) == 0 || low.rfind("/lib", 0) == 0 || low.find("/windows/system32/") != std::string::npos ||
                            low.find("/syswow64/") != std::string::npos || low.find("/wine") != std::string::npos ||
                            low.find("/proton") != std::string::npos;
        if (program.empty() && !system) program = module.path;
    }
    if (program.empty()) return std::nullopt;
    std::string name;
    uint32_t steam = 0;
    if (auto game = os::detectGame(proc.pid())) {
        name = game->title;
        steam = static_cast<uint32_t>(std::strtoul(game->appId.c_str(), nullptr, 10));
    }
    GameProfile p = profileFromFolder(gameFolderOf(program), name, steam);
    // The program that runs is one of the game's, whatever the folder's names said.
    const std::string file = std::filesystem::path(program).filename().string();
    if (std::find(p.executables.begin(), p.executables.end(), file) == p.executables.end())
        p.executables.insert(p.executables.begin(), file);
    return p;
}

std::string defaultProfilesFolder() {
    const char* data = std::getenv("XDG_DATA_HOME");
    std::string base = data && *data ? data : "";
    if (base.empty()) {
        const char* home = std::getenv("HOME");
        base = std::string(home ? home : "") + "/.local/share";
    }
    return base + "/WolfCE/profiles";
}

ProfileLook profileLookOf(const LookField& field) {
    ProfileLook look;
    look.part = lookPartName(field.part);
    look.field = field.name;
    std::string_view cls = field.className;
    if (const size_t cut = cls.find_last_of("./+$:"); cut != std::string_view::npos) cls = cls.substr(cut + 1);
    look.className = std::string(cls);
    look.label = field.description();
    return look;
}

std::vector<LookHint> profileHints(const GameProfile& profile) {
    std::vector<LookHint> out;
    for (const auto& look : profile.looks)
        out.push_back({look.className, look.field, parseLookPart(look.part).value_or(LookPart::Preset)});
    return out;
}

std::string antiCheatWarning(const GameProfile& p) {
    if (!p.hasAntiCheat()) return {};
    return p.name + ": " + p.antiCheat + " " +
           (p.offline.empty() ? "Only use Wolf CE in offline play. Wolf CE does not work around anti-cheat." : p.offline);
}

std::vector<GameProfile> loadGameProfiles(const std::string& folder, std::vector<std::string>* problems) {
    std::vector<GameProfile> out;
    std::error_code ec;
    if (folder.empty() || !std::filesystem::is_directory(folder, ec)) return out;
    std::vector<std::filesystem::path> files;
    for (const auto& entry : std::filesystem::directory_iterator(folder, ec)) {
        if (files.size() >= 1000) break;
        if (entry.is_regular_file(ec) && entry.path().extension() == ".json") files.push_back(entry.path());
    }
    std::sort(files.begin(), files.end());
    for (const auto& path : files) {
        std::error_code sizeError;
        if (std::filesystem::file_size(path, sizeError) > kMaxProfileBytes || sizeError) {
            if (problems) problems->push_back(path.filename().string() + ": larger than 256 KiB");
            continue;
        }
        std::ifstream in(path, std::ios::binary);
        std::stringstream buffer;
        buffer << in.rdbuf();
        auto profile = parseGameProfile(buffer.str());
        if (!profile) {
            if (problems) problems->push_back(path.filename().string() + ": " + profile.error());
            continue;
        }
        std::erase_if(out, [&](const GameProfile& p) { return p.id == profile->id; });
        out.push_back(std::move(*profile));
    }
    return out;
}

std::vector<GameProfile> allGameProfiles(const std::string& folder, std::vector<std::string>* problems) {
    std::vector<GameProfile> out = builtinGameProfiles();
    for (auto& own : loadGameProfiles(folder, problems)) {
        auto it = std::find_if(out.begin(), out.end(), [&](const GameProfile& p) { return p.id == own.id; });
        if (it != out.end()) *it = std::move(own);
        else out.push_back(std::move(own));
    }
    std::stable_sort(out.begin(), out.end(), [](const GameProfile& a, const GameProfile& b) { return lower(a.name) < lower(b.name); });
    return out;
}

std::expected<std::string, std::string> saveGameProfile(const std::string& folder, const GameProfile& profile) {
    const std::string id = profile.id.empty() ? profileIdOf(profile.name) : profileIdOf(profile.id);
    if (id.empty()) return std::unexpected("the profile has no name");
    std::error_code ec;
    std::filesystem::create_directories(folder, ec);
    const std::string path = (std::filesystem::path(folder) / (id + ".json")).string();
    const std::string tmp = path + ".tmp";
    {
        std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
        if (!out) return std::unexpected("cannot write " + path);
        out << writeGameProfile(profile);
        if (!out.flush()) return std::unexpected("cannot write " + path);
    }
    std::filesystem::rename(tmp, path, ec);
    if (ec) return std::unexpected("cannot write " + path + ": " + ec.message());
    return path;
}

void mergeProfileLooks(GameProfile& profile, const std::vector<ProfileLook>& looks) {
    for (const auto& look : looks) {
        auto it = std::find_if(profile.looks.begin(), profile.looks.end(), [&](const ProfileLook& l) {
            return l.className == look.className && l.field == look.field;
        });
        if (it != profile.looks.end()) *it = look;
        else if (profile.looks.size() < kMaxItems) profile.looks.push_back(look);
    }
}

} // namespace ce
