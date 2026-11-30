#include "core/modding_guide.hpp"

#include <algorithm>
#include <cctype>

namespace ce {

namespace {

std::string lower(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

} // namespace

const std::vector<GuideSection>& moddingGuide() {
    static const std::vector<GuideSection> sections = {
        {"start", "Before you start",
         "- Only mod games you play **offline and single-player**. A game with online play and anti-cheat can ban an "
         "account for a changed file or changed memory. Wolf CE warns about such games (Game Profiles) and never works "
         "around anti-cheat.\n"
         "- Back up the game folder and your saves first. Steam can restore changed files: Properties > Installed Files "
         "> Verify integrity.\n"
         "- Under Proton, a mod loader that is a DLL next to the game's .exe needs a DLL override: in the game's Steam "
         "launch options, `WINEDLLOVERRIDES=\"name=n,b\" %command%` (the name is given for each loader below).\n"
         "- Wolf CE's own tools: the Appearance Finder (the character's look), Spot What Changed (any game), cheat "
         "tables, and trainers you can share."},
        {"unity", "Unity games",
         "- **BepInEx**: the common plugin loader for Unity games, Mono and IL2CPP. Native Linux games start through "
         "its `run_bepinex.sh`; under Proton it loads through `winhttp.dll` (`WINEDLLOVERRIDES=\"winhttp=n,b\"`). "
         "Plugins go in `BepInEx/plugins`.\n"
         "- **MelonLoader**: another Unity mod loader, for Mono and IL2CPP; under Proton it loads through `version.dll` "
         "(`WINEDLLOVERRIDES=\"version=n,b\"`). Mods go in `Mods`.\n"
         "- **Thunderstore** and **r2modman** install BepInEx mods with their dependencies; r2modman runs natively on "
         "Linux.\n"
         "- Assets (textures, meshes, sounds): **AssetRipper** exports a game's assets to look at; **UABEA** "
         "replaces assets in a game's bundles.\n"
         "- In Wolf CE: Game Engines > Unity and .NET browser for classes and live objects, the Appearance Finder for "
         "the look."},
        {"unreal", "Unreal Engine games",
         "- **UE4SS**: Lua and C++ mods for Unreal Engine 4 and 5, a live object viewer and an SDK dumper. It loads "
         "through `dwmapi.dll` (older versions `xinput1_3.dll`); under Proton set `WINEDLLOVERRIDES=\"dwmapi=n,b\"`. "
         "Lua mods go in `Mods`.\n"
         "- **Pak mods**: many games load extra `.pak` files from `Content/Paks/~mods` (newer UE 5 games also need the "
         "`.utoc` and `.ucas` files). Name them so they sort after the game's own paks.\n"
         "- Assets: **FModel** browses and exports a game's paks (it needs the game's AES key when they are "
         "encrypted); **UnrealPak** (from the engine) builds paks.\n"
         "- In Wolf CE: Game Engines > Unreal Engine browser (classes, properties, live objects, Find the player) and "
         "the Appearance Finder."},
        {"godot", "Godot games",
         "- Godot games keep their files in a `.pck` (or inside the executable). **GDRE Tools** (gdsdecomp) recovers "
         "the project, scripts and resources to look at.\n"
         "- A game that supports mods loads extra `.pck` files itself; others need the game started with "
         "`--main-pack` or a mod loader the game's community made.\n"
         "- Godot games written in C# (Godot's .NET build) carry their code in `.dll` files in the `data_` folder "
         "next to the game; **ILSpy** or **dnSpy** shows it.\n"
         "- In Wolf CE: Game Engines > Godot browser (nodes and GDScript variables), Unity and .NET browser for a C# "
         "game's classes, and the Appearance Finder."},
        {"lua", "LÖVE, Defold and other Lua games",
         "- **LÖVE**: a game is a `.love` file (a zip), often joined to the executable; unzipping a copy gives its "
         "Lua scripts and assets, and `love <folder>` runs the changed copy.\n"
         "- **Defold**: the game's data is in `game.arcd` and `game.arci`; community tools unpack them to look at.\n"
         "- In Wolf CE: Game Engines > LÖVE / Lua browser lists the game's Lua tables and changes numbers and "
         "booleans in place, and the Appearance Finder reads the look numbers in them."},
        {"dotnet", ".NET and XNA games",
         "- Stardew Valley: **SMAPI** is the mod loader (native on Linux); Content Patcher changes images and data "
         "without code.\n"
         "- Other XNA, FNA and MonoGame games: content is in `.xnb` files, which **xnbcli** unpacks and packs.\n"
         "- In Wolf CE: Game Engines > Unity and .NET browser reads a .NET game's classes, and the Appearance Finder its "
         "look fields."},
        {"story", "Ren'Py, RPG Maker and GameMaker",
         "- **Ren'Py**: scripts are `.rpy` files (compiled `.rpyc`) in `game/`; **unrpa** extracts `.rpa` archives and "
         "**unrpyc** turns `.rpyc` back into scripts. Changing a variable is easiest in Wolf CE's Ren'Py / Python browser "
         "(Ren'Py 8 and 7, and Pygame games).\n"
         "- **RPG Maker MV and MZ**: plugins are JavaScript files in `js/plugins` listed in `js/plugins.js`; a "
         "character's look is its `characterName`, `faceName` and `battlerName`, which Wolf CE's RPG Maker save editor "
         "changes in a save.\n"
         "- **GameMaker**: **UndertaleModTool** opens a game's `data.win` (sprites, rooms, code) and saves a changed "
         "copy. Wolf CE's GameMaker data viewer reads the same file."},
        {"bethesda", "Bethesda games (Skyrim, Fallout, Oblivion)",
         "- Script extenders (SKSE, F4SE, xNVSE, OBSE) add what most larger mods need; they start the game through "
         "their own loader.\n"
         "- **Mod Organizer 2** keeps mods apart from the game folder; on Linux it runs through Wine or Proton "
         "(community installers exist). Look mods: RaceMenu (Skyrim), LooksMenu (Fallout 4).\n"
         "- The console (`~`) has `showracemenu` (Skyrim, Oblivion, Fallout 3, New Vegas) and `showlooksmenu player 1` "
         "(Fallout 4) to change the look in the game."},
        {"emulators", "Emulator texture packs",
         "Texture packs replace a console game's textures with new ones, without changing the game. Each emulator "
         "loads them from a folder named after the game:\n\n"
         "- **Dolphin** (GameCube, Wii): Graphics > Advanced > Load Custom Textures; packs go in "
         "`Load/Textures/<game ID>` in Dolphin's user folder.\n"
         "- **PCSX2** (PlayStation 2): Graphics > Texture Replacement > Load Textures; packs go in "
         "`textures/<serial>/replacements`.\n"
         "- **DuckStation** (PlayStation): Settings > Enhancements > Texture Replacement (VRAM writes); packs go in "
         "`textures/<serial>/replacements`.\n"
         "- **PPSSPP** (PSP): Tools > Developer tools > Replace textures; packs go in `PSP/TEXTURES/<game ID>` with "
         "their `textures.ini`.\n"
         "- **Mupen64Plus** (Nintendo 64, also in RetroArch): high-resolution textures in the `hires_texture` folder "
         "(RetroArch: `system/Mupen64plus/hires_texture`), named after the game's internal name.\n"
         "- **Citra** and its successors (Nintendo 3DS): Graphics > Use Custom Textures; packs go in "
         "`load/textures/<title ID>`.\n\n"
         "Wolf CE's Emulators menu reads and changes the emulated console's own memory (Find Console RAM, console "
         "cheat codes)."},
        {"rom-patches", "ROM patches (IPS and BPS)",
         "Fan translations, hacks and fixes for cartridge and disc games come as patches: **IPS** (older, up to 16 "
         "MiB) and **BPS** (checks that it is applied to the right ROM). Apply one to a copy of your own dump of the "
         "game, never to the only copy.\n\n"
         "- In Wolf CE: Apply a ROM Patch... (in this window) makes a patched copy; a BPS patch refuses a ROM it was "
         "not made for.\n"
         "- **RetroArch** soft-patches at load time: put `game.ips` or `game.bps` next to `game.sfc` with the same name.\n"
         "- **Flips** (Floating IPS) applies and creates IPS and BPS patches.\n"
         "- A patch's notes say which ROM it needs (a headered or unheadered SNES ROM, a region, a revision): the wrong "
         "one gives a broken game."},
    };
    return sections;
}

std::string moddingGuideMarkdown() {
    std::string out = "# Modding guide\n\n";
    for (const auto& section : moddingGuide()) out += "## " + section.title + "\n\n" + section.markdown + "\n\n";
    return out;
}

const GuideSection* guideSectionForEngine(const std::string& engine) {
    const std::string e = lower(engine);
    const char* id = nullptr;
    if (e.find("unity") != std::string::npos) id = "unity";
    else if (e.find("unreal") != std::string::npos) id = "unreal";
    else if (e.find("godot") != std::string::npos) id = "godot";
    else if (e.find(".net") != std::string::npos || e.find("xna") != std::string::npos || e.find("monogame") != std::string::npos) id = "dotnet";
    else if (e.find("ren'py") != std::string::npos || e.find("rpg maker") != std::string::npos || e.find("gamemaker") != std::string::npos) id = "story";
    else if (e.find("creation") != std::string::npos || e.find("gamebryo") != std::string::npos) id = "bethesda";
    if (!id) return nullptr;
    for (const auto& section : moddingGuide())
        if (section.id == id) return &section;
    return nullptr;
}

} // namespace ce
