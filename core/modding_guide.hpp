#pragma once
/// The modding guide (Game Engines > Modding Guide...): how mods are made
/// and loaded for each kind of game on Linux, beyond what Wolf CE changes in
/// memory: mod loaders, asset tools, emulator texture packs and ROM patches.
/// Markdown, so the window shows it and the docs and the agent can use it.

#include <string>
#include <vector>

namespace ce {

struct GuideSection {
    std::string id;        // "unity", "unreal", "emulators", "rom-patches"...
    std::string title;
    std::string markdown;  // the section's text, without its title
};

/// Every section, in reading order.
const std::vector<GuideSection>& moddingGuide();

/// The whole guide as one Markdown document.
std::string moddingGuideMarkdown();

/// The section for an engine name as a game profile or the Appearance
/// Finder writes it ("Unity (Mono)", "Unreal Engine 4", "Godot", ".NET"),
/// or nullptr.
const GuideSection* guideSectionForEngine(const std::string& engine);

} // namespace ce
