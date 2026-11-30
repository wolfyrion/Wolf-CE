#include "core/cheat_creator.hpp"

#include <cctype>

namespace ce {

std::vector<std::string> cheatCreatorSuggestions() {
    return {"Infinite health", "Infinite ammo", "Lots of money", "Infinite stamina", "Infinite mana", "Freeze the timer"};
}

std::string cleanCheatWish(const std::string& wish) {
    std::string out;
    for (unsigned char c : wish) {
        if (c == '"' || c == '`' || c == '\\') continue;
        if (c < 0x20 || c == 0x7f) c = ' ';
        if (c == ' ' && (out.empty() || out.back() == ' ')) continue;
        out += static_cast<char>(c);
        if (out.size() >= 120) break;
    }
    // Do not cut a UTF-8 character in half at the length limit.
    size_t lead = out.size();
    while (lead > 0 && (static_cast<unsigned char>(out[lead - 1]) & 0xC0) == 0x80) --lead;
    if (lead > 0) {
        const unsigned char c = static_cast<unsigned char>(out[lead - 1]);
        const size_t need = c >= 0xF0 ? 4 : c >= 0xE0 ? 3 : c >= 0xC0 ? 2 : 1;
        if (out.size() - (lead - 1) < need) out.resize(lead - 1);
    }
    while (!out.empty() && out.back() == ' ') out.pop_back();
    return out;
}

std::string cheatCreatorName(const std::string& wishIn) {
    std::string name = cleanCheatWish(wishIn);
    // The first sentence: a '.', '!', '?' or ';' followed by a space or the end.
    for (size_t i = 0; i < name.size(); ++i) {
        const char c = name[i];
        if ((c == '.' || c == '!' || c == '?' || c == ';') && (i + 1 == name.size() || name[i + 1] == ' ')) {
            name.resize(i);
            break;
        }
    }
    constexpr size_t kMax = 40;
    if (name.size() > kMax) {
        size_t cut = name.rfind(' ', kMax);
        if (cut == std::string::npos || cut < kMax / 2) {
            cut = kMax;   // one long word: cut it, not in the middle of a UTF-8 character
            while (cut > 0 && (static_cast<unsigned char>(name[cut]) & 0xC0) == 0x80) --cut;
        }
        name.resize(cut);
    }
    while (!name.empty() && (name.back() == ' ' || name.back() == ',' || name.back() == ':')) name.pop_back();
    return name;
}

std::string cheatCreatorRequest(const std::string& wishIn, const std::string& gameIn) {
    const std::string wish = cleanCheatWish(wishIn);
    if (wish.empty()) return {};
    const std::string name = cheatCreatorName(wish);
    const std::string game = cleanCheatWish(gameIn);
    std::string r = "Create a cheat" + (game.empty() ? std::string() : " for " + game) + ": \"" + wish + "\".\n\n";
    r += "I am playing the game while you work. Go step by step and ask me one short question at a time, "
         "then wait for my answer; I cannot see your tool calls.\n"
         "1. Decide which value the cheat is about (health, ammo, gold, a timer) and ask me what the game shows "
         "for it now. If the game shows no number (a bar), use hunt_value with no value and refine with "
         "increased, decreased or unchanged.\n"
         "2. hunt_value start with that value. Then ask me to change it in the game (take some damage, fire a "
         "shot, spend or earn some gold) and to tell you the new number or how it changed; refine, and repeat "
         "with its next_step until one or a few candidates remain.\n"
         "3. Make sure of the address: read the candidates; if several remain, write a test value to one "
         "(that asks me first) and ask me whether the game shows it.\n"
         "4. Make the cheat. For a value to keep (health, ammo, money, a timer): add_record with the address and "
         "type, described as \"" + name + "\", then set_frozen with a good value (full health, a large amount of "
         "money). If freezing does not hold (the game resets it, or the address moves after loading), use "
         "find_what_writes while I change the value, and make a script that stops the change (aa_template, "
         "aa_check, aa_enable), saved with add_record script under the same description.\n"
         "5. Ask me to try it in the game. If it does not work, try the other way once.\n"
         "6. End with two short sentences: what the cheat does, and that Add to address list puts it in my "
         "table (the switch is on the Game page).\n"
         "Change nothing in the game except what this cheat needs; every change asks me first. If it does not "
         "work out after a few tries, say what you found and stop.";
    return r;
}

} // namespace ce
