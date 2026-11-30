#include "analysis/appearance.hpp"

#include "analysis/il2cpp_binary.hpp"
#include "analysis/il2cpp_instances.hpp"
#include "analysis/unity_player.hpp"
#include "analysis/unreal_reader.hpp"
#include "core/value_io.hpp"
#include "platform/process_api.hpp"

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstring>
#include <initializer_list>
#include <map>
#include <set>
#include <unordered_map>
#include <unordered_set>

namespace ce {

namespace {

// A field needs this much on its own name; weaker words ("height",
// "weight", "tone") count only inside a class about the look.
constexpr int kMinScore = 20;

struct Word { const char* text; LookPart part; int score; };

// Single words and the two-word joins of a name ("blend"+"shape").
const Word kWords[] = {
    {"hair", LookPart::Hair, 45}, {"hairstyle", LookPart::Hair, 50}, {"haircut", LookPart::Hair, 45},
    {"hairdo", LookPart::Hair, 45}, {"beard", LookPart::Hair, 45}, {"mustache", LookPart::Hair, 45},
    {"moustache", LookPart::Hair, 45}, {"sideburns", LookPart::Hair, 40}, {"bangs", LookPart::Hair, 30},
    {"ponytail", LookPart::Hair, 40}, {"braid", LookPart::Hair, 35}, {"braids", LookPart::Hair, 35},
    {"facialhair", LookPart::Hair, 50}, {"stubble", LookPart::Hair, 40},

    {"eye", LookPart::Eyes, 40}, {"eyes", LookPart::Eyes, 40}, {"iris", LookPart::Eyes, 45},
    {"pupil", LookPart::Eyes, 40}, {"pupils", LookPart::Eyes, 40}, {"sclera", LookPart::Eyes, 45},
    {"eyelash", LookPart::Eyes, 40}, {"eyelashes", LookPart::Eyes, 40}, {"lashes", LookPart::Eyes, 35},
    {"eyeliner", LookPart::Eyes, 40}, {"eyeshadow", LookPart::Eyes, 40},

    {"face", LookPart::Face, 40}, {"facial", LookPart::Face, 35}, {"facegen", LookPart::Face, 50},
    {"nose", LookPart::Face, 40}, {"mouth", LookPart::Face, 35}, {"lip", LookPart::Face, 35},
    {"lips", LookPart::Face, 35}, {"jaw", LookPart::Face, 40}, {"chin", LookPart::Face, 40},
    {"cheek", LookPart::Face, 40}, {"cheeks", LookPart::Face, 40}, {"brow", LookPart::Face, 35},
    {"brows", LookPart::Face, 35}, {"eyebrow", LookPart::Face, 40}, {"eyebrows", LookPart::Face, 40},
    {"ear", LookPart::Face, 30}, {"ears", LookPart::Face, 30}, {"forehead", LookPart::Face, 40},
    {"teeth", LookPart::Face, 30}, {"head", LookPart::Face, 15},

    {"skin", LookPart::Skin, 40}, {"skintone", LookPart::Skin, 50}, {"complexion", LookPart::Skin, 45},
    {"tattoo", LookPart::Skin, 45}, {"tattoos", LookPart::Skin, 45}, {"makeup", LookPart::Skin, 45},
    {"scar", LookPart::Skin, 35}, {"scars", LookPart::Skin, 35}, {"freckles", LookPart::Skin, 40},
    {"blemish", LookPart::Skin, 35}, {"wrinkles", LookPart::Skin, 35}, {"warpaint", LookPart::Skin, 45},
    {"lipstick", LookPart::Skin, 40}, {"blush", LookPart::Skin, 30}, {"tan", LookPart::Skin, 20},
    {"tone", LookPart::Skin, 15}, {"complexions", LookPart::Skin, 45},

    {"body", LookPart::Body, 30}, {"bodytype", LookPart::Body, 45}, {"physique", LookPart::Body, 40},
    {"muscle", LookPart::Body, 30}, {"muscles", LookPart::Body, 30}, {"muscularity", LookPart::Body, 40},
    {"morph", LookPart::Body, 45}, {"morphs", LookPart::Body, 45}, {"blendshape", LookPart::Body, 45},
    {"blendshapes", LookPart::Body, 45}, {"slider", LookPart::Body, 25}, {"sliders", LookPart::Body, 25},
    {"proportion", LookPart::Body, 25}, {"proportions", LookPart::Body, 25}, {"breast", LookPart::Body, 35},
    {"breasts", LookPart::Body, 35}, {"bust", LookPart::Body, 30}, {"waist", LookPart::Body, 30},
    {"hips", LookPart::Body, 30}, {"belly", LookPart::Body, 30}, {"chest", LookPart::Body, 15},
    {"gender", LookPart::Body, 30}, {"sex", LookPart::Body, 15}, {"voice", LookPart::Body, 25},
    {"height", LookPart::Body, 15}, {"weight", LookPart::Body, 12}, {"fat", LookPart::Body, 15},
    {"fatness", LookPart::Body, 30}, {"thinness", LookPart::Body, 30}, {"bodyshape", LookPart::Body, 45},

    {"outfit", LookPart::Outfit, 45}, {"outfits", LookPart::Outfit, 45}, {"costume", LookPart::Outfit, 45},
    {"costumes", LookPart::Outfit, 45}, {"clothes", LookPart::Outfit, 40}, {"clothing", LookPart::Outfit, 40},
    {"dress", LookPart::Outfit, 35}, {"attire", LookPart::Outfit, 40}, {"wardrobe", LookPart::Outfit, 40},
    {"cosmetic", LookPart::Outfit, 40}, {"cosmetics", LookPart::Outfit, 40}, {"apparel", LookPart::Outfit, 40},
    {"garment", LookPart::Outfit, 40}, {"transmog", LookPart::Outfit, 45}, {"hat", LookPart::Outfit, 25},
    {"shirt", LookPart::Outfit, 30}, {"pants", LookPart::Outfit, 30}, {"shoes", LookPart::Outfit, 25},
    {"boots", LookPart::Outfit, 20}, {"gloves", LookPart::Outfit, 20}, {"accessory", LookPart::Outfit, 25},
    {"accessories", LookPart::Outfit, 25},

    {"color", LookPart::Color, 25}, {"colour", LookPart::Color, 25}, {"colors", LookPart::Color, 25},
    {"colours", LookPart::Color, 25}, {"tint", LookPart::Color, 25}, {"hue", LookPart::Color, 25},
    {"rgb", LookPart::Color, 25}, {"rgba", LookPart::Color, 25}, {"albedo", LookPart::Color, 25},
    {"dye", LookPart::Color, 30}, {"palette", LookPart::Color, 25}, {"saturation", LookPart::Color, 12},

    {"appearance", LookPart::Preset, 45}, {"customization", LookPart::Preset, 45},
    {"customisation", LookPart::Preset, 45}, {"customize", LookPart::Preset, 35},
    {"customise", LookPart::Preset, 35}, {"preset", LookPart::Preset, 35}, {"presets", LookPart::Preset, 35},
    {"look", LookPart::Preset, 30}, {"looks", LookPart::Preset, 30}, {"charactercreator", LookPart::Preset, 45},
    {"charactercreation", LookPart::Preset, 45}, {"avatar", LookPart::Preset, 20},
};

// Words that make a look word mean something else: interface, camera,
// physics, effects, timing and placement.
bool vetoWord(const std::string& w) {
    static const std::unordered_set<std::string> veto = {
        "ui", "hud", "menu", "icon", "icons", "camera", "cam", "input", "audio", "sound", "sounds", "sfx",
        "particle", "particles", "fx", "vfx", "debug", "editor", "gizmo", "text", "font", "label", "button",
        "cursor", "shadow", "shadows", "fog", "ambient", "sky", "background", "highlight", "outline", "selected",
        "selection", "hover", "disabled", "damage", "health", "hp", "bar", "minimap", "light", "lighting",
        "lights", "crosshair", "reticle", "collider", "collision", "rigid", "rigidbody", "physics", "hit",
        "hitbox", "trigger", "nav", "ai", "aim", "tooltip", "notification", "chat", "team", "network", "net",
        "log", "gui", "widget", "panel", "window", "tween", "anim", "animation", "animator", "speed", "timer",
        "time", "delay", "cooldown", "rate", "duration", "interval", "sensitivity", "offset", "position", "pos",
        "location", "rotation", "rot", "direction", "dir", "forward", "velocity", "distance", "socket", "blink",
        "fade", "flash", "loading", "gizmos", "wireframe", "fov", "test", "tests", "pool", "prefab", "mask",
        "layer", "trace", "sight", "view", "tag", "tags"};
    return veto.count(w) != 0;
}

bool among(const std::string& w, std::initializer_list<const char*> list) {
    for (const char* entry : list) if (w == entry) return true;
    return false;
}
bool hasWord(const std::vector<std::string>& words, std::initializer_list<const char*> list) {
    for (const auto& w : words) if (among(w, list)) return true;
    return false;
}

const Word* findWord(const std::string& w) {
    static const std::unordered_map<std::string, const Word*> byText = [] {
        std::unordered_map<std::string, const Word*> map;
        for (const auto& word : kWords) map.emplace(word.text, &word);
        return map;
    }();
    auto it = byText.find(w);
    return it == byText.end() ? nullptr : it->second;
}

// The words of a name, without prefixes that only mark a member ("m_",
// Unreal's bool "b" and class "F"/"U"/"A", a Blueprint's "BP_" and "_C").
std::vector<std::string> lookWords(std::string_view name) {
    auto words = nameWords(name);
    std::erase_if(words, [](const std::string& w) {
        return among(w, {"m", "b", "f", "u", "a", "k", "s", "bp", "c", "p"}) ||
               (!w.empty() && std::isdigit(static_cast<unsigned char>(w[0])));
    });
    return words;
}

std::optional<LookMatch> matchWords(const std::vector<std::string>& words) {
    if (words.empty()) return std::nullopt;
    for (const auto& w : words)
        if (vetoWord(w)) return std::nullopt;
    // A look word next to one that turns it into placement or physics.
    const bool look = hasWord(words, {"look", "looks"});
    if (look && hasWord(words, {"at", "around", "ahead", "angle", "pitch", "yaw", "axis", "up", "down", "left",
                                "right", "target", "dir", "back"}))
        return std::nullopt;
    if (hasWord(words, {"eye", "eyes"}) && hasWord(words, {"height", "level", "socket", "line"})) return std::nullopt;
    if (hasWord(words, {"head"}) && hasWord(words, {"bob", "tracking", "turn", "track", "shot", "bone", "height"}))
        return std::nullopt;
    if (hasWord(words, {"face", "facing"}) && hasWord(words, {"player", "towards", "toward", "enemy", "camera", "dir"}))
        return std::nullopt;
    if (hasWord(words, {"skin"}) && hasWord(words, {"width", "renderer", "mesh", "skinned"})) return std::nullopt;
    if (hasWord(words, {"weight", "height"}) &&
        hasWord(words, {"carry", "max", "item", "inventory", "total", "capacity", "encumbrance", "jump", "step",
                        "fall", "water", "ground", "terrain", "climb", "ledge", "crouch", "capsule", "stand", "half"}))
        return std::nullopt;
    if (hasWord(words, {"body"}) && hasWord(words, {"part", "parts"}) == false &&
        hasWord(words, {"rigid", "count", "hits", "slam", "block"}))
        return std::nullopt;

    // Tokens: each word, and each two neighbours joined.
    std::vector<std::string> tokens = words;
    for (size_t i = 0; i + 1 < words.size(); ++i) tokens.push_back(words[i] + words[i + 1]);
    for (size_t i = 0; i + 2 < words.size(); ++i) tokens.push_back(words[i] + words[i + 1] + words[i + 2]);

    int bestPart = 0, bestColor = 0, bestPreset = 0, extras = 0;
    LookPart part = LookPart::Color;
    std::set<LookPart> parts;
    for (const auto& token : tokens) {
        const Word* word = findWord(token);
        if (!word) continue;
        parts.insert(word->part);
        ++extras;
        if (word->part == LookPart::Color) bestColor = std::max(bestColor, word->score);
        else if (word->part == LookPart::Preset) bestPreset = std::max(bestPreset, word->score);
        else if (word->score > bestPart) { bestPart = word->score; part = word->part; }
    }
    if (!extras) return std::nullopt;
    LookMatch match;
    if (bestPart) {
        match.part = part;
        match.score = bestPart + (bestColor ? 10 : 0) + (bestPreset ? 8 : 0);
    } else if (bestColor) {
        match.part = LookPart::Color;
        match.score = bestColor + (bestPreset ? 10 : 0);
    } else {
        match.part = LookPart::Preset;
        match.score = bestPreset;
    }
    match.score += std::min(extras - 1, 2) * 4;
    // Long names are narrower helpers.
    if (words.size() > 4) match.score -= static_cast<int>(words.size() - 4) * 3;
    if (match.score <= 0) return std::nullopt;
    return match;
}

// The engine's and the runtime's own classes never hold a game's look.
bool engineClass(std::string_view fullName) {
    for (const char* prefix : {"UnityEngine.", "Unity.", "System.", "Mono.", "Microsoft.", "TMPro", "InControl.",
                               "Steamworks.", "Cinemachine.", "DG.Tweening", "Rewired.", "FMOD", "Newtonsoft.",
                               "/Script/Engine.", "/Script/CoreUObject.", "/Script/UMG.", "/Script/Slate",
                               "/Script/Niagara", "/Script/Chaos", "/Script/MovieScene", "/Script/AnimGraph",
                               "/Script/Landscape", "/Script/MediaAssets", "/Script/AudioMixer", "/Script/Paper2D",
                               "/Script/ControlRig", "/Script/LevelSequence", "/Script/EnhancedInput",
                               "/Script/InputCore", "/Script/AIModule", "/Script/NavigationSystem",
                               "/Script/PhysicsCore", "/Script/Foliage", "/Script/CinematicCamera",
                               "/Script/MetasoundEngine", "/Script/Water", "/Script/GeometryCollection",
                               "/Script/HairStrandsCore", "/Script/RigVM", "/Script/MovieRender"})
        if (fullName.starts_with(prefix)) return true;
    return false;
}

std::string_view ownName(std::string_view fullName) {
    const size_t cut = fullName.find_last_of("./+$:");
    return cut == std::string_view::npos ? fullName : fullName.substr(cut + 1);
}

int elementSize(ValueType type) {
    switch (type) {
        case ValueType::Byte: return 1;
        case ValueType::Int16: return 2;
        case ValueType::Int64: case ValueType::Double: case ValueType::Pointer: return 8;
        default: return 4;
    }
}

// The byte of a logical component (r, g, b, a or x, y, z) of a value.
size_t componentOffset(const LookField& field, int index) {
    if (field.shape == LookShape::ColorBgra) {
        static const int bgra[4] = {2, 1, 0, 3};
        return static_cast<size_t>(bgra[index]);
    }
    return static_cast<size_t>(index * elementSize(field.type));
}

ValueIoOptions optionsFor(ValueType type) {
    ValueIoOptions options;
    if (type == ValueType::Byte) options.isSigned = false;
    return options;
}

} // namespace

const char* lookPartName(LookPart part) {
    switch (part) {
        case LookPart::Hair: return "hair";
        case LookPart::Skin: return "skin";
        case LookPart::Eyes: return "eyes";
        case LookPart::Face: return "face";
        case LookPart::Body: return "body";
        case LookPart::Outfit: return "outfit";
        case LookPart::Color: return "color";
        case LookPart::Preset: return "preset";
    }
    return "color";
}

std::optional<LookPart> parseLookPart(std::string_view name) {
    for (LookPart part : {LookPart::Hair, LookPart::Skin, LookPart::Eyes, LookPart::Face, LookPart::Body,
                          LookPart::Outfit, LookPart::Color, LookPart::Preset})
        if (name == lookPartName(part)) return part;
    if (name == "colour") return LookPart::Color;
    if (name == "eye") return LookPart::Eyes;
    return std::nullopt;
}

std::optional<LookMatch> lookFieldMatch(std::string_view name) {
    auto match = matchWords(lookWords(name));
    if (!match || match->score < kMinScore) return std::nullopt;
    return match;
}

std::optional<LookMatch> lookClassMatch(std::string_view fullName) {
    if (fullName.empty() || engineClass(fullName)) return std::nullopt;
    const std::string_view own = ownName(fullName);
    if (own.empty() || own.front() == '<') return std::nullopt;
    // An interface (IAppearance): no object of its own.
    if (own.size() > 2 && own[0] == 'I' && std::isupper(static_cast<unsigned char>(own[1])) &&
        std::islower(static_cast<unsigned char>(own[2])))
        return std::nullopt;
    auto words = lookWords(own);
    // Unreal's Default__ objects and Blueprint skeleton classes.
    if (hasWord(words, {"default", "skel"})) return std::nullopt;
    auto match = matchWords(words);
    if (!match || match->score < kMinScore) return std::nullopt;
    // "CharacterCustomization", "PlayerAppearance": the character's own look.
    if (hasWord(words, {"character", "player", "hero", "avatar", "pawn"})) match->score += 10;
    return match;
}

std::optional<LookShape> lookShapeOfType(std::string_view typeName) {
    const std::string_view own = ownName(typeName);
    if (own == "Color" || own == "LinearColor" || own == "FLinearColor" || own == "Colorf") return LookShape::Color;
    if (own == "Color32" || own == "FColor") return LookShape::Color32;
    if (own == "Vector3" || own == "Vector" || own == "FVector" || own == "Vector3f" || own == "Vector3d")
        return LookShape::Vector;
    return std::nullopt;
}

int LookField::components() const {
    switch (shape) {
        case LookShape::Scalar: return 1;
        case LookShape::Vector: return 3;
        default: return 4;
    }
}

size_t LookField::size() const { return static_cast<size_t>(components() * elementSize(type)); }

std::string LookField::description() const {
    std::string part = lookPartName(this->part);
    if (!part.empty()) part[0] = static_cast<char>(std::toupper(static_cast<unsigned char>(part[0])));
    std::string owner(ownName(className));
    return part + ": " + name + (owner.empty() ? "" : " (" + owner + ")");
}

std::vector<std::pair<size_t, LookMatch>> lookFieldsOf(const LookClassInfo& cls) {
    const auto context = lookClassMatch(cls.name);
    std::vector<std::pair<size_t, LookMatch>> out;
    for (size_t i = 0; i < cls.fields.size(); ++i) {
        const auto& field = cls.fields[i];
        auto words = lookWords(field.name);
        auto match = matchWords(words);
        if (match) {
            if (field.shape != LookShape::Scalar && field.shape != LookShape::Vector) match->score += 6;
            if (context) match->score += 15;
        } else if (context && !words.empty() && !std::any_of(words.begin(), words.end(), vetoWord)) {
            // A field of a class about the look ("HairSettings.index").
            match = LookMatch{context->part, kMinScore + (field.shape == LookShape::Scalar ? 0 : 4)};
        } else if (!words.empty() && field.shape != LookShape::Scalar && field.shape != LookShape::Vector &&
                   !std::any_of(words.begin(), words.end(), vetoWord) && cls.bonus > 0) {
            // A colour on the player's own character.
            match = LookMatch{LookPart::Color, kMinScore};
        }
        if (match && match->score >= kMinScore) out.emplace_back(i, *match);
    }
    std::stable_sort(out.begin(), out.end(), [](const auto& a, const auto& b) { return a.second.score > b.second.score; });
    return out;
}

std::vector<size_t> rankLookClasses(const std::vector<LookClassInfo>& classes, size_t limit) {
    std::vector<std::pair<int, size_t>> ranked;
    for (size_t i = 0; i < classes.size(); ++i) {
        const auto& cls = classes[i];
        if (cls.fields.empty() || engineClass(cls.name)) continue;
        const auto context = lookClassMatch(cls.name);
        // Fields that match on their own name, without the class's help.
        int own = 0, count = 0;
        std::vector<int> scores;
        for (const auto& field : cls.fields)
            if (auto match = lookFieldMatch(field.name)) scores.push_back(match->score);
        std::sort(scores.rbegin(), scores.rend());
        for (int score : scores) { if (count++ == 6) break; own += score; }
        if (!context && scores.empty()) continue;
        const int rank = (context ? context->score * 2 : 0) + own + cls.bonus;
        ranked.emplace_back(rank, i);
    }
    std::stable_sort(ranked.begin(), ranked.end(), [](const auto& a, const auto& b) { return a.first > b.first; });
    if (ranked.size() > limit) ranked.resize(limit);
    std::vector<size_t> out;
    for (const auto& [rank, index] : ranked) out.push_back(index);
    return out;
}

std::expected<std::string, std::string> readLookValue(ProcessHandle& proc, const LookField& field) {
    if (field.shape == LookShape::Scalar) return readTypedValue(proc, field.address, field.type, optionsFor(field.type));
    const size_t size = field.size();
    std::vector<uint8_t> bytes(size);
    auto got = proc.read(field.address, bytes.data(), size);
    if (!got || *got != size) return std::unexpected("cannot read the value (the object may be gone: find the look fields again)");
    return formatLookBytes(field, bytes.data(), bytes.size());
}

std::expected<std::string, std::string> formatLookBytes(const LookField& field, const uint8_t* data, size_t size) {
    if (size < field.size()) return std::unexpected("too few bytes");
    if (field.shape == LookShape::Scalar)
        return decodeTypedValue(field.type, std::span<const uint8_t>(data, static_cast<size_t>(elementSize(field.type))),
                                optionsFor(field.type));
    std::vector<uint8_t> bytes(data, data + field.size());
    std::string out = "(";
    const size_t width = static_cast<size_t>(elementSize(field.type));
    for (int i = 0; i < field.components(); ++i) {
        auto text = decodeTypedValue(field.type, std::span<const uint8_t>(bytes.data() + componentOffset(field, i), width),
                                     optionsFor(field.type));
        if (!text) return std::unexpected(text.error());
        if (i) out += ", ";
        out += *text;
    }
    return out + ")";
}

std::expected<void, std::string> writeLookValue(ProcessHandle& proc, const LookField& field, std::string_view text) {
    std::string cleaned;
    for (char c : text)
        if (c != '(' && c != ')' && c != '[' && c != ']' && c != '{' && c != '}') cleaned += c;
    auto trimmed = [](std::string s) {
        size_t a = 0, b = s.size();
        while (a < b && std::isspace(static_cast<unsigned char>(s[a]))) ++a;
        while (b > a && std::isspace(static_cast<unsigned char>(s[b - 1]))) --b;
        return s.substr(a, b - a);
    };
    cleaned = trimmed(cleaned);
    if (cleaned.empty()) return std::unexpected("no value given");
    std::vector<std::string> parts;
    if (field.shape != LookShape::Scalar && cleaned[0] == '#') {
        // #RRGGBB or #RRGGBBAA for a colour.
        const std::string hex = cleaned.substr(1);
        if (field.shape == LookShape::Vector || (hex.size() != 6 && hex.size() != 8) ||
            !std::all_of(hex.begin(), hex.end(), [](char c) { return std::isxdigit(static_cast<unsigned char>(c)); }))
            return std::unexpected("a colour is #RRGGBB or #RRGGBBAA");
        for (size_t i = 0; i < 4; ++i) {
            const int v = i * 2 < hex.size() ? std::stoi(hex.substr(i * 2, 2), nullptr, 16) : 255;
            if (field.shape != LookShape::Color) parts.push_back(std::to_string(v));
            else {
                char buffer[32];
                std::snprintf(buffer, sizeof buffer, "%.6g", v / 255.0);
                parts.emplace_back(buffer);
            }
        }
    } else {
        std::string current;
        for (char c : cleaned + ",") {
            if (c == ',' || c == ';') { parts.push_back(trimmed(current)); current.clear(); }
            else current += c;
        }
    }
    if (static_cast<int>(parts.size()) != field.components())
        return std::unexpected(field.components() == 1 ? "give one number"
                                                       : "give " + std::to_string(field.components()) + " numbers, comma separated");
    // Every component first, then one write.
    const size_t width = static_cast<size_t>(elementSize(field.type));
    std::vector<uint8_t> bytes(field.size());
    if (field.components() > 1) {
        auto got = proc.read(field.address, bytes.data(), bytes.size());
        if (!got || *got != bytes.size()) return std::unexpected("cannot read the value (the object may be gone: find the look fields again)");
    }
    for (int i = 0; i < field.components(); ++i) {
        auto encoded = encodeTypedValue(field.type, parts[static_cast<size_t>(i)], optionsFor(field.type));
        if (!encoded || encoded->size() != width) return std::unexpected("not a number: " + parts[static_cast<size_t>(i)]);
        std::memcpy(bytes.data() + componentOffset(field, i), encoded->data(), width);
    }
    auto wrote = proc.write(field.address, bytes.data(), bytes.size());
    if (!wrote || *wrote != bytes.size()) return std::unexpected("cannot write the value (the object may be gone: find the look fields again)");
    return {};
}

std::vector<LookRecord> lookRecords(const LookField& field) {
    std::vector<LookRecord> out;
    if (field.shape == LookShape::Scalar) {
        out.push_back({field.address, field.type, field.description()});
        return out;
    }
    static const char* color[] = {"r", "g", "b", "a"};
    static const char* vector[] = {"x", "y", "z"};
    for (int i = 0; i < field.components(); ++i)
        out.push_back({field.address + componentOffset(field, i), field.type,
                       field.description() + "." + (field.shape == LookShape::Vector ? vector[i] : color[i])});
    return out;
}

std::vector<LookField> findLooks(ProcessHandle& proc, LookSource& source, const LookOptions& options) {
    std::vector<LookField> out;
    auto classes = source.classes();
    auto ranked = rankLookClasses(classes, options.maxClasses);
    // Classes a hint names come first, whatever their rank.
    std::vector<size_t> hinted;
    for (size_t i = 0; i < classes.size() && !options.hints.empty(); ++i)
        for (const auto& hint : options.hints)
            if (!hint.className.empty() && ownName(classes[i].name) == hint.className) { hinted.push_back(i); break; }
    if (!hinted.empty()) {
        std::erase_if(ranked, [&](size_t i) { return std::find(hinted.begin(), hinted.end(), i) != hinted.end(); });
        ranked.insert(ranked.begin(), hinted.begin(), hinted.end());
    }
    std::set<uintptr_t> seen;
    size_t step = 0;
    for (size_t index : ranked) {
        if (options.cancelled && options.cancelled()) break;
        const auto& cls = classes[index];
        ++step;
        if (options.progress)
            options.progress("Looking at " + std::string(ownName(cls.name)) + " (" + std::to_string(step) + " of " +
                             std::to_string(ranked.size()) + ")");
        auto fields = lookFieldsOf(cls);
        for (const auto& hint : options.hints) {
            if (hint.className != ownName(cls.name)) continue;
            for (size_t f = 0; f < cls.fields.size(); ++f) {
                if (cls.fields[f].name != hint.field) continue;
                std::erase_if(fields, [&](const auto& m) { return m.first == f; });
                fields.insert(fields.begin(), {f, LookMatch{hint.part, 90}});
            }
        }
        if (options.part) std::erase_if(fields, [&](const auto& f) { return f.second.part != *options.part; });
        if (fields.empty()) continue;
        std::vector<LookObject> objects;
        for (uintptr_t known : cls.knownObjects) objects.push_back({known, {}});
        if (objects.size() < options.maxObjectsPerClass)
            for (auto& object : source.objects(cls, options.maxObjectsPerClass)) {
                if (std::any_of(objects.begin(), objects.end(), [&](const auto& o) { return o.address == object.address; })) continue;
                objects.push_back(std::move(object));
                if (objects.size() >= options.maxObjectsPerClass) break;
            }
        for (const auto& object : objects) {
            for (const auto& [fieldIndex, match] : fields) {
                const auto& info = cls.fields[fieldIndex];
                LookField field;
                field.engine = source.engine();
                field.className = cls.name;
                field.objectLabel = object.label;
                field.name = info.name;
                field.typeName = info.typeName;
                field.object = object.address;
                field.offset = info.offset;
                field.address = info.address ? info.address : object.address + static_cast<uintptr_t>(info.offset);
                if (info.inner >= 0) {
                    uint64_t target = 0;
                    const size_t width = proc.is64bit() ? 8 : 4;
                    auto got = proc.read(field.address, &target, width);
                    if (!got || *got != width || target < 0x10000) continue;
                    field.address = static_cast<uintptr_t>(target) + static_cast<uintptr_t>(info.inner);
                }
                field.type = info.type;
                field.shape = info.shape;
                field.part = match.part;
                field.score = match.score + cls.bonus / 3;
                if (!seen.insert(field.address).second) continue;
                auto value = readLookValue(proc, field);
                if (!value) continue;
                field.value = *value;
                out.push_back(std::move(field));
            }
        }
    }
    std::stable_sort(out.begin(), out.end(), [](const LookField& a, const LookField& b) { return a.score > b.score; });
    if (out.size() > options.maxFields) out.resize(options.maxFields);
    return out;
}

// ── Unity IL2CPP ──

namespace {

class Il2CppLookSource final : public LookSource {
public:
    Il2CppLookSource(ProcessHandle& proc, const Il2CppBinaryLayout& layout) : proc_(proc), layout_(layout) {}
    std::string engine() const override { return "Unity IL2CPP"; }

    std::vector<LookClassInfo> classes() override {
        // An enum is a value type with one instance field, value__.
        std::unordered_map<std::string, uint8_t> enums;
        for (const auto& cls : layout_.classes)
            for (const auto& field : cls.fields)
                if (!field.isStatic && !field.isConst && field.name == "value__") enums.emplace(cls.fullName(), field.typeEnum);
        std::vector<LookClassInfo> out;
        for (size_t i = 0; i < layout_.classes.size(); ++i) {
            const auto& cls = layout_.classes[i];
            if (!cls.canHaveObjects) continue;
            const std::string full = cls.fullName();
            if (engineClass(full) || enums.count(full)) continue;
            LookClassInfo info;
            info.name = full;
            info.id = i;
            for (const auto& field : cls.fields) {
                if (field.isStatic || field.isConst || field.offset <= 0) continue;
                LookFieldInfo f;
                f.name = field.name;
                f.typeName = field.typeName;
                f.offset = field.offset;
                if (field.typeEnum >= 0x02 && field.typeEnum <= 0x0d) {
                    f.type = il2cppTypeEnumToValueType(field.typeEnum);
                } else if (field.typeEnum == 0x11) {
                    if (auto shape = lookShapeOfType(field.typeName)) {
                        f.shape = *shape;
                        f.type = *shape == LookShape::Color32 ? ValueType::Byte : ValueType::Float;
                    } else if (auto e = enums.find(field.typeName); e != enums.end() && e->second >= 0x02 && e->second <= 0x0b) {
                        f.type = il2cppTypeEnumToValueType(e->second);
                    } else {
                        continue;
                    }
                } else {
                    continue;
                }
                info.fields.push_back(std::move(f));
            }
            if (info.fields.empty()) continue;
            if (playerClassScore(full) > 0) info.bonus = 10;
            out.push_back(std::move(info));
        }
        return out;
    }

    std::vector<LookObject> objects(const LookClassInfo& cls, size_t limit) override {
        if (cls.id >= layout_.classes.size()) return {};
        const auto& klass = layout_.classes[cls.id];
        const auto [minSize, references] = il2cppObjectShape(il2cppObjectFieldLayout(layout_, klass.fullName()));
        std::vector<LookObject> out;
        for (uintptr_t address : findIl2CppInstancesOf(proc_, klass.fullName(), limit, minSize, references))
            out.push_back({address, {}});
        return out;
    }

private:
    ProcessHandle& proc_;
    const Il2CppBinaryLayout& layout_;
};

// ── Unreal Engine ──

class UnrealLookSource final : public LookSource {
public:
    UnrealLookSource(ProcessHandle& proc, const UnrealReader& reader) : proc_(proc), reader_(reader) {}
    std::string engine() const override { return "Unreal Engine"; }

    std::vector<LookClassInfo> classes() override {
        std::vector<LookClassInfo> out;
        std::map<uintptr_t, size_t> byClass;
        auto add = [&](uintptr_t classAddress, const std::string& name, uintptr_t known, int bonus) {
            if (!classAddress) return;
            if (auto it = byClass.find(classAddress); it != byClass.end()) {
                auto& cls = out[it->second];
                if (known && std::find(cls.knownObjects.begin(), cls.knownObjects.end(), known) == cls.knownObjects.end())
                    cls.knownObjects.push_back(known);
                cls.bonus = std::max(cls.bonus, bonus);
                return;
            }
            LookClassInfo info;
            info.name = name;
            info.id = classAddress;
            info.bonus = bonus;
            if (known) info.knownObjects.push_back(known);
            for (const auto& property : reader_.properties(classAddress, true, 2048)) {
                LookFieldInfo field;
                if (!fieldOf(property, field)) continue;
                info.fields.push_back(std::move(field));
            }
            byClass.emplace(classAddress, out.size());
            out.push_back(std::move(info));
        };
        // The player's character and its components.
        for (const auto& player : reader_.players(2)) {
            const auto& pawn = player.pawn;
            const std::string pawnClass = classPath(pawn.classAddress, pawn.className);
            add(pawn.classAddress, pawnClass, pawn.address, 30);
            size_t components = 0;
            for (const auto& property : reader_.properties(pawn.classAddress, true, 2048)) {
                if (!property.type.ends_with("ObjectProperty") || property.offset <= 0) continue;
                uintptr_t target = 0;
                auto got = proc_.read(pawn.address + static_cast<uintptr_t>(property.offset), &target, sizeof target);
                if (!got || *got != sizeof target || !target) continue;
                auto object = reader_.object(target);
                if (!object || !object->classAddress) continue;
                add(object->classAddress, classPath(object->classAddress, object->className), target, 20);
                if (++components >= 64) break;
            }
        }
        // Classes named for the look, in one pass over the classes.
        for (const auto& cls : reader_.searchClasses("", 20000)) {
            const std::string name = cls.path.empty() ? cls.name : cls.path;
            if (!lookClassMatch(name)) continue;
            add(cls.address, name, 0, 0);
        }
        return out;
    }

    std::vector<LookObject> objects(const LookClassInfo& cls, size_t limit) override {
        std::vector<LookObject> out;
        for (const auto& object : reader_.instances(cls.id, limit)) out.push_back({object.address, object.name});
        return out;
    }

private:
    std::string classPath(uintptr_t classAddress, const std::string& fallback) const {
        auto object = reader_.object(classAddress);
        if (object && !object->path.empty()) return object->path;
        return fallback;
    }

    static bool fieldOf(const UnrealProperty& property, LookFieldInfo& field) {
        if (property.offset <= 0 || property.bit >= 0) return false;
        field.name = property.name;
        field.typeName = property.displayType();
        field.offset = property.offset;
        field.owner = property.owner;
        const std::string& type = property.type;
        const int size = property.elementSize;
        if (type == "FloatProperty") field.type = ValueType::Float;
        else if (type == "DoubleProperty") field.type = ValueType::Double;
        else if (type == "BoolProperty" || type == "ByteProperty" || type == "Int8Property") field.type = ValueType::Byte;
        else if (type == "Int16Property" || type == "UInt16Property") field.type = ValueType::Int16;
        else if (type == "IntProperty" || type == "UInt32Property") field.type = ValueType::Int32;
        else if (type == "Int64Property" || type == "UInt64Property") field.type = ValueType::Int64;
        else if (type == "EnumProperty") field.type = size == 1 ? ValueType::Byte : size == 2 ? ValueType::Int16 : ValueType::Int32;
        else if (type == "StructProperty") {
            // FColor is four bytes kept as b, g, r, a; FLinearColor four floats.
            const std::string& target = property.target;
            if (target == "Color" || target == "Color32") { field.shape = LookShape::ColorBgra; field.type = ValueType::Byte; }
            else if (target == "LinearColor") { field.shape = LookShape::Color; field.type = ValueType::Float; }
            else if (lookShapeOfType(target) == LookShape::Vector) {
                field.shape = LookShape::Vector;
                field.type = size == 24 ? ValueType::Double : ValueType::Float;
            } else {
                return false;
            }
        } else {
            return false;
        }
        return true;
    }

    ProcessHandle& proc_;
    const UnrealReader& reader_;
};

} // namespace

std::unique_ptr<LookSource> il2cppLookSource(ProcessHandle& proc, const Il2CppBinaryLayout& layout) {
    return std::make_unique<Il2CppLookSource>(proc, layout);
}

std::unique_ptr<LookSource> unrealLookSource(ProcessHandle& proc, const UnrealReader& reader) {
    return std::make_unique<UnrealLookSource>(proc, reader);
}

} // namespace ce
