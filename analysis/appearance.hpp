#pragma once
/// The appearance finder: in a game built on an engine that names its
/// fields (Unity, Unreal, and the others with a reader here), the live
/// objects' fields that hold how a character looks: hair, skin, eyes, face,
/// body shape, outfit and colours, ready to edit.
///
/// It works on names alone, like the player finder (analysis/unity_player):
/// a field named "hairColor", "m_SkinTone", "EyeIndex" or "BodyMorphs", a
/// class named "CharacterAppearance" or "CustomizationData". Classes are
/// ranked by their own name and their fields', the best few are searched for
/// live objects, and their look fields are read now. Fields of a class whose
/// name is about the look count even when their own name says nothing
/// ("HairSettings.index").
///
/// Each engine comes in as a LookSource: the classes with their fields
/// (name, type, offset) and the live objects of one class. The sources here
/// (IL2CPP from the game's files, Unreal through UObject reflection) only
/// read memory; nothing runs in the game. Values are written only when the
/// user edits one (writeLookValue).

#include "core/types.hpp"

#include <cstdint>
#include <expected>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace ce {

class ProcessHandle;
class UnrealReader;
class CoreClrDac;
struct Il2CppBinaryLayout;
struct GodotLayout;
struct GodotObject;
struct PythonRuntime;
struct LuaJitState;
namespace os { class WineMono; }

/// Which part of the look a field is about.
enum class LookPart { Hair, Skin, Eyes, Face, Body, Outfit, Color, Preset };
/// "hair", "skin", "eyes", "face", "body", "outfit", "color", "preset".
const char* lookPartName(LookPart part);
/// The reverse of lookPartName; nothing for another word.
std::optional<LookPart> parseLookPart(std::string_view name);

struct LookMatch {
    LookPart part = LookPart::Color;
    int score = 0;   // above 0; higher is surer
};

/// How strongly a field name ("hairColor", "m_eyeIndex", "bHasBeard")
/// suggests the look, and which part; nothing when it does not. Camera,
/// interface, physics and effect names that merely contain a look word
/// ("LookAtTarget", "BaseEyeHeight", "RigidBody", "healthBarColor") are left out.
std::optional<LookMatch> lookFieldMatch(std::string_view name);

/// The same for a class name ("Game.CharacterAppearance", "FaceGenData",
/// "/Script/Game.BP_HairComponent_C"); the engine's own classes
/// (UnityEngine., System., /Script/Engine...) never match.
std::optional<LookMatch> lookClassMatch(std::string_view fullName);

/// What a field holds: one number, a colour of four floats (r, g, b, a),
/// a colour of four bytes in that order (Unity's Color32) or kept as b, g,
/// r, a (Unreal's FColor; shown and written as r, g, b, a), or a vector of
/// three floats or doubles.
enum class LookShape { Scalar, Color, Color32, ColorBgra, Vector };

/// The shape a value type's name gives ("UnityEngine.Color", "LinearColor",
/// "Color32", "Vector3"), or nothing for another type. "Color" is Unity's
/// float colour; an Unreal source turns Color32 into ColorBgra itself.
std::optional<LookShape> lookShapeOfType(std::string_view typeName);

struct LookFieldInfo {
    std::string name, typeName;
    int32_t offset = 0;              // from the start of an object
    ValueType type = ValueType::Int32;   // a Scalar's type; a shape's element type (Float, Double or Byte)
    LookShape shape = LookShape::Scalar;
    std::string owner;               // the class that declares it, when not the class itself
    uintptr_t address = 0;           // where the value is when it is not inside the object (Godot's Variants)
    /// When 0 or more: the object holds a reference at `offset`, and the value
    /// is at `inner` inside what it refers to (a .NET game's NetInt or
    /// NetColor wrapper around the number).
    int32_t inner = -1;
};

struct LookClassInfo {
    std::string name;                // full name, as the engine writes it
    uintptr_t id = 0;                // the source's own handle (a class address or an index)
    std::vector<LookFieldInfo> fields;   // fields with a plain value only (no references)
    std::vector<uintptr_t> knownObjects; // objects already known (the player's character), searched first
    int bonus = 0;                   // added to the class's rank (the player's own classes)
};

struct LookObject {
    uintptr_t address = 0;
    std::string label;               // the object's own name, when the engine has one
};

/// One engine's view of a game.
class LookSource {
public:
    virtual ~LookSource() = default;
    /// "Unity IL2CPP", "Unreal Engine".
    virtual std::string engine() const = 0;
    /// The classes worth ranking (the source may already leave out the
    /// engine's own), with their plain fields.
    virtual std::vector<LookClassInfo> classes() = 0;
    /// Live objects of the class, at most `limit`, the likeliest first.
    virtual std::vector<LookObject> objects(const LookClassInfo& cls, size_t limit) = 0;
};

/// One field of one live object that holds part of the look.
struct LookField {
    std::string engine, className, objectLabel;
    std::string name, typeName;      // the field's
    uintptr_t object = 0, address = 0;
    int32_t offset = 0;
    ValueType type = ValueType::Int32;
    LookShape shape = LookShape::Scalar;
    LookPart part = LookPart::Color;
    int score = 0;
    std::string value;               // read now: "3", "0.5", "(0.8, 0.2, 0.1, 1)"
    /// Elements in the value: 1, 3 or 4.
    int components() const;
    /// Bytes the value takes.
    size_t size() const;
    /// "Hair: hairColor (CharacterAppearance)", for the address list.
    std::string description() const;
};

/// The classes most likely to hold the look, best first, at most `limit`:
/// the indexes into `classes`. A class needs a look field, or a look name
/// and a plain field.
std::vector<size_t> rankLookClasses(const std::vector<LookClassInfo>& classes, size_t limit = 12);

/// The look fields of one class's fields (with the class's name as context),
/// best first, as {field index, match}.
std::vector<std::pair<size_t, LookMatch>> lookFieldsOf(const LookClassInfo& cls);

/// A field someone already found (a game profile's look): the class's own
/// name and the field's. Such classes are searched first and the field is
/// listed whatever its name says.
struct LookHint {
    std::string className, field;
    LookPart part = LookPart::Preset;
};

struct LookOptions {
    std::vector<LookHint> hints;
    size_t maxClasses = 12;          // classes searched for live objects
    size_t maxObjectsPerClass = 3;
    size_t maxFields = 300;
    std::optional<LookPart> part;    // only this part
    /// Polled between classes; true stops with what was found so far.
    std::function<bool()> cancelled;
    /// "Looking at CharacterAppearance (3 of 12)".
    std::function<void(const std::string&)> progress;
};

/// The look fields of the live objects of the best classes, best first,
/// with their values read now. One address appears once.
std::vector<LookField> findLooks(ProcessHandle& proc, LookSource& source, const LookOptions& options = {});

/// `bytes` (the field's size() of them) as LookField::value shows a value.
std::expected<std::string, std::string> formatLookBytes(const LookField& field, const uint8_t* bytes, size_t size);
/// The value at the field's address, as LookField::value shows it.
std::expected<std::string, std::string> readLookValue(ProcessHandle& proc, const LookField& field);
/// Writes `text` to the field: a number, or for a colour or vector its
/// components ("0.8, 0.2, 0.1, 1"; brackets optional; a colour may also be
/// #RRGGBB or #RRGGBBAA). Every component must parse before anything is written.
std::expected<void, std::string> writeLookValue(ProcessHandle& proc, const LookField& field, std::string_view text);

/// The address list records for a field: one for a number, one per
/// component for a colour or vector ("hairColor.r"), as {address, type, description}.
struct LookRecord { uintptr_t address = 0; ValueType type = ValueType::Int32; std::string description; };
std::vector<LookRecord> lookRecords(const LookField& field);

/// Unity IL2CPP, from the game's files: every class with an object and
/// its own instance fields (enums with their underlying width, Color,
/// Color32 and Vector3 included), objects found in memory by their class
/// pointer. `layout` must outlive the source.
std::unique_ptr<LookSource> il2cppLookSource(ProcessHandle& proc, const Il2CppBinaryLayout& layout);

/// Unreal Engine 4 and 5: the player's character (and the classes of its
/// object properties, its components), then the classes whose name has a
/// look word, with their properties (inherited too); objects through
/// GObjects. `reader` must outlive the source.
std::unique_ptr<LookSource> unrealLookSource(ProcessHandle& proc, const UnrealReader& reader);

/// Unity Mono (native or under Proton), or an IL2CPP game read through its
/// runtime: through the helper in the game (os::WineMono), which the caller
/// starts after asking the user. The classes whose name is about the look
/// or the player (at most 60) have their fields asked for.
std::unique_ptr<LookSource> monoLookSource(ProcessHandle& proc, std::shared_ptr<os::WineMono> mono);

/// A .NET (CoreCLR) game through wolfce-dotnet-helper: the same classes,
/// fields from the runtime, objects by their MethodTable. `dac` must
/// outlive the source.
std::unique_ptr<LookSource> dotNetLookSource(ProcessHandle& proc, CoreClrDac& dac);

/// Godot 3 and 4: every node's GDScript variables (bool, int, float, Color,
/// Vector3), each node its own "class" named by the node ("Player",
/// "HairSprite"). `objects` from godotObjects, `layout` from learnGodotLayout.
std::unique_ptr<LookSource> godotLookSource(ProcessHandle& proc, const GodotLayout& layout, std::vector<GodotObject> objects);

/// Ren'Py and other Python 3 games: each module whose name starts with
/// "store" (Ren'Py's stores) and the game's own script (__main__, as a
/// Pygame game runs) is a class, its float variables the fields (a
/// float's double can be written in place; Python's ints and strings are
/// shared and immutable, so they are not offered).
std::unique_ptr<LookSource> pythonLookSource(ProcessHandle& proc, const PythonRuntime& runtime);

/// LuaJIT games (LÖVE, Defold): the globals and the tables under them (two
/// levels deep, Lua's and the engine's libraries left out) are the classes,
/// each named by its path ("player"), their numbers the fields (written in
/// the table's own slot).
std::unique_ptr<LookSource> luajitLookSource(ProcessHandle& proc, const LuaJitState& state);

/// Plain value fields of a managed runtime's field type code (Mono's
/// MonoTypeEnum, CoreCLR's CorElementType: 0x02 bool to 0x0d double), and
/// a value type named like a colour as four floats (Unity's Color) or, with
/// `byteColors`, four bytes (XNA and MonoGame's Color). False for the rest.
bool managedLookField(uint32_t typeCode, const std::string& name, int32_t offset, LookFieldInfo& field, bool byteColors = false);

} // namespace ce
