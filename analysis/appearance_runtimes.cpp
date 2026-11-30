// Appearance finder sources over the runtimes that need a helper or a
// learned layout: Mono (and IL2CPP through its runtime), .NET (CoreCLR) and
// Godot. See analysis/appearance.hpp.
#include "analysis/appearance.hpp"

#include "analysis/coreclr_dac.hpp"
#include "analysis/godot_reader.hpp"
#include "analysis/il2cpp_binary.hpp"
#include "analysis/il2cpp_instances.hpp"
#include "analysis/mono_dissector.hpp"
#include "analysis/luajit_reader.hpp"
#include "analysis/python_reader.hpp"
#include "analysis/unity_player.hpp"
#include "platform/linux/wine_mono.hpp"
#include "platform/process_api.hpp"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <map>
#include <optional>
#include <set>

namespace ce {

namespace {

// Classes worth asking a runtime for their fields: about the look, or the player.
bool worthAsking(const std::string& fullName) {
    return lookClassMatch(fullName).has_value() || playerClassScore(fullName) > 0;
}

constexpr size_t kMaxAskedClasses = 60;

// The runtime's and the engine's own assemblies: their classes are not a
// game's, and asking them first would use up kMaxAskedClasses (GodotSharp
// alone has hundreds of classes named like Color or Player*).
bool runtimeImage(const std::string& name) {
    for (const char* prefix : {"mscorlib", "System", "Mono.", "netstandard", "Microsoft.", "UnityEngine", "Unity.", "nunit",
                               "WindowsBase", "MonoGame", "FNA", "GodotSharp", "GodotPlugins", "Godot."})
        if (name.rfind(prefix, 0) == 0) return true;
    return false;
}

class MonoLookSource final : public LookSource {
public:
    MonoLookSource(ProcessHandle& proc, std::shared_ptr<os::WineMono> mono) : proc_(proc), mono_(std::move(mono)) {}
    std::string engine() const override { return mono_->isIl2Cpp() ? "Unity IL2CPP (runtime)" : "Unity Mono"; }

    std::vector<LookClassInfo> classes() override {
        std::vector<LookClassInfo> out;
        auto images = mono_->enumImages();
        if (!images) return out;
        size_t asked = 0;
        for (const auto& image : *images) {
            if (runtimeImage(image.name)) continue;
            auto table = mono_->typeDefTable(image.handle);
            if (!table) continue;
            for (const auto& entry : *table) {
                if (asked >= kMaxAskedClasses) return out;
                if (entry.name.empty() || entry.name.front() == '<') continue;
                const std::string full = entry.ns.empty() ? entry.name : entry.ns + "." + entry.name;
                if (!worthAsking(full)) continue;
                ++asked;
                auto klass = mono_->classOfRow(image.handle, entry.row);
                if (!klass || !*klass) continue;
                auto fields = mono_->enumFields(*klass, true);
                if (!fields) continue;
                LookClassInfo info;
                info.name = full;
                info.id = *klass;
                for (const auto& f : *fields) {
                    if (f.isStatic || f.isConst) continue;
                    LookFieldInfo field;
                    if (managedLookField(f.monotype, f.name, static_cast<int32_t>(f.offset), field)) info.fields.push_back(field);
                }
                if (info.fields.empty()) continue;
                if (playerClassScore(full) > 0) info.bonus = 10;
                out.push_back(std::move(info));
            }
        }
        return out;
    }

    std::vector<LookObject> objects(const LookClassInfo& cls, size_t limit) override {
        std::vector<uintptr_t> live;
        if (mono_->isIl2Cpp()) live = findIl2CppInstances(proc_, cls.id, limit);
        else if (auto vtable = mono_->classVTable(cls.id); vtable && *vtable) live = findMonoInstances(proc_, *vtable, cls.id, limit);
        std::vector<LookObject> out;
        for (uintptr_t address : live) out.push_back({address, {}});
        return out;
    }

private:
    ProcessHandle& proc_;
    std::shared_ptr<os::WineMono> mono_;
};

uint64_t jsonNumber(const json::Value* v) { return v ? std::strtoull(v->stringValue.c_str(), nullptr, 10) : 0; }

class DotNetLookSource final : public LookSource {
public:
    DotNetLookSource(ProcessHandle& proc, CoreClrDac& dac) : proc_(proc), dac_(dac) {}
    std::string engine() const override { return ".NET"; }

    std::vector<LookClassInfo> classes() override {
        std::vector<LookClassInfo> out;
        auto modules = dac_.command("modules");
        if (!modules || !modules->isArray()) return out;
        size_t asked = 0;
        // XNA, FNA and MonoGame keep a Color as four bytes, Godot's C# as four floats.
        bool godot = false;
        for (const auto& module : modules->arrayValue) godot = godot || module.getString("name").value_or("") == "GodotSharp";
        for (const auto& module : modules->arrayValue) {
            const std::string name = module.getString("name").value_or("");
            const uint64_t handle = jsonNumber(module.get("handle"));
            if (!handle || runtimeImage(name)) continue;
            char command[64];
            std::snprintf(command, sizeof command, "types %llx", static_cast<unsigned long long>(handle));
            auto types = dac_.command(command);
            if (!types || !types->isArray()) continue;
            for (const auto& type : types->arrayValue) {
                // The runtime library answers in well under a millisecond, so
                // every class of the game is asked: the class that holds the
                // look is often not named after it (Stardew Valley's Farmer).
                if (asked >= kMaxAskedDotNetClasses) return out;
                const std::string full = type.getString("name").value_or("");
                if (full.empty() || full.find('<') != std::string::npos) continue;
                const bool named = worthAsking(full);
                ++asked;
                std::snprintf(command, sizeof command, "fields %llx %x", static_cast<unsigned long long>(handle),
                              static_cast<unsigned>(jsonNumber(type.get("token"))));
                auto described = dac_.command(command);
                if (!described || !described->isObject()) continue;
                LookClassInfo info;
                info.name = full;
                info.id = static_cast<uintptr_t>(jsonNumber(described->get("mt")));
                if (!info.id) continue;
                Shape shape;
                bool lookNamed = false;
                if (const auto* list = described->get("fields"); list && list->isArray())
                    for (const auto& f : list->arrayValue) {
                        if (f.getBool("static").value_or(false) || f.getBool("threadStatic").value_or(false)) continue;
                        const uint64_t offset = jsonNumber(f.get("offset"));
                        if (offset == 0 || offset > (1u << 20)) continue;   // the helper is untrusted
                        const uint32_t code = static_cast<uint32_t>(jsonNumber(f.get("type")));
                        const std::string fieldName = f.getString("name").value_or("");
                        if (code == 0x02) shape.bools.push_back(static_cast<uint32_t>(offset));
                        if (isReference(code)) shape.references.push_back(static_cast<uint32_t>(offset));
                        LookFieldInfo field;
                        if (managedLookField(code, fieldName, static_cast<int32_t>(offset), field, !godot)) {
                            lookNamed = lookNamed || lookFieldMatch(fieldName).has_value();
                            info.fields.push_back(field);
                        } else if (isReference(code) && lookFieldMatch(fieldName)) {
                            // A wrapper object around the value (Netcode's NetInt, NetColor): its "value".
                            if (auto wrapped = wrappedValue(jsonNumber(f.get("typeMT")), fieldName, static_cast<int32_t>(offset), !godot)) {
                                lookNamed = true;
                                info.fields.push_back(*wrapped);
                            }
                        }
                    }
                if (info.fields.empty() || !(named || lookNamed)) continue;
                if (playerClassScore(full) > 0) info.bonus = 10;
                shapes_[info.id] = std::move(shape);
                out.push_back(std::move(info));
            }
        }
        return out;
    }

    std::vector<LookObject> objects(const LookClassInfo& cls, size_t limit) override {
        using HeaderSearch = std::vector<uintptr_t> (*)(ProcessHandle&, uintptr_t, size_t);
        std::vector<LookObject> out;
        // The search finds every place that holds the class's MethodTable
        // address, and the runtime keeps such addresses outside objects too.
        // Those are told apart by what follows: a real object's booleans are
        // 0 or 1 and its references are null or point at another object.
        const auto shape = shapes_.find(cls.id);
        for (uintptr_t address : static_cast<HeaderSearch>(&findMonoInstances)(proc_, cls.id, limit * 8)) {
            if (shape != shapes_.end() && !looksLikeObject(address, shape->second)) continue;
            out.push_back({address, {}});
            if (out.size() >= limit) break;
        }
        return out;
    }

private:
    struct Shape { std::vector<uint32_t> bools, references; };
    static constexpr size_t kMaxAskedDotNetClasses = 20000;

    // ELEMENT_TYPE_STRING, CLASS, ARRAY, GENERICINST, OBJECT, SZARRAY.
    static bool isReference(uint32_t code) {
        return code == 0x0e || code == 0x12 || code == 0x14 || code == 0x15 || code == 0x1c || code == 0x1d;
    }

    bool readPointer(uintptr_t address, uint64_t& value) {
        value = 0;
        const size_t width = proc_.is64bit() ? 8 : 4;
        auto got = proc_.read(address, &value, width);
        return got && *got == width;
    }

    bool looksLikeObject(uintptr_t address, const Shape& shape) {
        size_t checked = 0;
        for (uint32_t offset : shape.bools) {
            uint8_t value = 0;
            auto got = proc_.read(address + offset, &value, 1);
            if (!got || *got != 1 || value > 1) return false;
            if (++checked >= 16) break;
        }
        checked = 0;
        for (uint32_t offset : shape.references) {
            uint64_t target = 0, type = 0, probe = 0;
            if (!readPointer(address + offset, target)) return false;
            if (target == 0) continue;
            // What a reference points at starts with its own MethodTable address.
            if (target < 0x10000 || !readPointer(static_cast<uintptr_t>(target), type) || type < 0x10000 ||
                !readPointer(static_cast<uintptr_t>(type), probe))
                return false;
            if (++checked >= 16) break;
        }
        return true;
    }

    // The field of `outerName` holds a reference to a wrapper whose type is
    // `typeMT`; the wrapper's own field "value" (or "_value") is the number.
    std::optional<LookFieldInfo> wrappedValue(uint64_t typeMT, const std::string& outerName, int32_t outerOffset, bool byteColors) {
        if (!typeMT) return std::nullopt;
        auto cached = wrappers_.find(typeMT);
        if (cached == wrappers_.end()) {
            Wrapper wrapper;
            char command[64];
            std::snprintf(command, sizeof command, "mtinfo %llx", static_cast<unsigned long long>(typeMT));
            if (auto described = dac_.command(command); described && described->isObject()) {
                wrapper.typeName = described->getString("name").value_or("");
                if (const auto* list = described->get("fields"); list && list->isArray())
                    for (const auto& f : list->arrayValue) {
                        if (f.getBool("static").value_or(false) || f.getBool("threadStatic").value_or(false)) continue;
                        const std::string name = f.getString("name").value_or("");
                        if (name != "value" && name != "_value") continue;
                        const uint64_t offset = jsonNumber(f.get("offset"));
                        if (offset == 0 || offset > (1u << 20)) continue;
                        wrapper.offset = static_cast<int32_t>(offset);
                        wrapper.code = static_cast<uint32_t>(jsonNumber(f.get("type")));
                        break;
                    }
            }
            cached = wrappers_.emplace(typeMT, std::move(wrapper)).first;
        }
        const Wrapper& wrapper = cached->second;
        if (wrapper.offset <= 0) return std::nullopt;
        LookFieldInfo field;
        if (!managedLookField(wrapper.code, outerName, wrapper.offset, field, byteColors)) return std::nullopt;
        field.inner = wrapper.offset;
        field.offset = outerOffset;
        const std::string own = wrapper.typeName.substr(wrapper.typeName.find_last_of('.') + 1);
        field.typeName = field.typeName.empty() ? own + ".value" : field.typeName + " in " + own;
        return field;
    }

    struct Wrapper { std::string typeName; int32_t offset = 0; uint32_t code = 0; };
    ProcessHandle& proc_;
    CoreClrDac& dac_;
    std::map<uintptr_t, Shape> shapes_;
    std::map<uint64_t, Wrapper> wrappers_;
};

class GodotLookSource final : public LookSource {
public:
    GodotLookSource(ProcessHandle& proc, const GodotLayout& layout, std::vector<GodotObject> objects)
        : proc_(proc), layout_(layout), objects_(std::move(objects)) {}
    std::string engine() const override { return "Godot"; }

    std::vector<LookClassInfo> classes() override {
        std::vector<LookClassInfo> out;
        size_t scanned = 0;
        for (const auto& object : objects_) {
            if (!object.isNode) continue;
            if (++scanned > 20000) break;
            auto members = godotScriptMembers(proc_, layout_, object.address);
            if (members.empty()) continue;
            LookClassInfo info;
            const auto node = godotNodeName(proc_, layout_, object.address);
            info.name = node && !node->empty() ? *node : object.className;
            info.id = object.address;
            info.knownObjects = {object.address};
            for (const auto& member : members) {
                if (!member.address) continue;
                const std::string type = godotVariantTypeName(member.type, layout_.major);
                LookFieldInfo field;
                field.name = member.name;
                field.typeName = type;
                field.address = member.address;
                if (type == "bool") field.type = ValueType::Byte;
                else if (type == "int") field.type = ValueType::Int64;
                else if (type == "float") field.type = ValueType::Double;
                else if (type == "Color") { field.shape = LookShape::Color; field.type = ValueType::Float; }
                else if (type == "Vector3") { field.shape = LookShape::Vector; field.type = ValueType::Float; }
                else continue;
                info.fields.push_back(std::move(field));
            }
            if (!info.fields.empty()) out.push_back(std::move(info));
        }
        return out;
    }

    std::vector<LookObject> objects(const LookClassInfo&, size_t) override { return {}; }   // each node is its own

private:
    ProcessHandle& proc_;
    GodotLayout layout_;
    std::vector<GodotObject> objects_;
};

class PythonLookSource final : public LookSource {
public:
    PythonLookSource(ProcessHandle& proc, const PythonRuntime& runtime) : proc_(proc), runtime_(runtime) {}
    std::string engine() const override { return "Python (Ren'Py)"; }

    std::vector<LookClassInfo> classes() override {
        std::vector<LookClassInfo> out;
        for (const auto& module : pythonModules(proc_, runtime_)) {
            // Ren'Py's stores, and a Python game's own script (Pygame: __main__).
            if (module.name.rfind("store", 0) != 0 && module.name != "__main__") continue;
            LookClassInfo info;
            info.name = module.name;
            info.id = module.dict;
            info.knownObjects = {module.dict};
            info.bonus = module.name == "store" ? 10 : 0;
            for (const auto& variable : pythonDictVariables(proc_, runtime_, module.dict)) {
                if (!variable.valueAddress || variable.type != "float") continue;
                LookFieldInfo field;
                field.name = variable.name;
                field.typeName = "float";
                field.type = ValueType::Double;
                field.address = variable.valueAddress;
                info.fields.push_back(std::move(field));
            }
            if (!info.fields.empty()) out.push_back(std::move(info));
        }
        return out;
    }

    std::vector<LookObject> objects(const LookClassInfo&, size_t) override { return {}; }   // the store itself

private:
    ProcessHandle& proc_;
    PythonRuntime runtime_;
};

class LuaJitLookSource final : public LookSource {
public:
    LuaJitLookSource(ProcessHandle& proc, const LuaJitState& state) : proc_(proc), state_(state) {}
    std::string engine() const override { return "LuaJIT (LÖVE, Defold)"; }

    std::vector<LookClassInfo> classes() override {
        // The globals and the game's tables under them (two levels), without
        // Lua's and the engine's own libraries.
        static const std::set<std::string> skip = {"_G", "arg", "bit", "coroutine", "debug", "io", "jit", "love", "math",
                                                   "os", "package", "string", "table", "utf8", "ffi", "buffer"};
        std::vector<LookClassInfo> out;
        std::set<uintptr_t> seen;
        size_t visited = 0;
        auto visit = [&](auto&& self, uintptr_t table, const std::string& path, int depth) -> void {
            if (!seen.insert(table).second || ++visited > 2000) return;
            LookClassInfo info;
            info.name = path.empty() ? "_G" : path;
            info.id = table;
            info.knownObjects = {table};
            if (playerClassScore(info.name) > 0) info.bonus = 10;
            std::vector<std::pair<uintptr_t, std::string>> children;
            for (const auto& v : luaTableVariables(proc_, state_, table, 4096)) {
                if (v.type == "number" && v.valueAddress) {
                    LookFieldInfo field;
                    field.name = v.name;
                    field.typeName = "number";
                    field.type = ValueType::Double;
                    field.address = v.valueAddress;
                    info.fields.push_back(std::move(field));
                } else if (v.table && depth < 2 && !(depth == 0 && skip.count(v.name)) && v.name.find('[') != 0) {
                    children.emplace_back(v.table, path.empty() ? v.name : path + "." + v.name);
                }
            }
            if (!info.fields.empty()) out.push_back(std::move(info));
            for (const auto& [child, name] : children) self(self, child, name, depth + 1);
        };
        visit(visit, state_.globals, "", 0);
        return out;
    }

    std::vector<LookObject> objects(const LookClassInfo&, size_t) override { return {}; }   // the table itself

private:
    ProcessHandle& proc_;
    LuaJitState state_;
};

} // namespace

std::unique_ptr<LookSource> luajitLookSource(ProcessHandle& proc, const LuaJitState& state) {
    return std::make_unique<LuaJitLookSource>(proc, state);
}

std::unique_ptr<LookSource> pythonLookSource(ProcessHandle& proc, const PythonRuntime& runtime) {
    return std::make_unique<PythonLookSource>(proc, runtime);
}

bool managedLookField(uint32_t typeCode, const std::string& name, int32_t offset, LookFieldInfo& field, bool byteColors) {
    if (offset <= 0 || name.empty()) return false;
    field.name = name;
    field.offset = offset;
    if (typeCode >= 0x02 && typeCode <= 0x0d) {
        field.type = il2cppTypeEnumToValueType(static_cast<uint8_t>(typeCode));
        return true;
    }
    if (typeCode == 0x11) {
        // A value type: its type is not named here, so only a colour by name.
        const auto match = lookFieldMatch(name);
        std::string lower;
        for (char c : name) lower += static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        if (match && (lower.find("color") != std::string::npos || lower.find("colour") != std::string::npos ||
                      lower.find("tint") != std::string::npos)) {
            field.shape = byteColors ? LookShape::Color32 : LookShape::Color;
            field.type = byteColors ? ValueType::Byte : ValueType::Float;
            field.typeName = "Color (by its name)";
            return true;
        }
    }
    return false;
}

std::unique_ptr<LookSource> monoLookSource(ProcessHandle& proc, std::shared_ptr<os::WineMono> mono) {
    return std::make_unique<MonoLookSource>(proc, std::move(mono));
}

std::unique_ptr<LookSource> dotNetLookSource(ProcessHandle& proc, CoreClrDac& dac) {
    return std::make_unique<DotNetLookSource>(proc, dac);
}

std::unique_ptr<LookSource> godotLookSource(ProcessHandle& proc, const GodotLayout& layout, std::vector<GodotObject> objects) {
    return std::make_unique<GodotLookSource>(proc, layout, std::move(objects));
}

} // namespace ce
