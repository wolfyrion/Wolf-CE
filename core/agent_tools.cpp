#include "platform/linux/console_ram_finder.hpp"
#include "core/console_ram.hpp"
#include "core/console_cheats.hpp"
#include "core/agent_tools.hpp"
#include "analysis/re_engine.hpp"
#include "analysis/red4_types.hpp"
#include "analysis/redscripts.hpp"
#include "analysis/decima_types.hpp"
#include "analysis/idtech_types.hpp"
#include "analysis/rtti.hpp"
#include "analysis/unity_player.hpp"
#include "core/value_finder.hpp"

#include "analysis/appearance.hpp"
#include "analysis/look_changes.hpp"
#include "core/game_profile.hpp"
#include "core/rpgmaker_save.hpp"
#include "core/bethesda_plugin.hpp"
#include "core/modding_guide.hpp"
#include "analysis/il2cpp_bridge.hpp"
#include "analysis/coreclr_dac.hpp"
#include "platform/linux/wine_mono.hpp"
#include "analysis/il2cpp_object.hpp"
#include "analysis/unreal_finder.hpp"
#include "analysis/godot_reader.hpp"
#include "analysis/luajit_reader.hpp"
#include "analysis/python_reader.hpp"
#include "analysis/mono_dissector.hpp"
#include "platform/linux/jvm_attach.hpp"
#include "core/gamemaker_values.hpp"
#include "core/v8_values.hpp"
#include "analysis/unreal_reader.hpp"
#include "core/game_build.hpp"
#include "core/table_repair.hpp"
#include "core/trainer_export.hpp"
#include "core/trainer_pack.hpp"
#include "core/script_safety.hpp"
#include "core/table_catalog.hpp"
#include "core/wce_file.hpp"
#include "arch/disassembler.hpp"
#include "arch/target_arch.hpp"
#include "core/autoasm.hpp"
#include "core/injection_gen.hpp"
#include "debug/code_finder.hpp"
#include "debug/instruction_access.hpp"
#include "platform/linux/ptrace_wrapper.hpp"
#include "core/ct_file.hpp"
#include "core/expression.hpp"
#include "core/target_capabilities.hpp"
#include "core/target_profile.hpp"
#include "core/target_machine.hpp"
#include "core/types.hpp"
#include "core/value_io.hpp"
#include "core/value_transform.hpp"
#include "platform/linux/linux_process.hpp"
#include "scanner/memory_scanner.hpp"
#include "scanner/pointer_scanner.hpp"
#include "scanner/pointer_repair.hpp"
#include "symbols/elf_symbols.hpp"

#include <charconv>
#include <limits>
#include <algorithm>
#include <iterator>
#include <functional>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <atomic>
#include <cctype>
#include <condition_variable>
#include <csignal>
#include <filesystem>
#include <fstream>
#include <map>
#include <mutex>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>

namespace ce {

namespace {

using json::Value;

constexpr size_t kMaxCandidates = 50;
constexpr size_t kMaxInstructions = 40;
constexpr size_t kMaxReadBytes = 256;
constexpr size_t kMaxScriptBytes = 64 * 1024;
constexpr int kMaxWatchSeconds = 30;
constexpr size_t kMaxPaths = 20;
constexpr size_t kMaxStructureBytes = 512;

std::string hex(uint64_t v) {
    char buffer[24];
    std::snprintf(buffer, sizeof buffer, "0x%llx", static_cast<unsigned long long>(v));
    return buffer;
}

AgentToolResult fail(const std::string& message) {
    return {true, Value::object().set("error", Value::string(message))};
}

AgentToolResult ok(Value content) { return {false, std::move(content)}; }

// Schema helpers.
Value prop(const char* type, const char* description) {
    return Value::object().set("type", Value::string(type)).set("description", Value::string(description));
}
Value enumProp(const std::vector<const char*>& values, const char* description) {
    Value list = Value::array();
    for (const char* v : values) list.push(Value::string(v));
    return Value::object().set("type", Value::string("string")).set("enum", list)
                          .set("description", Value::string(description));
}
Value schema(std::vector<std::pair<const char*, Value>> properties, const std::vector<const char*>& required) {
    Value props = Value::object();
    for (auto& [name, p] : properties) props.set(name, std::move(p));
    Value req = Value::array();
    for (const char* r : required) req.push(Value::string(r));
    return Value::object().set("type", Value::string("object")).set("properties", props)
                          .set("required", req).set("additionalProperties", Value::boolean(false));
}

const std::vector<const char*> kTypes = {"byte", "i16", "i32", "i64", "float", "double", "string", "aob"};

// The kTypes word of a value type (add_record and read take it back).
const char* typeKeyword(ValueType type) {
    switch (type) {
        case ValueType::Byte: return "byte";
        case ValueType::Int16: return "i16";
        case ValueType::Int64: return "i64";
        case ValueType::Float: return "float";
        case ValueType::Double: return "double";
        case ValueType::String: return "string";
        case ValueType::ByteArray: return "aob";
        default: return "i32";
    }
}

std::optional<ScanCompare> parseCompare(const std::string& s) {
    if (s == "exact") return ScanCompare::Exact;
    if (s == "greater") return ScanCompare::Greater;
    if (s == "less") return ScanCompare::Less;
    if (s == "between") return ScanCompare::Between;
    if (s == "unknown") return ScanCompare::Unknown;
    if (s == "changed") return ScanCompare::Changed;
    if (s == "unchanged") return ScanCompare::Unchanged;
    if (s == "increased") return ScanCompare::Increased;
    if (s == "decreased") return ScanCompare::Decreased;
    if (s == "same_as_first") return ScanCompare::SameAsFirst;
    if (s == "increased_by") return ScanCompare::IncreasedBy;
    if (s == "decreased_by") return ScanCompare::DecreasedBy;
    return std::nullopt;
}

bool comparisonTakesValue(ScanCompare c) {
    return c == ScanCompare::Exact || c == ScanCompare::Greater || c == ScanCompare::Less || c == ScanCompare::Between ||
           c == ScanCompare::IncreasedBy || c == ScanCompare::DecreasedBy;
}

// Comparisons that only make sense against an earlier scan.
bool comparisonNeedsPrevious(ScanCompare c) {
    return c != ScanCompare::Exact && c != ScanCompare::Greater && c != ScanCompare::Less &&
           c != ScanCompare::Between && c != ScanCompare::Unknown;
}

// A field's likely type, from its bytes, for compare_structures.
// pointerWidth is the game's (4 for 32-bit code), so a 4-byte pointer does
// not swallow the field after it.
// `width` target bytes as an unsigned number, in the target's byte order.
static uint64_t loadTarget(const uint8_t* bytes, size_t width, bool bigEndian) {
    uint64_t value = 0;
    for (size_t i = 0; i < width; ++i)
        value |= uint64_t(bytes[bigEndian ? width - 1 - i : i]) << (8 * i);
    return value;
}

std::string guessFieldType(const uint8_t* bytes, size_t available, bool pointerAligned, ProcessHandle& process,
                           size_t pointerWidth, bool bigEndian) {
    if (pointerAligned && available >= pointerWidth) {
        const uint64_t q = loadTarget(bytes, pointerWidth == 4 ? 4 : 8, bigEndian);
        if (q >= 0x10000 && q < 0x800000000000ull)
            if (auto region = process.queryRegion(static_cast<uintptr_t>(q)); region && q >= region->base && q < region->base + region->size)
                return "pointer";
    }
    size_t printable = 0;
    while (printable < 4 && printable < available && std::isprint(bytes[printable])) ++printable;
    if (printable >= 2 && (printable == 4 || (printable < available && bytes[printable] == 0))) return "string";
    // Small integers are tiny denormals as floats; real floats have an exponent.
    const auto u = static_cast<uint32_t>(loadTarget(bytes, 4, bigEndian));
    float f;
    std::memcpy(&f, &u, 4);
    if (u != 0 && std::isfinite(f) && std::fabs(f) >= 0.001f && std::fabs(f) < 1e9f) return "float";
    return "i32";
}

std::string formatField(const std::string& type, const uint8_t* bytes, size_t available, size_t pointerWidth,
                        bool bigEndian) {
    char text[64];
    if (type == "pointer") {
        const uint64_t q = loadTarget(bytes, pointerWidth == 4 ? 4 : 8, bigEndian);
        std::snprintf(text, sizeof text, "0x%llx", static_cast<unsigned long long>(q));
    } else if (type == "string") {
        std::string out;
        for (size_t i = 0; i < 4 && i < available && bytes[i]; ++i)
            out += std::isprint(bytes[i]) ? static_cast<char>(bytes[i]) : '.';
        return out;
    } else if (type == "float") {
        const auto u = static_cast<uint32_t>(loadTarget(bytes, 4, bigEndian));
        float f;
        std::memcpy(&f, &u, 4);
        std::snprintf(text, sizeof text, "%g", static_cast<double>(f));
    } else {
        const auto v = static_cast<int32_t>(static_cast<uint32_t>(loadTarget(bytes, 4, bigEndian)));
        std::snprintf(text, sizeof text, "%d", v);
    }
    return text;
}

// Fill the search value(s) of a scan, mirroring the CLI's parsing.
std::optional<std::string> setScanValue(ScanConfig& config, const std::string& value, const std::string& value2) {
    const ValueType t = config.valueType;
    if (t == ValueType::Float || t == ValueType::Double) {
        if (!config.parseFloatingValues(value, value2)) return "value is not a number";
    } else if (t == ValueType::String) {
        if (value.empty()) return "value must not be empty";
        config.stringValue = value;
    } else if (t == ValueType::ByteArray) {
        if (!config.parseAOB(value)) return "value must be bytes like \"48 8B ?? 05\"";
    } else {
        bool valid = false;
        config.intValue = parseIntegerScalar(value, false, valid);
        if (!valid) return "value is not an integer";
        if (!value2.empty()) {
            config.intValue2 = parseIntegerScalar(value2, false, valid);
            if (!valid) return "value2 is not an integer";
        }
    }
    if (config.compareType == ScanCompare::Between && value2.empty()) return "a between scan needs value2";
    return std::nullopt;
}

size_t alignmentFor(ValueType t) {
    switch (t) {
        case ValueType::Byte: case ValueType::String: case ValueType::ByteArray: return 1;
        case ValueType::Int16: return 2;
        default: return 4;
    }
}

uint64_t residentBytes(pid_t pid) {
    std::ifstream f("/proc/" + std::to_string(pid) + "/statm");
    unsigned long size = 0, resident = 0;
    if (f >> size >> resident) return static_cast<uint64_t>(resident) * static_cast<uint64_t>(sysconf(_SC_PAGESIZE));
    return 0;
}

std::string argString(const Value& args, const char* key) {
    if (auto s = args.getString(key)) return *s;
    if (const Value* v = args.get(key); v && v->isNumber()) return v->stringValue;   // numbers given as JSON numbers
    return {};
}

// An address: text for the expression parser, which reads bare digits as hex,
// so a JSON number (decimal) is turned into 0x form first.
std::string addressText(const Value& value) {
    if (value.isString()) return value.stringValue;
    if (value.isNumber()) {
        uint64_t number = 0;
        const auto& digits = value.stringValue;
        const auto [end, error] = std::from_chars(digits.data(), digits.data() + digits.size(), number);
        if (error == std::errc() && end == digits.data() + digits.size()) {
            char text[24];
            std::snprintf(text, sizeof text, "0x%llx", static_cast<unsigned long long>(number));
            return text;
        }
    }
    return {};
}


// Runs an Auto Assembler script against the real process without changing it:
// reads come from the game, while writes and allocations land in a private
// overlay. A dry run assembles every instruction, resolves symbols and checks
// assert() against the live code, which the structural check() cannot do.
class DryRunProcess : public ProcessHandle {
public:
    explicit DryRunProcess(ProcessHandle& inner) : inner_(inner), regions_(inner.queryRegions()) {}

    pid_t pid() const override { return inner_.pid(); }
    bool is64bit() const override { return inner_.is64bit(); }
    bool runs32BitCode() override { return inner_.runs32BitCode(); }
    TargetDescription targetDescription() override { return inner_.targetDescription(); }
    TargetMachine machineAt(uintptr_t address) override { return inner_.machineAt(address); }
    std::vector<MemoryRegion> queryRegions() override { return inner_.queryRegions(); }
    std::optional<MemoryRegion> queryRegion(uintptr_t address) override {
        for (const auto& [base, bytes] : allocations_)
            if (address >= base && address < base + bytes.size())
                return MemoryRegion{base, bytes.size(), MemProt::All, MemType::Private, MemState::Committed, ""};
        return inner_.queryRegion(address);
    }
    std::vector<ModuleInfo> modules() override { return inner_.modules(); }
    std::vector<ThreadInfo> threads() override { return inner_.threads(); }

    Result<size_t> read(uintptr_t address, void* buffer, size_t size) override {
        auto* out = static_cast<uint8_t*>(buffer);
        if (auto* block = allocationAt(address, size)) {
            std::memcpy(out, block->second.data() + (address - block->first), size);
            return size;
        }
        auto got = inner_.read(address, buffer, size);
        if (!got) return got;
        for (const auto& [at, bytes] : writes_)   // show the script its own earlier writes
            for (size_t i = 0; i < bytes.size(); ++i)
                if (at + i >= address && at + i < address + *got) out[at + i - address] = bytes[i];
        return got;
    }
    Result<size_t> write(uintptr_t address, const void* buffer, size_t size) override {
        const auto* in = static_cast<const uint8_t*>(buffer);
        if (auto* block = allocationAt(address, size)) {
            std::memcpy(block->second.data() + (address - block->first), in, size);
            return size;
        }
        writes_.push_back({address, std::vector<uint8_t>(in, in + size)});
        return size;
    }
    Result<size_t> writeCode(uintptr_t address, const void* buffer, size_t size) override { return write(address, buffer, size); }
    Result<uintptr_t> allocate(size_t size, MemProt, uintptr_t preferredBase) override {
        // A free spot near the preferred address, so rel32 jumps encode as they will for real.
        const uintptr_t step = 0x10000;
        uintptr_t candidate = (preferredBase ? preferredBase : 0x10000000) & ~(step - 1);
        const size_t rounded = (size + step - 1) & ~(step - 1);
        // Nearest first, above and below: a game whose heap fills the 2 GiB
        // above its code (NieR:Automata under Proton) has its free space below.
        for (uintptr_t distance = 0; distance < UINT64_C(0x7fff0000); distance += step) {
            for (int side = 0; side < (distance ? 2 : 1); ++side) {
                if (side && candidate < distance + step) continue;
                if (!side && candidate > UINTPTR_MAX - distance - rounded) continue;
                const uintptr_t at = side ? candidate - distance : candidate + distance;
                if (isFree(at, rounded)) {
                    allocations_.push_back({at, std::vector<uint8_t>(rounded, 0)});
                    return at;
                }
            }
        }
        return std::unexpected(std::make_error_code(std::errc::not_enough_memory));
    }
    Result<void> free(uintptr_t, size_t) override { return {}; }
    Result<void> protect(uintptr_t, size_t, MemProt) override { return {}; }

    size_t patchedBytes() const {
        size_t total = 0;
        for (const auto& w : writes_) total += w.second.size();
        return total;
    }
    size_t allocations() const { return allocations_.size(); }

private:
    std::pair<uintptr_t, std::vector<uint8_t>>* allocationAt(uintptr_t address, size_t size) {
        for (auto& block : allocations_)
            if (address >= block.first && address + size <= block.first + block.second.size()) return &block;
        return nullptr;
    }
    bool isFree(uintptr_t base, size_t size) const {
        for (const auto& r : regions_) if (base < r.base + r.size && r.base < base + size) return false;
        for (const auto& a : allocations_) if (base < a.first + a.second.size() && a.first < base + size) return false;
        return true;
    }

    ProcessHandle& inner_;
    std::vector<MemoryRegion> regions_;
    std::vector<std::pair<uintptr_t, std::vector<uint8_t>>> allocations_;
    std::vector<std::pair<uintptr_t, std::vector<uint8_t>>> writes_;
};
} // namespace

struct AgentSession::State {
    struct Record {
        CheatEntry entry;
        std::string expression;   // a pointer path, followed again before every use
        bool frozen = false;
        std::string frozenValue;
    };

    AgentSessionOptions options;
    std::mutex mutex;
    std::unique_ptr<os::LinuxProcessHandle> process;
    pid_t pid = 0;
    std::string processName;
    std::vector<ModuleInfo> modules;
    std::unique_ptr<SymbolResolver> symbols;
    MemoryScanner scanner;
    std::unique_ptr<ScanResult> result, undo;
    std::unique_ptr<ValueFinder> finder;   // hunt_value: a guided search over every numeric type
    ValueType scanType = ValueType::Int32;
    size_t scanValueSize = 4;
    std::vector<Record> records;
    std::vector<PointerPath> paths;   // the last pointer_scan, narrowed by pointer_rescan
    std::optional<UnrealGlobals> unreal;   // GNames and GObjects of the attached Unreal game, once found
    pid_t unrealPid = 0;
    std::optional<GodotObjectDb> godot;    // ObjectDB of the attached Godot game, once found
    GodotLayout godotLayout;
    pid_t godotPid = 0;
    // engine_find_value: the places of the last search, per engine.
    std::vector<uintptr_t> gamemakerPlaces;
    std::vector<V8SmiPlace> rpgmakerPlaces;
    pid_t enginePlacesPid = 0;
    // console_ram: the emulated console's RAM, and the hits of the last console_scan.
    std::vector<ConsoleRam> consoleRam;
    pid_t consoleRamPid = 0;
    std::vector<uint64_t> consoleHits;
    size_t consoleHitSize = 0;
    // find_appearance: the look fields of the last search, for set_appearance.
    std::vector<LookField> looks;
    pid_t looksPid = 0;
    std::unique_ptr<LookChangeFinder> lookChanges;   // spot_look_change
    pid_t lookChangesPid = 0;

    // Scripts the agent enabled, kept so they can be disabled (original bytes
    // restored, allocations released) on request, on a new attach, or at exit.
    struct ActiveScript {
        int id = 0;
        std::string description;
        std::string script;
        DisableInfo disable;
    };
    AutoAssembler assembler;   // restricted, no Lua evaluator: agent scripts cannot run {$lua}
    std::vector<ActiveScript> scripts;
    int nextScriptId = 1;

    struct DryRunResult { bool ok = false; std::string error; size_t patchedBytes = 0, allocations = 0; };
    // Structural check, then a full assemble against the live code with every
    // write and allocation kept in an overlay: nothing in the game changes.
    DryRunResult dryRun(const std::string& script) {
        DryRunResult out;
        // Both assemblers are restricted: loadlibrary, include, createthread and
        // the like read files from the user's disk or run code in the game at
        // once, which no overlay can hold, so agent scripts go without.
        if (auto checked = assembler.check(script); !checked.success) { out.error = "script error: " + checked.error; return out; }
        DryRunProcess dry(*process);
        AutoAssembler scratch;   // its own symbol table: a dry run registers nothing for real
        scratch.setRestricted(true);
        scratch.copySymbolsFrom(assembler);   // but it sees what enabled scripts registered
        auto result = scratch.execute(dry, script);
        if (!result.success) { out.error = "script error: " + result.error; return out; }
        out.ok = true;
        out.patchedBytes = dry.patchedBytes();
        out.allocations = dry.allocations();
        // aa_disable runs the [DISABLE] section: try it on the same overlay.
        auto undone = scratch.disable(dry, script, result.disableInfo);
        if (!undone.success || !undone.disableSectionError.empty()) {
            out.ok = false;
            out.error = "script error in [DISABLE]: " + (undone.success ? undone.disableSectionError : undone.error);
        }
        return out;
    }

    // Disable every enabled script. Returns the ones that failed. This runs
    // without the user's approval (detach, a new attach, the end of the
    // session), so it only restores the saved bytes and frees the script's
    // memory: the [DISABLE] sections, which write to the game, do not run.
    std::vector<std::string> disableAll() {
        std::vector<std::string> failures;
        for (auto it = scripts.rbegin(); it != scripts.rend(); ++it) {
            DisableInfo restoreOnly = it->disable;
            restoreOnly.runDisableSection = false;
            auto result = assembler.disable(*process, it->script, restoreOnly);
            if (!result.success) failures.push_back("#" + std::to_string(it->id) + ": " + result.error);
        }
        scripts.clear();
        return failures;
    }

    std::atomic<bool> stopping{false};
    std::condition_variable wake;
    std::thread freezer;

    SymbolResolver& resolver() {
        if (!symbols) {
            symbols = std::make_unique<SymbolResolver>();
            symbols->loadProcess(*process);
        }
        return *symbols;
    }

    std::string location(uintptr_t address) {
        std::string where = moduleOffsetString(modules, address);
        return where;
    }

    std::optional<uintptr_t> address(const std::string& text) {
        if (text.empty()) return std::nullopt;
        if (auto a = ExpressionParser(process.get()).parse(text)) return a;
        return ExpressionParser(process.get(), &resolver()).parse(text);
    }

    ValueIoOptions ioOptions(uintptr_t address, ValueType type, size_t size) {
        ValueIoOptions options;
        options.size = size;
        options.pointerWidth = process->pointerWidth();
        if (auto target = valueOptionsForTarget(*process, address, type, options)) return *target;
        return options;
    }

    std::vector<CheatEntry> entries() {
        std::vector<CheatEntry> out;
        for (auto& r : records) {
            CheatEntry entry = r.entry;
            entry.active = r.frozen;
            if (!r.expression.empty())
                if (auto chain = parsePointerExpression(r.expression)) {
                    entry.addressString = chain->base;
                    entry.offsets = chain->offsets;
                }
            if (entry.autoAsmScript.empty() && process)
                entry.value = r.frozen ? r.frozenValue : (refresh(r) ? readValue(r.entry.address, r.entry.type) : "");
            out.push_back(std::move(entry));
        }
        return out;
    }

    // Follow a pointer record's path to where the value is now. False when a
    // pointer on the way is null or unreadable.
    bool refresh(Record& r) {
        if (r.expression.empty()) return true;
        auto now = address(r.expression);
        if (!now) return false;
        r.entry.address = *now;
        return true;
    }

    std::optional<MemoryOperand> memoryOperand(uintptr_t at) {
        auto arch = disassemblerArchFor(*process, at);
        if (!arch) return std::nullopt;
        uint8_t code[16];
        auto got = process->read(at, code, sizeof code);
        if (!got || *got == 0) return std::nullopt;
        Disassembler disassembler(*arch);
        auto decoded = disassembler.disassemble(at, {code, *got}, 1);
        if (decoded.empty() || !decoded.front().memory.present) return std::nullopt;
        return decoded.front().memory;
    }

    Value pathList(size_t limit) {
        Value list = Value::array();
        for (size_t i = 0; i < paths.size() && i < limit; ++i) list.push(Value::string(paths[i].toString()));
        return list;
    }

    std::string readValue(uintptr_t address, ValueType type, size_t size = 32) {
        auto value = readTypedValue(*process, address, type, ioOptions(address, type, size));
        return value ? *value : std::string("?");
    }

    Value candidates(size_t offset, size_t limit) {
        Value list = Value::array();
        if (!result) return list;
        const size_t end = std::min(result->count(), offset + limit);
        for (size_t i = offset; i < end; ++i) {
            const uintptr_t a = result->address(i);
            Value item = Value::object().set("address", Value::string(hex(a)));
            if (auto where = location(a); !where.empty()) item.set("location", Value::string(where));
            item.set("value", Value::string(readValue(a, scanType, scanValueSize)));
            list.push(std::move(item));
        }
        return list;
    }

    Value scanSummary(const char* hint) {
        const size_t count = result ? result->count() : 0;
        Value out = Value::object().set("count", Value::number(static_cast<uint64_t>(count)));
        out.set("candidates", candidates(0, std::min<size_t>(10, count)));
        if (count > 10) out.set("more", Value::number(static_cast<uint64_t>(count - 10)));
        if (hint) out.set("next", Value::string(hint));
        return out;
    }

    void freezeLoop() {
        std::unique_lock lock(mutex);
        while (!stopping) {
            wake.wait_for(lock, std::chrono::milliseconds(options.freezeIntervalMs));
            if (stopping || !process || !options.allowWrites) continue;
            for (auto& r : records)
                if (r.frozen && refresh(r))
                    (void)writeTypedValue(*process, r.entry.address, r.entry.type, r.frozenValue,
                                          ioOptions(r.entry.address, r.entry.type, r.frozenValue.size()));
        }
    }
};

AgentSession::AgentSession(AgentSessionOptions options) : state_(std::make_unique<State>()) {
    state_->options = std::move(options);
    state_->assembler.setRestricted(true);
    state_->freezer = std::thread([s = state_.get()] { s->freezeLoop(); });
}

AgentSession::~AgentSession() {
    {
        std::lock_guard lock(state_->mutex);
        state_->stopping = true;
        // Leave the game as it was: undo injected code the agent enabled.
        if (state_->process) state_->disableAll();
    }
    state_->wake.notify_all();
    if (state_->freezer.joinable()) state_->freezer.join();
}

pid_t AgentSession::attachedPid() {
    std::lock_guard lock(state_->mutex);
    return state_->process ? state_->pid : 0;
}

std::vector<std::string> AgentSession::detach() {
    std::lock_guard lock(state_->mutex);
    auto& s = *state_;
    std::vector<std::string> failures;
    if (s.process) failures = s.disableAll();
    s.process.reset();
    s.pid = 0;
    s.processName.clear();
    s.modules.clear();
    s.symbols.reset();
    s.result.reset();
    s.undo.reset();
    s.finder.reset();
    s.records.clear();
    s.paths.clear();
    return failures;
}

void AgentSession::setAllowWrites(bool allow) {
    std::lock_guard lock(state_->mutex);
    state_->options.allowWrites = allow;
    // Freezes are writes: they end with the permission, not resume with it.
    if (!allow)
        for (auto& r : state_->records) r.frozen = false;
}

std::vector<CheatEntry> AgentSession::tableEntries() {
    std::lock_guard lock(state_->mutex);
    return state_->entries();
}

std::string AgentSession::instructions() {
    return "Wolf CE: find and change values in a running program.\n"
           "Easiest for a value the user sees: hunt_value (start with the value, refine after each change in the "
           "game, follow its next_step), then add_record with the address and type it gives.\n"
           "Typical workflow: list_processes, attach, then first_scan for the value the user sees "
           "(for example health 100, type i32). Ask the user to change that value in the game, then "
           "next_scan with the new value (or compare increased/decreased/changed when the exact value "
           "is unknown). Repeat until a few candidates remain. Confirm one by reading it, or by writing "
           "a test value and asking the user whether the game shows it. Then add_record, set_frozen to "
           "keep it, and save_table so the user can reuse it.\n"
           "Two numbers the game shows together (health 402 of 954, ammo 12 of 30): try find_together with both "
           "first. That often leaves one address without the user changing anything; when it finds nothing the "
           "game keeps them apart, and the workflow above is the way.\n"
           "Floats: use type float and the value the game shows. Unknown starting value: first_scan "
           "with compare unknown, then next_scan increased/decreased/unchanged.\n"
           "To change behaviour (for example health never decreasing): find_what_writes on the address while "
           "the user makes the value change, aa_template on the writing instruction, edit the code under newmem "
           "(for example remove the subtraction), aa_check, then aa_enable and ask the user to confirm. Save "
           "working scripts with add_record script so they land in the table. Scripts cannot contain {$lua}.\n"
           "find_what_writes found nothing although the value changed, on a Wine or Proton game: only the main "
           "thread was watched; watch again with all_threads true. It found one instruction with a very high count "
           "(it runs every frame): that is a copy, not the change. disassemble the instructions before it to see "
           "where the copied value comes from (another offset of the same object) and work on that address.\n"
           "When the change is one instruction (a sub that takes the damage off), a patch of the same length in "
           "place needs no memory: [ENABLE] name+offset: db ... with the new bytes, [DISABLE] the same place with "
           "the game's bytes, and the changed bytes as ?? in the aobscanmodule pattern so the place is found again "
           "while the script is on. If a jump after the instruction reads its result, the new bytes must leave "
           "the result it expects.\n"
           "Values that move (the game reallocates them): pointer_scan the address, ask the user to make the value move "
           "(for example load a level), find it again and pointer_rescan with its new address. add_record with a path "
           "from the result keeps following the pointer, also when frozen. find_what_writes also reports the pointer "
           "value an instruction used, which you can scan for (type i64) to follow a pointer by hand.\n"
           "Code shared by several objects (one instruction writes the health of player and enemies): "
           "find_accessed_addresses on the instruction lists the objects it touches; compare_structures with the "
           "player's objects as group1 and the enemies' as group2 finds the field that tells them apart (a team "
           "or owner id). Then write an injection that checks that field before the original instruction.\n"
           "A console game in an emulator (RetroArch, PCSX2, Dolphin, DuckStation, PPSSPP and others): console_ram first, then "
           "console_scan the value the user sees (type u8 or u16 on the older consoles), ask them to change it, console_scan with "
           "next true until one address is left, and console_write it. Addresses are the console's own, as cheat codes and guides "
           "write them; console_cheat reads a cheat code for that console and says what it writes.\n"
           "GameMaker and RPG Maker MV/MZ games keep numbers their own way: use engine_find_value instead of "
           "first_scan for a value the user sees there.\n"
           "To change how a character looks (hair, skin, eyes, face, body, outfit, colours) in a Unity, .NET, "
           "Unreal Engine, Godot, Ren'Py, Pygame, LÖVE or Defold game: find_appearance lists the live look fields by name with their values; "
           "set_appearance changes one by its index (a colour as r, g, b, a or #RRGGBB). In any other game, "
           "spot_look_change: start, nothing (the user waits), changed (the user changed the look), back (the user "
           "set it back), until a few places are left; set_appearance takes its indexes too.\n"
           "C++ games without an engine browser (FromSoftware's games, The Witcher 3, Skyrim, id Tech, Decima): "
           "rtti_classes without a text gives likely_player_classes; rtti_objects on one gives its live objects and "
           "static_pointers, the places in the game's program that point to an object and stay the same after a "
           "restart; rtti_class with fields shows what an object points to. rtti_find_value finds a number the "
           "user sees inside those objects and gives the path for add_record.\n"
           "Java games (Minecraft, Project Zomboid...): Java moves objects, so addresses do not last. Use "
           "java_classes to find the player's class by name and object count, java_objects for its objects' field "
           "values, then java_set to change one and java_freeze to keep one (both need writes enabled); java_objects "
           "loads Wolf CE's helper into the game's JVM, so tell the user first.\n"
           "Only use this for single-player games or software the user may analyze. Writes change the "
           "running program; they are refused unless the server was started with writes enabled.";
}

std::vector<AgentToolInfo> AgentSession::tools() {
    const Value address = prop("string", "Address: hex (0x7f12a0), module+offset (game+0x301c), symbol, or pointer expression ([game+0x10]+8)");
    const Value type = enumProp(kTypes, "Value type: byte, i16, i32 (most game values), i64, float, double, string, aob (byte pattern)");
    return {
        {"list_processes", "List running processes of this user, largest memory first. Use a filter to find the game.",
         schema({{"filter", prop("string", "Case-insensitive part of the process name")}}, {})},
        {"attach", "Attach to a process by PID or unique name. Required before any other tool except list_processes.",
         schema({{"target", prop("string", "PID or process name")}}, {"target"})},
        {"target_info", "Describe the attached process: name, PID, kind (native, Wine, emulator...), architecture, modules.",
         schema({}, {})},
        {"hunt_value", "The easy way to find a value the user sees (health, gold): one guided search over every "
                       "numeric type at once, so the type need not be known. action start with the value the user "
                       "sees (empty if the game shows none), then after each change in the game action refine with "
                       "the new value or a change (increased, decreased, unchanged, changed). Returns the count, the "
                       "candidates with their likely type, and next_step: what to ask the user. Then add_record.",
         schema({{"action", enumProp({"start", "refine", "undo", "status"}, "start a search, refine it, undo the last step, or list")},
                 {"value", prop("string", "The value the user sees now (start or refine)")},
                 {"change", enumProp({"increased", "decreased", "unchanged", "changed"}, "How the value changed, when no number is shown (refine)")},
                 {"limit", prop("integer", "Candidates to list (default 10, at most 50)")}},
                {"action"})},
        {"first_scan", "Start a new scan of writable memory for a value. Returns the match count and the first candidates.",
         schema({{"type", type},
                 {"compare", enumProp({"exact", "greater", "less", "between", "unknown"}, "How to match; unknown records every value for later comparison (default exact)")},
                 {"value", prop("string", "Value to find (not needed for compare unknown)")},
                 {"value2", prop("string", "Upper bound for compare between")}},
                {"type"})},
        {"next_scan", "Narrow the previous scan after the value changed in the game.",
         schema({{"compare", enumProp({"exact", "greater", "less", "between", "changed", "unchanged", "increased", "decreased", "same_as_first",
                                       "increased_by", "decreased_by"}, "How the value changed (default exact)")},
                 {"value", prop("string", "The new value for exact/greater/less/between, or the amount for increased_by/decreased_by")},
                 {"value2", prop("string", "Upper bound for between")}},
                {})},
        {"find_together", "Find two or more numbers the game shows together (health 402 of 954, ammo 12 of 30) where they sit "
                          "one after the other in memory. Often one address at once, without the user changing anything. "
                          "Does not touch the current scan.",
         schema({{"values", prop("string", "The numbers in the order shown, separated by spaces, for example \"402 954\"")},
                 {"type", enumProp({"i32", "i16", "i64", "float", "double"}, "Type of each number (default i32)")}},
                {"values"})},
        {"undo_scan", "Restore the results from before the last next_scan.", schema({}, {})},
        {"scan_results", "Page through the current scan results with their live values.",
         schema({{"offset", prop("integer", "First result index (default 0)")},
                 {"limit", prop("integer", "How many (default 20, at most 50)")}}, {})},
        {"read", "Read a typed value from memory.",
         schema({{"address", address}, {"type", type},
                 {"size", prop("integer", "Bytes to read for string and aob (default 32, at most 256)")}},
                {"address", "type"})},
        {"write", "Write a typed value to memory (changes the running program; needs writes enabled).",
         schema({{"address", address}, {"type", type}, {"value", prop("string", "Value to write")}},
                {"address", "type", "value"})},
        {"rtti_class", "The C++ class of the object at an address, from its RTTI (MSVC or GCC/Clang), with its "
                       "base classes, and the classes of the objects its first bytes point to. Read only.",
         schema({{"address", address}, {"fields", prop("integer", "Bytes of the object to look through for "
                                                              "pointers to other objects (default 0, at most 4096)")}},
                {"address"})},
        {"rtti_classes", "In a C++ game without an engine reflection system (FromSoftware, REDengine, Creation Engine, "
                         "Decima, id Tech, Source and most other native games): the game's classes by part of their "
                         "name, from the RTTI in its program, each with its vtable and base classes. Cyberpunk 2077 "
                         "(REDengine 4) has none in its program: there the classes come from the game's script "
                         "file, with a class's fields when find is its whole name (and, read from the running game, "
                         "each field's offset in an object). Read only.",
         schema({{"find", prop("string", "Part of a class name, for example player (without it: the first classes)")},
                 {"limit", prop("integer", "Classes to return (default 40, at most 200)")}},
                {})},
        {"rtti_objects", "The live objects of one C++ class from rtti_classes: the addresses whose first word is the "
                         "class's vtable, and static_pointers: places in the game's program that hold an object's address "
                         "(they stay the same when the game restarts); when there are none, pointer_paths: \"[game.exe+X]+Y\" holds an "
                         "object's address, read from a holder the program points to (add_record it as a pointer). The objects "
                         "the program reaches come first. A class "
                         "with no object of its own gives the objects of the classes built on it (from_derived_classes, "
                         "each object with its class). Follow with rtti_class (fields) or read. In Cyberpunk 2077 (REDengine 4, "
                         "classes from its script file) it gives the class's objects with live first and the values of their "
                         "number fields, read where the game keeps them (values_at plus the field's offset). Read only.",
         schema({{"class", prop("string", "A class name from rtti_classes (its whole name, or text only one class contains)")},
                 {"limit", prop("integer", "Objects to return (default 20, at most 200)")}},
                {"class"})},
        {"rtti_find_value", "In a C++ game: where a number the user sees (health 100, gold 250) sits in the live objects of "
                            "a class from rtti_classes and in the objects they point to. Each place comes with its "
                            "address and, where the game's program points to the object, a path that stays right after "
                            "a restart (\"[game.exe+20B7728]+E8\") to give to add_record. Ask the user to change the value "
                            "in the game and call it again to see which place follows. When no place went from the old "
                            "number to the new one, call it with was (the old number): change_places are the places that "
                            "hold the change itself, for games that keep a base and a change beside it. Read only.",
         schema({{"class", prop("string", "A class name from rtti_classes")},
                 {"value", prop("string", "The number as the game shows it")},
                 {"was", prop("string", "The number before the change in the game, to also look for the change itself")},
                 {"type", prop("string", "i32, float, double, i64, i16 or byte (default: i32, and the floats shown as that number)")},
                 {"limit", prop("integer", "Places to return (default 40, at most 200)")}},
                {"class", "value"})},
        {"console_ram", "For a game running in an emulator (RetroArch with any core, Mupen64Plus, DuckStation, PCSX2, RPCS3, "
                        "Dolphin, Cemu, Azahar, the Switch emulators): find the emulated console's RAM, so the other "
                        "console_ tools work in the console's own addresses, the ones cheat codes and guides use. For "
                        "RetroArch the loaded core is asked (two short calls on one of the emulator's threads). When no "
                        "emulator is recognized, place the RAM by hand: scan the emulator for a value with first_scan, then "
                        "give console, console_address and the host address found. Call this first.",
         schema({{"console", prop("string", "To place by hand: the console (SNES, Nintendo 64, PlayStation, Nintendo DS, ...)")},
                 {"console_address", prop("string", "To place by hand: a console address, in hex")},
                 {"host_address", prop("string", "To place by hand: the emulator's address that holds that console address")}},
                {})},
        {"console_scan", "Search the console's RAM for a value as the console sees it (byte order and word order handled). "
                         "The first call searches all of it; next true keeps only the earlier hits that hold the new value. "
                         "Ask the user to change the value in the game between calls. Read only.",
         schema({{"value", prop("string", "The number as the game shows it (or text, or hex bytes)")},
                 {"type", prop("string", "u8, u16, u32, u64, f32, f64, string or bytes (default u16)")},
                 {"next", prop("boolean", "Narrow the hits of the last console_scan (default false: a new search)")}},
                {"value"})},
        {"console_read", "Read a value at a console address. Read only.",
         schema({{"address", prop("string", "A console address, in hex")},
                 {"type", prop("string", "u8, u16, u32 or u64 (default u16)")}},
                {"address"})},
        {"console_write", "Write a value at a console address. Needs writes to be allowed.",
         schema({{"address", prop("string", "A console address, in hex")},
                 {"value", prop("string", "The number to write (decimal or 0x hex)")},
                 {"type", prop("string", "u8, u16, u32 or u64 (default u16)")}},
                {"address", "value"})},
        {"console_cheat", "Read a cheat code for the console (Pro Action Replay, GameShark, CodeBreaker, Action Replay DS, "
                          "CWCheat, PlayStation 2 raw codes, Gecko, or ADDRESS:VALUE; several joined with +): the console "
                          "addresses and values it writes and its conditions, or why it cannot be read. With apply true "
                          "(needs writes to be allowed) it is written once, a conditional code only if its condition holds now.",
         schema({{"code", prop("string", "The code, for example 7E0DBE63 or 8009C3E8 03E7")},
                 {"apply", prop("boolean", "Write it once (default false: only show what it does)")}},
                {"code"})},
        {"re_engine_classes", "In an RE Engine game (Resident Evil 4, Monster Hunter Rise, Street Fighter 6): the game's "
                              "classes by part of their name, from the type database in its memory, or one class with "
                              "every field an object of it holds (name, type, offset from where the object's fields "
                              "start, the base class that declares it) and its static fields. Format version 71. Read only.",
         schema({{"find", prop("string", "Part of a class name, for example player or vital")},
                 {"class", prop("string", "A class's whole name (app.Player) or its index: its fields")},
                 {"limit", prop("integer", "Classes to return (default 40, at most 200)")}},
                {})},
        {"disassemble", "Disassemble instructions at an address, with symbols.",
         schema({{"address", address}, {"count", prop("integer", "Instructions (default 12, at most 40)")}},
                {"address"})},
        {"find_what_writes", "Watch an address and report the instructions that write to it (or read it, with accesses true). "
                             "Blocks for the given seconds: ask the user to make the value change in the game during that time.",
         schema({{"address", address},
                 {"seconds", prop("integer", "How long to watch (default 8, at most 30)")},
                 {"size", prop("integer", "Bytes to watch: 1, 2, 4 or 8 (default 4)")},
                 {"accesses", prop("boolean", "Also report reads (default false: writes only)")},
                 {"all_threads", prop("boolean", "Wine/Proton games only: watch every thread, not just the main one. Use it "
                                                 "when a watch found nothing although the value changed; it interrupts all "
                                                 "of the game's threads for a moment (default false)")}},
                {"address"})},
        {"find_accessed_addresses", "Watch one instruction (usually from find_what_writes) and list every address it reads or "
                                    "writes, with hit counts: shows whether code is shared by several objects (player and enemies). "
                                    "Pauses the game briefly at each hit (a breakpoint in its code; needs writes enabled); "
                                    "ask the user to play during the given seconds.",
         schema({{"address", address},
                 {"seconds", prop("integer", "How long to watch (default 4, at most 30)")}},
                {"address"})},
        {"compare_structures", "Dissect structures side by side: each 4-byte field with a guessed type (i32, float, string, "
                               "pointer) and its value in every structure. With group2, marks the fields that are equal within "
                               "each group but different between the groups, such as a team field.",
         schema({{"group1", Value::object().set("type", Value::string("array")).set("items", Value::object().set("type", Value::string("string")))
                                .set("description", Value::string("Structure start addresses (for example the player's)"))},
                 {"group2", Value::object().set("type", Value::string("array")).set("items", Value::object().set("type", Value::string("string")))
                                .set("description", Value::string("Optional second group (for example the enemies')"))},
                 {"size", prop("integer", "Bytes to compare from each address (default 64, at most 512)")}},
                {"group1"})},
        {"il2cpp_object", "In a Unity IL2CPP game, show the managed object at an address: its class (read from the "
                          "object's class pointer) and every field with its offset, type and current value; reference "
                          "fields name the class of the object they point to, so you can follow them. Read only.",
         schema({{"address", address}}, {"address"})},
        {"unreal_classes", "In an Unreal Engine 4 or 5 game, find classes and structs by part of their name (the game's own "
                           "first), for example \"player\", \"health\" or \"attribute\". Then unreal_class. Read only.",
         schema({{"search", prop("string", "Part of a class name, any case")}}, {"search"})},
        {"unreal_class", "In an Unreal Engine 4 or 5 game, a class's properties (name, offset, type, size, bit of a bool, and "
                         "the class an object property points to) and its live objects with their addresses. A property's "
                         "address is a live object's address plus its offset. Read only.",
         schema({{"class", prop("string", "A class name from unreal_classes, or a full name")}}, {"class"})},
        {"godot_nodes", "In a Godot 3 or 4 game, the nodes whose name or class contains a word (\"player\", \"enemy\", "
                        "\"CharacterBody\"), with their class, address and ObjectID. Then godot_variables. Read only.",
         schema({{"search", prop("string", "Part of a node name or class, any case; empty for the first nodes")}}, {})},
        {"godot_variables", "In a Godot 3 or 4 game, the GDScript variables of a node, in declaration order: name, type, "
                            "value and the address of the value (an int is 8 bytes, a float a double, a bool a byte), "
                            "with Array items and Dictionary values. Read only.",
         schema({{"node", prop("string", "A node name from godot_nodes, an ObjectID, or a 0x address")}}, {"node"})},
        {"find_appearance", "In a Unity (IL2CPP, Mono), .NET, Unreal Engine 4/5, Godot, Python (Ren'Py, Pygame) or LuaJIT (LÖVE, Defold) game, the live fields that hold how a character "
                            "looks (hair, skin, eyes, face, body shape, outfit, colours), found by their names and their "
                            "class's name, best first, with values read now. Each has an index for set_appearance. Read only.",
         schema({{"part", enumProp({"hair", "skin", "eyes", "face", "body", "outfit", "color", "preset"},
                                   "Only this part of the look (default: all)")}}, {})},
        {"modding_guide", "How mods are made and loaded beyond memory edits: mod loaders (BepInEx, MelonLoader, UE4SS, "
                          "SMAPI, script extenders), asset tools, emulator texture packs and IPS/BPS ROM patches. Without "
                          "a section, the list of sections. Read only.",
         schema({{"section", prop("string", "A section id from the list, or an engine name (\"Unity\", \"Unreal Engine\")")}}, {})},
        {"game_profile", "What Wolf CE knows about modding the attached game's look: its profile (engine, whether it was "
                         "tested, online anti-cheat, where in the game the look is changed, the mod tools for it, and the "
                         "look fields found so far). Tell the user about any anti-cheat before changing anything. Read only.",
         schema({}, {})},
        {"spot_look_change", "In any game, find the memory that holds the look by changing it: start with the look as it "
                             "is, nothing after the user waited without touching anything, changed after the user changed "
                             "one thing about the look (another hair colour), back after the user set it back. Places are "
                             "read as colours, sliders and style numbers; repeat until a few are left. Each has an index "
                             "for set_appearance. Read only.",
         schema({{"action", enumProp({"start", "nothing", "changed", "back"}, "The step")}}, {"action"})},
        {"set_appearance", "Change a look field from the last find_appearance by its index: a number, or a colour "
                           "as r, g, b, a (floats 0 to 1, or bytes 0 to 255, as the field's value shows) or #RRGGBB, "
                           "or a vector as x, y, z. Needs writes enabled.",
         schema({{"index", prop("integer", "The field's index in find_appearance's list")},
                 {"value", prop("string", "The new value")}},
                {"index", "value"})},
        {"engine_find_value", "Find a number the user sees in a GameMaker or an RPG Maker MV/MZ game, the way the engine keeps "
                              "it (GameMaker: its own doubles only; RPG Maker: JavaScript small integers, which a plain scan "
                              "misses). start with the value, then refine with the new value after it changed in the game. "
                              "Read only; the places it gives can be written with write (GameMaker: type double; RPG Maker: "
                              "see each place's how_to_write).",
         schema({{"engine", enumProp({"gamemaker", "rpgmaker"}, "The game's engine")},
                 {"action", enumProp({"start", "refine"}, "start a search or refine the last one")},
                 {"value", prop("string", "The number the game shows now")}},
                {"engine", "action", "value"})},
        {"java_classes", "In a Java game, the classes whose name contains a word, with how many objects of each exist and "
                         "their bytes (the JVM's own count after a collection; read only).",
         schema({{"search", prop("string", "Part of a class name, any case (player, inventory, the game's package)")}}, {"search"})},
        {"java_objects", "In a Java game, the live objects of a class with every field's value (its superclasses' too) and "
                         "its static fields, through Wolf CE's helper, which the game's JVM loads on the first call "
                         "(needs writes enabled). Each object has a tag for java_set and java_freeze.",
         schema({{"class", prop("string", "A class name from java_classes, inner classes with $ (Game$Hero)")},
                 {"limit", prop("integer", "Objects to list (default 10, at most 50)")}}, {"class"})},
        {"java_set", "In a Java game, set a number or boolean field of one object (its tag) or a static field "
                     "(needs writes enabled).",
         schema({{"class", prop("string", "The class")}, {"target", prop("string", "An object's tag from java_objects, or static")},
                 {"field", prop("string", "The field's name")}, {"value", prop("string", "The new value")}},
                {"class", "target", "field", "value"})},
        {"java_freeze", "In a Java game, keep a number or boolean field at a value (the helper sets it ten times a "
                        "second), or let it go with frozen false (needs writes enabled).",
         schema({{"class", prop("string", "The class")},
                 {"target", prop("string", "An object's tag, static, or all (every live object of the class now)")},
                 {"field", prop("string", "The field's name")}, {"value", prop("string", "The value to keep")},
                 {"frozen", prop("boolean", "false to unfreeze (default true)")}},
                {"class", "target", "field"})},
        {"pointer_scan", "Find pointer paths from the game's static memory to an address, so a value the game moves can be "
                         "found again (and frozen) after it moves. Returns the shortest paths; then pointer_rescan.",
         schema({{"address", address},
                 {"max_depth", prop("integer", "Pointer levels (default 4, at most 6)")},
                 {"max_offset", prop("integer", "Largest offset at each level (default 1024)")}},
                {"address"})},
        {"pointer_rescan", "After the value moved, keep only the paths from pointer_scan that lead to its new address.",
         schema({{"address", prop("string", "The value's new address")}}, {"address"})},
        {"repair_pointer", "After a game update, a pointer record (module+offset with offsets) often stops reading because "
                           "the static base moved while the offsets stayed. Proposes the same offsets from nearby static "
                           "slots, most likely first; give the value the game shows to rank the right one first. Changes "
                           "nothing: add_record the chosen path.",
         schema({{"path", prop("string", "The broken path, as a record shows it: [[game+1A0]+20]+8")},
                 {"value", prop("string", "Optional: the value the game shows now")},
                 {"type", enumProp({"byte", "i16", "i32", "i64", "float", "double"}, "The value's type (default i32)")},
                 {"window_kib", prop("integer", "How far from the old base to look, in KiB each way (default 16384)")}},
                {"path"})},
        {"aa_template", "Generate an Auto Assembler code-injection script for an instruction (usually one from find_what_writes). "
                        "It relocates the original instructions into a code cave and restores the exact bytes on disable; "
                        "edit the code under newmem, then aa_check and aa_enable.",
         schema({{"address", address},
                 {"kind", enumProp({"code", "aob"}, "code: module+offset address (default); aob: found by a unique byte signature, survives game updates")}},
                {"address"})},
        {"aa_check", "Check an Auto Assembler script for errors without touching the game.",
         schema({{"script", prop("string", "The full script with [ENABLE] and [DISABLE] sections")}}, {"script"})},
        {"aa_enable", "Enable an Auto Assembler script in the game (patches its code; needs writes enabled). "
                      "Returns an id for aa_disable. A wrong script can crash the game: check it first and tell the user what it changes.",
         schema({{"script", prop("string", "The full script with [ENABLE] and [DISABLE] sections")},
                 {"description", prop("string", "What the script does, e.g. Infinite health")}},
                {"script", "description"})},
        {"aa_disable", "Disable a script enabled with aa_enable: restores the original code and frees its memory "
                       "(needs writes enabled).",
         schema({{"id", prop("integer", "Id returned by aa_enable")}}, {"id"})},
        {"aa_list", "List the scripts currently enabled in the game.", schema({}, {})},
        {"add_record", "Add an entry to the cheat table: a value (address and type) or a script (script), with a description the user will recognize. "
                       "A pointer path such as [[game+0x2010]+0x10]+0x18 is followed again on every read and freeze.",
         schema({{"address", address}, {"type", type}, {"description", prop("string", "What the entry is, e.g. Health or Infinite health")},
                 {"script", prop("string", "An Auto Assembler script, for a script entry instead of a value")}},
                {"description"})},
        {"list_records", "List the cheat table with live values.", schema({}, {})},
        {"set_frozen", "Freeze a record at a value (kept in memory continuously), or unfreeze it. Freezing needs writes enabled.",
         schema({{"index", prop("integer", "Record index from list_records")},
                 {"frozen", prop("boolean", "true to freeze, false to unfreeze")},
                 {"value", prop("string", "Value to hold (default: the current value)")}},
                {"index", "frozen"})},
        {"check_table_in_game", "Check a cheat table file's aobscan patterns against the attached game version, read "
                                "only: which cheats no longer find their code (a game update broke them), which are for "
                                "another game, and which would write back other bytes than the game's when switched off. "
                                "Also lists what a repaired copy would change (a broken pattern moved to the closest "
                                "code, wrong restore bytes set to the game's) and what needs a fix by hand.",
         schema({{"path", prop("string", "The table file (.CT, .wce, .json, .pct)")}}, {"path"})},
        {"check_trainer", "Read a trainer file without running it, read only: a Wolf CE trainer (.wce: whether it is "
                          "signed and unchanged) or a program trainer (whether its program part is this Wolf CE's runner, "
                          "the signer, whether it changed since signing, the game it changes and what each cheat does). "
                          "Report the verdict to the user plainly; never suggest running a trainer that is not genuine.",
         schema({{"path", prop("string", "The trainer file")}}, {"path"})},
        {"check_script_safety", "Read an Auto Assembler script without running it and report mistakes that would change "
                                "the game for good: the game's own instructions moved into the cave but never run, or a "
                                "[DISABLE] that restores a different number of bytes than [ENABLE] overwrote.",
         schema({{"script", prop("string", "The Auto Assembler script")}}, {"script"})},
        {"review_table_for_sharing", "Read a table file without running it and report what the shared tables list would hold "
                                     "it for: scripts that start programs, touch files, use the network, load libraries or "
                                     "hide their code, and files carried inside the table. Clean means nothing was found, "
                                     "not that the table is harmless.",
         schema({{"path", prop("string", "The table file (.CT or .wce)")}}, {"path"})},
        {"decima_classes", "In a Decima game (Horizon Zero Dawn): the engine's classes from the type records in the game's "
                           "program file, without the game running: by part of their name (find) with each one's size and "
                           "base classes, or one class by its whole name (class) with its fields, their types and their "
                           "offsets in an object, the base classes' fields included. Only the fields the engine saves or "
                           "shows in its editor are named. Read only.",
         schema({{"program", prop("string", "The game's .exe (without it: the program of the attached game)")},
                 {"find", prop("string", "Part of a class name, for example player")},
                 {"class", prop("string", "A class's whole name, for its fields")},
                 {"limit", prop("integer", "Most classes or fields to list (default 40 classes, 200 fields)")}},
                {})},
        {"idtech_classes", "In an id Tech 8 game (DOOM: The Dark Ages): the engine's classes from the type information in "
                           "the game's program file, without the game running: by part of their name (find) with each one's "
                           "size and base class, or one class by its whole name (class) with its variables, their types, "
                           "offsets and the engine's own comments, the base classes' included. Bit fields have no offset "
                           "(the engine sets them through functions). Read only.",
         schema({{"program", prop("string", "The game's .exe (without it: the program of the attached game)")},
                 {"find", prop("string", "Part of a class name, for example health")},
                 {"class", prop("string", "A class's whole name, for its variables")},
                 {"limit", prop("integer", "Most classes or variables to list (default 40 classes, 200 variables)")}},
                {})},
        {"bethesda_forms", "In a Creation Engine game (Skyrim Special Edition, Fallout 4): the items, spells, perks, people, "
                           "quests and global values of a plugin file (Data/Skyrim.esm, a DLC's .esm, a mod's .esp or .esl), "
                           "without the game: each one's form id as the console takes it (player.additem <id> 1), its "
                           "editor name and its name in the game. Read only.",
         schema({{"plugin", prop("string", "The plugin file, for example .../Skyrim Special Edition/Data/Skyrim.esm")},
                 {"find", prop("string", "Part of a name or editor name, for example iron sword")},
                 {"types", prop("string", "Record types, comma separated (WEAP, ARMO, AMMO, ALCH, INGR, MISC, BOOK, KEYM, SPEL, PERK, NPC_, GLOB, QUST)")},
                 {"load_index", prop("integer", "The plugin's place in the load order, for its own records' ids (default: after its masters)")},
                 {"limit", prop("integer", "Most forms to list (default 40)")}},
                {"plugin"})},
        {"rpgmaker_save", "Read an RPG Maker save file (MV .rpgsave, MZ .rmmzsave, XP .rxdata, VX .rvdata, VX Ace .rvdata2) "
                          "without the game: gold, party, actors, items, set variables and switches that are on, named as the "
                          "game names them when its data is beside the save. get reads values by path (party._gold, "
                          "variables._data.12, actors._data.1._hp); set changes them (\"party._gold=99999\") and writes the "
                          "save, keeping the old one as .bak (needs writes enabled; close the game or load the save again after).",
         schema({{"path", prop("string", "The save file")},
                 {"get", Value::object().set("type", Value::string("array")).set("items", Value::object().set("type", Value::string("string")))
                             .set("description", Value::string("Paths to read"))},
                 {"set", Value::object().set("type", Value::string("array")).set("items", Value::object().set("type", Value::string("string")))
                             .set("description", Value::string("Changes as path=JSON value: party._gold=500, switches._data.3=true, "
                                                               "actors._data.1._name=\"Wolf\""))},
                 {"game", prop("string", "The game's folder, when its data is not beside the save")}},
                {"path"})},
        {"save_table", "Save the cheat table to a .wce (Wolf CE), .CT (Cheat Engine) or .json file the user can open later.",
         schema({{"path", prop("string", "File path ending in .wce, .CT or .json")},
                 {"overwrite", prop("boolean", "Replace an existing file (default false)")}},
                {"path"})},
    };
}

// One tool call: the session, its lock, the tool's name and arguments, and
// what several tools need from those arguments.
struct AgentSession::Call {
    State& s;
    const std::string& name;
    const json::Value& args;
    std::unique_lock<std::mutex>& lock;

    // Long scans run unlocked so frozen records stay frozen meanwhile. Calls
    // come one at a time (MCP, the panel's worker) and the freezer only reads
    // the process and writes records, so what a scan uses stays valid.
    template <typename Work>
    auto unlocked(Work&& work) {
        lock.unlock();
        struct Relock { std::unique_lock<std::mutex>& lock; ~Relock() { lock.lock(); } } relock{lock};
        return work();
    }
    std::optional<uintptr_t> needAddress() const {
        const Value* given = args.get("address");
        return s.address(given ? addressText(*given) : std::string());
    }
    std::optional<ValueType> needType() const {
        const std::string t = argString(args, "type");
        if (std::find(kTypes.begin(), kTypes.end(), t) == kTypes.end()) return std::nullopt;
        return parseValueType(t);
    }
    std::optional<std::string> needScript() const {
        std::string script = argString(args, "script");
        if (script.empty() || script.size() > kMaxScriptBytes) return std::nullopt;
        return script;
    }
};

AgentToolResult AgentSession::call(const std::string& name, const json::Value& args) {
    State& s = *state_;
    std::unique_lock lock(s.mutex);
    if (!args.isObject() && !args.isNull()) return fail("arguments must be an object");
    try {
        Call call{s, name, args, lock};
        if (auto result = callProcessTool(call)) return *result;
        if (!s.process) return fail("no process attached; call attach first");
        for (auto group : {&AgentSession::callMemoryTool, &AgentSession::callDebugTool, &AgentSession::callPointerTool,
                           &AgentSession::callScriptTool, &AgentSession::callRecordTool})
            if (auto result = (this->*group)(call)) return *result;
    } catch (const std::exception& error) {
        return fail(std::string(name) + " failed: " + error.what());
    }
    return fail("unknown tool '" + name + "'");
}

// list_processes and attach: no process needed.
std::optional<AgentToolResult> AgentSession::callProcessTool(Call& call) {
    State& s = call.s;
    const std::string& name = call.name;
    const json::Value& args = call.args;
    // Needs no game: a save file.
    if (name == "bethesda_forms") {
        const std::string path = argString(args, "plugin");
        if (path.empty() || path.find('\0') != std::string::npos) return fail("plugin must name a .esm, .esp or .esl file");
        std::vector<std::string> types;
        const std::string list = argString(args, "types");
        for (size_t at = 0; !list.empty() && at <= list.size();) {
            size_t comma = list.find(',', at);
            if (comma == std::string::npos) comma = list.size();
            std::string t = list.substr(at, comma - at);
            t.erase(std::remove(t.begin(), t.end(), ' '), t.end());
            std::transform(t.begin(), t.end(), t.begin(), [](unsigned char c) { return char(std::toupper(c)); });
            if (t == "NPC") t = "NPC_";
            if (t.size() != 4) return fail("a record type has four letters: " + t);
            types.push_back(t);
            at = comma + 1;
        }
        std::string error;
        auto plugin = readBethesdaPlugin(path, types, "english", &error);
        if (!plugin) return fail(path + ": " + error);
        std::string want = argString(args, "find");
        auto lowered = [](std::string text) { std::transform(text.begin(), text.end(), text.begin(), [](unsigned char c) { return char(std::tolower(c)); }); return text; };
        want = lowered(want);
        const int64_t requested = args.getInt("load_index").value_or(-1);
        const uint32_t index = requested >= 0 ? static_cast<uint32_t>(std::min<int64_t>(requested, 0xFFF)) : static_cast<uint32_t>(plugin->masters.size());
        const size_t limit = static_cast<size_t>(std::clamp<int64_t>(args.getInt("limit").value_or(40), 1, 500));
        Value forms = Value::array();
        size_t matching = 0;
        for (const auto& form : plugin->forms) {
            if (!want.empty() && lowered(form.editorId).find(want) == std::string::npos && lowered(form.name).find(want) == std::string::npos) continue;
            if (++matching > limit) continue;
            char id[16];
            std::snprintf(id, sizeof id, "%08X", bethesdaConsoleFormId(*plugin, form.formId, index));
            Value entry = Value::object().set("id", Value::string(id)).set("type", Value::string(form.type))
                                         .set("kind", Value::string(bethesdaTypeName(form.type))).set("editor_id", Value::string(form.editorId));
            if (!form.name.empty()) entry.set("name", Value::string(form.name));
            if (form.value) entry.set("value", Value::number(static_cast<double>(*form.value)));
            forms.push(std::move(entry));
        }
        Value masters = Value::array();
        for (const auto& m : plugin->masters) masters.push(Value::string(m));
        return ok(Value::object().set("forms", std::move(forms)).set("matching", Value::number(static_cast<uint64_t>(matching)))
                      .set("total", Value::number(static_cast<uint64_t>(plugin->forms.size()))).set("masters", std::move(masters))
                      .set("note", Value::string("in the game's console: player.additem <id> <count> for an item, player.addspell <id> for a "
                                                 "spell, player.addperk <id> for a perk, set <editor_id> to <value> for a global")));
    }

    if (name == "idtech_classes") {
        std::string program = argString(args, "program");
        if (program.find('\0') != std::string::npos) return fail("program must name the game's .exe");
        if (program.empty() && s.process) {
            // The attached game's largest .exe mapping.
            std::map<std::string, size_t> sizes;
            for (const auto& region : s.process->queryRegions()) {
                std::string lower = region.path;
                std::transform(lower.begin(), lower.end(), lower.begin(), [](unsigned char c) { return char(std::tolower(c)); });
                if (lower.size() > 4 && lower.compare(lower.size() - 4, 4, ".exe") == 0) sizes[region.path] += region.size;
            }
            size_t best = 0;
            for (const auto& [path, size] : sizes) if (size > best) { best = size; program = path; }
        }
        if (program.empty()) return fail("give program, the game's .exe (no game is attached)");
        static std::mutex cacheMutex;
        static std::string cachedPath;
        static IdTechTypes cached;
        std::lock_guard cacheLock(cacheMutex);
        if (cachedPath != program) {
            std::string error;
            cached = readIdTechTypesInPE(program, &error);
            if (cached.classes.empty()) { cachedPath.clear(); return fail(program + ": " + error); }
            cachedPath = program;
        }
        const IdTechTypes& types = cached;
        const std::string wanted = argString(args, "class");
        if (!wanted.empty()) {
            const IdTechClass* c = findIdTechClass(types, wanted);
            if (!c) return fail("no class named '" + wanted + "' (call idtech_classes with find)");
            auto fields = idTechAllFields(types, c->name);
            std::stable_sort(fields.begin(), fields.end(), [](const IdTechField& a, const IdTechField& b) { return a.offset < b.offset; });
            std::stable_partition(fields.begin(), fields.end(), [](const IdTechField& f) { return !f.bitField; });
            const size_t limit = static_cast<size_t>(std::clamp<int64_t>(args.getInt("limit").value_or(200), 1, 2000));
            Value list = Value::array();
            for (size_t i = 0; i < fields.size() && i < limit; ++i) {
                Value entry = Value::object().set("name", Value::string(fields[i].name)).set("type", Value::string(fields[i].type.substr(0, 200)));
                if (fields[i].bitField) entry.set("bit_field", Value::boolean(true));
                else entry.set("offset", Value::string(hex(fields[i].offset))).set("size", Value::number(static_cast<uint64_t>(fields[i].size)));
                if (!fields[i].comment.empty()) entry.set("comment", Value::string(fields[i].comment.substr(0, 200)));
                list.push(std::move(entry));
            }
            return ok(Value::object().set("class", Value::string(c->name)).set("size", Value::string(hex(c->size)))
                          .set("base", Value::string(c->base)).set("variables", std::move(list))
                          .set("variable_count", Value::number(static_cast<uint64_t>(fields.size())))
                          .set("note", Value::string("a variable's value is at the object's address plus its offset")));
        }
        std::string want = argString(args, "find");
        std::transform(want.begin(), want.end(), want.begin(), [](unsigned char c) { return char(std::tolower(c)); });
        std::vector<const IdTechClass*> ordered;
        for (const auto& c : types.classes) {
            std::string lower = c.name;
            std::transform(lower.begin(), lower.end(), lower.begin(), [](unsigned char ch) { return char(std::tolower(ch)); });
            if (want.empty() || lower.find(want) != std::string::npos) ordered.push_back(&c);
        }
        std::stable_sort(ordered.begin(), ordered.end(), [](const IdTechClass* a, const IdTechClass* b) { return a->name.size() < b->name.size(); });
        const size_t limit = static_cast<size_t>(std::clamp<int64_t>(args.getInt("limit").value_or(40), 1, 200));
        Value list = Value::array();
        for (size_t i = 0; i < ordered.size() && i < limit; ++i)
            list.push(Value::object().set("class", Value::string(ordered[i]->name.substr(0, 200))).set("size", Value::string(hex(ordered[i]->size)))
                                     .set("base", Value::string(ordered[i]->base.substr(0, 200)))
                                     .set("variables", Value::number(static_cast<uint64_t>(ordered[i]->fields.size()))));
        return ok(Value::object().set("classes", std::move(list)).set("matching", Value::number(static_cast<uint64_t>(ordered.size())))
                      .set("total", Value::number(static_cast<uint64_t>(types.classes.size()))).set("program", Value::string(program)));
    }

    if (name == "decima_classes") {
        std::string program = argString(args, "program");
        if (program.find('\0') != std::string::npos) return fail("program must name the game's .exe");
        if (program.empty() && s.process) {
            // The attached game's largest .exe mapping.
            std::map<std::string, size_t> sizes;
            for (const auto& region : s.process->queryRegions()) {
                std::string lower = region.path;
                std::transform(lower.begin(), lower.end(), lower.begin(), [](unsigned char c) { return char(std::tolower(c)); });
                if (lower.size() > 4 && lower.compare(lower.size() - 4, 4, ".exe") == 0) sizes[region.path] += region.size;
            }
            size_t best = 0;
            for (const auto& [path, size] : sizes) if (size > best) { best = size; program = path; }
        }
        if (program.empty()) return fail("give program, the game's .exe (no game is attached)");
        static std::mutex cacheMutex;
        static std::string cachedPath;
        static DecimaTypes cached;
        std::lock_guard cacheLock(cacheMutex);
        if (cachedPath != program) {
            std::string error;
            cached = readDecimaTypesInPE(program, &error);
            if (cached.classes.empty()) { cachedPath.clear(); return fail(program + ": " + error); }
            cachedPath = program;
        }
        const DecimaTypes& types = cached;
        const std::string wanted = argString(args, "class");
        if (!wanted.empty()) {
            const DecimaClass* c = findDecimaClass(types, wanted);
            if (!c) return fail("no class named '" + wanted + "' (call decima_classes with find)");
            auto fields = decimaAllFields(types, c->name);
            std::stable_sort(fields.begin(), fields.end(), [](const DecimaField& a, const DecimaField& b) { return a.offset < b.offset; });
            const size_t limit = static_cast<size_t>(std::clamp<int64_t>(args.getInt("limit").value_or(200), 1, 2000));
            Value list = Value::array();
            for (size_t i = 0; i < fields.size() && i < limit; ++i)
                list.push(Value::object().set("offset", Value::string(hex(fields[i].offset))).set("name", Value::string(fields[i].name))
                                         .set("type", Value::string(fields[i].type)));
            Value bases = Value::array();
            for (const auto& b : c->bases) bases.push(Value::object().set("class", Value::string(b.name)).set("offset", Value::string(hex(b.offset))));
            return ok(Value::object().set("class", Value::string(c->name)).set("size", Value::string(hex(c->size)))
                          .set("bases", std::move(bases)).set("fields", std::move(list))
                          .set("field_count", Value::number(static_cast<uint64_t>(fields.size())))
                          .set("script_functions", Value::number(static_cast<uint64_t>(c->functions)))
                          .set("note", Value::string(fields.empty()
                              ? "the engine names no saved fields for this class (a component the game fills at run time); "
                                "find its values with a scan, or look at the classes it holds"
                              : "a field's value is at the object's address plus its offset")));
        }
        std::string want = argString(args, "find");
        std::transform(want.begin(), want.end(), want.begin(), [](unsigned char c) { return char(std::tolower(c)); });
        std::vector<const DecimaClass*> ordered;
        for (const auto& c : types.classes) {
            std::string lower = c.name;
            std::transform(lower.begin(), lower.end(), lower.begin(), [](unsigned char ch) { return char(std::tolower(ch)); });
            if (want.empty() || lower.find(want) != std::string::npos) ordered.push_back(&c);
        }
        std::stable_sort(ordered.begin(), ordered.end(), [](const DecimaClass* a, const DecimaClass* b) { return a->name.size() < b->name.size(); });
        const size_t limit = static_cast<size_t>(std::clamp<int64_t>(args.getInt("limit").value_or(40), 1, 200));
        Value list = Value::array();
        for (size_t i = 0; i < ordered.size() && i < limit; ++i) {
            Value bases = Value::array();
            for (const auto& b : ordered[i]->bases) bases.push(Value::string(b.name));
            list.push(Value::object().set("class", Value::string(ordered[i]->name)).set("size", Value::string(hex(ordered[i]->size)))
                                     .set("bases", std::move(bases)).set("fields", Value::number(static_cast<uint64_t>(ordered[i]->fields.size()))));
        }
        return ok(Value::object().set("classes", std::move(list)).set("matching", Value::number(static_cast<uint64_t>(ordered.size())))
                      .set("total", Value::number(static_cast<uint64_t>(types.classes.size())))
                      .set("enums", Value::number(static_cast<uint64_t>(types.enums))).set("program", Value::string(program)));
    }

    if (name == "rpgmaker_save") {
        const std::string path = argString(args, "path");
        if (path.empty() || path.find('\0') != std::string::npos) return fail("path must name a save file");
        std::error_code ec;
        if (!std::filesystem::is_regular_file(path, ec)) return fail("no save file at " + path);
        if (std::filesystem::file_size(path, ec) > (uintmax_t(64) << 20)) return fail("the file is larger than 64 MiB");
        std::string bytes;
        {
            std::ifstream in(path, std::ios::binary);
            bytes.assign(std::istreambuf_iterator<char>(in), {});
        }
        std::string error;
        auto save = parseRpgMakerSave(bytes, &error);
        if (!save) return fail(path + ": " + error);
        auto strings = [&](const char* key) {
            std::vector<std::string> out;
            if (const Value* list = args.get(key); list && list->isArray())
                for (const auto& v : list->arrayValue) if (v.isString() && out.size() < 200) out.push_back(v.stringValue);
            return out;
        };
        const auto gets = strings("get"), sets = strings("set");
        Value out = Value::object().set("format", Value::string(rpgMakerFormatName(save->format)));
        if (!sets.empty()) {
            if (!s.options.allowWrites) return fail("changing a save needs writes enabled; the user must start the server with --allow-writes");
            for (const auto& assignment : sets) {
                const auto eq = assignment.find('=');
                if (eq == std::string::npos) return fail("set " + assignment + ": write path=value");
                if (!setRpgMakerValue(*save, assignment.substr(0, eq), assignment.substr(eq + 1), &error))
                    return fail("set " + assignment + ": " + error + " (nothing was written)");
            }
            // The save itself, not a link to it, is replaced; the copy and the new file are
            // never written through a link someone left at their names.
            const std::string real = std::filesystem::canonical(path, ec).string();
            if (ec || real.empty()) return fail("cannot resolve " + path + " (nothing was written)");
            const std::string backup = real + ".bak", temp = real + ".wolfce-new";
            for (const auto& other : {backup, temp})
                if (std::filesystem::is_symlink(std::filesystem::symlink_status(other, ec))) std::filesystem::remove(other, ec);
            std::filesystem::copy_file(real, backup, std::filesystem::copy_options::overwrite_existing, ec);
            if (ec) return fail("cannot keep a copy as " + backup + " (nothing was written)");
            std::filesystem::remove(temp, ec);
            {
                std::ofstream o(temp, std::ios::binary | std::ios::trunc);
                o << writeRpgMakerSave(*save);
                if (!o) { std::filesystem::remove(temp, ec); return fail("cannot write " + path); }
            }
            std::filesystem::permissions(temp, std::filesystem::status(real, ec).permissions(), ec);
            std::filesystem::rename(temp, real, ec);
            if (ec) { std::filesystem::remove(temp, ec); return fail("cannot replace " + path); }
            out.set("changed", Value::number(static_cast<uint64_t>(sets.size()))).set("backup", Value::string(backup));
        }
        if (!gets.empty()) {
            Value values = Value::object();
            for (const auto& g : gets) {
                const Value* v = rpgMakerValue(*save, g);
                std::string text = v ? json::dump(*v) : "null";
                if (text.size() > 2000) text = text.substr(0, 2000) + "...";
                values.set(g, v ? Value::string(text) : Value());
            }
            out.set("values", std::move(values));
        }
        const auto sum = summarizeRpgMakerSave(*save);
        const std::string game = argString(args, "game");
        const auto names = rpgMakerGameNames(game.empty() ? path : game);
        auto named = [](Value item, const std::vector<std::string>* list, int id) {
            const std::string n = list ? rpgMakerName(*list, id) : std::string();
            if (!n.empty()) item.set("name", Value::string(n.substr(0, 200)));
            return item;
        };
        if (names && !names->title.empty()) out.set("game", Value::string(names->title.substr(0, 200)));
        if (sum.gold) out.set("gold", Value::number(*sum.gold));
        Value actors = Value::array();
        for (size_t i = 0; i < sum.actors.size() && i < 20; ++i) {
            const auto& a = sum.actors[i];
            actors.push(Value::object().set("id", Value::number(a.id)).set("name", Value::string(a.name.substr(0, 200)))
                                       .set("level", Value::number(a.level)).set("hp", Value::number(a.hp)).set("mp", Value::number(a.mp))
                                       .set("path", Value::string("actors._data." + std::to_string(a.id))));
        }
        out.set("actors", std::move(actors));
        auto counts = [&](const char* key, const char* base, const std::vector<std::pair<int, int64_t>>& list, const std::vector<std::string>* n) {
            Value items = Value::array();
            for (size_t i = 0; i < list.size() && i < 100; ++i)
                items.push(named(Value::object().set("id", Value::number(list[i].first)).set("count", Value::number(list[i].second))
                                                .set("path", Value::string(std::string(base) + "." + std::to_string(list[i].first))), n, list[i].first));
            out.set(key, std::move(items));
        };
        counts("items", "party._items", sum.items, names ? &names->items : nullptr);
        counts("weapons", "party._weapons", sum.weapons, names ? &names->weapons : nullptr);
        counts("armors", "party._armors", sum.armors, names ? &names->armors : nullptr);
        Value vars = Value::array();
        for (size_t i = 0; i < sum.variables.size() && i < 200; ++i)
            vars.push(named(Value::object().set("id", Value::number(sum.variables[i].first)).set("value", Value::string(sum.variables[i].second.substr(0, 200))),
                            names ? &names->variables : nullptr, sum.variables[i].first));
        out.set("variables", std::move(vars)).set("variables_set", Value::number(static_cast<uint64_t>(sum.variables.size())));
        Value sw = Value::array();
        for (size_t i = 0; i < sum.switchesOn.size() && i < 200; ++i)
            sw.push(named(Value::object().set("id", Value::number(sum.switchesOn[i])), names ? &names->switches : nullptr, sum.switchesOn[i]));
        out.set("switches_on", std::move(sw)).set("paths", Value::string("variables._data.<id>, switches._data.<id>, party._items.<id>"));
        return ok(std::move(out));
    }
    // Needs no game: the guide is the same for every one.
    if (name == "modding_guide") {
        const std::string wanted = argString(args, "section");
        if (wanted.empty()) {
            Value list = Value::array();
            for (const auto& section : moddingGuide())
                list.push(Value::object().set("section", Value::string(section.id)).set("title", Value::string(section.title)));
            return ok(Value::object().set("sections", list));
        }
        const GuideSection* found = guideSectionForEngine(wanted);
        for (const auto& section : moddingGuide())
            if (section.id == wanted) found = &section;
        if (!found) return fail("no section '" + wanted + "'; call modding_guide without a section for the list");
        return ok(Value::object().set("title", Value::string(found->title)).set("text", Value::string(found->markdown)));
    }

    if (name == "list_processes") {
        std::string filter = argString(args, "filter");
        std::transform(filter.begin(), filter.end(), filter.begin(), [](unsigned char c) { return std::tolower(c); });
        struct Row { pid_t pid; std::string name; uint64_t rss; };
        std::vector<Row> rows;
        const uid_t me = geteuid();
        for (const auto& p : os::LinuxProcessEnumerator().list()) {
            struct stat st{};
            if (::stat(("/proc/" + std::to_string(p.pid)).c_str(), &st) != 0 || st.st_uid != me) continue;
            if (p.pid == getpid()) continue;
            std::string lower = p.name;
            std::transform(lower.begin(), lower.end(), lower.begin(), [](unsigned char c) { return std::tolower(c); });
            if (!filter.empty() && lower.find(filter) == std::string::npos) continue;
            const uint64_t rss = residentBytes(p.pid);
            if (rss == 0) continue;
            rows.push_back({p.pid, p.name, rss});
        }
        std::sort(rows.begin(), rows.end(), [](const Row& a, const Row& b) { return a.rss > b.rss; });
        Value list = Value::array();
        for (size_t i = 0; i < rows.size() && i < 30; ++i)
            list.push(Value::object().set("pid", Value::number(static_cast<int64_t>(rows[i].pid)))
                          .set("name", Value::string(rows[i].name))
                          .set("memory_mb", Value::number(static_cast<uint64_t>(rows[i].rss >> 20))));
        return ok(Value::object().set("processes", list).set("shown", Value::number(static_cast<uint64_t>(list.arrayValue.size())))
                                 .set("total", Value::number(static_cast<uint64_t>(rows.size()))));
    }

    if (name == "attach") {
        const std::string target = argString(args, "target");
        if (target.empty()) return fail("target is required");
        pid_t pid = 0;
        if (std::all_of(target.begin(), target.end(), [](unsigned char c) { return std::isdigit(c); })) {
            if (target.size() > 10 || std::stoll(target) > std::numeric_limits<pid_t>::max())
                return fail("process " + target + " is not running");
            pid = static_cast<pid_t>(std::stoll(target));
        } else {
            std::vector<ProcessInfo> matches;
            for (const auto& p : os::LinuxProcessEnumerator().list())
                if (p.name == target || std::filesystem::path(p.path).filename() == target) matches.push_back(p);
            if (matches.empty()) return fail("no process named '" + target + "'; use list_processes");
            if (matches.size() > 1) {
                std::string pids;
                for (const auto& p : matches) pids += (pids.empty() ? "" : ", ") + std::to_string(p.pid);
                return fail("several processes are named '" + target + "' (PIDs " + pids + "); attach by PID");
            }
            pid = matches.front().pid;
        }
        if (pid <= 0 || ::kill(pid, 0) != 0) return fail("process " + std::to_string(pid) + " is not running");
        auto process = std::make_unique<os::LinuxProcessHandle>(pid);
        if (auto problem = memoryAccessProblem(*process)) return fail("cannot read this process: " + *problem);
        const bool sameProcess = s.pid == pid;
        std::vector<std::string> stuck;   // scripts left in the previous target
        if (s.process) stuck = s.disableAll();   // never leave a previous target patched
        s.process = std::move(process);
        s.pid = pid;
        s.modules = s.process->modules();
        s.symbols.reset();
        s.result.reset();
        s.undo.reset();
        s.finder.reset();
        if (!sameProcess) { s.records.clear(); s.paths.clear(); }
        std::string procName;
        for (const auto& p : os::LinuxProcessEnumerator().list()) if (p.pid == pid) procName = p.name;
        s.processName = procName.empty() ? std::to_string(pid) : procName;
        Value attached = Value::object().set("attached", Value::string(s.processName))
                                        .set("pid", Value::number(static_cast<int64_t>(pid)))
                                        .set("kind", Value::string(probeTarget(pid).summary()));
        if (!stuck.empty()) {
            std::string list;
            for (const auto& failure : stuck) list += (list.empty() ? "" : "; ") + failure;
            attached.set("warning", Value::string("scripts still enabled in the previous process: " + list));
        }
        return ok(attached);
    }

    return std::nullopt;
}

// Target information, scans, their results, reading, writing and disassembly.
std::optional<AgentToolResult> AgentSession::callMemoryTool(Call& call) {
    State& s = call.s;
    const std::string& name = call.name;
    const json::Value& args = call.args;
    auto needAddress = [&] { return call.needAddress(); };
    auto needType = [&] { return call.needType(); };
    auto unlocked = [&](auto&& work) { return call.unlocked(std::forward<decltype(work)>(work)); };
    if (name == "target_info") {
        const auto description = s.process->targetDescription();
        Value out = Value::object().set("name", Value::string(s.processName))
            .set("pid", Value::number(static_cast<int64_t>(s.pid)))
            .set("kind", Value::string(probeTarget(s.pid).summary()))
            .set("architecture", Value::string(cpuArchitectureName(description.program.architecture)))
            .set("pointer_bytes", Value::number(static_cast<int64_t>(description.program.pointerWidth)))
            .set("modules", Value::number(static_cast<uint64_t>(s.modules.size())));
        if (!s.modules.empty())
            out.set("main_module", Value::string(s.modules.front().name + " at " + hex(s.modules.front().base)));
        return ok(out);
    }

    if (name == "hunt_value") {
        const std::string action = argString(args, "action");
        const std::string value = argString(args, "value"), change = argString(args, "change");
        std::expected<size_t, std::string> counted = size_t(0);
        if (action == "start") {
            if (auto problem = memoryAccessProblem(*s.process)) return fail("cannot read this process: " + *problem);
            s.finder = std::make_unique<ValueFinder>(*s.process);
            counted = unlocked([&] { return s.finder->start(value); });
        } else if (!s.finder || !s.finder->started()) {
            return fail("no search yet; call hunt_value with action start and the value the user sees");
        } else if (action == "refine") {
            if (!value.empty()) counted = unlocked([&] { return s.finder->refine(value); });
            else if (change == "increased") counted = unlocked([&] { return s.finder->refine(ScanCompare::Increased); });
            else if (change == "decreased") counted = unlocked([&] { return s.finder->refine(ScanCompare::Decreased); });
            else if (change == "unchanged") counted = unlocked([&] { return s.finder->refine(ScanCompare::Unchanged); });
            else if (change == "changed") counted = unlocked([&] { return s.finder->refine(ScanCompare::Changed); });
            else return fail("refine needs the new value or a change (increased, decreased, unchanged, changed)");
        } else if (action == "undo") {
            if (!s.finder->undo()) return fail("nothing to undo");
        } else if (action != "status") {
            return fail("action is start, refine, undo or status");
        }
        if (!counted) return fail(counted.error());
        const size_t limit = static_cast<size_t>(std::clamp<int64_t>(args.getInt("limit").value_or(10), 1, 50));
        Value list = Value::array();
        for (const auto& found : s.finder->candidates(limit)) {
            Value item = Value::object().set("address", Value::string(hex(found.address)))
                                        .set("type", Value::string(typeKeyword(found.type)))
                                        .set("value", Value::string(found.value));
            if (auto where = s.location(found.address); !where.empty()) item.set("location", Value::string(where));
            list.push(std::move(item));
        }
        return ok(Value::object().set("count", Value::number(static_cast<uint64_t>(s.finder->count())))
                                 .set("steps", Value::number(static_cast<uint64_t>(s.finder->steps())))
                                 .set("candidates", std::move(list))
                                 .set("next_step", Value::string(s.finder->nextStep())));
    }

    if (name == "first_scan" || name == "next_scan") {
        const bool first = name == "first_scan";
        if (!first && !s.result) return fail("no scan yet; call first_scan");
        ValueType type = s.scanType;
        if (first) {
            auto parsed = parseValueType(argString(args, "type"));
            if (!parsed || std::find(kTypes.begin(), kTypes.end(), argString(args, "type")) == kTypes.end())
                return fail("type must be one of byte, i16, i32, i64, float, double, string, aob");
            type = *parsed;
        }
        const std::string compareText = argString(args, "compare").empty() ? "exact" : argString(args, "compare");
        auto compare = parseCompare(compareText);
        if (!compare) return fail("unknown compare '" + compareText + "'");
        const bool firstOnly = *compare == ScanCompare::Unknown;
        const bool nextOnly = comparisonNeedsPrevious(*compare);
        if (first && nextOnly) return fail("compare " + compareText + " needs an earlier scan; use next_scan");
        if (!first && firstOnly) return fail("compare unknown starts a scan; use first_scan");
        // The scanner compares text and byte patterns only for equality: other
        // compares would be ignored (first scan) or drop every result.
        if (type == ValueType::String || type == ValueType::ByteArray) {
            const bool supported = *compare == ScanCompare::Exact ||
                (!first && (*compare == ScanCompare::Changed || *compare == ScanCompare::Unchanged ||
                            *compare == ScanCompare::SameAsFirst));
            if (!supported)
                return fail(first ? "string and aob scans start with compare exact"
                                  : "string and aob scans support exact, changed, unchanged and same_as_first");
        }
        ScanConfig config;
        config.valueType = type;
        config.compareType = *compare;
        config.alignment = alignmentFor(type);
        config.writableMatch = ProtMatch::Yes;
        const std::string value = argString(args, "value");
        if (comparisonTakesValue(*compare)) {
            if (value.empty()) return fail("compare " + compareText + " needs a value");
            if (auto error = setScanValue(config, value, argString(args, "value2"))) return fail(*error);
        }
        if ((type == ValueType::String || type == ValueType::ByteArray) && !comparisonTakesValue(*compare))
            return fail("string and aob scans need an exact value");
        if (first) {
            if (auto problem = memoryAccessProblem(*s.process)) return fail("cannot read this process: " + *problem);
            auto scanned = std::make_unique<ScanResult>(unlocked([&] { return s.scanner.firstScan(*s.process, config); }));
            if (scanned->hasWriteError()) return fail("the scan results could not be stored: " + scanned->writeErrorReason());
            s.undo.reset();
            s.result = std::move(scanned);
            s.scanType = type;
            s.scanValueSize = type == ValueType::String ? value.size() : std::max<size_t>(1, s.result->valueSize());
        } else {
            auto narrowed = std::make_unique<ScanResult>(
                unlocked([&] { return s.scanner.nextScan(*s.process, config, *s.result); }));
            if (narrowed->hasWriteError()) return fail("the scan results could not be stored: " + narrowed->writeErrorReason());
            s.undo = std::move(s.result);
            s.result = std::move(narrowed);
        }
        const size_t count = s.result->count();
        const char* hint = count == 0 ? "Nothing matched. Check the type (float vs i32) or undo_scan."
                         : count == 1 ? "One candidate: confirm it with read or a test write, then add_record."
                         : count <= 10 ? "Few candidates: confirm one by changing the value in the game and reading them."
                                       : "Ask the user to change the value in the game, then call next_scan.";
        return ok(s.scanSummary(hint));
    }

    if (name == "find_together") {
        const std::string typeText = argString(args, "type").empty() ? "i32" : argString(args, "type");
        const size_t size = typeText == "i16" ? 2 : typeText == "i32" || typeText == "float" ? 4
                          : typeText == "i64" || typeText == "double" ? 8 : 0;
        if (!size) return fail("type must be one of i32, i16, i64, float, double");
        std::vector<std::string> values;
        {
            std::string token;
            for (char c : argString(args, "values") + " ") {
                if (c == ' ' || c == ',' || c == ';' || c == '/' || c == '\t') { if (!token.empty()) values.push_back(token); token.clear(); }
                else token += c;
            }
        }
        if (values.size() < 2 || values.size() > 8) return fail("values needs 2 to 8 numbers, for example \"402 954\"");
        if (auto problem = memoryAccessProblem(*s.process)) return fail("cannot read this process: " + *problem);
        // In the order given, then the other way round (a game may keep the maximum first).
        for (int reversed = 0; reversed < 2; ++reversed) {
            std::string expression;
            for (size_t i = 0; i < values.size(); ++i) {
                const std::string& v = reversed ? values[values.size() - 1 - i] : values[i];
                expression += (i ? ";" : "") + typeText + ":" + v + "@" + std::to_string(i * size);
            }
            ScanConfig config;
            config.valueType = ValueType::Grouped;
            config.compareType = ScanCompare::Exact;
            config.alignment = std::min<size_t>(size, 4);
            config.writableMatch = ProtMatch::Yes;
            std::string error;
            if (!config.parseGrouped(expression, &error)) return fail("values are not " + typeText + " numbers: " + error);
            ScanResult found = unlocked([&] { return s.scanner.firstScan(*s.process, config); });
            if (found.hasWriteError()) return fail("the scan results could not be stored: " + found.writeErrorReason());
            const size_t count = found.count();
            if (count == 0 && !reversed) continue;
            Value list = Value::array();
            for (size_t i = 0; i < count && i < 10; ++i) {
                const uintptr_t at = found.address(i);
                Value item = Value::object().set("address", Value::string(hex(at)));
                if (auto where = s.location(at); !where.empty()) item.set("location", Value::string(where));
                list.push(std::move(item));
            }
            Value out = Value::object().set("count", Value::number(static_cast<uint64_t>(count))).set("candidates", list);
            if (count && reversed) out.set("reversed", Value::boolean(true));
            const std::string step = std::to_string(size);
            out.set("next", Value::string(
                count == 0 ? "Not next to each other in this game. Use first_scan and next_scan for one of them."
              : std::string("Each address holds the ") + (reversed ? "last" : "first") + " number, the next one is " + step +
                " bytes further. " + (count == 1 ? "One place: confirm with read, then add_record."
                                                 : "Several places: let the user change one number and read them again.")));
            return ok(std::move(out));
        }
    }

    if (name == "undo_scan") {
        if (!s.undo) return fail("nothing to undo");
        s.result = std::move(s.undo);
        return ok(s.scanSummary(nullptr));
    }

    if (name == "scan_results") {
        if (!s.result) return fail("no scan yet; call first_scan");
        const int64_t offset = std::max<int64_t>(0, args.getInt("offset").value_or(0));
        const int64_t limit = std::clamp<int64_t>(args.getInt("limit").value_or(20), 1, kMaxCandidates);
        return ok(Value::object().set("count", Value::number(static_cast<uint64_t>(s.result->count())))
                                 .set("offset", Value::number(offset))
                                 .set("candidates", s.candidates(static_cast<size_t>(offset), static_cast<size_t>(limit))));
    }


    if (name == "read") {
        auto address = needAddress();
        if (!address) return fail("cannot resolve address '" + argString(args, "address") + "'");
        auto type = needType();
        if (!type) return fail("type must be one of byte, i16, i32, i64, float, double, string, aob");
        const size_t size = static_cast<size_t>(std::clamp<int64_t>(args.getInt("size").value_or(32), 1, kMaxReadBytes));
        auto value = readTypedValue(*s.process, *address, *type, s.ioOptions(*address, *type, size));
        if (!value) return fail("read failed: " + value.error());
        Value out = Value::object().set("address", Value::string(hex(*address)));
        if (auto where = s.location(*address); !where.empty()) out.set("location", Value::string(where));
        return ok(out.set("value", Value::string(*value)));
    }

    if (name == "console_ram" || name == "console_scan" || name == "console_read" || name == "console_write" || name == "console_cheat") {
        auto consoleHex = [](uint64_t value) {
            char text[24];
            std::snprintf(text, sizeof(text), "0x%llX", static_cast<unsigned long long>(value));
            return std::string(text);
        };
        auto parseHexAddress = [](std::string text) -> std::optional<uint64_t> {
            if (text.rfind("0x", 0) == 0 || text.rfind("0X", 0) == 0) text = text.substr(2);
            if (text.empty() || text.size() > 16 || !std::all_of(text.begin(), text.end(), [](unsigned char ch) { return std::isxdigit(ch); })) return std::nullopt;
            return std::stoull(text, nullptr, 16);
        };
        if (s.consoleRamPid != s.pid) { s.consoleRam.clear(); s.consoleHits.clear(); s.consoleRamPid = s.pid; }
        if (name == "console_ram") {
            const std::string console = argString(args, "console");
            if (!console.empty()) {
                // Placed by hand: one console address and the emulator's address that holds it.
                const auto at = parseHexAddress(argString(args, "console_address")), host = parseHexAddress(argString(args, "host_address"));
                if (!at || !host) return fail("to place by hand give console, console_address and host_address (both in hex)");
                auto placed = placeConsoleRam(*s.process, console, *at, static_cast<uintptr_t>(*host), -1);
                if (!placed) return fail(placed.error());
                s.consoleRam.assign(1, std::move(*placed));
            } else {
                auto found = os::findConsoleRam(*s.process);
                if (!found) return fail(found.error() + " (to place it by hand: first_scan the emulator for a value, then console_ram with console, console_address and host_address)");
                s.consoleRam = std::move(*found);
            }
            s.consoleHits.clear();
            Value regions = Value::array();
            for (const auto& ram : s.consoleRam)
                regions.push(Value::object().set("console", Value::string(ram.console)).set("region", Value::string(ram.region))
                                            .set("console_address", Value::string(consoleHex(ram.consoleBase)))
                                            .set("size", Value::number(static_cast<uint64_t>(ram.size))).set("source", Value::string(ram.source.substr(0, 120)))
                                            .set("big_endian", Value::boolean(ram.bigEndianConsole)));
            return ok(Value::object().set("regions", std::move(regions))
                                     .set("next_step", Value::string("console_scan the value the user sees (it searches the first region; console_read and console_write take an address of any region)")));
        }
        if (s.consoleRam.empty()) return fail("call console_ram first");
        const ConsoleRam& ram = s.consoleRam.front();
        auto sizeOf = [&](const std::string& type) -> size_t {
            return type.empty() || type == "u16" ? 2 : type == "u8" ? 1 : type == "u32" ? 4 : type == "u64" ? 8 : 0;
        };
        if (name == "console_scan") {
            std::string type = argString(args, "type");
            if (type.empty()) type = "u16";
            const auto query = parseConsoleScanQuery(type, argString(args, "value"));
            if (!query) return fail(query.error());
            const bool next = args.getBool("next").value_or(false);
            if (next && s.consoleHits.empty()) return fail("no earlier console_scan to narrow");
            if (next && s.consoleHitSize != query->length) return fail("narrow with the type of the first console_scan");
            s.consoleHits = scanConsoleRam(*s.process, ram, *query, next ? &s.consoleHits : nullptr, 100000);
            s.consoleHitSize = query->length;
            Value list = Value::array();
            for (size_t i = 0; i < s.consoleHits.size() && i < 50; ++i) list.push(Value::string(consoleHex(s.consoleHits[i])));
            return ok(Value::object().set("console", Value::string(ram.console)).set("count", Value::number(static_cast<uint64_t>(s.consoleHits.size())))
                                     .set("addresses", std::move(list))
                                     .set("next_step", Value::string(s.consoleHits.size() > 1
                                              ? "ask the user to change the value in the game, then console_scan the new value with next true"
                                              : s.consoleHits.size() == 1 ? "console_read it, or console_write it to check that the game shows the change"
                                                                          : "nothing holds that value: try another type (u8, u16, u32)")));
        }
        if (name == "console_cheat") {
            const auto writes = parseConsoleCheat(ram.console, argString(args, "code"));
            if (!writes) return fail(writes.error());
            const bool apply = args.getBool("apply").value_or(false);
            if (apply && !s.options.allowWrites) return fail("writes are disabled; the user must start the server with --allow-writes");
            Value list = Value::array();
            size_t written = 0;
            for (const auto& w : *writes) {
                Value entry = Value::object().set("address", Value::string(consoleHex(w.address))).set("value", Value::string(consoleHex(w.value)))
                                             .set("bytes", Value::number(static_cast<uint64_t>(w.size)));
                const ConsoleRam& target = consoleRamAt(s.consoleRam, w.address);   // a 32X game: its SDRAM or the 68K RAM
                const bool inRam = target.hostAddress(w.address, w.size).has_value();
                if (!inRam) entry.set("outside_ram", Value::boolean(true));
                bool holds = true;
                if (w.when) {
                    entry.set("when", Value::string(w.when->text()));
                    const auto current = consoleRamAt(s.consoleRam, w.when->address).readValue(*s.process, w.when->address, w.when->size);
                    holds = current && w.when->holds(*current);
                    entry.set("holds_now", Value::boolean(holds));
                }
                if (apply && inRam && holds) {
                    const bool done = target.writeValue(*s.process, w.address, w.size, w.value);
                    entry.set("written", Value::boolean(done));
                    written += done ? 1 : 0;
                }
                list.push(std::move(entry));
            }
            Value out = Value::object().set("console", Value::string(ram.console)).set("writes", std::move(list));
            if (apply) out.set("written", Value::number(static_cast<uint64_t>(written)));
            else out.set("next_step", Value::string("apply true writes it once; to keep it, write it again or add it in Wolf CE's Console RAM window"));
            return ok(out);
        }
        const auto address = parseHexAddress(argString(args, "address"));
        const size_t size = sizeOf(argString(args, "type"));
        if (!address) return fail("address must be a console address in hex");
        if (!size) return fail("type must be u8, u16, u32 or u64");
        const ConsoleRam& here = consoleRamAt(s.consoleRam, *address);   // a 32X game: its SDRAM or the 68K RAM
        const uint64_t at = canonicalConsoleAddress(here.console, *address);
        if (name == "console_write") {
            if (!s.options.allowWrites) return fail("writes are disabled; the user must start the server with --allow-writes");
            const auto query = parseConsoleScanQuery(argString(args, "type").empty() ? "u16" : argString(args, "type"), argString(args, "value"));
            if (!query) return fail(query.error());
            if (!here.writeValue(*s.process, at, size, query->value)) return fail("cannot write " + consoleHex(at) + ": outside the console's RAM, or not aligned");
        }
        const auto value = here.readValue(*s.process, at, size);
        if (!value) return fail("cannot read " + consoleHex(at) + ": outside the console's RAM, or not aligned");
        return ok(Value::object().set("address", Value::string(consoleHex(at))).set("value", Value::number(static_cast<uint64_t>(*value)))
                                 .set("hex", Value::string(consoleHex(*value))));
    }

    if (name == "re_engine_classes") {
        // The database is 25 MiB for a large game: read once per process, then kept.
        static std::mutex cacheMutex;
        static std::optional<ReTypeDatabase> cached;
        static pid_t cachedPid = 0;
        static uintptr_t cachedAt = 0;
        std::lock_guard cacheLock(cacheMutex);
        if (!cached || cachedPid != s.pid) {
            uintptr_t at = 0;
            auto opened = openReTypeDatabase(*s.process, &at);
            if (!opened) return fail(opened.error() + " (an RE Engine game, format version 71?)");
            cached = std::move(*opened);
            cachedPid = s.pid;
            cachedAt = at;
        }
        const ReTypeDatabase& db = *cached;
        return ok(reEngineClassesSummary(db, argString(args, "find"), argString(args, "class"),
                                         static_cast<size_t>(std::clamp<int64_t>(args.getInt("limit").value_or(40), 1, 200)))
                      .set("database", Value::string(hex(cachedAt))));
    }

    if (name == "rtti_class") {
        auto address = needAddress();
        if (!address) return fail("cannot resolve address '" + argString(args, "address") + "'");
        RttiReader reader(*s.process);
        auto cls = reader.classOf(*address);
        if (!cls) return fail("no RTTI at " + hex(*address) + ": not an object with virtual functions");
        Value bases = Value::array();
        for (const auto& base : cls->bases) bases.push(Value::string(base));
        Value out = Value::object().set("address", Value::string(hex(*address))).set("class", Value::string(cls->name))
                                   .set("bases", std::move(bases)).set("vtable", Value::string(hex(cls->vtable)));
        const size_t width = s.process->pointerWidth() == 4 ? 4 : 8;
        const size_t fields = static_cast<size_t>(std::clamp<int64_t>(args.getInt("fields").value_or(0), 0, 4096));
        Value pointers = Value::array();
        for (size_t at = width; at < fields && pointers.arrayValue.size() < 64; at += width) {
            uint64_t value = 0;
            auto read = s.process->read(*address + at, &value, width);
            if (!read || *read != width || !value) continue;
            if (auto field = reader.classOf(static_cast<uintptr_t>(value)))
                pointers.push(Value::object().set("offset", Value::string(hex(at))).set("address", Value::string(hex(value)))
                                             .set("class", Value::string(field->name)));
        }
        if (fields) out.set("pointers", std::move(pointers));
        return ok(out);
    }

    if (name == "rtti_classes" || name == "rtti_objects" || name == "rtti_find_value") {
        const auto ranges = unrealModuleRanges(*s.process);
        if (ranges.empty()) return fail("the game's program was not found among its mappings");
        const auto all = listRttiClasses(*s.process, ranges);
        if (all.empty()) {
            // REDengine 4 (Cyberpunk 2077): the names are in the game's script file.
            for (const auto& module : s.process->modules()) {
                if (module.path.empty() || module.path[0] != '/') continue;
                const std::string file = redscriptsFileNear(module.path);
                if (file.empty()) continue;
                if (name == "rtti_find_value")
                    return fail("this game's classes come from its script file (" + file + "): use rtti_objects with the class "
                                "name, which lists its objects with the values of their number fields, or find the value with a scan");
                const auto bundle = readRedscriptsFile(file);
                if (!bundle) return fail(file + ": " + bundle.error());
                if (name == "rtti_objects") {
                    // REDengine 4: the objects by the engine's own layout (analysis/red4_types).
                    const RedscriptClass* exact = findRedscriptClass(*bundle, argString(args, "class"));
                    if (!exact) return fail("no class of that name in " + file + "; call rtti_classes with find");
                    auto layout = readRed4ClassLayout(*s.process, *bundle, exact->name);
                    if (!layout) return fail(exact->name + ": " + layout.error());
                    const size_t limit = static_cast<size_t>(std::clamp<int64_t>(args.getInt("limit").value_or(20), 1, 200));
                    const auto found = findRed4Objects(*s.process, layout->classAddress, ranges, limit);
                    Value objects = Value::array();
                    size_t live = 0, withValues = 0;
                    for (const auto& object : found.objects) {
                        live += object.live ? 1 : 0;
                        Value entry = Value::object().set("address", Value::string(hex(object.address))).set("live", Value::boolean(object.live))
                                                     .set("values_at", Value::string(hex(object.holder)));
                        // The number fields of the first three objects that have values.
                        if (object.holder && withValues++ < 3) {
                            Value values = Value::array();
                            for (const auto& field : layout->fields) {
                                if (values.arrayValue.size() >= 40) break;
                                if (field.type != "Float" && field.type != "Int32" && field.type != "Uint32" && field.type != "Bool") continue;
                                const uintptr_t at = red4FieldAddress(object, field.offset);
                                uint32_t raw = 0;
                                if (!at || s.process->read(at, &raw, 4).value_or(0) != 4) continue;
                                std::string text;
                                if (field.type == "Float") { float f; std::memcpy(&f, &raw, 4); char buffer[32]; std::snprintf(buffer, sizeof buffer, "%g", static_cast<double>(f)); text = buffer; }
                                else if (field.type == "Bool") text = std::to_string(raw & 0xFF);
                                else if (field.type == "Int32") text = std::to_string(static_cast<int32_t>(raw));
                                else text = std::to_string(raw);
                                values.push(Value::object().set("field", Value::string(field.name)).set("type", Value::string(field.type))
                                                           .set("offset", Value::string(hex(field.offset))).set("address", Value::string(hex(at)))
                                                           .set("value", Value::string(text)));
                            }
                            entry.set("values", std::move(values));
                        }
                        objects.push(std::move(entry));
                    }
                    return ok(Value::object().set("class", Value::string(layout->name)).set("source", Value::string(file))
                                  .set("objects", std::move(objects)).set("live", Value::number(static_cast<uint64_t>(live)))
                                  .set("places", Value::number(static_cast<uint64_t>(found.places)))
                                  .set("note", Value::string(found.objects.empty()
                                      ? "no object of this class now (is a save loaded?)"
                                      : "a live object points to itself; the others are the class's default object or not in use. "
                                        "A field's value is at values_at plus its offset")));
                }
                const size_t limit = static_cast<size_t>(std::clamp<int64_t>(args.getInt("limit").value_or(40), 1, 200));
                // One class by its whole name: with the game running, its fields' offsets too.
                std::optional<Red4ClassLayout> layout;
                if (const RedscriptClass* exact = findRedscriptClass(*bundle, argString(args, "find")); exact && !exact->fields.empty())
                    if (auto read = readRed4ClassLayout(*s.process, *bundle, exact->name)) layout = std::move(*read);
                return ok(redscriptClassesSummary(*bundle, argString(args, "find"), limit, layout ? &*layout : nullptr).set("source", Value::string(file)));
            }
            return fail("no classes with RTTI in the program (built without it, or not C++)");
        }
        auto lower = [](std::string text) {
            std::transform(text.begin(), text.end(), text.begin(), [](unsigned char c) { return char(std::tolower(c)); });
            return text;
        };
        if (name == "rtti_classes") {
            const std::string want = lower(argString(args, "find"));
            const size_t limit = static_cast<size_t>(std::clamp<int64_t>(args.getInt("limit").value_or(40), 1, 200));
            Value list = Value::array();
            size_t matching = 0;
            std::vector<const RttiClass*> ordered;
            for (const auto& cls : all)
                if (want.empty() || lower(cls.name).find(want) != std::string::npos) ordered.push_back(&cls);
            if (!want.empty())   // the shortest names first, before the templates that only mention the text
                std::stable_sort(ordered.begin(), ordered.end(), [](const RttiClass* a, const RttiClass* b) { return a->name.size() < b->name.size(); });
            for (const RttiClass* entry : ordered) {
                const RttiClass& cls = *entry;
                if (++matching > limit) continue;
                Value bases = Value::array();
                for (size_t i = 0; i < cls.bases.size() && i < 4; ++i) bases.push(Value::string(cls.bases[i]));
                list.push(Value::object().set("class", Value::string(cls.name.substr(0, 200))).set("vtable", Value::string(hex(cls.vtable)))
                                         .set("bases", std::move(bases)));
            }
            Value out = Value::object().set("classes", std::move(list)).set("matching", Value::number(static_cast<uint64_t>(matching)))
                                       .set("total", Value::number(static_cast<uint64_t>(all.size())));
            if (want.empty()) {
                // No text: the classes most likely to hold the player's state, by name.
                std::vector<std::string> names;
                for (const auto& cls : all) names.push_back(cls.name);
                Value likely = Value::array();
                for (size_t index : likelyCppPlayerClasses(names, 12)) likely.push(Value::string(all[index].name));
                out.set("likely_player_classes", std::move(likely));
            }
            return ok(out);
        }
        const std::string want = lower(argString(args, "class"));
        if (want.empty()) return fail("class is required");
        std::vector<const RttiClass*> matches;
        for (const auto& cls : all) if (lower(cls.name) == want) matches.push_back(&cls);
        if (matches.empty()) for (const auto& cls : all) if (lower(cls.name).find(want) != std::string::npos) matches.push_back(&cls);
        if (matches.empty()) return fail("no class named '" + argString(args, "class") + "' (see rtti_classes)");
        if (matches.size() > 1) {
            std::string names;
            for (size_t i = 0; i < matches.size() && i < 8; ++i) names += (i ? ", " : "") + matches[i]->name;
            return fail(std::to_string(matches.size()) + " classes contain that text; give the whole name: " + names);
        }
        if (name == "rtti_find_value") {
            const std::string value = argString(args, "value"), typeName = argString(args, "type");
            if (value.empty()) return fail("value is required");
            if (!typeName.empty() && !parseValueType(typeName)) return fail("type must be one of i32, float, double, i64, i16, byte");
            const RttiValueQuery query = rttiValueQuery(value, typeName);
            if (query.encodings.empty() && !query.roundedFloat) return fail("'" + value + "' is not a number of that type");
            const RttiObjectSet set = rttiObjectsOfClass(*s.process, all, *matches[0], ranges, 50);
            const auto& found = set.objects;
            const auto& statics = set.statics;
            if (found.empty()) return fail("no live object of " + matches[0]->name + " now");
            const size_t most = static_cast<size_t>(std::clamp<int64_t>(args.getInt("limit").value_or(40), 1, 200));
            auto placesOf = [&](const RttiValueQuery& what) {
            Value places = Value::array();
            for (const auto& hit : findValueInObjects(*s.process, found, what.encodings, 0x2000, 0x800, most, what.roundedFloat)) {
                std::string base;
                for (const auto& pointer : statics)
                    if (pointer.object == hit.object && !pointer.module.empty()) { base = "[" + pointer.module + "+" + hex(pointer.offset).substr(2) + "]"; break; }
                if (base.empty())
                    for (const auto& path : set.paths)
                        if (path.object == hit.object) { base = "[" + rttiPathText(path) + "]"; break; }
                const bool kept = !base.empty();
                if (!kept) base = hex(hit.object);
                const std::string path = hit.inner ? "[" + base + "+" + hex(hit.offset).substr(2) + "]+" + hex(hit.innerOffset).substr(2)
                                                   : base + "+" + hex(hit.offset).substr(2);
                Value place = Value::object().set("address", Value::string(hex(hit.address()))).set("type", Value::string(hit.type))
                                             .set("path", Value::string(path)).set("survives_restart", Value::boolean(kept));
                if (hit.inner) place.set("in_class", Value::string(hit.innerClass));
                places.push(std::move(place));
            }
            return places;
            };
            Value result = Value::object().set("class", Value::string(matches[0]->name))
                                          .set("objects_searched", Value::number(static_cast<uint64_t>(found.size())))
                                          .set("places", placesOf(query));
            if (set.fromDerived) result.set("from_derived_classes", Value::boolean(true));
            // The change itself, for a game that keeps a base and a change beside it.
            if (const std::string was = argString(args, "was"); !was.empty()) {
                const auto change = rttiValueChange(was, value);
                if (!change) return fail("was and value give no change to look for");
                result.set("change", Value::string(*change)).set("change_places", placesOf(rttiValueQuery(*change, typeName)));
            }
            return ok(std::move(result));
        }
        const size_t limit = static_cast<size_t>(std::clamp<int64_t>(args.getInt("limit").value_or(20), 1, 200));
        const RttiObjectSet set = rttiObjectsOfClass(*s.process, all, *matches[0], ranges, limit);
        const auto& objects = set.objects;
        Value list = Value::array();
        for (uintptr_t object : objects) list.push(Value::string(hex(object)));
        // Where the game keeps a pointer to an object: usable in add_record as
        // a path that survives a restart ("[game.exe+3D5DF38]+offset").
        Value kept = Value::array();
        size_t keptCount = 0;
        for (const auto& pointer : set.statics) {
            if (++keptCount > 40) break;
            kept.push(Value::object().set("object", Value::string(hex(pointer.object)))
                                     .set("pointer_at", Value::string(pointer.module.empty() ? hex(pointer.address)
                                                                                              : pointer.module + "+" + hex(pointer.offset).substr(2))));
        }
        // No direct pointer: "[game.exe+X]+Y" holds the object's address (a
        // holder the program points to keeps it), for add_record as a pointer.
        Value paths = Value::array();
        for (const auto& path : set.paths) {
            Value one = Value::object().set("object", Value::string(hex(path.object))).set("pointer_at", Value::string(rttiPathText(path)));
            if (!path.holderClass.empty()) one.set("holder_class", Value::string(path.holderClass));
            paths.push(std::move(one));
        }
        Value result = Value::object().set("class", Value::string(matches[0]->name)).set("vtable", Value::string(hex(matches[0]->vtable)))
                                      .set("objects", std::move(list)).set("static_pointers", std::move(kept))
                                      .set("more_may_exist", Value::boolean(objects.size() >= limit));
        if (!set.paths.empty()) result.set("pointer_paths", std::move(paths));
        if (set.fromDerived) {
            // The class has none of its own: each object's class, in the order of objects.
            Value classes = Value::array();
            for (const auto& className : set.classNames) classes.push(Value::string(className));
            result.set("from_derived_classes", Value::boolean(true)).set("object_classes", std::move(classes));
        }
        return ok(std::move(result));
    }

    if (name == "write") {
        if (!s.options.allowWrites)
            return fail("writes are disabled; the user must start the server with --allow-writes");
        auto address = needAddress();
        if (!address) return fail("cannot resolve address '" + argString(args, "address") + "'");
        auto type = needType();
        if (!type) return fail("type must be one of byte, i16, i32, i64, float, double, string, aob");
        const std::string value = argString(args, "value");
        if (value.empty()) return fail("value is required");
        auto written = writeTypedValue(*s.process, *address, *type, value, s.ioOptions(*address, *type, value.size()));
        if (!written) return fail("write failed: " + written.error());
        return ok(Value::object().set("address", Value::string(hex(*address)))
                                 .set("bytes", Value::number(static_cast<uint64_t>(*written)))
                                 .set("value_now", Value::string(s.readValue(*address, *type, value.size()))));
    }

    if (name == "disassemble") {
        auto address = needAddress();
        if (!address) return fail("cannot resolve address '" + argString(args, "address") + "'");
        const size_t count = static_cast<size_t>(std::clamp<int64_t>(args.getInt("count").value_or(12), 1, kMaxInstructions));
        auto arch = disassemblerArchFor(*s.process, *address);
        if (!arch) return fail(arch.error());
        std::vector<uint8_t> code(count * 15);
        auto got = s.process->read(*address, code.data(), code.size());
        if (!got || *got == 0) return fail("cannot read code at " + hex(*address));
        Disassembler disassembler(*arch);
        Value lines = Value::array();
        for (const auto& instruction : disassembler.disassemble(*address, {code.data(), *got}, count)) {
            Value line = Value::object().set("address", Value::string(hex(instruction.address)));
            std::string where = s.resolver().resolve(instruction.address);
            if (where.empty()) where = s.location(instruction.address);
            if (!where.empty()) line.set("location", Value::string(where));
            lines.push(line.set("text", Value::string(instruction.toString())));
        }
        return ok(Value::object().set("instructions", lines));
    }


    return std::nullopt;
}

// Find what writes or accesses an address, and comparing structures.
std::optional<AgentToolResult> AgentSession::callDebugTool(Call& call) {
    std::unique_lock<std::mutex>& lock = call.lock;
    State& s = call.s;
    const std::string& name = call.name;
    const json::Value& args = call.args;
    auto needAddress = [&] { return call.needAddress(); };
    if (name == "find_what_writes") {
        auto address = needAddress();
        if (!address) return fail("cannot resolve address '" + argString(args, "address") + "'");
        const int seconds = static_cast<int>(std::clamp<int64_t>(args.getInt("seconds").value_or(8), 1, kMaxWatchSeconds));
        const int size = static_cast<int>(args.getInt("size").value_or(4));
        if (size != 1 && size != 2 && size != 4 && size != 8) return fail("size must be 1, 2, 4 or 8");
        const bool writesOnly = !args.getBool("accesses").value_or(false);
        // Wine/Proton: watch the main thread only with a hardware register; stopping
        // the whole thread group or the software page guard would freeze the game.
        const bool wine = probeTarget(s.pid).wine;
        os::LinuxDebugger debugger;
        CodeFinder finder;
        // all_threads: the choice holds for this start only (CodeFinder reads it there).
        const bool allThreads = wine && (args.getBool("all_threads").value_or(false) || wineWatchAllThreads());
        const bool hadAll = wineWatchAllThreads();
        if (allThreads) setWineWatchAllThreads(true);
        const bool started = finder.start(*s.process, debugger, *address, writesOnly, size, /*software=*/false, /*singleThread=*/wine && !allThreads);
        if (allThreads && !hadAll) setWineWatchAllThreads(false);
        if (!started)
            return fail("could not watch the address: " +
                        targetOperationError(*s.process, TargetFeature::HardwareWatchpoint, finder.lastError()));
        // Let the freezer keep writing while the watch runs. Calls come one at
        // a time (MCP, the panel's worker), so nothing else uses the session.
        lock.unlock();
        // In short steps: a shutdown or a monitor that ended (an error, the
        // target exited) must not wait out the full time.
        const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(seconds);
        while (std::chrono::steady_clock::now() < until && finder.running() &&
               !(s.options.stopRequested && s.options.stopRequested()))
            std::this_thread::sleep_for(std::chrono::milliseconds(200));
        lock.lock();
        finder.stop();
        if (auto error = finder.lastError(); error && finder.results().empty())
            return fail("watching ended early: " + error.message());
        Value list = Value::array();
        bool pointerHint = false;
        for (const auto& hit : finder.results()) {
            // CodeFinder already recovered the store a hardware trap stopped
            // after, decoding with the hit's own architecture.
            const uintptr_t at = hit.instructionAddress;
            const std::string& text = hit.instructionText;
            Value item = Value::object().set("address", Value::string(hex(at)));
            std::string where = s.resolver().resolve(at);
            if (where.empty()) where = s.location(at);
            if (!where.empty()) item.set("location", Value::string(where));
            item.set("instruction", Value::string(text)).set("hits", Value::number(static_cast<uint64_t>(hit.hitCount)));
            // [reg+offset]: the pointer the game followed is the address minus the
            // offset, whatever the register holds after the instruction ran.
            if (auto memory = s.memoryOperand(at); memory && !memory->ripRelative && memory->indexReg.empty() && !memory->baseReg.empty()) {
                item.set("pointer", Value::string(hex(*address - static_cast<uintptr_t>(memory->disp))));
                item.set("offset", Value::string(memory->disp < 0 ? "-" + hex(static_cast<uint64_t>(-memory->disp)) : hex(static_cast<uint64_t>(memory->disp))));
                pointerHint = true;
            }
            list.push(std::move(item));
            if (list.arrayValue.size() >= 10) break;
        }
        Value out = Value::object().set("watched_seconds", Value::number(seconds)).set("instructions", list);
        if (list.arrayValue.empty())
            out.set("next", Value::string(std::string("Nothing ") + (writesOnly ? "wrote" : "touched") +
                " the address. Ask the user to make the value change, then watch again." +
                (wine && !allThreads ? " (Wine: only the main thread was watched. If the value did change, "
                                       "watch again with all_threads true.)" : "")));
        else
            out.set("next", Value::string(std::string("Pass the instruction address to aa_template to build an injection.") +
                (pointerHint ? " The value sits at pointer+offset: if the game moves it, pointer_scan it, or first_scan "
                               "type i64 for the pointer value to find where that pointer is kept." : "")));
        return ok(out);
    }

    if (name == "find_accessed_addresses") {
        if (!s.options.allowWrites)
            return fail("watching an instruction puts a breakpoint into the game's code; the user must start the "
                        "server with --allow-writes");
        auto address = needAddress();
        if (!address) return fail("cannot resolve address '" + argString(args, "address") + "'");
        const int seconds = static_cast<int>(std::clamp<int64_t>(args.getInt("seconds").value_or(4), 1, kMaxWatchSeconds));
        if (!s.memoryOperand(*address)) return fail("the instruction at " + hex(*address) + " does not access memory");
        lock.unlock();   // as in find_what_writes: frozen values stay frozen meanwhile
        auto stop = s.options.stopRequested;
        std::string watchError;
        auto accesses = findInstructionAccesses(*s.process, *address, 4096, seconds * 1000,
                                                [stop] { return stop && stop(); }, &watchError);
        lock.lock();
        if (!watchError.empty()) return fail("could not watch the instruction: " + watchError);
        Value list = Value::array();
        for (const auto& access : accesses) {
            Value item = Value::object().set("address", Value::string(hex(access.address)))
                                        .set("hits", Value::number(static_cast<int64_t>(access.hitCount)));
            if (auto where = s.location(access.address); !where.empty()) item.set("location", Value::string(where));
            list.push(std::move(item));
            if (list.arrayValue.size() >= 32) break;
        }
        Value out = Value::object().set("watched_seconds", Value::number(seconds)).set("addresses", list);
        out.set("next", Value::string(list.arrayValue.empty()
            ? "The instruction did not run. Ask the user to play so it runs, then watch again."
            : "Several addresses mean shared code. The structure starts at address minus the instruction's offset; "
              "compare_structures with the player's and the enemies' structures to find what tells them apart."));
        return ok(out);
    }

    if (name == "il2cpp_object") {
        if (!s.process) return fail("no process attached; call attach first");
        auto at = s.address(addressText(args.get("address") ? *args.get("address") : Value::string("")));
        if (!at) return fail("cannot resolve the address");
        auto bridge = il2cppBridgeFor(*s.process);
        if (!bridge) return fail(bridge.error());
        auto view = viewIl2CppObject(*s.process, (*bridge)->layout(), *at);
        if (!view) return fail(view.error());
        Value fields = Value::array();
        for (const auto& f : view->fields) {
            Value item = Value::object().set("name", Value::string(f.name)).set("offset", Value::string(hex(static_cast<uintptr_t>(f.offset))))
                                        .set("type", Value::string(f.typeName)).set("value", Value::string(f.value));
            if (f.reference) item.set("points_to", Value::string(hex(f.reference)));
            fields.push(std::move(item));
            if (fields.arrayValue.size() >= 80) break;
        }
        Value out = Value::object().set("address", Value::string(hex(view->address)))
                                   .set("class", Value::string(view->cls.fullName()))
                                   .set("in_game_files", Value::boolean(view->inLayout)).set("fields", fields);
        if (view->fields.size() > 80) out.set("more_fields", Value::number(static_cast<uint64_t>(view->fields.size() - 80)));
        out.set("next", Value::string(view->inLayout
            ? "Add a field with add_record at address + offset, or call il2cpp_object on a points_to address to follow it."
            : "The class was read from the object but is not in the game's files, so its fields are unknown."));
        return ok(out);
    }

    if (name == "unreal_classes" || name == "unreal_class") {
        if (!s.process) return fail("no process attached; call attach first");
        if (!s.unreal || s.unrealPid != s.pid) {
            s.unreal = findUnrealGlobalsInGame(*s.process);
            s.unrealPid = s.pid;
        }
        if (!s.unreal) return fail("no Unreal Engine name table and object list in this game (is it Unreal Engine 4 or 5, past its menus?)");
        UnrealReader reader(*s.process, s.unreal->names, s.unreal->objects, s.unreal->layout);
        if (name == "unreal_classes") {
            const std::string search = argString(args, "search");
            if (search.empty()) return fail("give part of a class name in search");
            Value list = Value::array();
            for (const auto& cls : reader.searchClasses(search, 30))
                list.push(Value::object().set("name", Value::string(cls.name)).set("full_name", Value::string(cls.fullName())));
            const bool none = list.arrayValue.empty();
            return ok(Value::object().set("objects_in_game", Value::number(static_cast<uint64_t>(std::max(0, s.unreal->objectCount))))
                                     .set("classes", list)
                                     .set("next", Value::string(none ? "Nothing matched; try a shorter or another word."
                                                                     : "Call unreal_class with a class name for its properties and live objects.")));
        }
        const std::string wanted = argString(args, "class");
        uintptr_t cls = 0;
        for (const auto& item : reader.findObjects(wanted, 50)) {
            const std::string& kind = item.className;
            if (kind == "ScriptStruct" || (kind.size() >= 5 && kind.compare(kind.size() - 5, 5, "Class") == 0)) { cls = item.address; break; }
        }
        if (!cls) return fail("no class named '" + wanted + "'; find it with unreal_classes");
        const auto properties = reader.properties(cls);
        Value props = Value::array();
        for (const auto& p : properties) {
            Value item = Value::object().set("name", Value::string(p.name)).set("owner", Value::string(p.owner))
                                        .set("offset", Value::string(hex(static_cast<uintptr_t>(p.offset))))
                                        .set("type", Value::string(p.type))
                                        .set("size", Value::number(static_cast<uint64_t>(std::max(0, p.elementSize * p.arrayDim))));
            if (p.bit >= 0) item.set("bit", Value::number(static_cast<uint64_t>(p.bit)));
            if (!p.inner.empty() || !p.target.empty()) item.set("holds", Value::string(p.displayType()));
            props.push(std::move(item));
            if (props.arrayValue.size() >= 120) break;
        }
        Value live = Value::array();
        for (const auto& object : reader.instances(cls, 10))
            live.push(Value::object().set("address", Value::string(hex(object.address))).set("name", Value::string(object.fullName())));
        Value out = Value::object().set("class", Value::string(wanted)).set("properties", props).set("live_objects", live);
        if (properties.size() > 120) out.set("more_properties", Value::number(static_cast<uint64_t>(properties.size() - 120)));
        out.set("next", Value::string(live.arrayValue.empty()
            ? "No live object of this class now; it may load later in the game."
            : "A property's address is a live object's address plus its offset: read it, or add_record it (a bool with a bit is that bit of the byte)."));
        return ok(out);
    }

    if (name == "game_profile") {
        if (!s.process) return fail("no process attached; call attach first");
        const auto profiles = allGameProfiles(defaultProfilesFolder());
        const GameProfile* p = matchGameProfile(profiles, *s.process);
        if (!p) return ok(Value::object().set("profile", Value())
                                         .set("next", Value::string("No profile for this game. find_appearance (Unity IL2CPP, Unreal) "
                                                                    "or spot_look_change (any game) still work.")));
        Value tools = Value::array();
        for (const auto& tool : p->tools) tools.push(Value::string(tool.name + " (" + tool.kind + ")"));
        Value looks = Value::array();
        for (const auto& look : p->looks) looks.push(Value::string(look.part + ": " + look.className + "." + look.field));
        Value out = Value::object().set("game", Value::string(p->name)).set("engine", Value::string(p->engine))
                                   .set("tested", Value::boolean(p->tested()))
                                   .set("where_to_change", Value::string(p->whereToChange))
                                   .set("finder", Value::string(p->finder)).set("tools", tools).set("looks", looks);
        if (p->hasAntiCheat()) out.set("anti_cheat_warning", Value::string(antiCheatWarning(*p)));
        return ok(out);
    }

    if (name == "spot_look_change") {
        if (!s.process) return fail("no process attached; call attach first");
        const std::string action = argString(args, "action");
        if (!s.lookChanges || s.lookChangesPid != s.pid || action == "start") {
            s.lookChanges = std::make_unique<LookChangeFinder>(*s.process);
            s.lookChangesPid = s.pid;
        }
        auto& finder = *s.lookChanges;
        std::expected<size_t, std::string> left;
        if (action == "start") {
            auto started = finder.start();
            if (!started) return fail(started.error());
            left = size_t(0);
        } else if (action == "nothing") left = finder.unchanged();
        else if (action == "changed") left = finder.changed();
        else if (action == "back") left = finder.changedBack();
        else return fail("action must be start, nothing, changed or back");
        if (!left) return fail(left.error());
        s.looks.clear();
        s.looksPid = s.pid;
        Value list = Value::array();
        for (const auto& change : finder.candidates(20)) {
            list.push(Value::object().set("index", Value::number(static_cast<uint64_t>(s.looks.size())))
                                     .set("kind", Value::string(change.field.name))
                                     .set("value", Value::string(change.field.value))
                                     .set("at_start", Value::string(change.first))
                                     .set("changes", Value::number(static_cast<uint64_t>(change.changes)))
                                     .set("address", Value::string(hex(change.field.address))));
            s.looks.push_back(change.field);
        }
        return ok(Value::object().set("places_left", Value::number(static_cast<uint64_t>(finder.count())))
                                 .set("places", list).set("next", Value::string(finder.nextStep())));
    }

    if (name == "find_appearance" || name == "set_appearance") {
        if (!s.process) return fail("no process attached; call attach first");
        if (s.looksPid != s.pid) { s.looks.clear(); s.looksPid = s.pid; }
        auto shapeText = [](const LookField& f) -> std::string {
            const char* element = f.type == ValueType::Byte ? "bytes 0-255" : "floats";
            switch (f.shape) {
                case LookShape::Color: case LookShape::Color32: case LookShape::ColorBgra:
                    return std::string("color r, g, b, a (") + element + ")";
                case LookShape::Vector: return "vector x, y, z";
                default: return valueTypeName(f.type);
            }
        };
        if (name == "set_appearance") {
            if (!s.options.allowWrites)
                return fail("writes are disabled; the user must start the server with --allow-writes");
            const int64_t index = args.getInt("index").value_or(-1);
            if (index < 0 || static_cast<size_t>(index) >= s.looks.size())
                return fail(s.looks.empty() ? "call find_appearance first" : "no look field with that index");
            const auto& field = s.looks[static_cast<size_t>(index)];
            if (auto written = writeLookValue(*s.process, field, argString(args, "value")); !written)
                return fail("not written: " + written.error());
            auto now = readLookValue(*s.process, field);
            return ok(Value::object().set("field", Value::string(field.description()))
                                     .set("address", Value::string(hex(field.address)))
                                     .set("value_now", Value::string(now ? *now : "unreadable")));
        }
        LookOptions options;
        const auto profiles = allGameProfiles(defaultProfilesFolder());
        const GameProfile* profile = matchGameProfile(profiles, *s.process);
        if (profile) options.hints = profileHints(*profile);
        if (const std::string part = argString(args, "part"); !part.empty()) {
            options.part = parseLookPart(part);
            if (!options.part) return fail("part must be hair, skin, eyes, face, body, outfit, color or preset");
        }
        std::vector<std::string> paths;
        for (const auto& module : s.modules) paths.push_back(module.path);
        std::vector<LookField> found;
        std::string engine;
        auto run = [&](LookSource& source) {
            engine = source.engine();
            found = findLooks(*s.process, source, options);
        };
        if (!findGameAssemblyPath(paths).empty()) {
            auto bridge = il2cppBridgeFor(*s.process);
            if (!bridge) return fail("this Unity IL2CPP game's files cannot be read: " + bridge.error());
            auto source = il2cppLookSource(*s.process, (*bridge)->layout());
            run(*source);
        } else if (detectManagedKind(*s.process) == ManagedKind::Mono) {
            // Mono's fields come from Mono itself, through a helper started in the game.
            if (!s.options.allowWrites)
                return fail("a Unity Mono game: its fields need Wolf CE's helper started in the game, which needs writes "
                            "enabled; spot_look_change works without it");
            auto mono = os::wineMonoAttach(s.pid);
            if (!mono) return fail("the game's Mono cannot be reached: " + mono.error());
            auto source = monoLookSource(*s.process, *mono);
            run(*source);
        } else if (!coreClrRuntimePath(s.pid).empty()) {
            auto dac = CoreClrDac::start(*s.process);
            if (!dac) return fail("this .NET game cannot be read: " + dac.error());
            auto source = dotNetLookSource(*s.process, **dac);
            run(*source);
        } else {
            if (!s.unreal || s.unrealPid != s.pid) {
                s.unreal = findUnrealGlobalsInGame(*s.process);
                s.unrealPid = s.pid;
            }
            if (s.unreal) {
                UnrealReader reader(*s.process, s.unreal->names, s.unreal->objects, s.unreal->layout);
                auto source = unrealLookSource(*s.process, reader);
                run(*source);
            } else {
                GodotFindOptions godotOptions;
                godotOptions.ranges = unrealModuleRanges(*s.process);
                auto db = findGodotObjectDb(*s.process, godotOptions);
                if (!db) {
                    if (auto python = findPythonRuntime(*s.process)) {
                        auto source = pythonLookSource(*s.process, *python);
                        run(*source);
                    } else if (auto states = findLuaJitStates(*s.process); !states.empty()) {
                        auto source = luajitLookSource(*s.process, states.front());
                        run(*source);
                    } else {
                        return fail("the appearance finder reads Unity (IL2CPP, Mono), .NET, Unreal Engine 4/5, Godot, Ren'Py, "
                                    "Pygame, LÖVE and Defold games by name and found none of them here (an Unreal game may still be in "
                                    "its first menus); spot_look_change works in any game");
                    }
                }
                if (db) {
                    RttiReader rtti(*s.process);
                    auto objects = godotObjects(*s.process, *db, rtti);
                    const auto layout = learnGodotLayout(*s.process, objects, db->major);
                    auto source = godotLookSource(*s.process, layout, std::move(objects));
                    run(*source);
                }
            }
        }
        s.looks = std::move(found);
        Value list = Value::array();
        for (size_t i = 0; i < s.looks.size() && i < 40; ++i) {
            const auto& f = s.looks[i];
            Value item = Value::object().set("index", Value::number(static_cast<uint64_t>(i)))
                                        .set("part", Value::string(lookPartName(f.part)))
                                        .set("field", Value::string(f.name)).set("class", Value::string(f.className))
                                        .set("type", Value::string(shapeText(f))).set("value", Value::string(f.value))
                                        .set("address", Value::string(hex(f.address)));
            if (!f.objectLabel.empty()) item.set("object", Value::string(f.objectLabel));
            list.push(std::move(item));
        }
        Value out = Value::object().set("engine", Value::string(engine)).set("fields", list);
        if (profile && profile->hasAntiCheat()) out.set("anti_cheat_warning", Value::string(antiCheatWarning(*profile)));
        if (s.looks.size() > 40) out.set("more_fields", Value::number(static_cast<uint64_t>(s.looks.size() - 40)));
        out.set("next", Value::string(s.looks.empty()
            ? "No look field in the live objects now. Load the character (or open the game's character creator) and try again."
            : "Change one with set_appearance (index, value), after telling the user; add_record keeps one in the table."));
        return ok(out);
    }

    if (name == "engine_find_value") {
        if (!s.process) return fail("no process attached; call attach first");
        auto unlocked = [&](auto&& work) { return call.unlocked(std::forward<decltype(work)>(work)); };
        const std::string engine = argString(args, "engine"), action = argString(args, "action"), text = argString(args, "value");
        if (engine != "gamemaker" && engine != "rpgmaker") return fail("engine must be gamemaker or rpgmaker");
        if (action != "start" && action != "refine") return fail("action must be start or refine");
        if (s.enginePlacesPid != s.pid) { s.gamemakerPlaces.clear(); s.rpgmakerPlaces.clear(); s.enginePlacesPid = s.pid; }
        char* end = nullptr;
        const double value = std::strtod(text.c_str(), &end);
        if (text.empty() || !end || *end || !std::isfinite(value)) return fail("value must be a number");
        if (action == "start" && value == 0) return fail("start with a number other than 0 (all zeroed memory matches 0)");
        Value places = Value::array();
        size_t count = 0;
        if (engine == "gamemaker") {
            if (action == "start") s.gamemakerPlaces = unlocked([&] { return findGameMakerReals(*s.process, value); });
            else s.gamemakerPlaces = refineGameMakerReals(*s.process, s.gamemakerPlaces, value);
            count = s.gamemakerPlaces.size();
            for (size_t i = 0; i < std::min<size_t>(count, 20); ++i)
                places.push(Value::object().set("address", Value::string(hex(s.gamemakerPlaces[i]))).set("type", Value::string("double")));
        } else {
            if (value != std::floor(value)) return fail("RPG Maker keeps whole numbers this way; a number with a fraction is a plain double (first_scan type double)");
            const auto whole = static_cast<int64_t>(value);
            if (action == "start") s.rpgmakerPlaces = unlocked([&] { return findV8Smis(*s.process, whole); });
            else s.rpgmakerPlaces = refineV8Smis(*s.process, s.rpgmakerPlaces, whole);
            count = s.rpgmakerPlaces.size();
            for (size_t i = 0; i < std::min<size_t>(count, 20); ++i) {
                const auto& p = s.rpgmakerPlaces[i];
                const bool full = p.layout == V8SmiLayout::Full;
                places.push(Value::object().set("address", Value::string(hex(full ? p.address + 4 : p.address)))
                                           .set("type", Value::string("i32"))
                                           .set("how_to_write", Value::string(full ? "write the number itself (i32)"
                                                                                    : "write twice the number (i32): this slot keeps it doubled")));
            }
        }
        Value out = Value::object().set("engine", Value::string(engine)).set("count", Value::number(static_cast<uint64_t>(count)))
                                   .set("places", places);
        out.set("next", Value::string(count == 0 ? "Nothing holds it; check the number, or the engine."
                                      : count == 1 ? "One place: add_record it (with its type), after telling the user."
                                                   : "Ask the user to change the value in the game, then refine with the new number."));
        return ok(out);
    }

    if (name == "java_classes" || name == "java_objects" || name == "java_set" || name == "java_freeze") {
        if (!s.process) return fail("no process attached; call attach first");
        auto unlocked = [&](auto&& work) { return call.unlocked(std::forward<decltype(work)>(work)); };
        const pid_t pid = s.process->pid();
        if (!os::isJavaProcess(pid)) return fail("not a Java (HotSpot) game");
        const std::string cls = argString(args, "class");
        if (name == "java_classes") {
            std::string search = argString(args, "search");
            std::transform(search.begin(), search.end(), search.begin(), [](unsigned char c) { return char(std::tolower(c)); });
            auto text = unlocked([&] { return os::javaCommand(pid, "GC.class_histogram"); });
            if (!text) return fail(text.error());
            Value list = Value::array();
            size_t matched = 0;
            for (const auto& row : os::parseJavaClassHistogram(*text)) {
                std::string folded = row.name;
                std::transform(folded.begin(), folded.end(), folded.begin(), [](unsigned char c) { return char(std::tolower(c)); });
                if (!search.empty() && folded.find(search) == std::string::npos) continue;
                if (++matched > 40) continue;
                list.push(Value::object().set("class", Value::string(row.name)).set("objects", Value::number(row.instances))
                                         .set("bytes", Value::number(row.bytes)));
            }
            Value out = Value::object().set("classes", list);
            if (matched > 40) out.set("more_classes", Value::number(static_cast<uint64_t>(matched - 40)));
            out.set("next", Value::string(matched ? "A player class usually has one or a few objects: java_objects on it shows their values."
                                                  : "Nothing matched; try another word."));
            return ok(out);
        }
        if (!s.options.allowWrites)
            return fail("the Java helper is loaded into the game, which needs writes enabled (--allow-writes)");
        if (cls.empty()) return fail("class is required");
        const std::string agent = findCompanionLibrary("libwolfce_java_agent.so");
        if (name == "java_objects") {
            const int64_t limit = std::clamp<int64_t>(args.getInt("limit").value_or(10), 1, 50);
            auto text = unlocked([&] { return os::javaAgentRequest(pid, agent, {"objects", cls, std::to_string(limit)}); });
            if (!text) return fail(text.error());
            std::vector<os::JavaFieldValue> statics;
            const auto objects = os::parseJavaAgentObjects(*text, &statics);
            auto fields = [](const std::vector<os::JavaFieldValue>& list) {
                Value out = Value::array();
                for (const auto& f : list)
                    if (out.arrayValue.size() < 60)
                        out.push(Value::object().set("name", Value::string(f.name)).set("type", Value::string(os::javaTypeName(f.signature)))
                                                .set("value", Value::string(f.value)));
                return out;
            };
            Value list = Value::array();
            for (const auto& o : objects)
                list.push(Value::object().set("tag", Value::string(std::to_string(o.tag))).set("fields", fields(o.fields)));
            return ok(Value::object().set("class", Value::string(cls)).set("objects", list).set("statics", fields(statics))
                                     .set("next", Value::string("java_set or java_freeze a number field with an object's tag (or static).")));
        }
        const std::string target = argString(args, "target"), field = argString(args, "field"), value = argString(args, "value");
        if (target.empty() || field.empty()) return fail("target and field are required");
        std::vector<std::string> words;
        if (name == "java_set") words = {"set", cls, target, field, value};
        else if (args.getBool("frozen").value_or(true)) words = {"freeze", cls, target, field, value};
        else words = {"unfreeze", cls, target, field};
        if (words[0] != "unfreeze" && value.empty()) return fail("value is required");
        auto done = unlocked([&] { return os::javaAgentRequest(pid, agent, words); });
        if (!done) return fail(done.error());
        return ok(Value::object().set("done", Value::string(words[0])).set("class", Value::string(cls))
                                 .set("field", Value::string(field)).set("value", Value::string(value)));
    }

    if (name == "godot_nodes" || name == "godot_variables") {
        if (!s.process) return fail("no process attached; call attach first");
        if (!s.godot || s.godotPid != s.pid) {
            GodotFindOptions options;
            options.ranges = unrealModuleRanges(*s.process);
            s.godot = findGodotObjectDb(*s.process, options);
            if (!s.godot && !options.ranges.empty()) {
                options.ranges.clear();
                s.godot = findGodotObjectDb(*s.process, options);
            }
            s.godotPid = s.pid;
            s.godotLayout = {};
        }
        if (!s.godot) return fail("no Godot object list (ObjectDB) in this game; is it a Godot 3 or 4 game?");
        RttiReader rtti(*s.process);
        uint64_t array = 0;   // the array moves when it grows
        if (auto r = s.process->read(s.godot->slotsPointer, &array, sizeof array); r && *r == sizeof array)
            s.godot->slotArray = static_cast<uintptr_t>(array);
        const auto objects = godotObjects(*s.process, *s.godot, rtti);
        if (!s.godotLayout.instanceMembers) s.godotLayout = learnGodotLayout(*s.process, objects, s.godot->major);
        auto lower = [](std::string text) {
            std::transform(text.begin(), text.end(), text.begin(), [](unsigned char c) { return char(std::tolower(c)); });
            return text;
        };
        if (name == "godot_nodes") {
            const std::string search = lower(argString(args, "search"));
            Value list = Value::array();
            size_t matched = 0;
            for (const auto& o : objects) {
                if (!o.isNode) continue;
                const std::string node = godotNodeName(*s.process, s.godotLayout, o.address).value_or("");
                if (!search.empty() && lower(node).find(search) == std::string::npos &&
                    lower(o.className).find(search) == std::string::npos)
                    continue;
                if (++matched > 40) continue;
                list.push(Value::object().set("name", Value::string(node)).set("class", Value::string(o.className))
                                         .set("address", Value::string(hex(o.address)))
                                         .set("id", Value::string(std::to_string(o.id))));
            }
            Value out = Value::object().set("godot", Value::number(static_cast<uint64_t>(s.godot->major)))
                                       .set("objects_in_game", Value::number(static_cast<uint64_t>(objects.size())))
                                       .set("nodes", list);
            if (matched > 40) out.set("more_nodes", Value::number(static_cast<uint64_t>(matched - 40)));
            out.set("next", Value::string(matched ? "Call godot_variables with a node's name for its script variables."
                                                  : "Nothing matched; try a shorter or another word, or load further into the game."));
            return ok(out);
        }
        const std::string wanted = argString(args, "node");
        const GodotObject* chosen = nullptr;
        const bool byAddress = wanted.rfind("0x", 0) == 0;
        uint64_t number = 0;
        try { number = byAddress ? std::stoull(wanted.substr(2), nullptr, 16) : std::stoull(wanted); } catch (...) { number = 0; }
        for (const auto& o : objects) {
            if (number && (o.address == number || o.id == number)) { chosen = &o; break; }
            if (!byAddress && o.isNode && godotNodeName(*s.process, s.godotLayout, o.address) == wanted) { chosen = &o; break; }
        }
        if (!chosen) return fail("no node '" + wanted + "'; find it with godot_nodes");
        std::function<Value(const GodotMember&)> toValue = [&](const GodotMember& m) {
            Value item = Value::object().set("name", Value::string(m.name)).set("type", Value::string(m.typeName))
                                        .set("address", Value::string(hex(m.address))).set("value", Value::string(m.value));
            if (m.object) item.set("object", Value::string(hex(m.object)));   // the object an Object value holds
            if (!m.elements.empty()) {
                Value elements = Value::array();
                for (const auto& e : m.elements) {
                    elements.push(toValue(e));
                    if (elements.arrayValue.size() >= 40) break;
                }
                item.set("elements", elements);
            }
            return item;
        };
        Value vars = Value::array();
        auto members = godotScriptMembers(*s.process, s.godotLayout, chosen->address);
        nameGodotObjectMembers(*s.process, s.godotLayout, objects, members);
        for (const auto& m : members) vars.push(toValue(m));
        const bool none = vars.arrayValue.empty();
        return ok(Value::object().set("node", Value::string(wanted)).set("class", Value::string(chosen->className))
                                 .set("address", Value::string(hex(chosen->address))).set("variables", vars)
                                 .set("next", Value::string(none
                                     ? "This node has no GDScript variables (no script, or a C# one)."
                                     : "add_record a variable at its address: int as 8 bytes (int64), float as double, bool as byte.")));
    }

    if (name == "compare_structures") {
        auto collect = [&](const char* key, std::vector<uintptr_t>& out) -> std::optional<std::string> {
            const Value* list = args.get(key);
            if (!list) return std::nullopt;
            if (!list->isArray()) return std::string(key) + " must be a list of addresses";
            for (const auto& item : list->arrayValue) {
                std::string text = addressText(item);
                auto resolved = text.empty() ? std::nullopt : s.address(text);
                if (!resolved) return "cannot resolve address '" + text + "' in " + key;
                out.push_back(*resolved);
            }
            return std::nullopt;
        };
        std::vector<uintptr_t> group1, group2;
        if (auto error = collect("group1", group1)) return fail(*error);
        if (auto error = collect("group2", group2)) return fail(*error);
        if (group1.empty()) return fail("group1 needs at least one address");
        if (group1.size() + group2.size() > 8) return fail("compare at most 8 structures at a time");
        const size_t size = static_cast<size_t>(std::clamp<int64_t>(args.getInt("size").value_or(64), 4, kMaxStructureBytes)) & ~size_t{3};
        std::vector<uintptr_t> all = group1;
        all.insert(all.end(), group2.begin(), group2.end());
        std::vector<std::vector<uint8_t>> snapshots;
        for (uintptr_t base : all) {
            std::vector<uint8_t> bytes(size + 8, 0);
            auto got = s.process->read(base, bytes.data(), bytes.size());
            if (!got || *got < size) return fail("cannot read " + std::to_string(size) + " bytes at " + hex(base));
            snapshots.push_back(std::move(bytes));
        }
        Value fields = Value::array();
        Value discriminators = Value::array();
        const size_t pointerWidth = s.process->pointerWidth() == 4 ? 4 : 8;
        const bool bigEndian = s.process->byteOrder() == ByteOrder::Big;
        for (size_t offset = 0; offset < size; offset += 4) {
            // The first structure decides the type; an 8-byte pointer covers two fields.
            const std::string type = guessFieldType(snapshots[0].data() + offset, size + 8 - offset,
                                                    offset % pointerWidth == 0, *s.process, pointerWidth, bigEndian);
            const size_t width = type == "pointer" ? pointerWidth : 4;
            Value values = Value::array();
            std::vector<std::vector<uint8_t>> raw;
            for (const auto& snapshot : snapshots) {
                values.push(Value::string(formatField(type, snapshot.data() + offset, size + 8 - offset, pointerWidth, bigEndian)));
                raw.emplace_back(snapshot.begin() + offset, snapshot.begin() + offset + width);
            }
            Value field = Value::object().set("offset", Value::string(hex(offset))).set("type", Value::string(type))
                                         .set("values", values);
            bool differs = false;
            if (!group2.empty()) {
                auto same = [&](size_t from, size_t to) {
                    for (size_t i = from + 1; i < to; ++i) if (raw[i] != raw[from]) return false;
                    return true;
                };
                differs = same(0, group1.size()) && same(group1.size(), raw.size()) && raw[0] != raw[group1.size()];
                if (differs) {
                    field.set("differs_between_groups", Value::boolean(true));
                    discriminators.push(Value::string(hex(offset)));
                }
            }
            fields.push(std::move(field));
            if (width == 8) offset += 4;
        }
        Value out = Value::object().set("structures", Value::number(static_cast<uint64_t>(all.size())))
                                   .set("fields", fields);
        if (!group2.empty()) out.set("differs_between_groups", discriminators);
        return ok(out);
    }

    return std::nullopt;
}

// Pointer scans and rescans.
std::optional<AgentToolResult> AgentSession::callPointerTool(Call& call) {
    State& s = call.s;
    const std::string& name = call.name;
    const json::Value& args = call.args;
    auto needAddress = [&] { return call.needAddress(); };
    auto unlocked = [&](auto&& work) { return call.unlocked(std::forward<decltype(work)>(work)); };
    if (name == "pointer_scan") {
        auto address = needAddress();
        if (!address) return fail("cannot resolve address '" + argString(args, "address") + "'");
        PointerScanConfig config;
        config.targetAddress = *address;
        config.maxDepth = static_cast<int>(std::clamp<int64_t>(args.getInt("max_depth").value_or(4), 1, 6));
        config.maxOffset = static_cast<int>(std::clamp<int64_t>(args.getInt("max_offset").value_or(1024), 8, 1 << 20));
        PointerScanner scanner;
        s.paths = unlocked([&] { return scanner.scan(*s.process, config); });
        sortPointerPaths(s.paths, PointerSortKey::Depth);
        Value out = Value::object().set("count", Value::number(static_cast<uint64_t>(s.paths.size())))
                                   .set("paths", s.pathList(kMaxPaths));
        switch (scanner.limitReached()) {
            case PointerScanLimit::Results:
                out.set("truncated", Value::string("stopped at " + std::to_string(config.maxResults) +
                                                   " paths, so longer ones may be missing; a smaller max_offset finds them"));
                break;
            case PointerScanLimit::Work:
                out.set("truncated", Value::string("stopped at the work limit, so longer paths may be missing; "
                                                   "a smaller max_offset or max_depth finds them"));
                break;
            case PointerScanLimit::MapEntries:
                out.set("truncated", Value::string("memory held more pointer-like values than the scan keeps, "
                                                   "so some paths may be missing"));
                break;
            case PointerScanLimit::None:
                break;
        }
        if (scanner.mapTruncated() && scanner.limitReached() != PointerScanLimit::MapEntries)
            out.set("map_truncated", Value::string("memory also held more pointer-like values than the scan keeps"));
        out.set("next", Value::string(s.paths.empty()
            ? "No path found. Try a larger max_depth or max_offset."
            : "Ask the user to make the value move (restart the level, or whatever reallocates it), find it again, "
              "then pointer_rescan with its new address. add_record accepts a path directly."));
        return ok(out);
    }

    if (name == "repair_pointer") {
        auto broken = pointerPathFromExpression(argString(args, "path"));
        if (!broken || broken->offsets.empty())
            return fail("path must be a module-based pointer path with offsets, like [[game+1A0]+20]+8");
        PointerRepairOptions options;
        options.maxCandidates = 10;
        options.window = uintptr_t(std::clamp<int64_t>(args.getInt("window_kib").value_or(16384), 4, 1 << 22)) << 10;
        const std::string value = argString(args, "value");
        const std::string typeName = argString(args, "type").empty() ? "i32" : argString(args, "type");
        std::vector<uint8_t> expected;
        if (!value.empty()) {
            const auto type = parseValueType(typeName);
            if (!type || std::find(kTypes.begin(), kTypes.end(), typeName) == kTypes.end() ||
                *type == ValueType::String || *type == ValueType::ByteArray)
                return fail("type must be one of byte, i16, i32, i64, float, double");
            ValueIoOptions io;
            io.pointerWidth = s.process->pointerWidth();
            auto bytes = encodeTypedValue(*type, value, io);
            if (!bytes) return fail("value: " + bytes.error());
            expected = std::move(*bytes);
            options.plausible = [&](uintptr_t address) {
                std::vector<uint8_t> now(expected.size());
                auto read = s.process->read(address, now.data(), now.size());
                return read && *read == now.size() && now == expected;
            };
        }
        auto found = unlocked([&] {
            const PointerMap map = buildPointerMap(*s.process, PointerScanConfig{});
            return findShiftedPointerPaths(map, *broken, {}, options);
        });
        Value list = Value::array();
        for (const auto& c : found) {
            Value item = Value::object().set("path", Value::string(c.path.toString()))
                                        .set("address", Value::string(hex(c.address)))
                                        .set("base_shift", Value::number(static_cast<int64_t>(c.baseShift)));
            if (!expected.empty()) item.set("holds_value", Value::boolean(c.plausible));
            list.push(std::move(item));
        }
        Value out = Value::object().set("broken", Value::string(broken->toString()))
                                   .set("count", Value::number(static_cast<uint64_t>(found.size())))
                                   .set("candidates", std::move(list));
        out.set("next", Value::string(found.empty()
            ? "Nothing with these offsets near the old base. Try a larger window_kib, or find the value again and pointer_scan."
            : expected.empty() ? "Ask the user what value the game shows and call again with value, or check each with read."
                               : "add_record with the first candidate that holds the value, then check it in the game."));
        return ok(out);
    }

    if (name == "pointer_rescan") {
        if (s.paths.empty()) return fail("no pointer paths; call pointer_scan first");
        auto address = needAddress();
        if (!address) return fail("cannot resolve address '" + argString(args, "address") + "'");
        const size_t before = s.paths.size();
        s.paths = unlocked([&] { return rescanPointerPaths(*s.process, s.paths, *address); });
        return ok(Value::object().set("before", Value::number(static_cast<uint64_t>(before)))
                                 .set("count", Value::number(static_cast<uint64_t>(s.paths.size())))
                                 .set("paths", s.pathList(kMaxPaths)));
    }

    return std::nullopt;
}

// Auto Assembler templates and scripts.
std::optional<AgentToolResult> AgentSession::callScriptTool(Call& call) {
    State& s = call.s;
    const std::string& name = call.name;
    const json::Value& args = call.args;
    auto needAddress = [&] { return call.needAddress(); };
    auto needScript = [&] { return call.needScript(); };
    if (name == "aa_template") {
        auto address = needAddress();
        if (!address) return fail("cannot resolve address '" + argString(args, "address") + "'");
        const std::string kind = argString(args, "kind").empty() ? "code" : argString(args, "kind");
        if (kind != "code" && kind != "aob") return fail("kind must be code or aob");
        std::string error;
        std::string script = generateInjectionScript(*s.process, *address,
            kind == "aob" ? InjectionKind::Aob : InjectionKind::Code, error);
        if (script.empty()) return fail("cannot build an injection here: " + error);
        return ok(Value::object().set("script", Value::string(script))
            .set("next", Value::string("Edit the code under newmem (keep the relocated original instructions unless "
                                       "you mean to skip them), then aa_check and aa_enable.")));
    }


    if (name == "aa_check") {
        auto script = needScript();
        if (!script) return fail("script is required (at most 64 KiB)");
        if (auto checked = s.dryRun(*script); !checked.ok) return fail(checked.error);
        else return ok(Value::object().set("ok", Value::boolean(true))
                                      .set("would_patch_bytes", Value::number(static_cast<uint64_t>(checked.patchedBytes)))
                                      .set("would_allocate", Value::number(static_cast<uint64_t>(checked.allocations))));
    }

    if (name == "aa_enable") {
        if (!s.options.allowWrites)
            return fail("enabling a script patches the game; the user must start the server with --allow-writes");
        auto script = needScript();
        if (!script) return fail("script is required (at most 64 KiB)");
        const std::string description = argString(args, "description");
        if (description.empty()) return fail("description is required");
        if (auto checked = s.dryRun(*script); !checked.ok) return fail(checked.error);
        auto result = s.assembler.execute(*s.process, *script);
        if (!result.success) return fail("enable failed: " + result.error);
        Value patches = Value::array();
        for (const auto& original : result.disableInfo.originals) {
            Value patch = Value::object().set("address", Value::string(hex(original.address)))
                                         .set("bytes", Value::number(static_cast<uint64_t>(original.bytes.size())));
            if (auto where = s.location(original.address); !where.empty()) patch.set("location", Value::string(where));
            patches.push(std::move(patch));
        }
        Value allocations = Value::array();
        for (const auto& allocation : result.disableInfo.allocs)
            allocations.push(Value::object().set("name", Value::string(allocation.name))
                                            .set("address", Value::string(hex(allocation.address)))
                                            .set("size", Value::number(static_cast<uint64_t>(allocation.size))));
        State::ActiveScript active{s.nextScriptId++, description, *script, std::move(result.disableInfo)};
        const int id = active.id;
        s.scripts.push_back(std::move(active));
        return ok(Value::object().set("id", Value::number(id)).set("patched", patches).set("allocated", allocations)
            .set("next", Value::string("Ask the user whether it works in the game. aa_disable undoes it; add_record "
                                       "with the script saves it to the table.")));
    }

    if (name == "aa_disable") {
        // Restoring the code and freeing the cave is a write to the game too.
        if (!s.options.allowWrites)
            return fail("disabling a script patches the game; the user must start the server with --allow-writes");
        auto id = args.getInt("id");
        auto it = std::find_if(s.scripts.begin(), s.scripts.end(), [&](const auto& a) { return id && a.id == *id; });
        if (it == s.scripts.end()) return fail("no enabled script with that id; see aa_list");
        auto result = s.assembler.disable(*s.process, it->script, it->disable);
        if (!result.success) return fail("disable failed: " + result.error);
        s.scripts.erase(it);
        return ok(Value::object().set("disabled", Value::number(*id)));
    }

    if (name == "aa_list") {
        Value list = Value::array();
        for (const auto& a : s.scripts)
            list.push(Value::object().set("id", Value::number(a.id)).set("description", Value::string(a.description)));
        return ok(Value::object().set("enabled", list));
    }

    return std::nullopt;
}

// The records of the cheat table, freezing, and saving the table.
std::optional<AgentToolResult> AgentSession::callRecordTool(Call& call) {
    State& s = call.s;
    const std::string& name = call.name;
    const json::Value& args = call.args;
    auto needAddress = [&] { return call.needAddress(); };
    auto needType = [&] { return call.needType(); };
    auto needScript = [&] { return call.needScript(); };
    if (name == "add_record" && !argString(args, "script").empty()) {
        auto script = needScript();
        if (!script) return fail("script must be at most 64 KiB");
        const std::string description = argString(args, "description");
        if (description.empty()) return fail("description is required");
        // An enabled script already passed its dry run, and its assert() would
        // now see the patched code; check only its structure.
        const bool enabled = std::any_of(s.scripts.begin(), s.scripts.end(), [&](const auto& a) { return a.script == *script; });
        if (enabled) {
            if (auto checked = s.assembler.check(*script); !checked.success) return fail("script error: " + checked.error);
        } else if (auto checked = s.dryRun(*script); !checked.ok) {
            return fail(checked.error);
        }
        State::Record record;
        record.entry.id = static_cast<int>(s.records.size()) + 1;
        record.entry.description = description;
        record.entry.autoAsmScript = *script;
        s.records.push_back(record);
        return ok(Value::object().set("index", Value::number(static_cast<uint64_t>(s.records.size() - 1)))
                                 .set("kind", Value::string("script")));
    }

    if (name == "add_record") {
        auto address = needAddress();
        if (!address) return fail("cannot resolve address '" + argString(args, "address") + "'");
        auto type = needType();
        if (!type) return fail("type must be one of byte, i16, i32, i64, float, double, string, aob");
        const std::string description = argString(args, "description");
        if (description.empty()) return fail("description is required");
        State::Record record;
        record.entry.id = static_cast<int>(s.records.size()) + 1;
        record.entry.description = description;
        record.entry.address = *address;
        record.entry.type = *type;
        const std::string text = argString(args, "address");
        if (text.find('[') != std::string::npos) {
            record.expression = text;   // a pointer path: follow it on every use
            record.entry.addressString = text;
        } else {
            // Module-relative addresses keep working after the game restarts (ASLR).
            const std::string where = s.location(*address);
            record.entry.addressString = where.empty() ? hex(*address) : where;
        }
        if (*type == ValueType::String || *type == ValueType::ByteArray) record.entry.length = 32;
        s.records.push_back(record);
        Value out = Value::object().set("index", Value::number(static_cast<uint64_t>(s.records.size() - 1)))
                                   .set("address", Value::string(record.entry.addressString))
                                   .set("value", Value::string(s.readValue(*address, *type)));
        if (!record.expression.empty()) out.set("follows_pointer", Value::boolean(true));
        return ok(out);
    }

    if (name == "list_records") {
        Value list = Value::array();
        for (size_t i = 0; i < s.records.size(); ++i) {
            auto& r = s.records[i];
            if (!r.entry.autoAsmScript.empty()) {
                list.push(Value::object().set("index", Value::number(static_cast<uint64_t>(i)))
                                         .set("description", Value::string(r.entry.description))
                                         .set("kind", Value::string("script")));
                continue;
            }
            const bool resolved = s.refresh(r);
            Value item = Value::object().set("index", Value::number(static_cast<uint64_t>(i)))
                .set("description", Value::string(r.entry.description))
                .set("address", Value::string(r.entry.addressString))
                .set("type", Value::string(valueTypeName(r.entry.type)))
                .set("value", Value::string(resolved ? s.readValue(r.entry.address, r.entry.type) : "?"))
                .set("frozen", Value::boolean(r.frozen));
            if (!r.expression.empty()) item.set("points_to", Value::string(resolved ? hex(r.entry.address) : "unresolved"));
            if (r.frozen) item.set("frozen_value", Value::string(r.frozenValue));
            list.push(std::move(item));
        }
        return ok(Value::object().set("records", list));
    }

    if (name == "set_frozen") {
        auto index = args.getInt("index");
        auto frozen = args.getBool("frozen");
        if (!index || *index < 0 || static_cast<size_t>(*index) >= s.records.size())
            return fail("index must be a record index from list_records");
        if (!frozen) return fail("frozen must be true or false");
        auto& r = s.records[static_cast<size_t>(*index)];
        if (!r.entry.autoAsmScript.empty()) return fail("that record is a script; use aa_enable and aa_disable");
        // Unfreezing writes nothing, so it works even when the path leads nowhere.
        const bool resolved = s.refresh(r);
        if (*frozen && !resolved) return fail("the record's pointer path does not lead anywhere right now");
        if (*frozen) {
            if (!s.options.allowWrites)
                return fail("freezing writes to the game; the user must start the server with --allow-writes");
            std::string value = argString(args, "value");
            if (value.empty()) value = s.readValue(r.entry.address, r.entry.type);
            if (value == "?") return fail("cannot read the current value to freeze");
            auto written = writeTypedValue(*s.process, r.entry.address, r.entry.type, value,
                                           s.ioOptions(r.entry.address, r.entry.type, value.size()));
            if (!written) return fail("write failed: " + written.error());
            r.frozenValue = value;
        }
        r.frozen = *frozen;
        return ok(Value::object().set("index", Value::number(*index)).set("frozen", Value::boolean(r.frozen))
                                 .set("value", Value::string(resolved ? s.readValue(r.entry.address, r.entry.type) : "?")));
    }

    if (name == "check_trainer") {
        const std::string path = argString(args, "path");
        if (path.empty() || path.find('\0') != std::string::npos) return fail("give the trainer file's path");
        std::ifstream probe(path, std::ios::binary);
        if (!probe) return fail("cannot read " + path);
        std::string head(4096, '\0');
        probe.read(head.data(), static_cast<std::streamsize>(head.size()));
        head.resize(static_cast<size_t>(std::max<std::streamsize>(probe.gcount(), 0)));
        Value out = Value::object();
        if (looksLikeWce(head)) {
            CheatTable table;
            WceExtras extras;
            std::string error;
            if (!loadWce(path, table, extras, &error)) return fail("not a valid Wolf CE table: " + error);
            const auto sig = checkWceSignature(table, extras);
            Value programs = Value::array();
            for (const auto& p : extras.trainer.programs) programs.push(Value::string(p));
            out.set("kind", Value::string("wce")).set("trainer", Value::boolean(!extras.trainer.title.empty()))
               .set("title", Value::string(extras.trainer.title)).set("programs", programs)
               .set("records", Value::number(static_cast<uint64_t>(table.entries.size())))
               .set("signed", Value::boolean(sig.isSigned)).set("unchanged_since_signing", Value::boolean(sig.isSigned && sig.valid))
               .set("fingerprint", Value::string(sig.fingerprint)).set("author", Value::string(sig.author))
               .set("verdict", Value::string(sig.isSigned && !sig.valid ? "changed after signing: do not open it"
                                             : !sig.isSigned ? "not signed: anyone could have made or changed it"
                                                             : "signed and unchanged"));
            return ok(out);
        }
        std::error_code ec;
        const auto self = std::filesystem::read_symlink("/proc/self/exe", ec);
        const auto check = checkTrainerProgram(path, ec ? std::string() : findTrainerRunner(self.parent_path().string()));
        if (!check.isTrainer) return ok(out.set("kind", Value::string("not a trainer")).set("verdict", Value::string(check.problem)));
        Value programs = Value::array(), cheats = Value::array();
        for (const auto& p : check.data.programs) programs.push(Value::string(p));
        const auto lines = describeTrainerCheats(check.data);
        for (size_t i = 0; i < lines.size() && i < 40; ++i) cheats.push(Value::string(lines[i]));
        const std::string report = trainerCheckReport(check);
        out.set("kind", Value::string("program")).set("genuine", Value::boolean(trainerLooksGenuine(check)))
           .set("runner", Value::string(check.runner == TrainerCheck::Runner::Same ? "this Wolf CE's runner"
                                        : check.runner == TrainerCheck::Runner::Different ? "not this Wolf CE's runner"
                                                                                          : "no runner here to compare"))
           .set("signed", Value::boolean(check.isSigned)).set("unchanged_since_signing", Value::boolean(check.isSigned && check.signatureValid))
           .set("fingerprint", Value::string(check.fingerprint)).set("author", Value::string(check.data.author))
           .set("title", Value::string(check.data.title)).set("made_with", Value::string(check.data.wolfce))
           .set("programs", programs).set("cheats", cheats)
           .set("verdict", Value::string(report.substr(0, report.find('\n'))));
        return ok(out);
    }
    if (name == "check_script_safety") {
        const std::string script = argString(args, "script");
        if (script.empty()) return fail("script is empty");
        if (script.size() > (1u << 20)) return fail("script is larger than 1 MB");
        Value list = Value::array();
        for (const auto& w : scriptSafetyWarnings(script)) list.push(Value::string(w));
        return ok(Value::object().set("warnings", list).set("safe", Value::boolean(list.arrayValue.empty())));
    }
    if (name == "review_table_for_sharing") {
        const std::string path = argString(args, "path");
        if (path.empty() || path.find('\0') != std::string::npos) return fail("give the table file's path");
        std::ifstream in(path, std::ios::binary);
        if (!in) return fail("cannot read " + path);
        std::string bytes(kSharedTableMaxBytes + 1, '\0');
        in.read(bytes.data(), static_cast<std::streamsize>(bytes.size()));
        bytes.resize(static_cast<size_t>(std::max<std::streamsize>(in.gcount(), 0)));
        TableReview review = reviewTableBytes(bytes);
        CheatTable table;
        if (bytes.size() <= kSharedTableMaxBytes) {
            if (table.loadAuto(path)) review = reviewSharedTable(table, bytes);
            else review.findings.push_back({"format", "the file", "It does not load as a table."});
        }
        Value findings = Value::array();
        for (const auto& f : review.findings) {
            if (findings.arrayValue.size() >= 40) break;
            findings.push(Value::object().set("kind", Value::string(f.kind)).set("where", Value::string(f.where)).set("detail", Value::string(f.detail)));
        }
        return ok(Value::object()
                      .set("clean", Value::boolean(review.clean()))
                      .set("cheats", Value::number(review.cheats))
                      .set("scripts", Value::number(review.scripts))
                      .set("lua_scripts", Value::number(review.luaScripts))
                      .set("findings_total", Value::number(static_cast<uint64_t>(review.findings.size())))
                      .set("findings", findings));
    }
    if (name == "check_table_in_game") {
        if (!s.process) return fail("no process attached; call attach first");
        const std::string path = argString(args, "path");
        if (path.empty() || path.find('\0') != std::string::npos) return fail("give the table file's path");
        CheatTable table;
        WceExtras extras;
        std::ifstream probe(path, std::ios::binary);
        std::string head(4096, '\0');
        probe.read(head.data(), static_cast<std::streamsize>(head.size()));
        head.resize(static_cast<size_t>(std::max<std::streamsize>(probe.gcount(), 0)));
        const bool loaded = looksLikeWce(head) ? loadWce(path, table, extras) : table.loadAuto(path);
        if (!loaded) return fail("cannot read a cheat table from " + path);
        const auto checks = checkTableInGame(*s.process, table);
        long found = 0, other = 0, unreadable = 0;
        for (const auto& c : checks) { if (c.otherGame) ++other; else if (c.unreadable) ++unreadable; else if (c.matches > 0) ++found; }
        auto names = [](const std::vector<std::string>& list) {
            Value v = Value::array();
            for (size_t i = 0; i < list.size() && i < 40; ++i) v.push(Value::string(list[i]));
            return v;
        };
        Value out = Value::object();
        if (auto build = gameBuild(*s.process)) {
            out.set("program", Value::string(build->program)).set("build", Value::string(build->id));
            if (!build->version.empty()) out.set("version", Value::string(build->version));
            if (!build->built.empty()) out.set("built", Value::string(build->built));
        }
        out.set("patterns", Value::number(static_cast<uint64_t>(checks.size())))
           .set("found", Value::number(static_cast<int64_t>(found)))
           .set("other_game", Value::number(static_cast<int64_t>(other)))
           .set("unreadable", Value::number(static_cast<int64_t>(unreadable)))
           .set("broken_cheats", names(brokenCheats(checks)))
           .set("repairable_cheats", Value::number(static_cast<uint64_t>(
               repairedBrokenCheats(repairTable(table, checks), brokenCheats(checks)))))
           .set("wrong_restore_cheats", names(wrongRestoreCheats(checks)));
        // What a repaired copy would change (nothing is written here).
        const auto repair = repairTable(table, checks);
        Value repairs = Value::array();
        for (size_t i = 0; i < repair.changes.size() && i < 40; ++i) {
            const auto& c = repair.changes[i];
            repairs.push(Value::object().set("cheat", Value::string(c.cheat)).set("what", Value::string(c.what))
                             .set("place", Value::string(c.place)).set("before", Value::string(c.before))
                             .set("after", Value::string(c.after)));
        }
        out.set("repairs", repairs).set("needs_hand_fix", names(repair.needsHandFix));
        return ok(out);
    }
    if (name == "save_table") {
        const std::string path = argString(args, "path");
        // The file opened stops at a NUL, so "x.bashrc\u0000.json" would pass
        // the extension check and replace another file.
        if (path.find('\0') != std::string::npos) return fail("path must not contain a NUL character");
        std::string extension = std::filesystem::path(path).extension().string();
        std::transform(extension.begin(), extension.end(), extension.begin(), [](unsigned char c) { return std::tolower(c); });
        if (extension != ".ct" && extension != ".json" && extension != ".wce") return fail("path must end in .wce, .CT or .json");
        if (s.records.empty()) return fail("the table is empty; add_record first");
        if (std::filesystem::exists(path) && !args.getBool("overwrite").value_or(false))
            return fail("file exists; pass overwrite true to replace it");
        // Replacing a file is a change to the user's files: like a game write, it needs the opt-in.
        if (std::filesystem::exists(std::filesystem::symlink_status(path)) && !s.options.allowWrites)
            return fail("replacing an existing file needs writes enabled; the user must start the server with --allow-writes");
        CheatTable table;
        table.gameName = s.processName;
        table.comment = "Created with Wolf CE by an AI agent.";
        table.entries = s.entries();
        const bool saved = extension == ".ct" ? table.save(path) : extension == ".wce" ? saveWce(path, table, {}) : table.saveJson(path);
        if (!saved) return fail("could not write " + path);
        return ok(Value::object().set("saved", Value::string(std::filesystem::absolute(path).string()))
                                 .set("records", Value::number(static_cast<uint64_t>(s.records.size()))));
    }
    return std::nullopt;
}


json::Value redscriptClassesSummary(const RedscriptBundle& bundle, const std::string& find, size_t limit, const Red4ClassLayout* layout) {
    using json::Value;
    auto lower = [](std::string text) {
        std::transform(text.begin(), text.end(), text.begin(), [](unsigned char c) { return char(std::tolower(c)); });
        return text;
    };
    const std::string want = lower(find);
    std::vector<const RedscriptClass*> ordered;
    for (const auto& cls : bundle.classes)
        if (want.empty() || lower(cls.name).find(want) != std::string::npos) ordered.push_back(&cls);
    if (!want.empty())
        std::stable_sort(ordered.begin(), ordered.end(), [](const RedscriptClass* a, const RedscriptClass* b) { return a->name.size() < b->name.size(); });
    Value list = Value::array();
    for (size_t i = 0; i < ordered.size() && i < limit; ++i)
        list.push(Value::object().set("class", Value::string(ordered[i]->name.substr(0, 200))).set("base", Value::string(ordered[i]->base.substr(0, 200)))
                                 .set("fields", Value::number(static_cast<uint64_t>(ordered[i]->fields.size()))));
    Value out = Value::object().set("classes", std::move(list)).set("matching", Value::number(static_cast<uint64_t>(ordered.size())))
                               .set("total", Value::number(static_cast<uint64_t>(bundle.classes.size())))
                               .set("note", Value::string("From the game's script file: names and types only. The program has no class names, so "
                                                          "rtti_objects and rtti_find_value do not work here; scan for the value instead."));
    if (want.empty()) {
        std::vector<std::string> names;
        for (const auto& cls : bundle.classes) names.push_back(cls.name);
        Value likely = Value::array();
        for (size_t index : likelyCppPlayerClasses(names, 12)) likely.push(Value::string(bundle.classes[index].name));
        out.set("likely_player_classes", std::move(likely));
    } else if (const RedscriptClass* exact = findRedscriptClass(bundle, find)) {
        Value fields = Value::array();
        size_t all = 0;
        if (layout && !layout->fields.empty()) {
            for (const auto& field : layout->fields) {
                if (++all > 200) continue;
                char offset[16];
                std::snprintf(offset, sizeof(offset), "0x%X", field.offset);
                Value entry = Value::object().set("name", Value::string(field.name.substr(0, 120))).set("offset", Value::string(offset));
                if (!field.type.empty()) entry.set("type", Value::string(field.type.substr(0, 120)));
                if (field.owner != exact->name) entry.set("from", Value::string(field.owner.substr(0, 120)));
                fields.push(std::move(entry));
            }
            out.set("offsets", Value::string("from the running game's class records: where each field sits in an object of the class"));
        } else
        for (const RedscriptClass* part : redscriptClassChain(bundle, *exact))
            for (const auto& field : part->fields) {
                if (++all > 200) continue;
                Value entry = Value::object().set("name", Value::string(field.name.substr(0, 120))).set("type", Value::string(field.type.substr(0, 120)));
                if (part != exact) entry.set("from", Value::string(part->name.substr(0, 120)));
                fields.push(std::move(entry));
            }
        out.set("fields_of", Value::string(exact->name)).set("fields", std::move(fields)).set("field_count", Value::number(static_cast<uint64_t>(all)));
    }
    return out;
}

json::Value reEngineClassesSummary(const ReTypeDatabase& db, const std::string& find, const std::string& className, size_t limit) {
    using json::Value;
    Value out = Value::object().set("version", Value::number(static_cast<uint64_t>(db.version())))
                               .set("types", Value::number(static_cast<uint64_t>(db.typeCount())));
    auto offsetText = [](uint32_t offset) {
        char text[16];
        std::snprintf(text, sizeof(text), "0x%X", offset);
        return std::string(text);
    };
    if (!className.empty()) {
        uint32_t index = 0;
        if (std::all_of(className.begin(), className.end(), [](unsigned char c) { return std::isdigit(c); }) && className.size() < 9)
            index = static_cast<uint32_t>(std::stoul(className));
        else if (const auto hits = db.find(className, 1); !hits.empty()) index = hits.front();
        const auto type = db.type(index);
        if (!type) return out.set("error", Value::string("no class named '" + className + "'"));
        Value bases = Value::array();
        for (uint32_t base : db.chain(index))
            if (base != index) if (const auto b = db.type(base)) bases.push(Value::string(b->name.substr(0, 200)));
        Value fields = Value::array(), statics = Value::array();
        size_t all = 0;
        for (const auto& of : db.objectFields(index)) {
            if (++all > 300) continue;
            const auto ft = db.type(of.field.type);
            Value entry = Value::object().set("name", Value::string(of.field.name.substr(0, 120))).set("offset", Value::string(offsetText(of.field.offset)))
                                         .set("type", Value::string(ft ? ft->name.substr(0, 160) : std::string("?")));
            if (of.owner != index) if (const auto owner = db.type(of.owner)) entry.set("from", Value::string(owner->name.substr(0, 160)));
            fields.push(std::move(entry));
        }
        size_t staticCount = 0;
        for (const auto& f : db.fields(index)) {
            if (!f.isStatic || ++staticCount > 100) continue;
            const auto ft = db.type(f.type);
            statics.push(Value::object().set("name", Value::string(f.name.substr(0, 120))).set("type", Value::string(ft ? ft->name.substr(0, 160) : std::string("?"))));
        }
        return out.set("class", Value::string(type->name.substr(0, 200))).set("index", Value::number(static_cast<uint64_t>(index)))
                  .set("bases", std::move(bases)).set("size", Value::number(static_cast<uint64_t>(type->fieldBytes)))
                  .set("fields", std::move(fields)).set("field_count", Value::number(static_cast<uint64_t>(all)))
                  .set("static_fields", std::move(statics))
                  .set("note", Value::string("Offsets count from where an object's fields start, not from the object's address: "
                                             "the object's own header comes first. Find a field's value with a scan, then use the "
                                             "offsets between fields to reach the others."));
    }
    if (find.empty()) return out.set("error", Value::string("give find (part of a class name) or class (a whole name or an index)"));
    Value list = Value::array();
    for (uint32_t index : db.find(find, limit))
        if (const auto type = db.type(index))
            list.push(Value::object().set("class", Value::string(type->name.substr(0, 200))).set("index", Value::number(static_cast<uint64_t>(index)))
                                     .set("fields", Value::number(static_cast<uint64_t>(type->fieldCount))));
    return out.set("classes", std::move(list));
}

} // namespace ce
