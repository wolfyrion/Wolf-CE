// Unreal Engine names and objects (analysis/unreal_reader) read from game
// memory, which is untrusted: here the input is the whole address space, at
// 0x10000. Its first bytes pick the name table kind, where GNames and
// GObjects are, which indices to look up, and whether to search for both.
#include "analysis/unreal_reader.hpp"
#include "analysis/unreal_finder.hpp"
#include "platform/process_api.hpp"
#include "fuzz/fuzz_util.hpp"

#include <cstring>
#include <system_error>

namespace {

class Memory final : public ce::ProcessHandle {
public:
    Memory(const uint8_t* data, size_t size) : data_(data), size_(size) {}
    pid_t pid() const override { return 1; }
    bool is64bit() const override { return true; }
    ce::Result<size_t> read(uintptr_t address, void* buffer, size_t size) override {
        if (address < kBase || address - kBase >= size_) return std::unexpected(std::make_error_code(std::errc::bad_address));
        const size_t offset = address - kBase, count = std::min(size, size_ - offset);
        std::memcpy(buffer, data_ + offset, count);
        return count;
    }
    ce::Result<size_t> write(uintptr_t, const void*, size_t) override { return denied<size_t>(); }
    std::vector<ce::MemoryRegion> queryRegions() override {
        return {{kBase, size_, ce::MemProt::ReadWrite, ce::MemType::Private, ce::MemState::Committed, ""}};
    }
    std::optional<ce::MemoryRegion> queryRegion(uintptr_t) override { return std::nullopt; }
    ce::Result<uintptr_t> allocate(size_t, ce::MemProt, uintptr_t) override { return denied<uintptr_t>(); }
    ce::Result<void> free(uintptr_t, size_t) override { return std::unexpected(std::make_error_code(std::errc::not_supported)); }
    ce::Result<void> protect(uintptr_t, size_t, ce::MemProt) override { return std::unexpected(std::make_error_code(std::errc::not_supported)); }
    std::vector<ce::ModuleInfo> modules() override { return {}; }
    std::vector<ce::ThreadInfo> threads() override { return {}; }
    static constexpr uintptr_t kBase = 0x10000;

private:
    template <class T> static ce::Result<T> denied() { return std::unexpected(std::make_error_code(std::errc::not_supported)); }
    const uint8_t* data_;
    size_t size_;
};

uint32_t take32(const uint8_t* data, size_t at) { uint32_t v; std::memcpy(&v, data + at, 4); return v; }

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 20 || size > (1u << 20)) return 0;
    Memory memory(data, size);
    const uintptr_t names = Memory::kBase + take32(data, 4) % size;
    const uintptr_t objects = Memory::kBase + take32(data, 8) % size;
    const ce::UnrealLayout layout = data[0] & 1 ? ce::UnrealLayout::nameArray() : ce::UnrealLayout::namePool();
    ce::UnrealReader reader(memory, names, objects, layout);
    (void)reader.name(take32(data, 12), data[1]);
    (void)reader.name(take32(data, 16));
    (void)reader.objectCount();
    for (int32_t index = 0; index < 4; ++index)
        if (auto address = reader.objectAt(index); address && *address) (void)reader.object(*address);
    (void)reader.object(Memory::kBase + take32(data, 12) % size);
    (void)reader.findObjects("Actor", 4, 64);
    (void)reader.players(2, 64);   // PlayerController -> AcknowledgedPawn through reflection
    size_t total = 0;
    (void)reader.searchClasses("a", 4, 64, &total);
    for (const auto& property : reader.properties(Memory::kBase + take32(data, 16) % size, true, 64))
        (void)property.displayType();   // follows inner and key/value properties
    // Layout detection reads Class Struct and Class Actor through the same names.
    if (data[2] & 2) {
        ce::UnrealGlobals globals{names, objects, layout, 0};
        (void)ce::refineUnrealLayout(memory, globals, data[2] & 4 ? std::optional<std::string>("++UE4+Release-4.22") : std::nullopt);
    }
    // The whole input as one writable region for the GNames/GObjects search.
    if (data[2] & 1) (void)ce::findUnrealGlobals(memory);
    return 0;
}
