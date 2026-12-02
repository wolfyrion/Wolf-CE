// REDengine 4 class records in game memory (analysis/red4_types): the input
// is mapped at 0x10000 as one writable region and searched for the record of
// a class with three fields and a base class. Whatever the bytes, the reader
// ends, and a layout it accepts names at least two of the class's fields.
#include "analysis/red4_types.hpp"

#include <algorithm>
#include <cstring>

namespace {
constexpr uintptr_t kBase = 0x10000;

class ImageProcess final : public ce::ProcessHandle {
public:
    ImageProcess(const uint8_t* data, size_t size) : data_(data, data + size) {}
    pid_t pid() const override { return 1; }
    bool is64bit() const override { return true; }
    size_t pointerWidth(uintptr_t) override { return 8; }
    ce::Result<size_t> read(uintptr_t address, void* buffer, size_t size) override {
        if (address < kBase || address - kBase >= data_.size()) return std::unexpected(std::make_error_code(std::errc::bad_address));
        const size_t n = std::min(size, data_.size() - (address - kBase));
        std::memcpy(buffer, data_.data() + (address - kBase), n);
        return n;
    }
    ce::Result<size_t> write(uintptr_t, const void*, size_t) override { return std::unexpected(std::make_error_code(std::errc::permission_denied)); }
    std::vector<ce::MemoryRegion> queryRegions() override {
        ce::MemoryRegion region;
        region.base = kBase;
        region.size = data_.size();
        region.protection = ce::MemProt::ReadWrite;
        region.state = ce::MemState::Committed;
        return {region};
    }
    std::optional<ce::MemoryRegion> queryRegion(uintptr_t address) override {
        if (address >= kBase && address - kBase < data_.size()) return queryRegions().front();
        return std::nullopt;
    }
    ce::Result<uintptr_t> allocate(size_t, ce::MemProt, uintptr_t) override { return std::unexpected(std::make_error_code(std::errc::not_supported)); }
    ce::Result<void> free(uintptr_t, size_t) override { return std::unexpected(std::make_error_code(std::errc::not_supported)); }
    ce::Result<void> protect(uintptr_t, size_t, ce::MemProt) override { return std::unexpected(std::make_error_code(std::errc::not_supported)); }
    std::vector<ce::ModuleInfo> modules() override { return {}; }
    std::vector<ce::ThreadInfo> threads() override { return {}; }

private:
    std::vector<uint8_t> data_;
};

const ce::RedscriptBundle& bundle() {
    static const ce::RedscriptBundle made = [] {
        ce::RedscriptBundle b;
        ce::RedscriptClass base, player;
        base.name = "B";
        base.fields = {{"x", "Float", true}, {"y", "Int32", true}};
        player.name = "P";
        player.base = "B";
        player.fields = {{"a", "Float", false}, {"b", "Int32", false}, {"c", "Int32", false}};
        b.classes = {base, player};
        return b;
    }();
    return made;
}
} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 16 || size > 65536) return 0;
    ImageProcess process(data, size);
    for (bool inherited : {true, false}) {
        const auto layout = ce::readRed4ClassLayout(process, bundle(), "P", inherited);
        if (!layout) {
            if (layout.error().empty()) __builtin_trap();   // a refusal always says why
            continue;
        }
        if (layout->namedByScripts < 2 || layout->namedByScripts > layout->propertyCount || layout->propertyCount > 4096) __builtin_trap();
        if (layout->nameSlot + 8 > 0x40 || layout->offsetSlot + 4 > 0x40 || layout->fields.size() > 8192) __builtin_trap();
        for (const auto& field : layout->fields)
            if (field.name.empty() || field.offset >= 0x100000) __builtin_trap();
        if (ce::findRed4ClassReferences(process, layout->classAddress, 16).size() > 16) __builtin_trap();
        // Its objects, with the whole image standing for the game's program.
        const auto live = ce::findRed4Objects(process, layout->classAddress, {{kBase, kBase + size}}, 16);
        // The class slot is the engine's fixed +0x30, found objects or none;
        // no more objects than asked, and none without a place behind it.
        if (live.objects.size() > 16 || live.classSlot != 0x30 || live.objects.size() > live.places) __builtin_trap();
    }
    return 0;
}
