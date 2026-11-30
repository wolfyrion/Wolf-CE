// Godot 4 objects from game memory (analysis/godot_reader): the input is
// mapped at 0x10000 as one writable region, ObjectDB is searched in it, and
// every object found is named, with its node name and script variables.
#include "analysis/godot_reader.hpp"
#include "analysis/structure_tools.hpp"
#include "fuzz/fuzz_util.hpp"

#include <algorithm>
#include <cstring>

namespace {
constexpr uintptr_t kBase = 0x10000;

class ImageProcess final : public ce::ProcessHandle {
public:
    ImageProcess(const uint8_t* data, size_t size, size_t width = 8) : data_(data, data + size), width_(width) {}
    pid_t pid() const override { return 1; }
    bool is64bit() const override { return width_ == 8; }
    size_t pointerWidth(uintptr_t) override { return width_; }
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
        auto regions = queryRegions();
        if (address >= kBase && address - kBase < data_.size()) return regions.front();
        return std::nullopt;
    }
    ce::Result<uintptr_t> allocate(size_t, ce::MemProt, uintptr_t) override { return std::unexpected(std::make_error_code(std::errc::not_supported)); }
    ce::Result<void> free(uintptr_t, size_t) override { return std::unexpected(std::make_error_code(std::errc::not_supported)); }
    ce::Result<void> protect(uintptr_t, size_t, ce::MemProt) override { return std::unexpected(std::make_error_code(std::errc::not_supported)); }
    std::vector<ce::ModuleInfo> modules() override { return {}; }
    std::vector<ce::ThreadInfo> threads() override { return {}; }

private:
    std::vector<uint8_t> data_;
    size_t width_;
};
} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 16 || size > 65536) return 0;
    ImageProcess process(data, size);
    ce::GodotFindOptions options;
    options.maxBytes = 65536;
    auto db = ce::findGodotObjectDb(process, options);
    if (!db) return 0;
    ce::RttiReader rtti(process);
    auto objects = ce::godotObjects(process, *db, rtti, 4096);
    auto layout = ce::learnGodotLayout(process, objects, db->major);
    for (const auto& object : objects) {
        (void)ce::godotNodeName(process, layout, object.address);
        const auto members = ce::godotScriptMembers(process, layout, object.address);
        (void)ce::godotMembersToStructure("Fuzzed", members, object.address, db->major);
    }
    return 0;
}
