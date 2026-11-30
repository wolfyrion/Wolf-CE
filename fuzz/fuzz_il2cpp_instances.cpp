// Live IL2CPP objects from game memory (analysis/il2cpp_instances): the input
// is mapped at 0x10000 as one readable, writable region of the heap, and the
// objects of "Game.Player" are searched in it; also the class of the object at
// the offset in the input's first two bytes.
#include "analysis/il2cpp_instances.hpp"
#include "fuzz/fuzz_util.hpp"

#include <algorithm>
#include <cstring>

namespace {
constexpr uintptr_t kBase = 0x10000;

class HeapImage final : public ce::ProcessHandle {
public:
    HeapImage(const uint8_t* data, size_t size) : data_(data, data + size) {}
    pid_t pid() const override { return 1; }
    bool is64bit() const override { return true; }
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
        region.type = ce::MemType::Private;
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
} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 2 || size > 65536) return 0;
    HeapImage process(data, size);
    (void)ce::findIl2CppInstancesOf(process, "Game.Player", 16);
    // With a shape: the size and reference checks read each candidate's fields.
    const size_t minSize = 8 + data[0] % 0x200;
    const std::vector<size_t> references = {0x10, 0x18, static_cast<size_t>(data[1]) * 8 % 0x400};
    (void)ce::findIl2CppInstancesOf(process, "Game.Player", 16, minSize, references);
    (void)ce::il2cppReferencesLookLive(process, kBase + (static_cast<size_t>(data[1]) << 4) % size, references);
    // Subclasses: parent fields of class records, then their objects.
    (void)ce::findIl2CppInstancesWithSubclasses(process, "Game.Player", {"Game.Hero", "Other.Enemy"}, 16, minSize, references);
    (void)ce::readIl2CppClass(process, kBase + (static_cast<size_t>(data[0]) << 3) % size);
    (void)ce::readIl2CppObjectClass(process, kBase + (static_cast<size_t>(data[0]) | static_cast<size_t>(data[1]) << 8));
    return 0;
}
