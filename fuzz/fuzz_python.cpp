// CPython modules and their variables from game memory
// (analysis/python_reader): the input is mapped at 0x10000 as one writable
// region with no file behind it, the type objects are searched in it, then
// the modules, and every module's dict is read.
#include "analysis/python_reader.hpp"
#include "platform/process_api.hpp"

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
};
} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 64 || size > 65536) return 0;
    ImageProcess process(data, size);
    ce::PythonFindOptions options;
    options.maxBytes = 65536;
    auto runtime = ce::findPythonRuntime(process, options);
    if (!runtime) return 0;
    for (const auto& module : ce::pythonModules(process, *runtime, options, 64))
        for (const auto& variable : ce::pythonDictVariables(process, *runtime, module.dict, 4096))
            (void)ce::pythonString(process, *runtime, variable.object);
    return 0;
}
