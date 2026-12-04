// RTTI from game memory (analysis/rtti): the input is mapped at 0x10000 as one
// readable region, and the object at the offset in its first two bytes is
// named, with 8- and 4-byte pointers. The image is also listed as a program
// (listRttiClasses) and searched for the objects of the classes found. Also
// the name demanglers on the raw text.
#include "analysis/rtti.hpp"
#include "fuzz/fuzz_util.hpp"

#include <algorithm>
#include <cstring>

namespace {
constexpr uintptr_t kBase = 0x10000;

class ImageProcess final : public ce::ProcessHandle {
public:
    ImageProcess(const uint8_t* data, size_t size, size_t width) : data_(data, data + size), width_(width) {}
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
    if (size < 2 || size > 65536) return 0;
    const uintptr_t object = kBase + (static_cast<size_t>(data[0]) | static_cast<size_t>(data[1]) << 8);
    for (size_t width : {size_t(8), size_t(4)}) {
        ImageProcess process(data, size, width);
        ce::RttiReader reader(process);
        (void)reader.classOf(object);
        (void)reader.classOf(object);   // the cached answer
        // The whole image as a program: its classes by name, then the
        // objects of what was found (the region is writable for this).
        const auto classes = ce::listRttiClasses(process, {{kBase, kBase + size}}, 64);
        std::vector<uintptr_t> vtables;
        for (const auto& cls : classes) {
            if (cls.name.empty() || cls.offset != 0) __builtin_trap();   // only main vtables with a name are listed
            vtables.push_back(cls.vtable);
        }
        const auto objects = ce::findRttiObjects(process, vtables, 16);
        if (objects.size() > 16 || (vtables.empty() && !objects.empty())) __builtin_trap();
        for (uintptr_t found : objects)
            if (found < kBase || found - kBase >= size) __builtin_trap();
        // A value looked for inside those objects: every hit lies in the image.
        {
            const std::vector<std::pair<std::string, std::vector<uint8_t>>> wanted = {{"i32", {data[0], data[1], 0, 0}}, {"byte", {data[1]}}};
            for (const auto& hit : ce::findValueInObjects(process, objects, wanted, 0x100, 0x40, 32))
                if (hit.address() < kBase || hit.address() - kBase >= size || hit.type.empty()) __builtin_trap();
        }
        // The places in the image that point to those objects.
        for (const auto& pointer : ce::findStaticPointersTo(process, {{kBase, kBase + size}}, objects, 8))
            if (pointer.address < kBase || pointer.address - kBase >= size ||
                std::find(objects.begin(), objects.end(), pointer.object) == objects.end()) __builtin_trap();
        // One step through a holder: the place lies in the image, the object
        // is one of those asked for, the offset within reach.
        std::vector<uintptr_t> targets = objects;
        targets.push_back(object);
        for (const auto& path : ce::findOneStepPathsTo(process, {{kBase, kBase + size}}, targets, 8, 0x100)) {
            if (path.base.address < kBase || path.base.address - kBase >= size || path.offset > 0x100 ||
                std::find(targets.begin(), targets.end(), path.object) == targets.end()) __builtin_trap();
            (void)ce::rttiPathText(path);
        }
    }
    // The input as a Windows program file: its sections laid out, then listed.
    std::string error;
    const auto inFile = ce::listRttiClassesInPEBytes({data, size}, &error, 64);
    if (inFile.empty() && error.empty()) __builtin_trap();   // nothing found always says why
    if (inFile.size() > 64) __builtin_trap();
    // And as a Linux program file: segments laid out, relocations applied.
    std::string elfError;
    const auto inElf = ce::listRttiClassesInELFBytes({data, size}, &elfError, 64);
    if (inElf.empty() && elfError.empty()) __builtin_trap();
    if (inElf.size() > 64) __builtin_trap();
    const std::string text = ce::fuzz::text(data, std::min<size_t>(size, 1024));
    (void)ce::demangleMsvcTypeName(text);
    (void)ce::demangleItaniumTypeName(text);
    return 0;
}
