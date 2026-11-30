// The appearance finder (analysis/appearance) matches names that come from
// game memory and parses values the user types: both untrusted. The input
// is split at newlines: the first line is a value to write, the others are
// field and class names. They become a class over the input's own bytes
// (as the "object"), which findLooks ranks, reads and writeLookValue edits.
// The input's two halves are also memory before and after a look change.
#include "analysis/appearance.hpp"
#include "analysis/look_changes.hpp"
#include "platform/process_api.hpp"

#include <cstring>
#include <string>
#include <system_error>
#include <vector>

namespace {

class Memory final : public ce::ProcessHandle {
public:
    explicit Memory(std::vector<uint8_t> bytes) : bytes_(std::move(bytes)) {}
    pid_t pid() const override { return 1; }
    bool is64bit() const override { return true; }
    ce::Result<size_t> read(uintptr_t address, void* buffer, size_t size) override {
        if (address < kBase || address - kBase >= bytes_.size()) return fault<size_t>();
        const size_t offset = address - kBase, count = std::min(size, bytes_.size() - offset);
        std::memcpy(buffer, bytes_.data() + offset, count);
        return count;
    }
    ce::Result<size_t> write(uintptr_t address, const void* buffer, size_t size) override {
        if (address < kBase || address - kBase >= bytes_.size()) return fault<size_t>();
        const size_t offset = address - kBase, count = std::min(size, bytes_.size() - offset);
        std::memcpy(bytes_.data() + offset, buffer, count);
        return count;
    }
    std::vector<ce::MemoryRegion> queryRegions() override {
        return {{kBase, bytes_.size(), ce::MemProt::ReadWrite, ce::MemType::Private, ce::MemState::Committed, ""}};
    }
    std::optional<ce::MemoryRegion> queryRegion(uintptr_t) override { return std::nullopt; }
    ce::Result<uintptr_t> allocate(size_t, ce::MemProt, uintptr_t) override { return fault<uintptr_t>(); }
    ce::Result<void> free(uintptr_t, size_t) override { return std::unexpected(std::make_error_code(std::errc::not_supported)); }
    ce::Result<void> protect(uintptr_t, size_t, ce::MemProt) override { return std::unexpected(std::make_error_code(std::errc::not_supported)); }
    std::vector<ce::ModuleInfo> modules() override { return {}; }
    std::vector<ce::ThreadInfo> threads() override { return {}; }
    static constexpr uintptr_t kBase = 0x10000;

private:
    template <class T> static ce::Result<T> fault() { return std::unexpected(std::make_error_code(std::errc::bad_address)); }
    std::vector<uint8_t> bytes_;
};

class Source final : public ce::LookSource {
public:
    std::vector<ce::LookClassInfo> list;
    std::string engine() const override { return "fuzz"; }
    std::vector<ce::LookClassInfo> classes() override { return list; }
    std::vector<ce::LookObject> objects(const ce::LookClassInfo&, size_t) override { return {{Memory::kBase, "input"}}; }
};

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size > (1u << 16)) return 0;
    const std::string text(reinterpret_cast<const char*>(data), size);
    std::vector<std::string> lines;
    size_t start = 0;
    while (start <= text.size() && lines.size() < 64) {
        const size_t end = text.find('\n', start);
        lines.push_back(text.substr(start, end == std::string::npos ? std::string::npos : end - start));
        if (end == std::string::npos) break;
        start = end + 1;
    }
    Source source;
    ce::LookClassInfo cls;
    cls.name = lines.size() > 1 ? lines[1] : "CharacterAppearance";
    cls.id = 1;
    static const ce::LookShape shapes[] = {ce::LookShape::Scalar, ce::LookShape::Color, ce::LookShape::Color32,
                                           ce::LookShape::ColorBgra, ce::LookShape::Vector};
    static const ce::ValueType types[] = {ce::ValueType::Byte, ce::ValueType::Int16, ce::ValueType::Int32,
                                          ce::ValueType::Int64, ce::ValueType::Float, ce::ValueType::Double};
    for (size_t i = 2; i < lines.size(); ++i) {
        (void)ce::lookFieldMatch(lines[i]);
        (void)ce::lookClassMatch(lines[i]);
        (void)ce::lookShapeOfType(lines[i]);
        (void)ce::parseLookPart(lines[i]);
        ce::LookFieldInfo field;
        field.name = lines[i];
        field.offset = static_cast<int32_t>((i * 7 + lines[i].size()) % (size + 8));
        field.shape = shapes[i % 5];
        field.type = field.shape == ce::LookShape::Scalar ? types[(i / 5) % 6]
                     : field.shape == ce::LookShape::Color32 || field.shape == ce::LookShape::ColorBgra ? ce::ValueType::Byte
                     : ce::ValueType::Float;
        cls.fields.push_back(std::move(field));
    }
    source.list.push_back(cls);
    (void)ce::rankLookClasses(source.list);
    Memory memory(std::vector<uint8_t>(data, data + size));
    const auto found = ce::findLooks(memory, source);
    for (const auto& field : found) {
        (void)ce::lookRecords(field);
        (void)field.description();
        (void)ce::writeLookValue(memory, field, lines.empty() ? "" : lines[0]);
        (void)ce::readLookValue(memory, field);
    }
    // The look-change guesses: the input's halves as the memory before and after.
    const size_t half = size / 2;
    std::vector<size_t> offsets;
    for (size_t i = 0; i < half; ++i) if (data[i] != data[half + i]) offsets.push_back(i);
    (void)ce::guessLookPlaces(0x10000, data, data + half, half, offsets);
    return 0;
}
