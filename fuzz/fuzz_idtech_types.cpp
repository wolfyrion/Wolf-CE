// id Tech 8 type information (analysis/idtech_types): a Windows program's
// file as a game ships it. Whatever the bytes, the reader ends, and what it
// returns holds printable texts within its caps.
#include "analysis/idtech_types.hpp"
#include "analysis/pe_exports.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size > (1u << 20)) return 0;
    // The reader lays the image out as the header says, up to 1 GiB: keep
    // the runs small.
    if (auto header = ce::parsePEHeaderInfo({data, std::min<size_t>(size, 0x10000)})) {
        uint64_t image = header->sizeOfImage;
        for (const auto& s : header->sections) image = std::max<uint64_t>(image, uint64_t(s.rva) + std::max(s.virtualSize, s.rawSize));
        if (image > (uint64_t(64) << 20)) return 0;
    }
    std::string error;
    const auto types = ce::readIdTechTypesInPEBytes({data, size}, &error);
    if (types.classes.empty() && error.empty()) __builtin_trap();   // a refusal always says why
    for (const auto& c : types.classes) {
        if (c.name.empty() || c.name.size() > 600 || c.fields.size() > 4000) __builtin_trap();
        for (const unsigned char ch : c.name + c.base) if (ch < 0x20 || ch >= 0x7f) __builtin_trap();
        for (const auto& f : c.fields) {
            for (const unsigned char ch : f.name + f.type + f.comment) if (ch < 0x20 || ch >= 0x7f) __builtin_trap();
            if (f.bitField && (f.offset || f.size)) __builtin_trap();
        }
        if (ce::idTechAllFields(types, c.name).size() > 100000) __builtin_trap();
        if (ce::findIdTechClass(types, c.name) == nullptr) __builtin_trap();
    }
    return 0;
}
