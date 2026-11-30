// Console RAM scan values and pointer paths as a user types them (the
// Emulators windows, wolfce-cli console, Lua): parseConsoleScanQuery for every
// type and parseConsolePointerPath, whose path must format and parse back
// unchanged.
#include "core/console_ram.hpp"
#include "fuzz/fuzz_util.hpp"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size > 4096) return 0;
    const std::string text = ce::fuzz::text(data, size);
    for (const char* type : {"u8", "u16", "u32", "u64", "f32", "f64", "string", "bytes", "", "i32"}) {
        auto query = ce::parseConsoleScanQuery(type, text);
        if (query && query->length > 8) __builtin_trap();
    }
    if (auto path = ce::parseConsolePointerPath(text)) {
        const std::string formatted = ce::formatConsolePointerPath(*path);
        auto again = ce::parseConsolePointerPath(formatted);
        if (!again || again->base != path->base || again->offsets != path->offsets) __builtin_trap();
    }
    return 0;
}
