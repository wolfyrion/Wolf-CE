// An RE Engine type database (analysis/re_engine): the header ("TDB", a
// version and the words after it), and, read as a whole database image, its
// types, fields and names. From a game's memory or its program file.
#include "analysis/re_engine.hpp"

#include <cstring>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size > (size_t(1) << 20)) return 0;
    if (size <= 4096) {
        auto parsed = ce::parseReTypeDbHeader(data, size);
        if (parsed && (parsed->counts.size() < 3 || parsed->counts.size() > 10)) __builtin_trap();
    }
    auto read = [&](uint64_t offset, void* out, size_t count) {
        if (offset > size || count > size - offset) return false;
        std::memcpy(out, data + offset, count);
        return true;
    };
    auto db = ce::ReTypeDatabase::open(read);
    if (!db) return 0;
    const uint32_t limit = db->typeCount() < 4096 ? db->typeCount() : 4096;
    for (uint32_t i = 0; i <= limit; ++i) {
        auto type = db->type(i);
        if (type && type->index != i) __builtin_trap();
        for (const auto& field : db->fields(i))
            if (field.type >= db->typeCount()) __builtin_trap();
        // What an object holds: its base classes' fields too, none static, by offset.
        if (db->chain(i).size() > 64) __builtin_trap();
        uint32_t last = 0;
        for (const auto& held : db->objectFields(i)) {
            if (held.field.isStatic || held.field.offset < last) __builtin_trap();
            last = held.field.offset;
        }
    }
    (void)db->find("a", 8);
    return 0;
}
