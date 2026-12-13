#include "analysis/dotnet_metadata.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <unordered_map>

namespace ce {
namespace {

constexpr size_t kMaxTypes = 500000;
constexpr size_t kMaxFields = 4000000;
constexpr size_t kMaxName = 1024;
constexpr size_t kMaxTypeText = 256;

uint16_t u16(const uint8_t* p) { return uint16_t(p[0] | (p[1] << 8)); }
uint32_t u32(const uint8_t* p) { return uint32_t(p[0]) | (uint32_t(p[1]) << 8) | (uint32_t(p[2]) << 16) | (uint32_t(p[3]) << 24); }

struct Section { uint32_t va, vsize, raw, rawSize; };

// The metadata tables, by number (ECMA-335 II.22).
enum Table : int {
    Module = 0x00, TypeRef = 0x01, TypeDef = 0x02, FieldPtr = 0x03, Field = 0x04, MethodPtr = 0x05, MethodDef = 0x06,
    ParamPtr = 0x07, Param = 0x08, InterfaceImpl = 0x09, MemberRef = 0x0A, Constant = 0x0B, CustomAttribute = 0x0C,
    FieldMarshal = 0x0D, DeclSecurity = 0x0E, ClassLayout = 0x0F, FieldLayout = 0x10, StandAloneSig = 0x11,
    EventMap = 0x12, EventPtr = 0x13, Event = 0x14, PropertyMap = 0x15, PropertyPtr = 0x16, Property = 0x17,
    MethodSemantics = 0x18, MethodImpl = 0x19, ModuleRef = 0x1A, TypeSpec = 0x1B, ImplMap = 0x1C, FieldRVA = 0x1D,
    EncLog = 0x1E, EncMap = 0x1F, Assembly = 0x20, AssemblyProcessor = 0x21, AssemblyOS = 0x22, AssemblyRef = 0x23,
    AssemblyRefProcessor = 0x24, AssemblyRefOS = 0x25, File = 0x26, ExportedType = 0x27, ManifestResource = 0x28,
    NestedClass = 0x29, GenericParam = 0x2A, MethodSpec = 0x2B, GenericParamConstraint = 0x2C, kTables = 0x2D
};

// A column: a fixed size, a heap index, a table index or a coded index.
enum class Col : uint8_t { U8x2, U16, U32, Str, Guid, Blob, Idx, Coded };
struct Column { Col kind; int arg = 0; };   // Idx: the table; Coded: the coded index kind

// Coded indexes (II.24.2.6): the tables each can point to.
enum Coded : int {
    TypeDefOrRef, HasConstant, HasCustomAttribute, HasFieldMarshal, HasDeclSecurity, MemberRefParent, HasSemantics,
    MethodDefOrRef, MemberForwarded, Implementation, CustomAttributeType, ResolutionScope, TypeOrMethodDef, kCoded
};
struct CodedKind { int tagBits; std::vector<int> tables; };   // -1: a tag no table uses

const std::array<CodedKind, kCoded>& codedKinds() {
    static const std::array<CodedKind, kCoded> kinds = {{
        {2, {TypeDef, TypeRef, TypeSpec}},
        {2, {Field, Param, Property}},
        {5, {MethodDef, Field, TypeRef, TypeDef, Param, InterfaceImpl, MemberRef, Module, DeclSecurity, Property, Event,
             StandAloneSig, ModuleRef, TypeSpec, Assembly, AssemblyRef, File, ExportedType, ManifestResource, GenericParam,
             GenericParamConstraint, MethodSpec}},
        {1, {Field, Param}},
        {2, {TypeDef, MethodDef, Assembly}},
        {3, {TypeDef, TypeRef, ModuleRef, MethodDef, TypeSpec}},
        {1, {Event, Property}},
        {1, {MethodDef, MemberRef}},
        {1, {Field, MethodDef}},
        {2, {File, AssemblyRef, ExportedType}},
        {3, {-1, -1, MethodDef, MemberRef, -1}},
        {2, {Module, ModuleRef, AssemblyRef, TypeRef}},
        {1, {TypeDef, MethodDef}},
    }};
    return kinds;
}

const std::array<std::vector<Column>, kTables>& schema() {
    using C = Column;
    const C u16{Col::U16}, u32{Col::U32}, str{Col::Str}, guid{Col::Guid}, blob{Col::Blob};
    auto idx = [](int t) { return C{Col::Idx, t}; };
    auto coded = [](int k) { return C{Col::Coded, k}; };
    static const std::array<std::vector<Column>, kTables> s = {{
        {u16, str, guid, guid, guid},                                        // Module
        {coded(ResolutionScope), str, str},                                  // TypeRef
        {u32, str, str, coded(TypeDefOrRef), idx(Field), idx(MethodDef)},    // TypeDef
        {idx(Field)},                                                        // FieldPtr
        {u16, str, blob},                                                    // Field
        {idx(MethodDef)},                                                    // MethodPtr
        {u32, u16, u16, str, blob, idx(Param)},                              // MethodDef
        {idx(Param)},                                                        // ParamPtr
        {u16, u16, str},                                                     // Param
        {idx(TypeDef), coded(TypeDefOrRef)},                                 // InterfaceImpl
        {coded(MemberRefParent), str, blob},                                 // MemberRef
        {C{Col::U8x2}, coded(HasConstant), blob},                            // Constant
        {coded(HasCustomAttribute), coded(CustomAttributeType), blob},       // CustomAttribute
        {coded(HasFieldMarshal), blob},                                      // FieldMarshal
        {u16, coded(HasDeclSecurity), blob},                                 // DeclSecurity
        {u16, u32, idx(TypeDef)},                                            // ClassLayout
        {u32, idx(Field)},                                                   // FieldLayout
        {blob},                                                              // StandAloneSig
        {idx(TypeDef), idx(Event)},                                          // EventMap
        {idx(Event)},                                                        // EventPtr
        {u16, str, coded(TypeDefOrRef)},                                     // Event
        {idx(TypeDef), idx(Property)},                                       // PropertyMap
        {idx(Property)},                                                     // PropertyPtr
        {u16, str, blob},                                                    // Property
        {u16, idx(MethodDef), coded(HasSemantics)},                          // MethodSemantics
        {idx(TypeDef), coded(MethodDefOrRef), coded(MethodDefOrRef)},        // MethodImpl
        {str},                                                               // ModuleRef
        {blob},                                                              // TypeSpec
        {u16, coded(MemberForwarded), str, idx(ModuleRef)},                  // ImplMap
        {u32, idx(Field)},                                                   // FieldRVA
        {u32, u32},                                                          // EncLog
        {u32},                                                               // EncMap
        {u32, u16, u16, u16, u16, u32, blob, str, str},                      // Assembly
        {u32},                                                               // AssemblyProcessor
        {u32, u32, u32},                                                     // AssemblyOS
        {u16, u16, u16, u16, u32, blob, str, str, blob},                     // AssemblyRef
        {u32, idx(AssemblyRef)},                                             // AssemblyRefProcessor
        {u32, u32, u32, idx(AssemblyRef)},                                   // AssemblyRefOS
        {u32, str, blob},                                                    // File
        {u32, u32, str, str, coded(Implementation)},                         // ExportedType
        {u32, u32, str, coded(Implementation)},                              // ManifestResource
        {idx(TypeDef), idx(TypeDef)},                                        // NestedClass
        {u16, u16, coded(TypeOrMethodDef), str},                             // GenericParam
        {coded(MethodDefOrRef), blob},                                       // MethodSpec
        {idx(GenericParam), coded(TypeDefOrRef)},                            // GenericParamConstraint
    }};
    return s;
}

struct Reader {
    const uint8_t* data = nullptr;
    size_t size = 0;
    std::string error;

    // The heaps, as (offset, size) in `data`.
    size_t strings = 0, stringsSize = 0, blob = 0, blobSize = 0, tables = 0, tablesSize = 0;
    bool wideString = false, wideGuid = false, wideBlob = false;
    std::array<uint32_t, kTables> rows{};
    std::array<size_t, kTables> tableAt{};     // offset of each table's first row
    std::array<size_t, kTables> rowSize{};
    std::array<std::vector<size_t>, kTables> columnAt{};   // offset of each column in a row
    std::array<std::vector<size_t>, kTables> columnSize{};

    bool fail(const char* why) { if (error.empty()) error = why; return false; }

    size_t codedSize(int kind) const {
        const auto& k = codedKinds()[kind];
        uint32_t most = 0;
        for (int t : k.tables) if (t >= 0) most = std::max(most, rows[t]);
        return most < (1u << (16 - k.tagBits)) ? 2 : 4;
    }
    size_t columnBytes(const Column& c) const {
        switch (c.kind) {
        case Col::U8x2: case Col::U16: return 2;
        case Col::U32: return 4;
        case Col::Str: return wideString ? 4 : 2;
        case Col::Guid: return wideGuid ? 4 : 2;
        case Col::Blob: return wideBlob ? 4 : 2;
        case Col::Idx: return rows[c.arg] < 65536 ? 2 : 4;
        case Col::Coded: return codedSize(c.arg);
        }
        return 2;
    }

    // Column `col` of row `row` (1-based) of `table`; 0 when out of range.
    uint32_t cell(int table, uint32_t row, size_t col) const {
        if (row == 0 || row > rows[table] || col >= columnAt[table].size()) return 0;
        const size_t at = tableAt[table] + size_t(row - 1) * rowSize[table] + columnAt[table][col];
        return columnSize[table][col] == 4 ? u32(data + at) : u16(data + at);
    }

    std::string string(uint32_t offset) const {
        if (offset >= stringsSize) return {};
        const uint8_t* p = data + strings + offset;
        const size_t most = std::min(stringsSize - offset, kMaxName);
        const void* end = std::memchr(p, 0, most);
        return std::string(reinterpret_cast<const char*>(p), end ? static_cast<const uint8_t*>(end) - p : most);
    }

    // A blob: its bytes (begin, length), nothing when it is out of range.
    bool blobAt(uint32_t offset, const uint8_t*& begin, size_t& length) const {
        if (offset >= blobSize) return false;
        const uint8_t* p = data + blob + offset;
        const size_t left = blobSize - offset;
        size_t head = 0, len = 0;
        if ((p[0] & 0x80) == 0) { head = 1; len = p[0]; }
        else if ((p[0] & 0xC0) == 0x80) { if (left < 2) return false; head = 2; len = (size_t(p[0] & 0x3F) << 8) | p[1]; }
        else if ((p[0] & 0xE0) == 0xC0) {
            if (left < 4) return false;
            head = 4; len = (size_t(p[0] & 0x1F) << 24) | (size_t(p[1]) << 16) | (size_t(p[2]) << 8) | p[3];
        } else return false;
        if (len > left - head) return false;
        begin = p + head; length = len;
        return true;
    }

    bool parse() {
        if (size < 0x40 || data[0] != 'M' || data[1] != 'Z') return fail("not a Windows program or library (no MZ header)");
        const uint32_t pe = u32(data + 0x3C);
        if (pe > size - 24 || std::memcmp(data + pe, "PE\0\0", 4) != 0) return fail("no PE header");
        const uint16_t sectionCount = u16(data + pe + 6), optSize = u16(data + pe + 20);
        const size_t opt = pe + 24;
        if (optSize < 2 || opt + optSize > size) return fail("the optional header is cut short");
        const uint16_t magic = u16(data + opt);
        const size_t dirs = magic == 0x20b ? opt + 112 : magic == 0x10b ? opt + 96 : 0;
        if (!dirs) return fail("an unknown optional header");
        // The directory count and the first 15 directories are within the optional header.
        if (dirs + 15 * 8 > opt + optSize) return fail("not a .NET assembly (no CLI header)");
        const size_t dirCount = u32(data + dirs - 4);
        if (dirCount <= 14) return fail("not a .NET assembly (no CLI header)");
        const uint32_t cliRva = u32(data + dirs + 14 * 8), cliSize = u32(data + dirs + 14 * 8 + 4);
        if (!cliRva || cliSize < 16) return fail("not a .NET assembly (no CLI header)");
        std::vector<Section> sections;
        const size_t table = opt + optSize;
        if (sectionCount > 96 || table + size_t(sectionCount) * 40 > size) return fail("the section table is cut short");
        for (uint16_t i = 0; i < sectionCount; ++i) {
            const uint8_t* s = data + table + size_t(i) * 40;
            sections.push_back({u32(s + 12), u32(s + 8), u32(s + 20), u32(s + 16)});
        }
        auto offsetOf = [&](uint32_t rva, uint32_t length, size_t& out) {
            for (const auto& s : sections) {
                const uint32_t span = std::max(s.vsize, s.rawSize);
                if (rva < s.va || rva - s.va >= span) continue;
                const uint64_t within = rva - s.va;
                if (within + length > s.rawSize) return false;
                const uint64_t at = uint64_t(s.raw) + within;
                if (at + length > size) return false;
                out = static_cast<size_t>(at);
                return true;
            }
            return false;
        };
        size_t cli = 0;
        if (!offsetOf(cliRva, 16, cli)) return fail("the CLI header is outside the file");
        const uint32_t mdRva = u32(data + cli + 8), mdSize = u32(data + cli + 12);
        size_t md = 0;
        if (mdSize < 32 || !offsetOf(mdRva, mdSize, md)) return fail("the metadata is outside the file");
        if (u32(data + md) != 0x424A5342) return fail("the metadata has no BSJB signature");
        const uint32_t versionLength = u32(data + md + 12);
        if (versionLength > 255 || 16 + size_t(versionLength) + 4 > mdSize) return fail("the metadata header is cut short");
        runtimeVersion.assign(reinterpret_cast<const char*>(data + md + 16), strnlen(reinterpret_cast<const char*>(data + md + 16), versionLength));
        size_t at = md + 16 + ((versionLength + 3) & ~3u);
        const size_t mdEnd = md + mdSize;
        if (at + 4 > mdEnd) return fail("the metadata header is cut short");
        const uint16_t streams = u16(data + at + 2);
        at += 4;
        bool haveTables = false;
        for (uint16_t i = 0; i < streams && i < 16; ++i) {
            if (at + 8 > mdEnd) return fail("a stream header is cut short");
            const uint32_t offset = u32(data + at), length = u32(data + at + 4);
            const char* name = reinterpret_cast<const char*>(data + at + 8);
            const size_t nameLength = strnlen(name, std::min<size_t>(32, mdEnd - at - 8));
            if (nameLength >= 32 || at + 8 + nameLength >= mdEnd) return fail("a stream name is cut short");
            at += 8 + ((nameLength + 4) & ~size_t(3));
            if (offset > mdSize || length > mdSize - offset) return fail("a stream is outside the metadata");
            const std::string stream(name, nameLength);
            if (stream == "#Strings") { strings = md + offset; stringsSize = length; }
            else if (stream == "#Blob") { blob = md + offset; blobSize = length; }
            else if (stream == "#~" || stream == "#-") { tables = md + offset; tablesSize = length; haveTables = true; }
        }
        if (!haveTables) return fail("the metadata has no tables");
        if (tablesSize < 24) return fail("the table header is cut short");
        const uint8_t heapSizes = data[tables + 6];
        wideString = heapSizes & 1; wideGuid = heapSizes & 2; wideBlob = heapSizes & 4;
        uint64_t valid = 0;
        for (int b = 0; b < 8; ++b) valid |= uint64_t(data[tables + 8 + b]) << (8 * b);
        size_t cursor = tables + 24;
        const size_t tablesEnd = tables + tablesSize;
        for (int t = 0; t < 64; ++t) {
            if (!(valid >> t & 1)) continue;
            if (cursor + 4 > tablesEnd) return fail("the row counts are cut short");
            const uint32_t n = u32(data + cursor);
            cursor += 4;
            if (t < kTables) rows[t] = n;
            else if (n) return fail("an unknown metadata table");
        }
        if (heapSizes & 0x40) cursor += 4;   // extra data in an uncompressed (#-) stream
        for (int t = 0; t < kTables; ++t) {
            size_t offset = 0;
            for (const auto& c : schema()[t]) {
                columnAt[t].push_back(offset);
                columnSize[t].push_back(columnBytes(c));
                offset += columnBytes(c);
            }
            rowSize[t] = offset;
            tableAt[t] = cursor;
            const uint64_t bytes = uint64_t(rows[t]) * offset;
            if (bytes > tablesEnd - std::min(cursor, tablesEnd)) return fail("a metadata table is cut short");
            cursor += static_cast<size_t>(bytes);
        }
        return true;
    }

    std::string runtimeVersion;

    // "Ns.Name" of a TypeDef, TypeRef: "Name" alone when `full` is false.
    std::string typeDefName(uint32_t row, bool full) const {
        std::string name = string(cell(TypeDef, row, 1));
        stripArity(name);
        const std::string ns = full ? string(cell(TypeDef, row, 2)) : std::string();
        return ns.empty() ? name : ns + "." + name;
    }
    std::string typeRefName(uint32_t row, bool full) const {
        std::string name = string(cell(TypeRef, row, 1));
        stripArity(name);
        const std::string ns = full ? string(cell(TypeRef, row, 2)) : std::string();
        return ns.empty() ? name : ns + "." + name;
    }
    static void stripArity(std::string& name) {
        const size_t tick = name.find('`');
        if (tick != std::string::npos) name.erase(tick);
    }
    // A TypeDefOrRef coded index (the column form: the tag in the low 2 bits).
    std::string typeDefOrRef(uint32_t coded, bool full, int depth) const {
        const uint32_t tag = coded & 3, row = coded >> 2;
        if (tag == 0) return typeDefName(row, full);
        if (tag == 1) return typeRefName(row, full);
        if (tag == 2) {   // a TypeSpec: its signature is a type
            const uint8_t* p = nullptr;
            size_t length = 0;
            if (!blobAt(cell(TypeSpec, row, 0), p, length)) return "?";
            size_t i = 0;
            return typeSig(p, length, i, depth + 1);
        }
        return "?";
    }

    static bool compressed(const uint8_t* p, size_t length, size_t& i, uint32_t& out) {
        if (i >= length) return false;
        const uint8_t b = p[i];
        if ((b & 0x80) == 0) { out = b; i += 1; return true; }
        if ((b & 0xC0) == 0x80) { if (i + 2 > length) return false; out = (uint32_t(b & 0x3F) << 8) | p[i + 1]; i += 2; return true; }
        if ((b & 0xE0) == 0xC0) {
            if (i + 4 > length) return false;
            out = (uint32_t(b & 0x1F) << 24) | (uint32_t(p[i + 1]) << 16) | (uint32_t(p[i + 2]) << 8) | p[i + 3];
            i += 4;
            return true;
        }
        return false;
    }

    // One type of a signature (II.23.2.12), as C# writes it.
    std::string typeSig(const uint8_t* p, size_t length, size_t& i, int depth) const {
        if (depth > 12 || i >= length) return "?";
        const uint8_t e = p[i++];
        static const char* const names[] = {nullptr, "void", "bool", "char", "sbyte", "byte", "short", "ushort",
                                            "int", "uint", "long", "ulong", "float", "double", "string"};
        if (e >= 0x01 && e <= 0x0E) return names[e];
        uint32_t v = 0;
        auto cap = [](std::string text) { if (text.size() > kMaxTypeText) text.resize(kMaxTypeText); return text; };
        switch (e) {
        case 0x0F: return cap(typeSig(p, length, i, depth + 1) + "*");
        case 0x10: return cap("ref " + typeSig(p, length, i, depth + 1));
        case 0x11: case 0x12: {   // VALUETYPE, CLASS: a TypeDefOrRefEncoded
            if (!compressed(p, length, i, v)) return "?";
            return typeDefOrRef(v, false, depth);
        }
        case 0x13: case 0x1E:     // VAR, MVAR: a generic parameter by number
            if (!compressed(p, length, i, v)) return "?";
            return std::string(e == 0x13 ? "T" : "M") + std::to_string(v);
        case 0x14: {              // ARRAY: type, rank, sizes, lower bounds
            std::string inner = typeSig(p, length, i, depth + 1);
            uint32_t rank = 0, count = 0, skip = 0;
            if (!compressed(p, length, i, rank) || rank > 32) return "?";
            if (!compressed(p, length, i, count) || count > 32) return "?";
            for (uint32_t k = 0; k < count; ++k) if (!compressed(p, length, i, skip)) return "?";
            if (!compressed(p, length, i, count) || count > 32) return "?";
            for (uint32_t k = 0; k < count; ++k) if (!compressed(p, length, i, skip)) return "?";
            return cap(inner + "[" + std::string(rank > 1 ? rank - 1 : 0, ',') + "]");
        }
        case 0x15: {              // GENERICINST: CLASS or VALUETYPE, the type, its arguments
            if (i >= length) return "?";
            ++i;
            if (!compressed(p, length, i, v)) return "?";
            std::string text = typeDefOrRef(v, false, depth) + "<";
            uint32_t count = 0;
            if (!compressed(p, length, i, count) || count > 32) return "?";
            for (uint32_t k = 0; k < count; ++k) {
                if (k) text += ", ";
                text += typeSig(p, length, i, depth + 1);
                if (text.size() > kMaxTypeText) return cap(text);
            }
            return cap(text + ">");
        }
        case 0x16: return "TypedReference";
        case 0x18: return "IntPtr";
        case 0x19: return "UIntPtr";
        case 0x1B: return "fnptr";
        case 0x1C: return "object";
        case 0x1D: return cap(typeSig(p, length, i, depth + 1) + "[]");
        case 0x1F: case 0x20:     // a custom modifier before the type
            if (!compressed(p, length, i, v)) return "?";
            return typeSig(p, length, i, depth + 1);
        case 0x45: return typeSig(p, length, i, depth + 1);   // PINNED
        default: return "?";
        }
    }
};

} // namespace

std::optional<DotnetAssembly> parseDotnetAssembly(const uint8_t* data, size_t size, std::string* error) {
    Reader r;
    r.data = data;
    r.size = size;
    if (!data || !r.parse()) { if (error) *error = r.error.empty() ? "not a .NET assembly" : r.error; return std::nullopt; }
    DotnetAssembly out;
    out.runtimeVersion = r.runtimeVersion;
    if (r.rows[Assembly]) {
        out.name = r.string(r.cell(Assembly, 1, 7));
        out.version = std::to_string(r.cell(Assembly, 1, 1)) + "." + std::to_string(r.cell(Assembly, 1, 2)) + "." +
                      std::to_string(r.cell(Assembly, 1, 3)) + "." + std::to_string(r.cell(Assembly, 1, 4));
    } else if (r.rows[Module]) {
        out.name = r.string(r.cell(Module, 1, 1));
    }
    const uint32_t typeCount = r.rows[TypeDef];
    if (typeCount > kMaxTypes) { if (error) *error = "too many types"; return std::nullopt; }
    // Nested classes: the enclosing class of each.
    std::unordered_map<uint32_t, uint32_t> enclosing;
    for (uint32_t n = 1; n <= r.rows[NestedClass]; ++n) {
        const uint32_t inner = r.cell(NestedClass, n, 0), outer = r.cell(NestedClass, n, 1);
        if (inner && outer && inner != outer && inner <= typeCount && outer <= typeCount) enclosing.emplace(inner, outer);
    }
    std::vector<std::string> fullNames(typeCount + 1);
    for (uint32_t t = 1; t <= typeCount; ++t) {
        // Outer/Inner: up the enclosing classes, the outermost with its namespace.
        std::string name = r.typeDefName(t, false);
        uint32_t at = t;
        for (int depth = 0; depth < 16; ++depth) {
            const auto it = enclosing.find(at);
            if (it == enclosing.end()) break;
            at = it->second;
            name = r.typeDefName(at, false) + "/" + name;
        }
        const std::string ns = r.string(r.cell(TypeDef, at, 2));
        fullNames[t] = ns.empty() ? name : ns + "." + name;
    }
    const bool fieldPtr = r.rows[FieldPtr] > 0;
    const uint32_t fieldRows = fieldPtr ? r.rows[FieldPtr] : r.rows[Field];
    size_t fieldsTotal = 0;
    for (uint32_t t = 1; t <= typeCount; ++t) {
        DotnetType type;
        type.flags = r.cell(TypeDef, t, 0);
        type.name = r.typeDefName(t, false);
        type.ns = enclosing.count(t) ? std::string() : r.string(r.cell(TypeDef, t, 2));
        type.fullName = fullNames[t];
        if (t == 1 && type.name == "<Module>") continue;
        const uint32_t extends = r.cell(TypeDef, t, 3);
        if (extends >> 2) {
            const uint32_t tag = extends & 3, row = extends >> 2;
            type.base = tag == 0 && row <= typeCount ? fullNames[row] : r.typeDefOrRef(extends, true, 0);
        }
        type.isInterface = (type.flags & 0x20) != 0;
        type.isEnum = type.base == "System.Enum";
        type.isValueType = type.base == "System.ValueType" || type.isEnum;
        const uint32_t first = r.cell(TypeDef, t, 4);
        const uint32_t next = t < typeCount ? r.cell(TypeDef, t + 1, 4) : fieldRows + 1;
        for (uint32_t f = first; f && f < next && f <= fieldRows; ++f) {
            if (++fieldsTotal > kMaxFields) { if (error) *error = "too many fields"; return std::nullopt; }
            const uint32_t row = fieldPtr ? r.cell(FieldPtr, f, 0) : f;
            if (!row || row > r.rows[Field]) continue;
            DotnetField field;
            const uint32_t flags = r.cell(Field, row, 0);
            field.name = r.string(r.cell(Field, row, 1));
            field.isStatic = (flags & 0x10) != 0;
            field.isLiteral = (flags & 0x40) != 0;
            const uint8_t* p = nullptr;
            size_t length = 0;
            if (r.blobAt(r.cell(Field, row, 2), p, length) && length >= 2 && p[0] == 0x06) {
                size_t i = 1;
                field.type = r.typeSig(p, length, i, 0);
            } else {
                field.type = "?";
            }
            type.fields.push_back(std::move(field));
        }
        out.types.push_back(std::move(type));
    }
    return out;
}

std::optional<DotnetAssembly> readDotnetAssembly(const std::string& path, std::string* error) {
    std::error_code ec;
    if (!std::filesystem::is_regular_file(path, ec)) { if (error) *error = "cannot open " + path; return std::nullopt; }
    const auto size = std::filesystem::file_size(path, ec);
    if (ec || size > (uint64_t(512) << 20)) { if (error) *error = ec ? "cannot read " + path : "the file is over 512 MiB"; return std::nullopt; }
    std::ifstream in(path, std::ios::binary);
    std::vector<uint8_t> bytes(static_cast<size_t>(size));
    if (!in.read(reinterpret_cast<char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()))) {
        if (error) *error = "cannot read " + path;
        return std::nullopt;
    }
    return parseDotnetAssembly(bytes.data(), bytes.size(), error);
}

std::string gameAssemblyInFolder(const std::string& folder) {
    namespace fs = std::filesystem;
    std::error_code ec;
    if (fs::is_regular_file(folder, ec)) return folder;
    if (!fs::is_directory(folder, ec)) return {};
    std::vector<fs::path> candidates;
    for (fs::directory_iterator it(folder, ec), end; !ec && it != end; it.increment(ec)) {
        const fs::path& p = it->path();
        if (it->is_directory(ec)) {
            const std::string name = p.filename().string();
            if (name.size() > 5 && name.compare(name.size() - 5, 5, "_Data") == 0) {
                const fs::path unity = p / "Managed" / "Assembly-CSharp.dll";
                if (fs::is_regular_file(unity, ec)) return unity.string();
            }
            continue;
        }
        std::string ext = p.extension().string();
        std::transform(ext.begin(), ext.end(), ext.begin(), [](unsigned char c) { return char(std::tolower(c)); });
        if (ext == ".exe" || ext == ".dll") candidates.push_back(p);
    }
    std::sort(candidates.begin(), candidates.end());
    // Libraries a game ships with, by their file names.
    auto library = [](std::string name) {
        std::transform(name.begin(), name.end(), name.begin(), [](unsigned char c) { return char(std::tolower(c)); });
        static const char* const prefixes[] = {"monogame", "fna", "microsoft.", "system.", "steamworks", "netstandard",
                                               "mscorlib", "newtonsoft", "nvorbis", "mono.", "xnb", "sharpdx", "lidgren",
                                               "galaxycsharp", "0harmony", "fmod", "bmfont", "gogalaxy", "discord"};
        for (const char* prefix : prefixes) if (name.rfind(prefix, 0) == 0) return true;
        return false;
    };
    std::string best;
    uint64_t bestSize = 0;
    for (const auto& p : candidates) {
        if (library(p.filename().string())) continue;
        const uint64_t size = fs::file_size(p, ec);
        if (ec || size > (uint64_t(512) << 20)) continue;
        // A quick look: a .NET assembly has a CLI header; the largest is the game's.
        std::string why;
        std::ifstream in(p, std::ios::binary);
        std::vector<uint8_t> head(4096);
        in.read(reinterpret_cast<char*>(head.data()), static_cast<std::streamsize>(head.size()));
        head.resize(static_cast<size_t>(std::max<std::streamsize>(in.gcount(), 0)));
        if (head.size() < 0x40 || head[0] != 'M' || head[1] != 'Z') continue;
        if (size > bestSize && readDotnetAssembly(p.string(), &why)) { best = p.string(); bestSize = size; }
    }
    return best;
}

} // namespace ce
