#include "analysis/re_engine.hpp"

#include "scanner/memory_scanner.hpp"

#include <memory>
#include <algorithm>
#include <cstring>
#include <cctype>
#include <exception>
#include <fstream>

namespace ce {

namespace {
constexpr uint32_t kMagic = 0x00424454;   // "TDB\0"
constexpr uint32_t kMinVersion = 40, kMaxVersion = 120;
constexpr size_t kHeaderBytes = 64;
}

std::optional<ReTypeDbCandidate> parseReTypeDbHeader(const uint8_t* bytes, size_t size) {
    if (!bytes || size < kHeaderBytes) return std::nullopt;
    uint32_t words[kHeaderBytes / 4];
    std::memcpy(words, bytes, sizeof words);
    if (words[0] != kMagic || words[1] < kMinVersion || words[1] > kMaxVersion) return std::nullopt;
    ReTypeDbCandidate out;
    out.version = words[1];
    // The counts follow the version (after an "initialized" word in some
    // versions); pointers and offsets read as numbers outside the range.
    for (size_t i = 2; i < 12; ++i)
        if (words[i] >= 16 && words[i] <= 10'000'000) out.counts.push_back(words[i]);
    if (out.counts.size() < 3) return std::nullopt;   // a "TDB" word in other data
    return out;
}

std::vector<ReTypeDbCandidate> findReTypeDatabases(ProcessHandle& proc, size_t limit) {
    std::vector<ReTypeDbCandidate> found;
    ScanConfig config;
    config.valueType = ValueType::Int32;
    config.compareType = ScanCompare::Exact;
    config.intValue = kMagic;
    config.alignment = 4;
    config.byteOrder = ByteOrder::Little;
    std::vector<uintptr_t> hits;
    try {
        MemoryScanner scanner;
        auto result = scanner.firstScan(proc, config);
        // Every "TDB" word is checked: the real header can come after thousands of
        // others (copies on stacks, a sanitizer's old frames).
        for (size_t i = 0; i < result.count() && hits.size() < (size_t(1) << 18); ++i) hits.push_back(result.address(i));
    } catch (const std::exception&) {
        return found;
    }
    auto regions = proc.queryRegions();
    std::sort(regions.begin(), regions.end(), [](const MemoryRegion& a, const MemoryRegion& b) { return a.base < b.base; });
    for (uintptr_t at : hits) {
        uint8_t header[kHeaderBytes];
        auto got = proc.read(at, header, sizeof header);
        if (!got || *got != sizeof header) continue;
        auto candidate = parseReTypeDbHeader(header, sizeof header);
        if (!candidate) continue;
        candidate->address = at;
        auto it = std::upper_bound(regions.begin(), regions.end(), at, [](uintptr_t a, const MemoryRegion& r) { return a < r.base; });
        if (it != regions.begin() && at < std::prev(it)->base + std::prev(it)->size) {
            const std::string& path = std::prev(it)->path;
            candidate->region = path.substr(path.find_last_of('/') == std::string::npos ? 0 : path.find_last_of('/') + 1);
        }
        found.push_back(std::move(*candidate));
    }
    // The loaded database lives in private memory; a file mapped whole
    // (the game's .pak or the program) holds a copy of the header too.
    auto rank = [](const ReTypeDbCandidate& c) {
        const bool file = !c.region.empty() && c.region.front() != '[';
        return std::make_pair(c.counts.size(), file ? 0 : 1);
    };
    std::stable_sort(found.begin(), found.end(), [&](const auto& a, const auto& b) { return rank(a) > rank(b); });
    if (found.size() > limit) found.resize(limit);
    return found;
}

// ── Format version 71 ──
namespace {
constexpr size_t kTypeBytes = 0x48, kTypeImplBytes = 0x30, kFieldBytes = 8, kFieldImplBytes = 12;
constexpr uint32_t kMaxTypes = 4'000'000, kMaxFields = 16'000'000, kMaxImpls = 4'000'000;
constexpr uint64_t kMaxStrings = uint64_t(256) << 20, kMaxSpan = uint64_t(8) << 30;

uint64_t u64At(const std::vector<uint8_t>& bytes, size_t at) { uint64_t v = 0; std::memcpy(&v, bytes.data() + at, 8); return v; }
uint32_t u32At(const std::vector<uint8_t>& bytes, size_t at) { uint32_t v = 0; std::memcpy(&v, bytes.data() + at, 4); return v; }

std::string lowered(std::string_view in) {
    std::string out(in);
    for (char& c : out) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return out;
}
}

std::expected<ReTypeDatabase, std::string> ReTypeDatabase::open(const ReDbRead& read, uint64_t address) {
    uint8_t header[0xF0];
    if (!read || !read(0, header, sizeof header)) return std::unexpected("the type database's header cannot be read");
    uint32_t word[22];
    std::memcpy(word, header, sizeof word);
    if (word[0] != kMagic) return std::unexpected("not a type database: it does not start with TDB");
    if (word[1] != 71)
        return std::unexpected("type database version " + std::to_string(word[1]) + " is not read yet (only 71: Street Fighter 6, "
                               "Resident Evil 4, Monster Hunter Rise: Sunbreak)");
    ReTypeDatabase db;
    db.version_ = word[1];
    db.typeCount_ = word[3];
    db.fieldCount_ = word[5];
    db.typeImplCount_ = word[6];
    db.fieldImplCount_ = word[7];
    const uint32_t stringBytes = word[20];
    if (db.typeCount_ == 0 || db.typeCount_ > kMaxTypes || db.fieldCount_ > kMaxFields || db.typeImplCount_ > kMaxImpls ||
        db.fieldImplCount_ > kMaxImpls || stringBytes == 0 || stringBytes > kMaxStrings)
        return std::unexpected("the type database's counts are out of range");
    // The tables: offsets from the header in a file, pointers in a started game.
    auto place = [&](size_t slot) -> std::optional<uint64_t> {
        uint64_t value = 0;
        std::memcpy(&value, header + 0x58 + slot * 8, 8);
        if (address && value >= address && value - address < kMaxSpan) return value - address;
        if (value != 0 && value < kMaxSpan) return value;
        return std::nullopt;
    };
    struct Table { size_t slot; uint64_t bytes; std::vector<uint8_t>* into; const char* what; };
    const Table tables[] = {
        {1, uint64_t(db.typeCount_) * kTypeBytes, &db.types_, "types"},
        {2, uint64_t(db.typeImplCount_) * kTypeImplBytes, &db.typeImpls_, "type names"},
        {5, uint64_t(db.fieldCount_) * kFieldBytes, &db.fields_, "fields"},
        {6, uint64_t(db.fieldImplCount_) * kFieldImplBytes, &db.fieldImpls_, "field names"},
        {15, stringBytes, &db.strings_, "strings"},
    };
    for (const Table& table : tables) {
        const auto at = place(table.slot);
        if (!at) return std::unexpected(std::string("the type database does not say where its ") + table.what + " are");
        // Its last byte first: a header that claims millions of entries it
        // does not have costs one small read, not the memory for them.
        uint8_t last = 0;
        if (table.bytes == 0 || !read(*at + table.bytes - 1, &last, 1))
            return std::unexpected(std::string("the type database's ") + table.what + " cannot be read");
        table.into->resize(static_cast<size_t>(table.bytes));
        // In pieces: a reader of game memory may refuse one huge read.
        for (uint64_t done = 0; done < table.bytes;) {
            const size_t step = static_cast<size_t>(std::min<uint64_t>(table.bytes - done, size_t(4) << 20));
            if (!read(*at + done, table.into->data() + done, step))
                return std::unexpected(std::string("the type database's ") + table.what + " cannot be read");
            done += step;
        }
    }
    return db;
}

std::string ReTypeDatabase::text(uint32_t offset) const {
    if (offset >= strings_.size()) return {};
    const auto* start = reinterpret_cast<const char*>(strings_.data()) + offset;
    const size_t room = std::min<size_t>(strings_.size() - offset, 512);
    return std::string(start, strnlen(start, room));
}

std::string ReTypeDatabase::fullName(uint32_t index, int depth) const {
    if (index == 0 || index >= typeCount_) return {};
    const size_t at = size_t(index) * kTypeBytes;
    const uint64_t w0 = u64At(types_, at), w1 = u64At(types_, at + 8);
    const uint32_t declaring = static_cast<uint32_t>((w0 >> 38) & 0x7FFFF), impl = static_cast<uint32_t>((w1 >> 38) & 0x3FFFF);
    if (impl >= typeImplCount_) return {};
    const size_t im = size_t(impl) * kTypeImplBytes;
    const std::string name = text(u32At(typeImpls_, im)), space = text(u32At(typeImpls_, im + 4));
    // An array type has no name of its own: its record names the type of
    // its elements ("app.Player[]").
    if (name.empty()) {
        const uint32_t element = static_cast<uint32_t>((w1 >> 19) & 0x7FFFF);
        if (element != 0 && element != index && element < typeCount_ && depth < 16)
            if (const std::string of = fullName(element, depth + 1); !of.empty()) return of + "[]";
    }
    if (declaring != 0 && declaring != index && depth < 16) {
        const std::string outer = fullName(declaring, depth + 1);
        if (!outer.empty()) return outer + "." + name;
    }
    return space.empty() ? name : space + "." + name;
}

std::optional<ReTypeInfo> ReTypeDatabase::type(uint32_t index) const {
    if (index == 0 || index >= typeCount_) return std::nullopt;
    const size_t at = size_t(index) * kTypeBytes;
    const uint64_t w0 = u64At(types_, at), w1 = u64At(types_, at + 8);
    const uint32_t impl = static_cast<uint32_t>((w1 >> 38) & 0x3FFFF);
    if (impl >= typeImplCount_) return std::nullopt;
    ReTypeInfo info;
    info.index = index;
    info.name = fullName(index, 0);
    info.parent = static_cast<uint32_t>((w0 >> 19) & 0x7FFFF);
    if (info.parent >= typeCount_) info.parent = 0;
    const size_t im = size_t(impl) * kTypeImplBytes;
    info.fieldBytes = u32At(typeImpls_, im + 8);
    info.fieldCount = static_cast<uint32_t>((u64At(typeImpls_, im + 0x10) >> 33) & 0xFFFFFF);
    return info;
}

std::vector<ReFieldInfo> ReTypeDatabase::fields(uint32_t index) const {
    std::vector<ReFieldInfo> out;
    const auto info = type(index);
    if (!info) return out;
    const uint32_t first = static_cast<uint32_t>((u64At(types_, size_t(index) * kTypeBytes + 0x20) >> 44) & 0x7FFFF);
    const uint32_t count = std::min<uint32_t>(info->fieldCount, 4096);
    for (uint32_t i = 0; i < count; ++i) {
        const uint64_t field = uint64_t(first) + i;
        if (field >= fieldCount_) break;
        const uint64_t word = u64At(fields_, static_cast<size_t>(field) * kFieldBytes);
        const uint32_t impl = static_cast<uint32_t>((word >> 19) & 0x7FFFF);
        if (impl >= fieldImplCount_) continue;
        const size_t im = size_t(impl) * kFieldImplBytes;
        uint16_t flags = 0;
        std::memcpy(&flags, fieldImpls_.data() + im + 2, 2);
        ReFieldInfo f;
        f.name = text(u32At(fieldImpls_, im + 8) & 0x0FFFFFFF);
        f.type = static_cast<uint32_t>((word >> 38) & 0x7FFFF);
        if (f.type >= typeCount_) f.type = 0;
        f.offset = u32At(fieldImpls_, im + 4) & 0x03FFFFFF;
        f.isStatic = ((flags >> 1) & 0x10) != 0;   // the CLI's FieldAttributes.Static
        out.push_back(std::move(f));
    }
    return out;
}

std::vector<uint32_t> ReTypeDatabase::chain(uint32_t index) const {
    std::vector<uint32_t> out;
    for (uint32_t at = index; at != 0 && out.size() < 64; ) {
        const auto info = type(at);
        if (!info || std::find(out.begin(), out.end(), at) != out.end()) break;
        out.push_back(at);
        at = info->parent;
    }
    return out;
}

std::vector<ReTypeDatabase::ObjectField> ReTypeDatabase::objectFields(uint32_t index) const {
    std::vector<ObjectField> out;
    for (uint32_t owner : chain(index))
        for (auto& field : fields(owner)) {
            if (field.isStatic) continue;
            if (out.size() >= 4096) break;
            out.push_back({std::move(field), owner});
        }
    std::stable_sort(out.begin(), out.end(), [](const ObjectField& a, const ObjectField& b) { return a.field.offset < b.field.offset; });
    return out;
}

std::expected<ReTypeDatabase, std::string> openReTypeDatabaseFile(const std::string& path) {
    const auto at = findReTypeDbInFile(path);
    if (!at) return std::unexpected("no RE Engine type database (TDB) in this file");
    auto file = std::make_shared<std::ifstream>(path, std::ios::binary);
    const uint64_t base = *at;
    return ReTypeDatabase::open([file, base](uint64_t offset, void* out, size_t size) {
        file->clear();
        file->seekg(static_cast<std::streamoff>(base + offset));
        file->read(static_cast<char*>(out), static_cast<std::streamsize>(size));
        return static_cast<size_t>(file->gcount()) == size;
    }, 0);
}

std::expected<ReTypeDatabase, std::string> openReTypeDatabase(ProcessHandle& proc, uintptr_t* where) {
    const auto found = findReTypeDatabases(proc, 1);
    if (found.empty()) return std::unexpected("no RE Engine type database (TDB) in this process");
    const uintptr_t address = found.front().address;
    if (where) *where = address;
    return ReTypeDatabase::open([&proc, address](uint64_t offset, void* out, size_t size) {
        const auto got = proc.read(address + offset, out, size);
        return got && *got == size;
    }, address);
}

std::vector<uint32_t> ReTypeDatabase::find(std::string_view wanted, size_t limit) const {
    std::vector<uint32_t> exact, partial;
    const std::string needle = lowered(wanted);
    if (needle.empty() || limit == 0) return exact;
    for (uint32_t i = 1; i < typeCount_ && exact.size() + partial.size() < limit * 4; ++i) {
        // A type's own record (generic uses repeat a definition under other indexes).
        if (static_cast<uint32_t>(u64At(types_, size_t(i) * kTypeBytes) & 0x7FFFF) != i) continue;
        const std::string name = lowered(fullName(i, 0));
        if (name.empty()) continue;
        if (name == needle) exact.push_back(i);
        else if (name.find(needle) != std::string::npos) partial.push_back(i);
    }
    exact.insert(exact.end(), partial.begin(), partial.end());
    if (exact.size() > limit) exact.resize(limit);
    return exact;
}

std::optional<uint64_t> findReTypeDbInFile(const std::string& path) {
    std::ifstream file(path, std::ios::binary);
    if (!file) return std::nullopt;
    constexpr size_t kChunk = size_t(8) << 20;
    std::vector<uint8_t> buffer(kChunk + kHeaderBytes);
    uint64_t base = 0;
    size_t carried = 0;
    while (file) {
        file.read(reinterpret_cast<char*>(buffer.data()) + carried, static_cast<std::streamsize>(kChunk));
        const size_t got = carried + static_cast<size_t>(file.gcount());
        if (got < kHeaderBytes) break;
        for (size_t i = 0; i + kHeaderBytes <= got; i += 4) {   // the header is aligned in every file seen
            uint32_t magic = 0;
            std::memcpy(&magic, buffer.data() + i, 4);
            if (magic == kMagic && parseReTypeDbHeader(buffer.data() + i, kHeaderBytes)) return base + i;
        }
        // Keep the last bytes, so a header across two pieces is seen.
        carried = kHeaderBytes - 4;
        std::memmove(buffer.data(), buffer.data() + got - carried, carried);
        base += got - carried;
    }
    return std::nullopt;
}

} // namespace ce
