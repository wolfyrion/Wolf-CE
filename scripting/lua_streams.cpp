/// Lua Stream and StringList userdata.
///
/// Stream: byte-oriented sequential access. Backed by an in-memory buffer
/// (createMemoryStream) or an on-disk file (createFileStream). Methods
/// mirror CE's TMemoryStream / TFileStream surface enough that table
/// scripts reading config blobs, saving state, etc. just work.
///
/// StringList: TStringList-style ordered string list. add/delete/get/set,
/// getText/setText to serialise as \n-joined text, saveToFile/loadFromFile.

#include "core/table_files.hpp"
#include <strings.h>

extern "C" {
#include <lua.h>
#include <lauxlib.h>
}

#include <algorithm>
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <filesystem>
#include <new>
#include <optional>
#include <sstream>
#include <string>
#include <vector>

#include <sys/stat.h>

#include "scripting/lua_files.hpp"
#include "scripting/lua_safe.hpp"

#undef lua_pushcfunction
#define lua_pushcfunction(L, f) ce::pushSafeLuaFunction((L), (f))
#undef lua_register
#define lua_register(L, n, f) ce::registerSafeLuaFunction((L), (n), (f))
#define luaL_setfuncs(L, f, n) ce::setSafeLuaFunctions((L), (f), (n))

namespace ce {

namespace {

constexpr const char* STREAM_MT     = "ce.Stream";
constexpr const char* STRINGLIST_MT = "ce.StringList";

// ── Stream ──

enum class StreamKind { Memory, File };

// Upper bound on a memory stream / loaded file buffer. Caps allocations driven
// by a script-controlled seek+write or an oversized/unseekable file so the
// std::vector allocation can't throw bad_alloc/length_error out of a
// lua_CFunction (which would unwind through liblua's C frames = UB/terminate).
constexpr size_t kMaxStreamBytes = 512u * 1024 * 1024; // 512 MB

struct LuaStream {
    StreamKind kind;
    // Memory backing.
    std::vector<uint8_t>* mem;
    size_t memPos;
    // File backing.
    std::fstream* file;
    bool readOnly;
    std::string* path;
    std::ios::openmode openMode;
};

LuaStream* checkStream(lua_State* L, int idx) {
    auto* s = static_cast<LuaStream*>(luaL_checkudata(L, idx, STREAM_MT));
    if ((s->kind == StreamKind::Memory && !s->mem) ||
        (s->kind == StreamKind::File && (!s->file || !s->file->is_open())))
        luaL_error(L, "stream is closed");
    return s;
}

std::streampos filePosition(LuaStream* s) {
    return (s->openMode & std::ios::in) ? s->file->tellg() : s->file->tellp();
}

void fileSeek(LuaStream* s, std::streamoff pos, std::ios::seekdir dir = std::ios::beg) {
    s->file->clear();
    if (s->openMode & std::ios::in) s->file->seekg(pos, dir);
    else s->file->seekp(pos, dir);
}

std::streampos fileSize(LuaStream* s) {
    auto cur = filePosition(s);
    fileSeek(s, 0, std::ios::end);
    auto end = filePosition(s);
    if (cur >= 0) fileSeek(s, cur);
    return end;
}

void pushMemoryStream(lua_State* L) {
    auto* s = static_cast<LuaStream*>(lua_newuserdata(L, sizeof(LuaStream)));
    s->kind = StreamKind::Memory;
    s->mem = new std::vector<uint8_t>();
    s->memPos = 0;
    s->file = nullptr;
    s->readOnly = false;
    s->path = nullptr;
    s->openMode = {};
    luaL_setmetatable(L, STREAM_MT);
}

void pushFileStream(lua_State* L, const std::string& path, const std::string& mode) {
    // stdio-like modes: "w" must truncate (and create); the old in|out mapping
    // neither truncated nor created, so a "w" script silently read stale data.
    const bool hasR    = mode.find('r') != std::string::npos || mode == "rw";
    const bool hasW    = mode.find('w') != std::string::npos;
    const bool hasA    = mode.find('a') != std::string::npos;
    const bool hasPlus = mode.find('+') != std::string::npos || mode == "rw";
    auto openMode = std::ios::binary;
    bool readOnly = true;
    if (hasW || hasA || hasPlus) {
        openMode |= std::ios::out;
        readOnly = false;
    }
    if (hasW && mode != "rw") openMode |= std::ios::trunc;
    if (hasA) openMode |= std::ios::app;
    if (hasR || hasPlus) openMode |= std::ios::in;
    if (!(openMode & (std::ios::in | std::ios::out))) openMode |= std::ios::in;
    // A write target is opened without following a symbolic link (see
    // lua_files.hpp); reading follows links as usual.
    auto open = [&](std::fstream& stream, std::ios::openmode how) {
        if (readOnly) stream.open(path, how);
        else openNoFollow(stream, path, how);
    };
    auto* fs = new std::fstream();
    open(*fs, openMode);
    if (!fs->is_open() && mode == "rw") {
        std::error_code ec;
        if (!std::filesystem::exists(path, ec) && !ec) {
            fs->clear();
            open(*fs, openMode | std::ios::trunc);
        }
    }
    if (!fs->is_open()) {
        delete fs;
        lua_pushnil(L);
        return;
    }
    auto* s = static_cast<LuaStream*>(lua_newuserdata(L, sizeof(LuaStream)));
    s->kind = StreamKind::File;
    s->mem = nullptr;
    s->memPos = 0;
    s->file = fs;
    s->readOnly = readOnly;
    s->path = new std::string(path);
    s->openMode = openMode;
    luaL_setmetatable(L, STREAM_MT);
}

// The next `count` bytes as a Lua string (fewer at the end): what read and
// the typed readers take.
int l_stream_readText(lua_State* L) {
    auto* s = checkStream(L, 1);
    lua_Integer n = luaL_checkinteger(L, 2);
    if (n <= 0) { lua_pushstring(L, ""); return 1; }
    // Clamp the request to the bytes actually available BEFORE allocating, so a
    // script asking for read(0x7fffffffffff) on a tiny/empty stream cannot force
    // a multi-terabyte allocation (bad_alloc / OOM-kill).
    size_t want = (size_t)n;
    if (s->kind == StreamKind::Memory) {
        size_t avail = s->mem->size() > s->memPos ? s->mem->size() - s->memPos : 0;
        want = std::min<size_t>(want, avail);
    } else {
        if (!(s->openMode & std::ios::in)) return luaL_error(L, "stream is write-only");
        // File: clamp to remaining bytes (size - current read position).
        s->file->clear();
        std::streampos cur = filePosition(s);
        std::streampos end = fileSize(s);
        size_t remaining = (cur >= 0 && end >= cur)
                               ? (size_t)(end - cur)
                               : (size_t)0;
        want = std::min<size_t>(want, remaining);
    }
    if (want > kMaxStreamBytes) return luaL_error(L, "stream read exceeds maximum size");
    std::string buf;
    buf.resize(want);
    size_t got = 0;
    if (s->kind == StreamKind::Memory) {
        if (want > 0) std::memcpy(buf.data(), s->mem->data() + s->memPos, want);
        s->memPos += want;
        got = want;
    } else {
        // At EOF want==0; skip the read entirely. gcount() is NOT reset by a
        // skipped read, so reading it here would return the previous read's
        // count and yield stale NUL bytes (breaking `while #chunk>0` loops).
        if (want > 0) {
            s->file->read(buf.data(), (std::streamsize)want);
            got = (size_t)s->file->gcount();
        }
    }
    buf.resize(got);
    lua_pushlstring(L, buf.data(), buf.size());
    return 1;
}

// read(count): a byte table, as Cheat Engine's.
int l_stream_read(lua_State* L) {
    checkStream(L, 1);
    const lua_Integer count = luaL_checkinteger(L, 2);
    lua_pushcfunction(L, l_stream_readText);
    lua_pushvalue(L, 1);
    lua_pushinteger(L, count);
    lua_call(L, 2, 1);
    size_t size = 0;
    const char* bytes = lua_tolstring(L, -1, &size);
    lua_createtable(L, static_cast<int>(std::min<size_t>(size, 1u << 20)), 0);
    for (size_t i = 0; i < size; ++i) {
        lua_pushinteger(L, static_cast<unsigned char>(bytes[i]));
        lua_rawseti(L, -2, static_cast<lua_Integer>(i + 1));
    }
    return 1;
}

int l_stream_write(lua_State* L);

namespace {
void pushStreamBytes(lua_State* L, int stream, lua_Integer count) {
    lua_pushcfunction(L, l_stream_readText);
    lua_pushvalue(L, stream);
    lua_pushinteger(L, count);
    lua_call(L, 2, 1);
}
// readByte/readWord/readDword (unsigned) and readQword (signed), little endian.
template <size_t N>
int readNumber(lua_State* L) {
    checkStream(L, 1);
    pushStreamBytes(L, 1, N);
    size_t size = 0;
    const auto* bytes = reinterpret_cast<const unsigned char*>(lua_tolstring(L, -1, &size));
    if (size < N) { lua_pushnil(L); return 1; }
    uint64_t value = 0;
    for (size_t i = 0; i < N; ++i) value |= static_cast<uint64_t>(bytes[i]) << (8 * i);
    lua_pushinteger(L, static_cast<lua_Integer>(value));
    return 1;
}
template <size_t N>
int writeNumber(lua_State* L) {
    checkStream(L, 1);
    const uint64_t value = static_cast<uint64_t>(luaL_checkinteger(L, 2));
    char bytes[8];
    for (size_t i = 0; i < N; ++i) bytes[i] = static_cast<char>((value >> (8 * i)) & 0xFF);
    lua_pushcfunction(L, l_stream_write);
    lua_pushvalue(L, 1);
    lua_pushlstring(L, bytes, N);
    lua_call(L, 2, 0);
    return 0;
}
// UTF-16LE <-> UTF-8 (unpaired surrogates become U+FFFD).
std::string utf16ToUtf8(const unsigned char* data, size_t units) {
    std::string out;
    for (size_t i = 0; i < units; ++i) {
        uint32_t c = data[2 * i] | (data[2 * i + 1] << 8);
        if (c >= 0xD800 && c <= 0xDBFF && i + 1 < units) {
            const uint32_t low = data[2 * i + 2] | (data[2 * i + 3] << 8);
            if (low >= 0xDC00 && low <= 0xDFFF) { c = 0x10000 + ((c - 0xD800) << 10) + (low - 0xDC00); ++i; }
            else c = 0xFFFD;
        } else if (c >= 0xD800 && c <= 0xDFFF) {
            c = 0xFFFD;
        }
        if (c < 0x80) out += static_cast<char>(c);
        else if (c < 0x800) { out += static_cast<char>(0xC0 | (c >> 6)); out += static_cast<char>(0x80 | (c & 0x3F)); }
        else if (c < 0x10000) { out += static_cast<char>(0xE0 | (c >> 12)); out += static_cast<char>(0x80 | ((c >> 6) & 0x3F)); out += static_cast<char>(0x80 | (c & 0x3F)); }
        else { out += static_cast<char>(0xF0 | (c >> 18)); out += static_cast<char>(0x80 | ((c >> 12) & 0x3F)); out += static_cast<char>(0x80 | ((c >> 6) & 0x3F)); out += static_cast<char>(0x80 | (c & 0x3F)); }
    }
    return out;
}
std::string utf8ToUtf16(const std::string& text) {
    std::string out;
    auto unit = [&](uint32_t u) { out += static_cast<char>(u & 0xFF); out += static_cast<char>((u >> 8) & 0xFF); };
    for (size_t i = 0; i < text.size();) {
        const unsigned char b = static_cast<unsigned char>(text[i]);
        uint32_t c = 0xFFFD;
        size_t n = 1;
        if (b < 0x80) c = b;
        else if ((b & 0xE0) == 0xC0 && i + 1 < text.size()) { c = ((b & 0x1F) << 6) | (text[i + 1] & 0x3F); n = 2; }
        else if ((b & 0xF0) == 0xE0 && i + 2 < text.size()) { c = ((b & 0x0F) << 12) | ((text[i + 1] & 0x3F) << 6) | (text[i + 2] & 0x3F); n = 3; }
        else if ((b & 0xF8) == 0xF0 && i + 3 < text.size()) {
            c = ((b & 0x07) << 18) | ((text[i + 1] & 0x3F) << 12) | ((text[i + 2] & 0x3F) << 6) | (text[i + 3] & 0x3F);
            n = 4;
        }
        if (c >= 0x10000) { c -= 0x10000; unit(0xD800 + (c >> 10)); unit(0xDC00 + (c & 0x3FF)); }
        else unit(c);
        i += n;
    }
    return out;
}
} // namespace

int l_stream_readByte(lua_State* L) { return readNumber<1>(L); }
int l_stream_readWord(lua_State* L) { return readNumber<2>(L); }
int l_stream_readDword(lua_State* L) { return readNumber<4>(L); }
int l_stream_readQword(lua_State* L) { return readNumber<8>(L); }
int l_stream_writeByte(lua_State* L) { return writeNumber<1>(L); }
int l_stream_writeWord(lua_State* L) { return writeNumber<2>(L); }
int l_stream_writeDword(lua_State* L) { return writeNumber<4>(L); }
int l_stream_writeQword(lua_State* L) { return writeNumber<8>(L); }

// readString(count): that many characters (bytes).
int l_stream_readString(lua_State* L) {
    checkStream(L, 1);
    pushStreamBytes(L, 1, luaL_checkinteger(L, 2));
    return 1;
}
// readWideString(count): that many UTF-16 characters, as UTF-8.
int l_stream_readWideString(lua_State* L) {
    checkStream(L, 1);
    const lua_Integer count = luaL_checkinteger(L, 2);
    if (count < 0 || static_cast<uint64_t>(count) > kMaxStreamBytes / 2) return luaL_argerror(L, 2, "count out of range");
    pushStreamBytes(L, 1, count * 2);
    size_t size = 0;
    const auto* bytes = reinterpret_cast<const unsigned char*>(lua_tolstring(L, -1, &size));
    const std::string text = utf16ToUtf8(bytes, size / 2);
    lua_pushlstring(L, text.data(), text.size());
    return 1;
}
// writeString(text, include0terminator)
int l_stream_writeString(lua_State* L) {
    checkStream(L, 1);
    size_t size = 0;
    const char* text = luaL_checklstring(L, 2, &size);
    const bool zero = lua_toboolean(L, 3);
    lua_pushcfunction(L, l_stream_write);
    lua_pushvalue(L, 1);
    lua_pushlstring(L, text, size);
    if (zero) { lua_pushlstring(L, "\0", 1); lua_concat(L, 2); }
    lua_call(L, 2, 0);
    return 0;
}
int l_stream_writeWideString(lua_State* L) {
    checkStream(L, 1);
    const char* text = luaL_checkstring(L, 2);
    const bool zero = lua_toboolean(L, 3);
    {
        std::string wide = utf8ToUtf16(text);
        if (zero) wide.append(2, '\0');
        lua_pushlstring(L, wide.data(), wide.size());
    }
    const int bytes = lua_gettop(L);
    lua_pushcfunction(L, l_stream_write);
    lua_pushvalue(L, 1);
    lua_pushvalue(L, bytes);
    lua_call(L, 2, 0);
    return 0;
}
// readAnsiString / writeAnsiString: a dword length, then the bytes.
int l_stream_readAnsiString(lua_State* L) {
    checkStream(L, 1);
    readNumber<4>(L);
    if (lua_isnil(L, -1)) return 1;
    const lua_Integer length = lua_tointeger(L, -1);
    if (static_cast<uint64_t>(length) > kMaxStreamBytes) return luaL_error(L, "readAnsiString: length %d is too large", static_cast<int>(length));
    pushStreamBytes(L, 1, length);
    return 1;
}
int l_stream_writeAnsiString(lua_State* L) {
    checkStream(L, 1);
    size_t size = 0;
    luaL_checklstring(L, 2, &size);
    if (size > 0xFFFFFFFFu) return luaL_error(L, "writeAnsiString: the string is too long");
    lua_pushcfunction(L, writeNumber<4>);
    lua_pushvalue(L, 1);
    lua_pushinteger(L, static_cast<lua_Integer>(size));
    lua_call(L, 2, 0);
    lua_pushcfunction(L, l_stream_write);
    lua_pushvalue(L, 1);
    lua_pushvalue(L, 2);
    lua_call(L, 2, 0);
    return 0;
}
// copyFrom(source, count): count bytes of the source from its position; 0
// copies the whole source from its start (Delphi's TStream.CopyFrom).
int l_stream_copyFrom(lua_State* L) {
    checkStream(L, 1);
    checkStream(L, 2);
    lua_Integer count = luaL_optinteger(L, 3, 0);
    if (count == 0) {
        lua_getfield(L, 2, "Size");
        count = lua_tointeger(L, -1);
        lua_pop(L, 1);
        lua_pushinteger(L, 0);
        lua_setfield(L, 2, "Position");
    }
    pushStreamBytes(L, 2, count);
    lua_pushcfunction(L, l_stream_write);
    lua_pushvalue(L, 1);
    lua_pushvalue(L, -3);
    lua_call(L, 2, 1);
    return 1;   // the bytes copied
}

int l_stream_write(lua_State* L) {
    auto* s = checkStream(L, 1);
    size_t len = 0;
    const char* data = nullptr;
    if (lua_istable(L, 2)) {
        // CE's form: write(bytetable, count OPTIONAL). The bytes go through a
        // Lua buffer: a Lua error here must not skip a C++ destructor.
        const lua_Integer available = static_cast<lua_Integer>(lua_rawlen(L, 2));
        const lua_Integer count = luaL_optinteger(L, 3, available);
        if (count < 0 || count > available) return luaL_error(L, "stream write count out of range");
        if (static_cast<uint64_t>(count) > kMaxStreamBytes) return luaL_error(L, "stream write exceeds maximum size");
        luaL_Buffer buffer;
        luaL_buffinit(L, &buffer);
        for (lua_Integer i = 1; i <= count; ++i) {
            lua_rawgeti(L, 2, i);
            const int isNumber = lua_isinteger(L, -1);
            const lua_Integer value = lua_tointeger(L, -1);
            lua_pop(L, 1);
            if (!isNumber) return luaL_error(L, "stream write: byte %d is not an integer", static_cast<int>(i));
            luaL_addchar(&buffer, static_cast<char>(value & 0xFF));
        }
        luaL_pushresult(&buffer);
        data = lua_tolstring(L, -1, &len);
    } else {
        data = luaL_checklstring(L, 2, &len);
    }
    if (s->kind == StreamKind::Memory) {
        // Overwrite at current position, extending the buffer if needed.
        // Reject a script-controlled position/length that would force an
        // unbounded (throwing) allocation.
        if (s->memPos > kMaxStreamBytes || len > kMaxStreamBytes - s->memPos)
            return luaL_error(L, "stream write exceeds maximum size");
        if (s->memPos + len > s->mem->size())
            s->mem->resize(s->memPos + len);
        if (len) std::memcpy(s->mem->data() + s->memPos, data, len);
        s->memPos += len;
    } else {
        if (s->readOnly) return luaL_error(L, "stream is read-only");
        s->file->write(data, (std::streamsize)len);
        s->file->flush();
        if (!*s->file) return luaL_error(L, "stream write failed");
    }
    lua_pushinteger(L, (lua_Integer)len);
    return 1;
}

int l_stream_seek(lua_State* L) {
    auto* s = checkStream(L, 1);
    lua_Integer pos = luaL_checkinteger(L, 2);
    if (pos < 0) pos = 0;
    if (s->kind == StreamKind::Memory) {
        s->memPos = (size_t)pos;
    } else {
        fileSeek(s, pos);
        if (!*s->file) return luaL_error(L, "stream seek failed");
    }
    lua_pushinteger(L, pos);
    return 1;
}

int l_stream_position(lua_State* L) {
    auto* s = checkStream(L, 1);
    if (s->kind == StreamKind::Memory)
        lua_pushinteger(L, (lua_Integer)s->memPos);
    else
        lua_pushinteger(L, (lua_Integer)filePosition(s));
    return 1;
}

int l_stream_size(lua_State* L) {
    auto* s = checkStream(L, 1);
    if (s->kind == StreamKind::Memory) {
        lua_pushinteger(L, (lua_Integer)s->mem->size());
    } else {
        auto end = fileSize(s);
        lua_pushinteger(L, (lua_Integer)end);
    }
    return 1;
}

int l_stream_saveToFile(lua_State* L) {
    auto* s = checkStream(L, 1);
    const char* path = luaL_checkstring(L, 2);
    if (s->kind == StreamKind::File) {
        s->file->flush();
        if (!*s->file) { lua_pushboolean(L, 0); return 1; }
        std::error_code ec;
        if (std::filesystem::equivalent(*s->path, path, ec) && !ec) {
            lua_pushboolean(L, 1);
            return 1;
        }
        if (!(s->openMode & std::ios::in)) { lua_pushboolean(L, 0); return 1; }
    }
    std::ofstream out;
    if (!openNoFollow(out, path, std::ios::out | std::ios::binary | std::ios::trunc)) {
        lua_pushboolean(L, 0);
        return 1;
    }
    if (s->kind == StreamKind::Memory) {
        out.write(reinterpret_cast<const char*>(s->mem->data()), (std::streamsize)s->mem->size());
    } else {
        auto cur = filePosition(s);
        fileSeek(s, 0);
        std::vector<char> buf(4096);
        while (s->file->read(buf.data(), buf.size()) || s->file->gcount() > 0)
            out.write(buf.data(), s->file->gcount());
        if (s->file->bad()) out.setstate(std::ios::failbit);
        fileSeek(s, cur);
    }
    out.close();
    lua_pushboolean(L, !out.fail());
    return 1;
}

int l_stream_loadFromFile(lua_State* L) {
    auto* s = checkStream(L, 1);
    const char* path = luaL_checkstring(L, 2);
    ce::checkLuaFileRead(L, path);
    if (s->kind == StreamKind::File && s->readOnly) return luaL_error(L, "stream is read-only");
    std::ifstream in(path, std::ios::binary | std::ios::ate);
    if (!in.is_open()) { lua_pushboolean(L, 0); return 1; }
    std::streamoff rawSz = in.tellg();
    // tellg() returns -1 for unseekable/special files; reject that and any file
    // larger than the cap before allocating so the vector ctor can't throw.
    if (rawSz < 0) { lua_pushboolean(L, 0); return 1; }
    size_t sz = static_cast<size_t>(rawSz);
    if (sz > kMaxStreamBytes) {
        in.close();   // a Lua error longjmps past the stream's destructor
        return luaL_error(L, "file too large to load into stream");
    }
    in.seekg(0);
    std::vector<uint8_t> buf(sz);
    in.read(reinterpret_cast<char*>(buf.data()), (std::streamsize)sz);
    if (!in) { lua_pushboolean(L, 0); return 1; }
    in.close();
    if (s->kind == StreamKind::Memory) {
        *s->mem = std::move(buf);
        s->memPos = 0;
    } else {
        s->file->close();
        std::ofstream out;
        if (openNoFollow(out, *s->path, std::ios::out | std::ios::binary | std::ios::trunc))
            out.write(reinterpret_cast<const char*>(buf.data()), (std::streamsize)buf.size());
        else
            out.setstate(std::ios::failbit);
        out.close();
        s->file->clear();
        openNoFollow(*s->file, *s->path, s->openMode & ~std::ios::trunc);
        if (!out || !s->file->is_open()) { lua_pushboolean(L, 0); return 1; }
        fileSeek(s, 0);
    }
    lua_pushboolean(L, 1);
    return 1;
}

int l_stream_clear(lua_State* L) {
    auto* s = checkStream(L, 1);
    if (s->kind == StreamKind::Memory) {
        s->mem->clear();
        s->memPos = 0;
    } else {
        return luaL_error(L, "clear() is only valid on memory streams");
    }
    return 0;
}

int l_stream_close(lua_State* L) {
    auto* s = static_cast<LuaStream*>(luaL_checkudata(L, 1, STREAM_MT));
    if (s->kind == StreamKind::File && s->file) {
        s->file->close();
    }
    return 0;
}

int l_stream__gc(lua_State* L) {
    auto* s = static_cast<LuaStream*>(luaL_checkudata(L, 1, STREAM_MT));
    if (s->kind == StreamKind::Memory) {
        delete s->mem;
        s->mem = nullptr;
    } else if (s->file) {
        s->file->close();
        delete s->file;
        s->file = nullptr;
    }
    delete s->path;
    s->path = nullptr;
    return 0;
}

int l_stream__index(lua_State* L) {
    luaL_checkudata(L, 1, STREAM_MT);
    const char* key = luaL_checkstring(L, 2);
    luaL_getmetatable(L, STREAM_MT);
    lua_getfield(L, -1, "__methods");
    lua_getfield(L, -1, key);
    if (!lua_isnil(L, -1)) { bindMethod(L, 1); return 1; }   // '.' and ':' calls
    lua_pop(L, 3);
    // Property accessors; Lazarus properties ignore case (CE tables write
    // stream.size and stream.Size alike).
    if (!strcasecmp(key, "Position")) return l_stream_position(L);
    if (!strcasecmp(key, "Size"))     return l_stream_size(L);
    if (!strcasecmp(key, "Memory")) {
        // A memory stream's bytes in Wolf CE's own memory, for readStringLocal
        // and the other *Local readers (CE's TMemoryStream.Memory).
        auto* s = checkStream(L, 1);
        if (s->kind == StreamKind::Memory && s->mem) {
            if (s->mem->capacity() == s->mem->size()) s->mem->reserve(s->mem->size() + 1);
            *(s->mem->data() + s->mem->size()) = 0;   // spare byte: a C string ends here
            lua_pushinteger(L, static_cast<lua_Integer>(reinterpret_cast<uintptr_t>(s->mem->data())));
        } else {
            lua_pushnil(L);
        }
        return 1;
    }
    if (!strcasecmp(key, "DataString")) {
        // CE's TStringStream.DataString: the whole contents as a string (any
        // memory stream here).
        auto* stream = checkStream(L, 1);
        if (stream->kind != StreamKind::Memory) { lua_pushnil(L); return 1; }
        // An empty vector's data() may be null, which Lua must not be given.
        if (stream->mem->empty()) { lua_pushliteral(L, ""); return 1; }
        lua_pushlstring(L, reinterpret_cast<const char*>(stream->mem->data()), stream->mem->size());
        return 1;
    }
    lua_pushnil(L);
    return 1;
}

// stream.Position = n, and for a memory stream stream.DataString = s
// (replaces the contents; the position stays, clamped to the new size).
int l_stream__newindex(lua_State* L) {
    auto* stream = checkStream(L, 1);
    const char* key = luaL_checkstring(L, 2);
    if (!strcasecmp(key, "Position")) {
        const lua_Integer position = luaL_checkinteger(L, 3);
        if (position < 0) return luaL_error(L, "stream position must not be negative");
        if (stream->kind == StreamKind::Memory) stream->memPos = static_cast<size_t>(position);
        else fileSeek(stream, static_cast<std::streamoff>(position));
        return 0;
    }
    if (!strcasecmp(key, "DataString") && stream->kind == StreamKind::Memory) {
        size_t length = 0;
        const char* text = luaL_checklstring(L, 3, &length);
        if (length > kMaxStreamBytes) return luaL_error(L, "DataString is too large");
        stream->mem->assign(text, text + length);
        stream->memPos = std::min(stream->memPos, stream->mem->size());
        return 0;
    }
    return luaL_error(L, "stream has no settable property '%s'", key);
}

// loadFromFileNoError / saveToFileNoError: true, or false and the reason,
// instead of an error.
template <lua_CFunction Fn>
int streamNoError(lua_State* L) {
    lua_pushcfunction(L, Fn);
    lua_insert(L, 1);
    if (lua_pcall(L, lua_gettop(L) - 1, 1, 0) != LUA_OK) {
        lua_pushboolean(L, 0);
        lua_insert(L, -2);
        return 2;
    }
    lua_pushboolean(L, lua_isnil(L, -1) || lua_toboolean(L, -1));
    return 1;
}

void buildStreamMetatable(lua_State* L) {
    luaL_newmetatable(L, STREAM_MT);
    lua_newtable(L);
    static const luaL_Reg methods[] = {
        {"read",         l_stream_read},
        {"write",        l_stream_write},
        {"seek",         l_stream_seek},
        {"getPosition",  l_stream_position},
        {"getSize",      l_stream_size},
        {"saveToFile",   ce::guardFileWrite<l_stream_saveToFile>},
        {"loadFromFile", l_stream_loadFromFile},
        {"loadFromFileNoError", streamNoError<l_stream_loadFromFile>},
        {"saveToFileNoError",   streamNoError<ce::guardFileWrite<l_stream_saveToFile>>},
        {"clear",        l_stream_clear},
        {"close",        l_stream_close},
        {"readByte",     l_stream_readByte},
        {"readWord",     l_stream_readWord},
        {"readDword",    l_stream_readDword},
        {"readQword",    l_stream_readQword},
        {"writeByte",    l_stream_writeByte},
        {"writeWord",    l_stream_writeWord},
        {"writeDword",   l_stream_writeDword},
        {"writeQword",   l_stream_writeQword},
        {"readString",   l_stream_readString},
        {"readWideString", l_stream_readWideString},
        {"writeString",  l_stream_writeString},
        {"writeWideString", l_stream_writeWideString},
        {"readAnsiString", l_stream_readAnsiString},
        {"writeAnsiString", l_stream_writeAnsiString},
        {"copyFrom",     l_stream_copyFrom},
        {nullptr, nullptr},
    };
    luaL_setfuncs(L, methods, 0);
    lua_setfield(L, -2, "__methods");

    lua_pushcfunction(L, l_stream__index); lua_setfield(L, -2, "__index");
    lua_pushcfunction(L, l_stream__newindex); lua_setfield(L, -2, "__newindex");
    lua_pushcfunction(L, l_stream__gc);    lua_setfield(L, -2, "__gc");
    lua_pop(L, 1);
}

int l_createMemoryStream(lua_State* L) {
    pushMemoryStream(L);
    return 1;
}

// createStringStream(string): a memory stream holding the string, at position 0.
int l_createStringStream(lua_State* L) {
    size_t length = 0;
    const char* text = luaL_optlstring(L, 1, "", &length);
    if (length > kMaxStreamBytes) return luaL_error(L, "createStringStream: the string is too large");
    pushMemoryStream(L);
    auto* stream = static_cast<LuaStream*>(lua_touserdata(L, -1));
    stream->mem->assign(text, text + length);
    return 1;
}

int l_createFileStream(lua_State* L) {
    const char* path = luaL_checkstring(L, 1);
    // Reading only, unless writing files is allowed (see guardFileWrite).
    const bool unsafe = ce::luaUnsafeAllowed(L);
    const char* mode = luaL_optstring(L, 2, unsafe ? "rw" : "r");
    if (!unsafe && std::strpbrk(mode, "wa+"))
        return luaL_error(L, "createFileStream: writing files is blocked; launch with WOLFCE_LUA_ALLOW_UNSAFE=1 "
                             "for tables you trust (see SECURITY.md)");
    pushFileStream(L, path, mode);
    return 1;
}

// ── StringList ──

struct LuaStringList {
    std::vector<std::string>* items;
};

LuaStringList* checkSL(lua_State* L, int idx) {
    auto* sl = static_cast<LuaStringList*>(luaL_checkudata(L, idx, STRINGLIST_MT));
    if (!sl->items) luaL_error(L, "string list is destroyed");
    return sl;
}

void pushStringList(lua_State* L) {
    auto* sl = static_cast<LuaStringList*>(lua_newuserdata(L, sizeof(LuaStringList)));
    sl->items = new std::vector<std::string>();
    luaL_setmetatable(L, STRINGLIST_MT);
}

int l_sl_add(lua_State* L) {
    auto* sl = checkSL(L, 1);
    size_t n = 0;
    const char* s = luaL_checklstring(L, 2, &n);
    sl->items->emplace_back(s, n);
    lua_pushinteger(L, (lua_Integer)sl->items->size() - 1);
    return 1;
}

int l_sl_delete(lua_State* L) {
    auto* sl = checkSL(L, 1);
    lua_Integer i = luaL_checkinteger(L, 2);
    if (i < 0 || static_cast<uint64_t>(i) >= sl->items->size()) return 0;
    sl->items->erase(sl->items->begin() + i);
    return 0;
}

int l_sl_clear(lua_State* L) {
    auto* sl = checkSL(L, 1);
    sl->items->clear();
    return 0;
}

int l_sl_getCount(lua_State* L) {
    auto* sl = checkSL(L, 1);
    lua_pushinteger(L, (lua_Integer)sl->items->size());
    return 1;
}

int l_sl_get(lua_State* L) {
    auto* sl = checkSL(L, 1);
    lua_Integer i = luaL_checkinteger(L, 2);
    if (i < 0 || static_cast<uint64_t>(i) >= sl->items->size()) { lua_pushnil(L); return 1; }
    const auto& s = (*sl->items)[i];
    lua_pushlstring(L, s.data(), s.size());
    return 1;
}

int l_sl_set(lua_State* L) {
    auto* sl = checkSL(L, 1);
    lua_Integer i = luaL_checkinteger(L, 2);
    size_t n = 0;
    const char* v = luaL_checklstring(L, 3, &n);
    if (i < 0 || static_cast<uint64_t>(i) >= sl->items->size()) return 0;
    (*sl->items)[i].assign(v, n);
    return 0;
}

int l_sl_getText(lua_State* L) {
    auto* sl = checkSL(L, 1);
    std::string out;
    for (size_t i = 0; i < sl->items->size(); ++i) {
        if (i) out.push_back('\n');
        out += (*sl->items)[i];
    }
    lua_pushlstring(L, out.data(), out.size());
    return 1;
}

int l_sl_setText(lua_State* L) {
    auto* sl = checkSL(L, 1);
    size_t n = 0;
    const char* s = luaL_checklstring(L, 2, &n);
    sl->items->clear();
    std::string current;
    for (size_t i = 0; i < n; ++i) {
        char c = s[i];
        if (c == '\n') { sl->items->push_back(std::move(current)); current.clear(); }
        else current.push_back(c);
    }
    if (!current.empty()) sl->items->push_back(std::move(current));
    return 0;
}

int l_sl_indexOf(lua_State* L) {
    auto* sl = checkSL(L, 1);
    size_t n = 0;
    const char* needle = luaL_checklstring(L, 2, &n);
    std::string target(needle, n);
    for (size_t i = 0; i < sl->items->size(); ++i)
        if ((*sl->items)[i] == target) { lua_pushinteger(L, (lua_Integer)i); return 1; }
    lua_pushinteger(L, -1);
    return 1;
}

int l_sl_saveToFile(lua_State* L) {
    auto* sl = checkSL(L, 1);
    const char* path = luaL_checkstring(L, 2);
    std::ofstream out;
    if (!openNoFollow(out, path, std::ios::out | std::ios::trunc)) { lua_pushboolean(L, 0); return 1; }
    for (size_t i = 0; i < sl->items->size(); ++i) {
        out << (*sl->items)[i] << '\n';
    }
    out.close();
    lua_pushboolean(L, !out.fail());
    return 1;
}

int l_sl_loadFromFile(lua_State* L) {
    auto* sl = checkSL(L, 1);
    const char* path = luaL_checkstring(L, 2);
    ce::checkLuaFileRead(L, path);
    // A regular file of at most 64 MiB: a device such as /dev/zero would grow
    // one line without end, and a FIFO would block.
    constexpr std::uintmax_t kMaxListFile = std::uintmax_t(64) << 20;
    std::error_code ec;
    if (!std::filesystem::is_regular_file(path, ec)) { lua_pushboolean(L, 0); return 1; }
    const auto size = std::filesystem::file_size(path, ec);
    if (ec || size > kMaxListFile) { lua_pushboolean(L, 0); return 1; }
    std::ifstream in(path);
    if (!in.is_open()) { lua_pushboolean(L, 0); return 1; }
    std::vector<std::string> items;
    std::string line;
    while (std::getline(in, line)) items.push_back(std::move(line));
    if (!in.eof() || in.bad()) { lua_pushboolean(L, 0); return 1; }
    *sl->items = std::move(items);
    lua_pushboolean(L, 1);
    return 1;
}

int l_sl__gc(lua_State* L) {
    auto* sl = static_cast<LuaStringList*>(luaL_checkudata(L, 1, STRINGLIST_MT));
    delete sl->items;
    sl->items = nullptr;
    return 0;
}

// destroy(): CE scripts free their lists ("free the list when done"); later
// use raises "string list is destroyed", and the collector skips it.
int l_sl_destroy(lua_State* L) {
    auto* sl = static_cast<LuaStringList*>(luaL_checkudata(L, 1, STRINGLIST_MT));
    delete sl->items;
    sl->items = nullptr;
    return 0;
}

int l_sl__len(lua_State* L) {
    auto* sl = checkSL(L, 1);
    lua_pushinteger(L, (lua_Integer)sl->items->size());
    return 1;
}

int l_sl__index(lua_State* L) {
    luaL_checkudata(L, 1, STRINGLIST_MT);
    // Numeric index → get(i).
    if (lua_type(L, 2) == LUA_TNUMBER) return l_sl_get(L);
    const char* key = luaL_checkstring(L, 2);
    luaL_getmetatable(L, STRINGLIST_MT);
    lua_getfield(L, -1, "__methods");
    lua_getfield(L, -1, key);
    if (!lua_isnil(L, -1)) { bindMethod(L, 1); return 1; }   // '.' and ':' calls
    lua_pop(L, 3);
    if (!std::strcmp(key, "Count")) return l_sl_getCount(L);
    if (!std::strcmp(key, "Text"))  return l_sl_getText(L);
    lua_pushnil(L);
    return 1;
}

int l_sl__newindex(lua_State* L) {
    luaL_checkudata(L, 1, STRINGLIST_MT);
    if (lua_type(L, 2) == LUA_TSTRING) {
        const char* key = lua_tostring(L, 2);
        if (!std::strcmp(key, "Text")) {
            lua_remove(L, 2);
            return l_sl_setText(L);
        }
    }
    return luaL_error(L, "StringList: write-only property is not supported");
}

void buildStringListMetatable(lua_State* L) {
    luaL_newmetatable(L, STRINGLIST_MT);
    lua_newtable(L);
    static const luaL_Reg methods[] = {
        {"add",          l_sl_add},
        {"delete",       l_sl_delete},
        {"clear",        l_sl_clear},
        {"getCount",     l_sl_getCount},
        {"getString",    l_sl_get},
        {"setString",    l_sl_set},
        {"getText",      l_sl_getText},
        {"setText",      l_sl_setText},
        {"indexOf",      l_sl_indexOf},
        {"saveToFile",   ce::guardFileWrite<l_sl_saveToFile>},
        {"loadFromFile", l_sl_loadFromFile},
        {"destroy",      l_sl_destroy},
        {"Destroy",      l_sl_destroy},
        {nullptr, nullptr},
    };
    luaL_setfuncs(L, methods, 0);
    lua_setfield(L, -2, "__methods");

    lua_pushcfunction(L, l_sl__index);    lua_setfield(L, -2, "__index");
    lua_pushcfunction(L, l_sl__newindex); lua_setfield(L, -2, "__newindex");
    lua_pushcfunction(L, l_sl__len);      lua_setfield(L, -2, "__len");
    lua_pushcfunction(L, l_sl__gc);       lua_setfield(L, -2, "__gc");
    lua_pop(L, 1);
}

int l_createStringList(lua_State* L) {
    pushStringList(L);
    return 1;
}

} // anonymous namespace

// Sets (or with nullopt removes) one of the table's files in the engine's
// copy of the sections, marked as changed for the next save.
static bool setEngineTableFile(lua_State* L, const std::string& name, const std::optional<std::string>& data) {
    lua_getfield(L, LUA_REGISTRYINDEX, "cecore.tableSections");
    size_t length = 0;
    const char* sections = lua_tolstring(L, -1, &length);
    const std::string xml = sections ? std::string(sections, length) : std::string();
    lua_pop(L, 1);
    auto changed = ce::withTableFile(xml, name, data);
    if (!changed) return false;
    lua_pushlstring(L, changed->data(), changed->size());
    lua_setfield(L, LUA_REGISTRYINDEX, "cecore.tableSections");
    lua_pushboolean(L, 1);
    lua_setfield(L, LUA_REGISTRYINDEX, "cecore.tableSectionsChanged");
    return true;
}
static int l_findTableFile(lua_State* L);
// TableFile methods, bound to their object (f.delete() and f:delete()).
static int l_tableFileDelete(lua_State* L) {
    lua_getfield(L, lua_upvalueindex(1), "Name");
    luaL_checkstring(L, -1);
    bool changed;
    {
        const std::string name = lua_tostring(L, -1);   // no Lua error while it lives
        changed = setEngineTableFile(L, name, std::nullopt);
    }
    if (!changed) return luaL_error(L, "TableFile.delete: the table's files could not be changed");
    return 0;
}
static int l_tableFileGetData(lua_State* L) {
    lua_getfield(L, lua_upvalueindex(1), "Stream");
    return 1;
}
static int l_tableFileSaveToFile(lua_State* L) {
    const int fileArg = lua_istable(L, 1) ? 2 : 1;
    luaL_checkstring(L, fileArg);
    lua_getfield(L, lua_upvalueindex(1), "Stream");
    lua_getfield(L, -1, "saveToFile");
    if (!lua_isfunction(L, -1)) return luaL_error(L, "TableFile.saveToFile: the stream cannot be saved");
    lua_pushvalue(L, -2);
    lua_pushvalue(L, fileArg);
    lua_call(L, 2, 1);
    return 1;
}

// TableFile.DoNotSave: true takes the file out of the table's next save (it
// stays readable through this object); false puts the stream's bytes back.
static int l_tableFileIndex(lua_State* L) {
    if (lua_type(L, 2) == LUA_TSTRING && !strcmp(lua_tostring(L, 2), "DoNotSave")) {
        lua_getfield(L, 1, "wolfceDoNotSave");
        lua_pushboolean(L, lua_toboolean(L, -1));
        return 1;
    }
    lua_pushnil(L);
    return 1;
}
static int l_tableFileNewIndex(lua_State* L) {
    if (lua_type(L, 2) != LUA_TSTRING || strcmp(lua_tostring(L, 2), "DoNotSave") != 0) {
        lua_rawset(L, 1);
        return 0;
    }
    const bool skip = lua_toboolean(L, 3);
    lua_getfield(L, 1, "Name");
    lua_getfield(L, 1, "Stream");
    std::optional<std::string> data;
    if (!skip) {
        auto* stream = static_cast<LuaStream*>(luaL_testudata(L, -1, STREAM_MT));
        if (!stream || !stream->mem) return luaL_error(L, "TableFile.DoNotSave: the file has no stream");
        data = std::string(stream->mem->begin(), stream->mem->end());
    }
    bool changed;
    {
        const std::string name = luaL_checkstring(L, -2);
        changed = setEngineTableFile(L, name, data);
    }
    if (!changed) return luaL_error(L, "TableFile.DoNotSave: the table's files could not be changed");
    lua_pushboolean(L, skip);
    lua_setfield(L, 1, "wolfceDoNotSave");
    return 0;
}

// findTableFile(name) -> a TableFile (Name, Stream) for a file embedded in
// the loaded table, or nil. CE tables ship their Lua modules this way.
static int l_findTableFile(lua_State* L) {
    const std::string wanted = luaL_checkstring(L, 1);
    lua_getfield(L, LUA_REGISTRYINDEX, "cecore.tableSections");
    size_t length = 0;
    const char* sections = lua_tolstring(L, -1, &length);
    std::string xml = sections ? std::string(sections, length) : std::string();
    lua_pop(L, 1);
    for (const auto& [name, file] : ce::tableFilesFromXml(xml)) {
        if (strcasecmp(name.c_str(), wanted.c_str()) != 0) continue;
        auto data = ce::decodeTableFile(file);
        if (!data) return luaL_error(L, "findTableFile: %s could not be decoded", name.c_str());
        lua_newtable(L);
        lua_pushstring(L, name.c_str());
        lua_pushvalue(L, -1);
        lua_setfield(L, -3, "Name");
        lua_setfield(L, -2, "name");
        pushMemoryStream(L);
        auto* stream = static_cast<LuaStream*>(lua_touserdata(L, -1));
        stream->mem->assign(data->begin(), data->end());
        lua_pushvalue(L, -1);
        lua_setfield(L, -3, "Stream");
        lua_setfield(L, -2, "stream");
        using Method = std::pair<const char*, lua_CFunction>;
        for (auto [method, f] : {Method{"delete", l_tableFileDelete}, Method{"getData", l_tableFileGetData},
                                 Method{"saveToFile", l_tableFileSaveToFile}}) {
            lua_pushvalue(L, -1);
            lua_pushcclosure(L, f, 1);
            lua_setfield(L, -2, method);
        }
        lua_newtable(L);
        lua_pushcfunction(L, l_tableFileIndex);
        lua_setfield(L, -2, "__index");
        lua_pushcfunction(L, l_tableFileNewIndex);
        lua_setfield(L, -2, "__newindex");
        lua_setmetatable(L, -2);
        return 1;
    }
    lua_pushnil(L);
    return 1;
}

// createTableFile(name, path): a file added to the table (blank, or what
// the file at path holds), kept when the table is saved. Reading path is a
// file read, under the same rules as the table's other reads. Returns the
// TableFile, as findTableFile.
static int l_createTableFile(lua_State* L) {
    size_t nameLength = 0;
    luaL_checklstring(L, 1, &nameLength);
    if (nameLength == 0 || nameLength > 255) return luaL_error(L, "createTableFile: a name of 1 to 255 characters is needed");
    // The contents: "" or the file at path, read through io.open so the
    // table's file rules apply. Lua errors here are raised before any C++
    // object holds memory.
    const bool fromFile = !lua_isnoneornil(L, 2);
    lua_settop(L, 2);
    if (!fromFile) {
        lua_pushliteral(L, "");
    } else {
        lua_getglobal(L, "io");
        lua_getfield(L, -1, "open");
        lua_remove(L, -2);
        lua_pushvalue(L, 2);
        lua_pushliteral(L, "rb");
        lua_call(L, 2, 2);
        if (lua_isnil(L, -2)) return luaL_error(L, "createTableFile: %s", luaL_optstring(L, -1, "the file cannot be read"));
        lua_pop(L, 1);                       // file
        lua_getfield(L, -1, "read");
        lua_pushvalue(L, -2);
        lua_pushliteral(L, "a");
        lua_call(L, 2, 1);                   // file, data
        lua_getfield(L, -2, "close");
        lua_pushvalue(L, -3);
        lua_call(L, 1, 0);
        lua_remove(L, -2);                   // data
        if (!lua_isstring(L, -1)) { lua_pop(L, 1); lua_pushliteral(L, ""); }
    }
    bool changed;
    {
        size_t length = 0;
        const char* bytes = lua_tolstring(L, -1, &length);
        changed = setEngineTableFile(L, lua_tostring(L, 1), std::string(bytes, length));
    }
    if (!changed) return luaL_error(L, "createTableFile: the table's files could not be changed");
    lua_settop(L, 1);
    return l_findTableFile(L);
}

// getAutoAttachList() -> CE's StringList of process names to attach to when
// they start ("Sam2.exe"); one per engine, kept in the registry. The GUI's
// game watcher reads it (autoAttachNames).
int l_getAutoAttachList(lua_State* L) {
    lua_getfield(L, LUA_REGISTRYINDEX, "cecore.autoAttachList");
    if (lua_isnil(L, -1)) {
        lua_pop(L, 1);
        pushStringList(L);
        lua_pushvalue(L, -1);
        lua_setfield(L, LUA_REGISTRYINDEX, "cecore.autoAttachList");
    }
    return 1;
}

void registerStreamBindings(lua_State* L) {
    buildStreamMetatable(L);
    buildStringListMetatable(L);
    lua_register(L, "createMemoryStream", l_createMemoryStream);
    lua_register(L, "createStringStream", l_createStringStream);
    lua_register(L, "createFileStream",   l_createFileStream);
    lua_register(L, "createStringList",   l_createStringList);
    lua_register(L, "findTableFile",      l_findTableFile);
    lua_register(L, "createTableFile",    l_createTableFile);
    lua_register(L, "getAutoAttachList",  l_getAutoAttachList);
}

std::vector<std::string> autoAttachNames(lua_State* L) {
    std::vector<std::string> names;
    lua_getfield(L, LUA_REGISTRYINDEX, "cecore.autoAttachList");
    if (auto* sl = static_cast<LuaStringList*>(luaL_testudata(L, -1, STRINGLIST_MT)); sl && sl->items) names = *sl->items;
    lua_pop(L, 1);
    return names;
}

void pushStringListFromText(lua_State* L, const std::string& text) {
    pushStringList(L);
    auto* sl = static_cast<LuaStringList*>(lua_touserdata(L, -1));
    size_t at = 0;
    while (at < text.size()) {
        size_t nl = text.find('\n', at);
        if (nl == std::string::npos) nl = text.size();
        std::string line = text.substr(at, nl - at);
        if (!line.empty() && line.back() == '\r') line.pop_back();
        sl->items->push_back(std::move(line));
        at = nl + 1;
    }
}

std::optional<std::string> stringListText(lua_State* L, int index) {
    auto* sl = static_cast<LuaStringList*>(luaL_testudata(L, index, STRINGLIST_MT));
    if (!sl || !sl->items) return std::nullopt;
    std::string text;
    for (size_t i = 0; i < sl->items->size(); ++i) {
        if (i) text += '\n';
        text += (*sl->items)[i];
    }
    return text;
}

} // namespace ce
