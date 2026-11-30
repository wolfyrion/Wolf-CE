// wolfce-dotnet-helper: reads a .NET (CoreCLR) game through the runtime's own
// data access library, libmscordaccore.so (the "DAC" that debuggers use),
// from the game's runtime folder. It runs in this separate process, started
// by Wolf CE without its ptrace capability: the DAC is code from the game's
// folder, and here it cannot reach anything but this process. The DAC's
// memory reads come back to Wolf CE over the pipe (stdout/stdin), which
// reads the game.
//
// Interface layouts and method order follow the .NET runtime's public
// headers (sospriv.idl, clrdata.idl, cor.h; MIT licensed, dotnet/runtime);
// only the methods used here are declared, by their vtable slot.
//
// Protocol (text lines; numbers in hex without 0x):
//   argv[1]  the DAC's path. Then on stdin: "MODULE <base> <path>" lines for
//            the game's modules, "BITS <32|64>", "END".
//   commands, one per line: domains | modules | types <module> |
//            methods <module> <token> | fields <module> <token> |
//            parent <module> <token> | object <address> | mt <module> <token>
//   while one runs, the helper may ask "READ <address> <size>"; the answer is
//   "<n>" then n bytes (n is 0 when nothing can be read).
//   the command ends with "OK <json>" or "ERR <message>".

#include <dlfcn.h>
#include <unistd.h>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <map>
#include <string>
#include <vector>

namespace {

using HRESULT = int32_t;
using ULONG32 = uint32_t;
using ULONG = uint32_t;
using DWORD = uint32_t;
using WORD = uint16_t;
using BOOL = int32_t;
using CLRDATA_ADDRESS = uint64_t;
using WCHAR = char16_t;
constexpr HRESULT S_OK = 0;
constexpr HRESULT E_NOINTERFACE = static_cast<HRESULT>(0x80004002);
constexpr HRESULT E_FAIL = static_cast<HRESULT>(0x80004005);
constexpr HRESULT E_NOTIMPL = static_cast<HRESULT>(0x80004001);

struct GUID { uint32_t a; uint16_t b, c; uint8_t d[8]; };
bool sameGuid(const GUID& x, const GUID& y) { return std::memcmp(&x, &y, sizeof(GUID)) == 0; }
constexpr GUID IID_IUnknown = {0x00000000, 0x0000, 0x0000, {0xC0, 0, 0, 0, 0, 0, 0, 0x46}};
constexpr GUID IID_ICLRDataTarget = {0x3E11CCEE, 0xD08B, 0x43e5, {0xAF, 0x01, 0x32, 0x71, 0x7A, 0x64, 0xDA, 0x03}};
constexpr GUID IID_ISOSDacInterface = {0x436f00f2, 0xb42a, 0x4b9f, {0x87, 0x0c, 0xe7, 0x3d, 0xb6, 0x6a, 0xe9, 0x30}};
constexpr GUID IID_ISOSDacInterface14 = {0x9aa22aca, 0x6dc6, 0x4a0c, {0xb4, 0xe0, 0x70, 0xd2, 0x41, 0x6b, 0x98, 0x37}};
constexpr GUID IID_IXCLRDataProcess = {0x5c552ab6, 0xfc09, 0x4cb3, {0x8e, 0x36, 0x22, 0xfa, 0x03, 0xc7, 0x98, 0xb7}};
constexpr GUID IID_IMetaDataImport = {0x7dac8207, 0xd3ae, 0x4c75, {0x9b, 0x67, 0x92, 0x80, 0x1a, 0x49, 0x7d, 0x44}};

// ── The pipe to Wolf CE ─────────────────────────────────────────────────────

bool readLine(std::string& line) {
    line.clear();
    for (int c; (c = std::fgetc(stdin)) != EOF;) {
        if (c == '\n') return true;
        line.push_back(static_cast<char>(c));
        if (line.size() > 4096) return false;
    }
    return !line.empty();
}

std::map<std::string, uint64_t> g_modules;   // file name -> base
uint32_t g_pointerSize = 8;

// The game's memory, asked of Wolf CE.
uint32_t readGame(uint64_t address, void* out, uint32_t size) {
    if (size == 0) return 0;
    if (size > (64u << 20)) size = 64u << 20;
    std::fprintf(stdout, "READ %llx %x\n", static_cast<unsigned long long>(address), size);
    std::fflush(stdout);
    std::string line;
    if (!readLine(line)) std::_Exit(2);   // Wolf CE went away
    const unsigned long n = std::strtoul(line.c_str(), nullptr, 16);
    if (n > size) std::_Exit(2);
    if (n && std::fread(out, 1, n, stdin) != n) std::_Exit(2);
    return static_cast<uint32_t>(n);
}

// ── ICLRDataTarget, implemented here ────────────────────────────────────────

struct DataTarget;
struct DataTargetVtbl {
    HRESULT (*QueryInterface)(DataTarget*, const GUID*, void**);
    ULONG (*AddRef)(DataTarget*);
    ULONG (*Release)(DataTarget*);
    HRESULT (*GetMachineType)(DataTarget*, ULONG32*);
    HRESULT (*GetPointerSize)(DataTarget*, ULONG32*);
    HRESULT (*GetImageBase)(DataTarget*, const WCHAR*, CLRDATA_ADDRESS*);
    HRESULT (*ReadVirtual)(DataTarget*, CLRDATA_ADDRESS, uint8_t*, ULONG32, ULONG32*);
    HRESULT (*WriteVirtual)(DataTarget*, CLRDATA_ADDRESS, uint8_t*, ULONG32, ULONG32*);
    HRESULT (*GetTLSValue)(DataTarget*, ULONG32, ULONG32, CLRDATA_ADDRESS*);
    HRESULT (*SetTLSValue)(DataTarget*, ULONG32, ULONG32, CLRDATA_ADDRESS);
    HRESULT (*GetCurrentThreadID)(DataTarget*, ULONG32*);
    HRESULT (*GetThreadContext)(DataTarget*, ULONG32, ULONG32, ULONG32, uint8_t*);
    HRESULT (*SetThreadContext)(DataTarget*, ULONG32, ULONG32, uint8_t*);
    HRESULT (*Request)(DataTarget*, ULONG32, ULONG32, uint8_t*, ULONG32, uint8_t*);
};
struct DataTarget { const DataTargetVtbl* vtbl; };

std::string narrow(const WCHAR* text) {
    std::string out;
    for (; text && *text; ++text) {
        const char32_t c = *text;
        if (c < 0x80) out.push_back(static_cast<char>(c));
        else if (c < 0x800) { out.push_back(static_cast<char>(0xC0 | (c >> 6))); out.push_back(static_cast<char>(0x80 | (c & 0x3F))); }
        else { out.push_back(static_cast<char>(0xE0 | (c >> 12))); out.push_back(static_cast<char>(0x80 | ((c >> 6) & 0x3F)));
               out.push_back(static_cast<char>(0x80 | (c & 0x3F))); }
    }
    return out;
}

const DataTargetVtbl kTargetVtbl = {
    [](DataTarget* self, const GUID* iid, void** out) -> HRESULT {
        if (sameGuid(*iid, IID_IUnknown) || sameGuid(*iid, IID_ICLRDataTarget)) { *out = self; return S_OK; }
        *out = nullptr;
        return E_NOINTERFACE;
    },
    [](DataTarget*) -> ULONG { return 1; },
    [](DataTarget*) -> ULONG { return 1; },
    [](DataTarget*, ULONG32* machine) -> HRESULT { *machine = g_pointerSize == 8 ? 0x8664 : 0x14c; return S_OK; },
    [](DataTarget*, ULONG32* size) -> HRESULT { *size = g_pointerSize; return S_OK; },
    [](DataTarget*, const WCHAR* path, CLRDATA_ADDRESS* base) -> HRESULT {
        std::string name = narrow(path);
        if (auto slash = name.rfind('/'); slash != std::string::npos) name = name.substr(slash + 1);
        auto it = g_modules.find(name);
        if (it == g_modules.end()) return E_FAIL;
        *base = it->second;
        return S_OK;
    },
    [](DataTarget*, CLRDATA_ADDRESS address, uint8_t* buffer, ULONG32 size, ULONG32* done) -> HRESULT {
        *done = readGame(address, buffer, size);
        return *done ? S_OK : E_FAIL;
    },
    [](DataTarget*, CLRDATA_ADDRESS, uint8_t*, ULONG32, ULONG32* done) -> HRESULT { *done = 0; return E_NOTIMPL; },
    [](DataTarget*, ULONG32, ULONG32, CLRDATA_ADDRESS*) -> HRESULT { return E_NOTIMPL; },
    [](DataTarget*, ULONG32, ULONG32, CLRDATA_ADDRESS) -> HRESULT { return E_NOTIMPL; },
    [](DataTarget*, ULONG32*) -> HRESULT { return E_NOTIMPL; },
    [](DataTarget*, ULONG32, ULONG32, ULONG32, uint8_t*) -> HRESULT { return E_NOTIMPL; },
    [](DataTarget*, ULONG32, ULONG32, uint8_t*) -> HRESULT { return E_NOTIMPL; },
    [](DataTarget*, ULONG32, ULONG32, uint8_t*, ULONG32, uint8_t*) -> HRESULT { return E_NOTIMPL; },
};
DataTarget g_target{&kTargetVtbl};

// ── The DAC's interfaces, called by slot ────────────────────────────────────

struct Com { void** vtbl; };
template <typename R, typename... A>
R call(void* object, int slot, A... args) {
    auto* com = static_cast<Com*>(object);
    return reinterpret_cast<R (*)(void*, A...)>(com->vtbl[slot])(object, args...);
}
void release(void* object) { if (object) call<ULONG>(object, 2); }
void* queryInterface(void* object, const GUID& iid) {
    void* out = nullptr;
    return call<HRESULT>(object, 0, &iid, &out) == S_OK ? out : nullptr;
}

// ISOSDacInterface slots (sospriv.idl order, after IUnknown's three).
enum Sos {
    GetAppDomainStoreData = 4, GetAppDomainList = 5, GetAppDomainData = 6, GetAppDomainName = 7,
    GetAssemblyList = 9, GetAssemblyName = 11, GetModule = 12, GetModuleData = 13, TraverseModuleMap = 14,
    GetAssemblyModuleList = 15, GetMethodDescData = 20, GetMethodDescName = 22, GetMethodDescFromToken = 24,
    GetObjectData = 33, GetObjectClassName = 35, GetMethodTableName = 36, GetMethodTableData = 37,
    GetMethodTableFieldData = 39, GetFieldDescData = 42, GetPEFileName = 45, GetDomainLocalModuleDataFromModule = 57,
};
// IMetaDataImport slots (cor.h order).
enum Md { CloseEnum = 3, EnumTypeDefs = 6, GetScopeProps = 10, GetTypeDefProps = 12, EnumMethods = 18, EnumFields = 20,
          GetMethodProps = 30, GetFieldProps = 57, GetNestedClassProps = 62 };

// The data structs: the leading fields read here, then room for the rest.
struct AppDomainStoreData { CLRDATA_ADDRESS sharedDomain, systemDomain; int32_t domainCount; uint8_t rest[64]; };
struct AppDomainData {
    CLRDATA_ADDRESS appDomainPtr, appSecDesc, lowHeap, highHeap, stubHeap, domainLocalBlock, domainLocalModules;
    DWORD id; int32_t assemblyCount, failedAssemblyCount; int32_t stage; uint8_t rest[64];
};
struct ModuleData {
    CLRDATA_ADDRESS address, peAssembly, ilBase, metadataStart; uint64_t metadataSize; CLRDATA_ADDRESS assembly;
    BOOL isReflection, isPEFile; uint64_t baseClassIndex, moduleID; DWORD transientFlags;
    CLRDATA_ADDRESS typeDefToMethodTableMap, typeRefMap, methodDefMap, fieldDefMap, memberRefMap, fileRefMap,
        manifestMap, loaderAllocator, thunkHeap; uint64_t moduleIndex; uint8_t rest[64];
};
struct MethodTableData {
    BOOL isFree; CLRDATA_ADDRESS module, eeClass, parent; WORD interfaces, methods, vtableSlots, virtuals;
    DWORD baseSize, componentSize; uint32_t token; DWORD attrClass; BOOL shared, dynamic, containsPointers;
    uint8_t rest[64];
};
struct MethodTableFieldData { WORD instanceFields, staticFields, threadStaticFields; CLRDATA_ADDRESS firstField;
                              WORD contextStaticOffset, contextStaticsSize; uint8_t rest[32]; };
struct FieldDescData {
    uint32_t type, sigType; CLRDATA_ADDRESS mtOfType, moduleOfType; uint32_t tokenOfType, token;
    CLRDATA_ADDRESS mtOfEnclosingClass; DWORD offset; BOOL threadLocal, contextLocal, isStatic;
    CLRDATA_ADDRESS next; uint8_t rest[32];
};
struct ObjectData {
    CLRDATA_ADDRESS methodTable; uint32_t objectType; uint64_t size; CLRDATA_ADDRESS elementTypeHandle;
    uint32_t elementType; DWORD rank; uint64_t numComponents, componentSize; CLRDATA_ADDRESS arrayData;
    uint8_t rest[64];
};
struct MethodDescData {
    BOOL hasNativeCode, isDynamic; WORD slot; CLRDATA_ADDRESS nativeCode, nativeCodeSlot, methodDesc, methodTable,
        module; uint32_t token; uint8_t rest[256];
};
struct DomainLocalModuleData { CLRDATA_ADDRESS appDomain; uint64_t moduleID; CLRDATA_ADDRESS classData, dynamicTable,
                               gcStatics, nonGcStatics; uint8_t rest[32]; };

void* g_sos = nullptr;     // ISOSDacInterface
void* g_sos14 = nullptr;   // ISOSDacInterface14 (.NET 9 and later), or null

// ── JSON out ────────────────────────────────────────────────────────────────

std::string json(const std::string& text) {
    std::string out = "\"";
    for (unsigned char c : text) {
        if (c == '"' || c == '\\') { out += '\\'; out += static_cast<char>(c); }
        else if (c < 0x20) { char b[8]; std::snprintf(b, sizeof b, "\\u%04x", c); out += b; }
        else out += static_cast<char>(c);
    }
    return out + "\"";
}
std::string num(uint64_t v) { return std::to_string(v); }

std::string wideName(int slot, CLRDATA_ADDRESS address) {
    WCHAR buffer[1024] = {};
    unsigned int needed = 0;
    if (call<HRESULT>(g_sos, slot, address, 1024u, buffer, &needed) != S_OK) return {};
    buffer[1023] = 0;
    return narrow(buffer);
}

// ── Modules and metadata ────────────────────────────────────────────────────

std::vector<CLRDATA_ADDRESS> domains() {
    std::vector<CLRDATA_ADDRESS> out;
    AppDomainStoreData store{};
    if (call<HRESULT>(g_sos, GetAppDomainStoreData, &store) != S_OK) return out;
    if (store.domainCount > 0 && store.domainCount < 256) {
        std::vector<CLRDATA_ADDRESS> list(store.domainCount);
        unsigned int needed = 0;
        if (call<HRESULT>(g_sos, GetAppDomainList, static_cast<unsigned>(list.size()), list.data(), &needed) == S_OK)
            for (unsigned i = 0; i < needed && i < list.size(); ++i) out.push_back(list[i]);
    }
    if (out.empty() && store.systemDomain) out.push_back(store.systemDomain);
    return out;
}

std::vector<CLRDATA_ADDRESS> modulesOf(CLRDATA_ADDRESS domain) {
    std::vector<CLRDATA_ADDRESS> out;
    int needed = 0;
    if (call<HRESULT>(g_sos, GetAssemblyList, domain, 0, static_cast<CLRDATA_ADDRESS*>(nullptr), &needed) != S_OK ||
        needed <= 0 || needed > 100000)
        return out;
    std::vector<CLRDATA_ADDRESS> assemblies(needed);
    if (call<HRESULT>(g_sos, GetAssemblyList, domain, needed, assemblies.data(), &needed) != S_OK) return out;
    for (CLRDATA_ADDRESS assembly : assemblies) {
        unsigned int count = 0;
        if (call<HRESULT>(g_sos, GetAssemblyModuleList, assembly, 0u, static_cast<CLRDATA_ADDRESS*>(nullptr), &count) != S_OK ||
            count == 0 || count > 1024)
            continue;
        std::vector<CLRDATA_ADDRESS> modules(count);
        if (call<HRESULT>(g_sos, GetAssemblyModuleList, assembly, count, modules.data(), &count) != S_OK) continue;
        for (unsigned i = 0; i < count; ++i) out.push_back(modules[i]);
    }
    return out;
}

std::map<CLRDATA_ADDRESS, void*> g_metadata;   // module -> IMetaDataImport

void* metadataOf(CLRDATA_ADDRESS module) {
    if (auto it = g_metadata.find(module); it != g_metadata.end()) return it->second;
    void* md = nullptr;
    void* xmodule = nullptr;
    if (call<HRESULT>(g_sos, GetModule, module, &xmodule) == S_OK && xmodule) {
        md = queryInterface(xmodule, IID_IMetaDataImport);
        release(xmodule);
    }
    g_metadata[module] = md;
    return md;
}

std::string typeName(void* md, uint32_t token) {
    WCHAR name[1024] = {};
    ULONG length = 0;
    DWORD flags = 0;
    uint32_t extends = 0;
    if (call<HRESULT>(md, GetTypeDefProps, token, name, 1024u, &length, &flags, &extends) != S_OK) return {};
    name[1023] = 0;
    std::string text = narrow(name);
    uint32_t outer = 0;   // a nested class: Outer+Inner, as .NET names it
    if (call<HRESULT>(md, GetNestedClassProps, token, &outer) == S_OK && outer && outer != token) {
        const std::string parent = typeName(md, outer);
        if (!parent.empty()) text = parent + "+" + text;
    }
    return text;
}

// typedef token -> MethodTable for the loaded types of a module.
std::map<uint32_t, CLRDATA_ADDRESS> methodTables(CLRDATA_ADDRESS module) {
    std::map<uint32_t, CLRDATA_ADDRESS> map;
    auto visit = [](unsigned int index, CLRDATA_ADDRESS mt, void* token) {
        (*static_cast<std::map<uint32_t, CLRDATA_ADDRESS>*>(token))[0x02000000u | index] = mt;
    };
    using Visit = void (*)(unsigned int, CLRDATA_ADDRESS, void*);
    call<HRESULT>(g_sos, TraverseModuleMap, 0 /* TYPEDEFTOMETHODTABLE */, module, static_cast<Visit>(visit),
                  static_cast<void*>(&map));
    return map;
}

CLRDATA_ADDRESS methodTableOf(CLRDATA_ADDRESS module, uint32_t token) {
    auto map = methodTables(module);
    auto it = map.find(token);
    return it == map.end() ? 0 : it->second;
}

// ── Commands ────────────────────────────────────────────────────────────────

std::string cmdDomains() {
    std::string out = "[";
    int i = 0;
    for (CLRDATA_ADDRESS d : domains()) {
        std::string name = wideName(GetAppDomainName, d);
        if (name.empty()) name = i == 0 ? "DefaultDomain" : "Domain";
        out += std::string(i++ ? "," : "") + "{\"handle\":" + num(d) + ",\"name\":" + json(name) + "}";
    }
    return out + "]";
}

std::string cmdModules() {
    std::string out = "[";
    int i = 0;
    std::map<CLRDATA_ADDRESS, bool> seen;
    for (CLRDATA_ADDRESS d : domains())
        for (CLRDATA_ADDRESS m : modulesOf(d)) {
            if (seen[m]) continue;
            seen[m] = true;
            ModuleData data{};
            call<HRESULT>(g_sos, GetModuleData, m, &data);
            std::string path = wideName(GetPEFileName, data.peAssembly ? data.peAssembly : m);
            if (path.empty()) path = wideName(GetPEFileName, m);
            std::string name = path.substr(path.rfind('/') == std::string::npos ? 0 : path.rfind('/') + 1);
            // An assembly loaded from bytes (Godot's C# games load the game's
            // assembly so, to reload it) has no file: its metadata names it.
            if (name.empty())
                if (void* md = metadataOf(m)) {
                    WCHAR scope[256] = {};
                    ULONG length = 0;
                    if (call<HRESULT>(md, GetScopeProps, scope, 256u, &length, nullptr) == S_OK) name = narrow(scope);
                }
            if (name.size() > 4 && name.ends_with(".dll")) name.resize(name.size() - 4);
            out += std::string(i++ ? "," : "") + "{\"handle\":" + num(m) + ",\"base\":" + num(data.ilBase) +
                   ",\"name\":" + json(name) + ",\"path\":" + json(path) + "}";
        }
    return out + "]";
}

std::string cmdTypes(CLRDATA_ADDRESS module) {
    void* md = metadataOf(module);
    if (!md) return {};
    auto loaded = methodTables(module);
    std::string out = "[";
    void* e = nullptr;
    uint32_t tokens[256];
    ULONG count = 0;
    int i = 0;
    while (call<HRESULT>(md, EnumTypeDefs, &e, tokens, 256u, &count) == S_OK && count) {
        for (ULONG k = 0; k < count; ++k) {
            WCHAR name[8] = {};
            ULONG length = 0;
            DWORD flags = 0;
            uint32_t extends = 0;
            call<HRESULT>(md, GetTypeDefProps, tokens[k], name, 8u, &length, &flags, &extends);
            const auto mt = loaded.find(tokens[k]);
            out += std::string(i++ ? "," : "") + "{\"token\":" + num(tokens[k]) + ",\"name\":" + json(typeName(md, tokens[k])) +
                   ",\"flags\":" + num(flags) + ",\"extends\":" + num(extends) +
                   ",\"mt\":" + num(mt == loaded.end() ? 0 : mt->second) + "}";
        }
        if (count < 256) break;
    }
    if (e) call<void>(md, CloseEnum, e);
    return out + "]";
}

std::string cmdMethods(CLRDATA_ADDRESS module, uint32_t type) {
    void* md = metadataOf(module);
    if (!md) return {};
    std::string out = "[";
    void* e = nullptr;
    uint32_t tokens[256];
    ULONG count = 0;
    int i = 0;
    while (call<HRESULT>(md, EnumMethods, &e, type, tokens, 256u, &count) == S_OK && count) {
        for (ULONG k = 0; k < count; ++k) {
            WCHAR name[512] = {};
            ULONG length = 0, rva = 0, sigSize = 0;
            DWORD attributes = 0, implFlags = 0;
            uint32_t owner = 0;
            const uint8_t* sig = nullptr;
            call<HRESULT>(md, GetMethodProps, tokens[k], &owner, name, 512u, &length, &attributes, &sig, &sigSize, &rva, &implFlags);
            name[511] = 0;
            CLRDATA_ADDRESS desc = 0;
            uint64_t code = 0;
            if (call<HRESULT>(g_sos, GetMethodDescFromToken, module, tokens[k], &desc) == S_OK && desc) {
                MethodDescData data{};
                if (call<HRESULT>(g_sos, GetMethodDescData, desc, CLRDATA_ADDRESS(0), &data, 0u,
                                  static_cast<void*>(nullptr), static_cast<ULONG*>(nullptr)) == S_OK && data.hasNativeCode)
                    code = data.nativeCode;
            }
            out += std::string(i++ ? "," : "") + "{\"token\":" + num(tokens[k]) + ",\"name\":" + json(narrow(name)) +
                   ",\"attributes\":" + num(attributes) + ",\"implFlags\":" + num(implFlags) + ",\"rva\":" + num(rva) +
                   ",\"desc\":" + num(desc) + ",\"code\":" + num(code) + "}";
        }
        if (count < 256) break;
    }
    if (e) call<void>(md, CloseEnum, e);
    return out + "]";
}

// The static bases of a type: .NET 9 and later answer directly; before that
// they are in the module's DomainLocalModule.
void staticBases(CLRDATA_ADDRESS mt, CLRDATA_ADDRESS module, CLRDATA_ADDRESS& nonGc, CLRDATA_ADDRESS& gc) {
    nonGc = gc = 0;
    if (g_sos14 && call<HRESULT>(g_sos14, 3, mt, &nonGc, &gc) == S_OK) return;
    DomainLocalModuleData local{};
    if (call<HRESULT>(g_sos, GetDomainLocalModuleDataFromModule, module, &local) == S_OK) {
        nonGc = local.nonGcStatics;
        gc = local.gcStatics;
    }
}

// The fields of a type and its parents, offsets from the object's start.
std::string fieldsJson(CLRDATA_ADDRESS mt) {
    std::string out = "[";
    int i = 0;
    for (int depth = 0; mt && depth < 64; ++depth) {
        MethodTableData type{};
        if (call<HRESULT>(g_sos, GetMethodTableData, mt, &type) != S_OK) break;
        MethodTableFieldData fields{};
        void* md = metadataOf(type.module);
        if (call<HRESULT>(g_sos, GetMethodTableFieldData, mt, &fields) == S_OK && md) {
            CLRDATA_ADDRESS nonGc = 0, gc = 0;
            bool basesRead = false;
            const unsigned total = fields.instanceFields + fields.staticFields + fields.threadStaticFields;
            CLRDATA_ADDRESS at = fields.firstField;
            for (unsigned k = 0; at && k < total && k < 4096; ++k) {
                FieldDescData f{};
                if (call<HRESULT>(g_sos, GetFieldDescData, at, &f) != S_OK) break;
                WCHAR name[512] = {};
                ULONG length = 0, sigSize = 0, valueSize = 0;
                DWORD attributes = 0, typeFlag = 0;
                uint32_t owner = 0;
                const uint8_t* sig = nullptr;
                const void* value = nullptr;
                call<HRESULT>(md, GetFieldProps, f.token, &owner, name, 512u, &length, &attributes, &sig, &sigSize,
                              &typeFlag, &value, &valueSize);
                name[511] = 0;
                uint64_t offset = f.offset, address = 0;
                if (f.isStatic && !f.threadLocal) {
                    if (!basesRead) { staticBases(mt, type.module, nonGc, gc); basesRead = true; }
                    // Object references and structs live with the GC statics.
                    const bool gcStatic = f.type == 0x12 || f.type == 0x11 || f.type == 0x1c || f.type == 0x1d ||
                                          f.type == 0x14 || f.type == 0x0e || f.type == 0x15;
                    const CLRDATA_ADDRESS base = gcStatic ? gc : nonGc;
                    if (base) address = base + f.offset;
                } else if (!f.isStatic) {
                    offset += g_pointerSize;   // after the MethodTable pointer
                }
                out += std::string(i++ ? "," : "") + "{\"name\":" + json(narrow(name)) + ",\"offset\":" + num(offset) +
                       ",\"type\":" + num(f.type) + ",\"static\":" + (f.isStatic ? "true" : "false") +
                       ",\"threadStatic\":" + (f.threadLocal ? "true" : "false") + ",\"address\":" + num(address) +
                       ",\"token\":" + num(f.token) + ",\"typeMT\":" + num(f.mtOfType) + "}";
                at = f.next;
            }
        }
        mt = type.parent;
    }
    return out + "]";
}

std::string typeJson(CLRDATA_ADDRESS mt, CLRDATA_ADDRESS object) {
    MethodTableData type{};
    if (call<HRESULT>(g_sos, GetMethodTableData, mt, &type) != S_OK) return {};
    std::string out = "{\"mt\":" + num(mt) + ",\"module\":" + num(type.module) + ",\"token\":" + num(type.token) +
                      ",\"name\":" + json(wideName(GetMethodTableName, mt)) + ",\"parent\":" + num(type.parent) +
                      ",\"baseSize\":" + num(type.baseSize) + ",\"componentSize\":" + num(type.componentSize);
    if (object) {
        ObjectData data{};
        if (call<HRESULT>(g_sos, GetObjectData, object, &data) == S_OK)
            out += ",\"objectType\":" + num(data.objectType) + ",\"elementType\":" + num(data.elementType) +
                   ",\"size\":" + num(data.size) + ",\"count\":" + num(data.numComponents) +
                   ",\"elementSize\":" + num(data.componentSize) + ",\"arrayData\":" + num(data.arrayData);
    }
    return out + ",\"fields\":" + fieldsJson(mt) + "}";
}

std::string run(const std::string& line, std::string& error) {
    char command[32] = {};
    unsigned long long a = 0, b = 0;
    const int n = std::sscanf(line.c_str(), "%31s %llx %llx", command, &a, &b);
    const std::string cmd = n >= 1 ? command : "";
    if (cmd == "domains") return cmdDomains();
    if (cmd == "modules") return cmdModules();
    if (cmd == "types" && n >= 2) { auto r = cmdTypes(a); if (r.empty()) error = "no metadata for this module"; return r; }
    if (cmd == "methods" && n >= 3) { auto r = cmdMethods(a, static_cast<uint32_t>(b)); if (r.empty()) error = "no metadata for this module"; return r; }
    if ((cmd == "fields" || cmd == "mt" || cmd == "parent") && n >= 3) {
        const CLRDATA_ADDRESS mt = methodTableOf(a, static_cast<uint32_t>(b));
        if (cmd == "mt") return num(mt);
        if (!mt) { error = "the type is not loaded yet (the game has not used it)"; return {}; }
        if (cmd == "fields") { auto r = typeJson(mt, 0); if (r.empty()) error = "cannot read the type"; return r; }
        MethodTableData type{};
        call<HRESULT>(g_sos, GetMethodTableData, mt, &type);
        MethodTableData parent{};
        if (!type.parent || call<HRESULT>(g_sos, GetMethodTableData, type.parent, &parent) != S_OK) return "{\"module\":0,\"token\":0}";
        return "{\"module\":" + num(parent.module) + ",\"token\":" + num(parent.token) + ",\"mt\":" + num(type.parent) + "}";
    }
    if (cmd == "object" && n >= 2) {
        ObjectData data{};
        if (call<HRESULT>(g_sos, GetObjectData, a, &data) != S_OK || !data.methodTable) { error = "not a .NET object"; return {}; }
        auto r = typeJson(data.methodTable, a);
        if (r.empty()) error = "cannot read the object's type";
        return r;
    }
    if (cmd == "mtinfo" && n >= 2) { auto r = typeJson(a, 0); if (r.empty()) error = "not a MethodTable"; return r; }
    error = "unknown command";
    return {};
}

}  // namespace

int main(int argc, char** argv) {
    if (argc != 2) { std::fprintf(stderr, "usage: wolfce-dotnet-helper <libmscordaccore.so>\n"); return 1; }
    std::string line;
    while (readLine(line) && line != "END") {
        char kind[16] = {};
        unsigned long long base = 0;
        char path[4096] = {};
        if (std::sscanf(line.c_str(), "MODULE %llx %4095[^\n]", &base, path) == 2) {
            std::string name = path;
            if (auto slash = name.rfind('/'); slash != std::string::npos) name = name.substr(slash + 1);
            if (!g_modules.count(name) || base < g_modules[name]) g_modules[name] = base;
        } else if (std::sscanf(line.c_str(), "BITS %15s", kind) == 1) {
            g_pointerSize = std::strcmp(kind, "32") == 0 ? 4 : 8;
        }
    }
    void* dac = ::dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (!dac) { std::printf("ERR cannot load %s: %s\n", argv[1], ::dlerror()); return 1; }
    // The DAC's PAL starts in its DllMain, as on Windows.
    if (auto dllMain = reinterpret_cast<int (*)(void*, DWORD, void*)>(::dlsym(dac, "DllMain"))) dllMain(dac, 1, nullptr);
    auto create = reinterpret_cast<HRESULT (*)(const GUID*, void*, void**)>(::dlsym(dac, "CLRDataCreateInstance"));
    if (!create) { std::printf("ERR %s has no CLRDataCreateInstance\n", argv[1]); return 1; }
    void* process = nullptr;
    const HRESULT hr = create(&IID_IXCLRDataProcess, &g_target, &process);
    if (hr != S_OK || !process) { std::printf("ERR the .NET runtime library refused the game (0x%08x)\n", static_cast<unsigned>(hr)); return 1; }
    g_sos = queryInterface(process, IID_ISOSDacInterface);
    if (!g_sos) { std::printf("ERR no ISOSDacInterface\n"); return 1; }
    g_sos14 = queryInterface(process, IID_ISOSDacInterface14);
    std::printf("OK {\"ready\":true}\n");
    std::fflush(stdout);
    while (readLine(line)) {
        if (line == "quit") break;
        std::string error;
        const std::string result = run(line, error);
        if (!error.empty()) std::printf("ERR %s\n", error.c_str());
        else std::printf("OK %s\n", result.c_str());
        std::fflush(stdout);
    }
    return 0;
}
