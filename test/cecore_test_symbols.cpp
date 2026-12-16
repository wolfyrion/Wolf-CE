// cecore_test: pointer rescans, PE exports, signatures, IL2CPP and
// structure tools, memory records.
#include "test_target.hpp"
#include "analysis/dotnet_metadata.hpp"
#include "platform/linux/linux_process.hpp"
#include "platform/linux/ptrace_wrapper.hpp"
#include "platform/linux/ceserver_client.hpp"
#include "platform/linux/ceserver_server.hpp"
#include "platform/linux/mono_debugger_client.hpp"
#include "platform/linux/process_watcher.hpp"
#include "platform/linux/ceserver_process.hpp"
#include "platform/linux/ceserver_debugger.hpp"
#include "platform/linux/kernel_driver.hpp"
#include "platform/network_compression.hpp"
#include "platform/vulkan_overlay_injector.hpp"
#include "platform/linux/injector.hpp"
#include "platform/linux/wine_memory.hpp"
#include "platform/linux/memory_image.hpp"
#ifdef CE_HAVE_VULKAN
#include <vulkan/vulkan.h>
#include <vulkan/vk_layer.h>
#include <dlfcn.h>
#endif
#include "scanner/pointer_scanner.hpp"
#include "scanner/snapshot.hpp"
#include "core/target_capabilities.hpp"
#include "core/value_io.hpp"
#include "core/autoasm.hpp"
#include "core/aa_templates.hpp"
#include "core/injection_gen.hpp"
#include "core/ct_file.hpp"
#include "analysis/mono_dissector.hpp"
#include "core/simple_hook.hpp"
#include "core/log.hpp"
#include "core/target_profile.hpp"
#include "core/guest_view.hpp"
#include "core/ns_attach.hpp"
#include "core/value_codec.hpp"
#include "core/value_transform.hpp"
#include "arch/disassembler.hpp"
#include "arch/cpu_flags.hpp"
#include "core/expression.hpp"
#include "core/memview_nav.hpp"
#include "core/trainer.hpp"
#include "analysis/code_analysis.hpp"
#include "analysis/managed_runtime.hpp"
#include "analysis/unreal_reader.hpp"
#include "analysis/unreal_finder.hpp"
#include "scanner/pointer_repair.hpp"
#include "analysis/red4_types.hpp"
#include "analysis/redscripts.hpp"
#include "core/agent_tools.hpp"
#include "analysis/rtti.hpp"
#include "analysis/decima_types.hpp"
#include "analysis/idtech_types.hpp"
#include <functional>
#include "core/pointer_table_repair.hpp"
#include "core/table_repair.hpp"
#include "analysis/il2cpp_metadata.hpp"
#include "analysis/il2cpp_binary.hpp"
#include "analysis/signature.hpp"
#include "analysis/pe_exports.hpp"
#include "analysis/structure_tools.hpp"
#include "debug/breakpoint_manager.hpp"
#include "debug/stack_trace.hpp"
#include "debug/tracer.hpp"
#include "debug/debug_session.hpp"
#include "debug/gdb_remote.hpp"
#include "debug/managed_breakpoint.hpp"
#include "debug/code_finder.hpp"
#include "debug/instruction_access.hpp"
#include "debug/patch.hpp"
#include "symbols/kernel_symbols.hpp"
#include "symbols/dwarf_symbols.hpp"
#include "scripting/lua_engine.hpp"
#include "core/address_list.hpp"
#include "core/simple_address_list.hpp"
#include "plugins/plugin_loader.hpp"

#include <cstdio>
#include <cstdlib>
#include "symbols/elf_symbols.hpp"
#include <algorithm>
#include <atomic>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <csignal>
#include <thread>
#include <chrono>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/mman.h>
#include <fcntl.h>
#include <future>
#include <sys/stat.h>
#include <dlfcn.h>
#include <sys/syscall.h>
#include <cstdarg>
#include <stdexcept>
#include "core/mcp_server.hpp"
#include "core/agent_chat.hpp"
#include "arch/target_arch.hpp"
#include "core/json.hpp"
#include <unistd.h>
#include <sys/wait.h>
#include <csignal>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/select.h>
#include <poll.h>

#include "test/cecore_test.hpp"

// Value-filtered pointer rescan: the game-restart workflow where the target's
// address changed but its value is known.
void test_pointer_rescan_by_value() {
    printf("\n── Test: pointer rescan by value ──\n");
    const uintptr_t moduleBase = 0x400000;
    const uintptr_t heapBase   = 0x10000000;
    std::vector<uint8_t> module(0x100, 0);
    std::vector<uint8_t> heap(0x100, 0);
    std::memcpy(module.data() + 0x10, &heapBase, sizeof(heapBase));  // module+0x10 -> heap
    int32_t value = 1337;
    std::memcpy(heap.data() + 0x20, &value, sizeof(value));          // heap+0x20 = 1337

    FakeProcessHandle proc({
        {{moduleBase, module.size(), MemProt::Read, MemType::Image, MemState::Committed, "/tmp/game"}, module},
        {{heapBase, heap.size(), MemProt::ReadWrite, MemType::Private, MemState::Committed, "[heap]"}, heap},
    }, {
        {moduleBase, module.size(), "game", "/tmp/game", true},
    });

    PointerPath path;
    path.module = "game"; path.moduleBase = moduleBase; path.baseOffset = 0x10;
    path.offsets = {0x20};
    std::vector<PointerPath> paths = { path };

    bool derefOk = (PointerScanner::dereference(proc, path) == heapBase + 0x20);
    auto keptMatch = rescanPointerPathsByValue(proc, paths, 1337, 4);
    auto keptMiss  = rescanPointerPathsByValue(proc, paths, 9999, 4);

    bool ok = derefOk && keptMatch.size() == 1 && keptMiss.empty();
    printf("  rescan-by-value keeps match / drops mismatch: %s (deref=%d keep=%zu miss=%zu)\n",
           ok ? "OK" : "FAILED", (int)derefOk, keptMatch.size(), keptMiss.size());
}

std::vector<uint8_t> testPeWithVersion(const std::vector<std::pair<std::string, std::string>>& strings) {
    // One node of a version resource: lengths, type, UTF-16 key, padded value, padded children.
    auto node = [](const std::string& key, const std::vector<uint8_t>& value, uint16_t valueLength, uint16_t type,
                   const std::vector<std::vector<uint8_t>>& children) {
        std::vector<uint8_t> n(6, 0);
        for (char c : key) { n.push_back(uint8_t(c)); n.push_back(0); }
        n.push_back(0); n.push_back(0);
        while (n.size() % 4) n.push_back(0);
        n.insert(n.end(), value.begin(), value.end());
        for (const auto& child : children) {
            while (n.size() % 4) n.push_back(0);
            n.insert(n.end(), child.begin(), child.end());
        }
        n[0] = uint8_t(n.size()); n[1] = uint8_t(n.size() >> 8);
        n[2] = uint8_t(valueLength); n[3] = uint8_t(valueLength >> 8);
        n[4] = uint8_t(type);
        return n;
    };
    std::vector<std::vector<uint8_t>> entries;
    for (const auto& [key, text] : strings) {
        std::vector<uint8_t> value;
        for (char c : text) { value.push_back(uint8_t(c)); value.push_back(0); }
        value.push_back(0); value.push_back(0);
        entries.push_back(node(key, value, uint16_t(text.size() + 1), 1, {}));
    }
    // VS_FIXEDFILEINFO: its signature, the structure version, then file version 2.7.2.0.
    std::vector<uint8_t> fixed(52, 0);
    const uint8_t start[] = {0xBD, 0x04, 0xEF, 0xFE, 0x00, 0x00, 0x01, 0x00, 0x07, 0x00, 0x02, 0x00, 0x00, 0x00, 0x02, 0x00};
    std::copy(std::begin(start), std::end(start), fixed.begin());
    const auto version = node("VS_VERSION_INFO", fixed, 52, 0,
                              {node("StringFileInfo", {}, 0, 1, {node("040904b0", {}, 0, 1, entries)})});
    std::vector<uint8_t> f(0x1400, 0);
    auto pU16 = [&](size_t o, uint16_t v) { f[o] = (uint8_t)v; f[o + 1] = (uint8_t)(v >> 8); };
    auto pU32 = [&](size_t o, uint32_t v) { for (int i = 0; i < 4; ++i) f[o + i] = (uint8_t)(v >> (8 * i)); };
    f[0] = 'M'; f[1] = 'Z'; pU32(0x3C, 0x80);
    f[0x80] = 'P'; f[0x81] = 'E';
    pU16(0x84, 0x8664); pU16(0x86, 1); pU16(0x94, 0xF0);
    pU16(0x98, 0x20B);
    pU32(0x104, 3);                                        // NumberOfRvaAndSizes
    pU32(0x118, 0x1000); pU32(0x11C, 0x1000);              // DataDirectory[2] resources {rva,size}
    const char* sn = ".rsrc"; for (int i = 0; i < 5; ++i) f[0x188 + i] = sn[i];
    pU32(0x190, 0x1000); pU32(0x194, 0x1000); pU32(0x198, 0x1000); pU32(0x19C, 0x400);
    // Resources at file 0x400: type 16 > name 1 > language 0x409 > data at +0x60.
    const size_t r = 0x400;
    pU16(r + 14, 1); pU32(r + 16, 16); pU32(r + 20, 0x80000018u);
    pU16(r + 0x18 + 14, 1); pU32(r + 0x28, 1); pU32(r + 0x2C, 0x80000030u);
    pU16(r + 0x30 + 14, 1); pU32(r + 0x40, 0x409); pU32(r + 0x44, 0x48);
    pU32(r + 0x48, 0x1060); pU32(r + 0x4C, uint32_t(version.size()));
    if (version.size() <= 0x1000 - 0x60) std::copy(version.begin(), version.end(), f.begin() + r + 0x60);
    return f;
}

// PE export-table parsing: a synthetic PE32+ with one named export ("foo" @ rva
// 0x1234, ordinal 1) exercises the header + section + export-directory walk. A
// real GameAssembly.dll (via CE_IL2CPP_GAMEASSEMBLY) is also checked when present.
void test_pe_exports() {
    printf("\n── Test: PE export table parsing ──\n");
    std::vector<uint8_t> f(0x1400, 0);
    auto pU16 = [&](size_t o, uint16_t v) { f[o] = (uint8_t)v; f[o + 1] = (uint8_t)(v >> 8); };
    auto pU32 = [&](size_t o, uint32_t v) { for (int i = 0; i < 4; ++i) f[o + i] = (uint8_t)(v >> (8 * i)); };
    f[0] = 'M'; f[1] = 'Z'; pU32(0x3C, 0x80);
    f[0x80] = 'P'; f[0x81] = 'E';
    pU16(0x84, 0x8664); pU16(0x86, 1); pU16(0x94, 0xF0);   // machine, nSec, optSize
    pU16(0x98, 0x20B);                                     // PE32+
    pU32(0x104, 2);                                       // NumberOfRvaAndSizes
    pU32(0x108, 0x1000); pU32(0x10C, 0x100);               // DataDirectory[0] export {rva,size}
    const char* sn = ".rdata"; for (int i = 0; i < 6; ++i) f[0x188 + i] = sn[i];
    pU32(0x190, 0x1000); pU32(0x194, 0x1000); pU32(0x198, 0x1000); pU32(0x19C, 0x400);
    // Export directory at file 0x400 (rva 0x1000).
    pU32(0x414, 1); pU32(0x418, 1);        // NumberOfFunctions, NumberOfNames
    pU32(0x410, 1);                        // Base (ordinal base)
    pU32(0x41C, 0x1030); pU32(0x420, 0x1040); pU32(0x424, 0x1050);  // funcs, names, ordinals
    pU32(0x430, 0x1234);                   // AddressOfFunctions[0] = func rva
    pU32(0x440, 0x1060);                   // AddressOfNames[0] = name rva
    pU16(0x450, 0);                        // AddressOfNameOrdinals[0]
    const char* nm = "foo"; for (int i = 0; i < 3; ++i) f[0x460 + i] = nm[i];   // name @ rva 0x1060

    // Import table: one descriptor importing "bar" from "OTHER.dll". Placed at rva
    // 0x1100 (file 0x500); DataDirectory[1] points at it.
    auto pU64 = [&](size_t o, uint64_t v) { for (int i = 0; i < 8; ++i) f[o + i] = (uint8_t)(v >> (8 * i)); };
    pU32(0x110, 0x1100); pU32(0x114, 0x40);   // DataDirectory[1] import {rva,size}
    pU32(0x500 + 0x00, 0x1130);   // OriginalFirstThunk (ILT) rva
    pU32(0x500 + 0x0C, 0x1170);   // Name (dll name) rva
    pU32(0x500 + 0x10, 0x1148);   // FirstThunk (IAT) rva
    pU64(0x530, 0x1160);          // ILT[0] -> IMAGE_IMPORT_BY_NAME rva (ILT[1]=0 terminates)
    pU64(0x548, 0x1160);          // IAT[0]
    // IMAGE_IMPORT_BY_NAME @ rva 0x1160 (file 0x560): u16 hint (0) then "bar".
    const char* imp = "bar"; for (int i = 0; i < 3; ++i) f[0x562 + i] = imp[i];
    const char* dll = "OTHER.dll"; for (int i = 0; i < 9; ++i) f[0x570 + i] = dll[i];  // rva 0x1170

    namespace fs = std::filesystem;
    std::error_code ec;
    fs::path tmp = fs::temp_directory_path() / ("ce-pe-" + std::to_string(getpid()) + ".dll");
    { std::ofstream o(tmp, std::ios::binary); o.write(reinterpret_cast<char*>(f.data()), (std::streamsize)f.size()); }
    auto exps = ce::parsePEExports(tmp.string());
    bool ok = exps.size() == 1 && exps[0].name == "foo" && exps[0].ordinal == 1 &&
              exps[0].rva == 0x1234 && exps[0].forward.empty();
    bool rvaOk = ce::peExportRva(tmp.string(), "foo") == 0x1234;

    auto imps = ce::parsePEImports(tmp.string());
    bool impOk = imps.size() == 1 && imps[0].dll == "OTHER.dll" &&
                 imps[0].name == "bar" && imps[0].iatRva == 0x1148;

    fs::path jp = fs::temp_directory_path() / ("ce-pe-junk-" + std::to_string(getpid()) + ".bin");
    { std::ofstream o(jp, std::ios::binary); std::vector<uint8_t> j(64, 0x41); o.write(reinterpret_cast<char*>(j.data()), 64); }
    bool junkOk = ce::parsePEExports(jp.string()).empty();

    // SymbolResolver integration: loadModule on a PE symbolicates its exports.
    ce::SymbolResolver res;
    res.loadModule(tmp.string(), "test.dll", 0x140000000);
    bool symOk = res.resolve(0x140000000 + 0x1234).find("foo") != std::string::npos &&
                 res.lookup("foo") == 0x140000000 + 0x1234;

    fs::remove(tmp, ec); fs::remove(jp, ec);

    printf("  parses a named export (foo @0x1234, ordinal 1): %s\n", ok ? "OK" : "FAILED");
    printf("  peExportRva(foo) == 0x1234: %s\n", rvaOk ? "OK" : "FAILED");
    printf("  parses an import (OTHER.dll!bar, iat rva 0x1148): %s\n", impOk ? "OK" : "FAILED");
    printf("  non-PE input rejected cleanly: %s\n", junkOk ? "OK" : "FAILED");
    printf("  SymbolResolver symbolicates PE exports: %s\n", symOk ? "OK" : "FAILED");

    {
        // The version resource, and what Unreal writes into it.
        using Strings = std::vector<std::pair<std::string, std::string>>;
        const Strings written{{"CompanyName", "A Studio"}, {"ProductName", "Game"},
                              {"ProductVersion", "++UE5+Release-5.5-CL-40574608"}};
        auto bytes = testPeWithVersion(written);
        const fs::path vp = fs::temp_directory_path() / ("ce-pe-version-" + std::to_string(getpid()) + ".exe");
        auto save = [&] { std::ofstream o(vp, std::ios::binary); o.write(reinterpret_cast<char*>(bytes.data()), (std::streamsize)bytes.size()); };
        save();
        const auto read = ce::parsePEVersionStrings(vp.string());
        const bool readOk = read == written && ce::unrealVersionOf(read) == "Unreal Engine 5.5";
        // The four numbers of the file version, and Lua's getFileVersion over them (Cheat Engine's:
        // the 64-bit version, then a table with the numbers and the strings).
        const auto whole = ce::parsePEVersionInfo(vp.string());
        const bool numbersOk = whole.hasFileVersion && whole.major == 2 && whole.minor == 7 && whole.release == 2 && whole.build == 0 &&
                               whole.strings == written && !ce::parsePEVersionInfo(tmp.string()).hasFileVersion;
        ce::LuaEngine versionLua;
        auto viaLua = versionLua.evalToString(
            "local v, t = getFileVersion('" + vp.string() + "') "
            "return string.format('%x|%d.%d.%d.%d|%s|%s', v, t.major, t.minor, t.release, t.build, t.ProductName, t.CompanyName) "
            ".. '|' .. tostring(getFileVersion('/usr/bin/env')) .. '|' .. tostring(getFileVersion('/no/such/file'))");
        const bool luaOk = viaLua && *viaLua == "2000700020000|2.7.2.0|Game|A Studio|nil|nil";
        printf("  the file version's four numbers, and Lua getFileVersion: %s%s\n", numbersOk && luaOk ? "OK" : "FAILED",
               numbersOk && luaOk ? "" : (" (" + (viaLua ? *viaLua : viaLua.error()) + ")").c_str());
        // A node that claims to be longer than the resource, and a data entry past the file: nothing, no crash.
        bytes[0x460] = 0xff; bytes[0x461] = 0xff; save();
        const bool longOk = ce::parsePEVersionStrings(vp.string()).empty();
        bytes = testPeWithVersion(written); bytes[0x448] = 0; bytes[0x449] = 0; bytes[0x44A] = 0xff; save();
        const bool farOk = ce::parsePEVersionStrings(vp.string()).empty() && ce::parsePEVersionStrings(tmp.string() + ".none").empty();
        fs::remove(vp, ec);
        const bool namesOk =
            ce::unrealVersionOf({{"ProductVersion", "++UE4+Release-4.27-CL-0"}}) == "Unreal Engine 4.27" &&
            ce::unrealVersionOf({{"ProductVersion", "++UE4+Release-4.25Plus-CL-0"}}) == "Unreal Engine 4.25" &&
            ce::unrealVersionOf({{"ProductVersion", "++UE5+Main-CL-1"}}) == "Unreal Engine 5" &&
            ce::unrealVersionOf({{"ProductName", "Unreal Engine"}, {"ProductVersion", "5.2.0"}}) == "Unreal Engine 5.2" &&
            ce::unrealVersionOf({{"ProductName", "Myst"}, {"ProductVersion", "3.2.4(e11687-p29334)"}}).empty() &&
            ce::unrealVersionOf({{"ProductVersion", "++streams+ProjectW-release-CL-68322"}}).empty() &&
            ce::unrealVersionOf({}).empty();
        // The fixed file version, for a licensee's build whose strings name its own stream.
        auto fixed = [](uint16_t major, uint16_t minor, std::vector<std::pair<std::string, std::string>> strings = {}) {
            ce::PEVersionInfo info;
            info.hasFileVersion = true; info.major = major; info.minor = minor; info.release = 4;
            info.strings = std::move(strings);
            return ce::unrealVersionOfProgram(info);
        };
        const bool fileVersionOk =
            fixed(5, 4, {{"ProductVersion", "++streams+ProjectW-release-CL-68322"}}) == "Unreal Engine 5.4" &&
            fixed(4, 27, {{"ProductVersion", "Dev-CL-0"}}) == "Unreal Engine 4.27" &&
            fixed(4, 22) == "Unreal Engine 4.22" &&
            fixed(5, 9, {{"ProductVersion", "++UE5+Release-5.1-CL-0"}}) == "Unreal Engine 5.1" &&   // the strings first
            fixed(1, 36).empty() && fixed(1, 5).empty() && fixed(4, 28).empty() && fixed(5, 10).empty() && fixed(6, 0).empty() &&
            ce::unrealVersionOfProgram(ce::PEVersionInfo{}).empty();
        // The build name as text in the program: ASCII, UTF-16 across a 4 MiB block's end, none, too large.
        auto textFile = [&](const std::string& text, size_t at) {
            std::string bytes(at + text.size() + 100, 'x');
            bytes.replace(at, text.size(), text);
            std::ofstream o(vp, std::ios::binary | std::ios::trunc); o.write(bytes.data(), (std::streamsize)bytes.size());
        };
        std::string wide;
        for (char c : std::string("++UE4+Release-4.26-CL-0")) { wide += c; wide += '\0'; }
        textFile("abc++UE4+Release-zz ++UE4+Release-4.18-CL-0", 1000);
        const bool asciiOk = ce::unrealVersionInProgramText(vp.string()) == "Unreal Engine 4.18";
        textFile(wide, (size_t(4) << 20) - 20);
        const bool wideOk = ce::unrealVersionInProgramText(vp.string()) == "Unreal Engine 4.26" &&
                            ce::unrealVersionInProgramText(vp.string(), 1000).empty();
        // The engine version string: UTF-16 as in Days Gone, ASCII before "+Release-"; not inside other text,
        // not with the wrong major, not without its changelist.
        std::string dg;
        for (char c : std::string("CoreDump")) { dg += c; dg += '\0'; }
        dg += std::string(2, '\0');
        for (char c : std::string("4.11.1-0+UE4")) { dg += c; dg += '\0'; }
        dg += std::string(2, '\0');
        textFile(dg, 5000);
        const bool engineVersionOk = ce::unrealVersionInProgramText(vp.string()) == "Unreal Engine 4.11";
        auto alone = [](const std::string& text) { return std::string(1, '\0') + text + std::string(1, '\0'); };
        textFile(alone("5.3.2-29314046+++UE5"), 70);
        const bool engineVersion5Ok = ce::unrealVersionInProgramText(vp.string()) == "Unreal Engine 5.3";
        bool engineVersionNoneOk = true;
        for (const std::string& t : {alone("5.11.1-0+UE4"), "abc4.11.1-0+UE4" + std::string(1, '\0'), alone("4.11.1+UE4"),
                                     alone("4.28.1-0+UE4"), alone("4.11.1-0+UE4x"), alone("4.11.1-0++++UE4")}) {
            textFile(t, 70);
            engineVersionNoneOk = engineVersionNoneOk && ce::unrealVersionInProgramText(vp.string()).empty();
        }
        textFile("Release-4.18 ++UE4+Release-", 10);
        const bool noneOk = engineVersionOk && engineVersion5Ok && engineVersionNoneOk &&
                            ce::unrealVersionInProgramText(vp.string()).empty() && ce::unrealVersionInProgramText("/no/such/file").empty();
        fs::remove(vp, ec);
        printf("  Unreal's build name or engine version as text in a program (ASCII, UTF-16 across blocks, none, too large): %s\n",
               asciiOk && wideOk && noneOk ? "OK" : "FAILED");
        printf("  a licensee's build: the engine version from the fixed file version, a game's own version not: %s\n",
               fileVersionOk ? "OK" : "FAILED");
        printf("  reads the strings of a version resource: %s\n", readOk ? "OK" : "FAILED");
        printf("  a version resource with wrong lengths or offsets reads as none: %s\n", longOk && farOk ? "OK" : "FAILED");
        printf("  Unreal's version strings name the engine version, others do not: %s\n", namesOk ? "OK" : "FAILED");
    }

    if (const char* ga = std::getenv("CE_IL2CPP_GAMEASSEMBLY"); ga && *ga) {
        auto real = ce::parsePEExports(ga);
        size_t il2 = 0;
        for (const auto& e : real) if (e.name.rfind("il2cpp_", 0) == 0) ++il2;
        printf("  real GameAssembly.dll exports il2cpp_* API (%zu of %zu): %s\n",
               il2, real.size(), (real.size() > 0 && il2 > 0) ? "OK" : "FAILED");
    }
}

// AOB signature generation: a region with two `mov rax,[rip+disp]` sites means
// "48 8B 05 ?? ?? ?? ??" is not unique, so makeSignature must wildcard the
// displacement AND extend past it (to the following `ret`) to disambiguate.
void test_signature_generation() {
    printf("\n── Test: AOB signature generation ──\n");
    const uintptr_t base = 0x400000;
    std::vector<uint8_t> code;
    auto nops = [&](int n) { for (int i = 0; i < n; ++i) code.push_back(0x90); };

    nops(16);
    size_t targetOff = code.size();
    // A: mov rax, [rip+0x123456] ; ret
    for (uint8_t b : {0x48, 0x8B, 0x05, 0x56, 0x34, 0x12, 0x00}) code.push_back(b);
    code.push_back(0xC3);   // ret  <- disambiguating byte
    nops(16);
    // B: mov rax, [rip+0x778899] ; nop  (same opcode, different disp + follower)
    for (uint8_t b : {0x48, 0x8B, 0x05, 0x99, 0x88, 0x77, 0x00}) code.push_back(b);
    code.push_back(0x90);
    nops(16);

    FakeProcessHandle proc({
        {{base, code.size(), MemProt::ReadExec, MemType::Image, MemState::Committed, "/tmp/game"}, code},
    }, {});

    auto sig = ce::makeSignature(proc, base + targetOff, base, code.size(), 64);
    bool startsRight = sig.pattern.rfind("48 8B 05", 0) == 0;
    bool hasWildcards = sig.pattern.find("??") != std::string::npos;
    bool endsRet = sig.pattern.size() >= 2 && sig.pattern.substr(sig.pattern.size() - 2) == "C3";

    printf("  pattern: %s (unique=%d)\n", sig.pattern.c_str(), sig.unique ? 1 : 0);
    printf("  wildcards rip-disp + extends to unique (ends C3): %s\n",
           (sig.unique && startsRight && hasWildcards && endsRet) ? "OK" : "FAILED");

    // The same bytes in another mapping of the module (a second executable
    // segment) make the signature ambiguous for AOBScanModule: uniqueness is
    // checked across every readable mapping of the file, not just one VMA.
    const uintptr_t second = base + 0x10000;
    FakeProcessHandle twoSegments({
        {{base, code.size(), MemProt::ReadExec, MemType::Image, MemState::Committed, "/tmp/game"}, code},
        {{second, code.size(), MemProt::ReadExec, MemType::Image, MemState::Committed, "/tmp/game"}, code},
    }, {});
    auto moduleSig = ce::makeSignature(twoSegments, base + targetOff, 64);
    bool moduleOk = moduleSig.moduleWide && !moduleSig.unique && !moduleSig.incomplete;
    printf("  uniqueness covers every mapping of the module: %s\n", moduleOk ? "OK" : "FAILED");

    // A mapping that cannot be read in full cannot confirm uniqueness.
    std::vector<uint8_t> head(code.begin(), code.begin() + 40);
    FakeProcessHandle shortRead({
        {{base, code.size(), MemProt::ReadExec, MemType::Image, MemState::Committed, "/tmp/game"}, head},
    }, {});
    auto partial = ce::makeSignature(shortRead, base + targetOff, 64);
    bool partialOk = !partial.pattern.empty() && partial.incomplete && !partial.unique;
    printf("  a short read leaves uniqueness unverified: %s\n", partialOk ? "OK" : "FAILED");
}

// Reusable PointerMap: build the pointer graph once, scan multiple targets and
// re-resolve saved paths without re-reading the process. One module pointer
// (game+0x10 -> heap) reaches two targets (heap+0x20, heap+0x30).
void test_pointer_map_reuse() {
    printf("\n── Test: pointer map (reuse + fast rescan) ──\n");
    const uintptr_t M = 0x400000, H = 0x10000000;
    std::vector<uint8_t> module(0x1000, 0), heap(0x1000, 0);
    std::memcpy(module.data() + 0x10, &H, sizeof(H));      // game+0x10 -> heap base
    int32_t v1 = 1337, v2 = 4242;
    std::memcpy(heap.data() + 0x20, &v1, 4);               // heap+0x20 = 1337
    std::memcpy(heap.data() + 0x30, &v2, 4);               // heap+0x30 = 4242

    FakeProcessHandle proc({
        {{M, module.size(), MemProt::Read, MemType::Image, MemState::Committed, "/tmp/game"}, module},
        {{H, heap.size(), MemProt::ReadWrite, MemType::Private, MemState::Committed, "[heap]"}, heap},
    }, {
        {M, module.size(), "game", "/tmp/game", true},
    });

    PointerScanner scanner;
    PointerScanConfig cfg;
    cfg.maxDepth = 4; cfg.maxOffset = 2048; cfg.alignedOnly = true; cfg.staticOnly = true;

    auto c1 = cfg; c1.targetAddress = H + 0x20;
    auto c2 = cfg; c2.targetAddress = H + 0x30;
    auto s1 = scanner.scan(proc, c1);
    auto s2 = scanner.scan(proc, c2);

    PointerMap map = buildPointerMap(proc, cfg);
    auto m1 = scanner.scanWithMap(map, c1);
    auto m2 = scanner.scanWithMap(map, c2);

    auto sig = [](const std::vector<PointerPath>& v) {
        std::vector<std::string> s;
        for (const auto& p : v) s.push_back(p.toString());
        std::sort(s.begin(), s.end());
        return s;
    };
    bool reuseOk = !m1.empty() && sig(m1) == sig(s1) && sig(m2) == sig(s2) && sig(m1) != sig(m2);

    PointerPath path1;
    path1.module = "game"; path1.moduleBase = M; path1.baseOffset = 0x10; path1.offsets = {0x20};
    bool resolveOk = map.resolve(path1) == H + 0x20 &&
        map.resolve(path1) == PointerScanner::dereference(proc, path1) &&
        map.valueAt(M + 0x10).value_or(0) == H &&
        !map.valueAt(M + 0x18).has_value();

    const char* td = std::getenv("TMPDIR");
    std::string mp = std::string(td ? td : "/tmp") + "/ce-pmap-" + std::to_string(getpid()) + ".bin";
    bool saveOk = map.save(mp);
    std::string err;
    PointerMap loaded = PointerMap::load(mp, &err);
    bool loadOk = saveOk && err.empty() && loaded.size() == map.size() &&
        loaded.resolve(path1) == H + 0x20;
    std::remove(mp.c_str());

    std::vector<PointerPath> paths = {path1};
    auto byMap     = rescanPointerPathsWithMap(map, paths, H + 0x20);
    auto byMapMiss = rescanPointerPathsWithMap(map, paths, H + 0x99);
    auto valMap    = rescanPointerPathsByValueWithMap(proc, map, paths, 1337, 4);
    auto valMapMs  = rescanPointerPathsByValueWithMap(proc, map, paths, 9999, 4);
    auto valOld    = rescanPointerPathsByValue(proc, paths, 1337, 4);
    bool rescanOk = byMap.size() == 1 && byMapMiss.empty() &&
        valMap.size() == 1 && valMapMs.empty() && valMap.size() == valOld.size();

    printf("  build-once, scan two targets == independent scans: %s\n", reuseOk ? "OK" : "FAILED");
    printf("  resolve == dereference, valueAt correct: %s\n", resolveOk ? "OK" : "FAILED");
    printf("  map save/load round-trip resolves: %s\n", loadOk ? "OK" : "FAILED");
    printf("  map-based rescan (addr + value) matches: %s\n", rescanOk ? "OK" : "FAILED");

    // A cancel that lands before the worker thread enters scan() (the window
    // closed right after Scan) must still stop it.
    PointerScanner cancelledFirst;
    cancelledFirst.cancel();
    const bool cancelOk = cancelledFirst.scan(proc, c1).empty() && cancelledFirst.wasCancelled();
    printf("  a cancel before the scan starts stops it: %s\n", cancelOk ? "OK" : "FAILED");
}

// The breadth-first search the scanner used before it searched depth first,
// kept as the reference for which paths a scan returns and in what order.
static std::vector<PointerPath> referencePointerBfs(const PointerMap& map, const PointerScanConfig& config,
                                                    bool& truncated) {
    const auto& entries = map.entriesByTarget();
    const auto& modules = map.modules();
    auto findModule = [&](uintptr_t addr) -> const ModuleInfo* {
        for (const auto& m : modules)
            if (addr >= m.base && addr - m.base < m.size) return &m;
        return nullptr;
    };
    struct Item { uintptr_t address; std::vector<int32_t> offsets; int depth; std::vector<uintptr_t> ancestors; };
    std::vector<Item> queue{{config.targetAddress, {}, 0, {config.targetAddress}}};
    std::vector<PointerPath> results;
    truncated = false;
    for (size_t head = 0; head < queue.size(); ++head) {
        const Item item = queue[head];
        uintptr_t searchMin = item.address > (uintptr_t)config.maxOffset ? item.address - config.maxOffset : 0;
        uintptr_t searchMax = item.address;
        if (config.negativeOffsets)
            searchMax = item.address + std::min<uintptr_t>(config.maxOffset, UINTPTR_MAX - item.address);
        auto lo = std::lower_bound(entries.begin(), entries.end(), searchMin,
            [](const PointerMap::Entry& e, uintptr_t v) { return e.pointsTo < v; });
        auto hi = std::upper_bound(entries.begin(), entries.end(), searchMax,
            [](uintptr_t v, const PointerMap::Entry& e) { return v < e.pointsTo; });
        for (auto it = lo; it != hi; ++it) {
            const int32_t offset = (int32_t)(item.address - it->pointsTo);
            auto offsets = item.offsets;
            offsets.insert(offsets.begin(), offset);
            if (const auto* mod = findModule(it->locatedAt)) {
                const size_t index = mod - modules.data();
                if (config.shardCount <= 1 || index % config.shardCount == config.shardIndex) {
                    if (results.size() >= config.maxResults) { truncated = true; return results; }
                    results.push_back({mod->name, mod->base, it->locatedAt - mod->base, offsets});
                }
            } else if (!config.staticOnly &&
                       (config.shardCount <= 1 || ((it->locatedAt >> 12) % config.shardCount) == config.shardIndex)) {
                if (results.size() >= config.maxResults) { truncated = true; return results; }
                results.push_back({"", 0, it->locatedAt, offsets});
            }
            if (item.depth + 1 < config.maxDepth &&
                std::find(item.ancestors.begin(), item.ancestors.end(), it->locatedAt) == item.ancestors.end()) {
                auto ancestors = item.ancestors;
                ancestors.push_back(it->locatedAt);
                queue.push_back({it->locatedAt, offsets, item.depth + 1, std::move(ancestors)});
            }
        }
    }
    return results;
}

static bool samePointerPaths(const std::vector<PointerPath>& a, const std::vector<PointerPath>& b) {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i)
        if (a[i].module != b[i].module || a[i].moduleBase != b[i].moduleBase ||
            a[i].baseOffset != b[i].baseOffset || a[i].offsets != b[i].offsets) return false;
    return true;
}

// The depth-first search returns what the breadth-first search returned, in the
// same order, holds a bounded amount of memory, stops at its work limit and
// answers a cancel quickly. Map building keeps only pointers into readable
// memory, reads each region at its own pointer width and stops at its entry
// limit; duplicate module names are not used as bases; value rescans decode in
// the target's byte order.
void test_pointer_scan_search_limits() {
    printf("\n── Test: pointer scan search order and limits ──\n");
    constexpr uintptr_t G = 0x400000, L = 0x500000, H = 0x10000000;
    PointerMap graph;
    graph.setModules({{G, 0x1000, "game", "/tmp/game", true}, {L, 0x1000, "lib", "/tmp/lib", true}});
    std::vector<uintptr_t> slots;
    for (uintptr_t a = G; a < G + 0x1000; a += 8) slots.push_back(a);
    for (uintptr_t a = L; a < L + 0x1000; a += 8) slots.push_back(a);
    for (uintptr_t a = H; a < H + 0x2000; a += 8) slots.push_back(a);
    uint64_t seed = 0x9e3779b97f4a7c15ull;
    auto next = [&] { seed = seed * 6364136223846793005ull + 1442695040888963407ull; return seed >> 33; };
    for (size_t i = slots.size() - 1; i > 0; --i) std::swap(slots[i], slots[next() % (i + 1)]);
    std::vector<PointerMap::Entry> random;
    for (size_t i = 0; i < 400; ++i)   // one value per slot, as in a real map
        random.push_back({H + (uintptr_t)(next() % 0x2000), slots[i]});
    graph.setEntries(random);

    bool sameOrder = true;
    size_t compared = 0;
    for (int depth = 1; depth <= 5; ++depth)
        for (bool negative : {false, true})
            for (bool staticOnly : {true, false})
                for (size_t cap : {size_t(100000), size_t(7)})
                    for (size_t shards : {size_t(1), size_t(3)})
                        for (size_t shard = 0; shard < shards; ++shard) {
                            PointerScanConfig cfg;
                            cfg.targetAddress = H + 0x1000; cfg.maxDepth = depth; cfg.maxOffset = 0x60;
                            cfg.negativeOffsets = negative; cfg.staticOnly = staticOnly; cfg.maxResults = cap;
                            cfg.shardCount = shards; cfg.shardIndex = shard;
                            bool refTruncated = false;
                            auto expected = referencePointerBfs(graph, cfg, refTruncated);
                            PointerScanner scanner;
                            auto found = scanner.scanWithMap(graph, cfg);
                            sameOrder &= samePointerPaths(found, expected) &&
                                (scanner.limitReached() == PointerScanLimit::Results) == refTruncated &&
                                scanner.truncated() == refTruncated;
                            compared += expected.size();
                        }
    printf("  depth-first search returns the breadth-first paths in order (%zu paths): %s\n",
           compared, sameOrder && compared > 1000 ? "OK" : "FAILED");

    PointerScanConfig deep;
    deep.targetAddress = H + 0x1000; deep.maxDepth = 5; deep.maxOffset = 0x80; deep.staticOnly = false;
    PointerScanner fullScanner;
    const auto full = fullScanner.scanWithMap(graph, deep);
    deep.maxVisits = 200;
    PointerScanner budgetScanner;
    const auto cut = budgetScanner.scanWithMap(graph, deep);
    bool budgetOk = !full.empty() && fullScanner.limitReached() == PointerScanLimit::None &&
        budgetScanner.limitReached() == PointerScanLimit::Work && budgetScanner.truncated() &&
        cut.size() < full.size() &&
        samePointerPaths(cut, std::vector<PointerPath>(full.begin(), full.begin() + cut.size()));
    printf("  the work limit stops the search and keeps the shortest paths: %s\n", budgetOk ? "OK" : "FAILED");

    // 64 heap slots that all point at the same place: fanout 64 at every level,
    // 64^7 chains. A queue of them exhausted memory; the search is bounded.
    PointerMap dense;
    std::vector<PointerMap::Entry> clique;
    for (uintptr_t i = 0; i < 64; ++i) clique.push_back({H, H + 8 * i});
    dense.setEntries(clique);
    PointerScanConfig wide;
    wide.targetAddress = H + 0x100; wide.maxDepth = 7; wide.maxOffset = 0x400;
    wide.staticOnly = true;   // nothing to record: only the walk itself runs
    wide.maxVisits = 2'000'000;
    PointerScanner denseScanner;
    const auto denseStart = std::chrono::steady_clock::now();
    const auto densePaths = denseScanner.scanWithMap(dense, wide);
    const auto denseSeconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - denseStart).count();
    bool denseOk = denseScanner.limitReached() == PointerScanLimit::Work && densePaths.empty() && denseSeconds < 30;
    wide.staticOnly = false;
    PointerScanner denseResults;
    denseOk &= denseResults.scanWithMap(dense, wide).size() == wide.maxResults &&
        denseResults.limitReached() == PointerScanLimit::Results;
    printf("  a fanout-64 depth-7 graph stops at its limits (%.2f s): %s\n", denseSeconds, denseOk ? "OK" : "FAILED");

    wide.maxVisits = uint64_t(1) << 40;
    wide.staticOnly = true;
    PointerScanner cancelScanner;
    std::vector<PointerPath> cancelled{PointerPath{}};
    const auto cancelStart = std::chrono::steady_clock::now();
    std::thread cancelWorker([&] { cancelled = cancelScanner.scanWithMap(dense, wide); });
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    cancelScanner.cancel();
    cancelWorker.join();
    const auto cancelSeconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - cancelStart).count();
    printf("  a cancel stops a running search promptly (%.2f s): %s\n", cancelSeconds,
           cancelled.empty() && cancelSeconds < 5 ? "OK" : "FAILED");

    // Map building: a value pointing into an unreadable reservation is no
    // pointer; the entry limit stops the read and is reported.
    constexpr uintptr_t R = 0x20000000;
    std::vector<uint8_t> module(0x100, 0), heap(0x100, 0), reserved(0x100, 0);
    const uintptr_t intoReserved = R + 0x40, intoHeap = H + 0x40, intoHeap2 = H + 0x80;
    std::memcpy(module.data() + 0x00, &intoReserved, 8);
    std::memcpy(module.data() + 0x08, &intoHeap, 8);
    std::memcpy(module.data() + 0x10, &intoHeap2, 8);
    FakeProcessHandle proc({
        {{G, module.size(), MemProt::Read, MemType::Image, MemState::Committed, "/tmp/game"}, module},
        {{H, heap.size(), MemProt::ReadWrite, MemType::Private, MemState::Committed, "[heap]"}, heap},
        {{R, reserved.size(), MemProt::None, MemType::Private, MemState::Committed, ""}, reserved},
    }, {{G, module.size(), "game", "/tmp/game", true}});
    PointerScanConfig cfg;
    cfg.targetAddress = H + 0x40; cfg.maxDepth = 1; cfg.maxOffset = 0;
    const auto map = buildPointerMap(proc, cfg);
    bool readableOk = !map.valueAt(G).has_value() && map.valueAt(G + 8) == H + 0x40 &&
        map.valueAt(G + 0x10) == H + 0x80 && !map.truncated();
    printf("  only pointers into readable memory enter the map: %s\n", readableOk ? "OK" : "FAILED");
    cfg.maxMapEntries = 1;
    const auto capped = buildPointerMap(proc, cfg);
    PointerScanner cappedScanner;
    cappedScanner.scan(proc, cfg);
    bool capOk = capped.truncated() && capped.size() == 1 &&
        cappedScanner.limitReached() == PointerScanLimit::MapEntries;
    printf("  the map entry limit stops the read and is reported: %s\n", capOk ? "OK" : "FAILED");
    // A path limit after a cut map reports both.
    cfg.maxResults = 0;
    PointerScanner bothScanner;
    bothScanner.scan(proc, cfg);
    printf("  a cut map stays reported when the path limit also stops the search: %s\n",
           bothScanner.limitReached() == PointerScanLimit::Results && bothScanner.mapTruncated() &&
           bothScanner.limitHit(PointerScanLimit::Results) && !bothScanner.limitHit(PointerScanLimit::Work) &&
           !cappedScanner.limitHit(PointerScanLimit::Results) && cappedScanner.mapTruncated() ? "OK" : "FAILED");
    cfg.maxResults = PointerScanConfig{}.maxResults;

    // Two modules with one name: only the first can be named in a path.
    constexpr uintptr_t D1 = 0x400000, D2 = 0x600000;
    std::vector<uint8_t> first(0x100, 0), second(0x100, 0), heap2(0x100, 0);
    const uintptr_t target = H + 0x40;
    std::memcpy(first.data() + 0x10, &target, 8);
    std::memcpy(second.data() + 0x20, &target, 8);
    FakeProcessHandle twice({
        {{D1, first.size(), MemProt::Read, MemType::Image, MemState::Committed, "/a/dup.dll"}, first},
        {{D2, second.size(), MemProt::Read, MemType::Image, MemState::Committed, "/b/dup.dll"}, second},
        {{H, heap2.size(), MemProt::ReadWrite, MemType::Private, MemState::Committed, "[heap]"}, heap2},
    }, {{D1, first.size(), "dup.dll", "/a/dup.dll", true}, {D2, second.size(), "dup.dll", "/b/dup.dll", true}});
    PointerScanConfig dupCfg;
    dupCfg.targetAddress = target; dupCfg.maxDepth = 1; dupCfg.maxOffset = 0;
    PointerScanner dupScanner;
    const auto dupStatic = dupScanner.scan(twice, dupCfg);
    dupCfg.staticOnly = false;
    const auto dupAll = dupScanner.scan(twice, dupCfg);
    bool dupOk = dupStatic.size() == 1 && dupStatic[0].module == "dup.dll" && dupStatic[0].baseOffset == 0x10 &&
        PointerScanner::dereference(twice, dupStatic[0]) == target &&
        std::any_of(dupAll.begin(), dupAll.end(), [&](const PointerPath& p) {
            return p.module.empty() && p.baseOffset == D2 + 0x20 && PointerScanner::dereference(twice, p) == target;
        }) &&
        std::none_of(dupAll.begin(), dupAll.end(), [&](const PointerPath& p) {
            return p.module == "dup.dll" && p.baseOffset == 0x20;
        });
    printf("  a second module with the same name is no static base: %s\n", dupOk ? "OK" : "FAILED");

    // WoW64: a 64-bit module keeps 8-byte pointers inside a 32-bit program. The
    // map reads it at the width dereference() uses there.
    struct Wow64Fake : FakeProcessHandle {
        using FakeProcessHandle::FakeProcessHandle;
        uintptr_t wideBase = 0, wideSize = 0;
        bool runs32BitCode() override { return true; }
        TargetMachine machineAt(uintptr_t address) override {
            auto d = targetDescription();
            return address >= wideBase && address - wideBase < wideSize ? d.host : d.program;
        }
    };
    constexpr uintptr_t N64 = 0x180000000ull, H64 = 0x200000000ull, E32 = 0x400000;
    std::vector<uint8_t> ntdll(0x100, 0), heap64(0x100, 0), exe(0x100, 0), heap32(0x100, 0);
    const uint64_t wideTarget = H64;
    const uint32_t narrowTarget = H;
    std::memcpy(ntdll.data() + 0x10, &wideTarget, 8);
    std::memcpy(exe.data() + 0x8, &narrowTarget, 4);
    Wow64Fake wow({
        {{E32, exe.size(), MemProt::Read, MemType::Image, MemState::Committed, "/w/game.exe"}, exe},
        {{H, heap32.size(), MemProt::ReadWrite, MemType::Private, MemState::Committed, ""}, heap32},
        {{N64, ntdll.size(), MemProt::Read, MemType::Image, MemState::Committed, "/w/ntdll.dll"}, ntdll},
        {{H64, heap64.size(), MemProt::ReadWrite, MemType::Private, MemState::Committed, ""}, heap64},
    }, {{E32, exe.size(), "game.exe", "/w/game.exe", false}, {N64, ntdll.size(), "ntdll.dll", "/w/ntdll.dll", true}});
    wow.wideBase = N64; wow.wideSize = ntdll.size();
    PointerScanConfig wowCfg;
    wowCfg.maxDepth = 1; wowCfg.maxOffset = 0x40;
    PointerScanner wowScanner;
    wowCfg.targetAddress = H64 + 0x20;
    const auto widePaths = wowScanner.scan(wow, wowCfg);
    wowCfg.targetAddress = H + 0x10;
    const auto narrowPaths = wowScanner.scan(wow, wowCfg);
    bool wowOk = widePaths.size() == 1 && widePaths[0].module == "ntdll.dll" && widePaths[0].baseOffset == 0x10 &&
        PointerScanner::dereference(wow, widePaths[0]) == H64 + 0x20 &&
        narrowPaths.size() == 1 && narrowPaths[0].module == "game.exe" && narrowPaths[0].baseOffset == 0x8 &&
        PointerScanner::dereference(wow, narrowPaths[0]) == H + 0x10;
    printf("  each region is read at the pointer width dereference uses: %s\n", wowOk ? "OK" : "FAILED");

    // A big-endian target: the rescan compares the value in its byte order.
    struct BigEndianFake : FakeProcessHandle {
        using FakeProcessHandle::FakeProcessHandle;
        TargetDescription targetDescription() override {
            auto d = FakeProcessHandle::targetDescription();
            d.host.byteOrder = d.program.byteOrder = ByteOrder::Big;
            return d;
        }
    };
    std::vector<uint8_t> beModule(0x100, 0), beHeap(0x100, 0);
    for (int i = 0; i < 8; ++i) beModule[0x10 + i] = uint8_t(uint64_t(H) >> (56 - 8 * i));
    const uint32_t beValue = 1337;
    for (int i = 0; i < 4; ++i) beHeap[0x20 + i] = uint8_t(beValue >> (24 - 8 * i));
    BigEndianFake be({
        {{G, beModule.size(), MemProt::Read, MemType::Image, MemState::Committed, "/tmp/game"}, beModule},
        {{H, beHeap.size(), MemProt::ReadWrite, MemType::Private, MemState::Committed, "[heap]"}, beHeap},
    }, {{G, beModule.size(), "game", "/tmp/game", true}});
    PointerPath bePath{"game", G, 0x10, {0x20}};
    PointerScanConfig beCfg;
    const auto beMap = buildPointerMap(be, beCfg);
    bool beOk = PointerScanner::dereference(be, bePath) == H + 0x20 && beMap.resolve(bePath) == H + 0x20 &&
        rescanPointerPathsByValue(be, {bePath}, 1337, 4).size() == 1 &&
        rescanPointerPathsByValue(be, {bePath}, 0x39050000, 4).empty() &&
        rescanPointerPathsByValueWithMap(be, beMap, {bePath}, 1337, 4).size() == 1 &&
        rescanPointerPathsByValueWithMap(be, beMap, {bePath}, 0x39050000, 4).empty();
    printf("  value rescans decode in the target's byte order: %s\n", beOk ? "OK" : "FAILED");

    // A rescan can be cancelled and reports progress.
    std::atomic<bool> stopRescan{true};
    std::atomic<float> rescanProgress{0};
    const bool rescanCancelOk = rescanPointerPaths(be, {bePath}, H + 0x20, &stopRescan, &rescanProgress).empty();
    stopRescan = false;
    const bool rescanRunOk = rescanPointerPaths(be, {bePath}, H + 0x20, &stopRescan, &rescanProgress).size() == 1 &&
        rescanProgress.load() == 1.0f;
    printf("  a rescan honours cancel and reports progress: %s\n", rescanCancelOk && rescanRunOk ? "OK" : "FAILED");
}

// 8-byte value written only by a sibling thread, to exercise a non-default
// (8-byte) hardware watch size in find-what-writes.
static volatile uint64_t g_cf_watched8 = 0;
static void cf_writer8() {
    for (int i = 0; i < 200000; ++i) { g_cf_watched8 = g_cf_watched8 + 1; usleep(100); }
}
void test_codefinder_watch_size() {
    printf("\n── Test: find-what-writes 8-byte watch size ──\n");
    int fds[2];
    if (pipe(fds) != 0) { printf("  8-byte watch: FAILED\n"); return; }
    pid_t child = fork();
    if (child == 0) {
        close(fds[0]);
        std::thread(cf_writer8).detach();
        ssize_t wr = write(fds[1], "x", 1); (void)wr;
        for (;;) usleep(100000);
        _exit(0);
    }
    close(fds[1]);
    char tk = 0; (void)!read(fds[0], &tk, 1); close(fds[0]);

    LinuxProcessHandle proc(child);
    LinuxDebugger dbg;
    CodeFinder finder;
    bool started = finder.start(proc, dbg, reinterpret_cast<uintptr_t>(&g_cf_watched8), true, 8);
    for (int i = 0; i < 200 && finder.results().empty(); ++i) usleep(10000);
    auto results = finder.results();
    finder.stop();
    usleep(50000);
    bool survived = (kill(child, 0) == 0);
    kill(child, SIGKILL); waitpid(child, nullptr, 0);

    bool ok = started && !results.empty() && survived;
    printf("  8-byte watch catches 8-byte write: %s (%zu sites, target %s)\n",
           ok ? "OK" : "FAILED", results.size(), survived ? "survived" : "KILLED");
}

// CE-compat Lua symbol helpers.
void test_lua_symbol_info() {
    printf("\n── Test: Lua getSymbolInfo / reinitializeSymbolhandler ──\n");
    SymbolResolver resolver;
    LuaEngine eng;
    eng.setResolver(&resolver);
    std::string err = eng.execute(R"(
        registerSymbol('mysym', 0xdeadbeef)
        local i = getSymbolInfo('mysym')
        assert(i ~= nil, 'getSymbolInfo returned nil')
        assert(i.address == 0xdeadbeef, 'wrong address')
        assert(getSymbolInfo('nope') == nil, 'unknown symbol should be nil')
        -- reverse lookup (getNameFromAddress) + CE-compat hex fallback
        assert(getNameFromAddress(0xdeadbeef) == 'mysym', 'reverse lookup exact')
        assert(getNameFromAddress(0xdeadbeef + 0x10) == 'mysym+0x10', 'reverse lookup + offset')
        assert(getNameFromAddress(0x1000) == '1000', 'unresolved must fall back to hex, got '..getNameFromAddress(0x1000))
        reinitializeSymbolhandler()
    )");
    bool ok = err.empty();
    printf("  getSymbolInfo + reinitializeSymbolhandler: %s\n",
           ok ? "OK" : ("FAILED (" + err + ")").c_str());
}

void test_lua_region_info() {
    printf("\n── Test: Lua getRegionInfo ──\n");
    // Point at a known-mapped address in our own process (.bss) and query the
    // region it lives in via the self-attached process handle.
    static volatile int probe = 0; probe = 7;
    uintptr_t addr = reinterpret_cast<uintptr_t>(&probe);
    LuaEngine eng;
    eng.setOwnedProcess(std::make_unique<LinuxProcessHandle>(getpid()));
    std::string script =
        "local addr = " + std::to_string(addr) + "\n"
        "local r = getRegionInfo(addr)\n"
        "assert(r ~= nil, 'no region for a mapped address')\n"
        "assert(addr >= r.BaseAddress and addr < r.BaseAddress + r.MemorySize, 'address outside its region')\n"
        "assert(r.MemorySize > 0, 'zero-size region')\n"
        "assert(getRegionInfo(0) == nil, 'null page should be unmapped')\n";
    std::string err = eng.execute(script);
    bool ok = err.empty();
    printf("  getRegionInfo finds the containing region: %s\n",
           ok ? "OK" : ("FAILED (" + err + ")").c_str());
}

// Parses a synthetic IL2CPP global-metadata.dat built to the documented header
// layout (magic + version, then the string-literal table/data and identifier
// pool). Asserts both string pools decode, the magic gates detection, and the
// bounds checks reject a wrong magic, an out-of-range region, and a runt buffer.
void test_il2cpp_metadata() {
    printf("\n── Test: IL2CPP global-metadata.dat parser ──\n");

    auto putU32 = [](std::vector<uint8_t>& v, size_t off, uint32_t x) {
        v[off + 0] = static_cast<uint8_t>(x);
        v[off + 1] = static_cast<uint8_t>(x >> 8);
        v[off + 2] = static_cast<uint8_t>(x >> 16);
        v[off + 3] = static_cast<uint8_t>(x >> 24);
    };

    std::vector<uint8_t> f(32, 0);   // 32-byte header, patched below
    auto pushU32 = [&](uint32_t x) {
        f.push_back(static_cast<uint8_t>(x));
        f.push_back(static_cast<uint8_t>(x >> 8));
        f.push_back(static_cast<uint8_t>(x >> 16));
        f.push_back(static_cast<uint8_t>(x >> 24));
    };

    // string-literal table: {len=5, dataIndex=0}, {len=6, dataIndex=5}
    const uint32_t litOff = static_cast<uint32_t>(f.size());
    pushU32(5); pushU32(0);
    pushU32(6); pushU32(5);
    const uint32_t litSize = static_cast<uint32_t>(f.size()) - litOff;   // 16
    // string-literal data
    const uint32_t litDataOff = static_cast<uint32_t>(f.size());
    const std::string litData = "helloworld!";
    f.insert(f.end(), litData.begin(), litData.end());
    const uint32_t litDataSize = static_cast<uint32_t>(litData.size());  // 11
    // identifier pool: null-terminated names
    const uint32_t strOff = static_cast<uint32_t>(f.size());
    const std::string idPool("System\0GameObject\0Player\0", 25);
    f.insert(f.end(), idPool.begin(), idPool.end());
    const uint32_t strSize = static_cast<uint32_t>(idPool.size());       // 25

    putU32(f, 0, 0xFAB11BAFu);   // sanity
    putU32(f, 4, 29);            // version
    putU32(f, 8, litOff);
    putU32(f, 12, litSize);
    putU32(f, 16, litDataOff);
    putU32(f, 20, litDataSize);
    putU32(f, 24, strOff);
    putU32(f, 28, strSize);

    auto md = parseIl2CppMetadata(f.data(), f.size());
    bool ok = md.has_value() && md->version == 29 &&
        md->strings.size() == 3 &&
        md->strings[0] == "System" && md->strings[1] == "GameObject" &&
        md->strings[2] == "Player" &&
        md->stringLiterals.size() == 2 &&
        md->stringLiterals[0] == "hello" && md->stringLiterals[1] == "world!";

    bool detectOk = isIl2CppMetadata(f.data(), f.size());

    std::vector<uint8_t> bad = f;
    bad[0] ^= 0xFF;                              // corrupt the magic
    bool rejectOk = !parseIl2CppMetadata(bad.data(), bad.size()).has_value() &&
        !isIl2CppMetadata(bad.data(), bad.size());

    std::vector<uint8_t> oob = f;
    putU32(oob, 28, static_cast<uint32_t>(f.size()));  // stringSize overruns buffer
    bool boundsOk = !parseIl2CppMetadata(oob.data(), oob.size()).has_value();

    std::vector<uint8_t> tiny(8, 0);
    putU32(tiny, 0, 0xFAB11BAFu);               // right magic, too short for header
    bool tinyOk = !parseIl2CppMetadata(tiny.data(), tiny.size()).has_value();

    printf("  header + string pools parse: %s\n", ok ? "OK" : "FAILED");
    printf("  magic detection: %s\n", detectOk ? "OK" : "FAILED");
    printf("  wrong-magic reject: %s\n", rejectOk ? "OK" : "FAILED");
    printf("  out-of-bounds region reject: %s\n", boundsOk ? "OK" : "FAILED");
    printf("  short-buffer reject: %s\n", tinyOk ? "OK" : "FAILED");
}

// Build a synthetic v29 global-metadata.dat: a full header, a fields table, two
// type definitions (Game.Player {health, mana} and Enemy {name}), and one image
// (Assembly-CSharp.dll owning both types). Shared by the parser, locate, and Lua
// tests. NOTE: this only proves the parser reads back the v29 layout it declares;
// real-file validation (against an actual Unity build) is a separate step.
static std::vector<uint8_t> buildSyntheticV29Metadata() {
    auto putU32 = [](std::vector<uint8_t>& v, size_t off, uint32_t x) {
        v[off + 0] = static_cast<uint8_t>(x);
        v[off + 1] = static_cast<uint8_t>(x >> 8);
        v[off + 2] = static_cast<uint8_t>(x >> 16);
        v[off + 3] = static_cast<uint8_t>(x >> 24);
    };
    auto appU32 = [](std::vector<uint8_t>& v, uint32_t x) {
        v.push_back(static_cast<uint8_t>(x));
        v.push_back(static_cast<uint8_t>(x >> 8));
        v.push_back(static_cast<uint8_t>(x >> 16));
        v.push_back(static_cast<uint8_t>(x >> 24));
    };

    // String region: concatenated NUL-terminated identifiers; record byte offsets
    // (StringIndex values are byte offsets into this region).
    std::vector<uint8_t> strs;
    auto addStr = [&](const std::string& s) {
        uint32_t off = static_cast<uint32_t>(strs.size());
        strs.insert(strs.end(), s.begin(), s.end());
        strs.push_back('\0');
        return off;
    };
    uint32_t sEmpty  = addStr("");                     // 0 -> empty namespace
    uint32_t sGame   = addStr("Game");
    uint32_t sPlayer = addStr("Player");
    uint32_t sEnemy  = addStr("Enemy");
    uint32_t sHealth = addStr("health");
    uint32_t sMana   = addStr("mana");
    uint32_t sName   = addStr("name");
    uint32_t sAsm    = addStr("Assembly-CSharp.dll");

    // Fields table: 12-byte records {nameIndex, typeIndex, token}.
    std::vector<uint8_t> fields;
    auto addField = [&](uint32_t nameOff, int32_t typeIdx, uint32_t token) {
        appU32(fields, nameOff);
        appU32(fields, static_cast<uint32_t>(typeIdx));
        appU32(fields, token);
    };
    addField(sHealth, 5, 0x04000001);  // field 0
    addField(sMana,   5, 0x04000002);  // field 1
    addField(sName,   6, 0x04000003);  // field 2

    // Type definitions: 88-byte (0x58) records; patch the fields we read.
    auto addType = [](std::vector<uint8_t>& td, uint32_t nameOff, uint32_t nsOff,
                      int32_t fieldStart, uint16_t fieldCount, uint32_t token) {
        size_t base = td.size();
        td.resize(base + 0x58, 0);
        td[base + 0x00] = (uint8_t)nameOff;  td[base + 0x01] = (uint8_t)(nameOff >> 8);
        td[base + 0x02] = (uint8_t)(nameOff >> 16); td[base + 0x03] = (uint8_t)(nameOff >> 24);
        td[base + 0x04] = (uint8_t)nsOff;    td[base + 0x05] = (uint8_t)(nsOff >> 8);
        td[base + 0x06] = (uint8_t)(nsOff >> 16);   td[base + 0x07] = (uint8_t)(nsOff >> 24);
        uint32_t fs = (uint32_t)fieldStart;
        td[base + 0x20] = (uint8_t)fs; td[base + 0x21] = (uint8_t)(fs >> 8);
        td[base + 0x22] = (uint8_t)(fs >> 16); td[base + 0x23] = (uint8_t)(fs >> 24);
        td[base + 0x44] = (uint8_t)fieldCount; td[base + 0x45] = (uint8_t)(fieldCount >> 8);
        td[base + 0x54] = (uint8_t)token; td[base + 0x55] = (uint8_t)(token >> 8);
        td[base + 0x56] = (uint8_t)(token >> 16); td[base + 0x57] = (uint8_t)(token >> 24);
    };
    std::vector<uint8_t> typedefs;
    addType(typedefs, sPlayer, sGame,  0, 2, 0x02000001);  // Game.Player {health, mana}
    addType(typedefs, sEnemy,  sEmpty, 2, 1, 0x02000002);  // Enemy {name}

    // Methods table: 0x1C-byte records {nameIndex@0, ..., token@0x18}. Player owns
    // "Update" (method 0), Enemy owns "Attack" (method 1). Wire methodStart@0x24 +
    // method_count@0x40 into the type records.
    uint32_t sUpdate = static_cast<uint32_t>(strs.size());
    { std::string s = "Update"; strs.insert(strs.end(), s.begin(), s.end()); strs.push_back('\0'); }
    uint32_t sAttack = static_cast<uint32_t>(strs.size());
    { std::string s = "Attack"; strs.insert(strs.end(), s.begin(), s.end()); strs.push_back('\0'); }
    auto addMethod = [](std::vector<uint8_t>& mt, uint32_t nameOff, uint32_t token) {
        size_t base = mt.size();
        mt.resize(base + 0x1C, 0);
        mt[base + 0] = (uint8_t)nameOff; mt[base + 1] = (uint8_t)(nameOff >> 8);
        mt[base + 2] = (uint8_t)(nameOff >> 16); mt[base + 3] = (uint8_t)(nameOff >> 24);
        mt[base + 0x18] = (uint8_t)token; mt[base + 0x19] = (uint8_t)(token >> 8);
        mt[base + 0x1A] = (uint8_t)(token >> 16); mt[base + 0x1B] = (uint8_t)(token >> 24);
    };
    std::vector<uint8_t> methods;
    addMethod(methods, sUpdate, 0x06000001);   // method 0: Player.Update
    addMethod(methods, sAttack, 0x06000002);   // method 1: Enemy.Attack
    typedefs[0x24] = 0;        typedefs[0x40] = 1;   // Player: methodStart 0, count 1
    typedefs[0x58 + 0x24] = 1; typedefs[0x58 + 0x40] = 1;  // Enemy: methodStart 1, count 1
    typedefs[0x58 + 0x1C] = 0x81; typedefs[0x58 + 0x1D] = 0x01;   // Enemy: flags 0x181, a static class

    // Images: 40-byte (0x28) records; patch name/typeStart/typeCount.
    std::vector<uint8_t> images;
    {
        size_t base = images.size();
        images.resize(base + 0x28, 0);
        images[base + 0x00] = (uint8_t)sAsm; images[base + 0x01] = (uint8_t)(sAsm >> 8);
        images[base + 0x02] = (uint8_t)(sAsm >> 16); images[base + 0x03] = (uint8_t)(sAsm >> 24);
        // typeStart @0x08 = 0, typeCount @0x0C = 2
        images[base + 0x0C] = 2;
    }

    // Assemble: 0x100-byte header, then fields, typedefs, images, strings.
    std::vector<uint8_t> f(0x100, 0);
    auto place = [&](const std::vector<uint8_t>& region) {
        uint32_t off = static_cast<uint32_t>(f.size());
        f.insert(f.end(), region.begin(), region.end());
        return off;
    };
    uint32_t fieldsOff = place(fields);
    uint32_t typedefsOff = place(typedefs);
    uint32_t imagesOff = place(images);
    uint32_t methodsOff = place(methods);
    uint32_t stringOff = place(strs);

    putU32(f, 0x00, 0xFAB11BAFu);   // sanity
    putU32(f, 0x04, 29);            // version
    putU32(f, 0x08, 0x08);          // stringLiteral offset (empty region, in-bounds)
    putU32(f, 0x0C, 0);             // stringLiteral size
    putU32(f, 0x10, 0x08);          // stringLiteralData offset
    putU32(f, 0x14, 0);             // stringLiteralData size
    putU32(f, 0x18, stringOff);     // string offset
    putU32(f, 0x1C, static_cast<uint32_t>(strs.size()));
    putU32(f, 0x30, methodsOff);    // methods offset
    putU32(f, 0x34, static_cast<uint32_t>(methods.size()));
    putU32(f, 0x60, fieldsOff);
    putU32(f, 0x64, static_cast<uint32_t>(fields.size()));
    putU32(f, 0xA0, typedefsOff);
    putU32(f, 0xA4, static_cast<uint32_t>(typedefs.size()));
    putU32(f, 0xA8, imagesOff);
    putU32(f, 0xAC, static_cast<uint32_t>(images.size()));
    return f;
}

void test_il2cpp_metadata_tables() {
    printf("\n── Test: IL2CPP metadata type/field tables (v29) ──\n");

    auto putU32 = [](std::vector<uint8_t>& v, size_t off, uint32_t x) {
        v[off + 0] = static_cast<uint8_t>(x);
        v[off + 1] = static_cast<uint8_t>(x >> 8);
        v[off + 2] = static_cast<uint8_t>(x >> 16);
        v[off + 3] = static_cast<uint8_t>(x >> 24);
    };
    std::vector<uint8_t> f = buildSyntheticV29Metadata();

    auto md = parseIl2CppMetadata(f.data(), f.size());
    bool base = md.has_value() && md->version == 29 && md->tablesDecoded;

    bool typesOk = base && md->types.size() == 2 &&
        md->types[0].name == "Player" && md->types[0].namespaceName == "Game" &&
        md->types[0].fullName() == "Game.Player" &&
        md->types[0].fields.size() == 2 &&
        md->types[0].fields[0].name == "health" &&
        md->types[0].fields[0].typeIndex == 5 &&
        md->types[0].fields[1].name == "mana" &&
        md->types[0].canHaveObjects() && !md->types[1].canHaveObjects() && md->types[1].flags == 0x181 &&
        md->types[1].name == "Enemy" && md->types[1].namespaceName.empty() &&
        md->types[1].fullName() == "Enemy" &&
        md->types[1].fields.size() == 1 &&
        md->types[1].fields[0].name == "name";

    bool imagesOk = base && md->images.size() == 1 &&
        md->images[0].name == "Assembly-CSharp.dll" &&
        md->images[0].typeStart == 0 && md->images[0].typeCount == 2;

    bool methodsOk = base && md->types.size() == 2 &&
        md->types[0].methods.size() == 1 && md->types[0].methods[0].name == "Update" &&
        md->types[0].methods[0].token == 0x06000001u &&
        md->types[1].methods.size() == 1 && md->types[1].methods[0].name == "Attack" &&
        md->types[1].methods[0].token == 0x06000002u;

    bool supportOk = il2cppTablesSupported(27) && il2cppTablesSupported(29) &&
        il2cppTablesSupported(31) && !il2cppTablesSupported(24) && !il2cppTablesSupported(16);

    // Unsupported version: string pools still parse, tables are skipped.
    std::vector<uint8_t> older = f;
    putU32(older, 0x04, 24);
    auto mdOlder = parseIl2CppMetadata(older.data(), older.size());
    bool versionGateOk = mdOlder.has_value() && !mdOlder->tablesDecoded &&
        mdOlder->types.empty();

    // Corrupt a table region: decode is skipped (non-fatal), string pool survives.
    std::vector<uint8_t> corrupt = f;
    putU32(corrupt, 0xA4, static_cast<uint32_t>(f.size()));  // typeDefs size overruns
    auto mdCorrupt = parseIl2CppMetadata(corrupt.data(), corrupt.size());
    bool corruptOk = mdCorrupt.has_value() && !mdCorrupt->tablesDecoded &&
        !mdCorrupt->strings.empty();

    printf("  types + fields decode (Game.Player{health,mana}, Enemy{name}): %s\n",
           typesOk ? "OK" : "FAILED");
    printf("  image grouping (Assembly-CSharp.dll -> 2 types): %s\n",
           imagesOk ? "OK" : "FAILED");
    printf("  method decode (Player.Update, Enemy.Attack + tokens): %s\n",
           methodsOk ? "OK" : "FAILED");
    printf("  version support gate (27/29/31 yes, 24/16 no): %s\n",
           supportOk ? "OK" : "FAILED");
    printf("  unsupported version keeps string pools, skips tables: %s\n",
           versionGateOk ? "OK" : "FAILED");
    printf("  corrupt table region is non-fatal: %s\n", corruptOk ? "OK" : "FAILED");
}

// findIl2CppMetadataPath locates a game's global-metadata.dat from its mapped
// file paths, and the getIl2CppClasses Lua binding browses it. Builds a temp
// Unity-like tree (<base>/MyGame_Data/il2cpp_data/Metadata/global-metadata.dat)
// so both the on-disk locate and the Lua path run without a live process.
void test_il2cpp_locate() {
    printf("\n── Test: IL2CPP metadata locate + Lua browse ──\n");
    namespace fs = std::filesystem;
    std::error_code ec;

    fs::path base = fs::temp_directory_path() / ("ce-il2cpp-" + std::to_string(getpid()));
    fs::path metaDir = base / "MyGame_Data" / "il2cpp_data" / "Metadata";
    fs::remove_all(base, ec);
    fs::create_directories(metaDir, ec);
    fs::path metaFile = metaDir / "global-metadata.dat";
    {
        auto bytes = buildSyntheticV29Metadata();
        std::ofstream out(metaFile, std::ios::binary);
        out.write(reinterpret_cast<const char*>(bytes.data()),
                  static_cast<std::streamsize>(bytes.size()));
    }
    const std::string want = metaFile.string();
    const std::string exe = (base / "MyGame.x86_64").string();
    const std::string managedDll = (base / "MyGame_Data" / "Managed" / "Assembly-CSharp.dll").string();
    const std::string sysLib = "/usr/lib/x86_64-linux-gnu/libc.so.6";

    // Case 2: the executable sits next to <Game>_Data (scan its siblings).
    auto viaExe = ce::findIl2CppMetadataPath({sysLib, exe});
    bool exeOk = viaExe.has_value() && *viaExe == want;
    // Case 1: a path already inside the <Game>_Data tree.
    auto viaData = ce::findIl2CppMetadataPath({managedDll});
    bool dataOk = viaData.has_value() && *viaData == want;
    // System-only mappings: nothing game-relevant to derive from.
    auto viaSys = ce::findIl2CppMetadataPath({sysLib, "/lib/ld-linux-x86-64.so.2"});
    bool sysOk = !viaSys.has_value();
    // A game-looking exe whose folder has no metadata: no false positive.
    auto viaUnrelated = ce::findIl2CppMetadataPath(
        {(fs::temp_directory_path() / "ce-il2cpp-nope" / "Foo.x86_64").string()});
    bool unrelatedOk = !viaUnrelated.has_value();

    printf("  locate via executable next to _Data: %s\n", exeOk ? "OK" : "FAILED");
    printf("  locate via path inside _Data tree: %s\n", dataOk ? "OK" : "FAILED");
    printf("  system-only paths locate nothing: %s\n", sysOk ? "OK" : "FAILED");
    printf("  unrelated game dir without metadata: %s\n", unrelatedOk ? "OK" : "FAILED");

    // Lua browse of the located file (explicit path, no process needed).
    LuaEngine engine;
    std::string code =
        "local m = getIl2CppClasses([[" + want + "]])\n"
        "if not m then return 'nil' end\n"
        "if not m.decoded then return 'notdecoded' end\n"
        "local c = m.classes\n"
        "return m.version..'|'..#c..'|'..c[1].fullName..'|'..c[1].image..'|'"
        "..(c[1].fields[1] or '?')..'|'..(c[1].fields[2] or '?')..'|'"
        "..c[2].fullName..'|'..(c[2].fields[1] or '?')\n";
    auto res = engine.evalToString(code);
    bool luaOk = res.has_value() &&
        *res == "29|2|Game.Player|Assembly-CSharp.dll|health|mana|Enemy|name";

    std::string errCode =
        "local m, err = getIl2CppClasses([[/nonexistent/xyz.dat]])\n"
        "return (m == nil and type(err) == 'string') and 'ok' or 'bad'\n";
    auto errRes = engine.evalToString(errCode);
    bool luaErrOk = errRes.has_value() && *errRes == "ok";

    printf("  Lua getIl2CppClasses(path) browses classes/fields: %s\n", luaOk ? "OK" : "FAILED");
    printf("  Lua getIl2CppClasses bad path returns nil+error: %s\n", luaErrOk ? "OK" : "FAILED");

    fs::remove_all(base, ec);
}

// Real-file validation, reproducible on demand: point CE_IL2CPP_METADATA at a
// real Unity global-metadata.dat and this asserts the decode against ground truth
// (System.Collections.Generic.List`1 must carry the real BCL fields, and an
// Assembly-CSharp.dll image must exist). Skipped when the env var is unset, so CI
// stays green without shipping a game file. The v27/v31 layout was validated this
// way against Disco Elysium and Esoteric Ebb / Zero Parades.
void test_il2cpp_real_file() {
    printf("\n── Test: IL2CPP real file (set CE_IL2CPP_METADATA to run) ──\n");
    const char* path = std::getenv("CE_IL2CPP_METADATA");
    if (!path || !*path) { printf("  CE_IL2CPP_METADATA unset: SKIPPED\n"); return; }
    std::ifstream in(path, std::ios::binary);
    if (!in) { printf("  cannot open %s: SKIPPED\n", path); return; }
    std::vector<uint8_t> buf((std::istreambuf_iterator<char>(in)),
                             std::istreambuf_iterator<char>());
    auto md = parseIl2CppMetadata(buf.data(), buf.size());
    if (!md) { printf("  parse failed: FAILED\n"); return; }
    printf("  version=%d names=%zu types=%zu images=%zu decoded=%d\n", md->version,
           md->strings.size(), md->types.size(), md->images.size(), md->tablesDecoded ? 1 : 0);
    if (!md->tablesDecoded) {
        printf("  tables not decoded for this metadata version: SKIPPED\n");
        return;
    }
    const Il2CppTypeDef* list = nullptr;
    for (const auto& t : md->types)
        if (t.name == "List`1" && t.namespaceName == "System.Collections.Generic") { list = &t; break; }
    bool fieldsOk = false;
    if (list) {
        auto has = [&](const char* n) {
            for (const auto& fld : list->fields) if (fld.name == n) return true;
            return false;
        };
        fieldsOk = has("_items") && has("_size") && has("_version");
    }
    bool imgOk = false;
    for (const auto& img : md->images)
        if (img.name == "Assembly-CSharp.dll") { imgOk = true; break; }
    printf("  List`1 decodes with _items/_size/_version: %s\n", (list && fieldsOk) ? "OK" : "FAILED");
    printf("  Assembly-CSharp.dll image present: %s\n", imgOk ? "OK" : "FAILED");

    // If a GameAssembly binary is also provided, resolve offsets and check a
    // known layout (UnityEngine.Vector3 x@0x10, y@0x14, z@0x18, all instance).
    const char* ga = std::getenv("CE_IL2CPP_GAMEASSEMBLY");
    if (ga && *ga) {
        auto layout = ce::resolveIl2CppLayout(*md, ga);
        if (!layout.ok) { printf("  GameAssembly resolve failed: %s (SKIPPED)\n", layout.error.c_str()); return; }
        const ce::Il2CppClassLayout* v3 = nullptr;
        for (const auto& c : layout.classes)
            if (c.name == "Vector3" && c.namespaceName == "UnityEngine") { v3 = &c; break; }
        bool v3ok = false;
        if (v3) {
            auto off = [&](const char* n) -> long {
                for (const auto& fl : v3->fields)
                    if (fl.name == n && !fl.isStatic) return fl.offset;
                return -1;
            };
            v3ok = off("x") == 0x10 && off("y") == 0x14 && off("z") == 0x18;
        }
        printf("  Vector3 x/y/z resolve to 0x10/0x14/0x18: %s\n", v3ok ? "OK" : "FAILED");

        // Managed typing: Vector3's x/y/z should type as Float (Il2CppTypeEnum R4).
        bool typeOk = false;
        if (v3) {
            auto def = ce::il2cppClassToStructure(*v3);
            auto isFloat = [&](const char* n) {
                for (const auto& f : def.fields)
                    if (f.name == n) return f.type == ce::ValueType::Float && f.size == 4;
                return false;
            };
            typeOk = isFloat("x") && isFloat("y") && isFloat("z");
        }
        printf("  Vector3 fields type as float: %s\n", typeOk ? "OK" : "FAILED");

        // Managed type NAMES: x/y/z resolve to "System.Single", and every field
        // across the whole binary resolves to a non-empty managed type name
        // (primitives, classes, strings, arrays, generics, pointers all covered).
        bool nameOk = false;
        if (v3) {
            auto tn = [&](const char* n) -> std::string {
                for (const auto& fl : v3->fields) if (fl.name == n && !fl.isStatic) return fl.typeName;
                return {};
            };
            nameOk = tn("x") == "System.Single" && tn("y") == "System.Single" &&
                     tn("z") == "System.Single";
        }
        size_t totalF = 0, emptyF = 0, arityLeak = 0;
        for (const auto& c : layout.classes)
            for (const auto& fl : c.fields) {
                ++totalF;
                if (fl.typeName.empty()) ++emptyF;
                // A concrete generic must read "List<Foo>", never "List`1<Foo>": no
                // arity marker ("`<digits>") should remain immediately before a '<'.
                if (auto lt = fl.typeName.find('<'); lt != std::string::npos && lt > 0 &&
                    std::isdigit((unsigned char)fl.typeName[lt - 1])) {
                    auto tick = fl.typeName.rfind('`', lt);
                    if (tick != std::string::npos && tick < lt) ++arityLeak;
                }
            }
        printf("  Vector3 x/y/z type-name = System.Single: %s\n", nameOk ? "OK" : "FAILED");
        printf("  every field resolves a managed type name (%zu fields, %zu empty): %s\n",
               totalF, emptyF, (totalF > 0 && emptyF == 0) ? "OK" : "FAILED");
        printf("  generics spelled Name<...> (no arity leak, %zu offenders): %s\n",
               arityLeak, arityLeak == 0 ? "OK" : "FAILED");

        // Base-class chain: Transform : Component : Object is the canonical Unity
        // hierarchy, so it doubles as a check that parentIndex parses correctly.
        auto parentOf = [&](const char* full) -> std::string {
            for (const auto& c : layout.classes) if (c.fullName() == full) return c.parentName;
            return "<missing>";
        };
        bool chainOk = parentOf("UnityEngine.Transform") == "UnityEngine.Component" &&
                       parentOf("UnityEngine.Component") == "UnityEngine.Object";
        printf("  base-class chain Transform:Component:Object: %s\n", chainOk ? "OK" : "FAILED");

        // Inherited layout: a Component-derived type has no own instance fields,
        // but its full object layout must inherit Object.m_CachedPtr (the native
        // handle every UnityEngine.Object carries), tagged with its declaring type.
        auto full = ce::il2cppObjectFieldLayout(layout, "UnityEngine.BoxCollider");
        bool inheritOk = false;
        for (const auto& f : full)
            if (f.name == "m_CachedPtr" && f.declaringType == "UnityEngine.Object") { inheritOk = true; break; }
        printf("  BoxCollider inherits Object.m_CachedPtr (declaringType set): %s\n",
               inheritOk ? "OK" : "FAILED");

        // Generic instantiations spell their type arguments: List`1<System.String>,
        // Dictionary`2<K, V>. Count spelled generics (typeName has "`N<...>").
        size_t spelledGenerics = 0;
        for (const auto& c : layout.classes)
            for (const auto& fl : c.fields)
                if (fl.typeName.find('`') != std::string::npos &&
                    fl.typeName.find('<') != std::string::npos &&
                    !fl.typeName.empty() && fl.typeName.back() == '>')
                    ++spelledGenerics;
        printf("  generic fields spell their type args (%zu found): %s\n",
               spelledGenerics, spelledGenerics > 0 ? "OK" : "FAILED");

        // Method resolution: a common BCL class should have methods that resolve
        // to non-zero code RVAs within the binary.
        auto methods = ce::resolveIl2CppMethods(*md, ga, "System.String");
        size_t withBody = 0;
        for (const auto& m : methods) if (m.rva != 0) ++withBody;
        printf("  System.String methods resolve to code (%zu with a body): %s\n",
               withBody, (methods.size() > 0 && withBody > 0) ? "OK" : "FAILED");
    }
}

// Field-offset resolution from the GameAssembly binary, CI-coverable via a
// synthetic PE32+: it carries an Il2CppMetadataRegistration whose fieldOffsets
// give Player{health@0x10 static, mana@0x8 static} and Enemy{name@0x18 instance}
// (matched to buildSyntheticV29Metadata), plus a types array whose Il2CppType
// attrs drive the static/instance classification. Exercises the PE loader, the
// count-match registration finder, and offset + attrs extraction without a game.
void test_il2cpp_binary_offsets() {
    printf("\n── Test: IL2CPP field-offset resolution (synthetic PE) ──\n");
    namespace fs = std::filesystem;

    auto md = parseIl2CppMetadata(buildSyntheticV29Metadata().data(),
                                  buildSyntheticV29Metadata().size());
    if (!md || !md->tablesDecoded || md->types.size() != 2) { printf("  metadata setup: FAILED\n"); return; }

    std::vector<uint8_t> f(0x2400, 0);
    auto pU16 = [&](size_t o, uint16_t v) { f[o] = (uint8_t)v; f[o + 1] = (uint8_t)(v >> 8); };
    auto pU32 = [&](size_t o, uint32_t v) { for (int i = 0; i < 4; ++i) f[o + i] = (uint8_t)(v >> (8 * i)); };
    auto pU64 = [&](size_t o, uint64_t v) { for (int i = 0; i < 8; ++i) f[o + i] = (uint8_t)(v >> (8 * i)); };
    const uint64_t IB = 0x140000000ull;   // image base
    // DOS + PE headers.
    f[0] = 'M'; f[1] = 'Z'; pU32(0x3C, 0x80);
    f[0x80] = 'P'; f[0x81] = 'E';
    pU16(0x84, 0x8664);          // machine x86-64
    pU16(0x86, 1);               // 1 section
    pU16(0x94, 0xF0);            // SizeOfOptionalHeader
    pU16(0x98, 0x20B);           // PE32+
    pU64(0xB0, IB);              // ImageBase (opt+24)
    // Section header (.data): vaddr 0x1000, rawptr 0x400, size 0x2000.
    const char* sn = ".data"; for (int i = 0; i < 5; ++i) f[0x188 + i] = sn[i];
    pU32(0x190, 0x2000); pU32(0x194, 0x1000); pU32(0x198, 0x2000); pU32(0x19C, 0x400);
    // Section body at file 0x400 == rva 0x1000 == VA IB+0x1000.
    auto VA = [&](uint64_t srel) { return IB + 0x1000 + srel; };
    pU32(0x400, 0x10); pU32(0x404, 0x8);   // Player field offsets: health, mana
    pU32(0x408, 0x18);                     // Enemy field offset: name
    pU64(0x410, VA(0x00)); pU64(0x418, VA(0x08));   // fieldOffsets[2] -> the two arrays
    for (int i = 0; i < 7; ++i) pU32(0x430 + i * 0x10 + 8, (i == 5) ? 0x10 : 0);  // Il2CppType.attrs
    for (int i = 0; i < 7; ++i) pU64(0x4B0 + i * 8, VA(0x30 + i * 0x10));         // types[] -> structs
    // Il2CppMetadataRegistration at srel 0x100 (VA IB+0x1100), file 0x500.
    pU32(0x530, 7);           pU64(0x538, VA(0xB0));   // typesCount, types
    pU32(0x550, 2);           pU64(0x558, VA(0x10));   // fieldOffsetsCount, fieldOffsets
    pU32(0x560, 2);           pU64(0x568, VA(0x00));   // typeDefinitionsSizesCount, ...

    fs::path tmp = fs::temp_directory_path() /
        ("ce-il2cpp-ga-" + std::to_string(getpid()) + ".bin");
    { std::ofstream out(tmp, std::ios::binary);
      out.write(reinterpret_cast<const char*>(f.data()), (std::streamsize)f.size()); }

    auto layout = ce::resolveIl2CppLayout(*md, tmp.string());
    std::error_code ec;

    bool ok = layout.ok && layout.classes.size() == 2;
    auto field = [&](size_t c, const char* name) -> const ce::Il2CppResolvedField* {
        if (c >= layout.classes.size()) return nullptr;
        for (const auto& fl : layout.classes[c].fields) if (fl.name == name) return &fl;
        return nullptr;
    };
    const auto* health = ok ? field(0, "health") : nullptr;
    const auto* mana   = ok ? field(0, "mana")   : nullptr;
    const auto* name   = ok ? field(1, "name")   : nullptr;
    bool offOk = health && health->offset == 0x10 && mana && mana->offset == 0x8 &&
                 name && name->offset == 0x18;
    bool kindOk = health && health->isStatic && mana && mana->isStatic &&
                  name && !name->isStatic;

    printf("  finds Il2CppMetadataRegistration + resolves: %s\n", ok ? "OK" : "FAILED");
    printf("  field offsets health=0x10 mana=0x8 name=0x18: %s\n", offOk ? "OK" : "FAILED");
    printf("  static/instance from Il2CppType.attrs: %s\n", kindOk ? "OK" : "FAILED");

    // Lua getIl2CppClassLayout(class, metadataPath, binaryPath): end-to-end through
    // the binding with the same synthetic metadata + PE on disk.
    fs::path metaTmp = fs::temp_directory_path() /
        ("ce-il2cpp-md-" + std::to_string(getpid()) + ".dat");
    { auto mb = buildSyntheticV29Metadata();
      std::ofstream out(metaTmp, std::ios::binary);
      out.write(reinterpret_cast<const char*>(mb.data()), (std::streamsize)mb.size()); }
    LuaEngine engine;
    std::string code =
        "local cs = getIl2CppClassLayout('Player', [[" + metaTmp.string() + "]], [[" +
            tmp.string() + "]])\n"
        "if not cs then return 'nil' end\n"
        "local p\n"
        "for _,c in ipairs(cs) do if c.fullName=='Game.Player' then p=c end end\n"
        "if not p then return 'noplayer' end\n"
        "local h,m\n"
        "for _,f in ipairs(p.fields) do if f.name=='health' then h=f elseif f.name=='mana' then m=f end end\n"
        "if not h or not m then return 'nofield' end\n"
        "return h.offset..'|'..tostring(h.static)..'|'..m.offset\n";
    auto res = engine.evalToString(code);
    bool luaOk = res.has_value() && *res == "16|true|8";
    printf("  Lua getIl2CppClassLayout resolves offsets: %s\n", luaOk ? "OK" : "FAILED");

    fs::remove(tmp, ec);
    fs::remove(metaTmp, ec);

    // A non-il2cpp / truncated binary must fail cleanly, not crash.
    std::vector<uint8_t> junk(64, 0x7f);
    fs::path jp = fs::temp_directory_path() / ("ce-il2cpp-junk-" + std::to_string(getpid()) + ".bin");
    { std::ofstream out(jp, std::ios::binary);
      out.write(reinterpret_cast<const char*>(junk.data()), (std::streamsize)junk.size()); }
    auto bad = ce::resolveIl2CppLayout(*md, jp.string());
    fs::remove(jp, ec);
    printf("  non-il2cpp binary rejected cleanly: %s\n", (!bad.ok && !bad.error.empty()) ? "OK" : "FAILED");
}

// Managed structure typing (#21): turn a resolved IL2CPP class layout into a
// structure-dissector definition, typed from each field's Il2CppTypeEnum, with
// statics/consts dropped. Pure unit test on a hand-built layout (no game file).
void test_il2cpp_structure_typing() {
    printf("\n── Test: IL2CPP managed structure typing ──\n");
    ce::Il2CppClassLayout cls;
    cls.namespaceName = "Game"; cls.name = "Player";
    cls.fields.push_back({"health", 0x10, false, false, 0x08});  // I4 -> Int32
    cls.fields.push_back({"speed",  0x14, false, false, 0x0C});  // R4 -> Float
    cls.fields.push_back({"target", 0x18, false, false, 0x12});  // CLASS -> Pointer
    cls.fields.push_back({"maxHp",  0x00, true,  false, 0x08});  // static -> skipped
    cls.fields.push_back({"kName",  0x00, false, true,  0x0E});  // const  -> skipped

    auto def = ce::il2cppClassToStructure(cls);
    bool ok = def.name == "Game.Player" && def.fields.size() == 3 &&
        def.fields[0].name == "health" && def.fields[0].offset == 0x10 &&
        def.fields[0].type == ce::ValueType::Int32 && def.fields[0].size == 4 &&
        def.fields[1].name == "speed" && def.fields[1].type == ce::ValueType::Float &&
        def.fields[2].name == "target" && def.fields[2].type == ce::ValueType::Pointer &&
        def.fields[2].size == 8 &&
        def.size == 0x18 + 8;

    bool mapOk =
        ce::il2cppTypeEnumToValueType(0x02) == ce::ValueType::Byte &&   // Boolean
        ce::il2cppTypeEnumToValueType(0x08) == ce::ValueType::Int32 &&  // I4
        ce::il2cppTypeEnumToValueType(0x0A) == ce::ValueType::Int64 &&  // I8
        ce::il2cppTypeEnumToValueType(0x0C) == ce::ValueType::Float &&  // R4
        ce::il2cppTypeEnumToValueType(0x0D) == ce::ValueType::Double && // R8
        ce::il2cppTypeEnumToValueType(0x12) == ce::ValueType::Pointer;  // CLASS

    printf("  class layout -> typed structure (statics/consts skipped): %s\n", ok ? "OK" : "FAILED");
    printf("  Il2CppTypeEnum -> ValueType mapping: %s\n", mapOk ? "OK" : "FAILED");

    // Unreal properties: types from the FFieldClass, bools in one byte named
    // together, a fixed array as bytes, inherited properties first by offset.
    std::vector<ce::UnrealProperty> props;
    auto prop = [&](const char* name, const char* type, int32_t offset, int32_t size, int32_t dim = 1, int bit = -1) {
        ce::UnrealProperty p; p.name = name; p.type = type; p.offset = offset; p.elementSize = size; p.arrayDim = dim; p.bit = bit;
        props.push_back(p);
    };
    prop("Health", "FloatProperty", 0x2a0, 4);
    prop("RootComponent", "ObjectProperty", 0x130, 8);
    prop("bDead", "BoolProperty", 0x2a8, 1, 1, 0);
    prop("bHidden", "BoolProperty", 0x2a8, 1, 1, 1);
    prop("Speed", "FloatProperty", 0x2b0, 4, 3);
    prop("Team", "EnumProperty", 0x2c0, 1);
    prop("Location", "StructProperty", 0x2c8, 24);
    auto unreal = ce::unrealPropertiesToStructure("Pawn", props);
    const auto& u = unreal.fields;
    const bool unrealOk = unreal.name == "Pawn" && u.size() == 6 && u[0].name == "RootComponent" && u[0].type == ce::ValueType::Pointer &&
        u[1].name == "Health" && u[1].type == ce::ValueType::Float && u[2].offset == 0x2a8 && u[2].type == ce::ValueType::Byte &&
        u[2].name == "bDead (bit 0), bHidden" && u[3].type == ce::ValueType::ByteArray && u[3].size == 12 &&
        u[4].type == ce::ValueType::Byte && u[5].type == ce::ValueType::ByteArray && u[5].size == 24 && unreal.size == 0x2c8 + 24;
    printf("  Unreal properties -> typed structure (shared bool bytes, fixed arrays): %s\n", unrealOk ? "OK" : "FAILED");

    // GDScript variables over their array of 24-byte Variants: each value 8
    // bytes into its Variant, Vector3 as three Floats, a Godot 4 Object as
    // its ObjectID then its pointer.
    const uintptr_t vars = 0x10000;
    std::vector<ce::GodotMember> members;
    auto member = [&](const char* name, const char* type, int index) {
        ce::GodotMember m; m.name = name; m.typeName = type; m.index = index; m.address = vars + 24 * index + 8;
        members.push_back(m);
    };
    member("speed", "float", 1);
    member("health", "int", 0);
    member("velocity", "Vector3", 2);
    member("target", "Object", 3);
    member("alive", "bool", 4);
    auto godot = ce::godotMembersToStructure("Player", members, vars);
    const auto& g = godot.fields;
    const bool godotOk = godot.name == "Player" && g.size() == 8 && g[0].name == "health" && g[0].offset == 8 &&
        g[0].type == ce::ValueType::Int64 && g[1].name == "speed" && g[1].type == ce::ValueType::Double &&
        g[2].name == "velocity.x" && g[2].offset == 56 && g[4].name == "velocity.z" && g[4].offset == 64 &&
        g[4].type == ce::ValueType::Float && g[5].name == "target (ObjectID)" && g[5].offset == 80 &&
        g[6].name == "target" && g[6].offset == 88 && g[6].type == ce::ValueType::Pointer &&
        g[7].name == "alive" && g[7].type == ce::ValueType::Byte && godot.size == 24 * 4 + 8 + 16;
    const auto godot3 = ce::godotMembersToStructure("Player", members, vars, 3);
    const bool godot3Ok = godot3.fields.size() == 7 && godot3.fields[5].name == "target" && godot3.fields[5].offset == 80 &&
        godot3.fields[5].type == ce::ValueType::Pointer;
    printf("  GDScript variables -> typed structure (Godot 4 and 3 Objects, vector components): %s\n",
           godotOk && godot3Ok ? "OK" : "FAILED");
}

// generateInjectionScript reads code at an address, disassembles whole
// instructions until >= 5 bytes are covered (the jmp size), resolves the module,
// and emits a CE auto-assembler code-injection or AOB-injection template. The
// underlying aa_templates are tested separately; this covers the integration
// (read -> disassemble -> steal whole instructions -> module lookup -> delegate).
void test_injection_script_generation() {
    printf("\n── Test: injection script generation ──\n");

    // x86-64 prologue: push rbp; mov rbp,rsp; sub rsp,0x10 (1 + 3 + 4 bytes). The
    // generator must steal all three to cover >= 5 bytes of whole instructions.
    const uintptr_t base = 0x400000;
    const uintptr_t addr = base + 0x1000;
    std::vector<uint8_t> code = {
        0x55,                    // push rbp
        0x48, 0x89, 0xE5,        // mov rbp, rsp
        0x48, 0x83, 0xEC, 0x10,  // sub rsp, 0x10
        0x90, 0x90, 0x90, 0x90,  // trailing padding so the read window is ample
    };
    MemoryRegion region{addr, 0x1000, MemProt::ReadExec, MemType::Image,
        MemState::Committed, "game.bin"};
    const std::vector<ModuleInfo> modules{
        {base, 0x100000, "game.bin", "/opt/game/game.bin", true}};
    FakeProcessHandle proc({{region, code}}, modules);

    std::string err;
    std::string script = generateInjectionScript(proc, addr, /*aob=*/false, err);
    bool codeOk = err.empty() && !script.empty() &&
        script.find("alloc(newmem") != std::string::npos &&
        script.find("jmp near newmem") != std::string::npos &&
        script.find("[DISABLE]") != std::string::npos &&
        script.find("push") != std::string::npos &&   // stolen prologue mnemonics
        script.find("sub") != std::string::npos;

    std::string aobErr;
    std::string aob = generateInjectionScript(proc, addr, /*aob=*/true, aobErr);
    bool aobOk = aobErr.empty() && !aob.empty() &&
        aob.find("aobscanmodule(INJECT,game.bin") != std::string::npos &&
        aob.find("jmp near newmem") != std::string::npos;

    // Error path: fewer than 5 readable bytes cannot host a 5-byte jmp.
    std::vector<uint8_t> tiny = {0x90, 0x90, 0x90};
    FakeProcessHandle small(
        {{MemoryRegion{addr, 0x10, MemProt::ReadExec, MemType::Image,
            MemState::Committed, "game.bin"}, tiny}}, modules);
    std::string tinyErr;
    bool tinyOk = generateInjectionScript(small, addr, false, tinyErr).empty() &&
        !tinyErr.empty();

    // Error path: AOB injection requires the address to sit inside a module.
    FakeProcessHandle noModule({{region, code}}, {});
    std::string nmErr;
    bool noModuleOk = generateInjectionScript(noModule, addr, true, nmErr).empty() &&
        !nmErr.empty();

    printf("  code injection script: %s\n", codeOk ? "OK" : "FAILED");
    printf("  AOB injection script: %s\n", aobOk ? "OK" : "FAILED");
    printf("  short-read error: %s\n", tinyOk ? "OK" : "FAILED");
    printf("  AOB-without-module error: %s\n", noModuleOk ? "OK" : "FAILED");

    // CE's generateAPIHookScript: the code template with the cave jumping to
    // the replacement and the stolen code kept as originalcall<ext>.
    std::string hookErr;
    const std::string hook = generateApiHookScript(proc, addr, "500000", "600000", "1", hookErr);
    AutoAssembler hookCheck;
    const auto hookChecked = hookCheck.check(hook);
    const bool hookOk = hookErr.empty() && hook.find("newmem1:\n  jmp 500000\n\noriginalcall1:\n  push") != std::string::npos &&
        hook.find("registersymbol(originalcall1)") != std::string::npos &&
        hook.find("600000:\n  dq originalcall1") != std::string::npos &&
        hook.find("INJECT1:\n  jmp near newmem1") != std::string::npos &&
        hook.find("unregistersymbol(originalcall1)") != std::string::npos && hookChecked.success;
    std::string badErr;
    const bool hookRefuses = generateApiHookScript(proc, addr, "x)\n[DISABLE]", "", "", badErr).empty() &&
        generateApiHookScript(proc, addr, "500000", "", "a b", badErr).empty();
    printf("  generateAPIHookScript: a hook with originalcall and the new-call slot: %s%s\n",
           hookOk ? "OK" : "FAILED ", hookOk ? "" : (hookChecked.error + "\n" + hook).c_str());
    printf("  generateAPIHookScript refuses text that would break the script: %s\n", hookRefuses ? "OK" : "FAILED");

    // i386 PIC reads the return address of a call: a stolen call must see the
    // original address, not one in the cave. Enable the scripts and read the cave.
    struct Buffer32 final : ProcessHandle {
        std::vector<uint8_t> bytes = std::vector<uint8_t>(0x10000);
        pid_t pid() const override { return getpid(); }
        bool is64bit() const override { return false; }
        TargetDescription targetDescription() override { return ce::test::x86Target(false, true); }
        Result<size_t> read(uintptr_t at, void* out, size_t n) override {
            if (at > bytes.size() || n > bytes.size() - at) return std::unexpected(std::make_error_code(std::errc::bad_address));
            std::memcpy(out, bytes.data() + at, n); return n;
        }
        Result<size_t> write(uintptr_t at, const void* in, size_t n) override {
            if (at > bytes.size() || n > bytes.size() - at) return std::unexpected(std::make_error_code(std::errc::bad_address));
            std::memcpy(bytes.data() + at, in, n); return n;
        }
        std::vector<MemoryRegion> queryRegions() override {
            return {{0, bytes.size(), MemProt::All, MemType::Private, MemState::Committed, "game32.bin"}};
        }
        std::optional<MemoryRegion> queryRegion(uintptr_t at) override {
            return at < bytes.size() ? std::optional<MemoryRegion>(queryRegions()[0]) : std::nullopt;
        }
        Result<uintptr_t> allocate(size_t, MemProt, uintptr_t) override { return uintptr_t(0x8000); }
        Result<void> free(uintptr_t, size_t) override { return {}; }
        Result<void> protect(uintptr_t, size_t, MemProt) override { return {}; }
        std::vector<ModuleInfo> modules() override { return {{0x1000, 0x1000, "game32.bin", "", true}}; }
        std::vector<ThreadInfo> threads() override { return {}; }
    };
    auto cave = [](Buffer32& target, uintptr_t at, size_t overwrite, std::string& script) {
        std::string why;
        script = generateInjectionScript(target, at, InjectionKind::Code, why, "", overwrite);
        AutoAssembler assembler;
        auto enabled = !script.empty() && assembler.execute(target, script).success;
        if (!enabled) printf("    i386 call injection: %s\n", why.c_str());
        return enabled ? std::vector<uint8_t>(target.bytes.begin() + 0x8000, target.bytes.begin() + 0x8010) : std::vector<uint8_t>{};
    };
    auto word = [](const std::vector<uint8_t>& b, size_t at) {
        uint32_t v = 0; if (b.size() >= at + 4) std::memcpy(&v, b.data() + at, 4); return v;
    };
    Buffer32 thunkTarget;
    const uint8_t thunkCall[] = {0xe8, 0xfb, 0x00, 0x00, 0x00, 0x81, 0xc3, 0x34, 0x12, 0x00, 0x00}; // call 0x1200; add ebx,0x1234
    const uint8_t thunkBody[] = {0x8b, 0x1c, 0x24, 0xc3};                                        // mov ebx,[esp]; ret
    std::memcpy(thunkTarget.bytes.data() + 0x1100, thunkCall, sizeof(thunkCall));
    std::memcpy(thunkTarget.bytes.data() + 0x1200, thunkBody, sizeof(thunkBody));
    std::string thunkScript;
    auto thunkCave = cave(thunkTarget, 0x1100, 5, thunkScript);
    bool thunkOk = thunkCave.size() == 16 && thunkCave[0] == 0xbb && word(thunkCave, 1) == 0x1105 &&
        thunkScript.find("mov ebx, return") != std::string::npos;

    Buffer32 nextTarget;
    const uint8_t callNext[] = {0xe8, 0x00, 0x00, 0x00, 0x00, 0x58, 0x90, 0x90};                // call $+5; pop eax
    std::memcpy(nextTarget.bytes.data() + 0x1300, callNext, sizeof(callNext));
    std::string nextScript;
    auto nextCave = cave(nextTarget, 0x1300, 6, nextScript);
    bool nextOk = nextCave.size() == 16 && nextCave[0] == 0x68 && word(nextCave, 1) == 0x1305 && nextCave[5] == 0x58;

    Buffer32 lastTarget;
    const uint8_t lastCall[] = {0xe8, 0xfb, 0x00, 0x00, 0x00, 0x90, 0x90, 0x90};                // call 0x1500
    const uint8_t callee[] = {0x31, 0xc0, 0xc3};                                                 // xor eax,eax; ret
    std::memcpy(lastTarget.bytes.data() + 0x1400, lastCall, sizeof(lastCall));
    std::memcpy(lastTarget.bytes.data() + 0x1500, callee, sizeof(callee));
    std::string lastScript;
    auto lastCave = cave(lastTarget, 0x1400, 5, lastScript);
    bool lastOk = lastCave.size() == 16 && lastCave[0] == 0x68 && word(lastCave, 1) == 0x1405 &&
        lastCave[5] == 0xe9 && 0x8005 + 5 + word(lastCave, 6) == 0x1500;

    const std::vector<uint8_t> next64 = {0xe8, 0x00, 0x00, 0x00, 0x00, 0x58, 0x90, 0x90};
    FakeProcessHandle nextProc({{region, next64}}, modules);
    std::string next64Error;
    bool next64Ok = generateInjectionScript(nextProc, addr, false, next64Error).empty() &&
        next64Error.find("return address") != std::string::npos;

    printf("  i386 get_pc thunk call becomes a mov of the original address: %s\n", thunkOk ? "OK" : "FAILED");
    printf("  i386 call $+5 pushes the original address: %s\n", nextOk ? "OK" : "FAILED");
    printf("  a final stolen call returns to the original code: %s\n", lastOk ? "OK" : "FAILED");
    printf("  x86-64 call to the next instruction is refused: %s\n", next64Ok ? "OK" : "FAILED");
}

void test_structure_tools() {
    printf("\n── Test: Structure tools ──\n");

    StructureDefinition structure;
    structure.name = "Player State";
    structure.size = 24;
    structure.fields.push_back({"health", 0, ValueType::Int32, 4});
    structure.fields.push_back({"mana value", 4, ValueType::Float, 4});
    structure.fields.push_back({"target", 16, ValueType::Pointer, sizeof(uintptr_t)});
    structure.fields.push_back({"coords", 8, ValueType::ByteArray, 8});
    structure.fields[0].displayMethod = "hex";
    structure.fields[1].displayMethod = "float";
    structure.fields[3].nestedStructure = "Vector2";

    auto path = std::filesystem::temp_directory_path() /
        ("cecore-structure-" + std::to_string(getpid()) + ".json");
    bool saveOk = saveStructureTemplate(structure, path.string());
    auto loaded = loadStructureTemplate(path.string());
    std::filesystem::remove(path);

    auto cpp = generateCppStruct(structure);
    bool loadOk = loaded &&
        loaded->name == structure.name &&
        loaded->size == structure.size &&
        loaded->fields.size() == structure.fields.size() &&
        loaded->fields[1].name == "mana value" &&
        loaded->fields[0].displayMethod == "hex" &&
        loaded->fields[2].type == ValueType::Pointer &&
        loaded->fields[3].nestedStructure == "Vector2";
    bool cppOk = cpp.find("struct Player_State") != std::string::npos &&
        cpp.find("int32_t health; // 0x0") != std::string::npos &&
        cpp.find("float mana_value; // 0x4") != std::string::npos &&
        cpp.find("Vector2 coords; // 0x8") != std::string::npos &&
        cpp.find("uint64_t target; // 0x10") != std::string::npos &&
        cpp.find("#pragma pack(push, 1)") != std::string::npos &&
        cpp.find("#pragma pack(pop)") != std::string::npos &&
        cpp.find("static_assert(offsetof(Player_State, target) == 0x10);") != std::string::npos &&
        cpp.find("static_assert(sizeof(Player_State) == 0x18);") != std::string::npos;
    // A 32-bit target's pointer is 4 bytes; a size that does not fit the type
    // becomes a byte array rather than shifting later offsets.
    StructureDefinition narrow;
    narrow.name = "Narrow";
    narrow.fields.push_back({"next", 0, ValueType::Pointer, 4});
    narrow.fields.push_back({"odd", 4, ValueType::Int32, 3});
    narrow.fields.push_back({"tail", 7, ValueType::Byte, 1});
    auto narrowCpp = generateCppStruct(narrow);
    cppOk = cppOk && narrowCpp.find("uint32_t next; // 0x0") != std::string::npos &&
        narrowCpp.find("uint8_t odd[3]; // 0x4") != std::string::npos &&
        narrowCpp.find("static_assert(offsetof(Narrow, tail) == 0x7);") != std::string::npos &&
        narrowCpp.find("static_assert(sizeof(Narrow) == 0x8);") != std::string::npos;

    std::vector<uint8_t> before(24, 0);
    std::vector<uint8_t> after = before;
    int32_t oldHealth = 0x11223344;
    int32_t newHealth = 0x55667788;
    float mana = 12.5f;
    std::memcpy(before.data(), &oldHealth, sizeof(oldHealth));
    std::memcpy(after.data(), &newHealth, sizeof(newHealth));
    std::memcpy(before.data() + 4, &mana, sizeof(mana));
    std::memcpy(after.data() + 4, &mana, sizeof(mana));
    auto diffs = compareStructureSnapshots(structure, before, after);
    auto hasDiff = [&](const std::string& name, bool changed) {
        return std::any_of(diffs.begin(), diffs.end(), [&](const StructureFieldDiff& diff) {
            return diff.name == name && diff.changed == changed;
        });
    };
    bool diffOk = diffs.size() == 4 &&
        hasDiff("health", true) &&
        hasDiff("mana value", false) &&
        hasDiff("target", false) &&
        hasDiff("coords", false);

    auto detected = autoDetectStructureFields(before, after);
    bool detectOk = detected.size() == 2 &&
        detected[0].offset == 0 && detected[0].size == 4 &&
        detected[0].changed && detected[0].suggestedType == ValueType::Int32 &&
        detected[1].offset == 4 && detected[1].size == 20 &&
        !detected[1].changed;

    // N-instance dissector: four snapshots of the same 24-byte struct. Bytes
    // 0..3 differ per instance (health), 4..7 are identical (mana), byte 8
    // differs in a single instance (team), 9..23 identical. The detector must
    // flag exactly the runs that vary across the whole set.
    std::vector<std::vector<uint8_t>> instances(4, std::vector<uint8_t>(24, 0));
    for (size_t s = 0; s < instances.size(); ++s)
        for (size_t b = 0; b < 4; ++b)
            instances[s][b] = static_cast<uint8_t>(s + 1);
    instances[2][8] = 1;
    auto multi = autoDetectStructureFieldsMulti(instances);
    bool multiOk = multi.size() == 4 &&
        multi[0].offset == 0 && multi[0].size == 4 && multi[0].changed &&
        multi[1].offset == 4 && multi[1].size == 4 && !multi[1].changed &&
        multi[2].offset == 8 && multi[2].size == 1 && multi[2].changed &&
        multi[3].offset == 9 && multi[3].size == 15 && !multi[3].changed;
    // A single instance has nothing to vary against; the whole struct is one
    // unchanged run. Zero instances yield nothing.
    auto single = autoDetectStructureFieldsMulti({std::vector<uint8_t>(8, 0xAB)});
    multiOk = multiOk && single.size() == 1 && single[0].size == 8 &&
        !single[0].changed && autoDetectStructureFieldsMulti({}).empty();

    const uintptr_t rootBase = 0x80000000;
    const uintptr_t nodeA = rootBase + 0x100;
    const uintptr_t nodeB = rootBase + 0x200;
    std::vector<uint8_t> memory(0x1000, 0);
    std::memcpy(memory.data() + 16, &nodeA, sizeof(nodeA));
    std::memcpy(memory.data() + 0x100, &nodeB, sizeof(nodeB));
    FakeProcessHandle proc({
        {{rootBase, memory.size(), MemProt::ReadWrite, MemType::Private, MemState::Committed, "[structure]"}, memory},
    }, {});
    auto chains = followStructurePointers(proc, rootBase, structure, 3);
    bool pointerOk = chains.size() == 1 &&
        chains[0].fieldName == "target" &&
        chains[0].fieldOffset == 16 &&
        chains[0].addresses.size() == 2 &&
        chains[0].addresses[0] == nodeA &&
        chains[0].addresses[1] == nodeB;

    // A 32-bit target: 4-byte pointers, followed with the target's width.
    {
        const uintptr_t base32 = 0x10000;
        std::vector<uint8_t> mem32(0x100, 0xEE);
        auto put32 = [&](size_t at, uint32_t v) { std::memcpy(mem32.data() + at, &v, 4); };
        put32(0x10, base32 + 0x40);     // field -> node
        put32(0x40, base32 + 0x80);     // node -> next node
        put32(0x80, 0);
        FakeProcessHandle proc32({
            {{base32, mem32.size(), MemProt::ReadWrite, MemType::Private, MemState::Committed, "[structure]"}, mem32},
        }, {}, /*is64bit=*/false);
        StructureDefinition s32;
        s32.fields.push_back({"link", 0x10, ValueType::Pointer, 4});
        auto chains32 = followStructurePointers(proc32, base32, s32, 3);
        pointerOk = pointerOk && chains32.size() == 1 && chains32[0].addresses.size() == 2 &&
            chains32[0].addresses[0] == base32 + 0x40 && chains32[0].addresses[1] == base32 + 0x80;
    }

    StructureField ptr4{"p", 0, ValueType::Pointer, 4};
    const std::vector<uint8_t> ptrBytes = {0x12, 0x34, 0x56, 0x78, 0xFF, 0xFF, 0xFF, 0xFF};
    StructureField be16{"v", 0, ValueType::Int16, 2};
    bool displayOk = formatStructureFieldValue(structure.fields[0], after) == "88 77 66 55" &&
        formatStructureFieldValue(structure.fields[1], after).find("12.5") == 0 &&
        formatStructureFieldValue(structure.fields[2], memory).find("0x") == 0 &&
        formatStructureFieldValue(ptr4, ptrBytes, ByteOrder::Little) == "0x78563412" &&
        formatStructureFieldValue(ptr4, ptrBytes, ByteOrder::Big) == "0x12345678" &&
        formatStructureFieldValue(be16, ptrBytes, ByteOrder::Big) == "4660";

    printf("  template save/load: %s\n", (saveOk && loadOk) ? "OK" : "FAILED");
    printf("  C++ struct export: %s\n", cppOk ? "OK" : "FAILED");
    printf("  snapshot comparison: %s\n", diffOk ? "OK" : "FAILED");
    printf("  changed field detection: %s\n", detectOk ? "OK" : "FAILED");
    printf("  N-instance field detection: %s\n", multiOk ? "OK" : "FAILED");
    printf("  pointer chain following: %s\n", pointerOk ? "OK" : "FAILED");
    printf("  custom field display: %s\n", displayOk ? "OK" : "FAILED");
}

// ── Stand-in IAddressList for headless Lua tests ──
class StubAddressList : public IAddressList {
public:
    int count() const override { return (int)entries_.size(); }
    std::optional<AddressEntrySnapshot> at(int index) const override {
        if (index < 0 || index >= (int)entries_.size()) return std::nullopt;
        return entries_[index];
    }
    std::optional<AddressEntrySnapshot> byId(int id) const override {
        for (auto& e : entries_) if (e.id == id) return e;
        return std::nullopt;
    }
    int findIdByDescription(const std::string& d) const override {
        for (auto& e : entries_) if (e.description == d) return e.id;
        return -1;
    }
    std::vector<int> ids() const override {
        std::vector<int> out;
        for (auto& e : entries_) out.push_back(e.id);
        return out;
    }
    int createEntry(uintptr_t addr, ValueType t, const std::string& d) override {
        AddressEntrySnapshot e;
        e.id = nextId_++;
        e.address = addr; e.type = t; e.description = d;
        entries_.push_back(e);
        return e.id;
    }
    int createGroup(const std::string& d) override {
        AddressEntrySnapshot e;
        e.id = nextId_++; e.description = d; e.isGroup = true;
        entries_.push_back(e);
        return e.id;
    }
    bool deleteById(int id) override {
        for (auto it = entries_.begin(); it != entries_.end(); ++it)
            if (it->id == id) { entries_.erase(it); return true; }
        return false;
    }
    bool disableAllWithoutExecute() override {
        for (auto& e : entries_) e.active = false;
        return true;
    }
    AddressEntrySnapshot* find(int id) {
        for (auto& e : entries_) if (e.id == id) return &e;
        return nullptr;
    }
    bool setDescription(int id, const std::string& v) override { auto* e = find(id); if (!e) return false; e->description = v; return true; }
    bool setAddress(int id, uintptr_t v) override { auto* e = find(id); if (!e) return false; e->address = v; return true; }
    bool setType(int id, ValueType v) override { auto* e = find(id); if (!e) return false; e->type = v; return true; }
    bool setValue(int id, const std::string& v) override { auto* e = find(id); if (!e) return false; e->value = v; return true; }
    bool setActive(int id, bool active) override {
        auto* e = find(id); if (!e) return false;
        if (e->active == active) return true;
        e->active = active;
        if (cb_) cb_(id, active);
        return true;
    }
    bool setColor(int id, const std::string& v) override { auto* e = find(id); if (!e) return false; e->color = v; return true; }
    bool setScript(int id, const std::string& v) override { auto* e = find(id); if (!e) return false; e->script = v; return true; }
    bool setAddressExpression(int id, const std::string& v) override { auto* e = find(id); if (!e) return false; e->addressExpression = v; return true; }
    void setActivationCallback(ActivationCallback cb) override { cb_ = std::move(cb); }
private:
    std::vector<AddressEntrySnapshot> entries_;
    ActivationCallback cb_;
    int nextId_ = 1;
};

void test_lua_memrec() {
    printf("\n── Test: Lua MemoryRecord/AddressList surface ──\n");

    StubAddressList list;
    LuaEngine eng;
    eng.setAddressList(&list);

    // Seed two entries C++-side so getMemoryRecord(0) and lookup-by-description work.
    int seedId = list.createEntry(0xDEAD, ValueType::Int32, "Seeded");
    list.createGroup("Group A");

    auto run = [&](const char* label, const char* code) {
        std::string err = eng.execute(code);
        printf("  %s: %s\n", label, err.empty() ? "OK" : err.c_str());
        if (!err.empty()) std::abort();
    };

    run("count + indexing", R"(
        assert(getAddressList().Count == 2, "expected 2 entries, got " .. tostring(getAddressList().Count))
        local mr = getAddressList():getMemoryRecord(0)
        assert(mr ~= nil, "getMemoryRecord(0) returned nil")
        assert(mr.Description == "Seeded", "wrong description: " .. tostring(mr.Description))
        assert(mr.Address == 0xDEAD, "wrong address")
    )");

    run("property writes flow back", R"(
        local mr = getAddressList():getMemoryRecord(0)
        mr.Description = "Renamed"
        mr.Address = 0xCAFE
        mr.Value = "42"
    )");
    if (auto s = list.byId(seedId)) {
        if (s->description != "Renamed" || s->address != 0xCAFE || s->value != "42") {
            printf("  property persistence: FAILED (desc=%s, addr=0x%lx, val=%s)\n",
                s->description.c_str(), (unsigned long)s->address, s->value.c_str());
            std::abort();
        }
        printf("  property persistence: OK\n");
    }

    run("NumericalValue reads and writes the value as a number", R"(
        local mr = getAddressList():getMemoryRecord(0)
        assert(mr.NumericalValue == 42, "NumericalValue " .. tostring(mr.NumericalValue))
        mr.NumericalValue = 43
        assert(mr.Value == "43" and mr.NumericalValue == 43, "NumericalValue write " .. tostring(mr.Value))
        assert(not pcall(function() mr.NumericalValue = "x" end), "a string refused")
        mr.Value = "42"
    )");

    run("createMemoryRecord global + by-description lookup", R"(
        local m = createMemoryRecord()
        assert(m ~= nil)
        m.Description = "Made by Lua"
        local found = getAddressList():getMemoryRecordByDescription("Made by Lua")
        assert(found ~= nil and found.ID == m.ID, "by-description lookup failed")
        -- __tostring used lua_pushfstring("%llx"), which raises
        -- "invalid option '%l'"; it must return a string instead.
        local str = tostring(m)
        assert(type(str) == "string" and str:find("MemoryRecord") ~= nil,
               "tostring(mr) failed: " .. tostring(str))
    )");

    // Members of CE's MemoryRecord and Addresslist classes that tables use
    // (from CE's class list): kept properties, Index/Parent/Child, VarType,
    // DropDownList, the selection a script sets, events and lookups.
    run("MemoryRecord and Addresslist members", R"(
        local al = getAddressList()
        local g = al.createGroup("Group")
        local a = al.createMemoryRecord() a.Description = "dup"
        local b = al.createMemoryRecord() b.Description = "dup"
        -- (this stub list has no nesting; Parent and Child are checked with wolfce-cli's list)
        assert(a.Parent == nil and g.Count == 0, "Parent/Child")
        assert(type(a.Index) == "number" and a.Index >= 0, "Index")
        assert(g.IsAddressGroupHeader == false and a.IsReadable ~= nil, "group flags")
        a.Type = vtDword assert(a.VarType == "vtDword" or a.VarType == 2, "VarType " .. tostring(a.VarType))
        a.ShowAsSigned = false   -- (the stub list keeps no sign; wolfce-cli checks it)
        a.DropDownList.Text = "0:Off\n1:On" assert(a.DropDownList.Count == 2, "DropDownList")
        a.Options = "[moHideChildren]" a.Async = true a.Collapsed = true
        assert(a.Options == "[moHideChildren]" and a.Async and a.Collapsed, "kept properties")
        a.beginEdit() a.endEdit() a.reinterpret()
        assert(not pcall(function() a.NoSuchProperty = 1 end), "unknown property set")
        assert(#al.getMemoryRecordsWithDescription("dup") == 2, "getMemoryRecordsWithDescription")
        assert(al.SelectedRecord == nil and al.SelCount == 0, "no selection")
        al.SelectedRecord = b
        assert(al.SelectedRecord.ID == b.ID and al.SelCount == 1 and al.getSelectedRecords()[1].ID == b.ID, "selection")
        al.setSelectedRecord(nil) assert(al.getSelectedRecord() == nil, "selection cleared")
        assert(al.MemoryRecord[0].ID == al[0].ID, "MemoryRecord[]")
        al.OnValueChange = function() end assert(type(al.OnValueChange) == "function", "OnValueChange")
        assert(not pcall(function() al.OnValueChange = 1 end), "OnValueChange takes a function")
        al.LoadedTableVersion = 5 assert(al.LoadedTableVersion == 5, "LoadedTableVersion")
        al.doValueChange() al.rebuildDescriptionCache()
        al.OnValueChange = nil
        -- Memory record hotkeys made from Lua: the action runs on doHotkey.
        local hk = a.createHotkey({VK_F1}, mrhToggleActivation, nil, "toggle")
        local hk2 = a:createHotkey({VK_F2}, mrhSetValue, "50")
        assert(a.HotkeyCount == 2 and a.getHotkey(0) == hk and a.Hotkey[1] == hk2 and a.getHotkeyByID(hk2.ID) == hk2, "hotkeys")
        assert(hk.Description == "toggle" and hk.action == mrhToggleActivation and hk.Owner == a, "hotkey fields")
        local wasActive, posted = a.Active, false
        hk.OnPostHotkey = function() posted = true end
        hk.doHotkey()
        assert(a.Active ~= wasActive and posted, "toggle on doHotkey")
        hk.Active = false hk.doHotkey() assert(a.Active ~= wasActive, "an inactive hotkey does nothing")
        hk2.destroy() hk.destroy() assert(a.HotkeyCount == 0, "destroyed hotkeys")
        a.delete() b.delete() g.delete()
    )");

    run("OnActivate fires on activation flip", R"(
        _G._mr_test_hits = 0
        local mr = getAddressList():getMemoryRecord(0)
        mr.OnActivate = function(sender, before, current) _G._mr_test_hits = _G._mr_test_hits + (current and 1 or 100) end
        mr.OnDeactivate = function(sender, before, current) _G._mr_test_hits = _G._mr_test_hits + (current and 100 or 10) end
        mr.Active = true
        mr.Active = false
        assert(_G._mr_test_hits == 11, "expected 11, got " .. tostring(_G._mr_test_hits))
    )");

    run("disableAllWithoutExecute deactivates", R"(
        local mr = getAddressList():getMemoryRecord(0)
        mr.Active = true
        getAddressList():disableAllWithoutExecute()
        assert(mr.Active == false)
    )");

    run("delete removes from list", R"(
        local before = getAddressList().Count
        local m = createMemoryRecord()
        assert(getAddressList().Count == before + 1)
        m:delete()
        assert(getAddressList().Count == before)
    )");

    // A pointer record's offsets in CE's order: Offset[0] is the last one
    // added (the first in the table file). Skul's table reads them.
    run("OffsetCount and Offset[] of a pointer record", R"(
        local m = createMemoryRecord()
        m.Address = "[[game.exe+100]+10]+20"
        assert(m.OffsetCount == 2, "OffsetCount " .. tostring(m.OffsetCount))
        assert(m.Offset[0] == 0x20 and m.Offset[1] == 0x10, "offsets " .. tostring(m.Offset[0]) .. "," .. tostring(m.Offset[1]))
        assert(m:getOffset(1) == 0x10 and m:getOffsetCount() == 2)
        m.Offset[0] = 0x28
        m.OffsetCount = 3
        assert(m.OffsetCount == 3 and m.Offset[0] == 0x28 and m.Offset[2] == 0, "after writes")
        m:setOffset(2, 8)
        assert(m.Offset[2] == 8)
        assert(not pcall(function() m.Offset[5] = 1 end), "an offset past the end is an error")
        local plain = createMemoryRecord()
        plain.Address = 0x1000
        assert(plain.OffsetCount == 0 and plain.Offset[0] == nil, "a plain address has no offsets")
    )");

    run("OffsetText[] and AddressString", R"(
        local m = createMemoryRecord()
        m.Address = "[[game.exe+100]+10]+20"
        assert(m.OffsetText[0] == "20" and m.OffsetText[1] == "10", "text " .. tostring(m.OffsetText[0]))
        m.OffsetText[0] = "-8"
        assert(m.Offset[0] == -8 and m.OffsetText[0] == "-8")
        m.OffsetText[1] = "0x1C"
        assert(m.Offset[1] == 0x1C)
        assert(not pcall(function() m.OffsetText[0] = "player+4" end), "a symbolic offset is refused")
        assert(m.OffsetText[7] == nil)
        assert(m.AddressString:sub(1, 3) == "P->", "pointer: " .. tostring(m.AddressString))
        local plain = createMemoryRecord()
        plain.Address = 0x1000
        assert(plain.AddressString == "00001000", "plain: " .. tostring(plain.AddressString))
    )");

    run("OnDestroy runs on delete; the other record events are kept", R"(
        local m = createMemoryRecord()
        local seen = nil
        m.OnDestroy = function(sender) seen = sender end
        local changed = function() end
        m.OnValueChanged = changed
        assert(m.OnValueChanged == changed and m.OnDestroy ~= nil)
        local id = m.ID
        m.delete()
        assert(seen ~= nil and seen.ID == id, "OnDestroy did not run with the record")
    )");

    run("AddressList look properties are kept, Control[0] takes them", R"(
        assert(AddressList.ExpandSignColor == 0x20000000, "an unset colour is clDefault")
        AddressList.CheckboxColor = 0x00ff00
        assert(AddressList.CheckboxColor == 0x00ff00)
        AddressList.Control[0].BackgroundColor = 0x202020
        assert(AddressList.Control[0].BackgroundColor == 0x202020)
        assert(not pcall(function() AddressList.Count = 3 end), "Count must stay read-only")
    )");

    run("addresslist global resolves to same singleton", R"(
        assert(addresslist.Count == AddressList.Count)
        assert(addresslist:getMemoryRecord(0).ID == getAddressList():getMemoryRecord(0).ID)
    )");

    // Detached behavior — calls return nil after the list is removed.
    eng.setAddressList(nullptr);
    run("detached after setAddressList(nullptr)", R"(
        assert(getAddressList():getMemoryRecord(0) == nil)
        assert(getAddressList().Count == 0)
    )");
}

// MemoryRecord group hierarchy: Count / getChild / getParent walk the flat+indent
// tree. Build G > {A, B > {C}} and navigate it from Lua.
void test_lua_memrec_groups() {
    printf("\n── Test: Lua MemoryRecord group hierarchy ──\n");
    SimpleAddressList list;
    int g = list.createGroup("G");
    int a = list.createEntry(0x1000, ValueType::Int32, "A");
    int b = list.createEntry(0x2000, ValueType::Int32, "B");
    int cc = list.createEntry(0x3000, ValueType::Int32, "C");
    (void)g;
    list.setIndent(a, 1);
    list.setIndent(b, 1);
    list.setIndent(cc, 2);   // C nests under B

    LuaEngine eng;
    eng.setAddressList(&list);
    auto res = eng.evalToString(R"(
        local al = getAddressList()
        local g = al:getMemoryRecord(0)
        if g.Description ~= 'G' then return 'g?' end
        if g.Count ~= 2 then return 'gcount='..tostring(g.Count) end
        local a, b = g:getChild(0), g:getChild(1)
        if not a or a.Description ~= 'A' then return 'childA' end
        if not b or b.Description ~= 'B' then return 'childB' end
        if a:getParent().Description ~= 'G' then return 'parentA' end
        if b.Count ~= 1 then return 'bcount='..tostring(b.Count) end
        local c = b:getChild(0)
        if not c or c.Description ~= 'C' then return 'childC' end
        if c:getParent().Description ~= 'B' then return 'parentC' end
        if g:getChild(5) ~= nil then return 'oob' end
        if g:getParent() ~= nil then return 'rootparent' end
        return 'ok'
    )");
    bool ok = res.has_value() && *res == "ok";
    printf("  Count/getChild/getParent walk the group tree: %s (%s)\n",
           ok ? "OK" : "FAILED", res ? res->c_str() : "nil");
}

// Target state for the headless-bindings test. Because the child is a fork() of
// this test binary, these globals live at the SAME address in the child, so the
// parent can hand their addresses to the Lua tool bindings running against the
// child. Two entities that differ in hp+team (mana constant) drive the structure
// dissector; g_lb_player is a static pointer for the pointer scanner; lb_bump
// writes g_lb_counter for find-what-writes and is the trace/breakpoint target.
struct LbEntity { int hp; int mana; int team; };
[[maybe_unused]] static LbEntity  g_lb_ents[2];
[[maybe_unused]] static LbEntity* g_lb_player = nullptr;
static volatile int g_lb_counter = 0;
[[maybe_unused]] __attribute__((noinline)) static void lb_bump() { g_lb_counter = g_lb_counter + 1; asm volatile("nop" ::: "memory"); }

// Step 5 of the CLI-parity plan: exercise the headless Lua tool bindings end to
// end against live forked children, so "does everything work?" is an automated
// yes/no. Each ptrace-exclusive tool gets its own fresh child to avoid tracer
// contention.
void test_lua_headless_bindings() {
    printf("\n── Test: Lua headless tool bindings (CLI parity) ──\n");

    // ---- cheat-table save/load round-trip (no process needed) ----
    {
        const char* path = "/tmp/ce_lua_bindtest.ct";
        SimpleAddressList l1; LuaEngine e1; e1.setAddressList(&l1);
        std::string errSave = e1.execute(
            "local a=createMemoryRecord(); a.Description='Health'; a.Address=0x1000; a.Type=4\n"
            "local b=createMemoryRecord(); b.Description='Ammo';   b.Address=0x2000; b.Type=4\n"
            "assert(saveTable('/tmp/ce_lua_bindtest.ct'), 'saveTable returned false')\n"
            "local src=generateTrainerSource()\n"
            "assert(src and #src>100 and src:find('int main')~=nil, 'generateTrainerSource looks wrong')\n");
        SimpleAddressList l2; LuaEngine e2; e2.setAddressList(&l2);
        std::string errLoad = e2.execute(
            "assert(loadTable('/tmp/ce_lua_bindtest.ct'), 'loadTable returned false')\n"
            "assert(getAddressList().Count == 2, 'expected 2 reloaded entries')\n"
            "local m=getMemoryRecordByDescription('Health')\n"
            "assert(m~=nil and m.Address==0x1000, 'reloaded entry mismatch')\n");
        std::remove(path);
        bool ok = errSave.empty() && errLoad.empty();
        printf("  saveTable/loadTable round-trip: %s\n", ok ? "OK" : "FAILED");
        if (!errSave.empty()) printf("    save err: %s\n", errSave.c_str());
        if (!errLoad.empty()) printf("    load err: %s\n", errLoad.c_str());
    }

    // ---- DontSave: records a script makes are left out of a saved table ----
    // (the Expedition 33 table's per-character stats), with what is under them.
    {
        const char* path = "/tmp/ce_lua_dontsave.ct";
        SimpleAddressList l1; LuaEngine e1; e1.setAddressList(&l1);
        std::string errSave = e1.execute(
            "local keep=createMemoryRecord(); keep.Description='Keep'; keep.Address=0x1000; keep.Type=4\n"
            "local made=createMemoryRecord(); made.Description='Made by a script'; made.Address=0; made.Type=4\n"
            "assert(made.DontSave == false, 'DontSave starts false')\n"
            "made.DontSave=true\n"
            "assert(made.DontSave == true, 'DontSave set/get')\n"
            "local child=createMemoryRecord(); child.Description='Under it'; child.Address=0x2000; child.Type=4\n"
            "child.Indent=1\n"
            "local after=createMemoryRecord(); after.Description='After'; after.Address=0x3000; after.Type=4\n"
            "assert(saveTable('/tmp/ce_lua_dontsave.ct'), 'saveTable returned false')\n");
        SimpleAddressList l2; LuaEngine e2; e2.setAddressList(&l2);
        std::string errLoad = e2.execute(
            "assert(loadTable('/tmp/ce_lua_dontsave.ct'), 'loadTable returned false')\n"
            "assert(getAddressList().Count == 2, 'expected Keep and After only, got '..getAddressList().Count)\n"
            "assert(getMemoryRecordByDescription('Made by a script') == nil and getMemoryRecordByDescription('Under it') == nil, 'DontSave saved')\n"
            "assert(getMemoryRecordByDescription('After') ~= nil, 'the record after it is kept')\n");
        std::remove(path);
        const bool ok = errSave.empty() && errLoad.empty();
        printf("  DontSave records and what is under them are not saved: %s\n", ok ? "OK" : "FAILED");
        if (!errSave.empty()) printf("    save err: %s\n", errSave.c_str());
        if (!errLoad.empty()) printf("    load err: %s\n", errLoad.c_str());
    }

    // ---- saveTable after loadTable keeps what the address list does not
    // carry: options, offsets as written, structures, the table's Lua and
    // comments; a record changed in the list saves the change.
    {
        const char* in = "/tmp/ce_lua_keep_in.ct";
        const char* out = "/tmp/ce_lua_keep_out.ct";
        {
            std::ofstream f(in);
            f << "<CheatTable><CheatEntries>"
                 "<CheatEntry><ID>7</ID><Description>\"Group\"</Description><Options moHideChildren=\"1\"/><GroupHeader>1</GroupHeader>"
                 "<CheatEntries><CheatEntry><ID>8</ID><Description>\"Gold\"</Description><ShowAsSigned>0</ShowAsSigned>"
                 "<VariableType>4 Bytes</VariableType><Address>game.exe+10</Address><Offsets><Offset>1C</Offset><Offset>8</Offset></Offsets>"
                 "<DropDownList DescriptionOnly=\"1\">0:None\n1:Lots\n</DropDownList></CheatEntry></CheatEntries></CheatEntry>"
                 "</CheatEntries><Structures StructVersion=\"2\"><Structure Name=\"Player\" AutoFill=\"0\" AutoCreate=\"1\" DefaultHex=\"0\" AutoDestroy=\"0\" DoNotSaveLocal=\"0\" RLECompression=\"1\" AutoCreateStructsize=\"4096\">"
                 "<Elements><Element Offset=\"0\" Vartype=\"4 Bytes\" Bytesize=\"4\" Description=\"hp\" DisplayMethod=\"unsigned integer\"/></Elements></Structure></Structures>"
                 "<LuaScript>print('table lua')</LuaScript><Comments>by someone</Comments></CheatTable>";
        }
        SimpleAddressList l; LuaEngine e; e.setAddressList(&l);
        std::string err = e.execute(
            "assert(loadTable('/tmp/ce_lua_keep_in.ct'))\n"
            "getMemoryRecordByDescription('Gold').Description='Gold (edited)'\n"
            "local added=createMemoryRecord(); added.Description='Added'; added.Address=0x40; added.Type=4\n"
            "assert(saveTable('/tmp/ce_lua_keep_out.ct'))\n");
        std::string saved;
        { std::ifstream f(out); saved.assign(std::istreambuf_iterator<char>(f), {}); }
        std::remove(in); std::remove(out);
        const bool ok = err.empty() && saved.find("moHideChildren=\"1\"") != std::string::npos &&
                        saved.find("<Offset>1c</Offset>") != std::string::npos && saved.find("<ID>8</ID>") != std::string::npos &&
                        saved.find("DescriptionOnly=\"1\"") != std::string::npos && saved.find("Name=\"Player\"") != std::string::npos &&
                        saved.find("print('table lua')") != std::string::npos && saved.find("<Comments>by someone</Comments>") != std::string::npos &&
                        saved.find("Gold (edited)") != std::string::npos && saved.find("\"Added\"") != std::string::npos;
        printf("  saveTable after loadTable keeps the table's options, offsets, structures and Lua: %s\n", ok ? "OK" : "FAILED");
        if (!ok) printf("    err: %s\n    saved: %s\n", err.c_str(), saved.substr(0, 1500).c_str());
    }

    // ---- appendToEntry: a record (with what is under it) becomes another's
    // last child, as the Expedition 33 table puts each character's stats under
    // the cheat ("ParentName.appendToEntry(thisRec)").
    {
        SimpleAddressList l; LuaEngine e; e.setAddressList(&l);
        std::string err = e.execute(
            "local cheat=createMemoryRecord(); cheat.Description='Get Character Stats'\n"
            "local other=createMemoryRecord(); other.Description='Other cheat'\n"
            "local name=createMemoryRecord(); name.Description='Frey'\n"
            "local stat=createMemoryRecord(); stat.Description='Speed'\n"
            "stat.appendToEntry(name)\n"
            "name.appendToEntry(cheat)\n"
            "local order={} for i=0,getAddressList().Count-1 do local r=getAddressList()[i] order[#order+1]=r.Description..':'..r.Indent end\n"
            "local got=table.concat(order,',')\n"
            "assert(got=='Get Character Stats:0,Frey:1,Speed:2,Other cheat:0', got)\n"
            "assert(not pcall(function() cheat.appendToEntry(stat) end), 'a record went under its own child')\n");
        printf("  appendToEntry moves a record and its children under another: %s\n", err.empty() ? "OK" : "FAILED");
        if (!err.empty()) printf("    err: %s\n", err.c_str());
    }

    // ---- address-list grouping + indent/outdent (no process needed) ----
    {
        SimpleAddressList l; LuaEngine e; e.setAddressList(&l);
        std::string err = e.execute(
            "local g=createGroup('Weapons')\n"
            "assert(g and g.IsGroupHeader, 'createGroup did not make a group header')\n"
            "local a=createMemoryRecord(); a.Description='Ammo'; a.Indent=2\n"
            "assert(a.Indent==2, 'Indent set/get mismatch')\n"
            "a.Indent=1\n"                                   // outdent
            "assert(a.Indent==1, 'outdent did not apply')\n"
            "assert(getAddressList():createGroup('Stats').IsGroupHeader, 'list:createGroup failed')\n"
            "assert(getAddressList().Count==3, 'expected 2 groups + 1 record')\n");
        printf("  createGroup + Indent (group/indent/outdent): %s\n", err.empty() ? "OK" : "FAILED");
        if (!err.empty()) printf("    err: %s\n", err.c_str());
    }

    // ---- loading another table retires record handles and OnActivate callbacks ----
    {
        struct ReplacingList : SimpleAddressList {
            std::uint64_t generation = 0;
            std::uint64_t replaceGeneration() const override { return generation; }
        } l;
        LuaEngine e; e.setAddressList(&l);
        std::string err = e.execute(
            "_G.oldRecord=createMemoryRecord(); oldRecord.Description='old'\n"
            "_G.fired=false\n"
            "oldRecord.OnActivate=function() _G.fired=true end\n");
        const int id = l.ids().empty() ? 0 : l.ids().front();
        l.generation = 1;   // a table load: the same id now names another record
        if (err.empty()) err = e.execute(
            "assert(not pcall(function() return oldRecord.Description end),"
            " 'a handle from the previous table still reaches the record with its id')\n");
        l.setActive(id, true);
        if (err.empty()) err = e.execute("assert(not _G.fired, 'an OnActivate from the previous table ran for the new record')\n");
        if (err.empty()) err = e.execute(
            "local r=getAddressList():getMemoryRecord(0)\n"
            "r.OnDeactivate=function() _G.fired=true end\n");
        l.setActive(id, false);
        if (err.empty()) err = e.execute("assert(_G.fired, 'OnDeactivate set after the load does not run')\n");
        printf("  table load retires record handles and OnActivate: %s\n", err.empty() ? "OK" : "FAILED");
        if (!err.empty()) printf("    err: %s\n", err.c_str());
    }

    // The live-process tools (fork a child, then ptrace-SEIZE / scan it) are skipped
    // under ASan: a pointer scan of an ASan-instrumented target walks its ~20 TB
    // shadow address space and takes hours, and fork+ptrace conflicts with the
    // sanitizer runtime. The normal build job exercises these; the sanitizer job
    // only needs the pure-memory paths above (save/load, grouping) + below.
#ifndef __SANITIZE_ADDRESS__
    g_lb_ents[0] = LbEntity{100, 50, 1};
    g_lb_ents[1] = LbEntity{250, 50, 2};
    g_lb_player  = &g_lb_ents[0];

    auto forkSpinner = [](useconds_t period) -> pid_t {
        pid_t c = fork();
        if (c == 0) {
            prctl(PR_SET_PTRACER, -1L, 0, 0, 0);
            for (;;) { lb_bump(); usleep(period); }
            _exit(0);
        }
        usleep(90000);   // let it start spinning
        return c;
    };

    // ---- inspect tools (no ptrace): getManagedRuntimes / dissect / pointerScan ----
    {
        pid_t c = forkSpinner(1500);
        if (c > 0) {
            SimpleAddressList l; LuaEngine e; e.setAddressList(&l);
            char code[2048];
            snprintf(code, sizeof code,
                "assert(openProcess(%d), 'openProcess failed')\n"
                "assert(#getManagedRuntimes()==0, 'native target should have no managed runtimes')\n"
                "local f=dissectStructure({%lu,%lu}, %zu)\n"
                "assert(f~=nil and #f>=1, 'dissectStructure returned nothing')\n"
                "local anyDiff=false\n"
                "for _,x in ipairs(f) do if x.changed then anyDiff=true end end\n"
                "assert(anyDiff, 'dissectStructure flagged no differing field')\n"
                // staticOnly=false: g_lb_player holds &g_lb_ents[0] exactly, so the
                // scan must surface at least that pointer. (Module attribution of
                // .bss is covered by test_pointer_scan_shard_through_static.)
                "local paths=pointerScan(%lu, 2, 64, {staticOnly=false})\n"
                "assert(paths~=nil and #paths>=1, 'pointerScan found no pointer to target')\n"
                "local st=findStatics()\n"
                "assert(type(st)=='table', 'findStatics did not return a table')\n",
                c,
                (unsigned long)&g_lb_ents[0], (unsigned long)&g_lb_ents[1], sizeof(LbEntity),
                (unsigned long)&g_lb_ents[0]);
            std::string err = e.execute(code);
            printf("  getManagedRuntimes/dissectStructure/pointerScan: %s\n", err.empty() ? "OK" : "FAILED");
            if (!err.empty()) printf("    err: %s\n", err.c_str());
            kill(c, SIGKILL); waitpid(c, nullptr, 0);
        } else {
            printf("  getManagedRuntimes/dissectStructure/pointerScan: FAILED (fork)\n");
        }
    }

    // ---- find-what-writes (self-SEIZE HW watchpoint) ----
    {
        pid_t c = forkSpinner(1000);
        if (c > 0) {
            SimpleAddressList l; LuaEngine e; e.setAddressList(&l);
            char code[1024];
            snprintf(code, sizeof code,
                "assert(openProcess(%d), 'openProcess failed')\n"
                "local w=findWhatWrites(%lu, 1)\n"
                "assert(w~=nil and #w>=1, 'findWhatWrites found no writer')\n"
                "assert(w[1].hitCount>0, 'writer had zero hits')\n",
                c, (unsigned long)&g_lb_counter);
            std::string err = e.execute(code);
            printf("  findWhatWrites: %s\n", err.empty() ? "OK" : "FAILED");
            if (!err.empty()) printf("    err: %s\n", err.c_str());
            kill(c, SIGKILL); waitpid(c, nullptr, 0);
        } else {
            printf("  findWhatWrites: FAILED (fork)\n");
        }
    }

    // ---- break-and-trace (self-SEIZE single-step) ----
    {
        pid_t c = forkSpinner(1000);
        if (c > 0) {
            SimpleAddressList l; LuaEngine e; e.setAddressList(&l);
            char code[1024];
            snprintf(code, sizeof code,
                "assert(openProcess(%d), 'openProcess failed')\n"
                "local t=breakAndTrace(%lu, 6)\n"
                "assert(t~=nil and #t>=1, 'breakAndTrace produced no steps')\n"
                "assert(t[1].address==%lu, 'trace did not start at lb_bump')\n",
                c, (unsigned long)&lb_bump, (unsigned long)&lb_bump);
            std::string err = e.execute(code);
            printf("  breakAndTrace: %s\n", err.empty() ? "OK" : "FAILED");
            if (!err.empty()) printf("    err: %s\n", err.c_str());
            kill(c, SIGKILL); waitpid(c, nullptr, 0);
        } else {
            printf("  breakAndTrace: FAILED (fork)\n");
        }
    }

    // ---- register / stack read-write at a live breakpoint (DebugSession) ----
    {
        pid_t c = forkSpinner(2000);
        if (c > 0) {
            SimpleAddressList l; LuaEngine e; e.setAddressList(&l);
            char code[2048];
            snprintf(code, sizeof code,
                "assert(openProcess(%d), 'openProcess failed')\n"
                "_G.seen=false\n"
                "function debugger_onBreakpoint()\n"
                "  local r=debug_getRegisters()\n"
                "  assert(r.RIP==%lu, 'RIP mismatch at breakpoint')\n"
                "  local s=debug_getStack(2)\n"
                "  assert(s~=nil and #s>=1, 'debug_getStack empty')\n"
                "  assert(debug_setRegister('RAX', 0x1234), 'debug_setRegister failed')\n"
                "  assert(debug_getRegisters().RAX==0x1234, 'RAX edit not reflected')\n"
                "  _G.seen=true\n"
                "  return 1\n"
                "end\n"
                "debug_setBreakpoint(%lu)\n"
                "debug_pumpEvents(3000)\n"
                "assert(_G.seen, 'breakpoint never fired')\n",
                c, (unsigned long)&lb_bump, (unsigned long)&lb_bump);
            std::string err = e.execute(code);
            printf("  debug_getRegisters/setRegister/getStack: %s\n", err.empty() ? "OK" : "FAILED");
            if (!err.empty()) printf("    err: %s\n", err.c_str());
            kill(c, SIGKILL); waitpid(c, nullptr, 0);
        } else {
            printf("  debug_getRegisters/setRegister/getStack: FAILED (fork)\n");
        }
    }
#else
    printf("  live-process tools (pointerScan/findWhatWrites/breakAndTrace/debug): SKIPPED under ASan\n");
#endif

    // ---- branch mapper availability (hardware-gated; just assert it answers) ----
    {
        SimpleAddressList l; LuaEngine e; e.setAddressList(&l);
        std::string err = e.execute(
            "local ok = branchMapAvailable()\n"
            "assert(ok==true or ok==false, 'branchMapAvailable did not return a bool')\n");
        printf("  branchMapAvailable: %s\n", err.empty() ? "OK" : "FAILED");
        if (!err.empty()) printf("    err: %s\n", err.c_str());
    }
}

// Headless equivalent of the GUI's File -> Connect: connectToCeserver must open a
// remote process over a ceserver TCP link and install it as the engine's target.
// Uses the same in-process stub server as the RemoteProcessHandle tests.
void test_lua_ceserver_connect() {
    printf("\n── Test: Lua connectToCeserver (remote target) ──\n");
    StubFixture fx;
    if (!startStub(fx)) { printf("  start stub server: FAILED\n"); return; }
    {
        SimpleAddressList l; LuaEngine e; e.setAddressList(&l);
        char code[512];
        snprintf(code, sizeof code,
            "local pid = connectToCeserver('127.0.0.1', %d, %d)\n"
            "assert(pid == %d, 'connectToCeserver did not return the pid')\n"
            "assert(getOpenedProcessID() == %d, 'remote process not installed as target')\n",
            (int)fx.port, (int)kStubPid, (int)kStubPid, (int)kStubPid);
        std::string err = e.execute(code);
        printf("  connectToCeserver + target install: %s\n", err.empty() ? "OK" : "FAILED");
        if (!err.empty()) printf("    err: %s\n", err.c_str());
    }
    stopStub(fx);
}

void test_autoassembler_unregister_symbol(pid_t pid) {
    printf("\n── Test: AutoAssembler unregistersymbol ──\n");

    LinuxProcessHandle proc(pid);
    AutoAssembler aa;
    aa.registerSymbol("stale_symbol", 0x1234);

    auto result = aa.execute(proc, "[ENABLE]\nunregistersymbol(stale_symbol)\n");
    bool ok = result.success && aa.resolveSymbol("stale_symbol") == 0;
    printf("  unregistersymbol: %s\n", ok ? "OK" : "FAILED");
}

void test_autoassembler_dealloc(pid_t pid) {
    printf("\n── Test: AutoAssembler dealloc ──\n");

    LinuxProcessHandle proc(pid);
    AutoAssembler aa;

    auto allocResult = aa.execute(proc, "[ENABLE]\nalloc(tempblock, 4096)\n");
    auto deallocResult = aa.execute(proc, "[ENABLE]\ndealloc(tempblock)\n");

    bool sawDeallocLog = false;
    for (const auto& line : deallocResult.log) {
        if (line == "DEALLOC: tempblock") {
            sawDeallocLog = true;
            break;
        }
    }

    bool ok = allocResult.success && deallocResult.success && sawDeallocLog;
    printf("  dealloc: %s\n", ok ? "OK" : "FAILED");
}

void test_autoassembler_far_forward_jump(pid_t pid) {
    printf("\n── Test: AutoAssembler far forward jump sizing ──\n");

    LinuxProcessHandle proc(pid);
    AutoAssembler aa;
    // je to a label >127 bytes ahead. The near (6-byte) form is required; if the
    // sizing pass under-sizes it as a 2-byte short jump, farend diverges from the
    // execute layout and the cave is corrupt. This checks the fixed-point sizing
    // (resolveForwardLabels iterating until addresses stabilize) converges.
    auto r = aa.execute(proc,
        "[ENABLE]\n"
        "alloc(newmem, 1024)\n"
        "registersymbol(newmem)\n"
        "newmem:\n"
        "je farend\n"
        "nop 200\n"
        "farend:\n"
        "ret\n");
    uintptr_t newmemAddr = aa.resolveSymbol("newmem");

    bool ok = r.success && newmemAddr;
    if (ok) {
        // je near = 6 bytes (0F 84 rel32); farend/ret at newmem+206.
        uint8_t je[6] = {}; proc.read(newmemAddr, je, 6);
        ok = je[0] == 0x0F && je[1] == 0x84;
        int32_t rel = (int32_t)(je[2] | (je[3]<<8) | (je[4]<<16) | ((uint32_t)je[5]<<24));
        ok = ok && ((uintptr_t)(newmemAddr + 6 + rel) == newmemAddr + 206);
        uint8_t bret = 0; proc.read(newmemAddr + 206, &bret, 1);
        ok = ok && bret == 0xC3;                          // ret at farend
    }
    if (r.success) aa.disable(proc, "", r.disableInfo);
    printf("  far forward jump sizing: %s\n", ok ? "OK" : "FAILED");
}

void test_autoassembler_dealloc_no_cross_evict(pid_t pid) {
    printf("\n── Test: AutoAssembler dealloc namespace not cross-evicted ──\n");

    LinuxProcessHandle proc(pid);
    AutoAssembler aa;
    // Two activations reuse the same alloc name; the global dealloc(name) namespace
    // ends up holding the SECOND. Disabling the FIRST must not evict that entry
    // (address-matched erase), so a later dealloc(name) still finds it.
    auto a = aa.execute(proc, "[ENABLE]\nalloc(shared, 4096)\n");
    auto b = aa.execute(proc, "[ENABLE]\nalloc(shared, 4096)\n");
    aa.disable(proc, "", a.disableInfo);
    auto d = aa.execute(proc, "[ENABLE]\ndealloc(shared)\n");

    bool sawDealloc = false;
    for (const auto& line : d.log)
        if (line == "DEALLOC: shared") sawDealloc = true;

    bool ok = a.success && b.success && d.success && sawDealloc;
    printf("  dealloc namespace not cross-evicted: %s\n", ok ? "OK" : "FAILED");
}

// Unreal Engine names and objects (analysis/unreal_reader) on a memory image
// built here: an FNamePool with narrow and wide entries, a legacy
// TNameEntryArray, and a chunked FUObjectArray with packages, classes, a
// numbered name, a cycle and garbage indices.
void test_unreal_reader() {
    printf("\n── Test: Unreal Engine names and objects ──\n");
    auto put64 = [](std::vector<uint8_t>& memory, size_t at, uint64_t value) { std::memcpy(memory.data() + at, &value, 8); };
    auto put32 = [](std::vector<uint8_t>& memory, size_t at, uint32_t value) { std::memcpy(memory.data() + at, &value, 4); };
    auto put16 = [](std::vector<uint8_t>& memory, size_t at, uint16_t value) { std::memcpy(memory.data() + at, &value, 2); };
    auto region = [](uintptr_t base, std::vector<uint8_t> data) {
        return FakeProcessHandle::Segment{{base, data.size(), MemProt::ReadWrite, MemType::Private, MemState::Committed, ""}, std::move(data)};
    };

    // FNamePool at 0x10000: Blocks[0] (at +0x10) is 0x20000.
    const uintptr_t pool = 0x10000, block = 0x20000;
    std::vector<uint8_t> poolMemory(0x100, 0), blockMemory(0x1000, 0);
    put64(poolMemory, 0x10, block);
    size_t cursor = 0;
    auto addName = [&](const std::string& text, bool wide) {
        cursor = (cursor + 1) & ~size_t(1);                      // stride 2
        const uint32_t index = static_cast<uint32_t>(cursor / 2);
        const size_t length = wide ? text.size() / 2 : text.size();
        put16(blockMemory, cursor, static_cast<uint16_t>((length << 6) | (wide ? 1 : 0)));
        std::memcpy(blockMemory.data() + cursor + 2, text.data(), text.size());
        cursor += 2 + text.size();
        return index;
    };
    const uint32_t nNone = addName("None", false), nPackage = addName("Package", false), nClass = addName("Class", false);
    const uint32_t nCore = addName("/Script/CoreUObject", false), nEngine = addName("/Script/Engine", false);
    const uint32_t nActor = addName("Actor", false), nFunction = addName("Function", false);
    const uint32_t nGet = addName("K2_GetActorLocation", false);
    const std::string wolfWide("W\0\xf6\0l\0f\0", 8);               // "Wölf" in UTF-16LE
    const uint32_t nWolf = addName(wolfWide, true);
    const uint32_t nLoop = addName("Loop", false);
    const uint32_t nPawn = addName("Pawn", false), nHealth = addName("Health", false);
    const uint32_t nSpeed = addName("Speed", false), nFloat = addName("FloatProperty", false);
    const uint32_t nInt = addName("IntProperty", false);
    const uint32_t nBool = addName("BoolProperty", false), nDead = addName("bDead", false);
    const uint32_t nAlive = addName("bAlive", false);
    const uint32_t nObjectProperty = addName("ObjectProperty", false), nOwner = addName("Owner", false);
    const uint32_t nArrayProperty = addName("ArrayProperty", false), nMapProperty = addName("MapProperty", false);
    const uint32_t nNameProperty = addName("NameProperty", false), nItems = addName("Items", false);
    const uint32_t nStats = addName("Stats", false);

    // UObjects at 0x40000, 0x40 bytes each: class at 0x10, FName at 0x18, outer at 0x20.
    const uintptr_t objects = 0x40000;
    std::vector<uint8_t> objectMemory(0x40 * 16, 0);
    auto object = [&](int i, int cls, uint32_t name, uint32_t number, int outer) {
        put64(objectMemory, i * 0x40 + 0x10, cls < 0 ? 0 : objects + cls * 0x40);
        put32(objectMemory, i * 0x40 + 0x18, name);
        put32(objectMemory, i * 0x40 + 0x1c, number);
        put64(objectMemory, i * 0x40 + 0x20, outer < 0 ? 0 : objects + outer * 0x40);
        return objects + i * 0x40;
    };
    object(0, 2, nCore, 0, -1);          // Package /Script/CoreUObject
    object(1, 3, nClass, 0, 0);          // Class /Script/CoreUObject.Class
    object(2, 1, nPackage, 0, 0);        // Class /Script/CoreUObject.Package
    object(3, 1, nClass, 0, 0);          // the Class class
    object(4, 2, nEngine, 0, -1);        // Package /Script/Engine
    object(5, 1, nActor, 0, 4);          // Class /Script/Engine.Actor
    object(6, 1, nFunction, 0, 0);       // Class /Script/CoreUObject.Function
    const uintptr_t get = object(7, 6, nGet, 0, 5);        // Function /Script/Engine.Actor.K2_GetActorLocation
    const uintptr_t wolf = object(8, 5, nWolf, 3, 4);      // Actor /Script/Engine.Wölf_2
    const uintptr_t loopA = object(9, 5, nLoop, 0, 10);
    object(10, 5, nLoop, 1, 9);                            // 9 and 10 are each other's outer
    const uintptr_t garbage = object(11, 5, 0x7fff0000u, 0, -1);   // a name index past every block

    // FUObjectArray at 0x30000: chunk table at +0x10 (0x31000), NumElements at +0x24.
    // Slot 12 is free (0), slots 13 and up are past the count.
    const uintptr_t array = 0x30000, table = 0x31000, items = 0x32000;
    std::vector<uint8_t> arrayMemory(0x100, 0), tableMemory(0x100, 0), itemMemory(0x18 * 16, 0);
    put64(arrayMemory, 0x10, table);
    put32(arrayMemory, 0x24, 13);
    put64(tableMemory, 0, items);
    for (int i = 0; i < 12; ++i) put64(itemMemory, i * 0x18, objects + i * 0x40);

    // A legacy TNameEntryArray at 0x50000: chunk 0 at 0x51000, entries at 0x52000.
    const uintptr_t legacy = 0x50000, legacyChunk = 0x51000, legacyEntries = 0x52000;
    std::vector<uint8_t> legacyMemory(0x100, 0), legacyChunkMemory(0x100, 0), legacyEntryMemory(0x200, 0);
    put64(legacyMemory, 0, legacyChunk);
    put64(legacyChunkMemory, 0, legacyEntries);            // index 0: "None", narrow
    put32(legacyEntryMemory, 0, 0);
    std::memcpy(legacyEntryMemory.data() + 0x10, "None", 5);
    put64(legacyChunkMemory, 8, legacyEntries + 0x80);     // index 1: "Wölf", wide (Index bit 0)
    put32(legacyEntryMemory, 0x80, 1 << 1 | 1);
    std::memcpy(legacyEntryMemory.data() + 0x90, wolfWide.data(), wolfWide.size());

    // UStructs at 0x60000 (Pawn) and 0x60100 (Actor, its SuperStruct, which is also
    // its own SuperStruct's SuperStruct: a cycle). FFields at 0x61000, 0x60 apart;
    // FFieldClasses at 0x62000 (FloatProperty) and 0x62100 (IntProperty).
    const uintptr_t structs = 0x60000, fieldBase = 0x61000, classes = 0x62000, bools = 0x63000;
    std::vector<uint8_t> structMemory(0x200, 0), classMemory(0x200, 0);
    put32(structMemory, 0x18, nPawn);
    put64(structMemory, 0x40, structs + 0x100);
    put64(structMemory, 0x50, fieldBase);
    put32(structMemory, 0x100 + 0x18, nActor);
    put64(structMemory, 0x100 + 0x40, structs);                  // back to Pawn
    put64(structMemory, 0x100 + 0x50, fieldBase + 0xC0);
    put32(classMemory, 0, nFloat);
    put32(classMemory, 0x100, nInt);
    put32(classMemory, 0x180, nBool);
    put32(classMemory, 0x1C0, nObjectProperty);
    put32(classMemory, 0x40, nArrayProperty);
    put32(classMemory, 0x80, nMapProperty);
    put32(classMemory, 0xC0, nNameProperty);
    std::vector<uint8_t> fields(0x120, 0);
    auto putField = [&](size_t at, uintptr_t cls, uint32_t name, int32_t offset, int32_t size, int32_t dim, uintptr_t next) {
        put64(fields, at + 0x08, cls);
        put64(fields, at + 0x20, next);
        put32(fields, at + 0x28, name);
        put32(fields, at + 0x38, static_cast<uint32_t>(dim));
        put32(fields, at + 0x3C, static_cast<uint32_t>(size));
        put32(fields, at + 0x4C, static_cast<uint32_t>(offset));
    };
    putField(0x00, classes, nHealth, 0x2A0, 4, 1, fieldBase + 0x60);          // Pawn.Health
    putField(0x60, classes + 0x100, nSpeed, 0x2A4, 4, 3, bools);              // Pawn.Speed[3]
    // Two FBoolProperty: bDead is bit 3 of the byte at 0x2B0 + 1 (a bitfield),
    // bAlive a whole bool at 0x2B4 (FieldMask 0xFF). FieldSize, ByteOffset,
    // ByteMask, FieldMask follow FProperty at 0x78.
    std::vector<uint8_t> boolMemory(0x200, 0);
    auto putBool = [&](size_t at, uint32_t name, int32_t offset, uint8_t byteOffset, uint8_t byteMask, uint8_t fieldMask,
                       uintptr_t next) {
        put64(boolMemory, at + 0x08, classes + 0x180);
        put64(boolMemory, at + 0x20, next);
        put32(boolMemory, at + 0x28, name);
        put32(boolMemory, at + 0x38, 1);
        put32(boolMemory, at + 0x3C, 1);
        put32(boolMemory, at + 0x4C, static_cast<uint32_t>(offset));
        const uint8_t fields[4] = {1, byteOffset, byteMask, fieldMask};
        std::memcpy(boolMemory.data() + at + 0x78, fields, 4);
    };
    putBool(0x000, nDead, 0x2B0, 0, 0x08, 0x08, bools + 0x100);
    putBool(0x100, nAlive, 0x2B4, 0, 0xFF, 0xFF, bools + 0x180);
    // An FObjectProperty (Pawn.Owner at 0x2B8) whose PropertyClass, right after
    // FProperty, is the class Actor.
    put64(boolMemory, 0x180 + 0x08, classes + 0x1C0);
    put32(boolMemory, 0x180 + 0x28, nOwner);
    put32(boolMemory, 0x180 + 0x38, 1);
    put32(boolMemory, 0x180 + 0x3C, 8);
    put32(boolMemory, 0x180 + 0x4C, 0x2B8);
    put64(boolMemory, 0x180 + 0x78, objects + 5 * 0x40);
    // Containers at 0x64000: Pawn.Items, a TArray whose Inner (right after
    // FProperty) is an ObjectProperty of Actor, and Pawn.Stats, a TMap whose
    // KeyProp and ValueProp are a NameProperty and an IntProperty.
    const uintptr_t containers = 0x64000;
    std::vector<uint8_t> containerMemory(0x400, 0);
    put64(boolMemory, 0x180 + 0x20, containers);
    auto putProperty = [&](size_t at, uintptr_t cls, uint32_t name, int32_t offset, int32_t size, uintptr_t next) {
        put64(containerMemory, at + 0x08, cls);
        put64(containerMemory, at + 0x20, next);
        put32(containerMemory, at + 0x28, name);
        put32(containerMemory, at + 0x38, 1);
        put32(containerMemory, at + 0x3C, static_cast<uint32_t>(size));
        put32(containerMemory, at + 0x4C, static_cast<uint32_t>(offset));
    };
    putProperty(0x000, classes + 0x40, nItems, 0x2C0, 0x10, containers + 0x100);
    put64(containerMemory, 0x078, containers + 0x200);
    putProperty(0x100, classes + 0x80, nStats, 0x2D0, 0x50, 0);
    put64(containerMemory, 0x178, containers + 0x280);
    put64(containerMemory, 0x180, containers + 0x300);
    putProperty(0x200, classes + 0x1C0, nItems, 0, 8, 0);          // the array's element
    put64(containerMemory, 0x278, objects + 5 * 0x40);
    putProperty(0x280, classes + 0xC0, nStats, 0, 8, 0);           // the map's key
    putProperty(0x300, classes + 0x100, nStats, 0, 4, 0);          // the map's value
    putField(0xC0, classes + 0x100, nLoop, 0x10, 4, 1, fieldBase + 0xC0);    // Actor.Loop, Next to itself

    FakeProcessHandle proc({region(pool, poolMemory), region(block, blockMemory), region(array, arrayMemory),
                            region(table, tableMemory), region(items, itemMemory), region(objects, objectMemory),
                            region(legacy, legacyMemory), region(legacyChunk, legacyChunkMemory),
                            region(legacyEntries, legacyEntryMemory), region(structs, structMemory),
                            region(fieldBase, fields), region(classes, classMemory), region(bools, boolMemory),
                            region(containers, containerMemory)}, {});
    ce::UnrealReader reader(proc, pool, array);
    bool names = reader.name(nNone) == "None" && reader.name(nGet) == "K2_GetActorLocation" &&
                 reader.name(nWolf) == "W\xc3\xb6lf" && reader.name(nActor, 3) == "Actor_2" &&
                 !reader.name(0x7fff0000u) && !reader.name(0xffffffffu) && !reader.name(nNone + 1);
    printf("  FNamePool names: narrow, wide, numbered, and nothing for bad indices: %s\n", names ? "OK" : "FAILED");

    auto getObject = reader.object(get), wolfObject = reader.object(wolf);
    bool objectsOk = reader.objectCount() == 13 && reader.objectAt(7) == get && reader.objectAt(12) == uintptr_t(0) &&
                     !reader.objectAt(13) && !reader.objectAt(-1) &&
                     getObject && getObject->fullName() == "Function /Script/Engine.Actor.K2_GetActorLocation" &&
                     wolfObject && wolfObject->fullName() == "Actor /Script/Engine.W\xc3\xb6lf_2" &&
                     !reader.object(loopA) && !reader.object(garbage) && !reader.object(0);
    printf("  objects: full names through class and outers; free slots, cycles and bad names refused: %s\n",
           objectsOk ? "OK" : "FAILED");

    auto byFull = reader.findObjects("Function /Script/Engine.Actor.K2_GetActorLocation");
    auto byName = reader.findObjects("Class", 8);
    bool find = byFull.size() == 1 && byFull[0].address == get && byName.size() == 2 &&
                reader.findObjects("Nothing").empty() && reader.findObjects("Class", 1).size() == 1;
    printf("  findObjects by full name, path or name, with a limit: %s\n", find ? "OK" : "FAILED");

    auto own = reader.properties(structs, false);
    auto all = reader.properties(structs);
    bool props = own.size() == 7 && own[4].name == "Owner" && own[4].target == "Actor" && own[0].target.empty() && own[0].name == "Health" && own[0].type == "FloatProperty" &&
                 own[0].owner == "Pawn" && own[0].offset == 0x2A0 && own[0].elementSize == 4 && own[0].bit == -1 &&
                 own[1].name == "Speed" && own[1].type == "IntProperty" && own[1].arrayDim == 3 &&
                 own[2].name == "bDead" && own[2].type == "BoolProperty" && own[2].offset == 0x2B0 && own[2].bit == 3 &&
                 own[3].name == "bAlive" && own[3].offset == 0x2B4 && own[3].bit == -1 &&
                 all.size() == 8 && all[7].name == "Loop" && all[7].owner == "Actor" &&
                 reader.properties(0).empty() && reader.properties(structs, true, 1).size() == 1;
    printf("  UStruct properties: own, inherited, bool bits, object targets, cycles in Next and SuperStruct stop: %s\n", props ? "OK" : "FAILED");
    bool inner = own.size() == 7 && own[0].displayType() == "float" && own[1].displayType() == "int32" &&
                 own[2].displayType() == "bool" && own[4].displayType() == "Actor*" &&
                 own[4].targetAddress == objects + 5 * 0x40 &&
                 own[5].name == "Items" && own[5].type == "ArrayProperty" && own[5].inner == "TArray<Actor*>" &&
                 own[6].name == "Stats" && own[6].displayType() == "TMap<FName, int32>";
    printf("  container element types (TArray, TMap) and C++ type names: %s\n", inner ? "OK" : "FAILED");
    if (!inner)
        for (auto& p : own) printf("    %s %s inner=%s display=%s\n", p.name.c_str(), p.type.c_str(), p.inner.c_str(), p.displayType().c_str());

    ce::UnrealReader old(proc, legacy, array, ce::UnrealLayout::nameArray());
    bool legacyOk = old.name(0) == "None" && old.name(1) == "W\xc3\xb6lf" && !old.name(2) && !old.name(16384 * 200);
    printf("  TNameEntryArray names (before UE 4.23), narrow and wide: %s\n", legacyOk ? "OK" : "FAILED");
}

void test_unreal_finder() {
    printf("\n── Test: Unreal Engine GNames and GObjects found without addresses ──\n");
    auto put64 = [](std::vector<uint8_t>& memory, size_t at, uint64_t value) { std::memcpy(memory.data() + at, &value, 8); };
    auto put32 = [](std::vector<uint8_t>& memory, size_t at, uint32_t value) { std::memcpy(memory.data() + at, &value, 4); };
    auto put16 = [](std::vector<uint8_t>& memory, size_t at, uint16_t value) { std::memcpy(memory.data() + at, &value, 2); };
    auto segment = [](uintptr_t base, std::vector<uint8_t> data, MemProt prot = MemProt::ReadWrite) {
        return FakeProcessHandle::Segment{{base, data.size(), prot, MemType::Private, MemState::Committed, ""}, std::move(data)};
    };

    // The name block, on its own (heap) at 0x200000.
    const uintptr_t block = 0x200000;
    std::vector<uint8_t> blockMemory(0x1000, 0);
    size_t cursor = 0;
    auto addName = [&](const std::string& text) {
        cursor = (cursor + 1) & ~size_t(1);
        const uint32_t index = static_cast<uint32_t>(cursor / 2);
        // UE 4.23+ keeps a 5-bit hash of the lowercase name between the wide
        // flag and the length; real games always have some of it set.
        const uint16_t probeHash = static_cast<uint16_t>((text.size() * 7 + 3) & 0x1F);
        put16(blockMemory, cursor, static_cast<uint16_t>(text.size() << 6 | probeHash << 1));
        std::memcpy(blockMemory.data() + cursor + 2, text.data(), text.size());
        cursor += 2 + text.size();
        return index;
    };
    addName("None");
    addName("ByteProperty");
    const uint32_t nCore = addName("/Script/CoreUObject"), nPackage = addName("Package"), nClass = addName("Class");

    // Objects and their item chunk on the heap at 0x300000.
    const uintptr_t heap = 0x300000, items = heap + 0x800, chunkTable = heap + 0xC00;
    std::vector<uint8_t> heapMemory(0x1000, 0);
    auto object = [&](int i, int cls, uint32_t name, int outer) {
        put64(heapMemory, i * 0x40 + 0x10, heap + cls * 0x40);
        put32(heapMemory, i * 0x40 + 0x18, name);
        put64(heapMemory, i * 0x40 + 0x20, outer < 0 ? 0 : heap + outer * 0x40);
        put64(heapMemory, 0x800 + i * 0x18, heap + i * 0x40);
    };
    object(0, 1, nCore, -1);    // Package /Script/CoreUObject
    object(1, 2, nPackage, 0);  // Class /Script/CoreUObject.Package
    object(2, 2, nClass, 0);    // Class /Script/CoreUObject.Class
    put64(heapMemory, 0xC00, items);

    // The game's .data at 0x100000: first a decoy pointer to the block (a
    // cached Blocks[0] somewhere else), then a decoy object array whose
    // object 0 is not CoreUObject, then the real FNamePool and FUObjectArray.
    const uintptr_t data = 0x100000;
    std::vector<uint8_t> dataMemory(0x2000, 0);
    put32(dataMemory, 0x100 + 8, 0xFFFFFFFF);        // decoy: CurrentBlock is nonsense
    put64(dataMemory, 0x100 + 0x10, block);
    put32(dataMemory, 0x200 + 0x20, 4);              // decoy object array: Max, Num, chunks -> object 1 first
    put32(dataMemory, 0x200 + 0x24, 3);
    put64(dataMemory, 0x200 + 0x10, heap + 0xC08);
    put64(heapMemory, 0xC08, items + 0x18);
    const uintptr_t pool = data + 0x1000, array = data + 0x1800;
    put64(dataMemory, 0x1000 + 0x10, block);
    put32(dataMemory, 0x1800 + 0x20, 4);
    put32(dataMemory, 0x1800 + 0x24, 3);
    put64(dataMemory, 0x1800 + 0x10, chunkTable);

    FakeProcessHandle proc({segment(data, dataMemory), segment(block, blockMemory), segment(heap, heapMemory),
                            segment(0x400000, std::vector<uint8_t>(0x1000, 0), MemProt::ReadExec)}, {});
    auto found = ce::findUnrealGlobals(proc);
    bool ok = found && found->names == pool && found->objects == array && found->objectCount == 3 &&
              found->layout.names == ce::UnrealNameTable::NamePool;
    printf("  FNamePool and FUObjectArray in .data, past a decoy block pointer and a decoy array: %s\n", ok ? "OK" : "FAILED");

    // Live objects of a class: Class's SuperStruct is Package here, so the
    // instances of Package are the package itself and both classes (they are
    // objects of class Class).
    put64(heapMemory, 2 * 0x40 + 0x40, heap + 1 * 0x40);
    FakeProcessHandle classes({segment(data, dataMemory), segment(block, blockMemory), segment(heap, heapMemory)}, {});
    ce::UnrealReader classReader(classes, pool, array, ce::UnrealLayout::namePool());
    auto packages = classReader.instances(heap + 1 * 0x40);
    auto onlyClasses = classReader.instances(heap + 2 * 0x40);
    bool live = packages.size() == 3 && onlyClasses.size() == 2 && classReader.instances(0).empty() &&
                classReader.instances(heap + 1 * 0x40, 1).size() == 1;
    printf("  live objects of a class and of the classes derived from it: %s\n", live ? "OK" : "FAILED");
    auto classNames = classReader.searchClasses("aCKa");    // Package, case-insensitive; not the package object
    bool search = classNames.size() == 1 && classNames[0].name == "Package" && classReader.searchClasses("Class").size() == 1 &&
                  classReader.searchClasses("").empty() && classReader.searchClasses("Zebra").empty();
    size_t total = 0;   // "a": Package and Class; shown one, both counted
    search = search && classReader.searchClasses("a", 1, 2'000'000, &total).size() == 1 && total == 2;
    printf("  classes searched by part of their name, and how many matched: %s\n", search ? "OK" : "FAILED");

    ce::UnrealFindOptions narrow;
    narrow.ranges = {{data, data + 0x1000}};         // the real tables are not in this range
    bool none = !ce::findUnrealGlobals(proc, narrow);
    narrow.ranges = {{data + 0x1000, data + 0x2000}};
    auto inRange = ce::findUnrealGlobals(proc, narrow);
    ce::UnrealFindOptions tiny;
    tiny.maxBytes = 0x100;
    bool ranges = none && inRange && inRange->objects == array && !ce::findUnrealGlobals(proc, tiny);
    printf("  search limited to the given ranges and byte budget: %s\n", ranges ? "OK" : "FAILED");

    // A legacy TNameEntryArray: chunk 0 holds pointers to FNameEntry.
    const uintptr_t legacyData = 0x500000, legacyHeap = 0x600000;
    std::vector<uint8_t> legacyDataMemory(0x1000, 0), legacyHeapMemory(0x1000, 0);
    put64(legacyDataMemory, 0x40, legacyHeap);                 // the array: chunk 0
    put64(legacyHeapMemory, 0, legacyHeap + 0x100);            // entry 0
    put64(legacyHeapMemory, 8, legacyHeap + 0x200);            // entry 1
    std::memcpy(legacyHeapMemory.data() + 0x110, "None", 5);
    std::memcpy(legacyHeapMemory.data() + 0x210, "ByteProperty", 13);
    put64(legacyHeapMemory, 16, legacyHeap + 0x300);           // entry 2: /Script/CoreUObject
    std::memcpy(legacyHeapMemory.data() + 0x310, "/Script/CoreUObject", 20);
    put64(legacyHeapMemory, 24, legacyHeap + 0x400);           // entry 3: Package
    std::memcpy(legacyHeapMemory.data() + 0x410, "Package", 8);
    // Objects at legacyHeap + 0x800 (two: the package and its class).
    put64(legacyHeapMemory, 0x800 + 0x10, legacyHeap + 0x840);
    put32(legacyHeapMemory, 0x800 + 0x18, 2);
    put64(legacyHeapMemory, 0x840 + 0x10, legacyHeap + 0x840);
    put32(legacyHeapMemory, 0x840 + 0x18, 3);
    put64(legacyHeapMemory, 0x840 + 0x20, legacyHeap + 0x800);
    put64(legacyHeapMemory, 0xA00, legacyHeap + 0x800);        // items
    put64(legacyHeapMemory, 0xA18, legacyHeap + 0x840);
    put64(legacyHeapMemory, 0xB00, legacyHeap + 0xA00);        // chunk table
    put64(legacyDataMemory, 0x400 + 0x10, legacyHeap + 0xB00);
    put32(legacyDataMemory, 0x400 + 0x20, 2);
    put32(legacyDataMemory, 0x400 + 0x24, 2);
    FakeProcessHandle legacyProc({segment(legacyData, legacyDataMemory), segment(legacyHeap, legacyHeapMemory)}, {});
    auto legacyFound = ce::findUnrealGlobals(legacyProc);
    bool legacy = legacyFound && legacyFound->names == legacyData + 0x40 && legacyFound->objects == legacyData + 0x400 &&
                  legacyFound->layout.names == ce::UnrealNameTable::NameArray;
    printf("  TNameEntryArray (before UE 4.23) and its objects: %s\n", legacy ? "OK" : "FAILED");

    // Before UE 4.20 the objects are one flat array (FFixedUObjectArray), and
    // Days Gone (a modified 4.11) keeps the entry's text two bytes further
    // and 16-byte items: found on the running game.
    const uintptr_t flatData = 0x700000, flatHeap = 0x800000;
    std::vector<uint8_t> flatDataMemory(0x1000, 0), flatHeapMemory(0x1000, 0);
    put64(flatDataMemory, 0x40, flatHeap);                     // the array: chunk 0
    put64(flatHeapMemory, 0, flatHeap + 0x100);
    put64(flatHeapMemory, 8, flatHeap + 0x200);
    std::memcpy(flatHeapMemory.data() + 0x112, "None", 5);
    std::memcpy(flatHeapMemory.data() + 0x212, "ByteProperty", 13);
    put64(flatHeapMemory, 16, flatHeap + 0x300);
    std::memcpy(flatHeapMemory.data() + 0x312, "/Script/CoreUObject", 20);
    put64(flatHeapMemory, 24, flatHeap + 0x400);
    std::memcpy(flatHeapMemory.data() + 0x412, "Package", 8);
    put64(flatHeapMemory, 0x800 + 0x10, flatHeap + 0x840);     // the package, its class the next object
    put32(flatHeapMemory, 0x800 + 0x18, 2);
    put64(flatHeapMemory, 0x840 + 0x10, flatHeap + 0x840);
    put32(flatHeapMemory, 0x840 + 0x18, 3);
    put64(flatHeapMemory, 0x840 + 0x20, flatHeap + 0x800);
    put64(flatHeapMemory, 0xA00, flatHeap + 0x800);            // items, 16 bytes each
    put64(flatHeapMemory, 0xA10, flatHeap + 0x840);
    put64(flatDataMemory, 0x400 + 0x10, flatHeap + 0xA00);     // Objects, then MaxElements and NumElements
    put32(flatDataMemory, 0x400 + 0x18, 2);
    put32(flatDataMemory, 0x400 + 0x1C, 2);
    FakeProcessHandle flatProc({segment(flatData, flatDataMemory), segment(flatHeap, flatHeapMemory)}, {});
    auto flatFound = ce::findUnrealGlobals(flatProc);
    bool flat = flatFound && flatFound->names == flatData + 0x40 && flatFound->objects == flatData + 0x400 &&
                flatFound->layout.objectsFlat && flatFound->layout.objectItemSize == 0x10 &&
                flatFound->layout.arrayEntryText == 0x12;
    if (flat) {
        ce::UnrealReader reader(flatProc, flatFound->names, flatFound->objects, flatFound->layout);
        auto second = reader.objectAt(1);
        auto object = second ? reader.object(*second) : std::nullopt;
        flat = object && object->name == "Package";
        // A search by name walks the same flat array (Ace Combat 7, 4.18,
        // found nothing by name before).
        auto byName = reader.findObjects("Package", 4);
        flat = flat && byName.size() == 1 && byName[0].address == *second;
    }
    printf("  a flat object array (before UE 4.20) with 16-byte items and shifted name text, found by name: %s\n", flat ? "OK" : "FAILED");

    // UE 4.22 as shipped (Remnant: From the Ashes): the game module holds
    // only a pointer to the array, which FName::GetNames allocated on the
    // heap. Searching the module alone must still find it, so the slow
    // search of all writable memory is not needed.
    const uintptr_t module22 = 0x540000, heap22 = 0x580000;
    std::vector<uint8_t> module22Memory(0x1000, 0), heap22Memory(0x100, 0);
    put64(module22Memory, 0x80, heap22 + 0x40);               // GNames: TNameEntryArray*
    put64(heap22Memory, 0x40, legacyHeap);                     // the array on the heap: chunk 0
    std::memcpy(module22Memory.data() + 0x400, legacyDataMemory.data() + 0x400, 0x28);   // GUObjectArray in the module
    FakeProcessHandle proc22({segment(module22, module22Memory), segment(heap22, heap22Memory),
                              segment(legacyHeap, legacyHeapMemory)}, {});
    ce::UnrealFindOptions moduleOnly;
    moduleOnly.ranges = {{module22, module22 + 0x1000}};
    auto found22 = ce::findUnrealGlobals(proc22, moduleOnly);
    bool pointer22 = found22 && found22->names == heap22 + 0x40 && found22->objects == module22 + 0x400 &&
                     found22->layout.names == ce::UnrealNameTable::NameArray && found22->objectCount == 2;
    printf("  UE 4.22: a pointer to the TNameEntryArray in the game module: %s\n", pointer22 ? "OK" : "FAILED");

    // Remnant: From the Ashes packs FNameEntry as { HashNext; int32 Index;
    // text }: the index (shifted, bit 0 wide) at 8 and the text at 0xC.
    std::vector<uint8_t> packedHeap = legacyHeapMemory;
    const std::pair<uint32_t, const char*> packedNames[] = {{0x100, "None"}, {0x200, "ByteProperty"},
                                                             {0x300, "/Script/CoreUObject"}, {0x400, "Package"}};
    for (size_t k = 0; k < 4; ++k) {
        const auto [at, text] = packedNames[k];
        std::fill(packedHeap.begin() + at, packedHeap.begin() + at + 0x40, 0);
        put32(packedHeap, at + 8, static_cast<uint32_t>(k * 2));
        std::memcpy(packedHeap.data() + at + 0xC, text, std::strlen(text) + 1);
    }
    FakeProcessHandle procPacked({segment(module22, module22Memory), segment(heap22, heap22Memory),
                                  segment(legacyHeap, packedHeap)}, {});
    auto foundPacked = ce::findUnrealGlobals(procPacked, moduleOnly);
    bool packed = foundPacked && foundPacked->names == heap22 + 0x40 && foundPacked->layout.arrayEntryText == 0xC &&
                  foundPacked->layout.arrayEntryIndex == 8;
    if (packed) {
        ce::UnrealReader packedReader(procPacked, foundPacked->names, foundPacked->objects, foundPacked->layout);
        packed = packedReader.name(0).value_or("") == "None" && packedReader.name(3).value_or("") == "Package";
    }
    printf("  UE 4.22 FNameEntry with HashNext first (text at 0xC), found and read: %s\n", packed ? "OK" : "FAILED");

    // Properties before UE 4.25: UProperty objects in UStruct::Children
    // (nameArray layout: Children at 0x38, UField::Next at 0x28), mixed with
    // a function, in a second heap at 0x700000.
    const uintptr_t old = 0x700000;
    std::vector<uint8_t> oldMemory(0x1000, 0);
    auto legacyName = [&](int index, const char* text) {
        put64(legacyHeapMemory, index * 8, legacyHeap + 0x480 + index * 0x30);
        std::memcpy(legacyHeapMemory.data() + 0x480 + index * 0x30 + 0x10, text, std::strlen(text) + 1);
    };
    legacyName(4, "Function"); legacyName(5, "FloatProperty"); legacyName(6, "IntProperty");
    legacyName(7, "Pawn"); legacyName(8, "Health"); legacyName(9, "Fire"); legacyName(10, "Ammo"); legacyName(11, "Actor");
    auto uobject = [&](size_t at, uintptr_t cls, uint32_t name) {
        put64(oldMemory, at + 0x10, cls);
        put32(oldMemory, at + 0x18, name);
    };
    uobject(0x000, 0, 4);  // the Function, FloatProperty and IntProperty classes
    uobject(0x040, 0, 5);
    uobject(0x080, 0, 6);
    uobject(0x100, 0, 7);  // Pawn: SuperStruct Actor, Children Health, Fire (a function), Ammo
    put64(oldMemory, 0x100 + 0x30, old + 0x180);
    put64(oldMemory, 0x100 + 0x38, old + 0x200);
    uobject(0x180, 0, 11); // Actor: no SuperStruct, Children Health again (a cycle across structs stops)
    put64(oldMemory, 0x180 + 0x38, old + 0x200);
    uobject(0x200, old + 0x040, 8);
    put64(oldMemory, 0x200 + 0x28, old + 0x280);
    put32(oldMemory, 0x200 + 0x30, 1); put32(oldMemory, 0x200 + 0x34, 4); put32(oldMemory, 0x200 + 0x44, 0x3A0);
    uobject(0x280, old + 0x000, 9);
    put64(oldMemory, 0x280 + 0x28, old + 0x300);
    uobject(0x300, old + 0x080, 10);
    put32(oldMemory, 0x300 + 0x30, 2); put32(oldMemory, 0x300 + 0x34, 4); put32(oldMemory, 0x300 + 0x44, 0x3A4);
    FakeProcessHandle oldProc({segment(legacyData, legacyDataMemory), segment(legacyHeap, legacyHeapMemory),
                               segment(old, oldMemory)}, {});
    ce::UnrealReader oldReader(oldProc, legacyData + 0x40, legacyData + 0x400, ce::UnrealLayout::nameArray());
    auto oldProps = oldReader.properties(old + 0x100);
    bool oldOk = oldProps.size() == 2 && oldProps[0].name == "Health" && oldProps[0].type == "FloatProperty" &&
                 oldProps[0].owner == "Pawn" && oldProps[0].offset == 0x3A0 && oldProps[1].name == "Ammo" &&
                 oldProps[1].type == "IntProperty" && oldProps[1].arrayDim == 2 && oldProps[1].elementSize == 4;
    printf("  properties before UE 4.25: UProperty objects in Children, functions skipped: %s\n", oldOk ? "OK" : "FAILED");

    // The engine's branch string, in UTF-16, near the end of a region; a
    // stray "++U" and a range without the string give nothing.
    std::vector<uint8_t> rdata(0x3000, 0);
    const char16_t branch[] = u"++UE4+Release-4.27";
    std::memcpy(rdata.data() + 0x1FF8, branch, sizeof(branch));
    std::memcpy(rdata.data() + 0x100, u"++U", 6);      // a stray start without the rest
    FakeProcessHandle versioned({segment(0x800000, rdata, MemProt::Read)}, {});
    auto version = ce::unrealEngineVersion(versioned, {{0x800000, 0x803000}});
    bool engine = version && *version == "++UE4+Release-4.27" &&
                  !ce::unrealEngineVersion(versioned, {{0x800000, 0x801000}}) &&
                  !ce::unrealEngineVersion(proc, {{data, data + 0x2000}});
    printf("  the engine's branch string from the game module: %s\n", engine ? "OK" : "FAILED");

    FakeProcessHandle empty({segment(data, std::vector<uint8_t>(0x1000, 0))}, {});
    bool nothing = !ce::findUnrealGlobals(empty);
    printf("  a process without Unreal tables: nothing found: %s\n", nothing ? "OK" : "FAILED");

    // GPU memory (a D3D12 game's mapped buffers under Proton): pointers into
    // it are not followed and it is not searched. Reading it made the driver
    // fault buffers in and crashed Clair Obscur: Expedition 33.
    struct CountingProcess : FakeProcessHandle {
        using FakeProcessHandle::FakeProcessHandle;
        uintptr_t deviceBegin = 0, deviceEnd = 0;
        int deviceReads = 0;
        Result<size_t> read(uintptr_t address, void* buffer, size_t size) override {
            if (address < deviceEnd && address + size > deviceBegin) ++deviceReads;
            return FakeProcessHandle::read(address, buffer, size);
        }
    };
    const uintptr_t gpu = 0x500000;
    std::vector<uint8_t> gpuData = dataMemory;
    for (int i = 0; i < 16; ++i) put64(gpuData, 0x300 + i * 8, gpu + i * 0x100);
    std::vector<uint8_t> gpuMemory(0x2000, 0);
    put64(gpuMemory, 0x10, block);   // looks like an FNamePool there too
    FakeProcessHandle::Segment device{{gpu, gpuMemory.size(), MemProt::ReadWrite, MemType::Mapped, MemState::Committed,
                                       "/dev/dri/renderD128"}, gpuMemory};
    CountingProcess withGpu({segment(data, gpuData), segment(block, blockMemory), segment(heap, heapMemory), device}, {});
    withGpu.deviceBegin = gpu;
    withGpu.deviceEnd = gpu + gpuMemory.size();
    auto gpuFound = ce::findUnrealGlobals(withGpu);
    bool gpuSkipped = gpuFound && gpuFound->names == pool && gpuFound->objects == array && withGpu.deviceReads == 0;
    printf("  GPU memory is never read, by the search or through a pointer: %s\n", gpuSkipped ? "OK" : "FAILED");
}

// UStruct layouts by engine era (analysis/unreal_finder refineUnrealLayout):
// Class Struct's SuperStruct (Class Field) at 0x40 or 0x30 tells whether
// FStructBaseChain is there (4.22+), and Class Actor's ChildProperties
// whether properties are FFields (4.25+). A game that cannot tell falls back
// to its engine branch string.
void test_unreal_layout() {
    printf("\n── Test: Unreal UStruct layout by engine era ──\n");
    auto put64 = [](std::vector<uint8_t>& memory, size_t at, uint64_t value) { std::memcpy(memory.data() + at, &value, 8); };
    auto put32 = [](std::vector<uint8_t>& memory, size_t at, uint32_t value) { std::memcpy(memory.data() + at, &value, 4); };
    auto put16 = [](std::vector<uint8_t>& memory, size_t at, uint16_t value) { std::memcpy(memory.data() + at, &value, 2); };
    auto region = [](uintptr_t base, std::vector<uint8_t> data) {
        return FakeProcessHandle::Segment{{base, data.size(), MemProt::ReadWrite, MemType::Private, MemState::Committed, ""}, std::move(data)};
    };
    const uintptr_t pool = 0x10000, block = 0x20000;
    std::vector<uint8_t> poolMemory(0x100, 0), blockMemory(0x400, 0);
    put64(poolMemory, 0x10, block);
    size_t cursor = 0;
    auto addName = [&](const std::string& text) {
        cursor = (cursor + 1) & ~size_t(1);
        const uint32_t index = static_cast<uint32_t>(cursor / 2);
        put16(blockMemory, cursor, static_cast<uint16_t>(text.size() << 6));
        std::memcpy(blockMemory.data() + cursor + 2, text.data(), text.size());
        cursor += 2 + text.size();
        return index;
    };
    const uint32_t nNone = addName("None"), nPackage = addName("Package"), nClass = addName("Class");
    const uint32_t nCore = addName("/Script/CoreUObject"), nEngine = addName("/Script/Engine");
    const uint32_t nField = addName("Field"), nStruct = addName("Struct"), nActor = addName("Actor");
    const uint32_t nFloat = addName("FloatProperty"), nHealth = addName("Health");
    (void)nNone;

    // Objects 0x100 apart at 0x40000; FUObjectArray at 0x30000.
    const uintptr_t objects = 0x40000, array = 0x30000, table = 0x31000, items = 0x32000;
    const uintptr_t field = 0x50000, fieldClass = 0x51000;
    auto build = [&](uint32_t super, bool fieldProperties, bool withStruct, bool slim = false) {
        std::vector<uint8_t> objectMemory(0x100 * 8, 0), arrayMemory(0x100, 0), tableMemory(0x100, 0), itemMemory(0x18 * 8, 0);
        auto object = [&](int i, int cls, uint32_t name, int outer) {
            put64(objectMemory, i * 0x100 + 0x10, objects + cls * 0x100);
            put32(objectMemory, i * 0x100 + 0x18, name);
            put64(objectMemory, i * 0x100 + 0x20, outer < 0 ? 0 : objects + outer * 0x100);
        };
        object(0, 2, nCore, -1);
        object(1, 1, nClass, 0);
        object(2, 1, nPackage, 0);
        object(3, 1, nField, 0);
        object(4, 1, withStruct ? nStruct : nPackage + 0, 0);   // without it: a second "Package" class
        object(5, 2, nEngine, -1);
        object(6, 1, nActor, 5);
        put64(objectMemory, 4 * 0x100 + super, objects + 3 * 0x100);          // Struct's SuperStruct: Field
        if (fieldProperties) put64(objectMemory, 6 * 0x100 + super + 0x10, field);
        else { put32(objectMemory, 6 * 0x100 + super + 0x10, 0x220); put32(objectMemory, 6 * 0x100 + super + 0x14, 8); }
        put64(arrayMemory, 0x10, table);
        put32(arrayMemory, 0x20, 8);
        put32(arrayMemory, 0x24, 7);
        put64(tableMemory, 0, items);
        for (int i = 0; i < 7; ++i) put64(itemMemory, i * 0x18, objects + i * 0x100);
        std::vector<uint8_t> fieldMemory(0x80, 0), classMemory(0x40, 0);
        put64(fieldMemory, 0x08, fieldClass);
        // Owner: Actor. Slim: one pointer tagged with bit 0, NamePrivate 8 bytes earlier.
        put64(fieldMemory, 0x10, objects + 6 * 0x100 + (slim ? 1 : 0));
        if (!slim) put64(fieldMemory, 0x18, 1);   // bIsUObject
        put32(fieldMemory, slim ? 0x20 : 0x28, nHealth);
        if (slim) put32(fieldMemory, 0x28, 0x45);   // FlagsPrivate where the old name was
        put32(classMemory, 0, nFloat);
        return std::vector<FakeProcessHandle::Segment>{region(pool, poolMemory), region(block, blockMemory),
            region(objects, objectMemory), region(array, arrayMemory), region(table, tableMemory), region(items, itemMemory),
            region(field, fieldMemory), region(fieldClass, classMemory)};
    };
    bool eraKept = true;
    auto refine = [&](uint32_t super, bool fieldProperties, bool withStruct, std::optional<std::string> version,
                      ce::UnrealLayout start = ce::UnrealLayout::namePool(), bool slim = false) {
        FakeProcessHandle proc(build(super, fieldProperties, withStruct, slim), {});
        ce::UnrealGlobals globals{pool, array, start, 7};
        auto era = ce::refineUnrealLayout(proc, globals, version);
        if (globals.layoutEra != era.value_or("")) eraKept = false;   // the GUI shows globals.layoutEra
        return std::make_pair(globals.layout, era);
    };
    auto [ue5, ue5Era] = refine(0x40, true, true, std::nullopt);
    auto [ue423, ue423Era] = refine(0x40, false, true, std::nullopt);
    auto [ue421, ue421Era] = refine(0x30, false, true, std::nullopt);
    bool detected = ue5.structSuper == 0x40 && ue5.childProperties && ue5.structChildProperties == 0x50 &&
                    ue423.structSuper == 0x40 && !ue423.childProperties && ue423.structChildren == 0x48 &&
                    ue421.structSuper == 0x30 && !ue421.childProperties && ue421.structChildren == 0x38 &&
                    ue423Era && *ue423Era == "UE 4.22 to 4.24 UStruct, UProperty" && eraKept;
    printf("  4.25+ FProperty, 4.22 to 4.24 and older UStruct told apart from the game: %s\n", detected ? "OK" : "FAILED");

    // Newer UE 5 (Clair Obscur: Expedition 33): FField::Owner is one tagged
    // pointer, so NamePrivate is at 0x20 and FProperty's fields 8 bytes down.
    // Found with Class Struct, from the branch string, and with neither.
    auto [slim, slimEra] = refine(0x40, true, true, std::nullopt, ce::UnrealLayout::namePool(), true);
    auto [slimByVersion, slimVersionEra] = refine(0x40, true, false, std::string("++UE5+Release-5.4"), ce::UnrealLayout::namePool(), true);
    auto [slimAlone, slimAloneEra] = refine(0x40, true, false, std::nullopt, ce::UnrealLayout::namePool(), true);
    auto slimOk = [](const ce::UnrealLayout& l) {
        return l.childProperties && l.slimFieldOwner && l.fieldNext == 0x18 && l.fieldName == 0x20 &&
               l.propertyArrayDim == 0x30 && l.propertyOffset == 0x44 && l.propertyTarget == 0x70;
    };
    bool slimDetected = slimOk(slim) && slimOk(slimByVersion) && slimOk(slimAlone) && !ue5.slimFieldOwner &&
                        ue5.fieldName == 0x28 && slimEra && *slimEra == "UE 5 UStruct, FProperty (tagged FField owner)" &&
                        slimVersionEra && slimAloneEra && eraKept;
    printf("  newer UE 5 tagged FField owner (fields 8 bytes down) told from the game: %s\n", slimDetected ? "OK" : "FAILED");

    auto [byVersion, versionEra] = refine(0x30, false, false, std::string("++UE4+Release-4.22"));
    auto [unknown, unknownEra] = refine(0x30, false, false, std::nullopt);
    bool fallback = versionEra && byVersion.structSuper == 0x40 && !byVersion.childProperties &&
                    !unknownEra && unknown.structSuper == 0x40 && unknown.childProperties;
    printf("  without Class Struct the branch string decides, and nothing changes without one: %s\n", fallback ? "OK" : "FAILED");

    auto v1 = ce::parseUnrealVersion("++UE4+Release-4.22"), v2 = ce::parseUnrealVersion("++UE5+Release-5.3-CL-29314046");
    auto l20 = ce::UnrealLayout::forVersion(4, 20), l24 = ce::UnrealLayout::forVersion(4, 24), l27 = ce::UnrealLayout::forVersion(4, 27);
    bool versions = v1 && *v1 == std::make_pair(4, 22) && v2 && *v2 == std::make_pair(5, 3) &&
                    !ce::parseUnrealVersion("++Fortnite+Main") && !ce::parseUnrealVersion("") &&
                    l20.names == ce::UnrealNameTable::NameArray && l20.structSuper == 0x30 &&
                    l24.names == ce::UnrealNameTable::NamePool && l24.structSuper == 0x40 && !l24.childProperties &&
                    l27.childProperties;
    printf("  engine branch strings and the layout of each version: %s\n", versions ? "OK" : "FAILED");
}

// A pointer record after a game update (scanner/pointer_repair): the old
// [[game+0x100]+0x20]+8 no longer reads; in the new version the same chain
// starts at game+0x180. Decoys: the same chain far away, a closer one whose
// value is wrong, and one that breaks after the first step.
void test_pointer_repair() {
    printf("\n── Test: pointer records repaired after a game update ──\n");
    const uintptr_t G = 0x400000;
    ce::PointerMap current;
    current.setModules({{G, 0x100000, "game", "/tmp/game", true}});
    current.setEntries({
        {0x900000, G + 0x180}, {0x910000, 0x900020},     // the real one: game+0x180 -> 0x910008
        {0x920000, G + 0x5000}, {0x930000, 0x920020},    // same chain, far away -> 0x930008
        {0x950000, G + 0x90}, {0x960000, 0x950020},      // closer, wrong value -> 0x960008
        {0x940000, G + 0x110},                           // breaks: nothing at 0x940020
    });
    // Another run of the new version, where the value was at 0x7a0008.
    ce::PointerMap session;
    session.setModules({{G, 0x100000, "game", "/tmp/game", true}});
    session.setEntries({{0x790000, G + 0x180}, {0x7a0000, 0x790020}, {0x7b0000, G + 0x5000}, {0x7c0000, 0x7b0020}});

    ce::PointerPath broken{"game", G, 0x100, {0x20, 0x8}};
    ce::PointerRepairOptions options;
    options.plausible = [](uintptr_t address) { return address == 0x910008 || address == 0x930008; };
    auto found = ce::findShiftedPointerPaths(current, broken, {{&session, 0x7a0008}}, options);
    bool ranked = found.size() == 3 &&
                  found[0].path.baseOffset == 0x180 && found[0].address == 0x910008 && found[0].plausible &&
                  found[0].sessions == 1 && found[0].baseShift == 0x80 &&
                  found[1].path.baseOffset == 0x5000 && found[1].plausible && found[1].sessions == 0 &&
                  found[2].path.baseOffset == 0x90 && !found[2].plausible && found[2].baseShift == -0x70 &&
                  found[0].path.offsets == broken.offsets;
    printf("  candidates keep the offsets; plausible, then saved sessions, then nearest: %s\n", ranked ? "OK" : "FAILED");

    options.window = 0x1000;
    auto near = ce::findShiftedPointerPaths(current, broken, {}, options);
    options.plausible = nullptr;
    auto blind = ce::findShiftedPointerPaths(current, broken, {}, options);
    bool window = near.size() == 2 && near[0].path.baseOffset == 0x180 &&
                  blind.size() == 2 && blind[0].path.baseOffset == 0x90;   // without a value check: nearest first
    printf("  the window limits the search; without a value check the nearest comes first: %s\n", window ? "OK" : "FAILED");

    ce::PointerPath plain{"game", G, 0x100, {}}, elsewhere{"other", 0, 0x100, {0x20}};
    options.maxCandidates = 1;
    bool limits = ce::findShiftedPointerPaths(current, plain).empty() &&
                  ce::findShiftedPointerPaths(current, elsewhere).empty() &&
                  ce::findShiftedPointerPaths(current, broken, {}, options).size() == 1;
    printf("  no candidates for a plain address or an unknown module; maxCandidates holds: %s\n", limits ? "OK" : "FAILED");

    // A record's address back to a path: the form toString writes and CE's.
    auto parsed = ce::pointerPathFromExpression("[[game.exe+1A0]+0x20]-0x8");
    auto quoted = ce::pointerPathFromExpression(" [ \"Game Name.exe\"+0x10 ] ");
    auto bare = ce::pointerPathFromExpression("[[libgame.so+abc]]+ff");
    ce::PointerPath round{"libstdc++.so.6", 0, 0x123, {0x10, -0x20, 0}};
    auto again = ce::pointerPathFromExpression(round.toString());
    bool parse = parsed && parsed->module == "game.exe" && parsed->baseOffset == 0x1A0 &&
                 parsed->offsets == std::vector<int32_t>{0x20, -0x8} &&
                 quoted && quoted->module == "Game Name.exe" && quoted->offsets == std::vector<int32_t>{0} &&
                 bare && bare->offsets == std::vector<int32_t>{0, 0xff} &&
                 again && again->module == round.module && again->baseOffset == 0x123 && again->offsets == round.offsets &&
                 !ce::pointerPathFromExpression("game.exe+10") && !ce::pointerPathFromExpression("[game.exe+10") &&
                 !ce::pointerPathFromExpression("[player]+10") && !ce::pointerPathFromExpression("[game.exe+10]+zz") &&
                 !ce::pointerPathFromExpression("[game.exe+10]+100000000");
    printf("  a record's pointer path parsed back from its address: %s\n", parse ? "OK" : "FAILED");
}

// REDengine 4 at run time (analysis/red4_types): a class record found by
// the hash of its name and accepted by the field names in its property
// list; the offsets come from the game's records.
void test_red4_types() {
    printf("\n── Test: REDengine 4 field offsets from a running game ──\n");
    ce::RedscriptBundle bundle;
    ce::RedscriptClass base, player, bare;
    base.name = "gamePuppet";
    base.fields = {{"m_native", "Float", true}, {"m_slot", "Int32", true}};
    player.name = "PlayerPuppet";
    player.base = "gamePuppet";
    player.fields = {{"m_health", "Float", false}, {"m_vehicle", "wref:VehicleObject", false}, {"m_gold", "Int32", false}};
    bare.name = "Empty";
    bundle.classes = {base, player, bare};
    const bool hashOk = ce::red4NameHash("PlayerPuppet") == 0xCEBECAE898E55B86ull && ce::red4NameHash("") == 0xCBF29CE484222325ull;
    printf("  a name's hash is the engine's (FNV-1a, 64 bits): %s\n", hashOk ? "OK" : "FAILED");

    const uintptr_t heap = 0x7f0000100000ull, program = 0x140000000ull;
    std::vector<uint8_t> memory(0x4000, 0);
    auto put64 = [&](size_t at, uint64_t value) { std::memcpy(memory.data() + at, &value, 8); };
    auto put32 = [&](size_t at, uint32_t value) { std::memcpy(memory.data() + at, &value, 4); };
    // A class record: vtable, ..., parent +0x10, name +0x18, properties +0x28 (pointer, capacity, size).
    auto classRecord = [&](size_t at, const char* name, size_t list, uint32_t count) {
        put64(at, program + 0x2000);
        put64(at + 0x18, ce::red4NameHash(name));
        put64(at + 0x20, ce::red4NameHash(name));
        put64(at + 0x28, heap + list);
        put32(at + 0x30, count + 4);
        put32(at + 0x34, count);
    };
    // A property record: type +0, name +8, group +0x10, parent +0x18, offset +0x20.
    auto property = [&](size_t at, const char* name, uint32_t offset) {
        put64(at, heap + 0x3000);
        put64(at + 8, ce::red4NameHash(name));
        put32(at + 0x20, offset);
    };
    classRecord(0x100, "PlayerPuppet", 0x800, 4);
    for (size_t i = 0; i < 4; ++i) put64(0x800 + i * 8, heap + 0x1000 + i * 0x40);
    // The running game names a script field without its "m_" (as read from
    // Cyberpunk 2077 on 30 November 2026); a name kept whole is taken too.
    property(0x1000, "vehicle", 0x2C8);
    property(0x1040, "m_health", 0x2C0);
    property(0x1080, "unknownToScripts", 0x2D8);
    property(0x10C0, "gold", 0x2D0);
    put64(0x110, heap + 0x300);   // the class's base
    // A second record with the base's name and fields that the class does not point to: not taken.
    classRecord(0x3800, "gamePuppet", 0x3900, 2);
    for (size_t i = 0; i < 2; ++i) put64(0x3900 + i * 8, heap + 0x3A00 + i * 0x40);
    property(0x3A00, "m_native", 0x1040);
    property(0x3A40, "m_slot", 0x1048);
    classRecord(0x300, "gamePuppet", 0x900, 2);
    for (size_t i = 0; i < 2; ++i) put64(0x900 + i * 8, heap + 0x1400 + i * 0x40);
    property(0x1400, "m_native", 0x40);
    property(0x1440, "m_slot", 0x48);
    // The class's name elsewhere, without a list beside it: not the record.
    put64(0x2000, ce::red4NameHash("PlayerPuppet"));
    put64(0x2100, ce::red4NameHash("PlayerPuppet"));
    put64(0x2110, heap + 0x2200);   // a pointer to something that is not a list of properties
    // Two objects of the class: each holds the class record's address.
    put64(0x2830, heap + 0x100);
    put64(0x2930, heap + 0x100);
    put64(0x2800, program + 0x5000);   // each begins with its vtable in the game's program
    put64(0x2900, program + 0x5000);
    put64(0x2818, program + 0x6000);   // one object has another pointer into the program nearer the class pointer
    put64(0x2808, heap + 0x2800);      // the live one points to itself; the other is the class's default object
    put64(0x2838, heap + 0x3400);      // its value holder, with the script fields
    put64(0x2938, heap + 0x3800);
    { const float health = 87.5f; std::memcpy(memory.data() + 0x3400 + 0x2C0, &health, 4); }
    put64(0x2B33, heap + 0x100);       // the class's address off an 8-byte boundary (script code)
    put64(0x2B03, program + 0x5000);
    put64(0x2A30, heap + 0x100);       // the class's address in a place that is not an object
    auto processOf = [&](const std::vector<uint8_t>& bytes) {
        return FakeProcessHandle({FakeProcessHandle::Segment{{heap, bytes.size(), MemProt::ReadWrite, MemType::Private, MemState::Committed, ""}, bytes}}, {});
    };
    {
        auto game = processOf(memory);
        const auto layout = ce::readRed4ClassLayout(game, bundle, "playerpuppet");
        const bool found = layout && layout->name == "PlayerPuppet" && layout->nameAddress == heap + 0x118 && layout->classAddress == heap + 0x100 &&
                           layout->properties == heap + 0x800 && layout->propertyCount == 4 && layout->namedByScripts == 3 &&
                           layout->nameSlot == 8 && layout->offsetSlot == 0x20 && layout->basesNotFound.empty() && layout->fields.size() == 6;
        printf("  the class record is the one with its fields beside it, not another use of the name: %s\n", found ? "OK" : "FAILED");
        const auto& f = layout ? layout->fields : std::vector<ce::Red4Field>{};
        const bool fieldsOk = f.size() == 6 && f[0].name == "m_native" && f[0].offset == 0x40 && f[0].owner == "gamePuppet" && f[0].type == "Float" &&
                              f[1].name == "m_slot" && f[1].offset == 0x48 && f[2].name == "m_health" && f[2].offset == 0x2C0 && f[2].owner == "PlayerPuppet" &&
                              f[3].name == "m_vehicle" && f[3].offset == 0x2C8 && f[3].type == "wref:VehicleObject" && f[3].record == heap + 0x1000 &&
                              f[4].name == "m_gold" && f[4].offset == 0x2D0 && f[5].name.rfind("#", 0) == 0 && f[5].type.empty() && f[5].offset == 0x2D8;
        printf("  fields by offset, the base class's too, a property the scripts do not name by its hash: %s\n", fieldsOk ? "OK" : "FAILED");
        if (!found || !fieldsOk) {
            if (!layout) printf("    %s\n", layout.error().c_str());
            for (const auto& each : f) printf("    +%x %s %s (%s)\n", each.offset, each.name.c_str(), each.type.c_str(), each.owner.c_str());
        }
        const auto own = ce::readRed4ClassLayout(game, bundle, "PlayerPuppet", false);
        const auto references = layout ? ce::findRed4ClassReferences(game, layout->classAddress) : std::vector<uintptr_t>{};
        const std::vector<std::pair<uintptr_t, uintptr_t>> image = {{program, program + 0x100000}};
        const auto objects = ce::findRed4Objects(game, heap + 0x100, image);
        float health = 0;
        const bool objectsOk = objects.classSlot == 0x30 && objects.objects.size() == 2 && objects.places >= 3 &&
                               objects.objects[0].address == heap + 0x2800 && objects.objects[0].live && objects.objects[0].holder == heap + 0x3400 &&
                               objects.objects[1].address == heap + 0x2900 && !objects.objects[1].live && objects.objects[1].holder == heap + 0x3800 &&
                               ce::red4FieldAddress(objects.objects[0], 0x2C0) == heap + 0x3400 + 0x2C0 &&
                               game.read(ce::red4FieldAddress(objects.objects[0], 0x2C0), &health, 4).value_or(0) == 4 && health == 87.5f &&
                               ce::red4FieldAddress(ce::Red4Object{}, 0x2C0) == 0 &&
                               ce::findRed4Objects(game, heap + 0x100, {}).objects.empty() && ce::findRed4Objects(game, heap + 0x300, image).objects.empty() &&
                               ce::findRed4Objects(game, heap + 0x100, image, 1).objects.size() == 1 &&
                               ce::findRed4Objects(game, heap + 0x100, image, 1).objects[0].live;
        printf("  the class's objects: a program vtable 0x30 before the record, the live one pointing to itself, fields in its value holder: %s\n",
               objectsOk ? "OK" : "FAILED");
        if (!objectsOk) { printf("    slot=%x places=%zu", objects.classSlot, objects.places); for (const auto& o : objects.objects) printf(" %lx(%d,%lx)", (unsigned long)o.address, o.live, (unsigned long)o.holder); printf("\n"); }
        g_test_failures += objectsOk ? 0 : 1;
        {
            // The same words on a thread's stack (a frame with a return
            // address next to the class's address) are no object.
            FakeProcessHandle stack({FakeProcessHandle::Segment{{heap, memory.size(), MemProt::ReadWrite, MemType::Private, MemState::Committed, "[stack]"}, memory}}, {});
            const bool none = ce::findRed4Objects(stack, heap + 0x100, image).objects.empty();
            printf("  the class's address on a thread's stack is no object: %s\n", none ? "OK" : "FAILED");
            g_test_failures += none ? 0 : 1;
        }
        const bool restOk = own && own->fields.size() == 4 && references == std::vector<uintptr_t>{heap + 0x2830, heap + 0x2930, heap + 0x2A30} &&
                            ce::findRed4ClassReferences(game, 0).empty() && ce::findRed4ClassReferences(game, heap + 0x100, 1).size() == 1;
        printf("  the class's own fields alone; where objects hold the class's address: %s\n", restOk ? "OK" : "FAILED");
        g_test_failures += (hashOk && found && fieldsOk && restOk) ? 0 : 1;
    }
    {
        // Another layout of the records (name +0x10, offset +0x28), and a list
        // without a sensible count: the slots are found, not assumed.
        std::vector<uint8_t> other(0x4000, 0);
        auto o64 = [&](size_t at, uint64_t value) { std::memcpy(other.data() + at, &value, 8); };
        auto o32 = [&](size_t at, uint32_t value) { std::memcpy(other.data() + at, &value, 4); };
        o64(0x100, program + 0x2000);
        o64(0x130, ce::red4NameHash("PlayerPuppet"));
        o64(0x150, heap + 0x800);
        const char* names[3] = {"m_health", "m_vehicle", "m_gold"};
        for (size_t i = 0; i < 3; ++i) {
            o64(0x800 + i * 8, heap + 0x1000 + i * 0x40);
            o64(0x1000 + i * 0x40, heap + 0x3000);
            o64(0x1000 + i * 0x40 + 0x10, ce::red4NameHash(names[i]));
            o32(0x1000 + i * 0x40 + 0x28, static_cast<uint32_t>(0x300 + i * 8));
        }
        auto game = processOf(other);
        const auto layout = ce::readRed4ClassLayout(game, bundle, "PlayerPuppet");
        const bool movedOk = layout && layout->nameSlot == 0x10 && layout->offsetSlot == 0x28 && layout->propertyCount == 3 &&
                             layout->fields.size() == 3 && layout->fields[0].name == "m_health" && layout->fields[0].offset == 0x300 &&
                             layout->fields[2].name == "m_gold" && layout->fields[2].offset == 0x310 &&
                             layout->basesNotFound == std::vector<std::string>{"gamePuppet"};
        printf("  records laid out another way are still read, a base class that is not there is named: %s\n", movedOk ? "OK" : "FAILED");
        if (!movedOk && layout) printf("    name=%x offset=%x count=%zu fields=%zu\n", layout->nameSlot, layout->offsetSlot, layout->propertyCount, layout->fields.size());
        if (!movedOk && !layout) printf("    %s\n", layout.error().c_str());
        g_test_failures += movedOk ? 0 : 1;
    }
    {
        // A base class without fields between the class and the base that
        // has them: the chain is followed by the records' own pointers.
        ce::RedscriptBundle deep;
        ce::RedscriptClass root, middle, leaf;
        root.name = "Root";
        root.fields = {{"m_a", "Int32", true}, {"m_b", "Int32", true}};
        middle.name = "Middle";
        middle.base = "Root";
        leaf.name = "Leaf";
        leaf.base = "Middle";
        leaf.fields = {{"m_x", "Float", false}, {"m_y", "Float", false}};
        deep.classes = {root, middle, leaf};
        const std::vector<uint8_t> saved = memory;
        std::fill(memory.begin(), memory.end(), 0);
        classRecord(0x100, "Leaf", 0x800, 2);
        put64(0x110, heap + 0x200);
        classRecord(0x200, "Middle", 0, 0);
        put64(0x228, 0);
        put64(0x210, heap + 0x300);
        classRecord(0x300, "Root", 0x900, 2);
        for (size_t i = 0; i < 2; ++i) { put64(0x800 + i * 8, heap + 0x1000 + i * 0x40); put64(0x900 + i * 8, heap + 0x1400 + i * 0x40); }
        property(0x1000, "m_x", 0x50);
        property(0x1040, "m_y", 0x54);
        property(0x1400, "m_a", 0x10);
        property(0x1440, "m_b", 0x14);
        auto game = processOf(memory);
        const auto layout = ce::readRed4ClassLayout(game, deep, "Leaf");
        const bool deepOk = layout && layout->basesNotFound.empty() && layout->fields.size() == 4 && layout->fields[0].name == "m_a" &&
                            layout->fields[0].owner == "Root" && layout->fields[3].name == "m_y" && layout->fields[3].offset == 0x54;
        printf("  a base class without fields does not break the chain to the classes above it: %s\n", deepOk ? "OK" : "FAILED");
        if (!deepOk && layout) for (const auto& each : layout->fields) printf("    +%x %s (%s)\n", each.offset, each.name.c_str(), each.owner.c_str());
        if (!deepOk && !layout) printf("    %s\n", layout.error().c_str());
        g_test_failures += deepOk ? 0 : 1;
        memory = saved;
    }
    {
        // Refusals, each with its reason: the name alone, no name, one field of three, no such class, a class without fields.
        std::vector<uint8_t> alone(0x1000, 0), one = memory;
        const uint64_t hash = ce::red4NameHash("PlayerPuppet");
        std::memcpy(alone.data() + 0x118, &hash, 8);
        std::fill(one.begin() + 0x1040, one.begin() + 0x1100, 0);   // only m_vehicle is left
        auto justName = processOf(alone), nothing = processOf(std::vector<uint8_t>(0x1000, 0)), single = processOf(one), whole = processOf(memory);
        const auto a = ce::readRed4ClassLayout(justName, bundle, "PlayerPuppet"), b = ce::readRed4ClassLayout(nothing, bundle, "PlayerPuppet"),
                   c = ce::readRed4ClassLayout(single, bundle, "PlayerPuppet"), d = ce::readRed4ClassLayout(whole, bundle, "Nobody"),
                   e = ce::readRed4ClassLayout(whole, bundle, "Empty");
        const bool refused = !a && a.error().find("no list of its fields") != std::string::npos && !b && b.error().find("was not found") != std::string::npos &&
                             !c && !d && d.error().find("no class named") != std::string::npos && !e && e.error().find("no fields of its own") != std::string::npos;
        printf("  the name alone, one field of three, no such class and a class without fields are refused with a reason: %s\n", refused ? "OK" : "FAILED");
        g_test_failures += refused ? 0 : 1;
    }
}

// REDengine 4 script bundles (analysis/redscripts): a made-up bundle with
// the real file's layout (checked against Cyberpunk 2077's 9,977 classes):
// a native root class, a script class with a base, fields and a function,
// and what a cut or foreign file gives.
void test_redscripts() {
    printf("\n── Test: REDengine 4 script bundles (class names and fields) ──\n");
    const std::vector<std::string> names = {"", "gamePuppet", "PlayerPuppet", "m_health", "Float", "m_vehicle",
                                            "wref:VehicleObject", "IsPlayer;", "m_native"};
    std::vector<uint8_t> text;
    std::vector<uint32_t> starts;
    for (const auto& name : names) {
        starts.push_back(static_cast<uint32_t>(text.size()));
        text.insert(text.end(), name.begin(), name.end());
        text.push_back(0);
    }
    struct Def { uint32_t name, parent; std::vector<uint8_t> body; uint8_t kind; };
    auto le32 = [](std::vector<uint8_t>& out, uint32_t v) { for (int i = 0; i < 4; ++i) out.push_back(uint8_t(v >> (8 * i))); };
    auto le16 = [](std::vector<uint8_t>& out, uint16_t v) { out.push_back(uint8_t(v)); out.push_back(uint8_t(v >> 8)); };
    auto classBody = [&](uint16_t flags, uint32_t base, const std::vector<uint32_t>& functions, const std::vector<uint32_t>& fields) {
        std::vector<uint8_t> body{0};
        le16(body, flags); le32(body, base);
        if (flags & 0x10) { le32(body, uint32_t(functions.size())); for (uint32_t f : functions) le32(body, f); }
        if (flags & 0x20) { le32(body, uint32_t(fields.size())); for (uint32_t f : fields) le32(body, f); }
        return body;
    };
    auto fieldBody = [&](uint32_t type, uint16_t flags) { std::vector<uint8_t> body{0}; le32(body, type); le16(body, flags); return body; };
    // 0 nothing, 1 gamePuppet (native, one native field), 2 PlayerPuppet, 3 and 4 its fields,
    // 5 Float, 6 wref:VehicleObject, 7 the function, 8 the native field.
    std::vector<Def> defs = {
        {0, 0, {}, 0},
        {1, 0, classBody(0x21, 0, {}, {8}), 1},
        {2, 0, classBody(0x30, 1, {7}, {3, 4}), 1},
        {3, 2, fieldBody(5, 0x400), 8},
        {5, 2, fieldBody(6, 0x400), 8},
        {4, 0, {1}, 0},
        {6, 0, {3}, 0},
        {7, 2, {0, 0, 0}, 5},
        {8, 1, fieldBody(5, 0x401), 8},
    };
    auto build = [&]() {
        std::vector<uint8_t> file(0x74, 0);
        std::memcpy(file.data(), "REDS", 4);
        auto put = [&](size_t at, uint32_t v) { std::memcpy(file.data() + at, &v, 4); };
        put(4, 14); put(0x1C, 7);
        put(0x20, 0x74); put(0x24, uint32_t(text.size()));
        file.insert(file.end(), text.begin(), text.end());
        put(0x2C, uint32_t(file.size())); put(0x30, uint32_t(starts.size()));
        for (uint32_t start : starts) le32(file, start);
        const size_t table = file.size();
        put(0x50, uint32_t(table)); put(0x54, uint32_t(defs.size()));
        file.resize(table + defs.size() * 20, 0);
        for (size_t i = 0; i < defs.size(); ++i) {
            const uint32_t offset = uint32_t(file.size());
            file.insert(file.end(), defs[i].body.begin(), defs[i].body.end());
            auto at = table + i * 20;
            put(at, defs[i].name); put(at + 4, defs[i].parent); put(at + 8, offset); put(at + 12, uint32_t(defs[i].body.size()));
            file[at + 16] = defs[i].kind;
        }
        return file;
    };
    const std::vector<uint8_t> file = build();
    const auto bundle = ce::parseRedscripts(file);
    const ce::RedscriptClass* player = bundle ? ce::findRedscriptClass(*bundle, "playerpuppet") : nullptr;
    const bool classOk = bundle && bundle->classes.size() == 2 && player && player->name == "PlayerPuppet" && player->base == "gamePuppet" &&
                         !player->native && player->functions == std::vector<std::string>{"IsPlayer;"} && player->fields.size() == 2 &&
                         player->fields[0].name == "m_health" && player->fields[0].type == "Float" && !player->fields[0].native &&
                         player->fields[1].name == "m_vehicle" && player->fields[1].type == "wref:VehicleObject";
    printf("  a class with its base, its fields with their types and its function: %s\n", classOk ? "OK" : "FAILED");
    const auto chain = player ? ce::redscriptClassChain(*bundle, *player) : std::vector<const ce::RedscriptClass*>{};
    const bool chainOk = chain.size() == 2 && chain[1]->name == "gamePuppet" && chain[1]->native && chain[1]->fields.size() == 1 &&
                         chain[1]->fields[0].native && chain[1]->fields[0].name == "m_native" && !ce::findRedscriptClass(*bundle, "Nobody");
    printf("  the base classes in order, native classes and fields marked: %s\n", chainOk ? "OK" : "FAILED");
    // What an AI agent gets from rtti_classes on such a game.
    {
        const std::string all = ce::json::dump(ce::redscriptClassesSummary(*bundle, "", 40));
        const std::string one = ce::json::dump(ce::redscriptClassesSummary(*bundle, "playerpuppet", 40));
        const std::string none = ce::json::dump(ce::redscriptClassesSummary(*bundle, "nobody", 40));
        const bool agentOk = all.find("\"likely_player_classes\":[\"PlayerPuppet\"]") != std::string::npos && all.find("\"total\":2") != std::string::npos &&
                             all.find("names and types only") != std::string::npos && all.find("\"fields_of\"") == std::string::npos &&
                             one.find("\"fields_of\":\"PlayerPuppet\"") != std::string::npos && one.find("\"field_count\":3") != std::string::npos &&
                             one.find("\"from\":\"gamePuppet\"") != std::string::npos && one.find("wref:VehicleObject") != std::string::npos &&
                             none.find("\"matching\":0") != std::string::npos;
        ce::Red4ClassLayout read;
        read.name = "PlayerPuppet";
        read.fields = {{"m_native", "Float", "gamePuppet", 0x40, 0}, {"m_health", "Float", "PlayerPuppet", 0x2C0, 0}};
        const std::string placed = ce::json::dump(ce::redscriptClassesSummary(*bundle, "PlayerPuppet", 40, &read));
        const bool placedOk = placed.find("\"offset\":\"0x2C0\"") != std::string::npos && placed.find("\"offset\":\"0x40\"") != std::string::npos &&
                              placed.find("\"from\":\"gamePuppet\"") != std::string::npos && placed.find("\"offsets\":") != std::string::npos &&
                              placed.find("\"field_count\":2") != std::string::npos;
        printf("  for AI agents: with the game's records, the fields come with their offsets: %s\n", placedOk ? "OK" : "FAILED");
        g_test_failures += (agentOk && placedOk) ? 0 : 1;
        printf("  for AI agents: the classes, the likely player's, and one class's fields with the inherited ones: %s\n", agentOk ? "OK" : "FAILED");
        if (!agentOk) printf("    %s\n    %s\n", all.c_str(), one.c_str());
    }
    // Cut inside the name table: the tables the header names are not all there.
    std::vector<uint8_t> cut(file.begin(), file.begin() + 0x80), foreign = file, far = file;
    foreign[0] = 'X';
    const uint32_t big = 0x7fffffff;
    std::memcpy(far.data() + 0x54, &big, 4);
    const std::vector<uint8_t> tiny = {'R', 'E', 'D', 'S'};
    const bool refused = !ce::parseRedscripts(cut) && !ce::parseRedscripts(foreign) && !ce::parseRedscripts(far) &&
                         !ce::parseRedscripts(tiny) && !ce::parseRedscripts({}) && !ce::readRedscriptsFile("/nonexistent/final.redscripts") &&
                         !ce::parseRedscripts(cut).error().empty();
    printf("  a cut file, another file and counts beyond the file are refused with a reason: %s\n", refused ? "OK" : "FAILED");
}

// Classes of this test program itself, for the live part of the RTTI test.
namespace wolf_rtti_test {
struct Creature { virtual ~Creature() = default; virtual int health() const { return hp; } int hp = 100; };
struct Hero : Creature { int health() const override { return hp * 2; } int gold = 7; };
struct Monster : Creature { int health() const override { return hp / 2; } };
} // namespace wolf_rtti_test

// C++ class names from RTTI (analysis/rtti): an MSVC x64 locator with image
// offsets and base classes, an x86 one with plain pointers, an Itanium
// type_info, and addresses that are not objects.
void test_rtti_reader() {
    printf("\n── Test: C++ class names from RTTI ──\n");
    auto put64 = [](std::vector<uint8_t>& memory, size_t at, uint64_t value) { std::memcpy(memory.data() + at, &value, 8); };
    auto put32 = [](std::vector<uint8_t>& memory, size_t at, uint32_t value) { std::memcpy(memory.data() + at, &value, 4); };
    auto text = [](std::vector<uint8_t>& memory, size_t at, const char* value) { std::memcpy(memory.data() + at, value, std::strlen(value) + 1); };
    auto region = [](uintptr_t base, std::vector<uint8_t> data) {
        return FakeProcessHandle::Segment{{base, data.size(), MemProt::Read, MemType::Image, MemState::Committed, ""}, std::move(data)};
    };

    // MSVC x64 image at 0x140000000.
    const uintptr_t image = 0x140000000;
    std::vector<uint8_t> pe(0x5000, 0);
    put32(pe, 0x1000, 1);            // locator: signature 1
    put32(pe, 0x1004, 0);            // offset
    put32(pe, 0x100C, 0x2000);       // TypeDescriptor
    put32(pe, 0x1010, 0x3000);       // ClassHierarchyDescriptor
    put32(pe, 0x1014, 0x1000);       // pSelf
    text(pe, 0x2010, ".?AVPlayerIns@CS@@");
    text(pe, 0x2110, ".?AVChrIns@CS@@");
    text(pe, 0x2210, ".?AV?$vector@H@std@@");
    put32(pe, 0x3008, 3);            // numBaseClasses, the class itself first
    put32(pe, 0x300C, 0x3100);
    put32(pe, 0x3100, 0x3200); put32(pe, 0x3104, 0x3210); put32(pe, 0x3108, 0x3220);
    put32(pe, 0x3200, 0x2000); put32(pe, 0x3210, 0x2100); put32(pe, 0x3220, 0x2200);
    put64(pe, 0x4000, image + 0x1000);   // vtable[-1]: the locator; the vtable is at 0x4008

    // Itanium type_info at 0x500100: its vtable pointer, then the name.
    const uintptr_t elf = 0x500000;
    std::vector<uint8_t> so(0x1000, 0);
    put64(so, 0x100, elf + 0x200);
    put64(so, 0x108, elf + 0x300);
    text(so, 0x300, "N2CS9PlayerInsE");
    put64(so, 0x408, elf + 0x100);       // vtable[-1]; the vtable is at 0x410
    // A derived class's type_info at 0x500: its vtable pointer, its name and
    // a pointer to the base's type_info, which is not the slot before a vtable.
    put64(so, 0x500, elf + 0x200);
    put64(so, 0x508, elf + 0x320);
    put64(so, 0x510, elf + 0x100);
    text(so, 0x320, "N2CS7BossInsE");

    // Objects on the heap: MSVC, Itanium, garbage, and a vtable whose
    // "locator" points at text.
    const uintptr_t heap = 0x200000;
    std::vector<uint8_t> objects(0x200, 0);
    put64(objects, 0x00, image + 0x4008);
    put64(objects, 0x40, elf + 0x410);
    put64(objects, 0x80, 0x12345);
    put64(objects, 0xC0, image + 0x2018);

    FakeProcessHandle proc({region(image, pe), region(elf, so),
                            FakeProcessHandle::Segment{{heap, objects.size(), MemProt::ReadWrite, MemType::Private, MemState::Committed, ""}, objects}}, {});
    ce::RttiReader reader(proc);
    auto player = reader.classOf(heap);
    auto native = reader.classOf(heap + 0x40);
    bool msvcOk = player && player->name == "CS::PlayerIns" && player->abi == ce::RttiAbi::Msvc &&
                  player->decorated == ".?AVPlayerIns@CS@@" && player->vtable == image + 0x4008 &&
                  player->bases.size() == 2 && player->bases[0] == "CS::ChrIns" && player->bases[1] == "std::vector<int>";
    printf("  MSVC x64: CS::PlayerIns and its base classes: %s\n", msvcOk ? "OK" : "FAILED");
    bool itaniumOk = native && native->name == "CS::PlayerIns" && native->abi == ce::RttiAbi::Itanium &&
                     native->decorated == "N2CS9PlayerInsE";
    printf("  Itanium (GCC, Clang): CS::PlayerIns: %s\n", itaniumOk ? "OK" : "FAILED");
    bool refused = !reader.classOf(heap + 0x80) && !reader.classOf(heap + 0xC0) && !reader.classOf(heap + 0x100) &&
                   !reader.classOf(0) && !reader.classOf(0xdead0000);
    printf("  not objects: garbage, text, zero and unmapped give nothing: %s\n", refused ? "OK" : "FAILED");

    // The classes of a program by name, and the live objects of one.
    {
        auto msvcList = ce::listRttiClasses(proc, {{image, image + pe.size()}});
        auto itaniumList = ce::listRttiClasses(proc, {{elf, elf + so.size()}});
        const bool listOk = msvcList.size() == 1 && msvcList[0].name == "CS::PlayerIns" && msvcList[0].vtable == image + 0x4008 &&
                            msvcList[0].bases.size() == 2 &&
                            itaniumList.size() == 1 && itaniumList[0].name == "CS::PlayerIns" && itaniumList[0].vtable == elf + 0x410 &&
                            ce::listRttiClasses(proc, {{heap, heap + objects.size()}}).empty() &&
                            ce::listRttiClasses(proc, {}).empty() && ce::listRttiClasses(proc, {{0xdead0000, 0xdead1000}}).empty();
        printf("  the classes of a program are listed by name, memory without any gives none: %s\n", listOk ? "OK" : "FAILED");
        // A range whose end cannot be read (a Wine image ends in reserved
        // pages) still gives the classes of the part that can: on a running
        // 64-bit Windows program the whole range was dropped (found by the
        // Wine check, 29 Nov 2026).
        const auto shortRead = ce::listRttiClasses(proc, {{image, image + pe.size() + 0x10000}});
        printf("  a program range with an unreadable end still gives its classes: %s\n",
               shortRead.size() == 1 && shortRead[0].name == "CS::PlayerIns" ? "OK" : "FAILED");
        auto live = ce::findRttiObjects(proc, {image + 0x4008});
        auto both = ce::findRttiObjects(proc, {elf + 0x410, image + 0x4008});
        const bool objectsOk = live.size() == 1 && live[0] == heap && both.size() == 2 && both[0] == heap && both[1] == heap + 0x40 &&
                               ce::findRttiObjects(proc, {image + 0x4008}, 0).empty() && ce::findRttiObjects(proc, {}).empty() &&
                               ce::findRttiObjects(proc, {0x777}).empty();
        printf("  the live objects of a class are found by its vtable: %s\n", objectsOk ? "OK" : "FAILED");
        // A class with no object of its own gives the objects of the classes
        // built on it, each with its class (Horizon Zero Dawn's Player and
        // PlayerGame); a class with objects gives only its own.
        {
            ce::RttiClass base, derived, other;
            base.name = "Base"; base.vtable = image + 0x4800;   // nothing in memory starts with this
            derived.name = "CS::PlayerIns"; derived.vtable = image + 0x4008; derived.bases = {"CS::ChrIns", "Base"};
            other.name = "Other"; other.vtable = elf + 0x410; other.bases = {"Elsewhere"};
            const std::vector<ce::RttiClass> family = {base, derived, other};
            const std::vector<std::pair<uintptr_t, uintptr_t>> program = {{image, image + pe.size()}};
            const ce::RttiObjectSet fromBase = ce::rttiObjectsOfClass(proc, family, base, program);
            const ce::RttiObjectSet own = ce::rttiObjectsOfClass(proc, family, derived, program);
            ce::RttiClass lonely;
            lonely.name = "Lonely"; lonely.vtable = image + 0x4900;
            const ce::RttiObjectSet none = ce::rttiObjectsOfClass(proc, family, lonely, program);
            const bool derivedOk = fromBase.fromDerived && fromBase.objects.size() == 1 && fromBase.objects[0] == heap &&
                                   fromBase.classNames.size() == 1 && fromBase.classNames[0] == "CS::PlayerIns" &&
                                   !own.fromDerived && own.objects.size() == 1 && own.objects[0] == heap && own.classNames[0].empty() &&
                                   !none.fromDerived && none.objects.empty() && none.classNames.empty();
            printf("  a class without objects of its own gives those of the classes built on it, each with its class: %s\n",
                   derivedOk ? "OK" : "FAILED");
            g_test_failures += derivedOk ? 0 : 1;
            const bool changeOk = ce::rttiValueChange("100", "80") == std::optional<std::string>("-20") &&
                                  ce::rttiValueChange("12.5", "14") == std::optional<std::string>("1.5") &&
                                  ce::rttiValueChange("80", "100") == std::optional<std::string>("20") &&
                                  !ce::rttiValueChange("100", "100") && !ce::rttiValueChange("abc", "5") && !ce::rttiValueChange("", "5") &&
                                  !ce::rttiValueChange("5", "1e999") && !ce::rttiValueChange("5", "7x");
            printf("  the change between two numbers the player saw (100 to 80 is -20), for games that keep a base and a change: %s\n",
                   changeOk ? "OK" : "FAILED");
            g_test_failures += changeOk ? 0 : 1;
        }
        // A number inside an object, and inside an object it points to: the
        // PlayerIns at heap+0 holds the float 100 at +0x10 and, at +0x18, a
        // pointer to the Itanium object at heap+0x40, which holds 100 as an
        // integer at +0x20. A pointer to memory without a class is not followed.
        {
            std::vector<uint8_t> withValues = objects;
            const float hundred = 100.0f;
            const int32_t whole = 100;
            std::memcpy(withValues.data() + 0x10, &hundred, 4);
            put64(withValues, 0x18, heap + 0x40);
            std::memcpy(withValues.data() + 0x60, &whole, 4);
            put64(withValues, 0x28, heap + 0x100);      // no class there
            std::memcpy(withValues.data() + 0x110, &whole, 4);
            FakeProcessHandle valued({region(image, pe), region(elf, so),
                                      FakeProcessHandle::Segment{{heap, withValues.size(), MemProt::ReadWrite, MemType::Private, MemState::Committed, ""}, withValues}}, {});
            const std::vector<std::pair<std::string, std::vector<uint8_t>>> wanted = {
                {"i32", {100, 0, 0, 0}}, {"float", {0x00, 0x00, 0xC8, 0x42}}};
            const auto hits = ce::findValueInObjects(valued, {heap}, wanted, 0x40, 0x40);
            const bool valuesOk = hits.size() == 2 &&
                                  hits[0].object == heap && hits[0].offset == 0x10 && !hits[0].inner && hits[0].type == "float" && hits[0].address() == heap + 0x10 &&
                                  hits[1].object == heap && hits[1].offset == 0x18 && hits[1].inner == heap + 0x40 && hits[1].innerOffset == 0x20 &&
                                  hits[1].innerClass == "CS::PlayerIns" && hits[1].type == "i32" && hits[1].address() == heap + 0x60 &&
                                  ce::findValueInObjects(valued, {heap}, wanted, 0x40, 0x40, 1).size() == 1 &&
                                  ce::findValueInObjects(valued, {}, wanted).empty() && ce::findValueInObjects(valued, {heap}, {}).empty() &&
                                  ce::findValueInObjects(valued, {0xdead0000}, wanted).empty();
            printf("  a number is found in an object and in the object it points to, with the path to it: %s\n", valuesOk ? "OK" : "FAILED");
            if (!valuesOk) for (const auto& h : hits) printf("    off=%x inner=%lx innerOff=%x type=%s class=%s\n", h.offset, (unsigned long)h.inner, h.innerOffset, h.type.c_str(), h.innerClass.c_str());
            // What the player types: 100 is the integer and every float shown
            // as 100 (99.6 here); with a type, only that encoding, exactly.
            std::vector<uint8_t> rounded = withValues;
            const float nearly = 99.6f, tooLow = 99.4f;
            std::memcpy(rounded.data() + 0x10, &nearly, 4);
            std::memcpy(rounded.data() + 0x14, &tooLow, 4);
            FakeProcessHandle shown({region(image, pe), region(elf, so),
                                     FakeProcessHandle::Segment{{heap, rounded.size(), MemProt::ReadWrite, MemType::Private, MemState::Committed, ""}, rounded}}, {});
            const ce::RttiValueQuery typed = ce::rttiValueQuery("100");
            const ce::RttiValueQuery exact = ce::rttiValueQuery("100", "float");
            const auto near = ce::findValueInObjects(shown, {heap}, typed.encodings, 0x40, 0x40, 200, typed.roundedFloat);
            const bool queryOk = typed.encodings.size() == 1 && typed.encodings[0].first == "i32" && typed.roundedFloat &&
                                 exact.encodings.size() == 1 && !exact.roundedFloat &&
                                 near.size() == 2 && near[0].offset == 0x10 && near[0].type == "float" && near[1].type == "i32" &&
                                 ce::findValueInObjects(shown, {heap}, exact.encodings, 0x40, 0).empty() &&
                                 ce::rttiValueQuery("99.6").encodings.size() == 1 && ce::rttiValueQuery("99.6").encodings[0].first == "float" &&
                                 !ce::rttiValueQuery("99.6").roundedFloat && ce::rttiValueQuery("abc").encodings.empty() &&
                                 !ce::rttiValueQuery("abc").roundedFloat && ce::rttiValueQuery("100", "nope").encodings.empty();
            printf("  a whole number also finds the floats a game shows as it (99.6 for 100), a typed search only the exact one: %s\n", queryOk ? "OK" : "FAILED");
            if (!queryOk) for (const auto& h : near) printf("    off=%x inner=%lx type=%s\n", h.offset, (unsigned long)h.inner, h.type.c_str());
            g_test_failures += queryOk ? 0 : 1;
        }
        // Where the program keeps the pointer to an object: a place in the
        // image that holds the object's address, named by module and offset.
        std::vector<uint8_t> withPointer = pe;
        put64(withPointer, 0x4800, heap);            // game.exe+4800 -> the PlayerIns
        put64(withPointer, 0x4810, heap + 0x08);     // into the object, not its start
        FakeProcessHandle named({region(image, withPointer),
                                 FakeProcessHandle::Segment{{heap, objects.size(), MemProt::ReadWrite, MemType::Private, MemState::Committed, ""}, objects}},
                                {ModuleInfo{image, withPointer.size(), "game.exe", "/games/game.exe"}});
        const auto statics = ce::findStaticPointersTo(named, {{image, image + withPointer.size()}}, {heap, heap + 0x40});
        const bool staticsOk = statics.size() == 1 && statics[0].address == image + 0x4800 && statics[0].object == heap &&
                               statics[0].module == "game.exe" && statics[0].offset == 0x4800 &&
                               ce::findStaticPointersTo(named, {{image, image + withPointer.size()}}, {}).empty() &&
                               ce::findStaticPointersTo(named, {}, {heap}).empty() &&
                               ce::findStaticPointersTo(named, {{image, image + withPointer.size()}}, {heap}, 0).empty();
        printf("  the place in the program that points to an object is found, by module and offset: %s\n", staticsOk ? "OK" : "FAILED");
        g_test_failures += staticsOk ? 0 : 1;

        // No place in the program points to the object, but to a manager
        // that keeps its address at +0x48 (The Witcher 3 and Doom keep their
        // player that way): one step through the manager, "[game.exe+4820]+48",
        // named by the manager's class (a PlayerIns-classed holder here).
        {
            const uintptr_t manager = 0x300000;
            std::vector<uint8_t> managerBytes(0x100, 0);
            put64(managerBytes, 0x00, elf + 0x410);      // the manager has a class (the Itanium one)
            put64(managerBytes, 0x48, heap);             // and holds the PlayerIns
            std::vector<uint8_t> program = pe;
            put64(program, 0x4820, manager);             // game.exe+4820 -> the manager
            FakeProcessHandle held({region(image, program), region(elf, so),
                                    FakeProcessHandle::Segment{{heap, objects.size(), MemProt::ReadWrite, MemType::Private, MemState::Committed, ""}, objects},
                                    FakeProcessHandle::Segment{{manager, managerBytes.size(), MemProt::ReadWrite, MemType::Private, MemState::Committed, ""}, managerBytes}},
                                   {ModuleInfo{image, program.size(), "game.exe", "/games/game.exe"}});
            const std::vector<std::pair<uintptr_t, uintptr_t>> ranges = {{image, image + program.size()}};
            const auto paths = ce::findOneStepPathsTo(held, ranges, {heap});
            const bool pathOk = !paths.empty() && paths[0].object == heap && paths[0].offset == 0x48 &&
                                paths[0].base.object == manager && paths[0].base.module == "game.exe" && paths[0].base.offset == 0x4820 &&
                                paths[0].holderClass == "CS::PlayerIns" && ce::rttiPathText(paths[0]) == "[game.exe+4820]+48" &&
                                ce::findOneStepPathsTo(held, ranges, {}).empty() && ce::findOneStepPathsTo(held, {}, {heap}).empty() &&
                                ce::findOneStepPathsTo(held, ranges, {heap}, 0).empty() &&
                                ce::findOneStepPathsTo(held, ranges, {heap}, 8, 0x40).empty();   // +48 is past a 0x40 reach
            printf("  an object the program reaches through a holder gets a one-step path, [game.exe+4820]+48: %s\n", pathOk ? "OK" : "FAILED");
            if (!pathOk) for (const auto& p : paths) printf("    %s object=%lx holder=%s\n", ce::rttiPathText(p).c_str(), (unsigned long)p.object, p.holderClass.c_str());
            g_test_failures += pathOk ? 0 : 1;
            // The class's objects carry it when no direct pointer exists, and
            // a direct pointer leaves it out (the cheaper answer is enough).
            ce::RttiClass player;
            player.name = "CS::PlayerIns"; player.vtable = image + 0x4008;
            const ce::RttiObjectSet viaHolder = ce::rttiObjectsOfClass(held, {player}, player, ranges);
            std::vector<uint8_t> direct = program;
            put64(direct, 0x4830, heap);
            FakeProcessHandle pointed({region(image, direct), region(elf, so),
                                       FakeProcessHandle::Segment{{heap, objects.size(), MemProt::ReadWrite, MemType::Private, MemState::Committed, ""}, objects},
                                       FakeProcessHandle::Segment{{manager, managerBytes.size(), MemProt::ReadWrite, MemType::Private, MemState::Committed, ""}, managerBytes}},
                                      {ModuleInfo{image, direct.size(), "game.exe", "/games/game.exe"}});
            const ce::RttiObjectSet withDirect = ce::rttiObjectsOfClass(pointed, {player}, player, ranges);
            const bool setOk = viaHolder.statics.empty() && !viaHolder.paths.empty() && viaHolder.objects.size() == 1 &&
                               viaHolder.objects[0] == heap && viaHolder.paths[0].object == heap &&
                               !withDirect.statics.empty() && withDirect.paths.empty();
            printf("  a class's objects come with the one-step path only when the program points to none directly: %s\n", setOk ? "OK" : "FAILED");
            if (!setOk) printf("    via: statics=%zu paths=%zu objects=%zu; direct: statics=%zu paths=%zu\n", viaHolder.statics.size(),
                               viaHolder.paths.size(), viaHolder.objects.size(), withDirect.statics.size(), withDirect.paths.size());
            g_test_failures += setOk ? 0 : 1;
        }
    }

    // MSVC x86 (a 32-bit game): signature 0 and plain pointers; the
    // TypeDescriptor's name follows two 4-byte words.
    std::vector<uint8_t> pe32(0x1000, 0), heap32(0x10, 0);
    put32(pe32, 0x100, 0);
    put32(pe32, 0x10C, 0x400200);
    put32(pe32, 0x110, 0);
    text(pe32, 0x208, ".?AUWorldChrMan@@");
    put32(pe32, 0x300, 0x400100);
    put32(heap32, 0, 0x400304);
    FakeProcessHandle proc32({region(0x400000, pe32),
                              FakeProcessHandle::Segment{{0x600000, heap32.size(), MemProt::ReadWrite, MemType::Private, MemState::Committed, ""}, heap32}}, {});
    ce::RttiReader reader32(proc32);
    reader32.setPointerSize(4);
    auto world = reader32.classOf(0x600000);
    bool x86Ok = world && world->name == "WorldChrMan" && world->bases.empty();
    printf("  MSVC x86: a struct with plain pointers: %s\n", x86Ok ? "OK" : "FAILED");

    bool names = ce::demangleMsvcTypeName(".?AVPlayerIns@CS@@") == "CS::PlayerIns" &&
                 ce::demangleMsvcTypeName(".?AUA@B@C@@") == "C::B::A" &&
                 ce::demangleMsvcTypeName(".?AV?$vector@H@std@@") == "std::vector<int>" &&
                 // Template names as real games have them (each one agrees with LLVM's
                 // demangler): nested templates, integer arguments, back references
                 // to names, pointers, const values, an empty pack, an anonymous namespace.
                 ce::demangleMsvcTypeName(".?AU?$AutoRegisterCreator@UFaderData@@V?$BSTCreateFactoryManager@VBSFixedString@@VIUIMessageData@@$0BA@@@@@") ==
                     "AutoRegisterCreator<FaderData, BSTCreateFactoryManager<BSFixedString, IUIMessageData, 16>>" &&
                 ce::demangleMsvcTypeName(".?AV?$Callback@V?$FixedString@$0IAA@$00$00V?$StdAllocator@D@impl@bnet@@@impl@bnet@@VHttpResponseInfo@3@@bnet@@") ==
                     "bnet::Callback<bnet::impl::FixedString<2048, 1, 1, bnet::impl::StdAllocator<char>>, bnet::HttpResponseInfo>" &&
                 ce::demangleMsvcTypeName(".?AV?$DLRuntimeClassImpl@V?$FD4Singleton@VCSMsbPointMan@CS@@VCSMsbPointManImp@2@@FD4@@$0A@@DLRF@@") ==
                     "DLRF::DLRuntimeClassImpl<FD4::FD4Singleton<CS::CSMsbPointMan, CS::CSMsbPointManImp>, 0>" &&
                 ce::demangleMsvcTypeName(".?AV?$BSListBase@PEAVBSTempEffectDebris@@@@") == "BSListBase<BSTempEffectDebris *>" &&
                 ce::demangleMsvcTypeName(".?AV?$DLRuntimeClassImpl@PEAPEAD$00@DLRF@@") == "DLRF::DLRuntimeClassImpl<char **, 1>" &&
                 ce::demangleMsvcTypeName(".?AV?$_Func_base@$$CBVMenuString@CS@@$$V@std@@") == "std::_Func_base<CS::MenuString const>" &&
                 ce::demangleMsvcTypeName(".?AVPrintPapyrusObjectsOnAliasToConsole@?A0xf5a7a308@@") ==
                     "`anonymous namespace'::PrintPapyrusObjectsOnAliasToConsole" &&
                 ce::demangleMsvcTypeName(".?AVGiftMenuCallbackFunc@?A0x0d8d4b7e@1SkyrimScript@@") ==
                     "SkyrimScript::`anonymous namespace'::GiftMenuCallbackFunc" &&
                 ce::demangleMsvcTypeName(".?AW4Color@Game@@") == "Game::Color" &&
                 // Function types, pointers to functions and to member functions,
                 // the address of a function, and a class local to a function.
                 ce::demangleMsvcTypeName(".?AV?$function@$$A6AXXZ@std@@") == "std::function<void __cdecl(void)>" &&
                 ce::demangleMsvcTypeName(".?AV?$function@$$A6A_NAEBVChrIns@NS_SPRJ@@@Z@std@@") == "std::function<bool __cdecl(NS_SPRJ::ChrIns const &)>" &&
                 ce::demangleMsvcTypeName(".?AV?$_Func_impl_no_alloc@P6AHHH@ZHHH@std@@") == "std::_Func_impl_no_alloc<int (__cdecl *)(int, int), int, int, int>" &&
                 ce::demangleMsvcTypeName(".?AV?$X@P6AXHZZ@@") == "X<void (__cdecl *)(int, ...)>" &&
                 ce::demangleMsvcTypeName(".?AV?$X@P8Foo@@EBAHH@Z@@") == "X<int (__cdecl Foo::*)(int) const>" &&
                 ce::demangleMsvcTypeName(".?AU?$MemberSlot@UMutableShapeInfo@hknpShapeManager@@P812@EAAXPEBVhknpShape@@@Z@?$hkSignal1@PEBVhknpShape@@@@") ==
                     "hkSignal1<hknpShape const *>::MemberSlot<hknpShapeManager::MutableShapeInfo, void (__cdecl hknpShapeManager::MutableShapeInfo::*)(hknpShape const *)>" &&
                 ce::demangleMsvcTypeName(".?AV?$JobClass@VAIThreatPredictionTask@@$1?JobMain@1@QEAAXXZ@@") ==
                     "JobClass<AIThreatPredictionTask, &public: void __cdecl AIThreatPredictionTask::JobMain(void)>" &&
                 ce::demangleMsvcTypeName(".?AU_ResourceErase@?1??ReleaseAllTextureForReload@SprjScaleformSystem@NS_SPRJ@@QEAAXXZ@") ==
                     "`public: void __cdecl NS_SPRJ::SprjScaleformSystem::ReleaseAllTextureForReload(void)'::`2'::_ResourceErase" &&
                 ce::demangleMsvcTypeName(".?AVChrFinderImp@?1??_GetChrInsByIdx@@YA?AVFIELD_INS_HANDLE@NS_SPRJ@@H@Z@") ==
                     "`NS_SPRJ::FIELD_INS_HANDLE __cdecl _GetChrInsByIdx(int)'::`2'::ChrFinderImp" &&
                 ce::demangleMsvcTypeName(".?AV?$B@AEAPEAVT@@AEBQEAV1@@@") == "B<T *&, T *const &>" &&
                 ce::demangleMsvcTypeName(".?AV?$B@AEAP8C@@EAAXH@Z@@") == "B<void (__cdecl C::*&)(int)>" &&
                 ce::demangleMsvcTypeName(".?AV?$B@AEAP6AXXZ@@") == "B<void (__cdecl *&)(void)>" &&
                 // What the grammar here does not read stays as the compiler wrote it:
                 // the address of an object, a constructor as a scope, a cut name, a
                 // back reference to nothing.
                 ce::demangleMsvcTypeName(".?AV?$BGSProcedureTyped@VBGSProcedureBase@@$1?kParams@@3QBUInfo@@B@@") ==
                     ".?AV?$BGSProcedureTyped@VBGSProcedureBase@@$1?kParams@@3QBUInfo@@B@@" &&
                 ce::demangleMsvcTypeName(".?AVS@?1???0C@@QEAA@XZ@") == ".?AVS@?1???0C@@QEAA@XZ@" &&
                 ce::demangleMsvcTypeName(".?AV?$vector@H@st") == ".?AV?$vector@H@st" &&
                 ce::demangleMsvcTypeName(".?AVA@9@") == ".?AVA@9@" &&
                 ce::demangleMsvcTypeName(".?AVbroken") == ".?AVbroken" &&
                 ce::demangleItaniumTypeName("9PlayerIns") == std::optional<std::string>("PlayerIns") &&
                 ce::demangleItaniumTypeName("*N12_GLOBAL__N_15LocalE") &&
                 !ce::demangleItaniumTypeName("not a name") && !ce::demangleItaniumTypeName("8PlayerIns") && !ce::demangleItaniumTypeName("");
    printf("  MSVC and Itanium names, templates read as real games write them: %s\n", names ? "OK" : "FAILED");

    // A Linux program's file: this test program itself, read from disk. Its
    // own classes with their base, and what is no ELF file says why.
    {
        std::string error, notElf;
        const auto inFile = ce::listRttiClassesInFile("/proc/self/exe", &error);
        const ce::RttiClass *hero = nullptr, *creature = nullptr;
        for (const auto& cls : inFile) {
            if (cls.name == "wolf_rtti_test::Hero") hero = &cls;
            if (cls.name == "wolf_rtti_test::Creature") creature = &cls;
        }
        const std::vector<uint8_t> cut = {0x7f, 'E', 'L', 'F', 2, 1, 1, 0};
        std::vector<uint8_t> header(0x40, 0);
        std::memcpy(header.data(), cut.data(), cut.size());
        header[0x12] = 62;
        const bool elfOk = hero && creature && hero->abi == ce::RttiAbi::Itanium && hero->bases.size() == 1 &&
                           hero->bases[0] == "wolf_rtti_test::Creature" && hero->vtable != creature->vtable &&
                           ce::listRttiClassesInELFBytes(cut, &notElf).empty() && !notElf.empty() &&
                           ce::listRttiClassesInELFBytes(header, &notElf).empty() &&
                           ce::listRttiClassesInELFBytes(std::span<const uint8_t>(), &notElf).empty();
        printf("  a Linux program's file: its classes (%zu) with their bases, without a running program: %s\n", inFile.size(), elfOk ? "OK" : "FAILED");
        if (!elfOk) printf("    hero=%d creature=%d error=%s\n", hero != nullptr, creature != nullptr, error.c_str());
    }
    // Programs whose type_info pointers are not plain relative relocations:
    // packed ones (DT_RELR, Fedora 44's default) and none at all (built
    // without PIE, at a fixed address, as older games are).
    {
        std::vector<std::pair<const char*, const char*>> files;
#ifdef CE_RTTI_RELR_FIXTURE
        files.push_back({"a program with packed relocations", CE_RTTI_RELR_FIXTURE});
#endif
#ifdef CE_RTTI_NOPIE_FIXTURE
        files.push_back({"a program built without PIE", CE_RTTI_NOPIE_FIXTURE});
#endif
        for (const auto& [what, path] : files) {
            std::string error;
            const auto inFile = ce::listRttiClassesInFile(path, &error);
            const ce::RttiClass *hero = nullptr, *creature = nullptr;
            for (const auto& cls : inFile) {
                if (cls.name == "wolf_relr_test::Hero") hero = &cls;
                if (cls.name == "wolf_relr_test::Creature") creature = &cls;
            }
            const bool ok = hero && creature && hero->bases.size() == 1 && hero->bases[0] == "wolf_relr_test::Creature";
            printf("  %s: its classes (%zu) with their bases: %s\n", what, inFile.size(), ok ? "OK" : "FAILED");
            if (!ok) printf("    hero=%d creature=%d error=%s\n", hero != nullptr, creature != nullptr, error.c_str());
        }
    }

    // The two checks below read a whole program image, and the second reads
    // this program itself. Each runs in a child of the test, so the copies
    // they make (kept by the sanitizers after they are freed) do not stay in
    // the memory that later tests scan: with them, a pointer scan of a child
    // of this process ran for more than twelve minutes under ASan.
    auto isolated = [](const std::function<void()>& body, const char* what) {
        fflush(stdout);
        const pid_t worker = fork();
        // The child's own count of failed checks is its exit status: a
        // FAILED line printed there must fail this suite too.
        if (worker == 0) { const int before = g_test_failures; body(); fflush(stdout); _exit(g_test_failures > before ? 1 : 0); }
        int status = 0;
        if (worker < 0 || waitpid(worker, &status, 0) != worker || !WIFEXITED(status) || WEXITSTATUS(status) > 1)
            printf("  %s: FAILED (the check's own process did not finish)\n", what);
        else if (WEXITSTATUS(status) == 1)
            ++g_test_failures;
    };

    // Lua: the classes and the objects of this test program itself.
    isolated([] {
        static wolf_rtti_test::Hero* luaHero = new wolf_rtti_test::Hero;
        LuaEngine eng;
        eng.setOwnedProcess(std::make_unique<LinuxProcessHandle>(getpid()));
        const std::string script =
            "local hero = " + std::to_string(reinterpret_cast<uintptr_t>(luaHero)) + "\n"
            "local list, total = getRTTIClasses('wolf_rtti_test::hero')\n"
            "assert(total >= 3 and #list == 1, 'one class named Hero, got ' .. #list)\n"
            "assert(list[1].Name == 'wolf_rtti_test::Hero' and list[1].VTable ~= 0 and list[1].Bases[1] == 'wolf_rtti_test::Creature')\n"
            "assert(#getRTTIClasses('wolf_rtti_test') == 3, 'three classes of the namespace')\n"
            "assert(#getRTTIClasses('no such class anywhere') == 0)\n"
            "local objects, name = getRTTIObjects('wolf_rtti_test::Hero', 1000)\n"
            "assert(name == 'wolf_rtti_test::Hero')\n"
            "local found = false\n"
            "for _, address in ipairs(objects) do if address == hero then found = true end end\n"
            "assert(found, 'the live Hero is among its objects')\n"
            "local kept = getRTTIStaticPointers(hero)\n"
            "local here = false\n"
            "for _, place in ipairs(kept) do if place.Address == " + std::to_string(reinterpret_cast<uintptr_t>(&luaHero)) + " then here = true end end\n"
            "assert(here, 'the static pointer to the Hero is found')\n"
            // An address no word of the program holds (a small number can be one).
            "assert(#getRTTIStaticPointers(0x5AC3E1D2B4F60718) == 0)\n"
            "local none, why = getRTTIObjects('wolf_rtti_test')\n"
            "assert(none == nil and why:find('more than one'))\n"
            "assert(getRTTIObjects('no such class anywhere') == nil)\n";
        const std::string err = eng.execute(script);
        printf("  Lua getRTTIClasses and getRTTIObjects on this program: %s\n", err.empty() ? "OK" : ("FAILED (" + err + ")").c_str());
    }, "Lua getRTTIClasses and getRTTIObjects on this program");

    // A Windows program's file on disk: the same MSVC image as above, as one
    // section of a PE file, read without any process.
    {
        std::vector<uint8_t> file(0x400 + 0x4000, 0);
        auto f16 = [&](size_t o, uint16_t v) { std::memcpy(file.data() + o, &v, 2); };
        auto f32 = [&](size_t o, uint32_t v) { std::memcpy(file.data() + o, &v, 4); };
        auto f64 = [&](size_t o, uint64_t v) { std::memcpy(file.data() + o, &v, 8); };
        file[0] = 'M'; file[1] = 'Z'; f32(0x3C, 0x80);
        file[0x80] = 'P'; file[0x81] = 'E';
        f16(0x84, 0x8664); f16(0x86, 1); f16(0x94, 0xF0);     // machine, one section, optional header size
        f16(0x98, 0x20B);                                     // PE32+
        f64(0x98 + 0x18, image);                              // ImageBase
        f32(0x98 + 0x38, 0x5000); f32(0x98 + 0x3C, 0x400);    // SizeOfImage, SizeOfHeaders
        f32(0x98 + 0x6C, 0);                                  // NumberOfRvaAndSizes
        std::memcpy(file.data() + 0x188, ".rdata", 6);
        f32(0x188 + 8, 0x4000); f32(0x188 + 12, 0x1000); f32(0x188 + 16, 0x4000); f32(0x188 + 20, 0x400);
        std::memcpy(file.data() + 0x400, pe.data() + 0x1000, 0x4000);
        std::string error;
        const auto inFile = ce::listRttiClassesInPEBytes(file, &error);
        std::string notPe, cut;
        const std::vector<uint8_t> text = {'h', 'e', 'l', 'l', 'o'};
        const bool fileOk = inFile.size() == 1 && inFile[0].name == "CS::PlayerIns" && inFile[0].vtable == image + 0x4008 &&
                            inFile[0].bases.size() == 2 && error.empty() &&
                            ce::listRttiClassesInPEBytes(text, &notPe).empty() && !notPe.empty() &&
                            ce::listRttiClassesInPEBytes(std::span<const uint8_t>(file.data(), 0x500), &cut).empty() && !cut.empty() &&
                            ce::listRttiClassesInPE("/nonexistent/game.exe", &cut).empty();
        printf("  a Windows program's file: its classes without a running game, other files say why not: %s\n", fileOk ? "OK" : "FAILED");
    }

    // Decima's type records (analysis/decima_types): two classes in a
    // program's data, with their tables' addresses filled in by code, as
    // Horizon Zero Dawn's program has them.
    {
        constexpr uint64_t base = 0x140000000;
        std::vector<uint8_t> file(0x400 + 0x200 + 0x1000, 0);
        auto f16 = [&](size_t o, uint16_t v) { std::memcpy(file.data() + o, &v, 2); };
        auto f32 = [&](size_t o, uint32_t v) { std::memcpy(file.data() + o, &v, 4); };
        auto f64 = [&](size_t o, uint64_t v) { std::memcpy(file.data() + o, &v, 8); };
        file[0] = 'M'; file[1] = 'Z'; f32(0x3C, 0x80);
        file[0x80] = 'P'; file[0x81] = 'E';
        f16(0x84, 0x8664); f16(0x86, 2); f16(0x94, 0xF0);
        f16(0x98, 0x20B);
        f64(0x98 + 0x18, base);
        f32(0x98 + 0x38, 0x3000); f32(0x98 + 0x3C, 0x400);
        f32(0x98 + 0x6C, 0);
        std::memcpy(file.data() + 0x188, ".text", 5);   // code: rva 0x1000, file 0x400
        f32(0x188 + 8, 0x200); f32(0x188 + 12, 0x1000); f32(0x188 + 16, 0x200); f32(0x188 + 20, 0x400); f32(0x188 + 36, 0x60000020);
        std::memcpy(file.data() + 0x1B0, ".data", 5);   // data: rva 0x2000, file 0x600
        f32(0x1B0 + 8, 0x1000); f32(0x1B0 + 12, 0x2000); f32(0x1B0 + 16, 0x1000); f32(0x1B0 + 20, 0x600); f32(0x1B0 + 36, 0xC0000040);
        auto data = [](uint32_t rva) { return size_t(0x600 + rva - 0x2000); };
        auto va = [&](uint32_t rva) { return base + rva; };
        const char* names[] = {"Creature", "Hero", "Health", "int32", "Items", "Array", "Stats"};
        uint32_t nameAt[7];
        for (int i = 0, at = 0x2800; i < 7; ++i) { nameAt[i] = at; std::memcpy(file.data() + data(at), names[i], strlen(names[i])); at += 0x20; }
        f32(data(0x2000), 0xFFFFFFFF); file[data(0x2004)] = 0; f64(data(0x2010), va(nameAt[3]));             // int32
        f64(data(0x2040), va(nameAt[5]));                                                                   // "Array"
        f32(data(0x2060), 0xFFFFFFFF); file[data(0x2064)] = 2; f64(data(0x2068), va(0x2000)); f64(data(0x2070), va(0x2040));
        f32(data(0x2100), 0xFFFFFFFF); file[data(0x2104)] = 4; file[data(0x2106)] = 1; f32(data(0x2110), 0x10); f64(data(0x2138), va(nameAt[0]));
        f32(data(0x2200), 0xFFFFFFFF); file[data(0x2204)] = 4; file[data(0x2205)] = 1; file[data(0x2206)] = 2; file[data(0x2207)] = 3;
        f32(data(0x2210), 0x28); f64(data(0x2238), va(nameAt[1]));
        f64(data(0x2300), va(0x2000)); f16(data(0x2308), 8); f64(data(0x2310), va(nameAt[2]));             // Creature: Health
        f64(data(0x2400), va(0x2100));                                                                      // Hero : Creature at 0
        f64(data(0x2490), va(nameAt[6]));                                                                   // a heading, no type
        f64(data(0x2480 + 0x38), va(0x2060)); f16(data(0x2480 + 0x40), 0x18); f64(data(0x2480 + 0x48), va(nameAt[4]));
        f64(data(0x2600), va(0x2300)); f64(data(0x2608), va(0x2400)); f64(data(0x2610), va(0x2480));
        size_t code = 0x400;
        auto pair = [&](uint32_t global, uint32_t slot) {
            const uint64_t here = va(0x1000 + uint32_t(code - 0x400));
            const int32_t from = int32_t(int64_t(va(global)) - int64_t(here + 7)), to = int32_t(int64_t(va(slot)) - int64_t(here + 14));
            file[code] = 0x48; file[code + 1] = 0x8B; file[code + 2] = 0x05; std::memcpy(file.data() + code + 3, &from, 4);
            file[code + 7] = 0x48; file[code + 8] = 0x89; file[code + 9] = 0x05; std::memcpy(file.data() + code + 10, &to, 4);
            file[code + 14] = 0xC3; code += 16;
        };
        pair(0x2600, 0x2100 + 0x60); pair(0x2608, 0x2200 + 0x58); pair(0x2610, 0x2200 + 0x60);
        std::string error, notPe;
        const auto types = ce::readDecimaTypesInPEBytes(file, &error);
        const auto* hero = ce::findDecimaClass(types, "Hero");
        const auto all = ce::decimaAllFields(types, "Hero");
        const std::vector<uint8_t> text = {'h', 'e', 'l', 'l', 'o'};
        const bool ok = types.classes.size() == 2 && types.withTables == 2 && hero && hero->size == 0x28 && hero->functions == 3 &&
                        hero->bases.size() == 1 && hero->bases[0].name == "Creature" &&
                        hero->fields.size() == 1 && hero->fields[0].name == "Items" && hero->fields[0].type == "Array<int32>" &&
                        hero->fields[0].offset == 0x18 && all.size() == 2 && all[0].name == "Health" && all[0].offset == 8 &&
                        all[0].type == "int32" && ce::readDecimaTypesInPEBytes(text, &notPe).classes.empty() && !notPe.empty();
        printf("  Decima type records in a program's file: classes, bases and fields with their types and offsets: %s\n", ok ? "OK" : "FAILED");
        // The agents' tool reads the same file, without a game.
        char path[] = "/tmp/wolfce-decima-XXXXXX";
        const int fd = mkstemp(path);
        bool agentOk = false;
        if (fd >= 0) {
            agentOk = write(fd, file.data(), file.size()) == static_cast<ssize_t>(file.size());
            close(fd);
            auto args = [](const std::string& text) { ce::json::Value v; ce::json::parse(text, v); return v; };
            ce::AgentSessionOptions readOnly;
            ce::AgentSession agent(readOnly);
            auto one = agent.call("decima_classes", args(std::string("{\"program\":\"") + path + "\",\"class\":\"Hero\"}"));
            auto list = agent.call("decima_classes", args(std::string("{\"program\":\"") + path + "\",\"find\":\"e\"}"));
            auto missing = agent.call("decima_classes", args(std::string("{\"program\":\"") + path + "\",\"class\":\"Nobody\"}"));
            const auto* fields = one.content.get("fields");
            agentOk = agentOk && !one.isError && fields && fields->arrayValue.size() == 2 && fields->arrayValue[0].getString("name") == "Health" &&
                      fields->arrayValue[1].getString("type") == "Array<int32>" && fields->arrayValue[1].getString("offset") == "0x18" &&
                      !list.isError && list.content.getInt("matching") == 2 && missing.isError;
            if (!agentOk) printf("    %s\n    %s\n", ce::json::dump(one.content).c_str(), ce::json::dump(list.content).c_str());
            unlink(path);
        }
        printf("  decima_classes (agent tool) reads a class's fields from the file without a game: %s\n", agentOk ? "OK" : "FAILED");
        if (!ok) printf("    classes=%zu tables=%zu error=%s\n", types.classes.size(), types.withTables, error.c_str());
    }

    // id Tech 8's type information (analysis/idtech_types): two classes in
    // a program's data, the second built on the first, as DOOM: The Dark
    // Ages has them.
    {
        constexpr uint64_t base = 0x140000000;
        std::vector<uint8_t> file(0x400 + 0x1000, 0);
        auto f16 = [&](size_t o, uint16_t v) { std::memcpy(file.data() + o, &v, 2); };
        auto f32 = [&](size_t o, uint32_t v) { std::memcpy(file.data() + o, &v, 4); };
        auto f64 = [&](size_t o, uint64_t v) { std::memcpy(file.data() + o, &v, 8); };
        file[0] = 'M'; file[1] = 'Z'; f32(0x3C, 0x80);
        file[0x80] = 'P'; file[0x81] = 'E';
        f16(0x84, 0x8664); f16(0x86, 1); f16(0x94, 0xF0);
        f16(0x98, 0x20B);
        f64(0x98 + 0x18, base);
        f32(0x98 + 0x38, 0x2000); f32(0x98 + 0x3C, 0x400);
        std::memcpy(file.data() + 0x188, ".data", 5);   // rva 0x1000, file 0x400
        f32(0x188 + 8, 0x1000); f32(0x188 + 12, 0x1000); f32(0x188 + 16, 0x1000); f32(0x188 + 20, 0x400); f32(0x188 + 36, 0xC0000040);
        auto at = [](uint32_t rva) { return size_t(0x400 + rva - 0x1000); };
        auto va = [&](uint32_t rva) { return base + rva; };
        const char* texts[] = {"idActor", "idPlayer", "health", "float", "weapon", "idWeapon", "*", "god", "bool", "the player's health"};
        uint32_t textAt[10];
        for (int i = 0, where = 0x1800; i < 10; ++i) { textAt[i] = where; std::memcpy(file.data() + at(where), texts[i], strlen(texts[i])); where += 0x20; }
        // idActor: size 0x10, health float at +8 with a comment.
        f64(at(0x1100), va(textAt[0])); f32(at(0x1110), 0xFFFFFFFF); f32(at(0x1118), 0x10); f64(at(0x1128), va(0x1300));
        f64(at(0x1300), va(textAt[3])); f64(at(0x1310), va(textAt[2])); f32(at(0x1318), 8); f32(at(0x131C), 4); f64(at(0x1330), va(textAt[9]));
        // idPlayer : idActor, size 0x20: weapon idWeapon* at +0x18, god a bit field; the list ends with an empty entry.
        f64(at(0x1158), va(textAt[1])); f64(at(0x1160), va(textAt[0])); f32(at(0x1168), 0xFFFFFFFF); f32(at(0x1170), 0x20); f64(at(0x1180), va(0x1400));
        f64(at(0x1400), va(textAt[5])); f64(at(0x1408), va(textAt[6])); f64(at(0x1410), va(textAt[4])); f32(at(0x1418), 0x18); f32(at(0x141C), 8);
        f64(at(0x1458), va(textAt[8])); f64(at(0x1468), va(textAt[7])); f32(at(0x1474), 0xFFFFFFFF);
        std::string error, notPe;
        const auto types = ce::readIdTechTypesInPEBytes(file, &error);
        const auto* player = ce::findIdTechClass(types, "idPlayer");
        const auto all = ce::idTechAllFields(types, "idPlayer");
        const std::vector<uint8_t> text = {'h', 'e', 'l', 'l', 'o'};
        const bool ok = types.classes.size() == 2 && player && player->base == "idActor" && player->size == 0x20 && player->fields.size() == 2 &&
                        player->fields[0].type == "idWeapon*" && player->fields[0].offset == 0x18 && player->fields[1].bitField &&
                        all.size() == 3 && all[0].name == "health" && all[0].offset == 8 && all[0].comment == "the player's health" &&
                        ce::readIdTechTypesInPEBytes(text, &notPe).classes.empty() && !notPe.empty();
        printf("  id Tech type information in a program's file: classes, base classes and variables with offsets and comments: %s\n", ok ? "OK" : "FAILED");
        if (!ok) printf("    classes=%zu error=%s\n", types.classes.size(), error.c_str());
        char path[] = "/tmp/wolfce-idtech-XXXXXX";
        const int fd = mkstemp(path);
        bool agentOk = false;
        if (fd >= 0) {
            agentOk = write(fd, file.data(), file.size()) == static_cast<ssize_t>(file.size());
            close(fd);
            auto args = [](const std::string& t) { ce::json::Value v; ce::json::parse(t, v); return v; };
            ce::AgentSessionOptions readOnly;
            ce::AgentSession agent(readOnly);
            auto one = agent.call("idtech_classes", args(std::string("{\"program\":\"") + path + "\",\"class\":\"idPlayer\"}"));
            const auto* vars = one.content.get("variables");
            agentOk = agentOk && !one.isError && vars && vars->arrayValue.size() == 3 && vars->arrayValue[0].getString("name") == "health" &&
                      vars->arrayValue[0].getString("comment") == "the player's health" && vars->arrayValue[2].getString("name") == "god" &&
                      vars->arrayValue[2].get("bit_field") != nullptr;
            if (!agentOk) printf("    %s\n", ce::json::dump(one.content).c_str());
            unlink(path);
        }
        printf("  idtech_classes (agent tool) reads a class's variables from the file without a game: %s\n", agentOk ? "OK" : "FAILED");
    }

    // A real program: this test's own classes in a child of it. The child
    // keeps three objects of one class and one of another on its heap.
    isolated([] {
        int fds[2];
        if (pipe(fds) != 0) { printf("  a running program's classes and objects: FAILED\n"); return; }
        pid_t child = fork();
        if (child == 0) {
            close(fds[0]);
            static wolf_rtti_test::Creature* kept[4];
            kept[0] = new wolf_rtti_test::Hero; kept[1] = new wolf_rtti_test::Hero; kept[2] = new wolf_rtti_test::Hero;
            kept[3] = new wolf_rtti_test::Monster;
            static wolf_rtti_test::Creature* plain = new wolf_rtti_test::Creature;   // an object of the base class itself
            uintptr_t made[6];
            for (int i = 0; i < 4; ++i) made[i] = reinterpret_cast<uintptr_t>(kept[i]);
            made[4] = reinterpret_cast<uintptr_t>(&kept[0]);   // where this program keeps the first one
            made[5] = reinterpret_cast<uintptr_t>(plain);
            ssize_t wr = write(fds[1], made, sizeof(made)); (void)wr;
            for (;;) usleep(100000);
            _exit(0);
        }
        close(fds[1]);
        uintptr_t made[6] = {};
        (void)!read(fds[0], made, sizeof(made));
        close(fds[0]);
        LinuxProcessHandle live(child);
        const auto ranges = ce::unrealModuleRanges(live);
        const auto classes = ce::listRttiClasses(live, ranges);
        const ce::RttiClass *hero = nullptr, *monster = nullptr;
        for (const auto& cls : classes) {
            if (cls.name == "wolf_rtti_test::Hero") hero = &cls;
            if (cls.name == "wolf_rtti_test::Monster") monster = &cls;
        }
        // Old buffers of this test program hold words equal to a vtable's
        // address too (lists of the program's own pointers), so more than
        // the three objects can be reported: all three must be among them.
        auto has = [](const std::vector<uintptr_t>& list, uintptr_t value) { return std::find(list.begin(), list.end(), value) != list.end(); };
        std::vector<uintptr_t> heroes, monsters;
        if (hero) heroes = ce::findRttiObjects(live, {hero->vtable});
        if (monster) monsters = ce::findRttiObjects(live, {monster->vtable});
        const bool liveOk = hero && monster && !hero->bases.empty() && hero->bases[0] == "wolf_rtti_test::Creature" &&
                            has(heroes, made[0]) && has(heroes, made[1]) && has(heroes, made[2]) && !has(heroes, made[3]) &&
                            has(monsters, made[3]) && !has(monsters, made[0]) && classes.size() >= 3;
        // The base class has its real vtable too (a pointer to its type_info
        // inside a derived class's type_info was once taken for it): its own
        // object is found.
        bool baseFound = false;
        for (const auto& cls : classes)
            if (cls.name == "wolf_rtti_test::Creature") baseFound = has(ce::findRttiObjects(live, {cls.vtable}), made[5]);
        printf("  a running program: an object of a base class is found by the base's own vtable: %s\n", baseFound ? "OK" : "FAILED");
        // A Hero's 100 hit points and 7 gold are found inside it, by value.
        {
            const std::vector<std::pair<std::string, std::vector<uint8_t>>> hp = {{"i32", {100, 0, 0, 0}}}, gold = {{"i32", {7, 0, 0, 0}}};
            const auto atHp = ce::findValueInObjects(live, {made[0]}, hp, sizeof(wolf_rtti_test::Hero), 0);
            const auto atGold = ce::findValueInObjects(live, {made[0]}, gold, sizeof(wolf_rtti_test::Hero), 0);
            const bool inside = atHp.size() == 1 && atHp[0].offset == 8 && !atHp[0].inner &&     // after the vtable pointer
                                atGold.size() == 1 && atGold[0].offset == 12;
            printf("  a running program: a value is found inside the object, at its field's offset: %s\n", inside ? "OK" : "FAILED");
        }
        // The child keeps its objects in a static array: that place is found.
        bool keptFound = false;
        for (const auto& pointer : ce::findStaticPointersTo(live, ranges, {made[0]}))
            keptFound = keptFound || (pointer.address == made[4] && pointer.object == made[0]);
        printf("  a running program: the static place that points to an object: %s\n", keptFound ? "OK" : "FAILED");
        kill(child, SIGKILL); waitpid(child, nullptr, 0);
        printf("  a running program: its classes by name (%zu) and the live objects of two of them: %s\n", classes.size(), liveOk ? "OK" : "FAILED");
    }, "a running program's classes and objects");
}

// Every broken pointer record at once (core/pointer_table_repair): after an
// "update" that moved game.exe's data by +0x100, two records agree on that
// shift; a decoy slot fits only one of them; a record that still reads is
// left alone; and a broken record no shared shift fits is listed by hand.
void test_pointer_table_repair() {
    printf("\n── Test: Repair a Copy: every broken pointer record at once ──\n");
    const uintptr_t image = 0x140000000, heap = 0x500000;
    std::vector<uint8_t> data(0x4000, 0), objects(0x5000, 0);
    auto put64 = [](std::vector<uint8_t>& m, size_t at, uint64_t v) { std::memcpy(m.data() + at, &v, 8); };
    auto putFloat = [](std::vector<uint8_t>& m, size_t at, float v) { std::memcpy(m.data() + at, &v, 4); };
    put64(data, 0x2100, heap);              // Health's base, moved from +2000
    putFloat(objects, 0x10, 100.0f);
    put64(data, 0x2108, heap + 0x1000);     // Ammo's base, moved from +2008
    put64(objects, 0x1020, heap + 0x2000);
    uint32_t ammo = 42;
    std::memcpy(objects.data() + 0x2008, &ammo, 4);
    put64(data, 0x2050, heap + 0x3000);     // a decoy: a float at +0x10 too, but no other record moved +0x50
    putFloat(objects, 0x3010, 5.0f);
    put64(data, 0x2200, heap + 0x4000);     // Gold: still reads
    put64(data, 0x1F00, heap + 0x4800);     // a slot whose float is not a game value
    const uint32_t nan = 0x7FC00000;
    std::memcpy(objects.data() + 0x4810, &nan, 4);
    FakeProcessHandle game({{{image, data.size(), MemProt::ReadWrite, MemType::Image, MemState::Committed, "game.exe"}, data},
                            {{heap, objects.size(), MemProt::ReadWrite, MemType::Private, MemState::Committed, ""}, objects}},
                           {{image, data.size(), "game.exe", "game.exe", true}});
    auto record = [](int id, const char* name, const char* address, std::vector<int64_t> offsets, ValueType type) {
        CheatEntry e;
        e.id = id; e.description = name; e.addressString = address; e.offsets = std::move(offsets); e.type = type;
        return e;
    };
    CheatTable table;
    table.entries = {record(1, "Health", "game.exe+2000", {0x10}, ValueType::Float),
                     record(2, "Ammo", "\"game.exe\"+2008", {0x8, 0x20}, ValueType::Int32),   // CE order: last offset first
                     record(3, "Gold", "game.exe+2200", {0x0}, ValueType::Int32),
                     record(4, "Lost", "game.exe+3000", {0x7F0}, ValueType::Int32),
                     record(5, "A plain address", "500010", {}, ValueType::Float)};
    const auto path = ce::recordPointerPath(table.entries[1]);
    bool parsed = path && path->module == "game.exe" && path->baseOffset == 0x2008 &&
                  path->offsets == std::vector<int32_t>{0x20, 0x8} && !ce::recordPointerPath(table.entries[4]);
    printf("  a record's pointer path, offsets in the order they are applied: %s\n", parsed ? "OK" : "FAILED");

    const auto repair = ce::repairPointerRecords(game, table);
    auto entry = [&](int id) -> const CheatEntry* {
        for (const auto& e : repair.table.entries) if (e.id == id) return &e;
        return nullptr;
    };
    bool repaired = repair.checked == 4 && repair.repaired.size() == 2 && repair.notRepaired.size() == 1 &&
                    repair.repaired[0].shift == 0x100 && repair.repaired[0].agreeing == 2 && repair.repaired[0].valueNow == "100" &&
                    entry(1) && entry(1)->addressString == "game.exe+2100" &&
                    entry(2) && entry(2)->addressString == "\"game.exe\"+2108" && entry(2)->offsets == std::vector<int64_t>{0x8, 0x20} &&
                    entry(3) && entry(3)->addressString == "game.exe+2200" && entry(4) && entry(4)->addressString == "game.exe+3000" &&
                    repair.notRepaired[0].find("Lost") != std::string::npos && table.entries[0].addressString == "game.exe+2000";
    printf("  the shift two records share wins over a decoy; a working and an unfit record stay: %s\n", repaired ? "OK" : "FAILED");
    if (!repaired) printf("%s\n", ce::pointerRepairReport(repair).c_str());

    ce::TableRepair combined;
    combined.table = table;
    ce::addPointerRepairs(game, combined);
    const std::string report = ce::repairReport(combined);
    bool merged = combined.changes.size() == 2 && combined.changes[0].what == "pointer" && combined.needsHandFix.size() == 1 &&
                  report.find("its pointer path is now") != std::string::npos;
    printf("  Repair a Copy lists the pointer repairs with the code ones: %s\n", merged ? "OK" : "FAILED");

    // A machine Wolf CE does not know (no byte order): the broken records are
    // named and left as they are, nothing is thrown (found by fuzz_update_proof).
    struct NoMachine final : FakeProcessHandle {
        using FakeProcessHandle::FakeProcessHandle;
        TargetDescription targetDescription() override { return ProcessHandle::targetDescription(); }
    };
    NoMachine unknown({{{image, data.size(), MemProt::ReadWrite, MemType::Image, MemState::Committed, "game.exe"}, data}},
                      {{image, data.size(), "game.exe", "game.exe", true}});
    bool leftAlone = false;
    try {
        const auto none = ce::repairPointerRecords(unknown, table);
        leftAlone = none.repaired.empty() && !none.notRepaired.empty() &&
                    none.notRepaired[0].find("byte order") != std::string::npos;
    } catch (const std::exception&) {}
    printf("  on a machine of unknown byte order the records are left as they are, nothing thrown: %s\n", leftAlone ? "OK" : "FAILED");
    g_test_failures += leftAlone ? 0 : 1;
}

void test_unreal_reader_reads() {
    printf("\n── Test: Unreal object searches read little per object ──\n");
    // Find the player took 45 s on Remnant: From the Ashes (390,480 objects):
    // every object was decoded, outer path and all, before its class or name
    // was compared. Now the item array is read in blocks and only the class
    // pointer (instances) or the name (findObjects) is read first.
    auto put64 = [](std::vector<uint8_t>& memory, size_t at, uint64_t value) { std::memcpy(memory.data() + at, &value, 8); };
    auto put32 = [](std::vector<uint8_t>& memory, size_t at, uint32_t value) { std::memcpy(memory.data() + at, &value, 4); };
    auto put16 = [](std::vector<uint8_t>& memory, size_t at, uint16_t value) { std::memcpy(memory.data() + at, &value, 2); };
    struct Counting : FakeProcessHandle {
        using FakeProcessHandle::FakeProcessHandle;
        size_t reads = 0;
        Result<size_t> read(uintptr_t address, void* buffer, size_t size) override {
            ++reads;
            return FakeProcessHandle::read(address, buffer, size);
        }
    };
    const uintptr_t block = 0x200000, heap = 0x1000000, items = 0x3000000, tables = 0x100000;
    std::vector<uint8_t> blockMemory(0x1000, 0);
    size_t cursor = 0;
    auto addName = [&](const std::string& text) {
        cursor = (cursor + 1) & ~size_t(1);
        const uint32_t index = static_cast<uint32_t>(cursor / 2);
        put16(blockMemory, cursor, static_cast<uint16_t>(text.size() << 6 | ((text.size() * 7 + 3) & 0x1F) << 1));
        std::memcpy(blockMemory.data() + cursor + 2, text.data(), text.size());
        cursor += 2 + text.size();
        return index;
    };
    addName("None");
    addName("ByteProperty");
    const uint32_t nCore = addName("/Script/CoreUObject"), nPackage = addName("Package"), nClass = addName("Class"),
                   nThing = addName("Thing"), nDecoy = addName("Decoy");
    constexpr int kDecoys = 3000;
    const int total = 4 + kDecoys + 2;
    std::vector<uint8_t> heapMemory(size_t(total) * 0x40, 0), itemMemory(size_t(total) * 0x18, 0);
    auto object = [&](int i, int cls, uint32_t name, int outer) {
        put64(heapMemory, i * 0x40 + 0x10, heap + cls * 0x40);
        put32(heapMemory, i * 0x40 + 0x18, name);
        put64(heapMemory, i * 0x40 + 0x20, outer < 0 ? 0 : heap + outer * 0x40);
        put64(itemMemory, i * 0x18, heap + i * 0x40);
    };
    object(0, 1, nCore, -1);     // Package /Script/CoreUObject
    object(1, 2, nPackage, 0);   // Class Package
    object(2, 2, nClass, 0);     // Class Class
    object(3, 2, nThing, 0);     // Class Thing
    for (int i = 0; i < kDecoys; ++i) object(4 + i, 1, nDecoy, 0);   // packages named Decoy
    object(4 + kDecoys, 3, nThing, 0);       // two Things
    object(5 + kDecoys, 3, nThing, 0);
    std::vector<uint8_t> tableMemory(0x2000, 0);
    put64(tableMemory, 0x10, block);                          // FNamePool: Blocks[0]
    put64(tableMemory, 0x1000 + 0x10, tables + 0x1800);       // FUObjectArray: chunk table
    put32(tableMemory, 0x1000 + 0x20, total);
    put32(tableMemory, 0x1000 + 0x24, total);
    put64(tableMemory, 0x1800, items);
    auto segment = [](uintptr_t base, std::vector<uint8_t> data) {
        return FakeProcessHandle::Segment{{base, data.size(), MemProt::ReadWrite, MemType::Private, MemState::Committed, ""},
                                          std::move(data)};
    };
    Counting proc({segment(tables, tableMemory), segment(block, blockMemory), segment(heap, heapMemory),
                   segment(items, itemMemory)}, {});
    ce::UnrealReader reader(proc, tables, tables + 0x1000);
    proc.reads = 0;
    const auto things = reader.instances(heap + 3 * 0x40, 16);
    const size_t instanceReads = proc.reads;
    proc.reads = 0;
    const auto named = reader.findObjects("/Script/CoreUObject.Thing", 8);
    const size_t findReads = proc.reads;
    proc.reads = 0;
    size_t classTotal = 0;
    const auto classes = reader.searchClasses("thin", 10, 2'000'000, &classTotal);
    const size_t searchReads = proc.reads;
    // About one read per object (its class, or its name) plus the blocks:
    // decoding each object, as before, took about ten.
    const bool ok = things.size() == 2 && things[0].address == heap + (4 + kDecoys) * 0x40 && things[0].path == "/Script/CoreUObject.Thing" &&
                    named.size() == 3 && named[0].className == "Class" && instanceReads < total + 200 && findReads < total + 200 &&
                    classes.size() == 1 && classes[0].name == "Thing" && classTotal == 1 && searchReads < total + 200;
    printf("  live objects, objects by name and a class search, about one read per object (%zu, %zu and %zu reads for %d objects): %s\n",
           instanceReads, findReads, searchReads, total, ok ? "OK" : "FAILED");
}

void test_dotnet_metadata() {
    printf("\n── Test: a .NET assembly's classes from its file ──\n");
    namespace fs = std::filesystem;
    const fs::path fixture = fs::path(CE_SOURCE_DIR) / "fuzz" / "corpus" / "dotnet_metadata" / "wolffixture.dll";
    std::ifstream in(fixture, std::ios::binary);
    std::vector<uint8_t> bytes((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    std::string error;
    const auto assembly = ce::parseDotnetAssembly(bytes.data(), bytes.size(), &error);
    auto find = [&](const std::string& name) -> const ce::DotnetType* {
        if (assembly) for (const auto& t : assembly->types) if (t.fullName == name) return &t;
        return nullptr;
    };
    auto fieldType = [](const ce::DotnetType* t, const std::string& name) {
        if (t) for (const auto& f : t->fields) if (f.name == name) return f.type;
        return std::string("(none)");
    };
    const auto* player = find("Game.PlayerData");
    const bool headerOk = assembly && assembly->name == "WolfFixture" && assembly->version == "1.2.3.4" &&
                          assembly->runtimeVersion == "v4.0.30319" && assembly->types.size() == 8 && !find("<Module>");
    const bool typesOk = player && player->base == "Game.Unit" && player->ns == "Game" && find("Game.Unit") &&
                         find("Game.Unit")->base == "System.Object" && find("Game.Stats") && find("Game.Stats")->isValueType &&
                         find("Game.Kind") && find("Game.Kind")->isEnum && find("Game.IThing") && find("Game.IThing")->isInterface &&
                         find("Game.Box") && find("Game.PlayerData/Inner") && find("Game.PlayerData/Inner")->ns.empty();
    bool countStatic = false, maxLevelConst = false, goldStored = false;
    if (player)
        for (const auto& f : player->fields) {
            if (f.name == "count") countStatic = f.isStatic && !f.isLiteral;
            if (f.name == "MaxLevel") maxLevelConst = f.isLiteral;
            if (f.name == "gold") goldStored = !f.isStatic && !f.isLiteral;
        }
    const bool flagsOk = countStatic && maxLevelConst && goldStored;
    const bool fieldsOk = fieldType(player, "gold") == "long" && fieldType(player, "name") == "string" &&
                          fieldType(player, "items") == "List<Item>" && fieldType(player, "flags") == "Dictionary<string, int[]>" &&
                          fieldType(player, "grid") == "double[,]" && fieldType(player, "slots") == "Item[]" &&
                          fieldType(player, "stats") == "Stats" && fieldType(player, "kind") == "Kind" &&
                          fieldType(find("Game.Unit"), "speed") == "float" && fieldType(find("Game.Stats"), "defense") == "ushort" &&
                          fieldType(find("Game.Item"), "id") == "byte" && fieldType(find("Game.Box"), "value") == "T0" &&
                          fieldType(find("Game.PlayerData/Inner"), "open") == "bool";
    // Cut short anywhere, or with a byte changed anywhere in the metadata: no crash,
    // and a cut file is refused or reads as fewer types.
    bool cutOk = true;
    for (size_t n = 0; n < bytes.size(); n += 37) {
        const auto part = ce::parseDotnetAssembly(bytes.data(), n);
        if (part && part->types.size() > 8) cutOk = false;
    }
    size_t changedRead = 0;
    for (size_t at = 0; at < bytes.size(); ++at) {
        std::vector<uint8_t> changed = bytes;
        changed[at] ^= 0xA5;
        changedRead += ce::parseDotnetAssembly(changed.data(), changed.size()).has_value();
    }
    std::string why;
    const bool refuseOk = !ce::parseDotnetAssembly(nullptr, 0, &why) && !why.empty() &&
                          !ce::readDotnetAssembly((fs::path(CE_SOURCE_DIR) / "README.md").string(), &why) &&
                          why.find("MZ") != std::string::npos && !ce::readDotnetAssembly("/no/such/file.dll");
    // The game's assembly in its folder: Unity's Managed folder, else the largest
    // assembly that is not a library a game ships with.
    const fs::path dir = fs::temp_directory_path() / ("wolfce_dotnet_" + std::to_string(getpid()));
    std::error_code ec;
    fs::remove_all(dir, ec);
    fs::create_directories(dir / "Some Game_Data" / "Managed", ec);
    fs::copy_file(fixture, dir / "Some Game_Data" / "Managed" / "Assembly-CSharp.dll", ec);
    const bool unityOk = ce::gameAssemblyInFolder(dir.string()) == (dir / "Some Game_Data" / "Managed" / "Assembly-CSharp.dll").string();
    fs::remove_all(dir / "Some Game_Data", ec);
    fs::copy_file(fixture, dir / "MonoGame.Framework.dll", ec);
    { std::ofstream o(dir / "Launcher.exe", std::ios::binary); o << "MZ not a program"; }
    const bool libraryOnlyOk = ce::gameAssemblyInFolder(dir.string()).empty();
    fs::copy_file(fixture, dir / "Game.exe", ec);
    const bool programOk = ce::gameAssemblyInFolder(dir.string()) == (dir / "Game.exe").string() &&
                           ce::gameAssemblyInFolder((dir / "Game.exe").string()) == (dir / "Game.exe").string() &&
                           ce::gameAssemblyInFolder((dir / "none").string()).empty();
    fs::remove_all(dir, ec);
    printf("  the assembly's name, version and runtime, its types without <Module>: %s\n", headerOk ? "OK" : "FAILED");
    printf("  base classes, structs, enums, interfaces, nested classes (Outer/Inner): %s\n", typesOk ? "OK" : "FAILED");
    printf("  field types: primitives, string, generics, arrays of one and two ranks, structs, enums: %s\n", fieldsOk ? "OK" : "FAILED");
    printf("  static and const fields are marked: %s\n", flagsOk ? "OK" : "FAILED");
    printf("  a file cut short or with a byte changed reads without a crash (%zu of %zu changed ones still read): %s\n",
           changedRead, bytes.size(), cutOk ? "OK" : "FAILED");
    printf("  not an assembly, no file: refused with the reason: %s\n", refuseOk ? "OK" : "FAILED");
    printf("  the game's assembly in its folder (Unity, a program; not a library alone): %s\n",
           unityOk && libraryOnlyOk && programOk ? "OK" : "FAILED");
}

