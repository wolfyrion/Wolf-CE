// cecore_test: breakpoints with conditions, kernel and Vulkan helpers, Lua
// bindings, memory scans and the review regressions.
#include "scripting/lua_hotkeys.hpp"
#include "core/ct_file.hpp"
#include "platform/linux/game_detect.hpp"
#include "scripting/lua_long_call.hpp"
#include "scripting/table_check.hpp"
#include "scripting/table_corpus.hpp"
#include "scripting/lua_engine.hpp"
#include "scripting/lua_debugger.hpp"
#include "core/aa_templates.hpp"
#include "core/autoasm.hpp"
#include "scanner/memory_scanner.hpp"
#include <chrono>
#include <stdexcept>
#include <thread>
#include "test_target.hpp"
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
#include "scripting/lua_safe.hpp"
#include "core/simple_address_list.hpp"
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
#include <type_traits>
#include "core/x11_windows.hpp"
#include "core/table_files.hpp"
#include <optional>
#include "core/x11_input.hpp"
#include <csignal>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/select.h>
#include <poll.h>

#include "test/cecore_test.hpp"

void test_one_shot_breakpoints() {
    printf("\n── Test: One-shot breakpoints ──\n");

    BreakpointManager mgr;
    Breakpoint bp;
    bp.address = 0x5000;
    bp.oneShot = true;
    int id = mgr.add(bp);

    BreakpointHit hit{};
    hit.bpId = id;
    hit.address = bp.address;
    hit.rip = bp.address;
    hit.context.rip = hit.rip;

    bool firstMatched = mgr.recordHit(id, hit);
    bool secondMatched = mgr.recordHit(id, hit);
    auto bps = mgr.list();
    bool stillListed = std::any_of(bps.begin(), bps.end(), [id](const Breakpoint& listed) {
        return listed.id == id;
    });

    bool ok = firstMatched && !secondMatched && !stillListed && mgr.getHits(id).size() == 1;
    printf("  auto-remove after hit: %s\n", ok ? "OK" : "FAILED");
}

void test_thread_filtered_breakpoints() {
    printf("\n── Test: Thread-filtered breakpoints ──\n");

    BreakpointManager mgr;
    Breakpoint bp;
    bp.address = 0x6000;
    bp.threadFilter = 1234;
    int id = mgr.add(bp);

    BreakpointHit miss{};
    miss.bpId = id;
    miss.address = bp.address;
    miss.rip = bp.address;
    miss.tid = 4321;
    miss.context.rip = miss.rip;

    BreakpointHit match = miss;
    match.tid = bp.threadFilter;

    bool missed = mgr.recordHit(id, miss);
    bool matched = mgr.recordHit(id, match);

    auto bps = mgr.list();
    auto it = std::find_if(bps.begin(), bps.end(), [id](const Breakpoint& listed) {
        return listed.id == id;
    });

    bool ok = !missed && matched && it != bps.end() && it->hitCount == 1 &&
        mgr.getHits(id).size() == 1 && mgr.getHits(id).front().tid == bp.threadFilter;
    printf("  TID filter: %s\n", ok ? "OK" : "FAILED");
}

void test_managed_method_breakpoints() {
    printf("\n── Test: Managed method breakpoints ──\n");

    BreakpointManager mgr;
    ManagedMethodInfo method;
    method.type.typeHandle = 0x510040;
    method.type.name = "Player";
    method.type.namespaceName = "Game.Entities";
    method.type.runtimeKind = ManagedRuntimeKind::CoreCLR;
    method.methodName = "TakeDamage";
    method.signature = "(int)";
    method.metadataToken = 0x06000042;
    method.nativeAddress = 0x7fff00102030;
    method.nativeSize = 0x80;

    ManagedMethodBreakpointOptions options;
    options.oneShot = true;
    options.threadFilter = 77;
    options.condition = "rax == 10";
    int id = addManagedMethodBreakpoint(mgr, method, options);

    ManagedMethodInfo unresolved = method;
    unresolved.nativeAddress = 0;
    int unresolvedId = addManagedMethodBreakpoint(mgr, unresolved);

    auto bps = mgr.list();
    auto it = std::find_if(bps.begin(), bps.end(), [id](const Breakpoint& bp) {
        return bp.id == id;
    });

    bool ok = id > 0 &&
        unresolvedId == -1 &&
        it != bps.end() &&
        it->address == method.nativeAddress &&
        it->method == BpMethod::Software &&
        it->hwRegister == -1 &&
        it->oneShot &&
        it->threadFilter == 77 &&
        it->condition == "rax == 10" &&
        it->description == "Game.Entities.Player::TakeDamage(int) [token 0x6000042]";

    printf("  JIT address bridge: %s\n", ok ? "OK" : "FAILED");
}

void test_kernel_symbol_resolver() {
    printf("\n── Test: Kernel symbol resolver ──\n");

    std::istringstream kallsyms(
        "0000000000000000 T hidden_by_kptr_restrict\n"
        "ffffffff81000000 T startup_64\n"
        "ffffffff81000120 t secondary_startup_64\n"
        "ffffffffc0201000 t module_entry [testmod]\n"
        "ffffffffc0201100 T exported_entry [testmod]\n");

    KernelSymbolResolver resolver;
    bool loaded = resolver.load(kallsyms);

    bool lookupOk = resolver.lookup("startup_64") == 0xffffffff81000000ULL &&
        resolver.lookup("kernel!startup_64") == 0xffffffff81000000ULL &&
        resolver.lookup("testmod!module_entry") == 0xffffffffc0201000ULL &&
        resolver.lookup("hidden_by_kptr_restrict") == 0;
    bool resolveOk = resolver.resolve(0xffffffff81000124ULL) == "kernel!secondary_startup_64+0x4" &&
        resolver.resolve(0xffffffffc0201100ULL) == "testmod!exported_entry";

    std::istringstream zeroSymbols("0000000000000000 T visible_zero\n");
    KernelSymbolResolver zeroResolver;
    bool zeroLoaded = zeroResolver.load(zeroSymbols, true);
    bool zeroOk = zeroLoaded && zeroResolver.count() == 1;

    printf("  kallsyms parse: %s\n",
        (loaded && resolver.count() == 4 && lookupOk && resolveOk && zeroOk) ? "OK" : "FAILED");
}

void test_kernel_driver_client() {
    printf("\n── Test: Kernel driver client ──\n");

    KernelDriverClient client;
    uint64_t value = 0;
    auto unopened = client.readProcessMemory(getpid(), reinterpret_cast<uintptr_t>(&value), &value, sizeof(value));
    auto unopenedPhysical = client.readPhysicalMemory(0x1000, &value, sizeof(value));
    auto unopenedTranslate = client.translateVirtualAddress(getpid(), reinterpret_cast<uintptr_t>(&value));

    bool ioctlOk = CECORE_KMOD_IOC_PING != 0 &&
        CECORE_KMOD_IOC_READ_PROCESS_VM != CECORE_KMOD_IOC_WRITE_PROCESS_VM &&
        CECORE_KMOD_IOC_READ_PHYSICAL != CECORE_KMOD_IOC_WRITE_PHYSICAL &&
        CECORE_KMOD_IOC_TRANSLATE_VA != CECORE_KMOD_IOC_READ_PHYSICAL &&
        std::string(CECORE_KMOD_PATH) == "/dev/cecore";
    bool unopenedOk = !unopened &&
        unopened.error() == std::make_error_code(std::errc::bad_file_descriptor) &&
        !unopenedPhysical &&
        unopenedPhysical.error() == std::make_error_code(std::errc::bad_file_descriptor) &&
        !unopenedTranslate &&
        unopenedTranslate.error() == std::make_error_code(std::errc::bad_file_descriptor);

    printf("  ioctl wrapper: %s\n", (ioctlOk && unopenedOk) ? "OK" : "FAILED");
}

// The overlay layer in both bitnesses: two manifests with one layer name and
// library_arch; each Vulkan loader loads the library it can (a 32-bit game the
// 32-bit layer). Runs the real system loaders through two probe programs.
void test_vulkan_overlay_bitness() {
    printf("\n── Test: Vulkan overlay layer, 32-bit and 64-bit ──\n");
#if defined(CE_VK_LAYER_PROBE32) && defined(CE_VK_LAYER_PROBE64)
    auto dir = std::filesystem::temp_directory_path() / ("wolfce-layer-bits-" + std::to_string(getpid()));
    std::filesystem::create_directories(dir);
    std::string error;
    const bool wrote = writeVulkanOverlayManifest((dir / "VK_LAYER_CE_linux_overlay.json").string(), CE_VK_LAYER64_SO, error,
                                                  defaultVulkanOverlayLayerName(), "64") &&
                       writeVulkanOverlayManifest((dir / "VK_LAYER_CE_linux_overlay_32.json").string(), CE_VK_LAYER32_SO, error,
                                                  defaultVulkanOverlayLayerName(), "32");
    auto run = [&](const char* probe) {
        const std::string cmd = "VK_LAYER_PATH='" + dir.string() + "' VK_INSTANCE_LAYERS=VK_LAYER_CE_linux_overlay timeout 20 '" +
                                std::string(probe) + "' ce_vulkan_overlay_layer 2>/dev/null";
        std::string out;
        if (FILE* p = popen(cmd.c_str(), "r")) {
            char buf[512];
            while (fgets(buf, sizeof buf, p)) out += buf;
            pclose(p);
        }
        return out;
    };
    const std::string out32 = run(CE_VK_LAYER_PROBE32), out64 = run(CE_VK_LAYER_PROBE64);
    // In a program with the loader's symbols in the global scope (a game
    // linked against libvulkan) the layer still calls its own functions.
    ::setenv("PROBE_GLOBAL", "1", 1);
    const std::string outGlobal = run(CE_VK_LAYER_PROBE64);
    ::unsetenv("PROBE_GLOBAL");
    std::filesystem::remove_all(dir);
    if (out32.find("NOLOADER") != std::string::npos || out64.find("NOLOADER") != std::string::npos || out32.empty() || out64.empty()) {
        printf("  each loader loads its own layer: SKIPPED (no 32-bit and 64-bit Vulkan loader here)\n");
        return;
    }
    const bool ok = wrote && out32.find("layer32.so") != std::string::npos && out64.find("libce_vulkan_overlay_layer.so") != std::string::npos &&
                    out64.find("layer32") == std::string::npos;
    printf("  each loader loads its own layer (32-bit and 64-bit manifests): %s\n", ok ? "OK" : "FAILED");
    if (!ok) printf("    32: %s    64: %s", out32.c_str(), out64.c_str());
    const bool ownFunctions = outGlobal.find("DEVICES 0 ") != std::string::npos || outGlobal.find("DEVICES 5 ") != std::string::npos;
    printf("  the layer keeps its own functions in a game linked against the loader: %s\n", ownFunctions ? "OK" : "FAILED");
    if (!ownFunctions) printf("    %s\n", outGlobal.c_str());
#else
    printf("  each loader loads its own layer: SKIPPED (no 32-bit build of the layer)\n");
#endif
}

void test_vulkan_overlay_injector() {
    printf("\n── Test: Vulkan overlay injector ──\n");

    auto tempDir = std::filesystem::temp_directory_path() / "cecore-vulkan-layer-test";
    auto layerPath = (tempDir / "libce_vulkan_overlay_layer.so").string();
    auto manifestPath = (tempDir / "VK_LAYER_CE_linux_overlay.json").string();
    std::filesystem::remove_all(tempDir);

    auto manifest = makeVulkanOverlayManifest(layerPath);
    std::string error;
    bool wrote = writeVulkanOverlayManifest(manifestPath, layerPath, error);
    auto env = buildVulkanOverlayEnvironment(tempDir.string(), layerPath, "VK_LAYER_EXISTING");

    std::ifstream file(manifestPath, std::ios::binary);
    std::string written((std::istreambuf_iterator<char>(file)), std::istreambuf_iterator<char>());

    auto findEnv = [&](const std::string& name) {
        auto it = std::find_if(env.variables.begin(), env.variables.end(), [&](const auto& item) {
            return item.first == name;
        });
        return it == env.variables.end() ? std::string{} : it->second;
    };

    bool manifestOk = manifest.find("\"name\": \"VK_LAYER_CE_linux_overlay\"") != std::string::npos &&
        manifest.find("\"library_path\": \"" + layerPath + "\"") != std::string::npos &&
        written == manifest;
    bool envOk = env.layerName == "VK_LAYER_CE_linux_overlay" &&
        env.manifestPath == manifestPath &&
        findEnv("VK_LAYER_PATH") == tempDir.string() &&
        findEnv("VK_INSTANCE_LAYERS") == "VK_LAYER_EXISTING:VK_LAYER_CE_linux_overlay" &&
        findEnv("CE_VULKAN_OVERLAY") == "1";

    std::filesystem::remove_all(tempDir);
    printf("  manifest/env: %s\n",
        (wrote && error.empty() && manifestOk && envOk) ? "OK" : "FAILED");
}

#ifdef CE_HAVE_VULKAN
// Validates the built overlay layer's loader-facing contract by dlopen'ing the
// real .so and calling its interface directly: the loader-negotiation entry, the
// vkGetInstanceProcAddr resolution (hooked functions resolve, unknown ones give
// nullptr), and layer enumeration reporting our layer name. This exercises the
// error-prone part of Vulkan layer authoring deterministically, without a driver
// (creating a real VkInstance hangs the headless NVIDIA ICD, so it is avoided).
void test_vulkan_overlay_layer_interface() {
    printf("\n── Test: Vulkan overlay layer interface ──\n");

    void* h = dlopen(CE_VK_OVERLAY_LAYER_SO, RTLD_NOW | RTLD_LOCAL);
    if (!h) {
        printf("  layer interface: SKIPPED (dlopen: %s)\n", dlerror());
        return;
    }

    auto negotiate = reinterpret_cast<PFN_vkNegotiateLoaderLayerInterfaceVersion>(
        dlsym(h, "vkNegotiateLoaderLayerInterfaceVersion"));
    auto gipa = reinterpret_cast<PFN_vkGetInstanceProcAddr>(
        dlsym(h, "vkGetInstanceProcAddr"));
    auto eilp = reinterpret_cast<PFN_vkEnumerateInstanceLayerProperties>(
        dlsym(h, "vkEnumerateInstanceLayerProperties"));
    bool exportsOk = negotiate && gipa && eilp;

    bool negOk = false;
    if (negotiate) {
        VkNegotiateLayerInterface ni{};
        ni.sType = LAYER_NEGOTIATE_INTERFACE_STRUCT;
        ni.loaderLayerInterfaceVersion = 2;
        negOk = negotiate(&ni) == VK_SUCCESS &&
                ni.pfnGetInstanceProcAddr != nullptr &&
                ni.pfnGetDeviceProcAddr != nullptr;
    }

    bool procOk = false;
    if (gipa) {
        // Hooked entry points resolve; an unknown name must return nullptr.
        procOk = gipa(VK_NULL_HANDLE, "vkCreateInstance") != nullptr &&
                 gipa(VK_NULL_HANDLE, "vkGetInstanceProcAddr") != nullptr &&
                 gipa(VK_NULL_HANDLE, "vkEnumerateInstanceLayerProperties") != nullptr &&
                 gipa(VK_NULL_HANDLE, "vkNoSuchFunction_zzz") == nullptr;
    }

    bool enumOk = false;
    if (eilp) {
        uint32_t n = 0;
        enumOk = eilp(&n, nullptr) == VK_SUCCESS && n == 1;
        if (enumOk) {
            VkLayerProperties props{};
            uint32_t one = 1;
            enumOk = eilp(&one, &props) == VK_SUCCESS &&
                     std::string(props.layerName) == "VK_LAYER_CE_linux_overlay";
        }
    }

    dlclose(h);
    printf("  negotiate + proc resolution + enumeration: %s\n",
           (exportsOk && negOk && procOk && enumOk) ? "OK" : "FAILED");
}
#endif // CE_HAVE_VULKAN

void test_lua_file_aliases() {
    printf("\n── Test: Lua file aliases ──\n");

    auto path = std::filesystem::temp_directory_path() /
        ("cecore-lua-file-" + std::to_string(getpid()) + ".txt");

    LuaEngine lua;
    std::string script =
        "assert(writeFile([[" + path.string() + "]], 'hello'))\n"
        "assert(readFile([[" + path.string() + "]]) == 'hello')\n"
        "assert(getTempDir() ~= nil)\n"
        "assert(getCheatEngineDir() ~= nil)\n";

    auto err = lua.execute(script);
    std::filesystem::remove(path);

    printf("  readFile/writeFile: %s\n", err.empty() ? "OK" : "FAILED");
}

void test_lua_local_memory() {
    printf("\n── Test: Lua local memory ──\n");

    alignas(uintptr_t) uint8_t local[128] = {};
    auto base = reinterpret_cast<uintptr_t>(local);

    LuaEngine lua;
    std::string script =
        "local base = " + std::to_string(base) + "\n"
        "writeByteLocal(base, 0x2a)\n"
        "assert(readByteLocal(base) == 0x2a)\n"
        "writeSmallIntegerLocal(base + 2, -1234)\n"
        "assert(readSmallIntegerLocal(base + 2) == -1234)\n"
        "writeIntegerLocal(base + 8, 0x12345678)\n"
        "assert(readIntegerLocal(base + 8) == 0x12345678)\n"
        "writeQwordLocal(base + 16, 0x112233445566778)\n"
        "assert(readQwordLocal(base + 16) == 0x112233445566778)\n"
        "writePointerLocal(base + 24, base)\n"
        "assert(readPointerLocal(base + 24) == base)\n"
        "writeFloatLocal(base + 40, 3.5)\n"
        "assert(math.abs(readFloatLocal(base + 40) - 3.5) < 0.001)\n"
        "writeDoubleLocal(base + 48, 9.25)\n"
        "assert(math.abs(readDoubleLocal(base + 48) - 9.25) < 0.001)\n"
        "writeBytesLocal(base + 64, {1, 2, 3, 255})\n"
        "local bytes = readBytesLocal(base + 64, 4)\n"
        "assert(bytes[1] == 1 and bytes[2] == 2 and bytes[3] == 3 and bytes[4] == 255)\n"
        "writeStringLocal(base + 72, 'hello')\n"
        "assert(readStringLocal(base + 72, 16) == 'hello')\n";

    // write*Local is gated behind the untrusted-.CT opt-in; this test exercises
    // the legitimate use, so it opts in explicitly (see test_lua_localwrite_gate).
    setenv("CECORE_LUA_ALLOW_UNSAFE", "1", 1);
    auto err = lua.execute(script);
    setenv("CECORE_LUA_ALLOW_UNSAFE", "1", 1);   // the suite runs opted in

    printf("  read/write local variants: %s\n",
           err.empty() ? "OK" : ("FAILED (" + err + ")").c_str());
}

void test_lua_autoassemble_check() {
    printf("\n── Test: Lua autoAssembleCheck ──\n");

    LuaEngine lua;
    std::string script = R"lua(
local ok, msg = autoAssembleCheck([[
alloc(lua_check_block, 64)
lua_check_block:
db 90
]])
assert(ok == true and msg == nil)
)lua";

    auto err = lua.execute(script);

    printf("  autoAssembleCheck: %s\n", err.empty() ? "OK" : "FAILED");
}

void test_lua_utility_bindings() {
    printf("\n── Test: Lua utility bindings ──\n");

    LuaEngine lua;
    auto err = lua.execute(
        "showMessage('utility smoke test')\n"
        "assert(messageDialog('utility dialog', mtInformation, mbOK) == mrOK)\n"
        "local canvas = getScreenCanvas()\n"
        "assert(type(canvas) == 'table')\n"
        "assert(canvas.Width > 0 and canvas.Height > 0)\n"
        "assert(canvas.Pen.Color == 0xffffff)\n"
        "assert(canvas.Brush.Color == 0x000000)\n"
        "assert(canvas:TextOut(10, 20, 'hello'))\n"
        "assert(canvas:Line(0, 0, 10, 10))\n"
        "assert(canvas:getTextWidth('abcd') == 32)\n"
        "assert(canvas:getTextHeight('abcd') == 16)\n"
        "assert(canvas:getPixel(1, 1) == 0)\n"
        "assert(#canvas.commands == 2)\n");

    printf("  showMessage/messageDialog/getScreenCanvas: %s\n", err.empty() ? "OK" : "FAILED");
}

void test_lua_hotkey_bindings() {
    printf("\n── Test: Lua hotkey bindings ──\n");

    LuaEngine lua;
    auto err = lua.execute(
        "local hits = 0\n"
        "local hk = createHotkey(function() hits = hits + 1 end, VK_F1, VK_F2)\n"
        "local keys = hk:getKeys()\n"
        "assert(keys[1] == VK_F1 and keys[2] == VK_F2)\n"
        "assert(hk:trigger() == true and hits == 1)\n"
        "setHotkeyAction(hk, function() hits = hits + 10 end)\n"
        "assert(hk:doHotkey() == true and hits == 11)\n"
        "hk.Enabled = false\n"
        "assert(hk:trigger() == false and hits == 11)\n"
        "hk.Enabled = true\n"
        "assert(hk:trigger() == true and hits == 21)\n"
        "hk:destroy()\n"
        "assert(hk:trigger() == false and hits == 21)\n");

    printf("  createHotkey/setHotkeyAction: %s\n", err.empty() ? "OK" : "FAILED");

    // The GUI binds Lua hotkeys to the keyboard: a hotkey the script kept no
    // reference to stays bound (as in CE), runs with its own object, reports
    // its errors, and leaves the list when destroyed.
    std::vector<std::string> reported;
    ce::setLuaCallbackErrorHandler([&](const std::string& m) { reported.push_back(m); });
    int changes = 0;
    ce::setLuaHotkeysChangedHandler([&]() { ++changes; });
    const size_t before = ce::luaHotkeyBindings().size();
    auto err2 = lua.execute(
        "pressed = 0\n"
        "createHotkey(function(h) pressed = pressed + 1; assert(h.getKeys()[1] == VK_F1) end, VK_F1)\n"
        "boom = createHotkey(function() error('attach failed') end, {VK_CONTROL, VK_F2})\n"
        "collectgarbage(); collectgarbage()\n");
    auto bindings = ce::luaHotkeyBindings();
    bool bound = err2.empty() && bindings.size() == before + 2 && changes >= 2;
    int f1 = 0, ctrlF2 = 0;
    for (const auto& b : bindings) {
        const std::string seq = ce::ceKeysToKeySequence(b.keys);
        if (seq == "F1") f1 = b.id;
        if (seq == "Ctrl+F2") ctrlF2 = b.id;
    }
    bound = bound && f1 && ctrlF2 && ce::runLuaHotkey(f1);
    std::string why;
    const bool failed = !ce::runLuaHotkey(ctrlF2, &why) && why.find("attach failed") != std::string::npos &&
                        reported.size() == 1 && reported[0].find("attach failed") != std::string::npos;
    auto err3 = lua.execute("assert(pressed == 1); boom.destroy()");
    const bool removed = err3.empty() && ce::luaHotkeyBindings().size() == before + 1;
    // CE's GenericHotkey members: onHotkey, setOnHotkey/getOnHotkey, setKeys.
    const size_t beforeKeys = ce::luaHotkeyBindings().size();
    auto err4 = lua.execute(
        "hits = 0\n"
        "local h = createHotkey(function() end)\n"   // no keys yet: not bound
        "assert(#h.getKeys() == 0)\n"
        "h.onHotkey = function(sender) assert(sender == h); hits = hits + 1 end\n"
        "assert(type(h.onHotkey) == 'function' and h.getOnHotkey() == h.onHotkey)\n"
        "h.setKeys(VK_SHIFT, VK_F3)\n"
        "local k = h:getKeys(); assert(#k == 2 and k[1] == VK_SHIFT and k[2] == VK_F3)\n"
        "h:setKeys({VK_F4})\n"
        "assert(#h.getKeys() == 1 and h.getKeys()[1] == VK_F4)\n"
        "h2 = h\n");
    int f4 = 0;
    for (const auto& b : ce::luaHotkeyBindings())
        if (ce::ceKeysToKeySequence(b.keys) == "F4") f4 = b.id;
    const bool members = err4.empty() && ce::luaHotkeyBindings().size() == beforeKeys + 1 && f4 && ce::runLuaHotkey(f4) &&
                         lua.execute("assert(hits == 1); h2.setOnHotkey(nil); assert(h2.onHotkey == nil)").empty() &&
                         !ce::runLuaHotkey(f4) && lua.execute("h2.setKeys(); h2.destroy()").empty() &&
                         ce::luaHotkeyBindings().size() == beforeKeys;
    printf("  GenericHotkey onHotkey, setOnHotkey and setKeys: %s\n", members ? "OK" : "FAILED");
    if (!members) printf("    err=%s\n", err4.c_str());
    ce::setLuaCallbackErrorHandler({});
    ce::setLuaHotkeysChangedHandler({});
    printf("  Lua hotkeys bound to the keyboard, errors reported: %s\n", (bound && failed && removed) ? "OK" : "FAILED");
    if (!(bound && failed && removed))
        printf("    bound=%d failed=%d removed=%d before=%zu now=%zu changes=%d err=%s %s\n", bound, failed, removed,
               before, bindings.size(), changes, err2.c_str(), err3.c_str());
}

void test_lua_more_ce_functions() {
    printf("\n── Test: more of CE's Lua API ──\n");
    LuaEngine lua;
    auto err = lua.execute(
        "assert(('abcdef'):startsWith('abc') and not ('abcdef'):startsWith('b'))\n"
        "assert(endsWith('abcdef', 'def') and #('a,b,c'):split(',') == 3)\n"
        "createTableOption('UsesMono', 'Uses Mono', ctBoolean)\n"
        "assert(getTableOption('UsesMono') == false)\n"
        "setTableOption('UsesMono', true) assert(getTableOption('UsesMono') == true)\n"
        "setComment(0x1000, 'hp') assert(getComment(0x1000) == 'hp')\n"
        "assert(getTimeStamp():match('^%d%d:%d%d:%d%d%.%d%d%d$'))\n"
        "assert(isPaused() == false)\n"
        "setGlobalVariable('wolfTest', 7) assert(getGlobalVariable('wolfTest') == 7)\n"
        "assert(type(registerAutoAssemblerCommand) == 'function' and type(registerSymbolLookupCallback) == 'function')\n"
        "registerAutoAssemblerCommand('WOLFNOP', function() return 'nop' end)\n"
        "unregisterAutoAssemblerCommand('WOLFNOP')\n");
    printf("  string methods, options, comments, timestamps, AA commands: %s\n", err.empty() ? "OK" : "FAILED");
    if (!err.empty()) printf("    %s\n", err.c_str());

    // Batch 14: classes by name, method properties, property lists, list
    // overrides, the shared scan and speedhack callbacks.
    auto batch = lua.execute(R"lua(
        local sl = createClass("TStringList")
        sl.add("a") sl.add("b")
        assert(sl.Count == 2, "createClass")
        assert(not pcall(createClass, "TNoSuchClass"), "unknown class")
        local props = getPropertyList(sl)
        local hasCount = false
        for i = 0, props.Count - 1 do if props[i] == "Count" then hasCount = true end end
        assert(hasCount, "getPropertyList")
        props.destroy()
        assert(not pcall(function() return props.Count end), "destroyed list")
        local object = {}
        local f = function() return 1 end
        setMethodProperty(object, "OnClick", f)
        assert(getMethodProperty(object, "OnClick") == f, "method property")
        unregisterLuaFunctionHighlight("whatever")
        assert(getCurrentMemscan() ~= nil and getCurrentMemscan() == getCurrentMemscan(), "shared scan")
        local real = getProcessList()
        local id = registerProcessListCallback(function() return {{Pid = 4242, Name = "fake.exe"}} end)
        local list = getProcessList()
        assert(type(id) == "number" and list[4242] and list[4242].name == "fake.exe", "process override")
        registerModuleListCallback(function() return {{Name = "game.exe", Address = 0x400000, Size = 0x1000, Is64Bit = true}} end)
        local modules = enumModules()
        assert(#modules == 1 and modules[1].Name == "game.exe", "module override")
        registerModuleListCallback(function() return nil end)   -- nil: the next one, then the real list
        assert(enumModules()[1].Name == "game.exe", "nil passes on")
        local activated, speeds = 0, {}
        local sid = registerSpeedhackCallbacks(function() activated = activated + 1 return true, true end,
                                               function(speed) speeds[#speeds + 1] = speed return true, true end)
        assert(speedhack_setSpeed(2) == true and speedhack_setSpeed(3) == true, "handled")
        assert(activated == 1 and speeds[1] == 2 and speeds[2] == 3, "callbacks")
        registerSpeedhackCallbacks(nil, function(speed) return true, false, "no " .. speed end)
        local ok, message = pcall(speedhack_setSpeed, 5)
        assert(not ok and tostring(message):find("no 5"), "refused")
        unregisterSpeedhackCallbacks(sid)
    )lua");
    printf("  createClass, method properties, getPropertyList, list overrides, getCurrentMemscan, speedhack callbacks: %s\n",
           batch.empty() ? "OK" : "FAILED");
    if (!batch.empty()) printf("    %s\n", batch.c_str());

    // Batch 15: script windows as objects, structure forms, the assembler
    // mode, trainer features and the Windows-only answers.
    auto batch15 = lua.execute(R"lua(
        local aa = createAutoAssemblerForm("nop")
        assert(aa.Assemblescreen.Lines.Text:find("nop"), "AA script")
        aa.Assemblescreen.Lines.Text = "ret"
        assert(aa.TabScript[0]:find("ret") and aa.TabCount == 1, "tab 0 is the editor")
        aa.TabCount = 2 aa.TabScript[1] = "int3"
        assert(aa.TabScript[1] == "int3", "other tabs")
        aa.SaveDialog1.FileName = "x.cea" aa.Left = 10 aa.show()
        assert(aa.Left == 10 and aa.Visible, "window fields")
        local e = getLuaEngine()
        assert(e == getLuaEngine() and createLuaEngine() ~= e, "main Lua engine")
        e.mScript.Lines.Text = "print(1)"
        e.cbShowOnPrint.Checked = false
        assert(e.mOutput.Lines ~= nil and e.mScript.Lines.Text:find("print"), "Lua engine fields")
        local s = createStructure("Player") s.addToGlobalStructureList()
        assert(getStructure("Player") == s, "getStructure by name")
        local f = createStructureForm(0x1000, "Group 1", "Player")
        assert(f.MainStruct == s and f.ColumnCount == 1 and f.Column[0].Address == 0x1000, "structure form")
        f.Column[0].AddressText = "2000"
        assert(f.Column[0].Address == 0x2000 and f.Column[0].AddressText == "2000", "AddressText")
        local g = f.addGroup() local c = g.addColumns() c.Address = 0x3000
        assert(f.GroupCount == 2 and f.ColumnCount == 2 and f.Group[1].columns[0] == c, "groups")
        c.focus() assert(f.addColumn().Owner == g, "addColumn in the focused group")
        local forms = enumStructureForms()
        assert(#forms == 1 and forms[1] == f, "enumStructureForms")
        f.destroy() assert(#enumStructureForms() == 0, "destroyed form")
        s.removeFromGlobalStructureList()
        setAssemblerMode(0)
        local b32 = assemble("push eax")
        setAssemblerMode(1)
        local b64 = assemble("mov rax, rbx")
        assert(b32 and b32[1] == 0x50 and b64 and #b64 == 3, "assembler mode")
        assert(not pcall(setAssemblerMode, 2), "bad mode")
        local id = registerEXETrainerFeature("Extra file", function() return {} end)
        assert(type(id) == "number", "trainer feature") unregisterEXETrainerFeature(id)
        assert(getCEPatreonSessionID() == nil, "no Patreon session")
        local r, why = hookWndProc(0, function() end)
        assert(r == nil and why:find("not available on Linux"), "Windows-only")
        local r2, why2 = duplicateHandle(1)
        assert(r2 == nil and why2:find("not available on Linux"), "Windows handles")
        local none, reason = loadModule(createMemoryStream and createMemoryStream() or {})
        assert(none == nil and reason:find("path"), "loadModule from a stream")
        local noProcess = loadModule("/no/such/library.so")
        assert(not noProcess, "loadModule without a process")
    )lua");
    printf("  AA and Lua engine windows, structure forms, setAssemblerMode, trainer features, Windows-only answers: %s\n",
           batch15.empty() ? "OK" : "FAILED");
    if (!batch15.empty()) printf("    %s\n", batch15.c_str());

    // Batch 17: createHotkeyEx (down once per press, up once the keys are
    // let go), getWindow, createCECustomButton without windows.
    std::string batch17 = lua.execute(R"lua(
        downs, ups = 0, 0
        keyHeld = true
        realIsKeyPressed = isKeyPressed
        isKeyPressed = function() return keyHeld end   -- the key stays down until the test lets go
        exHotkey = createHotkeyEx(function() downs = downs + 1 end, function() ups = ups + 1 end, VK_F9)
        assert(exHotkey ~= nil, "createHotkeyEx")
        assert(type(getWindow(0, 0)) == "number" and getWindow(0, 5) == 0, "getWindow")
        assert(not pcall(createCECustomButton, nil), "no windows in wolfce-cli")
    )lua");
    int exId = 0;
    for (const auto& binding : ce::luaHotkeyBindings())
        if (binding.keys.size() == 1 && binding.keys[0] == 0x78) exId = binding.id;
    if (batch17.empty() && exId) {
        ce::runLuaHotkey(exId);
        ce::runLuaHotkey(exId);   // still held: no second down
        const std::string held = lua.execute("assert(downs == 1 and ups == 0, 'held: downs=' .. downs .. ' ups=' .. ups)\n"
                                             "keyHeld = false");
        for (int i = 0; i < 20 && ce::luaThreadsWaiting(lua.state()); ++i) { ce::runLuaThreads(lua.state()); usleep(10000); }
        batch17 = held + lua.execute("assert(downs == 1 and ups == 1, 'downs=' .. downs .. ' ups=' .. ups)\n"
                                     "isKeyPressed = realIsKeyPressed exHotkey.destroy()");
    } else if (batch17.empty()) {
        batch17 = "the createHotkeyEx hotkey is not bound";
    }
    printf("  createHotkeyEx, getWindow, createCECustomButton without windows: %s\n", batch17.empty() ? "OK" : "FAILED");
    if (!batch17.empty()) printf("    %s\n", batch17.c_str());

    // Batch 18: connectToCEServer(host, port), then openProcess(pid) goes
    // through that ceserver (Wolf CE's own server, on a child process).
    {
        ce::os::CeserverServer server;
        const uint16_t port = server.start(0);
        const pid_t child = fork();
        if (child == 0) { for (;;) pause(); }
        std::string remote = port && child > 0 ? "" : "no server or child";
        if (remote.empty()) {
            ce::LuaEngine remoteLua;
            remote = remoteLua.execute(
                "local ok, why = connectToCEServer('127.0.0.1', 1) assert(ok == false and why, 'closed port')\n"
                "assert(connectToCEServer('127.0.0.1', " + std::to_string(port) + ") == true, 'connect')\n"
                "assert(openProcess('" + std::to_string(child) + "') == " + std::to_string(child) + ", 'remote open')\n"
                "assert(isConnectedToCEServer(), 'through the ceserver')\n"
                "local none, why2 = openProcess('some-name') assert(none == nil and why2:find('process id'), 'names')\n"
                "assert(connectToCEServer() == true)\n");
        }
        if (child > 0) { kill(child, SIGKILL); waitpid(child, nullptr, 0); }
        server.stop();
        printf("  connectToCEServer and openProcess through it: %s\n", remote.empty() ? "OK" : "FAILED");
        if (!remote.empty()) printf("    %s\n", remote.c_str());
    }

    // createTableFile: a file added to the table, read back by findTableFile,
    // deleted, and handed to the next save.
    {
        char path[] = "/tmp/wolfce-table-file-XXXXXX";
        const int fd = mkstemp(path);
        if (fd >= 0) { (void)!write(fd, "return 42\n", 10); close(fd); }
        ce::LuaEngine filesLua;
        filesLua.setTableSections("<Files><Old.lua Encoding=\"Ascii85\">" + ce::encodeTableFile("old").value_or("") +
                                  "</Old.lua></Files>");
        const bool unchanged = !filesLua.changedTableSections();
        std::string files = filesLua.execute(std::string(
            "local blank = createTableFile('notes.txt')\n"
            "assert(blank and blank.Name == 'notes.txt' and blank.Stream.Size == 0, 'blank file')\n"
            "local f = createTableFile('My Module.lua', '") + path + "')\n"
            "assert(f.Stream.Size == 10, 'from a file')\n"
            "assert(findTableFile('My Module.lua').getData().Size == 10, 'found again')\n"
            "assert(findTableFile('Old.lua') ~= nil, 'the others stay')\n"
            "assert(not pcall(createTableFile, '/no/such/file', '/no/such/file'), 'unreadable')\n"
            "findTableFile('notes.txt').delete()\n"
            "assert(findTableFile('notes.txt') == nil, 'deleted')\n"
            "local temp = createTableFile('temp.txt') temp.Stream.writeString('x')\n"
            "assert(temp.DoNotSave == false, 'saved by default') temp.DoNotSave = true\n"
            "assert(temp.DoNotSave and findTableFile('temp.txt') == nil and temp.Stream.Size == 1, 'DoNotSave takes it out')\n"
            "temp.DoNotSave = false assert(findTableFile('temp.txt').Stream.Size == 1, 'and back with its bytes')\n"
            "temp.DoNotSave = true\n");
        const auto sections = filesLua.changedTableSections();
        if (files.empty() && (!unchanged || !sections)) files = "the change is not marked for saving";
        if (files.empty()) {
            const auto saved = ce::tableFilesFromXml(*sections);
            const auto module = saved.find("My Module.lua");
            if (saved.size() != 2 || module == saved.end() || ce::decodeTableFile(module->second) != std::optional<std::string>("return 42\n"))
                files = "saved sections: " + *sections;
        }
        std::remove(path);
        printf("  createTableFile, TableFile.delete and the saved sections: %s\n", files.empty() ? "OK" : "FAILED");
        if (!files.empty()) printf("    %s\n", files.c_str());
    }

    // SymbolList: symbols with sizes, looked up both ways, put in the symbol
    // handler by register() and taken out by unregister().
    {
        LuaEngine engine;
        const auto symbols = engine.execute(
            "local l = createSymbolList()\n"
            "l.addSymbol('', 'wolf_fn', 0x5000, 0x20)\n"
            "l:addSymbol('game', 'wolf_data', 0x6000, 4, false, {returntype='int', parameters='int x'})\n"
            "assert(l.getSymbolFromAddress(0x5010).searchkey == 'wolf_fn')\n"
            "assert(l.getSymbolFromAddress(0x5020) == nil)\n"
            "assert(l.getSymbolFromString('wolf_data').returntype == 'int')\n"
            "assert(getAddressSafe('wolf_fn') == nil, 'not registered yet')\n"
            "l.register()\n"
            "assert(getAddressSafe('wolf_fn') == 0x5000, 'registered')\n"
            "assert(#enumRegisteredSymbolLists() == 1)\n"
            "l.deleteSymbol(0x6000) assert(l.getSymbolFromString('wolf_data') == nil and getAddressSafe('wolf_data') == nil)\n"
            "l.unregister() assert(getAddressSafe('wolf_fn') == nil and #enumRegisteredSymbolLists() == 0)\n"
            "local c = createSymbolList({one = 0x10, two = 0x20}, 'compiled')\n"
            "assert(getAddressSafe('two') == 0x20 and c.Name == 'compiled')\n"
            "local m = getMainSymbolList() assert(m.getSymbolFromString('one').address == 0x10)\n"
            "l.addModule('game', '/x/game', 0x400000, 0x1000, true) assert(l.getModuleList()[1].modulename == 'game')\n"
            "l.deleteModule('game') assert(#l.getModuleList() == 0)\n");
        printf("  SymbolList: lookups, register/unregister, a list from compile's table, the main list: %s\n",
               symbols.empty() ? "OK" : ("FAILED (" + symbols + ")").c_str());
    }

    // getInternet: getURL and postURL against a server on this computer; other
    // hosts are blocked unless unsafe Lua is allowed.
    if (access("/usr/bin/curl", X_OK) != 0) {
        printf("  getInternet: SKIPPED (no curl)\n");
    } else {
        const int server = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
        sockaddr_in at{};
        at.sin_family = AF_INET;
        at.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        socklen_t length = sizeof(at);
        const bool listening = server >= 0 && bind(server, reinterpret_cast<sockaddr*>(&at), sizeof(at)) == 0 &&
                               listen(server, 4) == 0 && getsockname(server, reinterpret_cast<sockaddr*>(&at), &length) == 0;
        // Two requests: a GET answered "hello", a POST answered with its body.
        std::thread answer([server, listening] {
            for (int i = 0; listening && i < 2; ++i) {
                const int client = accept(server, nullptr, nullptr);
                if (client < 0) return;
                std::string request;
                char buffer[4096];
                for (ssize_t n; request.find("\r\n\r\n") == std::string::npos && (n = read(client, buffer, sizeof buffer)) > 0;)
                    request.append(buffer, static_cast<size_t>(n));
                std::string body = "hello";
                if (request.rfind("POST", 0) == 0) {
                    const auto lengthAt = request.find("Content-Length: ");
                    const size_t want = lengthAt == std::string::npos ? 0 : std::stoul(request.substr(lengthAt + 16));
                    body = request.substr(request.find("\r\n\r\n") + 4);
                    for (ssize_t n; body.size() < want && (n = read(client, buffer, sizeof buffer)) > 0;)
                        body.append(buffer, static_cast<size_t>(n));
                    if (request.find("X-Wolf: yes") != std::string::npos) body += "+header";
                }
                const std::string reply = "HTTP/1.0 200 OK\r\nContent-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body;
                (void)!write(client, reply.data(), reply.size());
                close(client);
            }
        });
        const std::string base = "http://127.0.0.1:" + std::to_string(ntohs(at.sin_port));
        const char* unsafe = std::getenv("CECORE_LUA_ALLOW_UNSAFE");
        const std::string savedUnsafe = unsafe ? unsafe : "";
        const char* wolfUnsafe = std::getenv("WOLFCE_LUA_ALLOW_UNSAFE");
        const std::string savedWolfUnsafe = wolfUnsafe ? wolfUnsafe : "";
        unsetenv("CECORE_LUA_ALLOW_UNSAFE");
        unsetenv("WOLFCE_LUA_ALLOW_UNSAFE");
        std::string internet = listening ? "" : "no local server";
        if (internet.empty()) {
            LuaEngine engine;   // unsafe Lua off: only this computer
            internet = engine.execute(
                "local i = getInternet('wolf')\n"
                "assert(i.getURL('" + base + "/x') == 'hello', 'GET')\n"
                "i.Header = 'X-Wolf: yes'\n"
                "assert(i:postURL('" + base + "/y', 'a=1&b=2') == 'a=1&b=2+header', 'POST')\n"
                "local none, why = i.getURL('http://198.51.100.7/')\n"
                "assert(none == nil and why:find('blocked'), 'another host is blocked')\n"
                "assert(i.getURL('file:///etc/passwd') == nil and i.getURL('-x') == nil, 'not http')\n");
        }
        if (unsafe) setenv("CECORE_LUA_ALLOW_UNSAFE", savedUnsafe.c_str(), 1);
        if (wolfUnsafe) setenv("WOLFCE_LUA_ALLOW_UNSAFE", savedWolfUnsafe.c_str(), 1);
        shutdown(server, SHUT_RDWR);
        close(server);
        answer.join();
        printf("  getInternet: getURL and postURL here, other hosts blocked: %s\n", internet.empty() ? "OK" : ("FAILED (" + internet + ")").c_str());
    }

    // getSettings: CE's Settings object, kept in Wolf CE's own settings file.
    {
        char folder[] = "/tmp/wolfce-settings-XXXXXX";
        std::string settings = mkdtemp(folder) ? "" : "no temporary folder";
        const char* oldConfig = std::getenv("XDG_CONFIG_HOME");
        const std::string savedConfig = oldConfig ? oldConfig : "";
        if (settings.empty()) {
            setenv("XDG_CONFIG_HOME", folder, 1);
            LuaEngine engine;
            settings = engine.execute(
                "local s = getSettings('VersionCheck')\n"
                "assert(s.Path == 'VersionCheck' and s.Value['missing'] == '', 'empty by default')\n"
                "assert(getSettings('VersionCheck', true).Value['missing'] == nil, 'nilInsteadOfEmpty')\n"
                "s.Value['LastCheck'] = 12 s.Note = 'two\\tlines\\nhere'\n"
                "local again = getSettings('VersionCheck')\n"
                "assert(again.Value['LastCheck'] == '12' and again['Note'] == 'two\\tlines\\nhere', 'read back')\n"
                "local names = again.getValueList() assert(#names == 2, 'value list ' .. #names)\n"
                "again.setBinaryValue('Blob', {1, 2, 255}) local b = again.getBinaryValue('Blob')\n"
                "assert(#b == 3 and b[3] == 255, 'binary value')\n"
                "again.Value['LastCheck'] = nil assert(getSettings('VersionCheck', true).LastCheck == nil, 'deleted')\n"
                "local main = getSettings() assert(main.Path == nil) main.Theme = 'dark'\n"
                "assert(getSettings('Other').Theme == '', 'paths are apart')\n");
            if (oldConfig) setenv("XDG_CONFIG_HOME", savedConfig.c_str(), 1); else unsetenv("XDG_CONFIG_HOME");
            std::ifstream in(std::string(folder) + "/WolfCE/lua-settings.txt");
            std::string text((std::istreambuf_iterator<char>(in)), {});
            if (settings.empty() && (text.find("VersionCheck\tNote\ttwo\\tlines\\nhere\n") == std::string::npos ||
                                     text.find("\tTheme\tdark\n") == std::string::npos))
                settings = "file: " + text;
            std::filesystem::remove_all(folder);
        }
        printf("  getSettings reads, writes and deletes values in Wolf CE's settings file: %s\n", settings.empty() ? "OK" : "FAILED");
        if (!settings.empty()) printf("    %s\n", settings.c_str());
    }
}

// registerAutoAssemblerPrologue and registerAutoAssemblerTemplate, and
// that closing the Lua state removes what it registered for every assembler.
void test_lua_aa_prologues_templates() {
    printf("\n── Test: Auto Assembler prologues and templates from Lua ──\n");
    const std::string script = "[ENABLE]\nalloc(x,16)\nx:\nwolfmagic\n[DISABLE]\ndealloc(x)\n";
    bool changed = false, refused = false, removed = false, templated = false, cleaned = false, registeredWhileOpen = false;
    std::string detail;
    {
        LuaEngine lua;
        auto err = lua.execute(
            "wolfChecks, wolfSeen = {}, nil\n"
            "wolfPro = registerAutoAssemblerPrologue(function(s, check)\n"
            "  wolfChecks[#wolfChecks + 1] = check\n"
            "  if s.Text:find('wolfbad') then error('a wolfbad line') end\n"
            "  s.Text = s.Text:gsub('wolfmagic', 'nop')\n"
            "end)\n"
            "wolfLate = registerAutoAssemblerPrologue(function(s) wolfSeen = s.Text end, true)\n"
            "assert(type(wolfPro) == 'number' and wolfLate ~= wolfPro)\n"
            "wolfTpl = registerAutoAssemblerTemplate('Wolf note', function(s, sender)\n"
            "  assert(sender == nil) s.add('// from a template') end, 'Ctrl+Shift+J')\n"
            "registerAutoAssemblerCommand('WOLFCMD2', function() return 'nop' end)\n"
            "assert(getStructureElementsFromName('NoSuchStruct') == nil and createStructureFromName('NoSuchStruct') == nil)\n");
        if (!err.empty()) detail = err;
        ce::AutoAssembler aa;
        auto first = aa.check(script);
        std::string seen, checks;
        if (auto v = lua.evalToString("return wolfSeen")) seen = *v;
        if (auto v = lua.evalToString("return tostring(wolfChecks[1])")) checks = *v;
        changed = err.empty() && first.success && seen.find("nop") != std::string::npos &&
                  seen.find("wolfmagic") == std::string::npos && checks == "true";
        if (!changed && detail.empty()) detail = "check: " + first.error + " seen=" + seen + " checks=" + checks;
        auto bad = aa.check("[ENABLE]\nwolfbad\n[DISABLE]\n");
        refused = !bad.success && bad.error.find("a wolfbad line") != std::string::npos;
        if (!refused) detail += " bad: " + bad.error;
        auto un = lua.execute("assert(unregisterAutoAssemblerPrologue(wolfPro) == true)\n"
                              "assert(unregisterAutoAssemblerPrologue(wolfPro) == false)\n");
        auto again = aa.check("[ENABLE]\nwolfbad\n[DISABLE]\n");
        removed = un.empty() && again.error.find("a wolfbad line") == std::string::npos;
        if (!removed) detail += " unregister: " + un + " / " + again.error;
        const bool registered = ce::AutoAssembler::hasGlobalCommand("WOLFCMD2");
        if (!registered) detail += " command not registered";
        registeredWhileOpen = registered;
        for (const auto& t : ce::userAaTemplates()) {
            if (t.name != "Wolf note") continue;
            std::string text = "nop";
            templated = t.shortcut == "Ctrl+Shift+J" && t.apply(text) && text == "nop\n// from a template";
            if (!templated) detail += " template: " + text;
        }
    }
    {
        bool templateLeft = false;
        for (const auto& t : ce::userAaTemplates()) templateLeft |= t.name == "Wolf note";
        ce::AutoAssembler aa;
        auto late = aa.check(script);   // wolfLate is gone with its state: nothing calls into it
        cleaned = registeredWhileOpen && !templateLeft && late.log.end() == std::find_if(late.log.begin(), late.log.end(),
                      [](const std::string& line) { return line.rfind("Prologue", 0) == 0; }) &&
                  !ce::AutoAssembler::hasGlobalCommand("WOLFCMD2");
        if (!cleaned) detail += " cleanup: template=" + std::to_string(templateLeft) +
                                " command=" + std::to_string(ce::AutoAssembler::hasGlobalCommand("WOLFCMD2"));
    }
    printf("  a prologue changes the section, sees a syntax check, can refuse, unregisters: %s\n",
           changed && refused && removed ? "OK" : "FAILED");
    printf("  a template changes the editor's script and keeps its shortcut: %s\n", templated ? "OK" : "FAILED");
    printf("  closing the Lua state removes its commands, prologues and templates: %s\n", cleaned ? "OK" : "FAILED");
    if (!(changed && refused && removed && templated && cleaned)) printf("    %s\n", detail.c_str());
}

void test_lua_thread_bindings() {
    printf("\n── Test: Lua thread bindings ──\n");

    LuaEngine lua;
    auto err = lua.execute(
        "local hits = 0\n"
        "local t = createThread(function() hits = hits + 1 end)\n"
        "assert(type(t) == 'userdata')\n"
        "assert(t.Finished == true and t:waitfor() == true)\n"
        "t.Name = 'worker'\n"
        "assert(t.Name == 'worker')\n"
        "local s = createThread(function() hits = hits + 10 end, true)\n"
        "assert(s.Suspended == true and s.Finished == false)\n"
        "assert(s:resume() == true)\n"
        "assert(s.Finished == true)\n"
        "local value = synchronize(function() return 7 end)\n"
        "assert(value == 7)\n"
        "assert(queue(function() hits = hits + 100 end) == true)\n"
        "assert(hits == 111)\n"
        "local dead = createThread(function() hits = hits + 1000 end, true)\n"
        "assert(dead:terminate() == true and dead.Terminated == true)\n"
        "assert(dead:resume() == true and hits == 111)\n");

    printf("  createThread/synchronize/queue: %s\n", err.empty() ? "OK" : "FAILED");
    if (!err.empty())
        printf("    error: %s\n", err.c_str());
}

void test_lua_custom_type_bindings() {
    printf("\n── Test: Lua custom type bindings ──\n");

    LuaEngine lua;
    auto err = lua.execute(
        "assert(registerCustomTypeLua('u16x10', 2,\n"
        "  function(bytes)\n"
        "    local lo, hi = string.byte(bytes, 1, 2)\n"
        "    return (lo + hi * 256) * 10\n"
        "  end,\n"
        "  function(value)\n"
        "    local raw = math.floor(value / 10)\n"
        "    return string.char(raw % 256, math.floor(raw / 256) % 256)\n"
        "  end))\n"
        "assert(getCustomTypeSize('u16x10') == 2)\n"
        "assert(getCustomType('u16x10').Name == 'u16x10')\n"
        "assert(customTypeToValue('u16x10', string.char(0x34, 0x12)) == 0x1234 * 10)\n"
        "assert(customTypeToValue('u16x10', {0x34, 0x12}) == 0x1234 * 10)\n"
        "local bytes = customTypeToBytes('u16x10', 0x1234 * 10)\n"
        "assert(bytes[1] == 0x34 and bytes[2] == 0x12)\n"
        "assert(unregisterCustomType('u16x10'))\n"
        "assert(getCustomType('u16x10') == nil)\n"
        // CE's form: the function gets each byte as a number, then the
        // address; registerCustomTypeLua returns the CustomType object.
        "local ct = registerCustomTypeLua('ce16', 2, function(b1, b2, address) return (b1 + b2 * 256) * 10 end,\n"
        "  function(v, address) local r = v // 10 return {r % 256, r // 256} end, false, false)\n"
        "assert(ct.name == 'ce16' and ct.CustomTypeType == 1 and ct.scriptUsesFloat == false and getCustomType('ce16') == ct)\n"
        "assert(ct.byteTableToValue({0x34, 0x12}) == 0x1234 * 10 and ct:byteTableToValue({1, 0}) == 10)\n"
        "local back = ct.valueToByteTable(0x1234 * 10) assert(back[1] == 0x34 and back[2] == 0x12)\n"
        "unregisterCustomType('ce16')\n");

    printf("  registerCustomTypeLua/customTypeToValue: %s\n", err.empty() ? "OK" : "FAILED");
    if (!err.empty())
        printf("    error: %s\n", err.c_str());
}

void test_lua_address_list_bindings() {
    printf("\n── Test: Lua address list bindings ──\n");

    LuaEngine lua;
    auto err = lua.execute(
        "addressList_clear()\n"
        "assert(addressList_getCount() == 0)\n"
        "local first = addressList_addEntry({Description='Health', Address='0x1000', Type='i32', Value='100', Active=false})\n"
        "assert(first == 0)\n"
        "assert(addressList_getCount() == 1)\n"
        "local entry = getTableEntry(0)\n"
        "assert(entry.Description == 'Health' and entry.Address == '0x1000')\n"
        "assert(setTableEntry(0, {Description='Mana', Address='0x2000', Type='float', Value='12.5', Active=true}))\n"
        "entry = getTableEntry(0)\n"
        "assert(entry.Description == 'Mana' and entry.Active == true)\n"
        "addressList_addEntry({Description='Ammo', Address='0x3000'})\n"
        "assert(addressList_getCount() == 2)\n"
        "assert(addressList_removeEntry(0) == true)\n"
        "assert(addressList_getCount() == 1)\n"
        "assert(getTableEntry(0).Description == 'Ammo')\n"
        "assert(addressList_removeEntry(99) == false)\n"
        "addressList_clear()\n"
        "assert(addressList_getCount() == 0)\n");

    printf("  getTableEntry/setTableEntry/addressList: %s\n", err.empty() ? "OK" : "FAILED");
}

void test_lua_debug_bindings() {
    printf("\n── Test: Lua debug bindings ──\n");

    LuaEngine lua;
    auto err = lua.execute(
        "assert(debug_isDebugging() == false)\n"
        "assert(debug_isBroken() == false)\n"
        "local id = debug_setBreakpoint(0x401000)\n"
        "assert(type(id) == 'number' and id > 0)\n"
        "assert(debug_isDebugging() == true)\n"
        "local list = debug_getBreakpointList()\n"
        "assert(#list == 1)\n"
        "assert(list[1].id == id and list[1].address == 0x401000)\n"
        "assert(list[1].type == bptExecute and list[1].size == 1)\n"
        "assert(debug_continueFromBreakpoint() == true)\n"
        "assert(debug_removeBreakpoint(id) == true)\n"
        "assert(#debug_getBreakpointList() == 0)\n"
        "assert(debug_isDebugging() == false)\n"
        // CE's argument order and trigger constants.
        "assert(bptExecute == 0 and bptAccess == 1 and bptWrite == 2 and bpmInt3 == 0 and bpmDebugRegister == 1)\n"
        "local w = debug_setBreakpoint(0x402000, 4, bptWrite)\n"
        "local a = debug_setBreakpoint(0x403000, 2, bptAccess, bpmDebugRegister, function() end)\n"
        "local e = debug_setBreakpoint(0x404000, function() end)\n"
        "local byId = {} for _, b in ipairs(debug_getBreakpointList()) do byId[b.id] = b end\n"
        "assert(byId[w].type == bptWrite and byId[w].size == 4, 'write')\n"
        "assert(byId[a].type == bptAccess and byId[a].size == 2 and type(byId[a].callback) == 'function', 'access')\n"
        "assert(byId[e].type == bptExecute and type(byId[e].callback) == 'function', 'execute with a function')\n"
        "assert(not pcall(debug_setBreakpoint, 0x405000, 1, 7), 'bad trigger')\n"
        "local t = debug_setBreakpointForThread(1234, 0x406000)\n"
        "local tlist = debug_getBreakpointList() local tb for _, b in ipairs(tlist) do if b.id == t then tb = b end end\n"
        "assert(tb and tb.thread == 1234, 'thread breakpoint')\n"
        "local none, why = debug_setBreakpointForThread(1234, 0x407000, 4, bptWrite)\n"
        "assert(none == nil and why:find('execute'), 'thread watchpoint refused')\n"
        "debug_addThreadToNoBreakList(99) debug_removeThreadFromNoBreakList(99)\n"
        "assert(debug_getCurrentDebuggerInterface() == nil, 'not attached')\n"
        "for _, b in ipairs(debug_getBreakpointList()) do debug_removeBreakpoint(b.id) end\n");

    printf("  debug_set/remove/list/state, CE argument order, thread breakpoints: %s\n", err.empty() ? "OK" : "FAILED");
    if (!err.empty()) printf("    %s\n", err.c_str());
}

void test_lua_process_bindings(pid_t pid) {
    printf("\n── Test: Lua process bindings ──\n");

    LuaEngine lua;
    std::string pidText = std::to_string(pid);
    std::string script =
        "local pid = " + pidText + "\n"
        "local list = getProcessList()\n"
        "assert(type(list) == 'table')\n"
        "assert(type(list[pid]) == 'table')\n"
        "assert(list[pid].pid == pid)\n"
        "assert(type(getProcessIDFromProcessName('sleep')) == 'number')\n"
        "assert(openProcess(tostring(pid)) == pid)\n"
        "assert(getOpenedProcessID() == pid)\n"
        "assert(getProcessID() == pid)\n";

    auto err = lua.execute(script);

    printf("  openProcess/getProcessList: %s\n", err.empty() ? "OK" : "FAILED");
}

// addSnapshotAsComment: CE's comment block of the code around an injection
// point, on the live target's first function; and the banner and settings
// calls that do nothing here.
void test_lua_snapshot_comment(pid_t pid) {
    printf("\n── Test: Lua: addSnapshotAsComment ──\n");
    LuaEngine lua;
    const std::string error = lua.execute(
        "assert(openProcess(" + std::to_string(pid) + "))\n"
        "local fns = enumerateFunctions()\n"
        "assert(#fns > 0, 'no function')\n"
        "local at = fns[1].address + getInstructionSize(fns[1].address)\n"
        "local sl = createStringList()\n"
        "addSnapshotAsComment(sl, at, 2)\n"
        "local text = sl.Text\n"
        "assert(text:match('^{\\r?\\n// ORIGINAL CODE %- INJECTION POINT: '), text)\n"
        "local before, here, after = text:match('\\n(.-)// %-+ INJECTING HERE %-+\\r?\\n(.-)\\r?\\n// %-+ DONE INJECTING  %-+\\r?\\n(.*)}')\n"
        "assert(here and here:find(' %- '), text)\n"
        "local _, n = after:gsub('\\n', '')\n"
        "assert(n == 2, 'two after: ' .. text)\n"
        "supportCheatEngine(false, true, 100, 100, 0) fuckCheatEngine() setGlobalKeyPollInterval(10)\n"
        "encodeFunctionCompatibilityMode(true)\n");
    printf("  the code before, at and after an address, as CE writes it: %s %s\n", error.empty() ? "OK" : "FAILED", error.c_str());
}

// enumerateFunctions / buildCallGraph Lua bindings over the live target's main
// module: they must return well-shaped tables (the underlying analysis is covered
// by test_code_analysis_references; this checks the binding path end to end).
void test_lua_code_analysis(pid_t pid) {
    printf("\n── Test: Lua code analysis bindings ──\n");
    LuaEngine lua;
    std::string script =
        "assert(openProcess(" + std::to_string(pid) + "))\n"
        "local fns = enumerateFunctions()\n"
        "assert(type(fns) == 'table', 'enumerateFunctions not a table')\n"
        "local cg = buildCallGraph()\n"
        "assert(type(cg) == 'table', 'buildCallGraph not a table')\n"
        "if #fns > 0 then assert(type(fns[1].address) == 'number', 'bad function entry') end\n"
        "if #cg > 0 then assert(cg[1].caller and cg[1].callee and cg[1].callSite, 'bad edge') end\n"
        "if #fns > 0 then\n"
        "  local d = disassembleRange(fns[1].address, 4)\n"
        "  assert(type(d) == 'table', 'disassembleRange not a table')\n"
        "  if #d > 0 then assert(type(d[1].address) == 'number' and type(d[1].text) == 'string', 'bad insn') end\n"
        "end\n"
        "local strs = findReferencedStrings()\n"
        "assert(type(strs) == 'table', 'findReferencedStrings not a table')\n"
        "if #strs > 0 then assert(type(strs[1].address)=='number' and type(strs[1].text)=='string', 'bad string ref') end\n"
        "local statics = findStatics()\n"
        "assert(type(statics) == 'table', 'findStatics not a table')\n"
        "if #statics > 1 then assert(statics[1].references >= statics[2].references, 'statics not sorted by refs') end\n"
        "local caves = findCodeCaves(nil, 32)\n"
        "assert(type(caves) == 'table', 'findCodeCaves not a table')\n"
        "if #caves > 0 then assert(caves[1].size >= 32, 'cave shorter than minSize') end\n"
        "local hits = findAssemblyPattern('ret')\n"
        "assert(type(hits) == 'table', 'findAssemblyPattern not a table')\n"
        "if #hits > 0 then assert(type(hits[1].address)=='number' and type(hits[1].text)=='string', 'bad asm hit') end\n";
    auto err = lua.execute(script);
    printf("  enumerateFunctions + buildCallGraph return shaped tables: %s\n",
           err.empty() ? "OK" : ("FAILED: " + err).c_str());
    printf("  findReferencedStrings + findStatics + findCodeCaves shaped: %s\n",
           err.empty() ? "OK" : ("FAILED: " + err).c_str());

    // A machine with no disassembler: each analysis call gives nil and the
    // reason instead of an error out of C++ (it threw std::invalid_argument).
    struct NoMachine final : FakeProcessHandle {
        using FakeProcessHandle::FakeProcessHandle;
        TargetDescription targetDescription() override { return ProcessHandle::targetDescription(); }
    };
    NoMachine unknown(std::vector<FakeProcessHandle::Segment>{},
                      std::vector<ModuleInfo>{{0x400000, 0x1000, "game.exe", "game.exe", true}});
    LuaEngine noMachineLua;
    noMachineLua.setProcess(&unknown);
    const std::string noMachineError = noMachineLua.execute(
        "for _, f in ipairs({'enumerateFunctions', 'buildCallGraph', 'findReferencedStrings', 'findStatics', 'findCodeCaves'}) do\n"
        "  local r, why = _G[f]()\n"
        "  assert(r == nil and type(why) == 'string' and #why > 0, f .. ' gave ' .. tostring(r))\n"
        "end\n"
        "local r, why = findAssemblyPattern('ret')\n"
        "assert(r == nil and type(why) == 'string', 'findAssemblyPattern gave ' .. tostring(r))\n");
    printf("  on a machine with no disassembler they give nil and the reason: %s %s\n",
           noMachineError.empty() ? "OK" : "FAILED", noMachineError.c_str());
    g_test_failures += noMachineError.empty() ? 0 : 1;
}

// The shipped example scripts (examples/*.lua) double as an API-drift guard.
// Each one guards the no-target case and returns cleanly, so running it with no
// process attached must succeed: a Lua syntax slip or a renamed/removed binding
// it names would surface here as a non-empty error. Keeps the docs honest.
void test_example_scripts() {
    printf("\n── Test: shipped example scripts load & run ──\n");
#ifdef CE_SOURCE_DIR
    const char* names[] = {
        "il2cpp_dump.lua", "il2cpp_hook.lua",
        "reverse_engineer.lua", "native_struct.lua",
    };
    for (const char* n : names) {
        std::string path = std::string(CE_SOURCE_DIR) + "/examples/" + n;
        LuaEngine lua;
        auto err = lua.executeFile(path);
        printf("  %-22s %s\n", n, err.empty() ? "OK" : ("FAILED: " + err).c_str());
    }
#else
    printf("  (skipped: CE_SOURCE_DIR not defined)\n");
#endif
}

// executeCode Lua binding: allocate a stub that writes a sentinel and returns,
// then run it on a new thread in the target via executeCode and confirm the
// sentinel landed (i.e. the target actually executed our code).
void test_lua_executecode() {
    printf("\n── Test: Lua executeCode ──\n");
    NativeCallRegressionFixture fixture;
    if (fixture.pid<=0) { printf("  native call fixture: FAILED\n"); return; }
    LinuxProcessHandle proc(fixture.pid);
    AutoAssembler aa;
    auto res = aa.execute(proc,
        "[ENABLE]\n"
        "alloc(execcode, 512)\n"
        "alloc(execresult, 8)\n"
        "registersymbol(execresult)\n"
        "registersymbol(execcode)\n"
        "execresult:\n"
        "dd 0\n"
        "execcode:\n"
        "mov rax, execresult\n"
        "mov dword [rax], 0x0BADF00D\n"
        "xor eax, eax\n"
        "ret\n");
    auto codeAddr = aa.resolveSymbol("execcode");
    auto resultAddr = aa.resolveSymbol("execresult");
    if (!res.success || !codeAddr || !resultAddr) {
        printf("  setup (alloc code): FAILED\n");
        return;
    }

    LuaEngine lua;
    std::string script =
        "assert(openProcess(" + std::to_string(fixture.pid) + "))\n"
        "local ok, err = executeCode(" + std::to_string((uintptr_t)codeAddr) + ", 3000)\n"
        "return ok and 'ok' or ('bad:' .. tostring(err))\n";
    auto r = lua.evalToString(script);
    uint32_t val = 0;
    proc.read(resultAddr, &val, sizeof(val));
    bool ok = r.has_value() && *r == "ok" && val == 0x0BADF00Du;
    printf("  executeCode runs target code (sentinel written): %s (lua=%s val=0x%X)\n",
           ok ? "OK" : "FAILED", r ? r->c_str() : "nil", val);

    // executeCode_ptrace and executeCodeExThread call through executeCodeEx; the
    // thread form wants one of the game's threads.
    uint32_t zero = 0;
    (void)proc.write(resultAddr, &zero, sizeof zero);
    auto r2 = lua.evalToString(
        "local result = executeCode_ptrace(" + std::to_string((uintptr_t)codeAddr) + ")\n"
        "local threads = getThreadlist({})\n"
        "local viaThread = executeCodeExThread(tonumber(threads[1], 16), 0, nil, " + std::to_string((uintptr_t)codeAddr) + ")\n"
        "local refused, why = executeCodeExThread(999999999, 0, nil, " + std::to_string((uintptr_t)codeAddr) + ")\n"
        "return tostring(result) .. ',' .. tostring(viaThread) .. ',' .. tostring(refused == nil and why ~= nil)\n");
    uint32_t again = 0;
    proc.read(resultAddr, &again, sizeof(again));
    const bool forms = r2 && *r2 == "0,0,true" && again == 0x0BADF00Du;
    printf("  executeCode_ptrace and executeCodeExThread call the code; an unknown thread is refused: %s (%s)\n",
           forms ? "OK" : "FAILED", r2 ? r2->c_str() : "nil");

    // RemoteExecutor: a stub prepared once and run twice, with a buffer
    // allocated in the game for the call and read back after it. The function,
    // written into the game: buf[0] = buf[1] = x; return x * 2.
    auto r4 = lua.evalToString(R"lua(
local ok, text = pcall(function()
local fill = allocateMemory(64)
writeBytes(fill, {0x40,0x88,0x37, 0x40,0x88,0x77,0x01, 0x89,0xF0, 0x01,0xC0, 0xC3})
local stub = createExecuteCodeExStub(1, fill, {type=5, size=4, isOutputOnly=true}, 0)
local executor = createRemoteExecutor()
local result, outputs = executor.executeStub(stub, {nil, 9})
local again, outputs2 = executor:executeStub(stub, {nil, 7})
local bad = pcall(createExecuteCodeExStub, 0, fill, {type=5})
return tostring(result) .. ',' .. table.concat(outputs[1], ' ') .. ',' .. tostring(again) .. ',' ..
  table.concat(outputs2[1], ' ') .. ',' .. tostring(bad) .. ',' .. tostring(getSelectedStructElement())
end)
return ok and text or ('error: ' .. tostring(text))
)lua");
    const bool stubs = r4 && *r4 == "18,9 9 0 0,14,7 7 0 0,false,nil";
    auto r5 = lua.evalToString("return string.format('%x,%x,%x', getAddress(0x1000), getAddressSafe(4096), getAddress('1000'))");
    printf("  getAddress and getAddressSafe return a number as it is (not read as hex text): %s (%s)\n",
           r5 && *r5 == "1000,1000,1000" ? "OK" : "FAILED", r5 ? r5->c_str() : "nil");
    printf("  RemoteExecutor runs an ExecuteCodeExStub, with a buffer read back; getSelectedStructElement: %s (%s)\n",
           stubs ? "OK" : "FAILED", r4 ? r4->c_str() : "nil");

    // compile(): C code built by the system's compiler and loaded into the
    // game; the result maps each symbol to its address there.
    if (access("/usr/bin/cc", X_OK) != 0 && access("/usr/bin/gcc", X_OK) != 0) {
        printf("  compile: SKIPPED (no C compiler)\n");
        return;
    }
    auto r3 = lua.evalToString(R"lua(
local symbols, why = compile("int wolf_counter = 41;\nint wolf_add2(int x) { return x + 2 + wolf_counter - 41; }\n")
if not symbols then return 'compile: ' .. tostring(why) end
if not symbols.wolf_add2 or not symbols.wolf_counter then return 'symbols missing' end
if readInteger(symbols.wolf_counter) ~= 41 then return 'data ' .. tostring(readInteger(symbols.wolf_counter)) end
local seven = executeCodeEx(0, nil, symbols.wolf_add2, 5)
local broken, message = compile("int x = ;")
local fixed = compile("int y;", 0x1000)
return tostring(seven) .. ',' .. tostring(broken == nil and message ~= nil and message:find('error') ~= nil) .. ',' .. tostring(fixed == nil)
)lua");
    const bool compiled = r3 && *r3 == "7,true,true";
    printf("  compile builds C into the game: data, a function called there, an error message, no fixed address: %s (%s)\n",
           compiled ? "OK" : "FAILED", r3 ? r3->c_str() : "nil");
}

void test_lua_memscan() {
    printf("\n── Test: Lua memscan bindings ──\n");

    const size_t pageSize = 4096;
    void* page = mmap(nullptr, pageSize, PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (page == MAP_FAILED) {
        printf("  firstScan/nextScan: FAILED\n");
        return;
    }

    auto* target = reinterpret_cast<int32_t*>(page);
    *target = 1111;
    auto base = reinterpret_cast<uintptr_t>(page);

    LinuxProcessHandle proc(getpid());
    LuaEngine lua;
    lua.setProcess(&proc);

    std::string script =
        "local base = " + std::to_string(base) + "\n"
        "local stop = base + " + std::to_string(pageSize) + "\n"
        "local ms = createMemScan()\n"
        "assert(ms:firstScan(" + std::to_string((int)ScanCompare::Exact) + ", " +
            std::to_string((int)ValueType::Int32) + ", '1111', base, stop, 4))\n"
        "assert(ms:getFoundCount() == 1)\n"
        "assert(ms:getAddress(0) == base)\n"
        "writeIntegerLocal(base, 2222)\n"
        "assert(ms:nextScan(" + std::to_string((int)ScanCompare::Exact) + ", " +
            std::to_string((int)ValueType::Int32) + ", '2222', base, stop, 4))\n"
        "assert(ms:getFoundCount() == 1)\n"
        "assert(ms:getAddress(0) == base)\n"
        // CE's form with dot calls (the SoM Uruk Editor table): hex input,
        // protection flags, alignment; a FoundList with hex Address text.
        "local ce = createMemScan()\n"
        "assert(ce.firstScan(soExactValue, vtDword, rtRounded, '8AE', nil, base, stop, '*X*W*C', fsmAligned, '4', true, true, false, false))\n"
        "ce.waitTillDone()\n"
        "assert(ce.FoundCount == 1)\n"
        "local fl = createFoundList(ce) fl.initialize()\n"
        "assert(fl.Count == 1 and tonumber(fl.Address[0], 16) == base and fl.Value[0] == '2222' and fl.Address[1] == nil)\n"
        "writeIntegerLocal(base, 3333)\n"
        "assert(ce.nextScan(soExactValue, rtRounded, '3333', nil, false, true, false, false, false))\n"
        "assert(ce.FoundCount == 1)\n"
        "assert(ce.firstScan(soExactValue, vtDword, rtRounded, '3333', nil, base, stop, '-W', fsmNotAligned, '', false, true, false, false))\n"
        "assert(ce.FoundCount == 0)\n"   // the page is writable
        // CE's events and properties: OnScanDone runs after each scan,
        // OnlyOneResult scans give Result and getOnlyResult, settings read back.
        "assert(ce.getAttachedFoundlist() == fl and ce.FoundList == fl, 'attached found list')\n"
        "local doneWith = nil\n"
        "ce.OnScanDone = function(m) doneWith = m.FoundCount end\n"
        "ce.OnlyOneResult = true\n"
        "assert(ce.firstScan(soExactValue, vtDword, rtRounded, 'D05', nil, base, stop, '', fsmAligned, '4', true, false, false, false))\n"
        "assert(doneWith == 1, 'OnScanDone')\n"
        "assert(ce.Result == base and ce.getOnlyResult() == base and ce.OnlyOneResult == true, 'only result')\n"
        "assert(ce.Percentage == 100 and select(3, ce.getProgress()) == 1, 'progress')\n"
        "ce.VarType = vtDword assert(ce.VarType == vtDword and ce.ScanWritable == true and ce.ErrorString == '', 'settings')\n"
        "ce.OnScanDone = function() error('handler failed') end\n"
        "assert(ce.firstScan(soExactValue, vtDword, rtRounded, 'D05', nil, base, stop, '', fsmAligned, '4', true, false, false, false), 'a failing handler does not fail the scan')\n"
        "ce.OnScanDone = nil ce.newScan() assert(ce.FoundCount == 0 and ce.Result == nil, 'newScan')\n"
        "assert(not pcall(function() ce.OnScanDone = 5 end) and not pcall(function() ce.Result = 1 end), 'checked settings')\n"
        "ce.terminateScan()\n"
        // CE's property scans: the settings, then scan() (a first scan, then next scans).
        "local p = createMemScan() p.ScanOption = soExactValue p.VarType = vtDword p.Scanvalue1 = '3333'\n"
        "p.Startaddress = base p.Stopaddress = stop p.Fastscanmethod = fsmAligned p.Fastscanparameter = '4'\n"
        "assert(p.scan() and p.FoundCount == 1 and p.Results == 1 and p.LastScanValue == '3333', 'property first scan')\n"
        "writeIntegerLocal(base, 4444) p.Scanvalue1 = '4444' assert(p.scan() and p.FoundCount == 1, 'property next scan')\n"
        "p.Scanvalue1 = '5555' p.scan() assert(p.FoundCount == 0, 'next scan narrows')\n"
        "p.newScan() p.Scanvalue1 = '4444' assert(p.scan() and p.FoundCount == 1, 'newScan starts over')\n"
        "assert(createMemScan().Stopaddress > 0 and createMemScan().VarType == vtDword, 'defaults')\n"
        // Saved scans: saveCurrentResults, then a next scan that compares
        // against the saved values (CompareToSavedScan, SavedScanName).
        "writeIntegerLocal(base, 100) writeIntegerLocal(base + 4, 200)\n"
        "local sv = createMemScan()\n"
        "assert(sv.firstScan(soUnknownValue, vtDword, rtRounded, '', nil, base, stop, '', fsmAligned, '4', false, false, false, false))\n"
        "local all = sv.FoundCount assert(all == 1024, 'unknown first scan ' .. all)\n"
        "sv.saveCurrentResults('start')\n"
        "local names = sv.getSavedResultList() assert(#names == 1 and names[1] == 'start', 'saved list')\n"
        "assert(sv.getSavedResultHandler('start').Count == all and sv.getSavedResultHandler('none') == nil, 'handler')\n"
        "writeIntegerLocal(base, 101)\n"
        "assert(sv.nextScan(soUnchanged, rtRounded, '', nil, false, false, false, false, false))\n"
        "assert(sv.FoundCount == all - 1, 'unchanged ' .. sv.FoundCount)\n"
        "writeIntegerLocal(base + 4, 250)\n"
        "sv.CompareToSavedScan = true sv.SavedScanName = 'start'\n"
        "assert(sv.nextScan(soChanged, rtRounded, '', nil, false, false, false, false, false))\n"
        "assert(sv.FoundCount == 1 and sv.getAddress(0) == base + 4, 'changed since the saved scan ' .. sv.FoundCount)\n"
        "sv.SavedScanName = 'missing' assert(not sv.nextScan(soChanged, rtRounded, '', nil, false, false, false, false, false), 'unknown name')\n"
        "sv.destroy()\n"
        // Next scans by a difference: increased by 7, then decreased by 3 (soIncreasedValueBy, soDecreasedValueBy).
        "writeIntegerLocal(base, 1000) writeIntegerLocal(base + 4, 2000) writeIntegerLocal(base + 8, 3000)\n"
        "local by = createMemScan()\n"
        "assert(by.firstScan(soUnknownValue, vtDword, rtRounded, '', nil, base, stop, '', fsmAligned, '4', false, false, false, false))\n"
        "writeIntegerLocal(base, 1007) writeIntegerLocal(base + 4, 2008) writeIntegerLocal(base + 8, 3007)\n"
        "assert(by.nextScan(soIncreasedValueBy, rtRounded, '7', nil, false, false, false, false, false), 'increased by')\n"
        "assert(by.FoundCount == 2 and by.getAddress(0) == base and by.getAddress(1) == base + 8, 'increased by 7: ' .. by.FoundCount)\n"
        "writeIntegerLocal(base, 1004) writeIntegerLocal(base + 8, 3005)\n"
        "assert(by.nextScan(soDecreasedValueBy, rtRounded, '3', nil, false, false, false, false, false), 'decreased by')\n"
        "assert(by.FoundCount == 1 and by.getAddress(0) == base, 'decreased by 3: ' .. by.FoundCount)\n"
        "assert(mbYesToAll == mrYesToAll and mbNoToAll == mrNoToAll and mbAbort == mrAbort and mbOK == mrOK, 'dialog buttons give their results')\n"
        "by.destroy() writeIntegerLocal(base + 4, 200) writeIntegerLocal(base + 8, 0)\n"
        "writeIntegerLocal(base, 3333) p.destroy()\n"
        "fl.destroy() ce.destroy()\n"
        // setSpecialScanOptionsOverride: without private memory the page is not scanned.
        "setSpecialScanOptionsOverride({MEM_PRIVATE = false})\n"
        "local private = createMemScan()\n"
        "assert(private:firstScan(" + std::to_string((int)ScanCompare::Exact) + ", " +
            std::to_string((int)ValueType::Int32) + ", '3333', base, stop, 4))\n"
        "assert(private:getFoundCount() == 0, 'private memory was scanned')\n"
        "setSpecialScanOptionsOverride({})\n"
        "assert(private:firstScan(" + std::to_string((int)ScanCompare::Exact) + ", " +
            std::to_string((int)ValueType::Int32) + ", '3333', base, stop, 4))\n"
        "assert(private:getFoundCount() == 1, 'the override stayed')\n"
        // getWriteLog: writes are kept with the bytes they replaced while it is on.
        "local log = getWriteLog()\n"
        "log.status = true\n"
        "writeInteger(base + 8, 0x11223344)\n"
        "writeBytes(base + 16, 0xAA, 0xBB)\n"
        "log.status = false\n"
        "writeInteger(base + 8, 1)\n"
        "local entries = log.getLog()\n"
        "local last, prev = entries[#entries], entries[#entries - 1]\n"
        "assert(prev.address == base + 8 and prev.original[1] == 0 and prev.new[1] == 0x44, 'integer write logged')\n"
        "assert(last.address == base + 16 and #last.new == 2 and last.new[2] == 0xBB, 'bytes logged')\n"
        "assert(log.status == false and log.logsize >= 2, 'status and size')\n";

    // The script uses writeIntegerLocal to change the scan target between scans,
    // which is now gated; opt in for this incidental use.
    setenv("CECORE_LUA_ALLOW_UNSAFE", "1", 1);
    auto err = lua.execute(script);
    setenv("CECORE_LUA_ALLOW_UNSAFE", "1", 1);   // the suite runs opted in
    munmap(page, pageSize);

    printf("  firstScan/nextScan (also CE's form and createFoundList): %s\n",
           err.empty() ? "OK" : ("FAILED (" + err + ")").c_str());
}

void test_binary_scan_bitmask() {
    printf("\n── Test: Binary scan bitmask ──\n");

    const size_t pageSize = 4096;
    void* page = mmap(nullptr, pageSize, PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (page == MAP_FAILED) {
        printf("  bit wildcard match: FAILED\n");
        return;
    }

    auto* bytes = reinterpret_cast<uint8_t*>(page);
    bytes[16] = 0xAC;
    bytes[17] = 0x5A;
    bytes[32] = 0xBC;
    bytes[33] = 0x5A;
    bytes[48] = 0xAC;
    bytes[49] = 0x5B;

    LinuxProcessHandle proc(getpid());
    MemoryScanner scanner;
    ScanConfig config;
    config.valueType = ValueType::Binary;
    config.compareType = ScanCompare::Exact;
    config.parseBinary("1010???? 01011010");
    config.alignment = 1;
    config.startAddress = reinterpret_cast<uintptr_t>(page);
    config.stopAddress = config.startAddress + pageSize;

    auto result = scanner.firstScan(proc, config);
    bool ok = result.count() == 1 && result.address(0) == config.startAddress + 16;

    munmap(page, pageSize);

    printf("  bit wildcard match: %s\n", ok ? "OK" : "FAILED");
}

// AOB nibble-wildcard scan match: a pattern like "48 8B 4? 05" must match a byte whose
// high nibble is 4 (4A) and reject one whose high nibble is 5 (5A). parseAOB is already
// tested for validity; this locks the actual masked matching in the scan.
void test_aob_nibble_wildcard() {
    printf("\n── Test: AOB nibble-wildcard scan match ──\n");
    const size_t pageSize = 4096;
    void* page = mmap(nullptr, pageSize, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (page == MAP_FAILED) { printf("  setup: FAILED (mmap)\n"); return; }
    auto* b = static_cast<uint8_t*>(page);
    b[100] = 0x48; b[101] = 0x8B; b[102] = 0x4A; b[103] = 0x05;   // 3rd byte high nibble = 4 (match)
    b[200] = 0x48; b[201] = 0x8B; b[202] = 0x5A; b[203] = 0x05;   // 3rd byte high nibble = 5 (miss)

    LinuxProcessHandle proc(getpid());
    MemoryScanner scanner;
    ScanConfig c;
    c.valueType = ValueType::ByteArray;
    c.compareType = ScanCompare::Exact;
    c.parseAOB("48 8B 4? 05");
    c.alignment = 1;
    c.startAddress = reinterpret_cast<uintptr_t>(page);
    c.stopAddress = c.startAddress + pageSize;
    auto r = scanner.firstScan(proc, c);
    bool has100 = false, has200 = false;
    for (size_t i = 0; i < r.count(); ++i) {
        if (r.address(i) == c.startAddress + 100) has100 = true;
        if (r.address(i) == c.startAddress + 200) has200 = true;
    }
    munmap(page, pageSize);
    bool ok = has100 && !has200;
    printf("  '48 8B 4? 05' matches 4A, rejects 5A: %s (100=%d 200=%d)\n",
           ok ? "OK" : "FAILED", (int)has100, (int)has200);

    // Compact (space-less) hex must split into bytes; it used to be accepted as
    // one all-hex token and truncated via strtoul to the last byte only.
    ScanConfig cc;
    bool compactOk = cc.parseAOB("488B05") && cc.byteArray.size() == 3 &&
                     cc.byteArray[0] == 0x48 && cc.byteArray[1] == 0x8B && cc.byteArray[2] == 0x05;
    ScanConfig odd;
    bool oddRejected = !odd.parseAOB("488B0");   // odd digit count is invalid
    printf("  compact AOB '488B05' -> 3 bytes, odd count rejected: %s\n",
           (compactOk && oddRejected) ? "OK" : "FAILED");
}

// A value that matches at several widths (a 4-byte 42 also matches as int8/int16)
// must still yield ONE address row: every All hit stores the same 8-byte window.
void test_all_types_no_duplicate_addresses() {
    printf("\n── Test: All-types scan emits one row per address ──\n");
    const size_t pageSize = 4096;
    void* page = mmap(nullptr, pageSize, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (page == MAP_FAILED) { printf("  setup: FAILED (mmap)\n"); return; }
    auto* b = static_cast<uint8_t*>(page);
    const int32_t v = 42;
    std::memcpy(b + 64, &v, 4);

    LinuxProcessHandle proc(getpid());
    MemoryScanner scanner;
    ScanConfig c;
    c.valueType = ValueType::All;
    c.compareType = ScanCompare::Exact;
    c.intValue = 42;
    c.alignment = 1;
    c.startAddress = reinterpret_cast<uintptr_t>(page);
    c.stopAddress = c.startAddress + pageSize;
    auto r = scanner.firstScan(proc, c);

    std::vector<uintptr_t> addrs;
    for (size_t i = 0; i < r.count(); ++i) addrs.push_back(r.address(i));
    std::sort(addrs.begin(), addrs.end());
    bool dup = std::adjacent_find(addrs.begin(), addrs.end()) != addrs.end();
    size_t at64 = 0;
    for (uintptr_t a : addrs) if (a == c.startAddress + 64) ++at64;
    munmap(page, pageSize);
    bool ok = !dup && at64 == 1;
    printf("  one row at the planted address, no duplicates: %s (total=%zu at64=%zu)\n",
           ok ? "OK" : "FAILED", addrs.size(), at64);
}

// Tri-state Writable region filter (CE's grey/checked/unchecked box). Place the
// same sentinel in a writable (rw-p) page and a read-only (r--p) page, then scan
// with each ProtMatch and confirm the region selection: Yes -> only the writable
// page, No -> only the read-only page, Any -> both.
void test_protection_filter_scan() {
    printf("\n── Test: tri-state writable region filter ──\n");
    const size_t pageSize = 4096;
    void* wpage = mmap(nullptr, pageSize, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    void* rpage = mmap(nullptr, pageSize, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (wpage == MAP_FAILED || rpage == MAP_FAILED) { printf("  setup: FAILED (mmap)\n"); return; }
    const int32_t sentinel = 0x51DE571;
    std::memcpy(wpage, &sentinel, 4);
    std::memcpy(rpage, &sentinel, 4);
    if (mprotect(rpage, pageSize, PROT_READ) != 0) { printf("  setup: FAILED (mprotect)\n"); return; }

    LinuxProcessHandle proc(getpid());
    MemoryScanner scanner;
    const uintptr_t lo = std::min((uintptr_t)wpage, (uintptr_t)rpage);
    const uintptr_t hi = std::max((uintptr_t)wpage, (uintptr_t)rpage) + pageSize;
    auto scanFor = [&](ce::ProtMatch wf) {
        ScanConfig c;
        c.valueType = ValueType::Int32;
        c.compareType = ScanCompare::Exact;
        c.intValue = sentinel;
        c.alignment = 1;
        c.writableMatch = wf;
        c.startAddress = lo;
        c.stopAddress = hi;
        auto r = scanner.firstScan(proc, c);
        bool hitW = false, hitR = false;
        for (size_t i = 0; i < r.count(); ++i) {
            if (r.address(i) == (uintptr_t)wpage) hitW = true;
            if (r.address(i) == (uintptr_t)rpage) hitR = true;
        }
        return std::make_pair(hitW, hitR);
    };
    auto yes = scanFor(ce::ProtMatch::Yes);
    auto no  = scanFor(ce::ProtMatch::No);
    auto any = scanFor(ce::ProtMatch::Any);
    munmap(wpage, pageSize);
    munmap(rpage, pageSize);

    bool ok = yes.first && !yes.second      // Yes: writable page only
           && !no.first && no.second        // No:  read-only page only
           && any.first && any.second;      // Any: both
    printf("  Writable Yes/No/Any select the right regions: %s (yes=%d%d no=%d%d any=%d%d)\n",
           ok ? "OK" : "FAILED", yes.first, yes.second, no.first, no.second, any.first, any.second);
}

// MEM_PRIVATE / MEM_IMAGE / MEM_MAPPED region-type filter (CE's "Memory Scan
// Options"). The same sentinel sits in three regions of distinct type; turning a
// filter off must drop exactly that region's hit and keep the other two. This drives
// ScanConfig::scan{Private,Image,Mapped}, which the scan panel's Private/Image/Mapped
// checkboxes set.
void test_memtype_filter_scan() {
    printf("\n── Test: MEM type region filter ──\n");
    const int32_t sentinel = 0x5EED1234;
    std::vector<uint8_t> data(8, 0);
    std::memcpy(data.data(), &sentinel, 4);
    const uintptr_t imgBase = 0x400000, privBase = 0x800000, mapBase = 0xC00000;
    FakeProcessHandle proc({
        {{imgBase,  data.size(), MemProt::ReadWrite, MemType::Image,   MemState::Committed, "/tmp/game"},     data},
        {{privBase, data.size(), MemProt::ReadWrite, MemType::Private, MemState::Committed, "[heap]"},        data},
        {{mapBase,  data.size(), MemProt::ReadWrite, MemType::Mapped,  MemState::Committed, "/tmp/save.dat"}, data},
    }, {});
    MemoryScanner scanner;
    auto scanWith = [&](bool priv, bool img, bool mapd, bool& hi, bool& hp, bool& hm) {
        ScanConfig c;
        c.valueType = ValueType::Int32;
        c.compareType = ScanCompare::Exact;
        c.intValue = sentinel;
        c.alignment = 4;
        c.startAddress = imgBase;
        c.stopAddress = mapBase + data.size();
        c.scanPrivate = priv; c.scanImage = img; c.scanMapped = mapd;
        auto r = scanner.firstScan(proc, c);
        hi = hp = hm = false;
        for (size_t i = 0; i < r.count(); ++i) {
            if (r.address(i) == imgBase)  hi = true;
            if (r.address(i) == privBase) hp = true;
            if (r.address(i) == mapBase)  hm = true;
        }
    };
    bool ai, ap, am;         scanWith(true,  true,  true,  ai, ap, am);
    bool xi_i, xi_p, xi_m;   scanWith(true,  false, true,  xi_i, xi_p, xi_m);  // no Image
    bool xp_i, xp_p, xp_m;   scanWith(false, true,  true,  xp_i, xp_p, xp_m);  // no Private
    bool xm_i, xm_p, xm_m;   scanWith(true,  true,  false, xm_i, xm_p, xm_m);  // no Mapped
    bool ok =
        ai && ap && am &&                       // all three found when all filters on
        !xi_i && xi_p && xi_m &&                // Image off -> only Image dropped
        xp_i && !xp_p && xp_m &&                // Private off -> only Private dropped
        xm_i && xm_p && !xm_m;                  // Mapped off -> only Mapped dropped
    printf("  Private/Image/Mapped filters select the right regions: %s (all=%d%d%d noImg=%d%d%d noPriv=%d%d%d noMap=%d%d%d)\n",
           ok ? "OK" : "FAILED", ai, ap, am, xi_i, xi_p, xi_m, xp_i, xp_p, xp_m, xm_i, xm_p, xm_m);
}

// moduleOffsetString: map an absolute address to "basename+0xoffset" using a
// module list. Deterministic, no process needed.
void test_module_offset_string() {
    printf("\n── Test: module+offset address formatting ──\n");
    std::vector<ce::ModuleInfo> mods = {
        {0x400000, 0x10000, "game.bin",  "/opt/game/game.bin",  true},
        {0x7f0000, 0x2000,  "libc.so.6", "/usr/lib/libc.so.6",  true},
    };
    bool ok =
        ce::moduleOffsetString(mods, 0x401234) == "game.bin+0x1234" &&
        ce::moduleOffsetString(mods, 0x400000) == "game.bin+0x0" &&
        ce::moduleOffsetString(mods, 0x7f0010) == "libc.so.6+0x10" &&
        ce::moduleOffsetString(mods, 0x300000).empty() &&    // below all modules
        ce::moduleOffsetString(mods, 0x410000).empty();      // one past game.bin's end
    // Falls back to the path's basename when `name` is empty.
    std::vector<ce::ModuleInfo> mods2 = {{0x1000, 0x100, "", "/a/b/mod.so", true}};
    ok = ok && ce::moduleOffsetString(mods2, 0x1050) == "mod.so+0x50";
    // Nested mappings: the smallest containing module wins.
    std::vector<ce::ModuleInfo> mods3 = {
        {0x1000, 0x1000, "outer", "", true},
        {0x1200, 0x0100, "inner", "", true},
    };
    ok = ok && ce::moduleOffsetString(mods3, 0x1250) == "inner+0x50";
    // Round-trip: the produced "module+offset" must resolve back to the original
    // address via the ExpressionParser. This is the invariant the "Convert to
    // module+offset" record action relies on (a static address stays durable only if
    // its module-relative form re-resolves next launch).
    FakeProcessHandle rtProc({}, mods);
    ce::ExpressionParser rtParser(&rtProc, nullptr);
    auto rt1 = rtParser.parse(ce::moduleOffsetString(mods, 0x401234));
    auto rt2 = rtParser.parse(ce::moduleOffsetString(mods, 0x7f0010));
    bool rtOk = rt1 && *rt1 == 0x401234 && rt2 && *rt2 == 0x7f0010;
    ok = ok && rtOk;
    printf("  moduleOffsetString maps addresses to module+offset (round-trip=%d): %s\n",
           rtOk, ok ? "OK" : "FAILED");
}

void test_between_numeric_scan() {
    printf("\n── Test: Value-between numeric scan ──\n");

    const size_t pageSize = 4096;
    void* page = mmap(nullptr, pageSize, PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (page == MAP_FAILED) { printf("  between [lo,hi] int32: FAILED\n"); return; }

    auto* bytes = reinterpret_cast<uint8_t*>(page);
    int32_t vals[4] = {50, 150, 250, 100};       // at offsets 0,16,32,48
    std::memcpy(bytes + 0,  &vals[0], 4);
    std::memcpy(bytes + 16, &vals[1], 4);
    std::memcpy(bytes + 32, &vals[2], 4);
    std::memcpy(bytes + 48, &vals[3], 4);

    LinuxProcessHandle proc(getpid());
    MemoryScanner scanner;
    ScanConfig config;
    config.valueType = ValueType::Int32;
    config.compareType = ScanCompare::Between;
    config.intValue = 100;                        // lower bound
    config.intValue2 = 200;                       // upper bound (the GUI's 2nd box)
    config.alignment = 4;
    config.startAddress = reinterpret_cast<uintptr_t>(page);
    config.stopAddress = config.startAddress + pageSize;

    auto result = scanner.firstScan(proc, config);
    // Only 150 (offset 16) and 100 (offset 48) fall in [100,200]; the rest of
    // the page is zero-filled and out of range.
    bool ok = result.count() == 2 &&
              result.address(0) == config.startAddress + 16 &&
              result.address(1) == config.startAddress + 48;

    munmap(page, pageSize);

    printf("  between [lo,hi] int32: %s\n", ok ? "OK" : "FAILED");
}

void test_nextscan_size_guard() {
    printf("\n── Test: Next-scan size-mismatch guard ──\n");

    const size_t pageSize = 4096;
    void* page = mmap(nullptr, pageSize, PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (page == MAP_FAILED) { printf("  reject changed string length: FAILED\n"); return; }
    std::memcpy(page, "ab", 2);

    LinuxProcessHandle proc(getpid());
    MemoryScanner scanner;
    ScanConfig first;
    first.valueType = ValueType::String;
    first.compareType = ScanCompare::Exact;
    first.stringValue = "ab";
    first.alignment = 1;
    first.startAddress = reinterpret_cast<uintptr_t>(page);
    first.stopAddress = first.startAddress + pageSize;
    auto result = scanner.firstScan(proc, first);

    // A next scan with a different search length would desync the persisted
    // value streams; it must be rejected (throw), not silently mispaired.
    // Regression: firstScan returns a merged result whose in-memory valueSize
    // is 0, so the guard must derive the stride from values.bin, not valueSize().
    ScanConfig second = first;
    second.stringValue = "abcd";   // length 4 vs stored 2
    bool rejected = false;
    try {
        auto r2 = scanner.nextScan(proc, second, result);
        (void)r2;
    } catch (const std::exception&) {
        rejected = true;
    }

    munmap(page, pageSize);
    bool ok = result.count() >= 1 && rejected;
    printf("  reject changed string length: %s\n", ok ? "OK" : "FAILED");
}

void test_prune_scan_result() {
    printf("\n── Test: Prune scan result (remove selected addresses) ──\n");
    auto dir = std::filesystem::temp_directory_path() / ("ce_prune_" + std::to_string(getpid()));
    std::filesystem::remove_all(dir);
    ce::ScanResult src(dir / "src", /*storeFirst=*/true);
    const uintptr_t addrs[] = {0x1000, 0x2000, 0x3000, 0x4000};
    const int32_t   vals[]  = {10, 20, 30, 40};   // current values
    const int32_t   fvals[] = {1, 2, 3, 4};       // first-scan values
    for (int i = 0; i < 4; ++i)
        src.addResult(addrs[i], &vals[i], &fvals[i], sizeof(int32_t));
    src.finalize();

    // Remove rows 1 and 3 (0x2000, 0x4000); keep 0x1000, 0x3000.
    std::vector<bool> mask = {false, true, false, true};
    auto pruned = ce::pruneScanResult(src, sizeof(int32_t), mask);

    bool countOk = pruned->count() == 2;
    bool addrOk = countOk && pruned->address(0) == 0x1000 && pruned->address(1) == 0x3000;
    int32_t v0 = 0, v1 = 0, f0 = 0, f1 = 0;
    if (countOk) {
        pruned->value(0, &v0, sizeof(int32_t));
        pruned->value(1, &v1, sizeof(int32_t));
        pruned->firstValue(0, &f0, sizeof(int32_t));
        pruned->firstValue(1, &f1, sizeof(int32_t));
    }
    bool valOk = v0 == 10 && v1 == 30;      // current values carried across
    bool firstOk = f0 == 1 && f1 == 3;      // first-scan values preserved for later narrowing
    // An empty mask keeps every row (indices past mask.size() are kept).
    auto keepAll = ce::pruneScanResult(src, sizeof(int32_t), {});
    bool keepOk = keepAll->count() == 4;

    std::filesystem::remove_all(dir);
    bool ok = countOk && addrOk && valOk && firstOk && keepOk;
    printf("  prune keeps survivors + values + firstValues (c=%d a=%d v=%d f=%d keep=%d): %s\n",
           countOk, addrOk, valOk, firstOk, keepOk, ok ? "OK" : "FAILED");
}

// decodeStringBytes: interpret code-page bytes as UTF-8 for display (inverse of
// encodeStringBytes). CP1252 0xE9 is 'é' (U+00E9) = UTF-8 C3 A9. Fixes scan-result
// mojibake for non-ASCII string scans; the primitive the record code page will reuse.
void test_decode_string_bytes() {
    printf("\n── Test: decodeStringBytes (code page -> UTF-8) ──\n");
    const uint8_t cp1252[] = {'c', 'a', 'f', 0xE9};                 // "café" in CP1252
    bool decOk = ce::decodeStringBytes(cp1252, sizeof(cp1252), "CP1252") == "caf\xC3\xA9";
    // Round-trip against encodeStringBytes: UTF-8 -> CP1252 -> UTF-8.
    auto enc = ce::encodeStringBytes("caf\xC3\xA9", "CP1252");
    bool encOk = enc.size() == 4 && enc[3] == 0xE9;
    bool rtOk = ce::decodeStringBytes(enc.data(), enc.size(), "CP1252") == "caf\xC3\xA9";
    // A UTF-8 (or empty) encoding returns the bytes verbatim.
    const uint8_t raw[] = {'h', 'i', 0xC3, 0xA9};
    bool passOk = ce::decodeStringBytes(raw, sizeof(raw), "UTF-8") == std::string("hi\xC3\xA9") &&
                  ce::decodeStringBytes(raw, sizeof(raw), "")      == std::string("hi\xC3\xA9");
    bool ok = decOk && encOk && rtOk && passOk;
    printf("  decodeStringBytes (dec=%d enc=%d roundtrip=%d passthru=%d): %s\n",
           decOk, encOk, rtOk, passOk, ok ? "OK" : "FAILED");
}

void test_unicode_string_scan() {
    printf("\n── Test: Unicode string scan ──\n");

    const size_t pageSize = 4096;
    void* page = mmap(nullptr, pageSize, PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (page == MAP_FAILED) {
        printf("  UTF-16LE match: FAILED\n");
        return;
    }

    auto* bytes = reinterpret_cast<uint8_t*>(page);
    bytes[24] = 'H';
    bytes[25] = 0;
    bytes[26] = 'i';
    bytes[27] = 0;
    bytes[80] = 'H';
    bytes[81] = 'i';

    LinuxProcessHandle proc(getpid());
    MemoryScanner scanner;
    ScanConfig config;
    config.valueType = ValueType::UnicodeString;
    config.compareType = ScanCompare::Exact;
    config.stringValue = "Hi";
    config.alignment = 1;
    config.startAddress = reinterpret_cast<uintptr_t>(page);
    config.stopAddress = config.startAddress + pageSize;

    auto result = scanner.firstScan(proc, config);
    bool ok = result.count() == 1 && result.address(0) == config.startAddress + 24;

    munmap(page, pageSize);

    printf("  UTF-16LE match: %s\n", ok ? "OK" : "FAILED");
}

void test_codepage_string_scan() {
    printf("\n── Test: Codepage string scan ──\n");

    const size_t pageSize = 4096;
    void* page = mmap(nullptr, pageSize, PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (page == MAP_FAILED) {
        printf("  ISO-8859-1 match: FAILED\n");
        return;
    }

    auto base = reinterpret_cast<uintptr_t>(page);
    auto* bytes = reinterpret_cast<uint8_t*>(page);
    std::memset(bytes, 0, pageSize);
    bytes[32] = 0xe9; // U+00E9 encoded as ISO-8859-1.

    LinuxProcessHandle proc(getpid());
    MemoryScanner scanner;

    ScanConfig config;
    config.valueType = ValueType::String;
    config.compareType = ScanCompare::Exact;
    config.stringValue = "\xc3\xa9"; // U+00E9 in UTF-8 source text.
    config.stringEncoding = "ISO-8859-1";
    config.alignment = 1;
    config.startAddress = base;
    config.stopAddress = base + pageSize;

    auto result = scanner.firstScan(proc, config);
    bool ok = result.count() == 1 && result.address(0) == base + 32;

    ScanConfig next = config;
    auto nextResult = scanner.nextScan(proc, next, result);
    ok = ok && nextResult.count() == 1 && nextResult.address(0) == base + 32;

    munmap(page, pageSize);

    printf("  ISO-8859-1 match: %s\n", ok ? "OK" : "FAILED");
}

void test_all_types_scan() {
    printf("\n── Test: All types scan ──\n");

    const size_t pageSize = 4096;
    void* page = mmap(nullptr, pageSize, PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (page == MAP_FAILED) {
        printf("  vtAll numeric match: FAILED\n");
        return;
    }

    std::memset(page, 0x7f, pageSize);
    auto base = reinterpret_cast<uintptr_t>(page);
    auto* bytes = reinterpret_cast<uint8_t*>(page);
    uint8_t byteValue = 42;
    int16_t wordValue = 42;
    int32_t dwordValue = 42;
    int64_t qwordValue = 42;
    float floatValue = 42.0f;
    double doubleValue = 42.0;
    std::memcpy(bytes + 16, &byteValue, sizeof(byteValue));
    std::memcpy(bytes + 32, &wordValue, sizeof(wordValue));
    std::memcpy(bytes + 48, &dwordValue, sizeof(dwordValue));
    std::memcpy(bytes + 64, &qwordValue, sizeof(qwordValue));
    std::memcpy(bytes + 80, &floatValue, sizeof(floatValue));
    std::memcpy(bytes + 96, &doubleValue, sizeof(doubleValue));

    LinuxProcessHandle proc(getpid());
    MemoryScanner scanner;
    ScanConfig config;
    config.valueType = ValueType::All;
    config.compareType = ScanCompare::Exact;
    config.intValue = 42;
    config.floatValue = 42.0;
    config.alignment = 1;
    config.startAddress = base;
    config.stopAddress = base + pageSize;

    auto result = scanner.firstScan(proc, config);
    auto hasAddress = [&result](uintptr_t address) {
        for (size_t i = 0; i < result.count(); ++i)
            if (result.address(i) == address)
                return true;
        return false;
    };
    bool ok = hasAddress(base + 16) && hasAddress(base + 32) &&
        hasAddress(base + 48) && hasAddress(base + 64) &&
        hasAddress(base + 80) && hasAddress(base + 96);

    // Regression: value(i) must stay in lockstep with address(i). Records are a
    // uniform 8-byte window, so value(i) read at i*8 must equal the memory at
    // address(i). Before the fix, variable-width records desynced the streams.
    bool valuesAligned = result.count() > 0;
    for (size_t i = 0; i < result.count() && valuesAligned; ++i) {
        uint8_t vbuf[8] = {0}, mbuf[8] = {0};
        result.value(i, vbuf, 8);
        std::memcpy(mbuf, reinterpret_cast<void*>(result.address(i)), 8);
        if (std::memcmp(vbuf, mbuf, 8) != 0) valuesAligned = false;
    }
    // Regression: a nextScan on an All result must not throw its stride guard.
    bool nextOk = false;
    try {
        auto narrowed = scanner.nextScan(proc, config, result);
        nextOk = narrowed.count() == result.count();  // Exact 42 unchanged
    } catch (...) { nextOk = false; }

    // A 2-byte field above the signed maximum: 40000 is 0x9C40, which a signed
    // 16-bit reading sees as -25536.
    const uint16_t unsignedWord = 40000;
    std::memcpy(bytes + 128, &unsignedWord, sizeof(unsignedWord));
    config.intValue = 40000;
    config.floatValue = 40000.0;
    auto wide = scanner.firstScan(proc, config);
    bool unsignedOk = false;
    for (size_t i = 0; i < wide.count(); ++i) if (wide.address(i) == base + 128) unsignedOk = true;

    munmap(page, pageSize);

    printf("  vtAll exact matches a 2-byte value above the signed maximum: %s\n", unsignedOk ? "OK" : "FAILED");
    printf("  vtAll numeric match: %s\n", ok ? "OK" : "FAILED");
    printf("  vtAll value(i) stays in lockstep with address(i): %s\n", valuesAligned ? "OK" : "FAILED");
    printf("  vtAll nextScan does not throw: %s\n", nextOk ? "OK" : "FAILED");
}

void test_grouped_scan() {
    printf("\n── Test: Grouped scan ──\n");

    const size_t pageSize = 4096;
    void* page = mmap(nullptr, pageSize, PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (page == MAP_FAILED) {
        printf("  grouped first/next: FAILED\n");
        return;
    }

    std::memset(page, 0x7f, pageSize);
    auto base = reinterpret_cast<uintptr_t>(page);
    auto* bytes = reinterpret_cast<uint8_t*>(page);

    int32_t i32Value = 1337;
    float floatValue = 2.5f;
    uint8_t byteValue = 66;
    std::memcpy(bytes + 128, &i32Value, sizeof(i32Value));
    std::memcpy(bytes + 132, &floatValue, sizeof(floatValue));
    std::memcpy(bytes + 136, &byteValue, sizeof(byteValue));

    uint8_t nearMiss = 65;
    std::memcpy(bytes + 256, &i32Value, sizeof(i32Value));
    std::memcpy(bytes + 260, &floatValue, sizeof(floatValue));
    std::memcpy(bytes + 264, &nearMiss, sizeof(nearMiss));

    LinuxProcessHandle proc(getpid());
    MemoryScanner scanner;

    ScanConfig grouped;
    grouped.valueType = ValueType::Grouped;
    grouped.compareType = ScanCompare::Exact;
    grouped.alignment = 1;
    grouped.startAddress = base;
    grouped.stopAddress = base + pageSize;
    std::string groupedError;
    bool parsed = grouped.parseGrouped("i32:1337@0;float:2.5@4;byte:66@8", &groupedError);

    // A leading '+' on a float value must parse like integers do ("+100"): from_chars
    // rejects '+', so parseDoubleToken skips it. "+2.5" must parse the same as "2.5".
    ScanConfig plusGrouped;
    std::string plusErr;
    bool plusOk = plusGrouped.parseGrouped("float:+2.5@0", &plusErr) &&
                  plusGrouped.groupedTerms.size() == 1 &&
                  plusGrouped.groupedTerms[0].floatValue == 2.5f;
    printf("  grouped float accepts leading '+': %s\n", plusOk ? "OK" : "FAILED");
    // parseAOB validity: valid patterns (hex + wildcards) return true; a token
    // with a non-hex, non-wildcard char (a typo like "8Z") returns false so callers
    // can reject it instead of silently scanning a wrong pattern.
    ScanConfig aobV; ScanConfig aobBad; ScanConfig aobEmpty;
    bool aobValidOk = aobV.parseAOB("48 8B ?? 05 4?") &&
                      !aobBad.parseAOB("48 8Z 05") &&
                      !aobEmpty.parseAOB("   ");
    printf("  AOB parseAOB rejects invalid tokens: %s\n", aobValidOk ? "OK" : "FAILED");

    bool ok = parsed;
    auto first = parsed ? scanner.firstScan(proc, grouped) : ScanResult{};
    ok = ok && first.count() == 1 && first.address(0) == base + 128;

    byteValue = 67;
    std::memcpy(bytes + 136, &byteValue, sizeof(byteValue));

    ScanConfig changed = grouped;
    changed.compareType = ScanCompare::Changed;
    auto changedResult = parsed ? scanner.nextScan(proc, changed, first) : ScanResult{};
    ok = ok && changedResult.count() == 1 && changedResult.address(0) == base + 128;

    uint8_t firstBlock[9] = {};
    if (changedResult.count() > 0)
        changedResult.firstValue(0, firstBlock, sizeof(firstBlock));
    ok = ok && firstBlock[8] == 66;

    ScanConfig groupedUpdated = grouped;
    groupedUpdated.compareType = ScanCompare::Exact;
    parsed = groupedUpdated.parseGrouped("i32:1337@0;float:2.5@4;byte:67@8", &groupedError);
    ok = ok && parsed;
    auto exactResult = parsed ? scanner.nextScan(proc, groupedUpdated, changedResult) : ScanResult{};
    ok = ok && exactResult.count() == 1 && exactResult.address(0) == base + 128;

    munmap(page, pageSize);

    printf("  grouped first/next: %s\n", ok ? "OK" : "FAILED");
}

void test_custom_formula_scan() {
    printf("\n── Test: Custom formula scan ──\n");

    const size_t pageSize = 4096;
    void* page = mmap(nullptr, pageSize, PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (page == MAP_FAILED) {
        printf("  custom Lua formula: FAILED\n");
        return;
    }

    std::memset(page, 0x55, pageSize);
    auto base = reinterpret_cast<uintptr_t>(page);
    auto* bytes = reinterpret_cast<uint8_t*>(page);

    uint32_t target = 0x1234ABCD;
    uint32_t decoy = 0x1234ABCE;
    std::memcpy(bytes + 64, &target, sizeof(target));
    std::memcpy(bytes + 128, &decoy, sizeof(decoy));

    LinuxProcessHandle proc(getpid());
    MemoryScanner scanner;

    ScanConfig custom;
    custom.valueType = ValueType::Custom;
    custom.compareType = ScanCompare::Exact;
    custom.customValueSize = 4;
    custom.customFormula =
        "local b1,b2,b3,b4 = string.byte(current,1,4)\n"
        "return b1 == 0xCD and b2 == 0xAB and b3 == 0x34 and b4 == 0x12";
    custom.alignment = 4;
    custom.startAddress = base;
    custom.stopAddress = base + pageSize;

    auto first = scanner.firstScan(proc, custom);
    bool ok = first.count() == 1 && first.address(0) == base + 64;

    uint32_t changedValue = 0x1234ABCF;
    std::memcpy(bytes + 64, &changedValue, sizeof(changedValue));

    ScanConfig changed = custom;
    changed.compareType = ScanCompare::Changed;
    auto changedResult = scanner.nextScan(proc, changed, first);
    ok = ok && changedResult.count() == 1 && changedResult.address(0) == base + 64;

    std::memcpy(bytes + 64, &target, sizeof(target));
    auto exactResult = scanner.nextScan(proc, custom, changedResult);
    ok = ok && exactResult.count() == 1 && exactResult.address(0) == base + 64;

    // A formula that never ends fails its candidates instead of hanging the
    // scan, and cannot load files.
    ScanConfig runaway = custom;
    runaway.customFormula = "while true do end";
    runaway.stopAddress = base + 15;   // four candidates
    const auto runawayStart = std::chrono::steady_clock::now();
    auto stopped = scanner.firstScan(proc, runaway);
    const bool bounded = stopped.count() == 0 &&
        std::chrono::steady_clock::now() - runawayStart < std::chrono::seconds(30);
    ScanConfig fileAccess = runaway;
    fileAccess.customFormula = "return dofile ~= nil or loadfile ~= nil or load ~= nil";
    auto noFiles = scanner.firstScan(proc, fileAccess);
    printf("  a runaway formula is stopped, and formulas cannot load files: %s\n",
           bounded && noFiles.count() == 0 ? "OK" : "FAILED");

    munmap(page, pageSize);

    printf("  custom Lua formula: %s\n", ok ? "OK" : "FAILED");
}

void test_lua_memscan_grouped_custom() {
    printf("\n── Test: Lua memscan grouped/custom ──\n");

    const size_t pageSize = 4096;
    void* page = mmap(nullptr, pageSize, PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (page == MAP_FAILED) {
        printf("  soCustom/vtGrouped: FAILED\n");
        return;
    }

    std::memset(page, 0x22, pageSize);
    auto base = reinterpret_cast<uintptr_t>(page);
    auto* bytes = reinterpret_cast<uint8_t*>(page);
    int32_t dwordValue = 777;
    float floatValue = 1.5f;
    std::memcpy(bytes, &dwordValue, sizeof(dwordValue));
    std::memcpy(bytes + 4, &floatValue, sizeof(floatValue));

    LinuxProcessHandle proc(getpid());
    LuaEngine lua;
    lua.setProcess(&proc);

    std::string script =
        "local base = " + std::to_string(base) + "\n"
        "local stop = base + " + std::to_string(pageSize) + "\n"
        "local grouped = createMemScan()\n"
        "assert(grouped:firstScan(soExactValue, vtGrouped, 'i32:777@0;float:1.5@4', base, stop, 1))\n"
        "assert(grouped:getFoundCount() == 1)\n"
        "assert(grouped:getAddress(0) == base)\n"
        "local custom = createMemScan()\n"
        "assert(custom:firstScan(soCustom, vtDword, 'local b1,b2,b3,b4=string.byte(current,1,4); return b1==0x09 and b2==0x03 and b3==0 and b4==0', base, stop, 4))\n"
        "assert(custom:getFoundCount() == 1)\n"
        "assert(custom:getAddress(0) == base)\n";

    auto err = lua.execute(script);
    munmap(page, pageSize);

    printf("  soCustom/vtGrouped: %s\n", err.empty() ? "OK" : "FAILED");
}

void test_percentage_scan() {
    printf("\n── Test: Percentage scan ──\n");

    const size_t pageSize = 4096;
    void* page = mmap(nullptr, pageSize, PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (page == MAP_FAILED) {
        printf("  increased/between by percent: FAILED\n");
        return;
    }

    auto base = reinterpret_cast<uintptr_t>(page);
    auto* value = reinterpret_cast<int32_t*>(page);
    *value = 100;

    LinuxProcessHandle proc(getpid());
    MemoryScanner scanner;

    ScanConfig first;
    first.valueType = ValueType::Int32;
    first.compareType = ScanCompare::Exact;
    first.intValue = 100;
    first.alignment = 4;
    first.startAddress = base;
    first.stopAddress = base + pageSize;

    auto initial = scanner.firstScan(proc, first);
    *value = 125;

    ScanConfig increased = first;
    increased.compareType = ScanCompare::Increased;
    increased.percentageScan = true;
    increased.percentageValue = 20.0;
    auto increasedResult = scanner.nextScan(proc, increased, initial);

    ScanConfig between = increased;
    between.compareType = ScanCompare::Between;
    between.percentageValue = 20.0;
    between.percentageValue2 = 30.0;
    auto betweenResult = scanner.nextScan(proc, between, initial);

    ScanConfig tooHigh = increased;
    tooHigh.percentageValue = 30.0;
    auto tooHighResult = scanner.nextScan(proc, tooHigh, initial);

    bool ok = initial.count() == 1 &&
        increasedResult.count() == 1 && increasedResult.address(0) == base &&
        betweenResult.count() == 1 && betweenResult.address(0) == base &&
        tooHighResult.count() == 0;

    munmap(page, pageSize);

    printf("  increased/between by percent: %s\n", ok ? "OK" : "FAILED");
}

void test_same_as_first_scan() {
    printf("\n── Test: Same-as-first scan ──\n");

    const size_t pageSize = 4096;
    void* page = mmap(nullptr, pageSize, PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (page == MAP_FAILED) {
        printf("  same as first: FAILED\n");
        return;
    }

    auto base = reinterpret_cast<uintptr_t>(page);
    auto* value = reinterpret_cast<int32_t*>(page);
    *value = 100;

    LinuxProcessHandle proc(getpid());
    MemoryScanner scanner;

    ScanConfig first;
    first.valueType = ValueType::Int32;
    first.compareType = ScanCompare::Exact;
    first.intValue = 100;
    first.alignment = 4;
    first.startAddress = base;
    first.stopAddress = base + pageSize;

    auto initial = scanner.firstScan(proc, first);

    *value = 200;
    ScanConfig changed = first;
    changed.compareType = ScanCompare::Changed;
    auto changedResult = scanner.nextScan(proc, changed, initial);

    *value = 100;
    ScanConfig same = first;
    same.compareType = ScanCompare::SameAsFirst;
    auto sameResult = scanner.nextScan(proc, same, changedResult);

    *value = 200;
    auto differentResult = scanner.nextScan(proc, same, changedResult);

    int32_t firstValue = 0;
    if (changedResult.count() > 0)
        changedResult.firstValue(0, &firstValue, sizeof(firstValue));

    bool ok = initial.count() == 1 &&
        changedResult.count() == 1 && changedResult.address(0) == base &&
        firstValue == 100 &&
        sameResult.count() == 1 && sameResult.address(0) == base &&
        differentResult.count() == 0;

    munmap(page, pageSize);

    printf("  same as first: %s\n", ok ? "OK" : "FAILED");
}

void test_pointer_type_scan() {
    printf("\n── Test: Pointer type scan ──\n");

    const size_t pageSize = 4096;
    void* page = mmap(nullptr, pageSize, PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (page == MAP_FAILED) {
        printf("  pointer scan: FAILED\n");
        return;
    }

    auto base = reinterpret_cast<uintptr_t>(page);
    auto* pointerSlot = reinterpret_cast<uintptr_t*>(page);
    *pointerSlot = base + 128;

    LinuxProcessHandle proc(getpid());
    MemoryScanner scanner;

    ScanConfig config;
    config.valueType = ValueType::Pointer;
    config.compareType = ScanCompare::Exact;
    config.intValue = static_cast<int64_t>(base + 128);
    config.alignment = sizeof(uintptr_t);
    config.startAddress = base;
    config.stopAddress = base + pageSize;

    auto first = scanner.firstScan(proc, config);

    *pointerSlot = base + 256;
    config.intValue = static_cast<int64_t>(base + 256);
    auto next = scanner.nextScan(proc, config, first);

    uintptr_t stored = 0;
    if (next.count() > 0)
        next.value(0, &stored, sizeof(stored));

    bool ok = first.count() == 1 && first.address(0) == base &&
        next.count() == 1 && next.address(0) == base &&
        stored == base + 256;

    munmap(page, pageSize);

    printf("  pointer scan: %s\n", ok ? "OK" : "FAILED");
}

void test_float_rounding_scan() {
    printf("\n── Test: Float rounding scan ──\n");

    const size_t pageSize = 4096;
    void* page = mmap(nullptr, pageSize, PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (page == MAP_FAILED) {
        printf("  rounded/truncated/extreme: FAILED\n");
        return;
    }

    std::memset(page, 0x7f, pageSize);
    auto base = reinterpret_cast<uintptr_t>(page);
    auto* bytes = reinterpret_cast<uint8_t*>(page);
    float roundedA = 42.4f;
    float roundedB = 42.01f;
    float notRounded = 42.6f;
    std::memcpy(bytes + 16, &roundedA, sizeof(roundedA));
    std::memcpy(bytes + 32, &notRounded, sizeof(notRounded));
    std::memcpy(bytes + 48, &roundedB, sizeof(roundedB));

    LinuxProcessHandle proc(getpid());
    MemoryScanner scanner;

    ScanConfig config;
    config.valueType = ValueType::Float;
    config.compareType = ScanCompare::Exact;
    config.floatValue = 42.0;
    config.alignment = 4;
    config.startAddress = base;
    config.stopAddress = base + pageSize;

    config.roundingType = 1;
    auto roundedResult = scanner.firstScan(proc, config);

    config.roundingType = 2;
    auto truncatedResult = scanner.firstScan(proc, config);

    config.roundingType = 3;
    config.floatTolerance = 0.02;
    auto extremeResult = scanner.firstScan(proc, config);

    auto hasAddress = [](const ScanResult& result, uintptr_t address) {
        for (size_t i = 0; i < result.count(); ++i)
            if (result.address(i) == address)
                return true;
        return false;
    };

    bool roundedOk = roundedResult.count() == 2 &&
        hasAddress(roundedResult, base + 16) &&
        hasAddress(roundedResult, base + 48);
    bool truncatedOk = truncatedResult.count() == 3 &&
        hasAddress(truncatedResult, base + 16) &&
        hasAddress(truncatedResult, base + 32) &&
        hasAddress(truncatedResult, base + 48);
    bool extremeOk = extremeResult.count() == 1 &&
        extremeResult.address(0) == base + 48;

    // Decimal-precision "Rounded" (CE default): searching 3.14 with 2 decimals
    // must match values within [3.135, 3.145) and reject 3.15 — NOT integer
    // rounding (which would loosely match anything rounding to 3).
    std::memset(page, 0, pageSize);
    float exactDp   = 3.14f;    // match
    float inRangeDp = 3.142f;   // match (< 3.145)
    float outLowDp  = 3.13f;    // reject (< 3.135)
    float outHighDp = 3.15f;    // reject (>= 3.145)
    std::memcpy(bytes + 16, &exactDp,   sizeof(float));
    std::memcpy(bytes + 32, &inRangeDp, sizeof(float));
    std::memcpy(bytes + 48, &outLowDp,  sizeof(float));
    std::memcpy(bytes + 64, &outHighDp, sizeof(float));

    ScanConfig dp;
    dp.valueType = ValueType::Float;
    dp.compareType = ScanCompare::Exact;
    dp.floatValue = 3.14;
    dp.roundingType = 1;
    dp.floatDecimals = 2;       // <-- decimal-precision rounding
    dp.alignment = 4;
    dp.startAddress = base;
    dp.stopAddress = base + pageSize;
    auto dpResult = scanner.firstScan(proc, dp);
    bool dpOk = dpResult.count() == 2 &&
        hasAddress(dpResult, base + 16) && hasAddress(dpResult, base + 32);

    // The SIMD pre-filter's window must keep every value the rounding
    // matches: a grid of values around the needles (and one float step to
    // each side of the window's edges), each checked against the rounding
    // rule itself.
    bool windowOk = true;
    {
        std::vector<float> values;
        for (int i = -400; i <= 600; ++i) {
            const float v = static_cast<float>(i) / 64.0f;
            values.push_back(v);
            values.push_back(std::nextafter(v, -100.0f));
            values.push_back(std::nextafter(v, 100.0f));
        }
        const auto grid = reinterpret_cast<uintptr_t>(values.data());
        struct Case { int rounding; double needle; int decimals; double tolerance; };
        const Case cases[] = {{1, 1.5, -1, 0}, {1, -2.5, -1, 0}, {1, 3.14, 2, 0}, {1, 0.5, 1, 0},
                              {2, 1.5, -1, 0}, {2, -1.5, -1, 0}, {3, 2.0, -1, 0.25}};
        for (const auto& c : cases) {
            ScanConfig w;
            w.valueType = ValueType::Float;
            w.compareType = ScanCompare::Exact;
            w.floatValue = c.needle;
            w.roundingType = c.rounding;
            w.floatDecimals = c.decimals;
            w.floatTolerance = c.tolerance;
            w.alignment = 4;
            w.startAddress = grid;
            w.stopAddress = grid + values.size() * sizeof(float);
            auto result = scanner.firstScan(proc, w);
            size_t expected = 0;
            for (float v : values) {
                const double d = v;
                bool match = false;
                if (c.rounding == 1) match = c.decimals >= 0 ? std::abs(d - c.needle) <= 0.5 * std::pow(10.0, -c.decimals)
                                                             : std::llround(d) == std::llround(c.needle);
                else if (c.rounding == 2) match = std::trunc(d) == std::trunc(c.needle);
                else match = std::abs(d - c.needle) <= c.tolerance;
                expected += match;
            }
            if (result.count() != expected || expected == 0) {
                windowOk = false;
                printf("    rounding %d needle %g: %zu found, %zu expected\n", c.rounding, c.needle, result.count(), expected);
            }
        }
    }

    munmap(page, pageSize);

    printf("  rounded float scans keep every match of the rounding (the SIMD window): %s\n", windowOk ? "OK" : "FAILED");
    printf("  rounded/truncated/extreme: %s\n",
        (roundedOk && truncatedOk && extremeOk) ? "OK" : "FAILED");
    printf("  rounded at decimal precision (CE default): %s\n", dpOk ? "OK" : "FAILED");
}

void test_process_enumeration() {
    printf("\n── Test: Process Enumeration ──\n");
    LinuxProcessEnumerator enumerator;
    auto procs = enumerator.list();
    printf("  Found %zu processes\n", procs.size());
    int shown = 0;
    for (auto& p : procs) {
        if (shown < 5)
            printf("  %8d %s\n", p.pid, p.name.c_str());
        ++shown;
    }
    if (procs.size() > 5)
        printf("  ... and %zu more\n", procs.size() - 5);

    // The sandbox flag is populated: we (the test) are in the root namespace, so our
    // own entry is present and not sandboxed.
    bool foundSelf = false, selfSandboxed = false;
    for (auto& p : procs)
        if (p.pid == getpid()) { foundSelf = true; selfSandboxed = p.sandboxed; }
    printf("  self listed and not sandboxed: %s\n",
           (foundSelf && !selfSandboxed) ? "OK" : "FAILED");

    // Steam's launch helpers carry the game's .exe in their arguments and keep
    // their own names; the Wine process of the game is named after the .exe
    // (found with Vampire Survivors under Proton, listed six times).
    char dir[] = "/tmp/wolfce-list-XXXXXX";
    bool helperOk = false, gameOk = false;
    // A copy of busybox (Alpine's sleep) runs no applet under another name.
    std::error_code bbError;
    const bool busybox = std::filesystem::canonical("/bin/sleep", bbError).filename() == "busybox";
    if (!busybox && mkdtemp(dir)) {
        const std::string helper = std::string(dir) + "/reaper", wine = std::string(dir) + "/wine64-preloader";
        std::error_code ec;
        std::filesystem::copy_file("/bin/sleep", helper, ec);
        std::filesystem::copy_file("/bin/sleep", wine, ec);
        pid_t kids[2] = {-1, -1};
        const std::string programs[2] = {helper, wine};
        for (int i = 0; i < 2; ++i) {
            kids[i] = fork();
            if (kids[i] == 0) {
                execl(programs[i].c_str(), "Z:\\games\\Game.exe", "30", static_cast<char*>(nullptr));
                _exit(127);
            }
        }
        for (int attempt = 0; attempt < 50 && !(helperOk && gameOk); ++attempt) {
            usleep(20000);
            for (auto& p : enumerator.list()) {
                if (p.pid == kids[0]) helperOk = p.name == "reaper";
                if (p.pid == kids[1]) gameOk = p.name == "Game.exe";
            }
        }
        for (pid_t kid : kids) if (kid > 0) { kill(kid, SIGKILL); waitpid(kid, nullptr, 0); }
        std::filesystem::remove_all(dir, ec);
    }
    printf("  a Steam launch helper keeps its name and the Wine game is named by its .exe: %s\n",
           busybox ? "SKIPPED (sleep is busybox here)" : (helperOk && gameOk) ? "OK" : "FAILED");
}

void test_process_memory(pid_t pid) {
    printf("\n── Test: Memory Operations (pid=%d) ──\n", pid);
    LinuxProcessHandle proc(pid);

    printf("  is64bit: %s\n", proc.is64bit() ? "yes" : "no");

    // Query regions
    auto regions = proc.queryRegions();
    printf("  Memory regions: %zu\n", regions.size());

    size_t totalReadable = 0;
    for (auto& r : regions) {
        if (r.protection & MemProt::Read)
            totalReadable += r.size;
    }
    printf("  Total readable: %zu bytes (%.1f MB)\n", totalReadable, totalReadable / 1048576.0);

    // Show first 5 regions
    for (size_t i = 0; i < std::min(regions.size(), size_t(5)); ++i) {
        auto& r = regions[i];
        char perms[4] = "---";
        if (r.protection & MemProt::Read)  perms[0] = 'r';
        if (r.protection & MemProt::Write) perms[1] = 'w';
        if (r.protection & MemProt::Exec)  perms[2] = 'x';
        printf("  %016lx-%016lx %s %8zu %s\n",
            r.base, r.base + r.size, perms, r.size, r.path.c_str());
    }

    // Read first readable region
    auto readable = std::find_if(regions.begin(), regions.end(),
        [](const MemoryRegion& r) { return r.protection & MemProt::Read; });

    if (readable != regions.end()) {
        uint8_t buf[64];
        auto result = proc.read(readable->base, buf, sizeof(buf));
        if (result) {
            printf("\n  Read %zu bytes from 0x%lx:\n  ", *result, readable->base);
            for (size_t i = 0; i < std::min(*result, size_t(16)); ++i)
                printf("%02x ", buf[i]);
            printf("\n");
        } else {
            printf("  Read FAILED: %s\n", result.error().message().c_str());
        }
    }

    // Module enumeration
    auto mods = proc.modules();
    printf("\n  Modules: %zu\n", mods.size());
    for (size_t i = 0; i < std::min(mods.size(), size_t(5)); ++i)
        printf("  %016lx %s\n", mods[i].base, mods[i].name.c_str());

    // Thread enumeration
    auto tids = proc.threads();
    printf("\n  Threads: %zu\n", tids.size());
    for (auto& t : tids)
        printf("  tid=%d\n", t.tid);
}

void test_write_memory(pid_t pid) {
    printf("\n── Test: Memory Write (pid=%d) ──\n", pid);
    LinuxProcessHandle proc(pid);

    auto regions = proc.queryRegions();
    // Find a writable region (heap)
    auto writable = std::find_if(regions.begin(), regions.end(),
        [](const MemoryRegion& r) {
            return (r.protection & MemProt::Read) && (r.protection & MemProt::Write)
                && r.path.find("[heap]") != std::string::npos;
        });

    if (writable == regions.end()) {
        printf("  No writable heap region found\n");
        return;
    }

    uint64_t orig = 0;
    auto rr = proc.read(writable->base, &orig, 8);
    if (!rr) { printf("  Read failed\n"); return; }

    printf("  Original 8 bytes at 0x%lx: %016lx\n", writable->base, orig);

    uint64_t test = 0xDEADBEEFCAFEBABEULL;
    auto wr = proc.write(writable->base, &test, 8);
    if (!wr) { printf("  Write failed: %s\n", wr.error().message().c_str()); return; }

    uint64_t readback = 0;
    proc.read(writable->base, &readback, 8);
    printf("  After write: %016lx %s\n", readback, readback == test ? "OK" : "MISMATCH!");

    // Restore
    proc.write(writable->base, &orig, 8);
}

void test_string_case_insensitive_scan() {
    printf("\n── Test: Case-insensitive string scan ──\n");
    const size_t pageSize = 4096;
    void* page = mmap(nullptr, pageSize, PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (page == MAP_FAILED) { printf("  case-insensitive: FAILED\n"); return; }
    std::memset(page, 0, pageSize);
    auto base = reinterpret_cast<uintptr_t>(page);
    const char* text = "HeLLoWorld";
    std::memcpy(reinterpret_cast<uint8_t*>(page) + 100, text, std::strlen(text));
    LinuxProcessHandle proc(getpid());
    MemoryScanner scanner;
    auto scan = [&](bool caseSensitive) {
        ScanConfig c; c.valueType = ValueType::String; c.compareType = ScanCompare::Exact;
        c.stringValue = "helloworld"; c.caseSensitive = caseSensitive; c.alignment = 1;
        c.startAddress = base; c.stopAddress = base + pageSize;
        return scanner.firstScan(proc, c);
    };
    auto hasHit = [&](ScanResult& r) {
        for (size_t i = 0; i < r.count(); ++i) if (r.address(i) == base + 100) return true;
        return false;
    };
    auto sensitive = scan(true);
    auto insensitive = scan(false);
    bool ok = !hasHit(sensitive) && hasHit(insensitive);   // 'helloworld' != 'HeLLoWorld' unless folded

    // Same for a UTF-16LE (Unicode) mixed-case string.
    const char* wtext = "H\0e\0L\0L\0o\0";
    std::memcpy(reinterpret_cast<uint8_t*>(page) + 300, wtext, 10);
    auto uscan = [&](bool caseSensitive) {
        ScanConfig c; c.valueType = ValueType::UnicodeString; c.compareType = ScanCompare::Exact;
        c.stringValue = "hello"; c.caseSensitive = caseSensitive; c.alignment = 2;
        c.startAddress = base; c.stopAddress = base + pageSize;
        return scanner.firstScan(proc, c);
    };
    auto uHasHit = [&](ScanResult& r) {
        for (size_t i = 0; i < r.count(); ++i) if (r.address(i) == base + 300) return true;
        return false;
    };
    auto us = uscan(true);
    auto ui = uscan(false);
    bool uok = !uHasHit(us) && uHasHit(ui);
    munmap(page, pageSize);
    printf("  case-sensitive misses, case-insensitive finds mixed-case (Text): %s\n", ok ? "OK" : "FAILED");
    printf("  case-insensitive Unicode/UTF-16 finds mixed-case: %s\n", uok ? "OK" : "FAILED");
}

void test_between_reversed_bounds() {
    printf("\n── Test: Between scan with reversed bounds ──\n");
    const size_t pageSize = 4096;
    void* page = mmap(nullptr, pageSize, PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (page == MAP_FAILED) { printf("  between reversed: FAILED\n"); return; }
    std::memset(page, 0, pageSize);
    auto base = reinterpret_cast<uintptr_t>(page);
    *reinterpret_cast<int32_t*>(reinterpret_cast<uint8_t*>(page) + 64) = 150;
    LinuxProcessHandle proc(getpid());
    MemoryScanner scanner;
    auto scan = [&](int64_t lo, int64_t hi) {
        ScanConfig c; c.valueType = ValueType::Int32; c.compareType = ScanCompare::Between;
        c.intValue = lo; c.intValue2 = hi; c.alignment = 4;
        c.startAddress = base; c.stopAddress = base + pageSize;
        return scanner.firstScan(proc, c);
    };
    auto has = [&](ScanResult& r) {
        for (size_t i = 0; i < r.count(); ++i) if (r.address(i) == base + 64) return true;
        return false;
    };
    auto ordered = scan(100, 200);
    auto reversed = scan(200, 100);   // must behave the same (150 is between 100 and 200)
    // Also a float between with reversed bounds.
    *reinterpret_cast<float*>(reinterpret_cast<uint8_t*>(page) + 128) = 1.5f;
    ScanConfig fc; fc.valueType = ValueType::Float; fc.compareType = ScanCompare::Between;
    fc.floatValue = 2.0; fc.floatValue2 = 1.0; fc.alignment = 4;
    fc.startAddress = base; fc.stopAddress = base + pageSize;
    auto freversed = scanner.firstScan(proc, fc);
    bool fhit = false;
    for (size_t i = 0; i < freversed.count(); ++i) if (freversed.address(i) == base + 128) fhit = true;
    munmap(page, pageSize);
    bool ok = has(ordered) && has(reversed) && fhit;
    printf("  reversed bounds find in-range value (int + float): %s\n", ok ? "OK" : "FAILED");

    // Float "IncreasedBy": 0.1 -> 0.3 is a delta of ~0.2 that is NOT exactly 0.2f,
    // so an exact-== delta check would miss it. Tolerance must find it.
    void* fp = mmap(nullptr, pageSize, PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    bool fbyOk = false;
    if (fp != MAP_FAILED) {
        std::memset(fp, 0, pageSize);
        auto fbase = reinterpret_cast<uintptr_t>(fp);
        auto* fv = reinterpret_cast<float*>(reinterpret_cast<uint8_t*>(fp) + 64);
        *fv = 0.1f;
        ScanConfig f1; f1.valueType = ValueType::Float; f1.compareType = ScanCompare::Exact;
        f1.floatValue = 0.1; f1.roundingType = 1; f1.alignment = 4;
        f1.startAddress = fbase; f1.stopAddress = fbase + pageSize;
        auto first = scanner.firstScan(proc, f1);
        *fv = 0.3f;
        ScanConfig f2; f2.valueType = ValueType::Float; f2.compareType = ScanCompare::IncreasedBy;
        f2.floatValue = 0.2; f2.alignment = 4;
        f2.startAddress = fbase; f2.stopAddress = fbase + pageSize;
        auto inc = scanner.nextScan(proc, f2, first);
        for (size_t i = 0; i < inc.count(); ++i) if (inc.address(i) == fbase + 64) fbyOk = true;
        munmap(fp, pageSize);
    }
    printf("  float IncreasedBy tolerant of FP delta (0.1->0.3 by 0.2): %s\n", fbyOk ? "OK" : "FAILED");
}

void test_unknown_scan_chain() {
    printf("\n── Test: Unknown-initial-value scan chain ──\n");
    const size_t pageSize = 4096;
    void* page = mmap(nullptr, pageSize, PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (page == MAP_FAILED) { printf("  unknown scan: FAILED\n"); return; }
    std::memset(page, 0, pageSize);
    auto base = reinterpret_cast<uintptr_t>(page);
    auto* v = reinterpret_cast<int32_t*>(reinterpret_cast<uint8_t*>(page) + 64);
    *v = 100;
    LinuxProcessHandle proc(getpid());
    MemoryScanner scanner;
    auto unknownFirst = [&]() {
        ScanConfig c; c.valueType = ValueType::Int32; c.compareType = ScanCompare::Unknown;
        c.alignment = 4; c.startAddress = base; c.stopAddress = base + pageSize;
        return scanner.firstScan(proc, c);
    };
    auto next = [&](ScanCompare cmp, ScanResult& prev) {
        ScanConfig n; n.valueType = ValueType::Int32; n.compareType = cmp;
        n.alignment = 4; n.startAddress = base; n.stopAddress = base + pageSize;
        return scanner.nextScan(proc, n, prev);
    };
    auto has = [&](ScanResult& r, uintptr_t a) {
        for (size_t i = 0; i < r.count(); ++i) if (r.address(i) == a) return true;
        return false;
    };

    // Unknown first scan snapshots every aligned dword (baseline). Then only our
    // value changes 100->150: Increased must keep it and drop the unchanged zeros.
    auto f1 = unknownFirst();
    size_t baseline = f1.count();
    *v = 150;
    auto inc = next(ScanCompare::Increased, f1);
    bool incOk = baseline > 100 && has(inc, base + 64) && inc.count() < baseline && !has(inc, base + 0);

    // Fresh Unknown, change nothing: Unchanged keeps all; then change one and Changed drops it.
    *v = 100;
    auto f2 = unknownFirst();
    auto unchangedAll = next(ScanCompare::Unchanged, f2);
    bool allKept = unchangedAll.count() == f2.count();
    auto f3 = unknownFirst();
    *v = 999;
    auto changed = next(ScanCompare::Changed, f3);
    bool changedOk = has(changed, base + 64) && changed.count() < f3.count();

    munmap(page, pageSize);
    bool ok = incOk && allKept && changedOk;
    printf("  Unknown snapshot -> Increased/Unchanged/Changed refine: %s\n", ok ? "OK" : "FAILED");
}

void test_scan_alignment() {
    printf("\n── Test: Scan alignment ──\n");
    const size_t pageSize = 4096;
    void* page = mmap(nullptr, pageSize, PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (page == MAP_FAILED) { printf("  alignment: FAILED\n"); return; }
    std::memset(page, 0, pageSize);
    auto base = reinterpret_cast<uintptr_t>(page);
    int32_t val = 0x12345678;
    std::memcpy(reinterpret_cast<uint8_t*>(page) + 65, &val, 4);   // offset 65: 4-misaligned
    LinuxProcessHandle proc(getpid());
    MemoryScanner scanner;
    auto scan = [&](size_t align) {
        ScanConfig c; c.valueType = ValueType::Int32; c.compareType = ScanCompare::Exact;
        c.intValue = 0x12345678; c.alignment = align;
        c.startAddress = base; c.stopAddress = base + pageSize;
        return scanner.firstScan(proc, c);
    };
    auto hasHit = [&](ScanResult& r) {
        for (size_t i = 0; i < r.count(); ++i) if (r.address(i) == base + 65) return true;
        return false;
    };
    auto r4 = scan(4);
    auto r1 = scan(1);
    bool ok = !hasHit(r4) && hasHit(r1);   // aligned misses, unaligned finds
    munmap(page, pageSize);
    printf("  aligned=4 misses unaligned value, aligned=1 finds it: %s\n", ok ? "OK" : "FAILED");
}

void test_nextscan_comparators() {
    printf("\n── Test: Next-scan comparators ──\n");
    const size_t pageSize = 4096;
    void* page = mmap(nullptr, pageSize, PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (page == MAP_FAILED) { printf("  comparators: FAILED\n"); return; }
    std::memset(page, 0, pageSize);
    auto base = reinterpret_cast<uintptr_t>(page);
    auto* v = reinterpret_cast<int32_t*>(reinterpret_cast<uint8_t*>(page) + 64);
    LinuxProcessHandle proc(getpid());
    MemoryScanner scanner;

    auto scanExact100 = [&]() {
        ScanConfig c; c.valueType = ValueType::Int32; c.compareType = ScanCompare::Exact;
        c.intValue = 100; c.alignment = 4; c.startAddress = base; c.stopAddress = base + pageSize;
        return scanner.firstScan(proc, c);
    };
    auto survives = [&](ScanCompare cmp, int64_t arg, int32_t newVal) {
        *v = 100; auto first = scanExact100(); *v = newVal;
        ScanConfig n; n.valueType = ValueType::Int32; n.compareType = cmp; n.intValue = arg;
        n.alignment = 4; n.startAddress = base; n.stopAddress = base + pageSize;
        auto r = scanner.nextScan(proc, n, first);
        for (size_t i = 0; i < r.count(); ++i) if (r.address(i) == base + 64) return true;
        return false;
    };

    bool ok =
        survives(ScanCompare::Increased,   0, 150) &&   // 150 > 100
        !survives(ScanCompare::Increased,  0, 100) &&   // unchanged -> not increased
        survives(ScanCompare::Decreased,   0, 50)  &&   // 50 < 100
        !survives(ScanCompare::Decreased,  0, 150) &&
        survives(ScanCompare::Changed,     0, 150) &&
        !survives(ScanCompare::Changed,    0, 100) &&
        survives(ScanCompare::Unchanged,   0, 100) &&
        !survives(ScanCompare::Unchanged,  0, 150) &&
        survives(ScanCompare::IncreasedBy, 50, 150) &&  // 150 - 100 == 50
        !survives(ScanCompare::IncreasedBy,50, 140) &&
        survives(ScanCompare::DecreasedBy, 50, 50)  &&  // 100 - 50 == 50
        survives(ScanCompare::Greater,    120, 150) &&  // > 120
        survives(ScanCompare::Less,        80, 50);     // < 80

    munmap(page, pageSize);
    printf("  Increased/Decreased/Changed/Unchanged/By/Greater/Less: %s\n", ok ? "OK" : "FAILED");
}

void test_cpp_symbol_demangling() {
    printf("\n\u2500\u2500 Test: C++ symbol demangling \u2500\u2500\n");
    const char* src = "void ceDemangleProbe() {} void ceOther(int x){(void)x;}\n";
    auto dir = std::filesystem::temp_directory_path();
    auto cpp = dir / "ce_demangle_test.cpp";
    auto so  = dir / "libce_demangle_test.so";
    { std::ofstream o(cpp); o << src; }
    std::string cmd = "g++ -shared -fPIC -O0 -o '" + so.string() + "' '" + cpp.string() + "' 2>/dev/null";
    int rc = std::system(cmd.c_str());
    bool ok = false; bool skipped = (rc != 0);
    if (!skipped) {
        ce::SymbolResolver res;
        res.loadModule(so.string(), "dm", 0);
        uintptr_t addr = res.lookup("_Z15ceDemangleProbev");  // void ceDemangleProbe()
        if (addr) ok = res.resolve(addr).find("ceDemangleProbe()") != std::string::npos;
    }
    std::filesystem::remove(cpp); std::filesystem::remove(so);
    printf("  C++ name demangled in resolve(): %s\n", skipped ? "SKIP(no g++)" : (ok ? "OK" : "FAILED"));
}

void test_symbol_size0_extent_cap() {
    printf("\n── Test: size-0 symbol extent cap ──\n");
    // A .globl label with no .size directive => an STT symbol of size 0.
    const char* asmSrc = ".text\n.globl ceZeroSym\nceZeroSym:\n    ret\n";
    auto dir = std::filesystem::temp_directory_path();
    auto s  = dir / "ce_zero_sym.s";
    auto so = dir / "libce_zero_sym.so";
    { std::ofstream o(s); o << asmSrc; }
    std::string cmd = "gcc -shared -nostdlib -o '" + so.string() + "' '" + s.string() + "' 2>/dev/null";
    int rc = std::system(cmd.c_str());
    bool ok = false; bool skipped = (rc != 0);
    if (!skipped) {
        ce::SymbolResolver res;
        res.loadModule(so.string(), "z", 0);
        uintptr_t addr = res.lookup("ceZeroSym");
        if (addr) {
            // Offset 0 always resolves. Offset 0x800 (<4KB) must still show
            // "ceZeroSym+0x800" — this proves ceZeroSym is the nearest preceding
            // symbol (guards against a vacuous far-check). Offset 0x1100 (>4KB) is
            // still below the next symbol but must NOT be attributed to a size-0
            // ceZeroSym (pre-fix it returned "z!ceZeroSym+0x1100").
            bool nearOk = res.resolve(addr).find("ceZeroSym") != std::string::npos;
            bool midOk  = res.resolve(addr + 0x800).find("ceZeroSym+0x800") != std::string::npos;
            bool farOk  = res.resolve(addr + 0x1100).find("ceZeroSym") == std::string::npos;
            ok = nearOk && midOk && farOk;
        }
    }
    std::filesystem::remove(s); std::filesystem::remove(so);
    printf("  size-0 symbol not attributed >4KB past it: %s\n",
           skipped ? "SKIP(no gcc)" : (ok ? "OK" : "FAILED"));
}

void test_plt_import_resolution() {
    printf("\n── Test: PLT/GOT import resolution ──\n");
    // A .so that imports getpid produces a .rela.plt entry for it; the resolver
    // must name that GOT slot "getpid@got" so a PLT stub's "jmp [got]" resolves.
    // (getpid isn't rewritten by the compiler the way printf("x")->putchar is.)
    const char* src = "#include <unistd.h>\nlong ceCallsImport(){ return getpid(); }\n";
    auto dir = std::filesystem::temp_directory_path();
    auto cpp = dir / "ce_plt_test.cpp";
    auto so  = dir / "libce_plt_test.so";
    { std::ofstream o(cpp); o << src; }
    std::string cmd = "g++ -shared -fPIC -O0 -o '" + so.string() + "' '" + cpp.string() + "' 2>/dev/null";
    int rc = std::system(cmd.c_str());
    bool ok = false; bool skipped = (rc != 0);
    if (!skipped) {
        ce::SymbolResolver res;
        res.loadModule(so.string(), "m", 0);
        uintptr_t slot = res.lookup("getpid@got");
        bool gotOk = slot != 0 && res.resolve(slot).find("getpid@got") != std::string::npos;
        // The PLT stub for getpid must also be named "getpid@plt" (so `call <stub>`
        // resolves to the import) and sit in an executable PLT section (below .got).
        uintptr_t stub = res.lookup("getpid@plt");
        bool pltOk = stub != 0 && stub != slot &&
                     res.resolve(stub).find("getpid@plt") != std::string::npos;
        ok = gotOk && pltOk;
    }
    std::filesystem::remove(cpp); std::filesystem::remove(so);
    printf("  imported function resolves as <func>@got and <func>@plt: %s\n",
           skipped ? "SKIP(no g++)" : (ok ? "OK" : "FAILED"));
}

void test_freeze_should_write() {
    printf("── Test: Directional freeze decision ──\n");
    using ce::FreezeMode;
    using ce::freezeShouldWrite;
    // Normal always writes; floor modes write only when the value dropped below
    // frozen; ceiling modes write only when it rose above. At equality no
    // directional mode writes.
    bool ok =
        freezeShouldWrite(FreezeMode::Normal, 5, 10) &&
        freezeShouldWrite(FreezeMode::Normal, 15, 10) &&
        // floor (allow increase / never decrease): write iff current < frozen
        freezeShouldWrite(FreezeMode::IncreaseOnly, 5, 10) &&
        !freezeShouldWrite(FreezeMode::IncreaseOnly, 15, 10) &&
        !freezeShouldWrite(FreezeMode::IncreaseOnly, 10, 10) &&
        freezeShouldWrite(FreezeMode::NeverDecrease, 5, 10) &&
        !freezeShouldWrite(FreezeMode::NeverDecrease, 15, 10) &&
        // ceiling (allow decrease / never increase): write iff current > frozen
        freezeShouldWrite(FreezeMode::DecreaseOnly, 15, 10) &&
        !freezeShouldWrite(FreezeMode::DecreaseOnly, 5, 10) &&
        !freezeShouldWrite(FreezeMode::DecreaseOnly, 10, 10) &&
        freezeShouldWrite(FreezeMode::NeverIncrease, 15, 10) &&
        !freezeShouldWrite(FreezeMode::NeverIncrease, 5, 10);
    printf("  directional freeze decision: %s\n", ok ? "OK" : "FAILED");
}

void test_memview_pane_choice() {
    printf("── Test: Memory Viewer pane choice (double-click routing) ──\n");
    using P = ce::MemViewPane;
    // With no modifiers, executability decides: code -> disassembler, data -> hex.
    bool guessCode = ce::chooseMemViewPane(/*exec=*/true,  false, false) == P::Disassembler;
    bool guessData = ce::chooseMemViewPane(/*exec=*/false, false, false) == P::HexDump;
    // Shift forces the disassembler even for data; Ctrl forces the hex dump even for code.
    bool shiftForcesDisasm = ce::chooseMemViewPane(false, /*shift=*/true, false) == P::Disassembler;
    bool ctrlForcesHex     = ce::chooseMemViewPane(true,  false, /*ctrl=*/true) == P::HexDump;
    // Both held: Shift (show-as-code) wins.
    bool bothShiftWins = ce::chooseMemViewPane(false, true, true) == P::Disassembler;
    bool ok = guessCode && guessData && shiftForcesDisasm && ctrlForcesHex && bothShiftWins;
    printf("  guessCode=%d guessData=%d shift=%d ctrl=%d both=%d: %s\n",
           guessCode, guessData, shiftForcesDisasm, ctrlForcesHex, bothShiftWins,
           ok ? "OK" : "FAILED");
}

void test_aob_signature() {
    printf("── Test: Unique AOB signature (CE-style AOB injection) ──\n");

    // A 64-byte module: the first 5 bytes {AA BB CC DD EE} repeat at offset 16, but
    // the 6th byte differs (11 vs 22), so a 6-byte signature is uniquely the hook site.
    std::vector<uint8_t> mod(64, 0x00);
    const uint8_t head[6] = {0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x11};
    const uint8_t dup[6]  = {0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x22};
    std::memcpy(mod.data() + 0,  head, 6);
    std::memcpy(mod.data() + 16, dup,  6);
    // A distinct, already-unique 5-byte run near the end.
    const uint8_t uniq[5] = {0xDE, 0xAD, 0xBE, 0xEF, 0xCA};
    std::memcpy(mod.data() + 40, uniq, 5);

    // Pure: 5 bytes are ambiguous (two matches) so it extends to 6; the unique run
    // stays at 5; an all-equal region never disambiguates and is rejected.
    bool extends  = ce::shortestUniqueAobLen(mod, 0,  5, 16) == 6;
    bool alreadyU = ce::shortestUniqueAobLen(mod, 40, 5, 16) == 5;
    std::vector<uint8_t> flat(32, 0x90);
    bool capped   = ce::shortestUniqueAobLen(flat, 0, 2, 8) == 0;
    printf("  pure shortestUniqueAobLen (extend=%d alreadyUnique=%d ambiguousRejected=%d): %s\n",
           extends, alreadyU, capped, (extends && alreadyU && capped) ? "OK" : "FAILED");

    // End-to-end: a fake module whose signature is scanned from process memory.
    const uintptr_t base = 0x400000;
    FakeProcessHandle proc({
        {{base, mod.size(), MemProt::ReadExec, MemType::Private, MemState::Committed, "game"}, mod},
    }, {
        {base, mod.size(), "game", "/tmp/game", true},
    });
    std::string sig = ce::uniqueAobSignature(proc, proc.modules()[0], base, 5, 16);
    bool sigOk = (sig == "AA BB CC DD EE 11");
    printf("  uniqueAobSignature at base -> \"%s\": %s\n", sig.c_str(), sigOk ? "OK" : "FAILED");

    // The generated AOB-injection script carries that unique signature into aobscanmodule.
    std::vector<ce::StolenInstruction> stolen{{base, "nop", 5}};
    std::vector<uint8_t> orig(mod.begin(), mod.begin() + 5);
    std::string script = ce::buildAobInjectionScript("game", 0, stolen, orig, sig);
    bool scriptOk = script.find("aobscanmodule(INJECT,game,AA BB CC DD EE 11)") != std::string::npos;
    printf("  script embeds unique signature: %s\n", scriptOk ? "OK" : "FAILED");
}

void test_conditional_jump() {
    printf("── Test: Conditional jump prediction (flags -> taken) ──\n");
    const uint64_t ZF = 1ull << 6, CF = 1ull << 0, SF = 1ull << 7, OF = 1ull << 11;
    auto taken = [](const char* m, uint64_t fl) { return ce::conditionalJumpTaken(m, fl); };

    bool ok =
        taken("jmp", 0) == std::optional<bool>(true) &&           // unconditional
        taken("je",  ZF) == std::optional<bool>(true) &&           // ZF set -> jump
        taken("je",  0)  == std::optional<bool>(false) &&
        taken("jne", 0)  == std::optional<bool>(true) &&
        taken("jbe", CF) == std::optional<bool>(true) &&           // CF or ZF
        taken("ja",  0)  == std::optional<bool>(true) &&           // !CF && !ZF
        taken("ja",  ZF) == std::optional<bool>(false) &&
        // signed greater: !ZF && SF==OF. SF|OF both set -> equal -> taken.
        taken("jg",  SF | OF) == std::optional<bool>(true) &&
        taken("jg",  SF)      == std::optional<bool>(false) &&     // SF!=OF
        taken("jl",  SF)      == std::optional<bool>(true) &&      // SF!=OF
        !taken("jecxz", 0).has_value() &&                          // register-based, not flags
        !taken("mov", 0).has_value();                             // not a jump
    printf("  conditionalJumpTaken maps mnemonic+flags: %s\n", ok ? "OK" : "FAILED");

    // describeEflagsVerbose always lists every status flag with its 0/1 state.
    bool vok =
        ce::describeEflagsVerbose(0) == "CF=0 PF=0 AF=0 ZF=0 SF=0 DF=0 OF=0" &&
        ce::describeEflagsVerbose(ZF).find("ZF=1") != std::string::npos &&
        ce::describeEflagsVerbose(ZF).find("CF=0") != std::string::npos &&
        ce::describeEflagsVerbose(CF | OF).find("CF=1") != std::string::npos &&
        ce::describeEflagsVerbose(CF | OF).find("OF=1") != std::string::npos;
    printf("  describeEflagsVerbose lists all flag states: %s\n", vok ? "OK" : "FAILED");
}

void test_group_collapse() {
    printf("── Test: Cheat-table group collapse (row hiding) ──\n");
    // Rows: groupA(0) child1(1) groupB(1) child2(2) groupC(0)
    std::vector<int> indents = {0, 1, 1, 2, 0};

    // groupA collapsed -> its descendants (rows 1..3) hidden, groupC (row 4) stays.
    auto hA = ce::hiddenByCollapse(indents, {true, false, false, false, false});
    bool aOk = !hA[0] && hA[1] && hA[2] && hA[3] && !hA[4];

    // Only nested groupB collapsed -> just child2 (row 3) hidden.
    auto hB = ce::hiddenByCollapse(indents, {false, false, true, false, false});
    bool bOk = !hB[0] && !hB[1] && !hB[2] && hB[3] && !hB[4];

    // Nothing collapsed -> nothing hidden.
    auto hNone = ce::hiddenByCollapse(indents, {false, false, false, false, false});
    bool noneOk = std::none_of(hNone.begin(), hNone.end(), [](bool b) { return b; });

    bool ok = aOk && bOk && noneOk;
    printf("  collapse hides descendants (outer=%d nested=%d none=%d): %s\n",
           aOk, bOk, noneOk, ok ? "OK" : "FAILED");

    // descendantRange: groupA(0) spans rows 1..4; nested groupB(2) spans just row 3;
    // groupC(4) has no children.
    auto rA = ce::descendantRange(indents, 0);
    auto rB = ce::descendantRange(indents, 2);
    auto rC = ce::descendantRange(indents, 4);
    bool rangeOk = rA.first == 1 && rA.second == 4 &&
                   rB.first == 3 && rB.second == 4 &&
                   rC.first == 5 && rC.second == 5;
    printf("  descendantRange subtree spans (A=%d B=%d C=%d): %s\n",
           (int)(rA.second - rA.first), (int)(rB.second - rB.first), (int)(rC.second - rC.first),
           rangeOk ? "OK" : "FAILED");

    // moveRangePermutation: reorder entries by dropping a (possibly multi-row group)
    // block at a position (Qt drop-row = insert before `dest`).
    auto applyPerm = [](const std::string& s, const std::vector<int>& perm) {
        std::string out;
        for (int i : perm) out.push_back(s[i]);
        return out;
    };
    bool m1 = applyPerm("ABCDE", ce::moveRangePermutation(5, 1, 1, 3)) == "ACBDE";  // B down before D
    bool m2 = applyPerm("ABCDE", ce::moveRangePermutation(5, 3, 1, 1)) == "ADBCE";  // D up before B
    bool m3 = applyPerm("ABCDE", ce::moveRangePermutation(5, 1, 2, 5)) == "ADEBC";  // group {B,C} to end
    bool m4 = applyPerm("ABCDE", ce::moveRangePermutation(5, 2, 1, 2)) == "ABCDE";  // drop onto self = no-op
    bool m5 = applyPerm("ABCDE", ce::moveRangePermutation(5, 4, 3, 0)) == "ABCDE";  // out-of-range = identity
    bool moveOk = m1 && m2 && m3 && m4 && m5;
    printf("  moveRangePermutation reorders blocks (%d%d%d%d%d): %s\n",
           m1, m2, m3, m4, m5, moveOk ? "OK" : "FAILED");

    // groupSelection: wrap selected rows under a NEW group header. Render the plan as a
    // compact "<label><indent>" sequence, 'G' marking the freshly-created header.
    auto renderGroup = [](const std::string& labels, const std::vector<int>& indents,
                          std::vector<std::size_t> sel) {
        auto plan = ce::groupSelection(indents, std::move(sel));
        if (!plan.ok) return std::string("<empty>");
        std::string out;
        for (std::size_t i = 0; i < plan.order.size(); ++i) {
            if (i) out.push_back(' ');
            out.push_back(plan.order[i] < 0 ? 'G' : labels[plan.order[i]]);
            out.push_back(char('0' + plan.indent[i]));
        }
        return out;
    };
    // Flat list A B C D E; group B and C -> header before B, both nested one deeper.
    bool g1 = renderGroup("ABCDE", {0,0,0,0,0}, {1,2}) == "A0 G0 B1 C1 D0 E0";
    // Non-contiguous A and C -> gathered under the header; B (between them) falls out below.
    bool g2 = renderGroup("ABCDE", {0,0,0,0,0}, {0,2}) == "G0 A1 C1 B0 D0 E0";
    // Group a header A@0 with its child B@1: relative nesting preserved, shifted deeper.
    bool g3 = renderGroup("ABCD", {0,1,0,0}, {0,1}) == "G0 A1 B2 C0 D0";
    // Empty / fully out-of-range selection -> not ok.
    bool g4 = !ce::groupSelection({0,0,0}, {}).ok && !ce::groupSelection({0,0,0}, {9}).ok;
    // Duplicate + unsorted indices are sanitized to the same result as {1,2}.
    bool g5 = renderGroup("ABCDE", {0,0,0,0,0}, {2,1,2,1}) == "A0 G0 B1 C1 D0 E0";
    bool groupSelOk = g1 && g2 && g3 && g4 && g5;
    printf("  groupSelection wraps a selection under a new header (%d%d%d%d%d): %s\n",
           g1, g2, g3, g4, g5, groupSelOk ? "OK" : "FAILED");

    // expandGroupDeletion: deleting a group header takes its whole subtree with it.
    // Rows: groupA(0) child1(1) groupB(1) child2(2) groupC(0) [indents {0,1,1,2,0}].
    bool d1 = ce::expandGroupDeletion(indents, {0}) == std::vector<std::size_t>{0,1,2,3}; // groupA + subtree
    bool d2 = ce::expandGroupDeletion(indents, {2}) == std::vector<std::size_t>{2,3};     // nested groupB + child2
    bool d3 = ce::expandGroupDeletion(indents, {1}) == std::vector<std::size_t>{1};       // a leaf deletes alone
    bool d4 = ce::expandGroupDeletion(indents, {2,3}) == std::vector<std::size_t>{2,3};   // overlap dedupes
    bool d5 = ce::expandGroupDeletion(indents, {4,99}) == std::vector<std::size_t>{4};    // childless + out-of-range
    bool delOk = d1 && d2 && d3 && d4 && d5;
    printf("  expandGroupDeletion removes a group's whole subtree (%d%d%d%d%d): %s\n",
           d1, d2, d3, d4, d5, delOk ? "OK" : "FAILED");
}

void test_expression_parser() {
    printf("── Test: Expression Parser ──\n");
    const uintptr_t base  = 0x100000;
    const uintptr_t nodeA = base + 0x100;
    const uintptr_t nodeB = base + 0x200;
    const uintptr_t nodeC = base + 0x300;
    std::vector<uint8_t> mem(0x1000, 0);
    std::memcpy(mem.data() + 0,     &nodeA, sizeof(nodeA));   // [base]     = nodeA
    std::memcpy(mem.data() + 0x100, &nodeB, sizeof(nodeB));   // [nodeA]    = nodeB
    std::memcpy(mem.data() + 0x108, &nodeC, sizeof(nodeC));   // [nodeA+8]  = nodeC
    const uintptr_t hyBase = 0x7f0000000000ull;         // a hyphenated Linux library base
    FakeProcessHandle proc({
        {{base, mem.size(), MemProt::ReadWrite, MemType::Private, MemState::Committed, "[heap]"}, mem},
    }, {
        {base, 0x1000, "game", "/tmp/game", true},   // a named module based at `base`
        {hyBase, 0x1000, "libssl-1.1.so", "/lib/libssl-1.1.so", true},  // '-' in the name
    });
    ExpressionParser p(&proc, nullptr);
    auto eq = [](std::optional<uintptr_t> v, uintptr_t want) { return v && *v == want; };
    bool ok =
        eq(p.parse("game"),           base)         &&   // bare module name -> base
        // A module name with a '-' must not be split at the hyphen (Linux libs).
        eq(p.parse("libssl-1.1.so"),      hyBase)         &&
        eq(p.parse("libssl-1.1.so+0x10"), hyBase + 0x10)  &&
        eq(p.parse("game+0x100"),     base + 0x100) &&   // CE "module+offset" format
        eq(p.parse("[game+0x100]"),   nodeB)        &&   // deref module+offset: [base+0x100]=[nodeA]=nodeB
        eq(p.parse("[0x100000]"),     nodeA)        &&   // 1-level deref
        eq(p.parse("[[0x100000]]"),   nodeB)        &&   // 2-level (matching-bracket fix)
        eq(p.parse("[0x100000]+8"),   nodeA + 8)    &&   // single-digit hex offset
        eq(p.parse("[0x100000]+c"),   nodeA + 0xc)  &&   // single hex-letter offset
        eq(p.parse("[[0x100000]]+4"), nodeB + 4)    &&   // 2-level + outer offset
        // CE pointer format: offset INSIDE a bracket level. buildPointerExpression
        // emits e.g. "[[game.exe+1C]+8]+10" — deref base, add 8, deref again.
        eq(p.parse("[[0x100000]+8]"),    nodeC)     &&   // [nodeA+8] = nodeC
        eq(p.parse("[[0x100000]+8]+10"), nodeC + 0x10) &&  // ... + final offset
        // A bracket that is NOT at the start AND has an inner offset: the '+' inside
        // must not be treated as a top-level split (bracket-depth-aware).
        eq(p.parse("0x1000+[[0x100000]+8]"), 0x1000 + nodeC) &&
        // A module offset with no 0x prefix is hex, not decimal (CE + PointerPath).
        eq(p.parse("game+100"),           base + 0x100) &&
        // Negative offsets (real pointer paths and buildPointerExpression emit "-off").
        eq(p.parse("[0x100000]-8"),       nodeA - 8)    &&
        eq(p.parse("[[0x100000]+8]-4"),   nodeC - 4)    &&
        // Plain arithmetic with subtraction outside brackets.
        eq(p.parse("game+0x100-0x8"),     base + 0x100 - 0x8);
    printf("  multi-level pointers + inner/outer hex offsets + negatives: %s\n", ok ? "OK" : "FAILED");

    // User-defined symbol resolution: a label registered in the resolver resolves by
    // name and composes with offsets/derefs. This is exactly the path a record's
    // addressExpr now takes (AddressListModel::reresolveAddress passes the shared
    // resolver), so labelling an address in the Memory Viewer makes it usable as a
    // record address / in Lua.
    SymbolResolver usyms;
    usyms.addUserSymbol(nodeA, "health");
    ExpressionParser pr(&proc, &usyms);
    bool userSymOk =
        eq(pr.parse("health"),      nodeA)        &&   // bare label -> its address
        eq(pr.parse("health+0x10"), nodeA + 0x10) &&   // label composes with an offset
        eq(pr.parse("[health]"),    nodeB);            // deref the label: [nodeA] = nodeB
    printf("  user-defined symbol resolves by name (label/offset/deref): %s\n",
           userSymOk ? "OK" : "FAILED");
}

// ─── Scanner differential + fuzz test ────────────────────────────────────────
// The scanner's hot paths (SIMD exact/rounded numeric, SIMD byte-pattern anchor
// search, multi-threaded chunk partitioning with straddle overlap, coalesced
// next-scan reads, and sharded frame-encoded result storage) were heavily
// rewritten for speed. This pins their correctness by comparing every scan
// against an independent, deliberately dead-simple reference over the SAME bytes,
// across: all three SIMD dispatch modes (scalar / SSE2 / AVX2 when present); many
// chunk sizes (tiny forces boundary straddles and real MT partitioning); every
// numeric/float/string/AOB value type; alignments; rounding modes; and next-scan
// comparators. The whole test is deterministic (fixed base seed), so any mismatch
// prints the seed + config and reproduces on a plain re-run.
namespace ce { extern std::atomic<int> g_scanSimdOverride; }  // scanner.cpp test seam

namespace {

// Deterministic xorshift64 PRNG — no std::random, no time, fully reproducible.
struct Rng {
    uint64_t s;
    explicit Rng(uint64_t seed) : s(seed ? seed : 0x9E3779B97F4A7C15ull) {}
    uint64_t next() { s ^= s << 13; s ^= s >> 7; s ^= s << 17; return s; }
    uint32_t u32() { return (uint32_t)(next() >> 11); }
    size_t range(size_t n) { return n ? (size_t)(next() % n) : 0; }
};

// Independent reference predicates. Each mirrors the scanner's *semantics* with
// the simplest possible expression; none share code with scanner.cpp, so they
// are a true oracle for the optimized machinery (only structural bugs — a dropped
// SIMD lane, a chunk-straddle miss/dup, a bad frame offset — can make the two
// disagree).
template<typename T>
bool refFloatExact(const ScanConfig& c, T cur, double needle) {
    if (std::isnan(cur) || std::isnan(needle)) return false;
    if (!std::isfinite(cur) || !std::isfinite(needle)) return (double)cur == needle;
    switch (c.roundingType) {
        case 1: {
            double cc = (double)cur, s = (double)needle;
            if (c.floatDecimals >= 0) {
                double half = 0.5 * std::pow(10.0, -c.floatDecimals);
                return std::fabs(cc - s) <= half;
            }
            const double kLLMax = 9.2e18;
            if (std::fabs(cc) > kLLMax || std::fabs(s) > kLLMax)
                return std::round(cc) == std::round(s);
            return std::llround(cc) == std::llround(s);
        }
        case 2:  return std::trunc((double)cur) == std::trunc((double)needle);
        case 3: {
            double tol = c.floatTolerance > 0.0 ? c.floatTolerance
                       : std::max(1e-6, std::fabs((double)needle) * 1e-6);
            return std::fabs((double)cur - (double)needle) <= tol;
        }
        default: return std::fabs(needle) <= std::numeric_limits<T>::max() && cur == (T)needle;
    }
}

template<typename T>
bool refIntFirst(const ScanConfig& c, T cur) {
    switch (c.compareType) {
        case ScanCompare::Exact:   return cur == (T)c.intValue;
        case ScanCompare::Greater: return cur >  (T)c.intValue;
        case ScanCompare::Less:    return cur <  (T)c.intValue;
        case ScanCompare::Between: {
            T v = (T)c.intValue, v2 = (T)c.intValue2;
            return v <= v2 ? (cur >= v && cur <= v2) : (cur >= v2 && cur <= v);
        }
        default: return false;
    }
}

template<typename T>
bool refFloatFirst(const ScanConfig& c, T cur) {
    switch (c.compareType) {
        case ScanCompare::Exact:   return refFloatExact<T>(c, cur, c.floatValue);
        case ScanCompare::Greater: return (double)cur > c.floatValue;
        case ScanCompare::Less:    return (double)cur < c.floatValue;
        case ScanCompare::Between: {
            double v = c.floatValue, v2 = c.floatValue2;
            return v <= v2 ? (cur >= v && cur <= v2) : (cur >= v2 && cur <= v);
        }
        default: return false;
    }
}

// Next-scan comparator (mirrors compareNextNumeric; no percentage path).
template<typename T>
bool refNumNext(const ScanConfig& c, T cur, T old, T first) {
    using CT = ScanCompare;
    if (c.compareType == CT::SameAsFirst) return cur == first;
    if (c.compareType == CT::IncreasedBy || c.compareType == CT::DecreasedBy) {
        if constexpr (std::is_floating_point_v<T>) {
            double d = (double)c.floatValue;
            double actual = c.compareType == CT::IncreasedBy
                ? (double)cur - (double)old : (double)old - (double)cur;
            double tol = std::max(1e-6, std::fabs(d) * 1e-5);
            bool dir = c.compareType == CT::IncreasedBy ? (cur > old) : (cur < old);
            return dir && std::fabs(actual - d) <= tol;
        } else {
            T delta = (T)c.intValue;
            if (c.compareType == CT::IncreasedBy) return cur > old && (T)(cur - old) == delta;
            return cur < old && (T)(old - cur) == delta;
        }
    }
    if (c.compareType >= CT::Changed) {  // Changed / Unchanged / Increased / Decreased
        switch (c.compareType) {
            case CT::Changed:   return cur != old;
            case CT::Unchanged: return cur == old;
            case CT::Increased: return cur >  old;
            case CT::Decreased: return cur <  old;
            default: return false;
        }
    }
    if constexpr (std::is_floating_point_v<T>) return refFloatFirst<T>(c, cur);
    else return refIntFirst<T>(c, cur);
}

template<typename T, typename Pred>
void refNumericScan(const uint8_t* buf, size_t n, uintptr_t base, size_t align,
                    Pred pred, std::vector<uintptr_t>& out) {
    if (n < sizeof(T) || align == 0) return;
    size_t limit = n - sizeof(T) + 1;
    for (size_t off = 0; off < limit; off += align) {
        T cur; std::memcpy(&cur, buf + off, sizeof(T));
        if (pred(cur)) out.push_back(base + off);
    }
}

size_t typeSize(ValueType t) {
    switch (t) {
        case ValueType::Byte: return 1;
        case ValueType::Int16: return 2;
        case ValueType::Int32: return 4;
        case ValueType::Int64: return 8;
        case ValueType::Pointer: return sizeof(uintptr_t);
        case ValueType::Float: return 4;
        case ValueType::Double: return 8;
        default: return 0;
    }
}

// Reference first scan → ascending match addresses.
std::vector<uintptr_t> refFirstScan(const uint8_t* buf, size_t n, uintptr_t base,
                                    const ScanConfig& c) {
    std::vector<uintptr_t> out;
    size_t align = c.alignment ? c.alignment : 1;
    switch (c.valueType) {
        case ValueType::Byte:    refNumericScan<uint8_t>(buf,n,base,align,[&](uint8_t v){return refIntFirst<uint8_t>(c,v);},out); break;
        case ValueType::Int16:   refNumericScan<int16_t>(buf,n,base,align,[&](int16_t v){return refIntFirst<int16_t>(c,v);},out); break;
        case ValueType::Int32:   refNumericScan<int32_t>(buf,n,base,align,[&](int32_t v){return refIntFirst<int32_t>(c,v);},out); break;
        case ValueType::Int64:   refNumericScan<int64_t>(buf,n,base,align,[&](int64_t v){return refIntFirst<int64_t>(c,v);},out); break;
        case ValueType::Pointer: refNumericScan<uintptr_t>(buf,n,base,align,[&](uintptr_t v){return refIntFirst<uintptr_t>(c,v);},out); break;
        case ValueType::Float:   refNumericScan<float>(buf,n,base,align,[&](float v){return refFloatFirst<float>(c,v);},out); break;
        case ValueType::Double:  refNumericScan<double>(buf,n,base,align,[&](double v){return refFloatFirst<double>(c,v);},out); break;
        case ValueType::String: {
            const std::string& s = c.stringValue;
            size_t nl = s.size();
            if (nl == 0 || n < nl) break;
            bool ci = !c.caseSensitive;
            for (size_t off = 0; off + nl <= n; ++off) {
                bool m = true;
                for (size_t i = 0; i < nl; ++i) {
                    uint8_t a = buf[off + i], b = (uint8_t)s[i];
                    if (ci ? (std::tolower(a) != std::tolower(b)) : (a != b)) { m = false; break; }
                }
                if (m) out.push_back(base + off);
            }
            break;
        }
        case ValueType::ByteArray: {
            const auto& pat = c.byteArray; const auto& mask = c.byteArrayMask;
            size_t pl = pat.size();
            if (pl == 0 || mask.size() != pl || n < pl) break;
            for (size_t off = 0; off + pl <= n; ++off) {
                bool m = true;
                for (size_t j = 0; j < pl; ++j)
                    if ((buf[off + j] & mask[j]) != (pat[j] & mask[j])) { m = false; break; }
                if (m) out.push_back(base + off);
            }
            break;
        }
        default: break;
    }
    return out;  // offsets ascend → already sorted
}

// Collect a ScanResult's addresses (ascending) and remove its scratch dir.
std::vector<uintptr_t> harvest(ScanResult& r) {
    std::vector<uintptr_t> got;
    got.reserve(r.count());
    for (size_t i = 0; i < r.count(); ++i) got.push_back(r.address(i));
    std::sort(got.begin(), got.end());
    std::error_code ec;
    std::filesystem::remove_all(r.directory().parent_path(), ec);
    return got;
}

const char* cmpName(ScanCompare c) {
    switch (c) {
        case ScanCompare::Exact: return "exact"; case ScanCompare::Greater: return "greater";
        case ScanCompare::Less: return "less"; case ScanCompare::Between: return "between";
        case ScanCompare::Changed: return "changed"; case ScanCompare::Unchanged: return "unchanged";
        case ScanCompare::Increased: return "increased"; case ScanCompare::Decreased: return "decreased";
        case ScanCompare::IncreasedBy: return "increasedBy"; case ScanCompare::DecreasedBy: return "decreasedBy";
        case ScanCompare::SameAsFirst: return "sameAsFirst"; default: return "?";
    }
}

// Compare two address sets; on mismatch print repro detail (with FAILED to trip
// the suite gate) and return false.
bool sameSet(const char* what, uint64_t seed, const ScanConfig& c, int mode,
             long chunkKb, const std::vector<uintptr_t>& expected,
             const std::vector<uintptr_t>& got) {
    if (expected == got) return true;
    std::vector<uintptr_t> missing, extra;
    std::set_difference(expected.begin(), expected.end(), got.begin(), got.end(),
                        std::back_inserter(missing));
    std::set_difference(got.begin(), got.end(), expected.begin(), expected.end(),
                        std::back_inserter(extra));
    printf("  DIFF %s seed=%llu vt=%d cmp=%s align=%zu round=%d dec=%d "
           "mode=%d chunkKb=%ld exp=%zu got=%zu missing=%zu extra=%zu FAILED\n",
           what, (unsigned long long)seed, (int)c.valueType, cmpName(c.compareType),
           c.alignment, c.roundingType, c.floatDecimals, mode, chunkKb,
           expected.size(), got.size(), missing.size(), extra.size());
    for (size_t i = 0; i < missing.size() && i < 3; ++i)
        printf("      missing addr offset=%#zx\n", (size_t)(missing[i]));
    for (size_t i = 0; i < extra.size() && i < 3; ++i)
        printf("      extra   addr offset=%#zx\n", (size_t)(extra[i]));
    return false;
}

}  // namespace

void test_scanner_differential() {
    printf("\n── Test: Scanner differential + fuzz (SIMD paths vs reference) ──\n");

    const size_t kMaxBuf = 512 * 1024;   // large enough to cross many tiny chunks
    void* mem = mmap(nullptr, kMaxBuf, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mem == MAP_FAILED) { printf("  mmap: FAILED\n"); return; }
    auto* buf = reinterpret_cast<uint8_t*>(mem);
    auto base = reinterpret_cast<uintptr_t>(mem);

    LinuxProcessHandle proc(getpid());
    MemoryScanner scanner;

    // SIMD modes to exercise: scalar + SSE2 always on x86_64, AVX2 if present.
    std::vector<int> modes;
#if defined(__x86_64__)
    modes = {0, 1};
    if (__builtin_cpu_supports("avx2")) modes.push_back(2);
#else
    modes = {0};
#endif
    const long chunkKbs[] = {4, 32, 0};  // 0 = leave scanner default

    size_t checks = 0;
    bool ok = true;

    auto runFirst = [&](uint64_t seed, const ScanConfig& c, size_t n, int mode,
                        long chunkKb) {
        ScanConfig cfg = c;
        cfg.startAddress = base;
        cfg.stopAddress = base + n - 1; // Inclusive last byte of the independent reference buffer.
        ScanResult r = scanner.firstScan(proc, cfg);
        auto got = harvest(r);
        auto exp = refFirstScan(buf, n, base, cfg);
        ++checks;
        if (!sameSet("first", seed, cfg, mode, chunkKb, exp, got)) ok = false;
        return got;  // reused as the "previous" set for next-scan diffs
    };

    for (int mode : modes) {
        ce::g_scanSimdOverride.store(mode, std::memory_order_relaxed);
        for (long chunkKb : chunkKbs) {
            if (chunkKb > 0) setenv("CE_SCAN_CHUNK_KB", std::to_string(chunkKb).c_str(), 1);
            else unsetenv("CE_SCAN_CHUNK_KB");

            for (int iter = 0; iter < 40; ++iter) {
                uint64_t seed = 0xC0FFEEull * (mode + 1) + 7919ull * (chunkKb + 1) + iter * 2654435761ull;
                Rng rng(seed);

                // Occasionally a big buffer (crosses chunk boundaries under tiny
                // chunkKb); mostly small/edge sizes.
                size_t n = (iter % 8 == 0) ? (64 * 1024 + rng.range(kMaxBuf - 64 * 1024))
                                           : (1 + rng.range(4096));
                if (n > kMaxBuf) n = kMaxBuf;

                // Fill with random bytes.
                for (size_t i = 0; i < n; ++i) buf[i] = (uint8_t)rng.u32();

                // Pick a value type + compare + alignment.
                static const ValueType intTypes[] = {ValueType::Byte, ValueType::Int16,
                    ValueType::Int32, ValueType::Int64, ValueType::Pointer};
                int kind = (int)rng.range(9);
                ScanConfig c;
                bool isNextCandidate = false;

                if (kind < 4) {  // integer scan (exact SIMD + relational scalar)
                    c.valueType = intTypes[rng.range(5)];
                    size_t ts = typeSize(c.valueType);
                    ScanCompare cmps[] = {ScanCompare::Exact, ScanCompare::Greater,
                                          ScanCompare::Less, ScanCompare::Between};
                    c.compareType = cmps[rng.range(4)];
                    size_t aligns[] = {ts, 1, 2};
                    c.alignment = aligns[rng.range(3)];
                    int64_t v = (int64_t)(int32_t)rng.u32();
                    // Search values must fit the type (the scanner refuses the
                    // rest): Byte compares unsigned, 2 and 4 Bytes signed.
                    int64_t low = INT64_MIN, high = INT64_MAX;
                    if (c.valueType == ValueType::Byte) { low = 0; high = 255; }
                    else if (c.valueType == ValueType::Int16) { low = INT16_MIN; high = INT16_MAX; }
                    if (c.valueType == ValueType::Byte || c.valueType == ValueType::Int16)
                        v = low + (int64_t)(rng.u32() % (uint32_t)(high - low + 1));
                    c.intValue = v;
                    c.intValue2 = std::clamp<int64_t>(v + (int64_t)rng.range(2000) - 1000, low, high);
                    // Plant exact needle + near neighbours at aligned offsets.
                    for (int k = 0; k < 24 && (size_t)ts <= n; ++k) {
                        size_t slot = rng.range((n - ts) / (c.alignment ? c.alignment : 1) + 1);
                        size_t off = slot * (c.alignment ? c.alignment : 1);
                        int64_t pv = v + (k % 3) - 1;  // v-1, v, v+1
                        std::memcpy(buf + off, &pv, ts);
                    }
                    isNextCandidate = (c.compareType == ScanCompare::Exact);
                } else if (kind < 7) {  // float / double (exact rounding modes + relational)
                    bool dbl = rng.range(2);
                    c.valueType = dbl ? ValueType::Double : ValueType::Float;
                    size_t ts = typeSize(c.valueType);
                    ScanCompare cmps[] = {ScanCompare::Exact, ScanCompare::Exact,
                                          ScanCompare::Greater, ScanCompare::Less,
                                          ScanCompare::Between};
                    c.compareType = cmps[rng.range(5)];
                    c.alignment = (rng.range(2) ? ts : 1);
                    c.roundingType = (c.compareType == ScanCompare::Exact) ? (int)rng.range(4) : 0;
                    if (c.roundingType == 1) c.floatDecimals = (rng.range(2) ? (int)rng.range(4) : -1);
                    if (c.roundingType == 3) c.floatTolerance = 0.02 * (1 + rng.range(4));
                    double needle = (double)((int)rng.range(400) - 200) + 0.5 * (int)rng.range(4);
                    c.floatValue = needle;
                    c.floatValue2 = needle + (double)rng.range(50);
                    // Plant a spread straddling the rounded-match window and the
                    // SIMD superset window edge (~needle ± 4).
                    for (int k = -8; k <= 8 && (size_t)ts <= n; ++k) {
                        size_t slot = rng.range((n - ts) / (c.alignment ? c.alignment : 1) + 1);
                        size_t off = slot * (c.alignment ? c.alignment : 1);
                        if (dbl) { double pv = needle + k * 0.6; std::memcpy(buf + off, &pv, 8); }
                        else     { float  pv = (float)(needle + k * 0.6); std::memcpy(buf + off, &pv, 4); }
                    }
                    isNextCandidate = (c.compareType == ScanCompare::Exact && c.roundingType == 0);
                } else if (kind == 7) {  // string (anchor SIMD, case sensitive + insensitive)
                    c.valueType = ValueType::String;
                    c.compareType = ScanCompare::Exact;
                    c.caseSensitive = (rng.range(2) == 0);
                    size_t sl = 1 + rng.range(6);
                    std::string s;
                    for (size_t i = 0; i < sl; ++i) s.push_back((char)('A' + (int)rng.range(26)));
                    c.stringValue = s;
                    for (int k = 0; k < 12 && s.size() <= n; ++k) {
                        size_t off = rng.range(n - s.size() + 1);
                        std::memcpy(buf + off, s.data(), s.size());
                        // sometimes flip case of a planted copy to test insensitivity
                        if (c.caseSensitive == false && (k & 1))
                            for (size_t i = 0; i < s.size(); ++i)
                                buf[off + i] = (uint8_t)std::tolower(buf[off + i]);
                    }
                } else {  // array-of-bytes with wildcard / nibble masks
                    c.valueType = ValueType::ByteArray;
                    c.compareType = ScanCompare::Exact;
                    size_t pl = 1 + rng.range(6);
                    c.byteArray.resize(pl);
                    c.byteArrayMask.resize(pl);
                    for (size_t i = 0; i < pl; ++i) {
                        c.byteArray[i] = (uint8_t)rng.u32();
                        uint8_t masks[] = {0xFF, 0xFF, 0x00, 0xF0, 0x0F};
                        c.byteArrayMask[i] = masks[rng.range(5)];
                    }
                    for (int k = 0; k < 12 && pl <= n; ++k) {
                        size_t off = rng.range(n - pl + 1);
                        std::memcpy(buf + off, c.byteArray.data(), pl);
                    }
                }

                auto prev = runFirst(seed, c, n, mode, chunkKb);

                // Next-scan differential: only for exact numeric first scans, where
                // the stored "previous" values are well-defined. Order matters:
                // build a LIVE previous result on the planted bytes, snapshot them,
                // mutate in place, then check nextScan narrows exactly as the
                // reference predicts (old==first==snapshot, current==mutated).
                if (isNextCandidate && !prev.empty()) {
                    size_t ts = typeSize(c.valueType);

                    ScanConfig fcfg = c;
                    fcfg.startAddress = base; fcfg.stopAddress = base + n - 1;
                    ScanResult prevResult = scanner.firstScan(proc, fcfg); // stores old==first
                    auto baseSet = refFirstScan(buf, n, base, fcfg);       // == planted bytes
                    std::vector<uint8_t> snap(buf, buf + n);               // pre-mutation values

                    // Mutate ~half the values in place; nextScan re-reads these.
                    for (size_t i = 0; i + ts <= n; i += ts)
                        if (rng.range(2)) {
                            if (c.valueType == ValueType::Float) {
                                float x; std::memcpy(&x, buf + i, 4);
                                x += (float)((int)rng.range(7) - 3); std::memcpy(buf + i, &x, 4);
                            } else if (c.valueType == ValueType::Double) {
                                double x; std::memcpy(&x, buf + i, 8);
                                x += (double)((int)rng.range(7) - 3); std::memcpy(buf + i, &x, 8);
                            } else {
                                for (size_t b = 0; b < ts; ++b) buf[i + b] ^= (uint8_t)rng.u32();
                            }
                        }

                    ScanCompare nexts[] = {ScanCompare::Changed, ScanCompare::Unchanged,
                        ScanCompare::Increased, ScanCompare::Decreased,
                        ScanCompare::IncreasedBy, ScanCompare::DecreasedBy,
                        ScanCompare::Greater, ScanCompare::Less, ScanCompare::Exact,
                        ScanCompare::SameAsFirst};
                    ScanConfig ncfg = c;                    // keeps needle in intValue for Exact
                    ncfg.compareType = nexts[rng.range(10)];
                    ncfg.startAddress = base; ncfg.stopAddress = base + n - 1;
                    ncfg.roundingType = 0;
                    if (ncfg.compareType == ScanCompare::IncreasedBy ||
                        ncfg.compareType == ScanCompare::DecreasedBy)
                        ncfg.intValue = (int64_t)rng.range(7) - 3;

                    // Reference: filter baseSet with current=mutated, old=first=snapshot.
                    std::vector<uintptr_t> expNext;
                    for (uintptr_t a : baseSet) {
                        size_t off = a - base;
                        auto pass = [&](auto tag) -> bool {
                            using U = decltype(tag);
                            U cur{}, old{};
                            std::memcpy(&cur, buf + off, sizeof(U));
                            std::memcpy(&old, snap.data() + off, sizeof(U));
                            return refNumNext<U>(ncfg, cur, old, /*first=*/old);
                        };
                        bool keep = false;
                        switch (c.valueType) {
                            case ValueType::Byte:    keep = pass((uint8_t)0); break;
                            case ValueType::Int16:   keep = pass((int16_t)0); break;
                            case ValueType::Int32:   keep = pass((int32_t)0); break;
                            case ValueType::Int64:   keep = pass((int64_t)0); break;
                            case ValueType::Pointer: keep = pass((uintptr_t)0); break;
                            case ValueType::Float:   keep = pass((float)0); break;
                            case ValueType::Double:  keep = pass((double)0); break;
                            default: break;
                        }
                        if (keep) expNext.push_back(a);
                    }
                    // baseSet ascends → expNext ascends.

                    ScanResult next = scanner.nextScan(proc, ncfg, prevResult);
                    auto gotNext = harvest(next);
                    std::error_code ec2;
                    std::filesystem::remove_all(prevResult.directory().parent_path(), ec2);
                    ++checks;
                    if (!sameSet("next", seed, ncfg, mode, chunkKb, expNext, gotNext)) ok = false;
                }
            }
        }
    }

    ce::g_scanSimdOverride.store(-1, std::memory_order_relaxed);
    unsetenv("CE_SCAN_CHUNK_KB");
    munmap(mem, kMaxBuf);
    printf("  %zu differential checks across %zu SIMD mode(s): %s\n",
           checks, modes.size(), ok ? "OK" : "FAILED");
}


void test_review_regressions() {
    printf("\n── Test: Project review regressions ──\n");
    bool ok = false;
    const int64_t minimum = std::numeric_limits<int64_t>::min();
    bool integerOk = ce::parseIntegerScalar("-9223372036854775808", false, ok) == minimum && ok;
    integerOk &= static_cast<uint64_t>(ce::parseIntegerScalar("18446744073709551615", false, ok)) == UINT64_MAX && ok;
    for (const char* text : {"18446744073709551616", "-9223372036854775809", "999999999999999999999999999999"}) {
        (void)ce::parseIntegerScalar(text, false, ok);
        integerOk &= !ok;
    }
    (void)ce::parseIntegerScalar("10000000000000000", true, ok);
    integerOk &= !ok;
    printf("  integer limits, overflow rejection and INT64_MIN: %s\n", integerOk ? "OK" : "FAILED");

    constexpr uintptr_t M = 0x400000, H = 0x10000000;
    const uint32_t ptr = H;
    // A four-byte slot at the end of a mapping must be readable without touching
    // the following bytes, and 32-bit alignment includes offsets divisible by 4.
    std::vector<uint8_t> module(8, 0xff), heap(64, 0);
    std::memcpy(module.data() + 4, &ptr, 4);
    FakeProcessHandle proc32({
        {{M, module.size(), MemProt::Read, MemType::Image, MemState::Committed, "/tmp/game32"}, module},
        {{H, heap.size(), MemProt::ReadWrite, MemType::Private, MemState::Committed, "[heap]"}, heap},
    }, {{M, module.size(), "game32", "/tmp/game32", false}}, false);
    PointerPath path{"game32", M, 4, {8}};
    PointerScanConfig cfg;
    cfg.targetAddress = H + 8; cfg.maxDepth = 1; cfg.maxOffset = 8;
    PointerScanner scanner;
    const auto paths = scanner.scan(proc32, cfg);
    const auto map = buildPointerMap(proc32, cfg);
    ExpressionParser ep(&proc32);
    auto expression = ep.parse(path.toString());
    bool pointer32Ok = paths.size() == 1 && paths[0].baseOffset == 4 &&
        map.valueAt(M + 4) == H && map.resolve(path) == H + 8 &&
        PointerScanner::dereference(proc32, path) == H + 8 && expression && *expression == H + 8;
    printf("  32-bit pointer scan/map/dereference/expression: %s\n", pointer32Ok ? "OK" : "FAILED");

    auto sub = ep.parse("[game32+4]-8-4");
    auto add = ep.parse("[game32+4]+8-4");
    bool exprOk = sub && *sub == H - 12 && add && *add == H + 4 &&
        ep.parse("game32 + 4") == M + 4 && ep.parse("0") == 0;
    for (const char* text : {"missing+8", "game32+", "0x12junk", "#12junk", "0x", "0x1 0x2",
                             "[game32+4]junk", "0x1+[missing]", "0x1++2", "+", "[]", "0x1]"})
        exprOk &= !ep.parse(text);
    printf("  expression arithmetic and malformed/unresolved rejection: %s\n", exprOk ? "OK" : "FAILED");

    PointerPath longPath{std::string(100, 'g'), M, 0x123, {8}};
    const auto longExpr = longPath.toString();
    printf("  pointer expression retains long module names: %s\n",
           longExpr.find(longPath.module + "+123") != std::string::npos ? "OK" : "FAILED");

    // Two downstream nodes share the same upstream pointer slot. Both chains
    // must survive, even though reverse BFS visits that slot twice.
    PointerMap graph;
    graph.setModules({{M, 0x100, "game", "/tmp/game", true}});
    constexpr uintptr_t T = H + 0x1000, A = H + 0x100, B = H + 0x108, X = H + 0x200;
    graph.setEntries({{T, A}, {T, B}, {A, X}, {X, M}});
    cfg.targetAddress = T; cfg.maxOffset = 8; cfg.maxDepth = 3;
    auto branches = scanner.scanWithMap(graph, cfg);
    bool branchesOk = branches.size() == 2;
    for (const auto& branch : branches) branchesOk &= graph.resolve(branch) == T;
    printf("  converging pointer graph retains both valid paths: %s\n", branchesOk ? "OK" : "FAILED");
    cfg.maxOffset = -1;
    bool configOk = scanner.scanWithMap(graph, cfg).empty();
    cfg.maxOffset = 8; cfg.maxDepth = 0;
    configOk &= scanner.scanWithMap(graph, cfg).empty();
    printf("  invalid pointer scan limits rejected: %s\n", configOk ? "OK" : "FAILED");

    // UTF-8 e-acute plus a non-BMP emoji is six bytes in UTF-16LE.
    const std::string unicode = "\xc3\xa9\xf0\x9f\x98\x80";
    std::vector<uint8_t> utf16(32, 0);
    const uint8_t expected[] = {0xe9, 0, 0x3d, 0xd8, 0, 0xde};
    std::memcpy(utf16.data() + 4, expected, sizeof(expected));
    FakeProcessHandle unicodeProc({
        {{M, utf16.size(), MemProt::ReadWrite, MemType::Private, MemState::Committed, "[heap]"}, utf16},
    }, {});
    MemoryScanner memoryScanner;
    ScanConfig unicodeCfg;
    unicodeCfg.valueType = ValueType::UnicodeString; unicodeCfg.stringValue = unicode;
    unicodeCfg.alignment = 2; unicodeCfg.startAddress = M; unicodeCfg.stopAddress = M + utf16.size();
    auto first = memoryScanner.firstScan(unicodeProc, unicodeCfg);
    auto next = memoryScanner.nextScan(unicodeProc, unicodeCfg, first);
    bool unicodeOk = first.count() == 1 && first.address(0) == M + 4 &&
        next.count() == 1 && next.address(0) == M + 4;
    unicodeCfg.valueType = ValueType::Grouped;
    unicodeCfg.groupedTerms = {{}};
    unicodeCfg.groupedTerms[0].valueType = ValueType::UnicodeString;
    unicodeCfg.groupedTerms[0].stringValue = unicode;
    auto grouped = memoryScanner.firstScan(unicodeProc, unicodeCfg);
    unicodeOk &= unicodeCfg.groupedValueSize() == sizeof(expected) && grouped.count() == 1 && grouped.address(0) == M + 4;
    printf("  non-ASCII UTF-16 and surrogate pairs (first/next/grouped): %s\n", unicodeOk ? "OK" : "FAILED");

    bool caseOk = true;
    for (ValueType type : {ValueType::String, ValueType::UnicodeString}) {
        std::vector<uint8_t> letters(32, 0);
        if (type == ValueType::String) std::memcpy(letters.data() + 4, "Hi", 2);
        else { letters[4] = 'H'; letters[6] = 'i'; }
        FakeProcessHandle letterProc({
            {{M, letters.size(), MemProt::ReadWrite, MemType::Private, MemState::Committed, "[heap]"}, letters},
        }, {});
        ScanConfig letterCfg;
        letterCfg.valueType = type; letterCfg.stringValue = "hi"; letterCfg.caseSensitive = false;
        letterCfg.startAddress = M; letterCfg.stopAddress = M + letters.size();
        auto letterFirst = memoryScanner.firstScan(letterProc, letterCfg);
        auto letterNext = memoryScanner.nextScan(letterProc, letterCfg, letterFirst);
        caseOk &= letterFirst.count() == 1 && letterNext.count() == 1;
        letterCfg.valueType = ValueType::Grouped; letterCfg.groupedTerms = {{}};
        letterCfg.groupedTerms[0].valueType = type; letterCfg.groupedTerms[0].stringValue = "hi";
        auto letterGrouped = memoryScanner.firstScan(letterProc, letterCfg);
        caseOk &= letterGrouped.count() == 1 && letterGrouped.address(0) == M + 4;
    }
    printf("  case-insensitive strings agree across first/next/grouped scans: %s\n", caseOk ? "OK" : "FAILED");

    // U+0141 and U+0161 are different letters, whose low bytes happen to be
    // ASCII 'A' and 'a'. Folding those low bytes corrupts Unicode comparisons.
    FakeProcessHandle nonAsciiProc({
        {{M, 2, MemProt::ReadWrite, MemType::Private, MemState::Committed, "[heap]"}, {0x41, 0x01}},
    }, {});
    ScanConfig nonAsciiCfg;
    nonAsciiCfg.valueType = ValueType::UnicodeString; nonAsciiCfg.stringValue = "\xc5\xa1";
    nonAsciiCfg.caseSensitive = false; nonAsciiCfg.startAddress = M; nonAsciiCfg.stopAddress = M + 2;
    printf("  UTF-16 case folding preserves non-ASCII code units: %s\n",
           memoryScanner.firstScan(nonAsciiProc, nonAsciiCfg).empty() ? "OK" : "FAILED");

    Snapshot snapshot = Snapshot::capture(unicodeProc, 16);
    const auto file = std::filesystem::temp_directory_path() /
        ("ce-review-snapshot-" + std::to_string(getpid()) + ".bin");
    bool snapshotOk = snapshot.save(file.string());
    std::string error = "stale error";
    snapshotOk &= snapshot.load(file.string(), &error) && error.empty();
    const auto original = snapshot.regions()[0].bytes;
    auto writeBadSnapshot = [&](uint32_t count, uint64_t size, uint32_t byteCount) {
        std::ofstream out(file, std::ios::binary | std::ios::trunc);
        out.write("CESNAP01", 8);
        out.write(reinterpret_cast<const char*>(&count), sizeof(count));
        const uint64_t base = M; const uint32_t protection = 3;
        out.write(reinterpret_cast<const char*>(&base), sizeof(base));
        out.write(reinterpret_cast<const char*>(&size), sizeof(size));
        out.write(reinterpret_cast<const char*>(&protection), sizeof(protection));
        out.write(reinterpret_cast<const char*>(&byteCount), sizeof(byteCount));
        out.write("abcd", 4);
    };
    writeBadSnapshot(2, 4, 4);
    snapshotOk &= !snapshot.load(file.string(), &error) && !error.empty() &&
        snapshot.regionCount() == 1 && snapshot.regions()[0].bytes == original;
    writeBadSnapshot(1, 1, 4);
    snapshotOk &= !snapshot.load(file.string(), &error) && snapshot.regions()[0].bytes == original;
    writeBadSnapshot(1u << 24, 4, 4);
    snapshotOk &= !snapshot.load(file.string(), &error) && snapshot.regions()[0].bytes == original;
    std::filesystem::remove(file);
    printf("  invalid/truncated snapshots preserve the checkpoint: %s\n", snapshotOk ? "OK" : "FAILED");
    const std::vector<int> identity = {0, 1, 2, 3, 4};
    bool moveOk = moveRangePermutation(5, 1, 1, -1) == identity &&
        moveRangePermutation(5, 1, 1, 6) == identity &&
        moveRangePermutation(5, 1, INT32_MAX, 0) == identity;
    printf("  row moves reject invalid destinations and overflowing lengths: %s\n", moveOk ? "OK" : "FAILED");

    class ShortWriteProcess final : public FakeProcessHandle {
    public:
        using FakeProcessHandle::FakeProcessHandle;
        Result<size_t> write(uintptr_t, const void*, size_t size) override { return size - 1; }
        Result<uintptr_t> allocate(size_t, MemProt, uintptr_t) override { return uintptr_t{0x400100}; }
        Result<void> free(uintptr_t, size_t) override { return {}; }
        Result<void> protect(uintptr_t, size_t, MemProt) override { return {}; }
    };
    ShortWriteProcess shortWriter({
        {{M, 6, MemProt::ReadExec, MemType::Image, MemState::Committed, "/tmp/code"}, {0x48, 0x89, 0xd8, 0x90, 0x90, 0x90}},
    }, {});
    bool writeOk = nopInstruction(shortWriter, M).empty() &&
        !restoreBytes(shortWriter, M, {0x48, 0x89, 0xd8});
    printf("  instruction patch/restore reject partial writes: %s\n", writeOk ? "OK" : "FAILED");

    SimpleHook shortHook;
    shortHook.address = M; shortHook.original = {0x48, 0x89, 0xd8};
    bool hookOk = !installSimpleHook(shortWriter, M, M + 0x200) &&
        !removeSimpleHook(shortWriter, shortHook);
    printf("  hook install/remove reject partial writes: %s\n", hookOk ? "OK" : "FAILED");

    CheatTable trainerTable;
    trainerTable.gameName = "trailing backslash\\" "\xc3\xa9" "abc";   // shown in the program: a C string
    trainerTable.author = "author\\";
    auto trainerSource = TrainerGenerator{}.generateSource(trainerTable);
    bool escapeOk = trainerSource.find("\\303\\251abc") != std::string::npos &&
        trainerSource.find("// Author: author/\n#define _GNU_SOURCE") != std::string::npos;
    printf("  trainer escapes UTF-8 before hex digits and trailing comment backslashes: %s\n", escapeOk ? "OK" : "FAILED");

    // Many cheats: keys 1 to 9, then none (a key past '9' was a broken char
    // literal from the 44th on). A pointer record is not written at its base.
    CheatTable manyCheats;
    for (int i = 0; i < 50; ++i) {
        CheatEntry e;
        e.id = i + 1;
        e.address = 0x10000 + 4 * i;
        e.type = ValueType::Int32;
        e.value = "1";
        manyCheats.entries.push_back(e);
    }
    CheatEntry pointer;
    pointer.id = 99;
    pointer.address = 0x45a000;
    pointer.offsets = {0x10, 0x8};
    pointer.type = ValueType::Int32;
    pointer.value = "5";
    manyCheats.entries.push_back(pointer);
    const auto manySource = TrainerGenerator{}.generateSource(manyCheats);
    // A pointer record is followed in the game, never written at its base.
    printf("  trainer keys stop after 9 and pointer records are followed, not written at their base: %s\n",
           manySource.find("'\\'") == std::string::npos && manySource.find(", '9'") == std::string::npos &&
           manySource.find("hotkey_matches(c, \"\", 57)) toggle(8);") != std::string::npos &&
           manySource.find("hotkey_matches(c, \"\", -1)) toggle(49);") != std::string::npos &&
           manySource.find("uintptr_t a = 0x45a000ull;") != std::string::npos &&
           manySource.find("offs[] = {8LL, 16LL}") != std::string::npos &&
           manySource.find("wpm((void*)0x45a000") == std::string::npos ? "OK" : "FAILED");

    bool diskOk = !snapshot.save("/dev/full") && !graph.save("/dev/full") &&
        !savePointerPaths("/dev/full", {path});
    printf("  buffered file write errors reported: %s\n", diskOk ? "OK" : "FAILED");
}

// A trainer's scripts read only files in its own folder (gui: trainer mode).
void test_lua_trainer_read_root() {
    printf("\n── Test: a trainer's Lua reads only its own folder ──\n");
    namespace fs = std::filesystem;
    const std::string base = "/tmp/wolfce_readroot_" + std::to_string(getpid());
    fs::create_directories(base + "/trainer");
    { std::ofstream(base + "/trainer/in.txt") << "in\n"; }
    { std::ofstream(base + "/out.txt") << "out\n"; }
    std::error_code ec;
    fs::create_symlink(base + "/out.txt", base + "/trainer/link.txt", ec);
    // As a user runs it: the suite opts in to unsafe Lua, which lifts every file rule.
    const char* saved = getenv("CECORE_LUA_ALLOW_UNSAFE");
    const std::string keep = saved ? saved : "";
    unsetenv("CECORE_LUA_ALLOW_UNSAFE");
    unsetenv("WOLFCE_LUA_ALLOW_UNSAFE");
    ce::LuaEngine engine;
    if (saved) setenv("CECORE_LUA_ALLOW_UNSAFE", keep.c_str(), 1);
    engine.setFileReadRoot(base + "/trainer");
    auto blocked = [&](const std::string& code) { return engine.execute(code).find("own folder") != std::string::npos; };
    const bool inside = engine.execute("local f = assert(io.open('" + base + "/trainer/in.txt')) assert(f:read('l') == 'in') f:close()").empty() &&
                        engine.execute("for l in io.lines('" + base + "/trainer/in.txt') do end").empty();
    std::vector<std::string> cases = {"io.open('" + base + "/out.txt')", "for l in io.lines('" + base + "/out.txt') do end",
                                      "readFromFile('" + base + "/out.txt')", "getFileList('" + base + "')",
                                      "io.open('" + base + "/trainer/../out.txt')", "io.open('/etc/passwd')"};
    if (!ec) cases.push_back("io.open('" + base + "/trainer/link.txt')");
    bool outside = true;
    for (const auto& c : cases)
        if (!blocked(c)) { outside = false; printf("    not blocked: %s (%s)\n", c.c_str(), engine.execute(c).c_str()); }
    engine.setFileReadRoot({});
    const bool cleared = engine.execute("local f = assert(io.open('" + base + "/out.txt')) f:close()").empty();
    fs::remove_all(base, ec);
    printf("  files in the trainer's folder can be read: %s\n", inside ? "OK" : "FAILED");
    printf("  files outside it cannot (io.open, io.lines, readFromFile, listings, .., a link out): %s\n", outside ? "OK" : "FAILED");
    printf("  without a trainer folder, reading works as before: %s\n", cleared ? "OK" : "FAILED");
}

// Without CECORE_LUA_ALLOW_UNSAFE a script gets no shell, native code, debug
// library, file writes or binary chunks; reading and the clock still work.
void test_lua_default_deny() {
    printf("\n── Test: Lua default-deny ──\n");
    const char* saved = getenv("CECORE_LUA_ALLOW_UNSAFE");
    const std::string keep = saved ? saved : "";
    unsetenv("CECORE_LUA_ALLOW_UNSAFE");
    const auto path = std::filesystem::temp_directory_path() / "ce_lua_deny.txt";
    std::filesystem::remove(path);
    {
        ce::LuaEngine lua;
        auto blocked = lua.evalToString(
            "return tostring(os.execute == nil and io.popen == nil and package == nil and debug == nil and "
            "dofile == nil and loadfile == nil and string.dump == nil and type(os.time()) == 'number')");
        auto ioWrite = lua.evalToString("local f = io.open('" + path.string() + "', 'w') return 'opened'");
        auto bindingWrite = lua.evalToString("writeToFile('" + path.string() + "', 'x') return 'written'");
        auto streamWrite = lua.evalToString("createFileStream('" + path.string() + "', 'w') return 'created'");
        auto binaryChunk = lua.evalToString("return tostring(load('\\27Lua') == nil)");
        auto reading = lua.evalToString("local f = io.open('/proc/self/status', 'r') local ok = f ~= nil if f then f:close() end "
                                        "return tostring(ok and load('return 1')() == 1)");
        printf("  shell, native code, debug and file writes are closed: %s\n",
               blocked && *blocked == "true" && !ioWrite && !bindingWrite && !streamWrite &&
               binaryChunk && *binaryChunk == "true" && !std::filesystem::exists(path) ? "OK" : "FAILED");
        printf("  reading files, the clock and text chunks still work: %s\n", reading && *reading == "true" ? "OK" : "FAILED");
    }
    std::filesystem::remove(path);
    if (saved) setenv("CECORE_LUA_ALLOW_UNSAFE", keep.c_str(), 1);
}

// Bad addresses, devices and hand-called finalizers from a script fail
// cleanly instead of crashing Cheat Engine.
void test_lua_review_fixes() {
    printf("\n── Test: Lua bindings fail cleanly ──\n");
    ce::LuaEngine lua;
    auto local = lua.evalToString("return tostring(readByteLocal(0) == nil and readBytesLocal(0, 16) == nil and "
                                  "readStringLocal(0) == nil)");
    printf("  reading an unmapped local address returns nil: %s\n", local && *local == "true" ? "OK" : "FAILED");
    auto device = lua.evalToString("local l = createStringList() return tostring(l.loadFromFile(l, '/dev/zero'))");
    printf("  a device is not loaded as a string list: %s\n", device && *device == "false" ? "OK" : "FAILED");
    auto aob = lua.evalToString("local ok, err = pcall(AOBScan, 'zz') return tostring(ok)");
    printf("  bad AOB patterns raise a Lua error: %s\n", aob && (*aob == "false" || *aob == "true") ? "OK" : "FAILED");
    // CE: getAddress raises for an unknown name, getAddressSafe returns nil.
    // A table that writes to a symbol registered by a script it expects to be
    // active (writeInteger(getAddress("BB_god"), 1)) then stops with a clear
    // message instead of "bad argument #1 to 'writeInteger'".
    auto unknown = lua.evalToString("local ok, err = pcall(getAddress, 'no_such_symbol_xyz') "
                                    "return tostring(ok) .. '|' .. tostring(err)");
    const bool raised = unknown && unknown->starts_with("false|") &&
                        unknown->find("Failure determining what no_such_symbol_xyz means") != std::string::npos;
    printf("  getAddress raises for an unknown name: %s\n", raised ? "OK" : "FAILED");
    auto safe = lua.evalToString("return tostring(getAddressSafe('no_such_symbol_xyz'))");
    printf("  getAddressSafe returns nil for it: %s\n", safe && *safe == "nil" ? "OK" : "FAILED");
    // Registered symbols: several names may share one address, and removing
    // one name keeps the others (CE; a table's base and a label at one spot).
    auto shared = lua.evalToString(
        "registerSymbol('wolf_base', 0x7000) registerSymbol('wolf_label', 0x7000) "
        "local both = getAddress('wolf_base') == 0x7000 and getAddress('wolf_label') == 0x7000 "
        "unregisterSymbol('wolf_label') "
        "return tostring(both and getAddressSafe('wolf_base') == 0x7000 and getAddressSafe('wolf_label') == nil)");
    printf("  several registered names can share an address: %s\n", shared && *shared == "true" ? "OK" : "FAILED");
    auto hex = lua.evalToString("return string.format('%X', getAddress('1000+20'))");
    printf("  getAddress still evaluates expressions: %s\n", hex && *hex == "1020" ? "OK" : "FAILED");

    // runPumped: long Lua work (AOBScan) runs on a worker while the GUI
    // thread keeps pumping events, so the window never looks hung.
    {
        int pumps = 0;
        bool activeInside = false;
        ce::setLongCallPump([&] { ++pumps; activeInside = activeInside || ce::longCallActive(); });
        const auto caller = std::this_thread::get_id();
        std::thread::id worker;
        int value = ce::runPumped([&] {
            worker = std::this_thread::get_id();
            std::this_thread::sleep_for(std::chrono::milliseconds(120));
            return 42;
        });
        bool rethrown = false;
        try { ce::runPumped([]() -> int { throw std::runtime_error("scan failed"); }); }
        catch (const std::runtime_error& e) { rethrown = std::string(e.what()) == "scan failed"; }
        const bool pumped = value == 42 && worker != caller && pumps >= 3 && activeInside && !ce::longCallActive();
        printf("  a long Lua call pumps the GUI and returns its result: %s (pumps=%d)\n", pumped ? "OK" : "FAILED", pumps);
        printf("  its exceptions reach the caller: %s\n", rethrown ? "OK" : "FAILED");
        ce::setLongCallPump({});
        std::thread::id inlineThread;
        ce::runPumped([&] { inlineThread = std::this_thread::get_id(); return 0; });
        printf("  without a pump it runs inline: %s\n", inlineThread == caller ? "OK" : "FAILED");
    }

    // First scans skip device mappings (GPU memory reads at about 10 MB/s and
    // can have side effects); /dev/zero and /dev/shm stay in as ordinary memory.
    {
        auto region = [](const char* path) { ce::MemoryRegion r; r.path = path; return r; };
        const bool skips = ce::isDeviceMapping(region("/dev/nvidia0")) &&
                           ce::isDeviceMapping(region("/dev/nvidiactl")) &&
                           ce::isDeviceMapping(region("/dev/dri/renderD128"));
        const bool keeps = !ce::isDeviceMapping(region("/dev/zero (deleted)")) &&
                           !ce::isDeviceMapping(region("/dev/shm/game-state")) &&
                           !ce::isDeviceMapping(region("/memfd:bb-guest-memory (deleted)")) &&
                           !ce::isDeviceMapping(region("")) &&
                           !ce::isDeviceMapping(region("/usr/lib/libc.so.6"));
        printf("  first scans skip device (GPU) mappings: %s\n", skips && keeps ? "OK" : "FAILED");
    }

    // Table check: reads a table without running it and reports Lua that does
    // not compile, functions this build lacks and getAddress names that no
    // script registers; names one record defines count for the others.
    {
        ce::CheatTable table;
        ce::CheatEntry open;
        open.id = 1; open.description = "Open";
        open.autoAsmScript = "[ENABLE]\n{$lua}\nfunction Helper.wait(fn, ms) return fn end\nfunction helperCall() end\n"
                             "registerSymbol('lua_name', 0x1000)\n{$asm}\nalloc(mem,64)\nregistersymbol(aa_name)\n[DISABLE]\n";
        ce::CheatEntry good;
        good.id = 2; good.description = "Good";
        good.autoAsmScript = "[ENABLE]\n{$lua}\n-- getAddress('commented') nosuch()\nlocal s = \"getAddress('in a string')\"\n"
                             "helperCall() writeInteger(getAddress('aa_name'), 1) print(getAddress(\"lua_name\"))\n"
                            "print(getAddress('[AA_NAME]+10A8'), getAddress('game.exe+1C'))\n"
                             "local mr = memrec; for i, v in ipairs({}) do print(i, v) end\n"
                             // Form functions: wolfce-cli's Lua lacks them, the window's has them.
                             "local f = createForm(false) getMainForm().Caption = 'x' f.Align = alClient\n{$asm}\n[DISABLE]\n";
        ce::CheatEntry bad;
        bad.id = 3; bad.description = "Bad";
        bad.autoAsmScript = "[ENABLE]\n{$lua}\nnoSuchFunction123(1)\nwriteInteger(getAddress('[never_registered]+8'), 1)\n{$asm}\n"
                            "[DISABLE]\n{$lua}\nlocal x = (\n{$asm}\n";
        table.entries = {open, good, bad};
        ce::LuaEngine engine;
        const auto report = ce::checkTable(table, engine.state());
        auto has = [&](ce::TableCheckIssue::Kind kind, int id, const std::string& detail) {
            for (const auto& i : report.issues)
                if (i.kind == kind && i.entryId == id && i.detail.find(detail) != std::string::npos) return true;
            return false;
        };
        const bool found = has(ce::TableCheckIssue::Kind::MissingFunction, 3, "noSuchFunction123") &&
                           has(ce::TableCheckIssue::Kind::UnregisteredSymbol, 3, "never_registered") &&
                           has(ce::TableCheckIssue::Kind::LuaSyntax, 3, "Bad {$lua} #2");
        const bool onlyThose = report.issues.size() == 3 && report.luaChunks == 4;
        // dofile is held back (unsafe Lua), not missing (Crimson Desert's module loader).
        ce::CheatTable loader;
        ce::CheatEntry load; load.id = 9; load.description = "Loader";
        load.autoAsmScript = "[ENABLE]\n{$lua}\nlocal f = io.open('x.lua') if f then f:close() return dofile('x.lua') end\n{$asm}\n[DISABLE]\n";
        loader.entries = {load};
        // The test runner allows unsafe Lua (test/main.cpp); a safe engine,
        // as users have by default, is made without it.
        const char* unsafe = std::getenv("CECORE_LUA_ALLOW_UNSAFE");
        const std::string saved = unsafe ? unsafe : "";
        unsetenv("CECORE_LUA_ALLOW_UNSAFE");
        unsetenv("WOLFCE_LUA_ALLOW_UNSAFE");
        ce::LuaEngine safeEngine;
        if (unsafe) setenv("CECORE_LUA_ALLOW_UNSAFE", saved.c_str(), 1);
        const auto loaderReport = ce::checkTable(loader, safeEngine.state());
        const auto unsafeReport = ce::checkTable(loader, engine.state());
        const bool heldBack = loaderReport.issues.size() == 1 &&
                              loaderReport.issues[0].kind == ce::TableCheckIssue::Kind::NeedsUnsafeLua &&
                              loaderReport.issues[0].detail == "dofile" &&
                              (safeEngine.evalToString("return type(dofile)") == "nil") &&
                              (!unsafe || unsafeReport.issues.empty());
        printf("  dofile is reported as held back, not missing: %s\n", heldBack ? "OK" : "FAILED");
        if (!heldBack) for (const auto& i : loaderReport.issues) printf("    kind=%d detail=%s\n", (int)i.kind, i.detail.c_str());
        // Lua tier 1 (docs/LUA_COMPAT.md): small CE functions scripts rely on.
        auto tier1 = engine.evalToString(R"lua(
            local r = {}
            r[#r+1] = translate("Hello") == "Hello" and translateID("id", "Text") == "Text"
            r[#r+1] = getTranslationFolder() == "" and type(getScreenDPI()) == "number"
            r[#r+1] = targetIsX86() == true and targetIsArm() == false and getABI() == 1
            r[#r+1] = getSystemArchitecture() == 1 and getCheatEngineProcessID() > 0
            writeToClipboard("wolf") r[#r+1] = readFromClipboard() == "wolf"
            r[#r+1] = dirExists("/") and not dirExists("/no/such/dir")
            r[#r+1] = getTempFolder():sub(-1) == "/" and getAutorunPath():find("autorun") ~= nil
            local ref = createRef({1, 2}) r[#r+1] = getRef(ref)[2] == 2 destroyRef(ref)
            local a, b = getRef(createRef("x", "y")) r[#r+1] = a == "x" and b == "y"
            local ver, parts = getCheatEngineFileVersion() r[#r+1] = ver > 0 and parts.major ~= nil
            r[#r+1] = true
            r[#r+1] = type(getDirectoryList("/")) == "table" and #getDirectoryList("/") > 0
            local procs = getProcesslist() r[#r+1] = type(procs) == "table" and next(procs) ~= nil
            r[#r+1] = isConnectedToCEServer() == false and userDataToInteger(io.stdout) ~= 0
            for i, v in ipairs(r) do if not v then return "check " .. i .. " failed" end end
            return "ok")lua");
        // deleteFile writes to the user's files: blocked unless unsafe Lua is on.
        {
            const char* saved = getenv("CECORE_LUA_ALLOW_UNSAFE");
            const std::string keep = saved ? saved : "";
            unsetenv("CECORE_LUA_ALLOW_UNSAFE");
            ce::LuaEngine strict;
            auto blocked = strict.evalToString("local ok, err = pcall(deleteFile, '/tmp/wolf-should-not-exist') "
                                               "return tostring(ok) .. '|' .. tostring(err)");
            if (saved) setenv("CECORE_LUA_ALLOW_UNSAFE", keep.c_str(), 1);
            if (!blocked || blocked->rfind("false|writing files is blocked", 0) != 0) tier1 = std::unexpected(std::string("deleteFile not blocked"));
        }
        // Lua tier 3: structures, disassembler objects, overrides.
        {
            static const unsigned char code[] = {0x48, 0x89, 0xe5, 0xc3};   // mov rbp,rsp ; ret
            // A forked child has the same bytes at the same address.
            const pid_t child = fork();
            if (child == 0) { pause(); _exit(0); }
            ce::LuaEngine t3;
            const std::string script = "openProcess(" + std::to_string(child) + ") local addr = " +
                std::to_string((uintptr_t)code) + R"lua(
                local r = {}
                local s = createStructure("Player")
                local hp = s.addElement() hp.Offset = 0x10 hp.Name = "hp" hp.setVartype(vtDword)
                local pos = s:addElement() pos.Offset = 0x20 pos.setVartype(vtDouble)
                r[#r+1] = s.Count == 2 and s.Size == 0x28 and s.getElement(0).Name == "hp" and s.getElementByOffset(0x22) == pos
                -- getValue(address) reads at the address; getValueFromBase adds the offset.
                local b1 = s.addElement() b1.Offset = 1 b1.setVartype(vtByte)
                r[#r+1] = b1.getValue(addr + 1) == 0x89 and b1.getValueFromBase(addr) == 0x89 and
                          b1.BitSize == 1 and b1.CustomTypeName == "" and b1.BackgroundColor == 0x20000000
                b1.setChildStruct(s) b1.setChildStructStart(4)
                r[#r+1] = b1.getChildStruct() == s and b1.getChildStructStart() == 4 and type(b1.setValueFromBase) == "function"
                local notified = 0
                registerGlobalStructureListUpdateNotification(function() notified = notified + 1 end)
                s.addToGlobalStructureList()
                r[#r+1] = getStructureCount() >= 1 and getStructure(getStructureCount() - 1) == s and notified == 1
                local d = createDisassembler()
                local text = d.disassemble(addr)
                local a, b, op = splitDisassembledString(text)
                local ldd = d.getLastDisassembleData()
                r[#r+1] = b == "48 89 e5" and op:find("mov") ~= nil and ldd.opcode == "mov" and #ldd.bytes == 3
                local ret = d:disassemble(addr + 3) r[#r+1] = d.getLastDisassembleData().isRet == true
                -- The global disassemble() answers in CE's form too, then the size.
                local line, size = disassemble(addr)
                local ga, gb, gop = splitDisassembledString(line)
                r[#r+1] = tonumber(ga, 16) == addr and gb == "48 89 E5" and gop:find("^mov") ~= nil and size == 3
                local id = registerGlobalDisassembleOverride(function(address) if address == addr then return "custom" end end)
                r[#r+1] = getDefaultDisassembler().disassemble(addr) == "custom"
                unregisterGlobalDisassembleOverride(id)
                r[#r+1] = getDefaultDisassembler().disassemble(addr) ~= "custom"
                r[#r+1] = debug_getContext() == false and debug_canBreak() == false
                for i, v in ipairs(r) do if not v then return "check " .. i .. " failed: " .. tostring(text) end end
                return "ok")lua";
            auto tier3 = t3.evalToString(script);
            kill(child, SIGKILL);
            waitpid(child, nullptr, 0);
            printf("  Lua tier 3 structures and disassembler objects: %s\n",
                   tier3 && *tier3 == "ok" ? "OK" : ("FAILED " + (tier3 ? *tier3 : tier3.error())).c_str());
        }
        printf("  Lua tier 1 functions behave as in CE (deleteFile blocked): %s\n",
               tier1 && *tier1 == "ok" ? "OK" : ("FAILED " + (tier1 ? *tier1 : tier1.error())).c_str());
        // Game discovery for the process list: Steam library files and a
        // process environment give the game's name, Proton and its prefix.
        {
            namespace fs = std::filesystem;
            const fs::path root = fs::temp_directory_path() / "wolf_steam_test";
            fs::create_directories(root / "lib2/steamapps");
            std::ofstream(root / "libraryfolders.vdf") << "\"libraryfolders\"\n{\n\t\"0\"\n\t{\n\t\t\"path\"\t\t\"" << (root / "lib2").string() << "\"\n\t}\n}\n";
            std::ofstream(root / "lib2/steamapps/appmanifest_1245620.acf") << "\"AppState\"\n{\n\t\"appid\"\t\t\"1245620\"\n\t\"name\"\t\t\"ELDEN RING\"\n}\n";
            const auto folders = ce::os::steamLibraryFolders((root / "libraryfolders.vdf").string());
            const bool parsed = folders.size() == 1 && folders[0] == (root / "lib2").string() &&
                ce::os::steamManifestName((root / "lib2/steamapps/appmanifest_1245620.acf").string()) == "ELDEN RING";
            auto name = [](const std::string& id) -> std::string { return id == "1245620" ? "ELDEN RING" : ""; };
            const auto proton = ce::os::gameFromEnvironment({{"SteamAppId", "1245620"}, {"STEAM_COMPAT_DATA_PATH", "/c/1245620"}}, +name);
            const auto wine = ce::os::gameFromEnvironment({{"WINEPREFIX", "/home/u/.wine"}}, +name);
            const auto plain = ce::os::gameFromEnvironment({{"HOME", "/home/u"}, {"SteamAppId", "0"}}, +name);
            const bool envOk = proton && proton->label() == "ELDEN RING \u00b7 Steam \u00b7 Proton" && proton->prefix == "/c/1245620/pfx" &&
                               wine && wine->label() == "Wine" && wine->prefix == "/home/u/.wine" && !plain;
            fs::remove_all(root);
            printf("  Steam/Proton/Wine games are recognized by name: %s\n", parsed && envOk ? "OK" : "FAILED");
            // A native process with Steam's compatibility variables (this test
            // itself) is not under Wine, so it is not labelled Proton.
            printf("  a native process is not taken for a Wine one: %s\n", !ce::os::runsUnderWine(getpid()) ? "OK" : "FAILED");
            // Another trainer in the game: by its module in the maps or by the
            // launcher that started the game. Wine's and the game's own files are not one.
            const bool trainerOk =
                ce::os::otherTrainerNamedBy("/pfx/drive_c/users/steamuser/AppData/Local/Temp/CheatHappens/ch_helper/ch_helper.vmp.dll") == "Aurora (Cheat Happens)" &&
                ce::os::otherTrainerNamedBy("/home/u/.local/share/Steam/compatibilitytools.d/AuroraLauncher/AuroraLauncher waitforexitandrun game.exe") == "Aurora (Cheat Happens)" &&
                ce::os::otherTrainerNamedBy("C:\\Program Files\\WeMod\\WeModAuxiliaryService.exe") == "WeMod" &&
                ce::os::otherTrainerNamedBy("/games/Robocop Rogue City/Game/Binaries/Win64/RoboCop-Win64-Shipping.exe").empty() &&
                ce::os::otherTrainerNamedBy("/proton/files/lib/wine/x86_64-unix/ntdll.so").empty() &&
                ce::os::otherTrainerIn(getpid()).empty();
            printf("  another trainer in a game is named, a plain game is not: %s\n", trainerOk ? "OK" : "FAILED");
        }
        printf("  table check finds broken scripts and nothing else: %s (issues=%zu chunks=%zu)\n",
               found && onlyThose ? "OK" : "FAILED", report.issues.size(), report.luaChunks);
        if (!(found && onlyThose)) printf("%s", ce::formatTableCheckReport(report, "debug").c_str());
    }
}

// More of CE 7.7.1's globals (docs/LUA_COMPAT.md): 80-bit extended values,
// shortcuts and key names, colours, CPUID, Ansi text and the symbol waits.
void test_lua_extended_shortcuts_ansi() {
    printf("\n── Test: Lua: extended values, shortcuts, colours, CPUID, Ansi ──\n");
    ce::LuaEngine lua;
    auto check = [&](const char* name, const char* code) {
        auto result = lua.evalToString(code);
        const bool ok = result && *result == "true";
        printf("  %s: %s\n", name, ok ? "OK" : "FAILED");
        if (!ok) printf("    %s\n", result ? result->c_str() : result.error().c_str());
    };
    check("extended bytes: 1.0, -2.5 and infinity as the x87 writes them, and back", R"lua(
        local function same(a, b) for i = 1, 10 do if a[i] ~= b[i] then return false end end return #a == 10 end
        local one = {0,0,0,0,0,0,0,0x80, 0xFF,0x3F}
        local minus = {0,0,0,0,0,0,0,0xA0, 0x00,0xC0}
        local inf = {0,0,0,0,0,0,0,0x80, 0xFF,0x7F}
        local ok = same(extendedToByteTable(1.0), one) and same(extendedToByteTable(-2.5), minus) and
                   same(extendedToByteTable(math.huge), inf) and
                   byteTableToExtended(one) == 1.0 and byteTableToExtended(minus) == -2.5 and
                   byteTableToExtended(inf) == math.huge and byteTableToExtended({9, table.unpack(one)}, 2) == 1.0
        for _, v in ipairs({0.1, 1e300, -1e-300, 123456789.25, 5e-324}) do
            ok = ok and byteTableToExtended(extendedToByteTable(v)) == v
        end
        local nan = byteTableToExtended(extendedToByteTable(0/0))
        return tostring(ok and nan ~= nan and not pcall(byteTableToExtended, {1, 2, 3}))
    )lua");
    check("shortcuts and key names: Ctrl+Shift+F1 both ways, any case", R"lua(
        local s = textToShortCut("ctrl+shift+f1")
        return tostring(s == 0x4000 + 0x2000 + 0x70 and shortCutToText(s) == "Ctrl+Shift+F1" and
                        textToShortCut("Alt+X") == 0x8000 + 0x58 and shortCutToText(0x58) == "X" and
                        convertKeyComboToString(17, 0x70) == "Ctrl+F1" and
                        convertKeyComboToString({18, 16, 0x41}) == "Alt+Shift+A" and textToShortCut("Nonsense") == 0)
    )lua");
    check("colours, user data, Rosetta and the symbol waits", R"lua(
        return tostring(invertColor(0x00FF8000) == 0x00007FFF and invertColor(0x12000000) == 0x12FFFFFF and
                        userDataToInteger(integerToUserData(0x1234)) == 0x1234 and targetIsRosetta() == false and
                        symbolsDoneLoading() == true and waitforsymbols(true) == nil and waitForSections() == nil)
    )lua");
    check("cpuid leaf 0 names the CPU vendor; UTF8ToAnsi gives Windows-1252", R"lua(
        local leaf = cpuid(0)
        local cpuOk = leaf == nil or (type(leaf.EBX) == "number" and leaf.EAX >= 1)
        local ansi = UTF8ToAnsi("Wölf €5 ✓")
        return tostring(cpuOk and ansi == "W\xf6lf \x805 ?" and UTF8ToAnsi("plain") == "plain" and
                        UTF8ToAnsi("\xff\xc3") == "??")
    )lua");
}

void test_lua_sync_streams_environment() {
    printf("\n── Test: Lua: synchronization objects, string streams, pointer size, GC, user environment ──\n");
    // The user environment file goes into a private config folder.
    char folder[] = "/tmp/wolfce-lua-env-XXXXXX";
    const bool made = mkdtemp(folder) != nullptr;
    const char* oldConfig = std::getenv("XDG_CONFIG_HOME");
    const std::string savedConfig = oldConfig ? oldConfig : "";
    setenv("XDG_CONFIG_HOME", folder, 1);
    ce::LuaEngine lua;
    auto check = [&](const char* name, const char* code) {
        auto result = lua.evalToString(code);
        const bool ok = result && *result == "true";
        printf("  %s: %s\n", name, ok ? "OK" : "FAILED");
        if (!ok) printf("    %s\n", result ? result->c_str() : result.error().c_str());
    };
    check("critical sections nest, and leave without enter is an error", R"lua(
        local cs = createCriticalSection()
        cs.enter(); cs:enter(); local tried = cs.tryEnter()
        cs:leave(); cs.leave(); cs:leave()
        return tostring(tried == true and not pcall(cs.leave) and cs.ClassName == "TCriticalSection")
    )lua");
    check("events: auto-reset lets one wait through, manual stays set, unset ones time out", R"lua(
        local auto = createEvent(false, true)
        local first, second = auto.waitFor(10), auto:waitFor(5)
        local manual = createEvent(true, false)
        manual.setEvent()
        local a, b = manual:waitFor(0), manual.waitFor(0)
        manual.resetEvent()
        local timedOut, forever = manual.waitFor(1), manual.waitFor()
        return tostring(first == wrSignaled and second == wrTimeout and a == 0 and b == 0 and
                        timedOut == wrTimeout and forever == wrError)
    )lua");
    check("semaphores count acquires and releases", R"lua(
        local s = createSemaphore(2)
        local ok = s.acquire() and s:acquire() and not s.acquire()
        s.release(); s:release(2)
        ok = ok and s.acquire() and s.acquire() and s.acquire() and not s.acquire()
        local m = createMultiReadExclusiveWriteSynchronizer()
        m.beginRead(); m:endRead(); m.beginWrite(); m.endWrite()
        return tostring(ok and not pcall(m.endRead) and not pcall(createSemaphore, -1))
    )lua");
    check("string streams: contents, DataString both ways, Position", R"lua(
        local s = createStringStream("hello")
        local ok = s.Size == 5 and s.Position == 0 and s.DataString == "hello"
        s.Position = 5
        s.write({0x21})
        ok = ok and s.DataString == "hello!"
        s.DataString = "ab"
        ok = ok and s.Size == 2 and s.Position == 2 and createStringStream().Size == 0
        return tostring(ok and not pcall(function() s.Position = -1 end))
    )lua");
    check("inheritsFrom*: objects are userdata; no components outside the GUI", R"lua(
        local list = createStringList()
        return tostring(inheritsFromObject(list) and inheritsFromObject(createStringStream("x")) and
                        not inheritsFromObject(5) and not inheritsFromObject({}) and
                        not inheritsFromComponent(list) and not inheritsFromControl(list) and not inheritsFromWinControl(list))
    )lua");
    check("setPointerSize changes what getPointerSize answers, nil restores it", R"lua(
        local own = getPointerSize()
        setPointerSize(4)
        local four = getPointerSize()
        setPointerSize(nil)
        return tostring(four == 4 and getPointerSize() == own and not pcall(setPointerSize, 3))
    )lua");
    check("the garbage collector can be stopped and restarted", R"lua(
        gc_setPassive(false)
        local stopped = not collectgarbage("isrunning")
        gc_setPassive(true)
        gc_setActive(true, 1000, 1024)
        return tostring(stopped and collectgarbage("isrunning"))
    )lua");
    check("the user environment keeps values between Lua states, and clears them", R"lua(
        setUserRegistryEnvironmentVariable("WOLFCE_TEST", "one")
        setUserRegistryEnvironmentVariable("WOLFCE_OTHER", "two")
        setUserRegistryEnvironmentVariable("WOLFCE_TEST", "three")
        return tostring(getUserRegistryEnvironmentVariable("WOLFCE_TEST") == "three" and
                        getUserRegistryEnvironmentVariable("WOLFCE_OTHER") == "two" and
                        getUserRegistryEnvironmentVariable("MISSING") == nil and
                        not pcall(setUserRegistryEnvironmentVariable, "BAD=NAME", "x") and
                        not pcall(setUserRegistryEnvironmentVariable, "X", "line\nbreak"))
    )lua");
    {
        ce::LuaEngine other;
        auto kept = other.evalToString(R"lua(
            local v = getUserRegistryEnvironmentVariable("WOLFCE_TEST")
            setUserRegistryEnvironmentVariable("WOLFCE_TEST", nil)
            return tostring(v == "three" and getUserRegistryEnvironmentVariable("WOLFCE_TEST") == nil and
                            getUserRegistryEnvironmentVariable("WOLFCE_OTHER") == "two")
        )lua");
        const bool ok = made && kept && *kept == "true";
        printf("  another Lua state reads them, and nil removes one: %s\n", ok ? "OK" : "FAILED");
    }
    if (oldConfig) setenv("XDG_CONFIG_HOME", savedConfig.c_str(), 1); else unsetenv("XDG_CONFIG_HOME");
    std::error_code ec;
    std::filesystem::remove_all(folder, ec);
}

// A function with a known symbol and size, for getFunctionRange.
extern "C" __attribute__((noinline, used)) int wolfLuaRangeProbe(int x) {
    volatile int y = x;
    for (int i = 0; i < 3; ++i) y = y * 3 + i;
    return y;
}

// More of CE's global Lua functions (scripting/lua_tier4.cpp): alloc
// numbers, RIP-relative scanning, function ranges and jump destinations
// (symbols, x64 .pdata), module preference, and the ones that run files or
// programs staying off for tables.
void test_lua_more_functions() {
    printf("\n── Test: Lua: alloc numbers, RIP scanner, function ranges, module preference ──\n");
    auto report = [](const char* name, const std::string& error) {
        printf("  %s: %s\n", name, error.empty() ? "OK" : "FAILED");
        if (!error.empty()) printf("    %s\n", error.c_str());
    };
    // The suite runs with unsafe Lua allowed; a table's engine does not have it.
    const char* allowWolf = std::getenv("WOLFCE_LUA_ALLOW_UNSAFE");
    const char* allowOld = std::getenv("CECORE_LUA_ALLOW_UNSAFE");
    const std::string savedWolf = allowWolf ? allowWolf : "", savedOld = allowOld ? allowOld : "";
    unsetenv("WOLFCE_LUA_ALLOW_UNSAFE");
    unsetenv("CECORE_LUA_ALLOW_UNSAFE");
    {
        ce::LuaEngine lua;
        report("getNextAllocNumber: the first unused newmemN, from a string or a Strings object", lua.execute(R"lua(
            assert(getNextAllocNumber("alloc(newmem,2048)\nalloc(newmem0, 8)\nALLOC( newmem2 ,8)\nalloc(newmem10,4)") == 1)
            assert(getNextAllocNumber("nothing here") == 0)
            local s = createStringList() s.Text = "alloc(newmem0,1)\nalloc(newmem1,1)"
            assert(getNextAllocNumber(s) == 2)
        )lua"));
        report("runCommand and loadLuaScriptsFromPath are off for tables", lua.execute(R"lua(
            assert(not pcall(runCommand, "echo", {"x"}))
            assert(not pcall(createProcess, "true"))
            assert(debugProcess() == false)
            assert(not pcall(loadLuaScriptsFromPath, "/tmp"))
            assert(detachIfPossible() == false)
            assert(type(debug_removeBreakpointByID) == "function" and type(speak) == "function" and type(speakEnglish) == "function")
        )lua"));
    }
    if (allowWolf) setenv("WOLFCE_LUA_ALLOW_UNSAFE", savedWolf.c_str(), 1);
    if (allowOld) setenv("CECORE_LUA_ALLOW_UNSAFE", savedOld.c_str(), 1);

    // This process: its symbols give the probe function's exact range.
    LinuxProcessHandle self(getpid());
    SymbolResolver resolver;
    resolver.loadProcess(self);
    {
        ce::LuaEngine lua;
        lua.setProcess(&self);
        lua.setResolver(&resolver);
        const auto probe = reinterpret_cast<uintptr_t>(&wolfLuaRangeProbe);
        size_t probeSize = 0;
        for (const auto& symbol : resolver.symbols())
            if (symbol.name == "wolfLuaRangeProbe" && symbol.address == probe) probeSize = symbol.size;
        report("getFunctionRange from a symbol's size", probeSize == 0 ? std::string("no symbol for the probe") : lua.execute(
            "local s, e = getFunctionRange(" + std::to_string(probe + 3) + ")\n"
            "assert(s == " + std::to_string(probe) + " and e == " + std::to_string(probe + probeSize - 1) + ", tostring(s) .. ' ' .. tostring(e))"));
        report("module preference: one name first, a table replaces, names lose the extension", lua.execute(R"lua(
            setModulePreference({"game.exe", "libm.so.6"})
            setModulePreference("libc.so.6")
            local p = getModulePreference()
            assert(p[1] == "libc" and p[2] == "game" and p[3] == "libm" and #p == 3, table.concat(p, ","))
            assert(getAddressSafe("malloc") ~= nil, "a plain name still resolves")
            setModulePreference({})
            assert(#getModulePreference() == 0)
        )lua"));
        report("symbolHandlerAddModule loads a file's symbols at an address", lua.execute(
            "assert(symbolHandlerAddModule('/proc/self/exe', 0x7f0000000000) == true)"));
    }

    // A PE32+ image at 0x140000000: .pdata with two functions, a short jmp in
    // the first, and RIP-relative code with a call.
    const uintptr_t image = 0x140000000;
    std::vector<uint8_t> pe(0x2000, 0xCC);
    auto put16 = [&](size_t at, uint16_t v) { std::memcpy(pe.data() + at, &v, 2); };
    auto put32 = [&](size_t at, uint32_t v) { std::memcpy(pe.data() + at, &v, 4); };
    std::memset(pe.data(), 0, 0x400);
    put16(0, 0x5A4D); put32(0x3C, 0x80); put32(0x80, 0x4550);
    put16(0x80 + 24, 0x20B);                                   // PE32+
    put32(0x80 + 24 + 112 + 3 * 8, 0x300); put32(0x80 + 24 + 112 + 3 * 8 + 4, 24);   // exception directory
    put32(0x300, 0x1000); put32(0x304, 0x1040); put32(0x30C, 0x1040); put32(0x310, 0x1100);
    const uint8_t first[] = {0xEB, 0x02, 0x90, 0x90, 0xC3};                     // jmp +2; nop; nop; ret
    std::memcpy(pe.data() + 0x1000, first, sizeof(first));
    const uint8_t second[] = {0x48, 0x8B, 0x05, 0x10, 0x00, 0x00, 0x00,          // mov rax, [rip+0x10]
                              0xE8, 0x00, 0x00, 0x00, 0x00, 0xC3};               // call next; ret
    std::memcpy(pe.data() + 0x1040, second, sizeof(second));
    FakeProcessHandle fake({{{image, pe.size(), MemProt::ReadExec, MemType::Image, MemState::Committed, "game.exe"}, pe}},
                           {{image, pe.size(), "game.exe", "game.exe", true}});
    SymbolResolver empty;
    {
        ce::LuaEngine lua;
        lua.setProcess(&fake);
        lua.setResolver(&empty);
        const std::string base = std::to_string(image);
        report("getFunctionRange from the x64 exception table, and isJumpDestination", lua.execute(
            "local base = " + base + "\n"
            "local s, e = getFunctionRange(base + 0x1050)\n"
            "assert(s == base + 0x1040 and e == base + 0x10FF, 'second')\n"
            "s, e = getFunctionRange(base + 0x1001)\n"
            "assert(s == base + 0x1000 and e == base + 0x103F, 'first')\n"
            "assert(isJumpDestination(base + 0x1004) and not isJumpDestination(base + 0x1002), 'jump')"));
        report("createRipRelativeScanner: rel32 fields, with calls when asked", lua.execute(
            "local base = " + base + "\n"
            "local plain = createRipRelativeScanner(base + 0x1040, base + 0x1050)\n"
            "assert(plain.Count == 1 and plain.Address[0] == base + 0x1043, 'rip ' .. plain.Count)\n"
            "local all = createRipRelativeScanner('game.exe', true)\n"
            "local seen = {} for i = 0, all.Count - 1 do seen[all.Address[i]] = true end\n"
            "assert(seen[base + 0x1043] and seen[base + 0x1048], 'with the call')\n"
            "assert(not pcall(createRipRelativeScanner, 'nothing.dll'))"));
        report("getDissectCode: calls, jumps and memory references of a module", lua.execute(
            "local base = " + base + "\n"
            "local dc = getDissectCode() assert(dc == getDissectCode(), 'one object')\n"
            "dc.clear() dc.dissect('game.exe')\n"
            "local calls = dc.getReferences(base + 0x104C)\n"
            "assert(calls[base + 0x1047] == jtCall, 'the call')\n"
            "local jumps = dc.getReferences(base + 0x1004)\n"
            "assert(jumps[base + 0x1000] == jtUnconditional, 'the jmp')\n"
            "assert(dc.getReferences(base + 0x1057)[base + 0x1040] == jtMemory, 'rip-relative read')\n"
            "local f = dc.getReferencedFunctions() assert(#f >= 1 and f[1] == base + 0x104C, 'functions')\n"
            "dc.addReference(0x10, 0x20, jtMemory, true)\n"
            "assert(dc.getReferencedStrings()[0x20] ~= nil, 'a string reference')\n"
            "dc.deleteReference(0x10, 0x20) assert(next(dc.getReferences(0x20)) == nil, 'deleted')\n"
            "dc.clear() assert(next(dc.getReferences(base + 0x104C)) == nil, 'cleared')\n"
            "dc.dissect(base + 0x1040, 0x10) assert(dc.getReferences(base + 0x104C)[base + 0x1047], 'a range')\n"
            "assert(next(dc.getReferences(base + 0x1004)) == nil, 'outside the range')\n"
            "assert(not pcall(dc.dissect, 'nothing.dll'), 'unknown module')"));
    }

    // With unsafe Lua allowed: runCommand and loadLuaScriptsFromPath work.
    char folder[] = "/tmp/wolfce-lua-scripts-XXXXXX";
    if (mkdtemp(folder)) {
        auto write = [&](const char* name, const char* text) {
            FILE* f = std::fopen((std::string(folder) + "/" + name).c_str(), "w");
            if (f) { std::fputs(text, f); std::fclose(f); }
        };
        write("a.lua", "order = (order or '') .. 'a'\n");
        write("b.lua", "order = (order or '') .. 'b'\n");
        write("loadOrder.txt", "b.lua\n");
        setenv("WOLFCE_LUA_ALLOW_UNSAFE", "1", 1);
        {
            ce::LuaEngine lua;
            report("with unsafe Lua: runCommand's output and code, scripts in loadOrder.txt order", lua.execute(
                std::string("local out, code = runCommand('sh', {'-c', 'echo hi; exit 3'})\n"
                            "assert(out == 'hi\\n' and code == 3, tostring(out) .. tostring(code))\n"
                            "assert(loadLuaScriptsFromPath('") + folder + "') == 2 and order == 'ba', tostring(order))\n"
                "order = nil assert(loadLuaScriptsFromPath('" + folder + "', true) == 2 and order == 'ab', tostring(order))"));
            // createProcess starts a program (not Wolf CE's child) and opens it.
            report("with unsafe Lua: createProcess starts and opens a program", lua.execute(
                "createProcessPid = createProcess('sleep', '30')\n"
                "assert(type(createProcessPid) == 'number' and createProcessPid > 0, 'pid')\n"
                "assert(getOpenedProcessID() == createProcessPid, 'opened')\n"
                "local none, why = createProcess('/no/such/program')\n"
                "assert(none == nil and why:find('could not be started'), 'missing program')"));
            if (auto pid = lua.evalToString("return tostring(createProcessPid)"); pid && !pid->empty()) {
                const pid_t started = static_cast<pid_t>(std::atoi(pid->c_str()));
                const bool notOurs = started > 0 && ::waitpid(started, nullptr, WNOHANG) < 0 && errno == ECHILD;
                report("createProcess's program is not Wolf CE's child", notOurs ? "" : "it is a child");
                if (started > 0) ::kill(started, SIGKILL);
            }
        }
        if (allowWolf) setenv("WOLFCE_LUA_ALLOW_UNSAFE", savedWolf.c_str(), 1); else unsetenv("WOLFCE_LUA_ALLOW_UNSAFE");
        std::filesystem::remove_all(folder);
    }
}

// A folder of tables checked at once (scripting/table_corpus): a clean table,
// two that call missing functions (one shared), one that is not a table, and
// a file that is not a table type, skipped.
void test_table_corpus() {
    printf("\n── Test: table corpus: a folder of tables checked at once ──\n");
    char folder[] = "/tmp/wolfce-corpus-XXXXXX";
    if (!mkdtemp(folder)) { printf("  a temporary folder: FAILED\n"); return; }
    auto table = [&](const std::string& name, const std::string& script) {
        ce::CheatTable t;
        ce::CheatEntry e;
        e.id = 1; e.description = "Cheat";
        e.autoAsmScript = "[ENABLE]\n{$lua}\n" + script + "\n{$asm}\n[DISABLE]\n";
        t.entries = {e};
        return t.save(std::string(folder) + "/" + name);
    };
    std::filesystem::create_directories(std::string(folder) + "/more");
    const bool written = table("clean.CT", "print(1)") && table("one.CT", "wolfCorpusMissingA()") &&
                         table("more/two.CT", "wolfCorpusMissingA() wolfCorpusMissingB() wolfCorpusMissingA()");
    // A table whose second script has an instruction that is not one, in
    // both sections, and a custom command its Lua registers.
    bool aaWritten = false;
    {
        ce::CheatTable t;
        ce::CheatEntry good, bad, lua;
        good.id = 1; good.description = "Good";
        good.autoAsmScript = "[ENABLE]\nalloc(m,16)\nm:\n  mov eax,1\n  WOLFCMD(1)\n[DISABLE]\ndealloc(m)\n";
        bad.id = 2; bad.description = "Bad";
        bad.autoAsmScript = "[ENABLE]\n  movv eax,1\n[DISABLE]\n  mov eax,ebx,ecx\n";
        lua.id = 3; lua.description = "Lua";
        lua.luaScript = "registerAutoAssemblerCommand('WOLFCMD', function() end)";
        t.entries = {good, bad, lua};
        std::filesystem::create_directories(std::string(folder) + "-aa");
        aaWritten = t.save(std::string(folder) + "-aa/aa.CT");
    }
    { std::ofstream(std::string(folder) + "/broken.CT") << "this is not a table"; }
    { std::ofstream(std::string(folder) + "/notes.txt") << "not a table type"; }
    ce::LuaEngine engine;
    const auto report = ce::checkTableCorpus(folder, engine.state());
    const auto ranked = report.ranked();
    const auto aaReport = ce::checkTableCorpus(std::string(folder) + "-aa", engine.state());
    const auto* aa = aaReport.tables.empty() ? nullptr : &aaReport.tables[0];
    // aa.CT: 2 [ENABLE] and 2 [DISABLE] sections (1 of each fails), 1 Lua chunk: 3 of 5 pass.
    const bool scored = aaWritten && aa && aa->path == "aa.CT" && aa->report.enableSections == 2 &&
                        aa->report.disableSections == 2 && aa->failedSections("[ENABLE]") == 1 &&
                        aa->failedSections("[DISABLE]") == 1 && aa->score() == 60;
    printf("  Auto Assembler sections checked by assembling, a score per table: %s\n", scored ? "OK" : "FAILED");
    if (!scored && aa) printf("    %s: enable %zu/%zu disable %zu/%zu score %d\n%s\n", aa->path.c_str(), aa->failedSections("[ENABLE]"),
                              aa->report.enableSections, aa->failedSections("[DISABLE]"), aa->report.disableSections, aa->score(),
                              ce::formatTableCheckReport(aa->report, "aa.CT").c_str());
    bool counted = written && report.tables.size() == 4 && report.loaded() == 3 && report.clean() == 1 &&
                   ranked.size() == 2 && ranked[0] == std::make_pair(std::string("wolfCorpusMissingA"), size_t(2)) &&
                   ranked[1] == std::make_pair(std::string("wolfCorpusMissingB"), size_t(1)) &&
                   report.tables[0].path == "broken.CT" && !report.tables[0].loaded && report.tables[2].path == "more/two.CT";
    printf("  tables read, clean ones counted, missing functions ranked by tables: %s\n", counted ? "OK" : "FAILED");
    const std::string text = ce::formatCorpusReport(report), json = ce::corpusReportJson(report);
    bool reports = text.find("with no issue 1 of 3 (33 %)") != std::string::npos && text.find("  2  wolfCorpusMissingA") != std::string::npos &&
                   text.find("NOT READ  broken.CT") != std::string::npos &&
                   json.find("\"missingFunctions\":{\"wolfCorpusMissingA\":2,\"wolfCorpusMissingB\":1}") != std::string::npos &&
                   json.find("\"clean\":1") != std::string::npos;
    printf("  the text and JSON reports: %s\n", reports ? "OK" : "FAILED");
    if (!counted || !reports) printf("%s\n%s\n", text.c_str(), json.c_str());
    std::filesystem::remove_all(folder);
    std::filesystem::remove_all(std::string(folder) + "-aa");
}

// autoGuess on this process's own values, onAutoGuess changing its answer,
// getHandleList finding a descriptor this process holds, and the delay
// between two runs of one hotkey (scripting/lua_tier4, lua_bindings_threads).
void test_lua_guess_handles_hotkey_delay() {
    printf("\n── Test: Lua: autoGuess, getHandleList, hotkey activation delays ──\n");
    auto report = [](const char* name, const std::string& error) {
        printf("  %s: %s\n", name, error.empty() ? "OK" : "FAILED");
        if (!error.empty()) printf("    %s\n", error.c_str());
    };
    static char text[16] = "hello wolf";
    static float single = 123.5f;
    static double real = 1234.5678;
    static int32_t whole = 42;
    static int heapTarget = 7;
    static void* pointer = &heapTarget;
    LinuxProcessHandle self(getpid());
    {
        ce::LuaEngine lua;
        lua.setProcess(&self);
        char script[4096];
        snprintf(script, sizeof(script), R"lua(
            local s, f, d, w, p = %llu, %llu, %llu, %llu, %llu
            assert(autoGuess(s) == vtString, 'text: ' .. autoGuess(s))
            assert(autoGuess(s, true) ~= vtString, 'nostring')
            assert(autoGuess(f) == vtSingle, 'float: ' .. autoGuess(f))
            assert(autoGuess(d) == vtDouble, 'double: ' .. autoGuess(d))
            assert(autoGuess(d, false, true) ~= vtDouble, 'nodouble')
            assert(autoGuess(w) == vtDword, 'whole: ' .. autoGuess(w))
            assert(autoGuess(p) == vtPointer, 'pointer: ' .. autoGuess(p))
            assert(autoGuess(0) == vtDword, 'unreadable')
            local seen
            onAutoGuess(function(address, guess) seen = guess if address == w then return vtByte end end)
            assert(autoGuess(w) == vtByte and seen == vtDword, 'onAutoGuess')
            assert(autoGuess(f) == vtSingle, 'nil keeps the guess')
            onAutoGuess(nil)
            assert(autoGuess(w) == vtDword, 'removed')
        )lua", (unsigned long long)(uintptr_t)text, (unsigned long long)(uintptr_t)&single,
                 (unsigned long long)(uintptr_t)&real, (unsigned long long)(uintptr_t)&whole,
                 (unsigned long long)(uintptr_t)&pointer);
        report("autoGuess: text, float, double, whole number, pointer; onAutoGuess overrides", lua.execute(script));

        char path[] = "/tmp/wolfce-handles-XXXXXX";
        const int fd = mkstemp(path);
        snprintf(script, sizeof(script), R"lua(
            local found
            for _, h in ipairs(getHandleList(3)) do
                if h.HandleValue == %d then found = h end
            end
            assert(found and found.Name == '%s' and found.ProcessID == %d and found.GrantedAccess == 2,
                   'own descriptor: ' .. tostring(found and found.Name))
            local target = getHandleList(1)
            assert(#target > 0 and target[1].ProcessID == %d, 'target list')
            assert(not pcall(getHandleList, 4), 'filter range')
        )lua", fd, path, (int)getpid(), (int)getpid());
        report("getHandleList: this process's descriptors with their file and access", lua.execute(script));
        report("controllers: nil and false without one here, the right shape otherwise", lua.execute(R"lua(
            local s = getXBox360ControllerState(0)
            assert(s == nil or (s.ControllerID == 0 and type(s.GAMEPAD_A) == 'boolean' and type(s.ThumbLeftY) == 'number'))
            assert(getControllerState(7) == nil, 'id out of range')
            assert(type(setXBox360ControllerVibration(5, 0, 0)) == 'boolean')
        )lua"));
        close(fd);
        unlink(path);

        report("hotkeys: DelayBetweenActivate and the global delay skip a quick second run", lua.execute(R"lua(
            runs = 0
            hk = createHotkey(function() runs = runs + 1 end, VK_F9)
            assert(hk.DelayBetweenActivate == 0)
            setGlobalDelayBetweenHotkeyActivation(60000)
        )lua"));
        int id = -1;
        for (const auto& binding : ce::luaHotkeyBindings()) id = binding.id;
        const bool first = ce::runLuaHotkey(id), second = ce::runLuaHotkey(id);
        std::string error = lua.execute(R"lua(
            assert(runs == 1, 'global delay: ' .. runs)
            setGlobalDelayBetweenHotkeyActivation(0)
            hk.DelayBetweenActivate = 60000
            assert(hk.DelayBetweenActivate == 60000)
        )lua");
        const bool third = ce::runLuaHotkey(id);
        if (error.empty()) error = lua.execute(R"lua(
            assert(runs == 1, 'own delay: ' .. runs)
            hk.DelayBetweenActivate = 0
        )lua");
        const bool fourth = ce::runLuaHotkey(id);
        if (error.empty() && !(first && !second && !third && fourth)) error = "runs: unexpected pattern";
        if (error.empty()) error = lua.execute("assert(runs == 2, 'no delay: ' .. runs) hk.destroy()");
        report("  the runs follow the delays", error);
    }
}

// Window functions against a real X server (Xvfb, when installed): the test
// makes two windows and sets what a window manager would (_NET_CLIENT_LIST,
// _NET_ACTIVE_WINDOW), then asks through core/x11_windows and Lua.
namespace {
struct TestXcbIt { uint32_t* data; int rem; int index; };
struct TestXcbAtomReply { uint8_t r, p; uint16_t s; uint32_t l; uint32_t atom; };
struct TestXcb {
    void* lib = nullptr;
    void* (*connect)(const char*, int*) = nullptr;
    int (*hasError)(void*) = nullptr;
    void (*disconnect)(void*) = nullptr;
    uint32_t (*generateId)(void*) = nullptr;
    const void* (*getSetup)(void*) = nullptr;
    TestXcbIt (*roots)(const void*) = nullptr;
    unsigned (*createWindow)(void*, uint8_t, uint32_t, uint32_t, int16_t, int16_t, uint16_t, uint16_t, uint16_t, uint16_t,
                             uint32_t, uint32_t, const void*) = nullptr;
    unsigned (*changeProperty)(void*, uint8_t, uint32_t, uint32_t, uint32_t, uint8_t, uint32_t, const void*) = nullptr;
    unsigned (*internAtom)(void*, uint8_t, uint16_t, const char*) = nullptr;
    TestXcbAtomReply* (*internAtomReply)(void*, unsigned, void**) = nullptr;
    int (*flush)(void*) = nullptr;
    unsigned (*mapWindow)(void*, uint32_t) = nullptr;
    bool load() {
        lib = dlopen("libxcb.so.1", RTLD_NOW);
        if (!lib) return false;
        auto get = [&](auto& fn, const char* name) { fn = reinterpret_cast<std::remove_reference_t<decltype(fn)>>(dlsym(lib, name)); return fn != nullptr; };
        return get(connect, "xcb_connect") && get(hasError, "xcb_connection_has_error") && get(disconnect, "xcb_disconnect") &&
               get(generateId, "xcb_generate_id") && get(getSetup, "xcb_get_setup") && get(roots, "xcb_setup_roots_iterator") &&
               get(createWindow, "xcb_create_window") && get(changeProperty, "xcb_change_property") &&
               get(internAtom, "xcb_intern_atom") && get(internAtomReply, "xcb_intern_atom_reply") && get(flush, "xcb_flush") &&
               get(mapWindow, "xcb_map_window");
    }
    uint32_t atom(void* c, const char* name) {
        auto* reply = internAtomReply(c, internAtom(c, 0, static_cast<uint16_t>(strlen(name)), name), nullptr);
        const uint32_t a = reply ? reply->atom : 0;
        free(reply);
        return a;
    }
};
} // namespace

void test_x11_windows() {
    printf("\n── Test: X11 windows for findWindow and friends ──\n");
    const bool haveXvfb = access("/usr/bin/Xvfb", X_OK) == 0;
    TestXcb x;
    if (!haveXvfb || !x.load()) { printf("  (skipped: needs Xvfb and libxcb)\n"); return; }
    const char* display = ":97";
    pid_t server = fork();
    if (server == 0) {
        int devnull = open("/dev/null", O_RDWR);
        dup2(devnull, 1); dup2(devnull, 2);
        execl("/usr/bin/Xvfb", "Xvfb", display, "-screen", "0", "320x240x24", "-nolisten", "tcp", (char*)nullptr);
        _exit(127);
    }
    void* c = nullptr;
    for (int i = 0; i < 100 && !c; ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
        void* attempt = x.connect(display, nullptr);
        if (attempt && !x.hasError(attempt)) c = attempt;
        else if (attempt) x.disconnect(attempt);
    }
    bool ok = false, lua = false, none = false, pixel = false;
    if (c) {
        const uint32_t root = x.roots(x.getSetup(c)).data[0];
        auto window = [&](const char* caption, const char* cls, size_t clsLen, uint32_t pid) {
            const uint32_t id = x.generateId(c);
            x.createWindow(c, 0, id, root, 0, 0, 10, 10, 0, 1 /*InputOutput*/, 0 /*CopyFromParent*/, 0, nullptr);
            x.changeProperty(c, 0, id, x.atom(c, "_NET_WM_NAME"), x.atom(c, "UTF8_STRING"), 8, (uint32_t)strlen(caption), caption);
            x.changeProperty(c, 0, id, 67 /*WM_CLASS*/, 31 /*STRING*/, 8, (uint32_t)clsLen, cls);
            x.changeProperty(c, 0, id, x.atom(c, "_NET_WM_PID"), 6 /*CARDINAL*/, 32, 1, &pid);
            return id;
        };
        // WM_CLASS is "instance\0Class\0": the literal's size less its own final NUL.
        static const char gameClass[] = "skul.exe\0steam_app_1147560\0";
        static const char otherClass[] = "notes\0Notes\0";
        const uint32_t game = window("Skul: The Hero Slayer", gameClass, sizeof gameClass - 1, 4242);
        const uint32_t other = window("Notes", otherClass, sizeof otherClass - 1, 99);
        const uint32_t list[] = {other, game};
        x.changeProperty(c, 0, root, x.atom(c, "_NET_CLIENT_LIST"), 33 /*WINDOW*/, 32, 2, list);
        x.changeProperty(c, 0, root, x.atom(c, "_NET_ACTIVE_WINDOW"), 33, 32, 1, &game);
        x.flush(c);

        const auto all = ce::x11Windows(display);
        auto w = ce::x11Window(game, display);
        // Exactly the two listed (a misread list length would add garbage ids).
        ok = all.size() == 2 && all[0].id == other && all[1].id == game && w && w->caption == "Skul: The Hero Slayer" && w->className == "steam_app_1147560" &&
             w->pid == 4242 && ce::x11ActiveWindow(display) == game &&
             ce::x11FindWindow("", "skul: the hero slayer", display) == game && ce::x11FindWindow("NOTES", "", display) == other &&
             ce::x11FindWindow("notes", "Skul: The Hero Slayer", display) == 0 && !ce::x11Window(0x7fffff0, display);
        if (!ok) printf("    %zu windows, caption '%s', class '%s', pid %u\n", all.size(), w ? w->caption.c_str() : "-",
                        w ? w->className.c_str() : "-", w ? w->pid : 0);

        // getPixel: a mapped window painted R ff, G 80, B 40 reads as 0x004080ff.
        const uint32_t painted = x.generateId(c);
        const uint32_t background = 0xff8040;
        x.createWindow(c, 0, painted, root, 20, 20, 40, 40, 0, 1, 0, 0x2 /*CWBackPixel*/, &background);
        x.mapWindow(c, painted);
        x.flush(c);
        std::optional<uint32_t> px;
        for (int i = 0; i < 40 && px != 0x4080ffu; ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(25));
            px = ce::x11Pixel(30, 30, display);
        }
        pixel = px == 0x4080ffu && ce::x11Pixel(5, 5, display) == 0u && !ce::x11Pixel(-1, 0, display);
        if (!pixel) printf("    pixel %#x\n", px ? *px : 0xdeadu);

        // Lua, with this display as the session's.
        const char* saved = getenv("DISPLAY");
        const std::string savedDisplay = saved ? saved : "";
        setenv("DISPLAY", display, 1);
        ce::LuaEngine engine;
        char script[1024];
        snprintf(script, sizeof script, R"lua(
            local w = findWindow(nil, 'Skul: The Hero Slayer')
            assert(w == %u, 'findWindow ' .. tostring(w))
            assert(getForegroundWindow() == w, 'foreground')
            assert(getWindowCaption(w) == 'Skul: The Hero Slayer' and getWindowClassName(w) == 'steam_app_1147560', 'names')
            assert(getWindowProcessID(w) == 4242, 'pid')
            local t = getWindowlist()
            assert(t[4242][w] == 'Skul: The Hero Slayer' and t[99][%u] == 'Notes', 'list')
            local s = createStringList() getWindowlist(s)
            assert(s.Count == 2 and s[1] == '1092-Skul: The Hero Slayer', 'strings: ' .. tostring(s[1]))
            assert(findWindow('nothing') == nil and getWindowCaption(12345) == nil, 'missing')
            assert(getPixel(30, 30) == 0x4080ff, 'getPixel ' .. tostring(getPixel(30, 30)))
        )lua", game, other);
        const std::string error = engine.execute(script);
        lua = error.empty();
        if (!lua) printf("    %s\n", error.c_str());
        if (saved) setenv("DISPLAY", savedDisplay.c_str(), 1); else unsetenv("DISPLAY");
        x.disconnect(c);
    }
    kill(server, SIGTERM);
    waitpid(server, nullptr, 0);
    none = ce::x11Windows(display).empty() && ce::x11ActiveWindow(display) == 0;
    printf("  windows, captions, classes, processes and the active one from X11: %s\n", ok ? "OK" : "FAILED");
    printf("  findWindow, getWindowlist and the others in Lua: %s\n", lua ? "OK" : "FAILED");
    printf("  getPixel: a window's colour on the screen: %s\n", pixel ? "OK" : "FAILED");
    printf("  no display: no windows, no error: %s\n", none ? "OK" : "FAILED");
}

// openFileAsProcess: a file's bytes as the process (reads, writes, an AOB
// scan), its size, and saving it (only with unsafe Lua allowed).
void test_lua_file_as_process() {
    printf("\n── Test: Lua: a file opened as a process ──\n");
    char path[] = "/tmp/wolfce-save-XXXXXX";
    const int fd = mkstemp(path);
    const unsigned char save[] = {'W', 'O', 'L', 'F', 0x64, 0, 0, 0, 0xDE, 0xAD, 0xBE, 0xEF, 1, 2, 3, 4};
    const bool written = fd >= 0 && ::write(fd, save, sizeof save) == static_cast<ssize_t>(sizeof save);
    if (fd >= 0) close(fd);
    ce::LuaEngine lua;
    char script[1024];
    snprintf(script, sizeof script, R"lua(
        assert(openFileAsProcess('%s'), 'open')
        assert(getOpenedFileSize() == 16, 'size ' .. tostring(getOpenedFileSize()))
        assert(readInteger(4) == 100 and readString(0, 4) == 'WOLF', 'read')
        writeInteger(4, 9999)
        assert(readInteger(4) == 9999, 'written in memory')
        local found = AOBScan('DE AD BE EF')
        assert(found and found.Count == 1 and tonumber(found[0], 16) == 8, 'aob')
        assert(not openFileAsProcess('/nonexistent/save.dat'), 'missing file')
    )lua", path);
    const std::string opened = lua.execute(script);

    // Saving is a file write: refused for tables without unsafe Lua.
    const char* allow = std::getenv("WOLFCE_LUA_ALLOW_UNSAFE");
    const std::string savedAllow = allow ? allow : "";
    unsetenv("WOLFCE_LUA_ALLOW_UNSAFE");
    const char* oldAllow = std::getenv("CECORE_LUA_ALLOW_UNSAFE");
    const std::string savedOld = oldAllow ? oldAllow : "";
    unsetenv("CECORE_LUA_ALLOW_UNSAFE");
    std::string blocked;
    {
        ce::LuaEngine table;
        snprintf(script, sizeof script, "openFileAsProcess('%s') writeInteger(4, 7) assert(not pcall(saveOpenedFile))", path);
        blocked = table.execute(script);
    }
    if (allow) setenv("WOLFCE_LUA_ALLOW_UNSAFE", savedAllow.c_str(), 1);
    if (oldAllow) setenv("CECORE_LUA_ALLOW_UNSAFE", savedOld.c_str(), 1);
    std::string savedOk = lua.execute("assert(saveOpenedFile())");
    std::ifstream in(path, std::ios::binary);
    std::vector<unsigned char> back((std::istreambuf_iterator<char>(in)), {});
    const bool onDisk = back.size() == 16 && back[4] == 0x0F && back[5] == 0x27 && back[0] == 'W';
    unlink(path);
    printf("  reads, writes and an AOB scan on a file's bytes: %s\n", written && opened.empty() ? "OK" : "FAILED");
    if (!opened.empty()) printf("    %s\n", opened.c_str());
    printf("  saving it: only with unsafe Lua, then on disk: %s\n", blocked.empty() && savedOk.empty() && onDisk ? "OK" : "FAILED");
    if (!blocked.empty() || !savedOk.empty()) printf("    %s %s\n", blocked.c_str(), savedOk.c_str());
}

// keyDown, keyUp, doKeyPress, setMousePos and mouse_event against Xvfb (with
// its XTEST extension), checked with XQueryKeymap and XQueryPointer.
void test_x11_input() {
    printf("\n── Test: simulated input through X11 ──\n");
    void* core = dlopen("libX11.so.6", RTLD_NOW);
    if (access("/usr/bin/Xvfb", X_OK) != 0 || !core || !dlopen("libXtst.so.6", RTLD_NOW)) {
        printf("  (skipped: needs Xvfb, libX11 and libXtst)\n");
        return;
    }
    using Display = void;
    auto openDisplay = reinterpret_cast<Display* (*)(const char*)>(dlsym(core, "XOpenDisplay"));
    auto closeDisplay = reinterpret_cast<int (*)(Display*)>(dlsym(core, "XCloseDisplay"));
    auto queryKeymap = reinterpret_cast<int (*)(Display*, char*)>(dlsym(core, "XQueryKeymap"));
    auto keysymToKeycode = reinterpret_cast<unsigned char (*)(Display*, unsigned long)>(dlsym(core, "XKeysymToKeycode"));
    auto rootWindow = reinterpret_cast<unsigned long (*)(Display*)>(dlsym(core, "XDefaultRootWindow"));
    auto queryPointer = reinterpret_cast<int (*)(Display*, unsigned long, unsigned long*, unsigned long*, int*, int*, int*, int*,
                                                 unsigned*)>(dlsym(core, "XQueryPointer"));
    const char* displayName = ":96";
    pid_t server = fork();
    if (server == 0) {
        int devnull = open("/dev/null", O_RDWR);
        dup2(devnull, 1); dup2(devnull, 2);
        execl("/usr/bin/Xvfb", "Xvfb", displayName, "-screen", "0", "320x240x24", "-nolisten", "tcp", (char*)nullptr);
        _exit(127);
    }
    Display* d = nullptr;
    for (int i = 0; i < 100 && !d; ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
        d = openDisplay(displayName);
    }
    auto keyHeld = [&](unsigned long keysym) {
        char keys[32] = {};
        queryKeymap(d, keys);
        const unsigned char code = keysymToKeycode(d, keysym);
        return code && (keys[code / 8] >> (code % 8)) & 1;
    };
    auto pointer = [&](int& x, int& y, unsigned& mask) {
        unsigned long rootOut = 0, child = 0;
        int wx = 0, wy = 0;
        queryPointer(d, rootWindow(d), &rootOut, &child, &x, &y, &wx, &wy, &mask);
    };
    bool keys = false, mouse = false, lua = false;
    if (d) {
        keys = ce::keysymOfVirtualKey('A') == 'a' && ce::keysymOfVirtualKey(0x70) == 0xffbe && ce::keysymOfVirtualKey(0x26) == 0xff52 &&
               ce::keysymOfVirtualKey(0xFF) == 0 && ce::x11Key('A', true, displayName) && keyHeld('a') &&
               ce::x11Key('A', false, displayName) && !keyHeld('a') && !ce::x11Key(0xFF, true, displayName);
        int x = 0, y = 0;
        unsigned mask = 0;
        ce::x11MovePointer(100, 50, displayName);
        pointer(x, y, mask);
        const bool moved = x == 100 && y == 50;
        ce::x11MouseEvent(0x8001, 65535, 0, 0, displayName);   // absolute move to the right edge
        pointer(x, y, mask);
        const bool absolute = x == 319 && y == 0;
        ce::x11MouseEvent(0x0001 | 0x0002, -19, 10, 0, displayName);   // relative move, left button down
        pointer(x, y, mask);
        const bool pressed = x == 300 && y == 10 && (mask & (1u << 8));
        ce::x11MouseEvent(0x0004, 0, 0, 0, displayName);
        pointer(x, y, mask);
        mouse = moved && absolute && pressed && !(mask & (1u << 8));
        if (!mouse) printf("    moved %d absolute %d pressed %d, at %d,%d mask %#x\n", moved, absolute, pressed, x, y, mask);

        const char* saved = getenv("DISPLAY");
        const std::string savedDisplay = saved ? saved : "";
        setenv("DISPLAY", displayName, 1);
        ce::LuaEngine engine;
        const std::string error = engine.execute(R"lua(
            assert(keyDown(VK_F1) and keyUp(VK_F1) and doKeyPress('b'), 'keys')
            assert(setMousePos(10, 20), 'setMousePos')
            assert(mouse_event(MOUSEEVENTF_WHEEL, 0, 0, 240), 'wheel')
            assert(not pcall(keyDown, 'too long'), 'bad key')
        )lua");
        lua = error.empty() && !keyHeld(0xffbe) && !keyHeld('b');
        int lx = 0, ly = 0;
        pointer(lx, ly, mask);
        lua = lua && lx == 10 && ly == 20;
        if (!error.empty()) printf("    %s\n", error.c_str());
        if (saved) setenv("DISPLAY", savedDisplay.c_str(), 1); else unsetenv("DISPLAY");
        closeDisplay(d);
    }
    kill(server, SIGTERM);
    waitpid(server, nullptr, 0);
    const bool none = !ce::x11Key('A', true, displayName) && !ce::x11MovePointer(1, 1, displayName);
    printf("  keys by VK_ code pressed and released: %s\n", keys ? "OK" : "FAILED");
    printf("  the pointer moved (absolute, relative) and a button pressed: %s\n", mouse ? "OK" : "FAILED");
    printf("  keyDown, doKeyPress, setMousePos and mouse_event in Lua: %s\n", lua ? "OK" : "FAILED");
    printf("  no display: false, no error: %s\n", none ? "OK" : "FAILED");
}

// CE's thread functions get their thread object (createThread(function(t)
// t.Name = ... end)), getCurrentThreadObject names it, and
// createThreadNewState runs a script in a state of its own.
void test_lua_threads_ce_style() {
    printf("\n── Test: Lua: thread objects as CE passes them ──\n");
    ce::LuaEngine lua;
    const std::string passed = lua.execute(R"lua(
        assert(getCurrentThreadObject() == nil, 'main thread')
        local seen
        local th = createThread(function(t)
            seen = t
            t.Name = 'worker'
            assert(getCurrentThreadObject() == t, 'current')
            t.freeOnTerminate(false)
            assert(t.synchronize(function(a) return a * 2 end, 21) == 42, 'synchronize')
            t.queue(function() end)
        end)
        assert(seen == th and th.Name == 'worker' and th.FreeOnTerminate == false and th.Finished, 'passed')
        assert(getCurrentThreadObject() == nil, 'restored')
        local later = createThread(function(t) t.Name = 'resumed' end, true)
        assert(later.resume() and later.Name == 'resumed', 'resume passes it too')
        local outer = createThread(function(t)
            createThread(function(inner) assert(getCurrentThreadObject() == inner) end)
            assert(getCurrentThreadObject() == t, 'outer after inner')
        end)
        assert(outer.Finished and outer.LastError == '', outer.LastError)
    )lua");
    const std::string fresh = lua.execute(R"lua(
        mainOnly = 100
        local n = createThreadNewState("return 6 * 7 + (mainOnly or 0), 'second'")
        assert(n.Finished and n.Result == 42 and n.LastError == '', 'result ' .. tostring(n.Result))
        assert(createThreadNewState("return t.Terminated == false and type(readInteger) == 'function'").Result == true, 't and CE functions')
        local bad = createThreadNewState("error('nope')")
        assert(bad.Finished and bad.Result == nil and bad.LastError:find('nope'), bad.LastError)
        assert(createThreadNewState("return {}").Result == nil, 'only basic values cross')
        assert(createThreadNewState("syntax error here").LastError ~= '', 'compile error')
        assert(n.waitfor() == true)
        disableLuaDebug() enableLuaDebug(true)   -- no debug hook here: both do nothing
    )lua");
    printf("  a thread's function gets its thread object; getCurrentThreadObject: %s\n", passed.empty() ? "OK" : "FAILED");
    if (!passed.empty()) printf("    %s\n", passed.c_str());
    printf("  createThreadNewState: its own state, Result and LastError: %s\n", fresh.empty() ? "OK" : "FAILED");
    if (!fresh.empty()) printf("    %s\n", fresh.c_str());
}

// encodeFunction and decodeFunction: CE's text form of a function (Lua
// bytecode, deflate, CE's Base85), decoding only with unsafe Lua.
void test_lua_encode_function() {
    printf("\n── Test: Lua: functions as text ──\n");
    bool base85 = true;
    for (size_t n = 0; n < 12; ++n) {
        std::string bytes;
        for (size_t i = 0; i < n; ++i) bytes.push_back(static_cast<char>(i * 37 + 250));
        auto back = ce::decodeCeBase85(ce::encodeCeBase85(bytes));
        base85 = base85 && back && *back == bytes && ce::encodeCeBase85(bytes).size() == (n + 3) / 4 * 5 - (n % 4 ? 4 - n % 4 : 0);
    }
    auto text = ce::encodeTableFile(std::string("hello wolf\0\x01", 12));
    const bool file = text && ce::decodeEncodedText(*text) == std::string("hello wolf\0\x01", 12) &&
                      ce::decodeTableFile({"x", "Ascii85", *text}) == std::string("hello wolf\0\x01", 12) &&
                      !ce::decodeEncodedText("not base85 at all ~~~");
    printf("  Base85 and an embedded file's encoding, both ways: %s\n", base85 && file ? "OK" : "FAILED");

    ce::LuaEngine lua;   // the suite allows unsafe Lua
    const std::string roundTrip = lua.execute(R"lua(
        local text = encodeFunction(function(a, b) return a * b + 1 end)
        assert(type(text) == 'string' and #text > 20, 'encoded')
        assert(decodeFunction(text)(6, 7) == 43, 'decoded')
        assert(decodeFunction(encodeFunctionEx('local n = ... return (n or 0) + 100'))(5) == 105, 'script')
        local bad, why = encodeFunctionEx('this is not lua')
        assert(bad == nil and why, 'compile error')
        assert(decodeFunction('garbage') == nil, 'not a function')
        assert(decodeFunction('0000') == nil, 'text that is not bytecode')
        assert(not pcall(encodeFunction, print), 'a C function has no bytecode')
    )lua");
    const char* allow = std::getenv("WOLFCE_LUA_ALLOW_UNSAFE");
    const std::string saved = allow ? allow : "";
    unsetenv("WOLFCE_LUA_ALLOW_UNSAFE");
    const char* oldAllow = std::getenv("CECORE_LUA_ALLOW_UNSAFE");
    const std::string savedOld = oldAllow ? oldAllow : "";
    unsetenv("CECORE_LUA_ALLOW_UNSAFE");
    std::string blocked;
    {
        ce::LuaEngine table;
        blocked = table.execute(R"lua(
            local text = encodeFunction(function() return 1 end)
            local ok, err = pcall(decodeFunction, text)
            assert(not ok and tostring(err):find('blocked'), 'blocked: ' .. tostring(err))
        )lua");
    }
    if (allow) setenv("WOLFCE_LUA_ALLOW_UNSAFE", saved.c_str(), 1);
    if (oldAllow) setenv("CECORE_LUA_ALLOW_UNSAFE", savedOld.c_str(), 1);
    printf("  encodeFunction, encodeFunctionEx and decodeFunction: %s\n", roundTrip.empty() ? "OK" : "FAILED");
    if (!roundTrip.empty()) printf("    %s\n", roundTrip.c_str());
    printf("  decodeFunction needs unsafe Lua (bytecode is not checked): %s\n", blocked.empty() ? "OK" : "FAILED");
    if (!blocked.empty()) printf("    %s\n", blocked.c_str());
}

// CE threads as coroutines on the main thread: a loop that sleeps runs
// beside the rest, Terminated ends it, waitfor and checkSynchronize run due
// threads, and sleep outside a thread's function still waits.
void test_lua_threads_cooperative() {
    printf("\n── Test: Lua: threads that sleep run beside the main script ──\n");
    ce::LuaEngine lua;
    const std::string error = lua.execute(R"lua(
        ticks = 0
        local th = createThread(function(t)
            while not t.Terminated do ticks = ticks + 1 sleep(10) end
        end)
        assert(ticks == 1 and not th.Finished, 'ran to its first sleep: ' .. ticks)
        sleep(80)
        assert(ticks >= 3, 'ran while the main script slept: ' .. ticks)
        th.terminate()
        assert(th.waitfor() and th.Finished and th.LastError == '', 'ended: ' .. th.LastError)
        local before = ticks
        sleep(30)
        assert(ticks == before, 'stopped')

        local seen
        local t2 = createThread(function(t) sleep(5) seen = (getCurrentThreadObject() == t) end)
        assert(t2.waitfor() and seen, 'the current thread after a sleep')
        assert(getCurrentThreadObject() == nil, 'main again')

        local n = 0
        createThread(function() sleep(1) n = 1 end)
        local deadline = getTickCount() + 2000
        while n == 0 and getTickCount() < deadline do checkSynchronize() end
        assert(n == 1, 'checkSynchronize')

        local late = createThread(function() sleep(1) error('late') end)
        late.waitfor()
        assert(late.Finished and late.LastError:find('late'), 'an error after a sleep: ' .. late.LastError)

        local inPcall
        local t5 = createThread(function() inPcall = pcall(function() sleep(1) end) end)
        assert(t5.waitfor() and inPcall == true, 'sleep inside pcall')

        local co = coroutine.wrap(function() sleep(1) return 7 end)
        assert(co() == 7, "a script's own coroutine is not paused by sleep")

        local order = {}
        local a = createThread(function() for i = 1, 3 do order[#order + 1] = 'a' .. i sleep(2) end end)
        local b = createThread(function() for i = 1, 3 do order[#order + 1] = 'b' .. i sleep(2) end end)
        a.waitfor() b.waitfor()
        assert(#order == 6 and order[1] == 'a1' and order[2] == 'b1', 'two threads take turns: ' .. table.concat(order, ','))
        local s = createThread(function() sleep(1) end, true)
        assert(s.waitfor(), 'a thread never started is not waited for')
    )lua");
    printf("  a sleeping loop runs beside the script; Terminated, waitfor, checkSynchronize: %s\n",
           error.empty() ? "OK" : "FAILED");
    if (!error.empty()) printf("    %s\n", error.c_str());

    // An engine closed while a thread sleeps leaves nothing behind.
    {
        ce::LuaEngine shortLived;
        shortLived.execute("createThread(function(t) while true do sleep(5) end end)");
    }
    printf("  an engine closed with a sleeping thread: OK\n");
}

// The Lua debugger core (scripting/lua_debugger): breakpoints, stepping
// into, over and out, the stack with locals and upvalues, evaluating in a
// stopped frame, stopping a script, and no hook when nothing is set.
void test_lua_debugger() {
    printf("\n── Test: Lua debugger: breakpoints, steps, locals, evaluate ──\n");
    char path[] = "/tmp/wolfce-luadebug-XXXXXX.lua";
    const int fd = mkstemps(path, 4);
    if (fd < 0) { printf("  lua debugger: FAILED (file)\n"); return; }
    const std::string script =
        "local bonus = 10\n"                       // 1
        "local function add(a, b)\n"               // 2
        "  local sum = a + b + bonus\n"            // 3
        "  return sum\n"                           // 4
        "end\n"                                    // 5
        "local total = 0\n"                        // 6
        "for i = 1, 2 do\n"                        // 7
        "  total = add(total, i)\n"                // 8
        "end\n"                                    // 9
        "result = total\n";                        // 10
    (void)!write(fd, script.data(), script.size());
    close(fd);
    const std::string file = std::filesystem::path(path).filename().string();
    auto report = [](const char* name, bool ok, const std::string& detail = {}) {
        printf("  %s: %s%s\n", name, ok ? "OK" : "FAILED", ok || detail.empty() ? "" : (" (" + detail + ")").c_str());
    };
    {
        ce::LuaEngine lua;
        ce::LuaDebugger debugger(lua.state());
        report("no hook while nothing is set", !debugger.armed());
        debugger.setBreakpoint(file, 3);   // by the file's name, the end of its path
        std::vector<ce::LuaDebugStop> stops;
        std::string evaluated;
        debugger.setHandler([&](const ce::LuaDebugStop& stop) {
            stops.push_back(stop);
            if (stops.size() == 1) evaluated = debugger.evaluate("sum == nil and a * 100 + b + bonus").second;
            return ce::LuaDebugAction::Continue;
        });
        const std::string error = lua.executeFile(path);
        std::string locals;
        if (!stops.empty())
            for (const auto& [name, value] : stops[0].frames[0].locals) locals += name + "=" + value + " ";
        const bool hits = error.empty() && stops.size() == 2 && stops[0].reason == ce::LuaDebugStop::Reason::Breakpoint &&
                          stops[0].frames.size() >= 2 && stops[0].frames[0].line == 3 && stops[0].frames[0].function == "add" &&
                          stops[0].frames[1].line == 8 && locals == "a=0 b=1 " && evaluated == "11";   // sum is not a local yet; bonus is an upvalue
        report("a breakpoint stops each time, with the stack and locals", hits, error + " " + locals + " " + evaluated);
        bool upvalue = false;
        if (!stops.empty())
            for (const auto& [name, value] : stops[0].frames[0].upvalues) upvalue = upvalue || (name == "bonus" && value == "10");
        report("upvalues of the stopped function", upvalue);
        debugger.clearBreakpoints();
        report("the hook goes when the last breakpoint does", !debugger.armed());
    }
    {
        // A condition: the breakpoint stops only where it is true; one that
        // fails stops with its error.
        ce::LuaEngine lua;
        ce::LuaDebugger debugger(lua.state());
        debugger.setBreakpoint(file, 3);
        debugger.setBreakpointCondition(file, 3, "b == 2");
        std::vector<std::string> seen;
        debugger.setHandler([&](const ce::LuaDebugStop& stop) {
            std::string locals;
            for (const auto& [name, value] : stop.frames[0].locals) locals += name + "=" + value + " ";
            seen.push_back(locals + stop.conditionError);
            return ce::LuaDebugAction::Continue;
        });
        std::string error = lua.executeFile(path);
        const bool conditional = error.empty() && seen.size() == 1 && seen[0] == "a=11 b=2 " &&
                                 debugger.breakpointCondition(file, 3) == "b == 2";
        seen.clear();
        debugger.setBreakpointCondition(file, 3, "nothing.here > 1");
        error = lua.executeFile(path);
        const bool failing = error.empty() && seen.size() == 2 && seen[0].find("nothing.here > 1:") != std::string::npos;
        report("a conditional breakpoint, and one whose condition fails", conditional && failing,
               error + (seen.empty() ? "" : " " + seen[0]));
    }
    {
        // Step over from line 8: the next stop is line 7 or 9 in the main
        // chunk, not inside add(); step into from line 8 enters add().
        ce::LuaEngine lua;
        ce::LuaDebugger debugger(lua.state());
        debugger.setBreakpoint(path, 8);   // by its full path
        std::vector<std::pair<int, std::string>> seen;   // line, function
        int n = 0;
        debugger.setHandler([&](const ce::LuaDebugStop& stop) {
            seen.emplace_back(stop.frames[0].line, stop.frames[0].function);
            ++n;
            if (n == 1) return ce::LuaDebugAction::StepInto;   // into add, line 3
            if (n == 2) return ce::LuaDebugAction::StepOut;    // back to the loop
            if (n == 3) return ce::LuaDebugAction::StepOver;   // line 8 again, without stopping in add
            debugger.clearBreakpoints();
            return ce::LuaDebugAction::Continue;
        });
        const std::string error = lua.executeFile(path);
        std::string trace;
        for (const auto& [line, fn] : seen) trace += std::to_string(line) + (fn.empty() ? "" : ":" + fn) + " ";
        const bool steps = error.empty() && seen.size() >= 4 && seen[0].first == 8 && seen[1] == std::make_pair(3, std::string("add")) &&
                           seen[2].first != 3 && seen[2].first != 4 && seen[2].second.empty() &&
                           seen[3].first != 3 && seen[3].first != 4;
        report("step into, out and over", steps, error + " " + trace);
    }
    {
        ce::LuaEngine lua;
        ce::LuaDebugger debugger(lua.state());
        debugger.pauseAtNextLine();
        int stops = 0;
        debugger.setHandler([&](const ce::LuaDebugStop&) { ++stops; return ce::LuaDebugAction::Stop; });
        const std::string error = lua.executeFile(path);
        const bool stopped = stops == 1 && error.find("stopped in the Lua debugger") != std::string::npos &&
                             lua.execute("assert(result == nil)").empty() && !debugger.armed();
        report("pause at the first line, then stop the script", stopped, error);
        report("evaluate refuses when nothing is stopped", !debugger.evaluate("1").first);
    }
    {
        // The profiler: calls counted per function, time from call to return,
        // self time without the functions it calls; no hook after it stops.
        ce::LuaEngine lua;
        ce::LuaDebugger debugger(lua.state());
        debugger.startProfiling();
        const std::string error = lua.execute(
            "local function leaf(n) local s = 0 for i = 1, n do s = s + i end return s end\n"
            "local function busy() for i = 1, 3 do leaf(20000) end end\n"
            "for i = 1, 4 do busy() end\n"
            "local function tail() return leaf(10) end\n"
            "tail()\n");
        const auto profile = debugger.stopProfiling();
        const ce::LuaProfileEntry* leaf = nullptr;
        const ce::LuaProfileEntry* busy = nullptr;
        for (const auto& e : profile) {
            if (e.function == "leaf") leaf = &e;
            if (e.function == "busy") busy = &e;
        }
        const bool counted = error.empty() && leaf && busy && leaf->calls == 13 && busy->calls == 4 && leaf->line == 1 &&
                             busy->totalMs >= leaf->totalMs * 12 / 13 * 0.9 && busy->selfMs < busy->totalMs &&
                             leaf->selfMs > 0 && !debugger.armed() && !debugger.profiling();
        report("the profiler counts calls and times functions", counted,
               error + (leaf ? " leaf " + std::to_string(leaf->calls) : " no leaf") + (busy ? " busy " + std::to_string(busy->calls) : " no busy"));
    }
    {
        // A debugger that outlives its Lua state (a window closed after the
        // engine) no longer touches the closed state; a second debugger on
        // one state takes it over, and the first one lets go.
        auto* outliving = static_cast<ce::LuaDebugger*>(nullptr);
        bool takenOver = false;
        {
            ce::LuaEngine lua;
            outliving = new ce::LuaDebugger(lua.state());
            outliving->setBreakpoint("x", 1);
            ce::LuaDebugger second(lua.state());
            second.setBreakpoint("y", 2);
            takenOver = second.armed() && !outliving->armed();
        }
        outliving->setBreakpoint("z", 3);
        const bool safe = takenOver && !outliving->armed();
        delete outliving;
        report("a debugger outliving its Lua state, and a second debugger on one state", safe, "");
    }
    std::remove(path);
}

// Cheat Engine's vt* numbers (defines.lua) for memory records and scans, an
// Auto Assembler record reported as vtAutoAssembler, and a record's address
// expression kept in a table saved without a game (found by the 1.15.0 to
// 2.0 upgrade check).
void test_lua_ce_type_numbers() {
    printf("\n── Test: Lua: CE's value type numbers and address expressions ──\n");
    char path[] = "/tmp/ce-vt-XXXXXX.CT";
    const int fd = mkstemps(path, 3);
    if (fd >= 0) close(fd);
    ce::SimpleAddressList records;   // as wolfce-cli lua has; declared first: the engine's
    ce::LuaEngine lua;               // destructor still talks to its address list
    lua.setAddressList(&records);
    ce::markLuaUnsafeAllowed(lua.state());   // saveTable writes a file
    char script[2048];
    std::snprintf(script, sizeof script, R"lua(
        assert(vtAutoAssembler == 11 and vtPointer == 12 and vtCustom == 13 and vtGrouped == 14, 'vt numbers')
        assert(vtUnicodeString == 7 and vtWideString == 7, 'vtWideString')
        local al = getAddressList()
        local r = al.createMemoryRecord()
        r.Description = 'Gold'; r.Address = 'game.exe+1234'; r.Type = vtQword
        assert(r.Type == vtQword, 'qword ' .. r.Type)
        r.Type = vtPointer; assert(r.Type == vtPointer, 'pointer ' .. r.Type)
        local s = al.createMemoryRecord(); s.Description = 'Script'; s.Type = vtAutoAssembler
        s.Script = '[ENABLE]\n[DISABLE]\n'
        assert(s.Type == vtAutoAssembler, 'aa ' .. s.Type)
        assert(saveTable('%s'))
    )lua", path);
    std::string error = lua.execute(script);
    std::string saved;
    if (error.empty()) {
        std::ifstream in(path);
        saved.assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
    }
    std::remove(path);
    const bool ok = error.empty() && saved.find("<Address>game.exe+1234</Address>") != std::string::npos &&
                    saved.find("Auto Assembler Script") != std::string::npos;
    printf("  vtAutoAssembler, vtPointer, vtCustom, vtGrouped as CE numbers; an expression kept in a saved table: %s\n",
           ok ? "OK" : "FAILED");
    if (!ok) printf("    %s\n", error.c_str());
}

void test_lua_last_ce_functions() {
    printf("\n── Test: the last Cheat Engine Lua functions ──\n");
    // createRegion, registerBinUtil, getCEServerInterface, getCodeFilter,
    // getHotkeyHandlerThread, resetLuaState, and the structure form's
    // members that celua.txt writes at the start of a line.
    LuaEngine engine;
    const std::string error = engine.execute(R"lua(
local ok = {}
local r = createRegion(); r.addRectangle(0, 0, 10, 10); r.addPolygon({{20,0},{30,0},{20,10}})
ok.region = r.containsPoint(5, 5) and r.containsPoint(21, 2) and not r.containsPoint(15, 15) and r:containsPoint(5,5)
ok.binutil = registerBinUtil({Name = "arm", Architecture = "arm"}) == 1 and #getRegisteredBinUtils() == 1 and not pcall(registerBinUtil, {Name = "x"})
local s = getCEServerInterface(); ok.server = s.connected == false and type(s.getOptionList()) == "table" and select(2, s.enumFiles()) ~= nil and select(2, s.getFile("/x")) ~= nil
ok.codefilter = getCodeFilter().Count == 0 and getCodeFilter().isInList(0x1000) == false
local h = getHotkeyHandlerThread(); h.state = 2; ok.hotkeys = hotkeyHandlerState() == 2 and not pcall(function() h.state = 7 end); h.state = 0
myGlobal = 5; local oldPrint = print; print = function() end
local n = resetLuaState(); ok.reset = myGlobal == nil and print == oldPrint and n >= 2
local f = createStructureForm(0x1000, "g", nil); local c = f.addColumn(); c.focus(); local g = f.addGroup(); g.addColumns(); f.structChange()
ok.members = c.Focused and f.GroupCount == 2 and f.ColumnCount == 3
local all = true
for k, v in pairs(ok) do if not v then error("failed: " .. k) end all = all and v end
assert(all, "a check failed")
)lua");
    printf("  region, binutils, server interface, code filter, hotkey state, Lua state reset, structure form members: %s\n",
           error.empty() ? "OK" : "FAILED");
    if (!error.empty()) printf("    %s\n", error.c_str());
}

