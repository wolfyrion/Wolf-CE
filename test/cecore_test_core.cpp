#include "platform/linux/native_il2cpp.hpp"
// cecore_test: values, tables, agent tools, codecs, parsers, symbols and
// managed runtimes, clients of the remote protocols.
#include "core/app_update.hpp"
#include "core/whats_new.hpp"
#include "core/proton_patterns.hpp"
#include "core/table_search.hpp"
#include "core/cheat_creator.hpp"
#include "analysis/il2cpp_bridge.hpp"
#include "analysis/il2cpp_instances.hpp"
#include "analysis/il2cpp_object.hpp"
#include "core/table_updates.hpp"
#include "core/gamepad.hpp"
#include "core/overlay_text.hpp"
#include "core/wce_file.hpp"
#include "core/game_build.hpp"
#include "core/table_repair.hpp"
#include "core/update_proof.hpp"
#include "core/base_signatures.hpp"
#include "core/script_versions.hpp"
#include "core/sound.hpp"
#include "core/value_finder.hpp"
#include "core/signing.hpp"
#include "core/trainer_pack.hpp"
#include "core/trainer_export.hpp"
#include "core/table_share.hpp"
#include "core/table_catalog.hpp"
#include "platform/linux/game_detect.hpp"
#include "core/script_safety.hpp"
#include "platform/overlay_raster.hpp"
#include <linux/input.h>
#include "core/table_files.hpp"
#include "core/table_forms.hpp"
#include "analysis/python_reader.hpp"
#include "analysis/luajit_reader.hpp"
#include "core/rpgmaker_save.hpp"
#include "core/rgss_archive.hpp"
#include "core/gamemaker_data.hpp"
#include "core/json.hpp"
#include "scripting/lua_engine.hpp"
#include "platform/linux/wine_mono.hpp"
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
#include "core/bethesda_plugin.hpp"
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
#include "analysis/unity_player.hpp"
#include "analysis/appearance.hpp"
#include "analysis/look_changes.hpp"
#include "core/game_profile.hpp"
#include "core/crash_report.hpp"
#include "core/modding_guide.hpp"
#include "core/rom_patch.hpp"
#include "platform/linux/bios_emulators.hpp"
#include "core/gamemaker_values.hpp"
#include "analysis/re_engine.hpp"
#include "scripting/table_check.hpp"
#include "core/v8_values.hpp"
#include "platform/linux/jvm_attach.hpp"
#include "core/agent_tools.hpp"
#include "analysis/mono_dissector.hpp"
#include "core/simple_hook.hpp"
#include "core/log.hpp"
#include "core/target_profile.hpp"
#include "core/guest_view.hpp"
#include "core/console_ram.hpp"
#include "core/console_disasm.hpp"
#include "core/console_cheats.hpp"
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
#include <random>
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
#include <sys/resource.h>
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

void test_memory_access_problem() {
    printf("\n── Test: Unreadable target is reported, not scanned as empty ──\n");
    // Yama ptrace_scope >= 1 makes every read of a non-descendant fail with EPERM;
    // a scan must then say so instead of reporting zero results.
    struct DeniedProcessHandle : FakeProcessHandle {
        using FakeProcessHandle::FakeProcessHandle;
        Result<size_t> read(uintptr_t, void*, size_t) override {
            return std::unexpected(std::error_code(EPERM, std::system_category()));
        }
    };
    std::vector<uint8_t> data(64, 0x5a);
    FakeProcessHandle::Segment segment{{0x500000, data.size(), MemProt::ReadWrite, MemType::Private,
                                        MemState::Committed, ""}, data};
    FakeProcessHandle readable({segment}, {});
    DeniedProcessHandle denied({segment}, {});
    FakeProcessHandle empty({}, {});
    auto ok = ce::memoryAccessProblem(readable);
    auto problem = ce::memoryAccessProblem(denied);
    printf("  readable target -> no problem: %s\n", !ok ? "OK" : "FAILED");
    printf("  EPERM target -> explicit read error: %s (%s)\n",
           problem && problem->starts_with("read memory: ") ? "OK" : "FAILED",
           problem ? problem->c_str() : "none");
    printf("  no readable regions -> nothing to report: %s\n", !ce::memoryAccessProblem(empty) ? "OK" : "FAILED");
}

// The agent tools through the MCP server, against a real child process: the
// protocol handshake, tool listing, attach, scanning, write gating, freezing,
// and a saved table that loads back.
static volatile int g_agentHealth = 4711;
// A "console's" work RAM in the test's child, for the agents' emulator tools: 128 KiB as a SNES has.
static uint8_t g_agentWram[0x20000];
static volatile int32_t g_agentPair[2] = {40217, 95403};   // "health 40217 of 95403", next to each other

// The AI Assistant's conversation loop against a scripted model: both API
// formats, tool calls run in a real session, approval before changes, and
// errors that leave the conversation usable.
void test_agent_chat() {
    printf("\n── Test: AI Assistant conversation (scripted model) ──\n");
    int ready[2];
    if (pipe(ready) != 0) { printf("  pipe: FAILED\n"); return; }
    const pid_t child = fork();
    if (child == 0) {
        prctl(PR_SET_PDEATHSIG, SIGKILL);
        g_agentHealth = 4711;
        if (write(ready[1], "x", 1) != 1) _exit(1);
        for (;;) pause();
    }
    char byte = 0;
    if (read(ready[0], &byte, 1) != 1) printf("  child start: FAILED\n");
    close(ready[0]); close(ready[1]);
    char address[32];
    std::snprintf(address, sizeof address, "0x%lx", static_cast<unsigned long>(reinterpret_cast<uintptr_t>(&g_agentHealth)));
    const std::string pid = std::to_string(child);
    auto health = [&] {
        int32_t v = 0;
        (void)ce::os::LinuxProcessHandle(child).read(reinterpret_cast<uintptr_t>(&g_agentHealth), &v, sizeof v);
        return v;
    };

    // Anthropic: the model attaches, then asks to write; the user declines once, then allows.
    {
        ce::AgentSessionOptions options;
        options.allowWrites = true;
        ce::AgentSession session(options);
        std::vector<ce::ChatHttpRequest> seen;
        std::vector<std::string> replies = {
            R"({"content":[{"type":"tool_use","id":"t1","name":"attach","input":{"target":")" + pid + R"("}}],"stop_reason":"tool_use"})",
            R"({"content":[{"type":"text","text":"Setting health."},{"type":"tool_use","id":"t2","name":"write","input":{"address":")" +
                std::string(address) + R"(","type":"i32","value":"1234"}}],"stop_reason":"tool_use"})",
            R"({"content":[{"type":"text","text":"Left it as it was."}],"stop_reason":"end_turn"})",
            R"({"content":[{"type":"tool_use","id":"t3","name":"write","input":{"address":")" + std::string(address) +
                R"(","type":"i32","value":"1234"}}],"stop_reason":"tool_use"})",
            R"({"content":[{"type":"text","text":"Done."}],"stop_reason":"end_turn"})",
        };
        size_t next = 0;
        ce::AgentChat chat(session, {}, "sk-test", [&](const ce::ChatHttpRequest& request) {
            seen.push_back(request);
            return next < replies.size() ? ce::ChatHttpResponse{200, replies[next++], {}} : ce::ChatHttpResponse{500, "{}", {}};
        });
        std::vector<ce::ChatEvent> events;
        chat.setEventSink([&](const ce::ChatEvent& e) { events.push_back(e); });
        bool allow = false;
        int asked = 0;
        chat.setApprover([&](const std::string& tool, const ce::json::Value&) {
            if (tool == "attach") return true;   // the panel lets the opened process through
            ++asked;
            return tool == "write" && allow;
        });
        const bool first = chat.send("Set my health to 1234.");
        bool keyHeader = false, version = false;
        for (const auto& [name, value] : seen.front().headers) {
            keyHeader = keyHeader || (name == "x-api-key" && value == "sk-test");
            version = version || name == "anthropic-version";
        }
        printf("  Anthropic request: endpoint, key header, tools, model: %s\n",
               seen.front().url == "https://api.anthropic.com/v1/messages" && keyHeader && version &&
               seen.front().body.find("\"input_schema\"") != std::string::npos &&
               seen.front().body.find("claude-sonnet-5-5") != std::string::npos ? "OK" : "FAILED");
        printf("  tool results go back as tool_result blocks: %s\n",
               seen.size() >= 2 && seen[1].body.find("\"tool_result\"") != std::string::npos &&
               seen[1].body.find("\"tool_use_id\":\"t1\"") != std::string::npos ? "OK" : "FAILED");
        printf("  a declined change is not made and the model is told: %s\n",
               first && asked == 1 && health() == 4711 && seen.size() == 3 &&
               seen[2].body.find("declined") != std::string::npos ? "OK" : "FAILED");
        allow = true;
        const bool second = chat.send("Do it, I approve.");
        printf("  an approved change is made: %s (%d)\n", second && health() == 1234 ? "OK" : "FAILED", health());
        // A turn cut off after tool results: the next user text joins that user
        // turn, because Anthropic's turns must alternate.
        {
            std::vector<std::string> bodies;
            ce::AgentChat cut(session, {}, "k", [&](const ce::ChatHttpRequest& request) {
                bodies.push_back(request.body);
                return ce::ChatHttpResponse{200, R"({"content":[{"type":"tool_use","id":"t9","name":"target_info","input":{}}]})", {}};
            });
            cut.setMaxRounds(1);
            const bool stopped = !cut.send("Look around.");
            cut.send("Go on.");
            printf("  user and assistant turns alternate after a cut-off turn: %s\n",
                   stopped && bodies.size() == 2 &&
                   bodies[1].find("\"tool_use_id\":\"t9\"") < bodies[1].find("\"text\":\"Go on.\"") &&
                   bodies[1].find("\"role\":\"user\",\"content\":\"Go on.\"") == std::string::npos ? "OK" : "FAILED");
        }
        // An empty reply after tool results must not leave an empty assistant
        // turn behind (the API rejects every later request), and a failure after
        // tools ran keeps their results so the model knows what was done.
        {
            std::vector<std::string> bodies;
            std::vector<ce::ChatHttpResponse> answers = {
                {200, R"({"content":[{"type":"tool_use","id":"e1","name":"target_info","input":{}}]})", {}},
                {200, R"({"content":[],"stop_reason":"end_turn"})", {}},
                {200, R"({"content":[{"type":"tool_use","id":"e2","name":"target_info","input":{}}]})", {}},
                {529, R"({"type":"error","error":{"type":"overloaded_error","message":"Overloaded"}})", {}},
                {200, R"({"content":[{"type":"text","text":"ok"}]})", {}},
            };
            size_t at = 0;
            ce::AgentChat empty(session, {}, "k", [&](const ce::ChatHttpRequest& request) {
                bodies.push_back(request.body);
                return at < answers.size() ? answers[at++] : ce::ChatHttpResponse{500, "{}", {}};
            });
            const bool firstOk = empty.send("Look.");
            const bool overloaded = !empty.send("Again.");
            const bool resumed = empty.send("Go on.");
            printf("  an empty reply leaves no empty assistant turn: %s\n",
                   firstOk && bodies.size() >= 3 && bodies[2].find("\"content\":[]") == std::string::npos ? "OK" : "FAILED");
            printf("  a failure after tools ran keeps their results: %s\n",
                   overloaded && resumed && bodies.size() == 5 && bodies[4].find("\"tool_use_id\":\"e2\"") != std::string::npos ? "OK" : "FAILED");
        }
        bool sawCall = false, sawText = false;
        for (const auto& e : events) {
            sawCall = sawCall || (e.type == ce::ChatEvent::Type::ToolCall && e.tool == "attach");
            sawText = sawText || (e.type == ce::ChatEvent::Type::AssistantText && e.text == "Done.");
        }
        printf("  events report tool calls and replies: %s\n", sawCall && sawText ? "OK" : "FAILED");

        // A refused key: an error, and the conversation is as it was.
        ce::AgentChat refused(session, {}, "bad", [](const ce::ChatHttpRequest&) {
            return ce::ChatHttpResponse{401, R"({"type":"error","error":{"type":"authentication_error","message":"invalid x-api-key"}})", {}};
        });
        std::string error;
        refused.setEventSink([&](const ce::ChatEvent& e) { if (e.type == ce::ChatEvent::Type::Error) error = e.text; });
        const bool refusedSent = refused.send("hi");
        printf("  a refused key is reported: %s (%s)\n",
               !refusedSent && error.find("API key was refused") != std::string::npos &&
               error.find("invalid x-api-key") != std::string::npos && refused.messageCount() == 0 ? "OK" : "FAILED", error.c_str());
        ce::AgentChat offline(session, {}, "k", [](const ce::ChatHttpRequest&) { return ce::ChatHttpResponse{0, {}, "connection refused"}; });
        offline.setEventSink([&](const ce::ChatEvent& e) { if (e.type == ce::ChatEvent::Type::Error) error = e.text; });
        printf("  no connection is reported: %s\n", !offline.send("hi") && error.find("Could not reach") != std::string::npos ? "OK" : "FAILED");
    }

    // OpenAI-compatible: function calls with JSON-string arguments, role "tool" results.
    {
        ce::AgentSession session;
        ce::ChatProvider provider;
        provider.kind = ce::ChatProviderKind::OpenAiCompatible;
        provider.baseUrl = "http://localhost:11434/v1/";
        provider.model = "qwen3";
        std::vector<ce::ChatHttpRequest> seen;
        std::vector<std::string> replies = {
            R"({"choices":[{"message":{"role":"assistant","content":null,"tool_calls":[{"id":"c1","type":"function","function":{"name":"attach","arguments":"{\"target\":\")" +
                pid + R"(\"}"}}]},"finish_reason":"tool_calls"}]})",
            R"({"choices":[{"message":{"role":"assistant","content":"Attached."},"finish_reason":"stop"}]})",
        };
        size_t next = 0;
        ce::AgentChat chat(session, provider, "", [&](const ce::ChatHttpRequest& request) {
            seen.push_back(request);
            return next < replies.size() ? ce::ChatHttpResponse{200, replies[next++], {}} : ce::ChatHttpResponse{500, "{}", {}};
        });
        std::string reply;
        chat.setEventSink([&](const ce::ChatEvent& e) { if (e.type == ce::ChatEvent::Type::AssistantText) reply = e.text; });
        chat.setApprover([](const std::string& tool, const ce::json::Value&) { return tool == "attach"; });
        const bool ok = chat.send("Attach to my game.");
        bool auth = false;
        for (const auto& header : seen.front().headers) auth = auth || header.first == "authorization";
        printf("  OpenAI-compatible request: endpoint, functions, no key header without a key: %s\n",
               seen.front().url == "http://localhost:11434/v1/chat/completions" && !auth &&
               seen.front().body.find("\"parameters\"") != std::string::npos &&
               seen.front().body.find("\"role\":\"system\"") != std::string::npos ? "OK" : "FAILED");
        printf("  tool results go back as role tool messages: %s\n",
               ok && reply == "Attached." && seen.size() == 2 &&
               seen[1].body.find("\"role\":\"tool\",\"tool_call_id\":\"c1\"") != std::string::npos ? "OK" : "FAILED");
        // Some local servers send the arguments as an object, not a JSON string.
        std::vector<std::string> bodies;
        bool first = true;
        ce::AgentChat objects(session, provider, "", [&](const ce::ChatHttpRequest& request) {
            bodies.push_back(request.body);
            if (!first) return ce::ChatHttpResponse{200, R"({"choices":[{"message":{"role":"assistant","content":"ok"}}]})", {}};
            first = false;
            return ce::ChatHttpResponse{200, R"({"choices":[{"message":{"role":"assistant","content":null,"tool_calls":[{"id":"o1","type":"function","function":{"name":"read","arguments":{"address":")" +
                std::string(address) + R"(","type":"i32"}}}]}}]})", {}};
        });
        printf("  object arguments are accepted: %s\n",
               objects.send("Read it.") && bodies.size() == 2 && bodies[1].find("arguments are not") == std::string::npos &&
               bodies[1].find(std::to_string(health())) != std::string::npos ? "OK" : "FAILED");
        // A tool call without a function gets no result, so it must not stay in
        // the conversation: the server would reject every later request.
        bodies.clear();
        bool firstCall = true;
        ce::AgentChat broken(session, provider, "", [&](const ce::ChatHttpRequest& request) {
            bodies.push_back(request.body);
            if (!firstCall) return ce::ChatHttpResponse{200, R"({"choices":[{"message":{"role":"assistant","content":"ok"}}]})", {}};
            firstCall = false;
            return ce::ChatHttpResponse{200, R"({"choices":[{"message":{"role":"assistant","content":null,"tool_calls":[{"id":"x1","type":"function"},)"
                R"({"id":"x2","type":"function","function":{"name":"target_info","arguments":"{}"}}]}}]})", {}};
        });
        printf("  tool calls without a function are dropped: %s\n",
               broken.send("Look.") && bodies.size() == 2 && bodies[1].find("\"x1\"") == std::string::npos &&
               bodies[1].find("\"tool_call_id\":\"x2\"") != std::string::npos ? "OK" : "FAILED");
    }
    // At most 16 tool calls run from one reply; every call still gets a result.
    {
        ce::AgentSession session;
        std::string many = R"({"content":[)";
        for (int i = 0; i < 18; ++i) many += std::string(i ? "," : "") + R"({"type":"tool_use","id":"m)" + std::to_string(i) + R"(","name":"target_info","input":{}})";
        many += "]}";
        std::vector<std::string> bodies;
        ce::AgentChat chat(session, {}, "k", [&](const ce::ChatHttpRequest& request) {
            bodies.push_back(request.body);
            return ce::ChatHttpResponse{200, bodies.size() == 1 ? many : R"({"content":[{"type":"text","text":"ok"}]})", {}};
        });
        int ran = 0;
        chat.setEventSink([&](const ce::ChatEvent& e) { if (e.type == ce::ChatEvent::Type::ToolCall) ++ran; });
        size_t results = 0, refused = 0;
        const bool ok = chat.send("Look a lot.");
        if (bodies.size() == 2)
            for (size_t at = 0; (at = bodies[1].find("\"tool_result\"", at)) != std::string::npos; ++at) ++results;
        if (bodies.size() == 2)
            for (size_t at = 0; (at = bodies[1].find("only 16 tool calls", at)) != std::string::npos; ++at) ++refused;
        printf("  at most 16 tool calls run per reply: %s (%d ran, %zu results, %zu refused)\n",
               ok && ran == 16 && results == 18 && refused == 2 ? "OK" : "FAILED", ran, results, refused);
        std::string error;
        ce::AgentChat huge(session, {}, "k", [](const ce::ChatHttpRequest&) {
            ce::ChatHttpResponse response{200, "{}", {}};
            response.truncated = true;
            return response;
        });
        huge.setEventSink([&](const ce::ChatEvent& e) { if (e.type == ce::ChatEvent::Type::Error) error = e.text; });
        printf("  a reply that is too large is refused: %s\n",
               !huge.send("hi") && error.find("larger than 16 MiB") != std::string::npos && huge.messageCount() == 0 ? "OK" : "FAILED");
    }
    printf("  changes that need approval: %s\n",
           ce::AgentChat::needsApproval("write", ce::json::Value::object()) &&
           ce::AgentChat::needsApproval("aa_enable", ce::json::Value::object()) &&
           ce::AgentChat::needsApproval("aa_disable", ce::json::Value::object()) &&
           ce::AgentChat::needsApproval("find_accessed_addresses", ce::json::Value::object()) &&
           ce::AgentChat::needsApproval("save_table", ce::json::Value::object()) &&
           ce::AgentChat::needsApproval("console_write", ce::json::Value::object()) &&
           ce::AgentChat::needsApproval("console_cheat", ce::json::Value::object().set("apply", ce::json::Value::boolean(true))) &&
           !ce::AgentChat::needsApproval("console_cheat", ce::json::Value::object()) &&
           ce::AgentChat::needsApproval("console_ram", ce::json::Value::object()) &&
           !ce::AgentChat::needsApproval("console_ram", ce::json::Value::object().set("console", ce::json::Value::string("SNES"))) &&
           !ce::AgentChat::needsApproval("console_scan", ce::json::Value::object()) &&
           !ce::AgentChat::needsApproval("console_read", ce::json::Value::object()) &&
           ce::AgentChat::needsApproval("attach", ce::json::Value::object()) &&
           ce::AgentChat::needsApproval("set_frozen", ce::json::Value::object().set("frozen", ce::json::Value::boolean(true))) &&
           !ce::AgentChat::needsApproval("set_frozen", ce::json::Value::object().set("frozen", ce::json::Value::boolean(false))) &&
           !ce::AgentChat::needsApproval("first_scan", ce::json::Value::object()) ? "OK" : "FAILED");
    kill(child, SIGKILL);
    waitpid(child, nullptr, 0);
}

// A discarded scan removes its directory; the CLI keeps the ones it prints.
void test_scan_directory_cleanup() {
    printf("\n── Test: Scan results clean up after themselves ──\n");
    static volatile int32_t values[64];
    for (int i = 0; i < 64; ++i) values[i] = 0x5eed0000 + (i % 3);
    LinuxProcessHandle proc(getpid());
    MemoryScanner scanner(1);
    ScanConfig config;
    config.valueType = ValueType::Int32;
    config.compareType = ScanCompare::Exact;
    config.intValue = 0x5eed0001;
    config.startAddress = reinterpret_cast<uintptr_t>(values);
    config.stopAddress = config.startAddress + sizeof values - 1;
    std::filesystem::path firstDir, nextDir, keptDir;
    {
        ScanResult first = scanner.firstScan(proc, config);
        firstDir = first.directory().parent_path();
        ScanResult next = scanner.nextScan(proc, config, first);
        nextDir = next.directory().parent_path();
        printf("  results exist while in use: %s\n",
               std::filesystem::exists(firstDir) && std::filesystem::exists(nextDir) && next.count() == 21 ? "OK" : "FAILED");
        ScanResult kept = scanner.firstScan(proc, config);
        kept.keepFiles();
        keptDir = kept.directory().parent_path();
    }
    printf("  discarded results remove their directories: %s\n",
           !std::filesystem::exists(firstDir) && !std::filesystem::exists(nextDir) ? "OK" : "FAILED");
    printf("  keepFiles leaves them for a later scan: %s\n", std::filesystem::exists(keptDir) ? "OK" : "FAILED");
    std::filesystem::remove_all(keptDir);
}

// Values that do not fit the type, float steps and an unaligned From address.
void test_scan_review_fixes() {
    printf("\n── Test: Scan values, float steps and From alignment ──\n");
    {
        // A grouped search in a process with 64 GiB reserved and two touched
        // pages reads those pages (and one more on each side), not the 64 GiB.
        static constexpr uintptr_t base = 0x10000000000;
        static constexpr size_t size = size_t(64) << 30;
        struct Sparse final : FakeProcessHandle {
            Sparse() : FakeProcessHandle({}, {}) {}
            std::map<uintptr_t, int32_t> values;
            size_t bytesRead = 0;
            std::vector<MemoryRegion> queryRegions() override {
                MemoryRegion r; r.base = base; r.size = size; r.state = MemState::Committed;
                r.protection = MemProt::ReadWrite; r.type = MemType::Private;
                return {r};
            }
            std::vector<std::pair<uintptr_t, uintptr_t>> residentRanges(uintptr_t, size_t) override {
                return {{base + 0x5000, base + 0x6000}, {base + 0x9000, base + 0xA000}};
            }
            Result<size_t> read(uintptr_t address, void* buffer, size_t count) override {
                if (address < base || address - base >= size) return std::unexpected(std::make_error_code(std::errc::bad_address));
                bytesRead += count;
                if (bytesRead > (size_t(256) << 20)) return std::unexpected(std::make_error_code(std::errc::io_error));
                std::memset(buffer, 0, count);
                for (const auto& [at, value] : values)
                    if (at >= address && at + 4 <= address + count) std::memcpy(static_cast<uint8_t*>(buffer) + (at - address), &value, 4);
                return count;
            }
        } sparse;
        sparse.values[base + 0x5ffc] = 40217;                                    // its pair is the zero in the untouched page after
        sparse.values[base + 0x9000] = 777;                                      // its pair is the zero in the untouched page before
        sparse.values[base + 0x9010] = 7; sparse.values[base + 0x9014] = 95403;
        MemoryScanner one(1);
        auto found = [&](const char* expression) {
            ScanConfig c;
            c.valueType = ValueType::Grouped;
            c.compareType = ScanCompare::Exact;
            c.alignment = 4;
            if (!c.parseGrouped(expression)) return std::vector<uintptr_t>{};
            ScanResult r = one.firstScan(sparse, c);
            std::vector<uintptr_t> out;
            for (size_t i = 0; i < r.count(); ++i) out.push_back(r.address(i));
            return out;
        };
        const bool inside = found("i32:7@0;i32:95403@4") == std::vector<uintptr_t>{base + 0x9010};
        const bool after = found("i32:40217@0;i32:0@4") == std::vector<uintptr_t>{base + 0x5ffc};
        const bool before = found("i32:0@0;i32:777@4") == std::vector<uintptr_t>{base + 0x8ffc};
        printf("  a grouped search skips untouched memory and still finds pairs at its edges: %s (%zu KiB read)\n",
               inside && after && before && sparse.bytesRead < (size_t(16) << 20) ? "OK" : "FAILED", sparse.bytesRead >> 10);
    }
    alignas(16) static volatile int32_t ints[16];
    for (auto& v : ints) v = 0;
    ints[4] = 0x13572468;
    LinuxProcessHandle proc(getpid());
    MemoryScanner scanner(1);
    ScanConfig config;
    config.valueType = ValueType::Byte;
    config.compareType = ScanCompare::Exact;
    config.intValue = 300;   // cast to a byte this was 44
    config.startAddress = reinterpret_cast<uintptr_t>(ints);
    config.stopAddress = config.startAddress + sizeof ints - 1;
    auto refused = [&](const ScanConfig& c) {
        try { (void)scanner.firstScan(proc, c); } catch (const std::invalid_argument&) { return true; }
        return false;
    };
    ScanConfig between = config;
    between.compareType = ScanCompare::Between;
    between.intValue = -5;
    between.intValue2 = 5;
    ScanConfig bigger = config;
    bigger.valueType = ValueType::Int16;
    bigger.compareType = ScanCompare::Greater;
    bigger.intValue = 40000;
    ScanConfig unsignedExact = config;
    unsignedExact.valueType = ValueType::Int16;
    unsignedExact.intValue = 40000;   // the unsigned reading of the same bits is fine
    printf("  values that do not fit the type are refused: %s\n",
           refused(config) && refused(between) && refused(bigger) && !refused(unsignedExact) ? "OK" : "FAILED");

    config.valueType = ValueType::Int32;
    config.intValue = 0x13572468;
    config.alignment = 4;
    config.startAddress = reinterpret_cast<uintptr_t>(ints) + 2;   // off the grid
    ScanResult aligned = scanner.firstScan(proc, config);
    printf("  an unaligned From address keeps the alignment grid: %s\n",
           aligned.count() == 1 && aligned.address(0) == reinterpret_cast<uintptr_t>(&ints[4]) ? "OK" : "FAILED");

    alignas(16) static volatile float health[4] = {100.0f, 0, 0, 0};
    ScanConfig floats;
    floats.valueType = ValueType::Float;
    floats.compareType = ScanCompare::Unknown;
    floats.alignment = 4;
    floats.startAddress = reinterpret_cast<uintptr_t>(health);
    floats.stopAddress = floats.startAddress + sizeof health - 1;
    ScanResult before = scanner.firstScan(proc, floats);
    health[0] = 100.0f + 0.1f;   // stored as 100.0999985
    floats.compareType = ScanCompare::IncreasedBy;
    floats.floatValue = 0.1;
    ScanResult after = scanner.nextScan(proc, floats, before);
    printf("  float increased by 0.1 from 100 is found: %s\n",
           after.count() == 1 && after.address(0) == reinterpret_cast<uintptr_t>(&health[0]) ? "OK" : "FAILED");
}

// Two game objects and the pointer that picks one: the agent's pointer records
// must follow the pointer when the game switches objects.
static int32_t g_agentObjects[2][4] = {{1, 5, 40, 9}, {2, 5, 40, 9}};
static int32_t* volatile g_agentPointer = g_agentObjects[0];
static uintptr_t g_agentChain[2];   // a two-level pointer path to g_agentObjects[0][3]
void test_agent_mcp() {
    printf("\n── Test: Agent tools over MCP ──\n");
    g_agentChain[0] = reinterpret_cast<uintptr_t>(&g_agentChain[1]);
    g_agentChain[1] = reinterpret_cast<uintptr_t>(&g_agentObjects[0][3]);
    {
        // JSON text is UTF-8: raw bytes from game memory must not break it.
        const std::string escaped = ce::json::escape(std::string("ok \xc3\xa9 \xff \xe2\x82 \xed\xa0\x80 end"));
        printf("  JSON output replaces invalid UTF-8: %s (%s)\n",
               escaped == "ok \xc3\xa9 \\ufffd \\ufffd\\ufffd \\ufffd\\ufffd\\ufffd end" ? "OK" : "FAILED", escaped.c_str());
    }
    int ready[2];
    if (pipe(ready) != 0) { printf("  pipe: FAILED\n"); return; }
    const pid_t child = fork();
    if (child == 0) {
        prctl(PR_SET_PDEATHSIG, SIGKILL);
        g_agentHealth = 4711;
        if (write(ready[1], "x", 1) != 1) _exit(1);
        for (;;) pause();
    }
    char byte = 0;
    if (read(ready[0], &byte, 1) != 1) { printf("  child start: FAILED\n"); }
    close(ready[0]); close(ready[1]);
    auto rpc = [](ce::AgentSession& session, int id, const std::string& method, const std::string& params) {
        const std::string line = "{\"jsonrpc\":\"2.0\",\"id\":" + std::to_string(id) + ",\"method\":\"" + method +
                                 "\",\"params\":" + params + "}";
        ce::json::Value reply;
        ce::json::parse(ce::handleMcpMessage(line, session, "test"), reply);
        return reply;
    };
    // Call a tool and return its result object (the text content, parsed).
    auto tool = [&](ce::AgentSession& session, const std::string& name, const std::string& arguments, bool* isError = nullptr) {
        auto reply = rpc(session, 9, "tools/call", "{\"name\":\"" + name + "\",\"arguments\":" + arguments + "}");
        ce::json::Value content;
        const ce::json::Value* result = reply.get("result");
        if (isError) *isError = result && result->getBool("isError").value_or(true);
        if (result && result->get("content") && !result->get("content")->arrayValue.empty())
            ce::json::parse(result->get("content")->arrayValue[0].getString("text").value_or(""), content);
        return content;
    };
    const std::string pid = std::to_string(child);
    const uintptr_t address = reinterpret_cast<uintptr_t>(&g_agentHealth);
    char hexAddress[32];
    std::snprintf(hexAddress, sizeof hexAddress, "0x%lx", static_cast<unsigned long>(address));
    {
        ce::AgentSession readOnly;
        auto init = rpc(readOnly, 1, "initialize", "{\"protocolVersion\":\"2025-06-18\"}");
        const auto* initResult = init.get("result");
        printf("  initialize negotiates the protocol: %s\n",
               initResult && initResult->getString("protocolVersion") == "2025-06-18" ? "OK" : "FAILED");
        auto list = rpc(readOnly, 2, "tools/list", "{}");
        bool hasScan = false;
        if (const auto* r = list.get("result"); r && r->get("tools"))
            for (const auto& t : r->get("tools")->arrayValue) hasScan = hasScan || t.getString("name") == "first_scan";
        printf("  tools/list includes first_scan: %s\n", hasScan ? "OK" : "FAILED");
        printf("  notifications get no reply: %s\n",
               ce::handleMcpMessage("{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}", readOnly, "t").empty() ? "OK" : "FAILED");
        auto unknown = rpc(readOnly, 3, "nope", "{}");
        printf("  unknown method -> error -32601: %s\n",
               unknown.get("error") && unknown.get("error")->getInt("code") == -32601 ? "OK" : "FAILED");
        {
            // A line over the 4 MiB cap is refused whole; the next message is still read.
            std::istringstream in(std::string((4u << 20) + 1, 'x') + "\n{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"ping\"}\n");
            std::ostringstream out;
            ce::runMcpServer(in, out, readOnly, "test");
            const std::string text = out.str();
            const size_t newline = text.find('\n');
            ce::json::Value refusedLong, pong;
            const bool parsed = newline != std::string::npos && ce::json::parse(text.substr(0, newline), refusedLong) &&
                                ce::json::parse(text.substr(newline + 1), pong);
            printf("  an over-long MCP message gets -32600 and the next one an answer: %s\n",
                   parsed && refusedLong.get("error") && refusedLong.get("error")->getInt("code") == -32600 &&
                   pong.getInt("id") == 5 && pong.get("result") ? "OK" : "FAILED");
        }
        bool error = false;
        tool(readOnly, "first_scan", "{\"type\":\"i32\",\"value\":\"4711\"}", &error);
        printf("  tools need an attached process: %s\n", error ? "OK" : "FAILED");
        auto attached = tool(readOnly, "attach", "{\"target\":\"" + pid + "\"}", &error);
        printf("  attach by PID: %s\n", !error && attached.getInt("pid") == child ? "OK" : "FAILED");
        {
            // Two numbers shown together are found as one place, in either order.
            char pairAt[32];
            std::snprintf(pairAt, sizeof pairAt, "0x%lx", static_cast<unsigned long>(reinterpret_cast<uintptr_t>(&g_agentPair[0])));
            auto holds = [&](const ce::json::Value& r) {
                const auto* list = r.get("candidates");
                if (!list) return false;
                for (const auto& c : list->arrayValue) if (c.getString("address") == std::string(pairAt)) return true;
                return false;
            };
            auto together = tool(readOnly, "find_together", "{\"values\":\"40217 95403\"}", &error);
            const bool forward = !error && together.getInt("count").value_or(0) >= 1 && holds(together) && !together.get("reversed");
            auto swapped = tool(readOnly, "find_together", "{\"values\":\"95403, 40217\"}", &error);
            const bool backward = !error && swapped.getInt("count").value_or(0) >= 1 && holds(swapped) && swapped.getBool("reversed") == true;
            auto apart = tool(readOnly, "find_together", "{\"values\":\"40217 123456789\"}", &error);
            const bool none = !error && apart.getInt("count") == 0;
            tool(readOnly, "find_together", "{\"values\":\"40217\"}", &error);
            printf("  find_together finds two numbers kept side by side, in either order: %s\n",
                   forward && backward && none && error ? "OK" : "FAILED");
        }
        // A JSON number is a decimal address; the expression parser alone would read it as hex.
        auto byNumber = tool(readOnly, "read", "{\"address\":" + std::to_string(reinterpret_cast<uintptr_t>(&g_agentHealth)) +
                                               ",\"type\":\"i32\"}", &error);
        printf("  an address given as a JSON number is decimal: %s\n",
               !error && byNumber.getString("value") == "4711" ? "OK" : "FAILED");
        tool(readOnly, "first_scan", "{\"type\":\"string\",\"compare\":\"greater\",\"value\":\"abc\"}", &error);
        printf("  string scans refuse compares they cannot do: %s\n", error ? "OK" : "FAILED");
        tool(readOnly, "attach", "{\"target\":\"4294968296\"}", &error);
        printf("  attach refuses a PID out of range: %s\n", error ? "OK" : "FAILED");
        auto scan = tool(readOnly, "first_scan", "{\"type\":\"i32\",\"value\":\"4711\"}", &error);
        printf("  first_scan reports matches: %s (count %lld)\n", !error && scan.getInt("count").value_or(0) >= 1 ? "OK" : "FAILED",
               static_cast<long long>(scan.getInt("count").value_or(-1)));
        // Narrow like an agent does: the value changes in the game, then next_scan.
        // (A sanitizer build holds many stray copies of the first value.)
        {
            ce::os::LinuxProcessHandle process(child);
            const int32_t changed = 0x1d3c5b7;
            (void)process.write(address, &changed, sizeof changed);
        }
        auto narrowed = tool(readOnly, "next_scan", "{\"compare\":\"exact\",\"value\":\"30655927\"}", &error);
        bool found = false;
        if (const auto* candidates = narrowed.get("candidates"))
            for (const auto& c : candidates->arrayValue) found = found || c.getString("address") == hexAddress;
        printf("  next_scan narrows to the value: %s (count %lld)\n", !error && found ? "OK" : "FAILED",
               static_cast<long long>(narrowed.getInt("count").value_or(-1)));
        auto undone = tool(readOnly, "undo_scan", "{}", &error);
        printf("  undo_scan restores the first results: %s\n",
               !error && undone.getInt("count") == scan.getInt("count") ? "OK" : "FAILED");
        tool(readOnly, "write", "{\"address\":\"" + std::string(hexAddress) + "\",\"type\":\"i32\",\"value\":\"1\"}", &error);
        printf("  write is refused without --allow-writes: %s\n", error ? "OK" : "FAILED");
        {
            // Both change the game's code: restoring a script, or a breakpoint.
            bool disableRefused = false, watchRefused = false;
            auto disabled = tool(readOnly, "aa_disable", "{\"id\":1}", &disableRefused);
            auto watched = tool(readOnly, "find_accessed_addresses", "{\"address\":\"" + std::string(hexAddress) + "\"}", &watchRefused);
            printf("  aa_disable and find_accessed_addresses need --allow-writes: %s\n",
                   disableRefused && watchRefused &&
                   disabled.getString("error").value_or("").find("--allow-writes") != std::string::npos &&
                   watched.getString("error").value_or("").find("--allow-writes") != std::string::npos ? "OK" : "FAILED");
        }
        // Unknown value that changes by a known amount.
        {
            ce::os::LinuxProcessHandle process(child);
            const int32_t start = 0x2468ace;
            (void)process.write(address, &start, sizeof start);
            tool(readOnly, "first_scan", "{\"type\":\"i32\",\"value\":\"38177486\"}", &error);
            const int32_t raised = start + 7;
            (void)process.write(address, &raised, sizeof raised);
        }
        auto by = tool(readOnly, "next_scan", "{\"compare\":\"increased_by\",\"value\":\"7\"}", &error);
        bool foundBy = false;
        if (const auto* candidates = by.get("candidates"))
            for (const auto& c : candidates->arrayValue) foundBy = foundBy || c.getString("address") == hexAddress;
        printf("  next_scan increased_by finds the value: %s\n", !error && foundBy ? "OK" : "FAILED");
        tool(readOnly, "first_scan", "{\"type\":\"i32\",\"compare\":\"increased_by\",\"value\":\"7\"}", &error);
        printf("  increased_by needs an earlier scan: %s\n", error ? "OK" : "FAILED");
        char objects[2][32];
        for (int i = 0; i < 2; ++i)
            std::snprintf(objects[i], sizeof objects[i], "0x%lx", static_cast<unsigned long>(reinterpret_cast<uintptr_t>(g_agentObjects[i])));
        auto compared = tool(readOnly, "compare_structures", std::string("{\"group1\":[\"") + objects[0] + "\"],\"group2\":[\"" +
                             objects[1] + "\"],\"size\":16}", &error);
        const auto* differs = compared.get("differs_between_groups");
        printf("  compare_structures finds the field that differs: %s\n",
               !error && differs && differs->arrayValue.size() == 1 && differs->arrayValue[0].stringValue == "0x0" ? "OK" : "FAILED");
        // The table and script checks, read only.
        {
            ce::CheatTable t;
            ce::CheatEntry ok, gone;
            ok.id = 1; ok.description = "Finds its code"; ok.autoAsmScript = "[ENABLE]\naobscanmodule(a,cecore_test,7F 45 4C 46)\n";
            gone.id = 2; gone.description = "Lost after an update";
            gone.autoAsmScript = "[ENABLE]\naobscanmodule(b,cecore_test,DE AD BE EF 13 57 9B DF 02 46 8A CE)\n";
            t.entries = {ok, gone};
            const std::string path = "/tmp/wolfce_agent_check_" + std::to_string(getpid()) + ".CT";
            t.save(path);
            auto checked = tool(readOnly, "check_table_in_game", "{\"path\":\"" + path + "\"}", &error);
            std::remove(path.c_str());
            const auto* broken = checked.get("broken_cheats");
            printf("  check_table_in_game names the cheat an update broke: %s\n",
                   !error && broken && broken->arrayValue.size() == 1 && broken->arrayValue[0].stringValue == "Lost after an update" &&
                   checked.getInt("found").value_or(0) == 1 &&
                   checked.getInt("repairable_cheats").value_or(-1) == 0 /* a made-up pattern: nothing is near it */ ? "OK" : "FAILED");
            auto safety = tool(readOnly, "check_script_safety",
                               "{\"script\":\"[ENABLE]\\nlabel(code)\\nlabel(return)\\nnewmem:\\n  mov [x],rax\\n  jmp return\\n"
                               "code:\\n  mov rax,[rax]\\n  jmp return\\n\"}", &error);
            printf("  check_script_safety finds skipped game code: %s\n",
                   !error && safety.getBool("safe") == false && safety.get("warnings") && safety.get("warnings")->arrayValue.size() == 1 ? "OK" : "FAILED");
            // review_table_for_sharing: a clean table, and one whose Lua starts a program.
            {
                const std::string sharePath = "/tmp/wolfce_agent_share_" + std::to_string(getpid()) + ".CT";
                ce::CheatTable plain;
                ce::CheatEntry hp; hp.id = 1; hp.description = "Health"; hp.addressString = "game+10";
                plain.entries = {hp};
                plain.save(sharePath);
                auto cleanReview = tool(readOnly, "review_table_for_sharing", "{\"path\":\"" + sharePath + "\"}", &error);
                const bool cleanOk = !error && cleanReview.getBool("clean") == true && cleanReview.getInt("cheats").value_or(0) == 1;
                plain.luaScript = "shellExecute('x')";
                plain.save(sharePath);
                auto heldReview = tool(readOnly, "review_table_for_sharing", "{\"path\":\"" + sharePath + "\"}", &error);
                std::remove(sharePath.c_str());
                const auto* found = heldReview.get("findings");
                printf("  review_table_for_sharing: a clean table, and one held for starting a program: %s\n",
                       cleanOk && !error && heldReview.getBool("clean") == false && found && found->arrayValue.size() == 1 &&
                       found->arrayValue[0].getString("kind").value_or("") == "shell" ? "OK" : "FAILED");
            }
            // check_trainer: a .wce trainer, and a file that is no trainer at all.
            const std::string wcePath = "/tmp/wolfce_agent_trainer_" + std::to_string(getpid()) + ".wce";
            ce::CheatTable tt;
            ce::CheatEntry te; te.id = 1; te.description = "Health"; te.addressString = "10"; te.type = ce::ValueType::Int32; te.value = "1";
            tt.entries = {te};
            ce::TrainerOptions to; to.title = "Game"; to.cheats = {1}; to.programs = {"game.exe"};
            ce::saveTrainer(wcePath, ce::makeTrainer(tt, {}, to), nullptr);
            bool trainerError = false, otherError = false;
            auto wceCheck = tool(readOnly, "check_trainer", "{\"path\":\"" + wcePath + "\"}", &trainerError);
            auto notOne = tool(readOnly, "check_trainer", "{\"path\":\"/etc/hostname\"}", &otherError);
            std::remove(wcePath.c_str());
            const auto* kind = wceCheck.get("kind");
            const auto* other = notOne.get("kind");
            printf("  check_trainer reads a .wce trainer (not signed) and tells a file that is no trainer: %s\n",
                   !trainerError && kind && kind->stringValue == "wce" && wceCheck.getBool("trainer") == true &&
                   wceCheck.getBool("signed") == false && (otherError || (other && other->stringValue == "not a trainer")) ? "OK" : "FAILED");
        }
    }
    {
        ce::AgentSessionOptions options;
        options.allowWrites = true;
        options.freezeIntervalMs = 20;
        ce::AgentSession session(options);
        bool error = false;
        tool(session, "attach", "{\"target\":\"" + pid + "\"}", &error);
        auto written = tool(session, "write", "{\"address\":\"" + std::string(hexAddress) + "\",\"type\":\"i32\",\"value\":\"999\"}", &error);
        printf("  write changes the value: %s\n", !error && written.getString("value_now") == "999" ? "OK" : "FAILED");
        tool(session, "add_record", "{\"address\":\"" + std::string(hexAddress) + "\",\"type\":\"i32\",\"description\":\"Health\"}", &error);
        tool(session, "set_frozen", "{\"index\":0,\"frozen\":true,\"value\":\"500\"}", &error);
        // Something else changes the value; the freeze puts it back.
        ce::os::LinuxProcessHandle process(child);
        const int32_t other = 7;
        (void)process.write(address, &other, sizeof other);
        usleep(150000);
        int32_t now = 0;
        (void)process.read(address, &now, sizeof now);
        printf("  set_frozen keeps the value: %s (%d)\n", !error && now == 500 ? "OK" : "FAILED", now);
        const std::string path = (std::filesystem::temp_directory_path() / ("ce-agent-" + pid + ".CT")).string();
        std::filesystem::remove(path);
        auto saved = tool(session, "save_table", "{\"path\":\"" + path + "\"}", &error);
        ce::CheatTable table;
        const bool loaded = !error && table.loadAuto(path);
        printf("  save_table writes a loadable .CT: %s\n",
               loaded && table.entries.size() == 1 && table.entries[0].description == "Health" ? "OK" : "FAILED");
        tool(session, "save_table", "{\"path\":\"" + path + "\"}", &error);
        printf("  save_table will not overwrite by default: %s\n", error ? "OK" : "FAILED");
        // Without --allow-writes it saves a new file but replaces none.
        session.setAllowWrites(false);
        tool(session, "save_table", "{\"path\":\"" + path + "\",\"overwrite\":true}", &error);
        const bool refusedReplace = error;
        session.setAllowWrites(true);
        tool(session, "save_table", "{\"path\":\"" + path + "\",\"overwrite\":true}", &error);
        printf("  save_table replaces a file only with writes enabled: %s\n", refusedReplace && !error ? "OK" : "FAILED");
        tool(session, "save_table", "{\"path\":\"/tmp/x.sh\"}", &error);
        printf("  save_table only writes .CT or .json: %s\n", error ? "OK" : "FAILED");
        tool(session, "save_table", "{\"path\":\"/tmp/ce-agent-nul.sh\\u0000.json\",\"overwrite\":true}", &error);
        printf("  save_table refuses a NUL in the path: %s\n",
               error && !std::filesystem::exists("/tmp/ce-agent-nul.sh") ? "OK" : "FAILED");
        // Library loads, threads and file reads would happen for real even in
        // the dry run, so agent scripts may not use them, also when a {comment}
        // splits the name from its arguments or the internal form is written.
        bool refusedAll = true;
        for (const char* directive : {"loadlibrary(/tmp/x.so)", "LoadBinary(0,/etc/passwd)", "include(/etc/passwd)",
                                      "createthread(0)", "CREATETHREADANDWAIT(0)", "loadlibrary{}(/tmp/x.so)",
                                      "include{ x }(/etc/passwd)", "createthread{}(0)", "__LOADLIBRARY__:/tmp/x.so",
                                      "{$ccode}int x;{$endccode}"}) {
            auto checked = tool(session, "aa_check", std::string("{\"script\":\"[ENABLE]\\n") + directive + "\\n[DISABLE]\\n\"}", &error);
            const std::string message = checked.getString("error").value_or("");
            refusedAll = refusedAll && error && message.find("is not allowed") != std::string::npos &&
                         message.find("root:") == std::string::npos;
        }
        printf("  agent scripts cannot load files or start threads: %s\n", refusedAll ? "OK" : "FAILED");
        std::filesystem::remove(path);

        // A pointer record keeps following the pointer, frozen or not.
        char pointerPath[64];
        std::snprintf(pointerPath, sizeof pointerPath, "[0x%lx]+8",
                      static_cast<unsigned long>(reinterpret_cast<uintptr_t>(&g_agentPointer)));
        auto pointerRecord = tool(session, "add_record", std::string("{\"address\":\"") + pointerPath +
                                  "\",\"type\":\"i32\",\"description\":\"Moving value\"}", &error);
        printf("  add_record keeps a pointer path: %s\n",
               !error && pointerRecord.getBool("follows_pointer").value_or(false) ? "OK" : "FAILED");
        tool(session, "set_frozen", "{\"index\":1,\"frozen\":true,\"value\":\"321\"}", &error);
        int32_t* const moved = g_agentObjects[1];
        (void)process.write(reinterpret_cast<uintptr_t>(&g_agentPointer), &moved, sizeof moved);
        usleep(150000);
        int32_t followed = 0;
        (void)process.read(reinterpret_cast<uintptr_t>(&g_agentObjects[1][2]), &followed, sizeof followed);
        printf("  a frozen pointer record follows the pointer: %s (%d)\n", !error && followed == 321 ? "OK" : "FAILED", followed);
        std::filesystem::remove(path);
        tool(session, "save_table", "{\"path\":\"" + path + "\"}", &error);
        ce::CheatTable pointerTable;
        const bool pointerLoaded = !error && pointerTable.loadAuto(path);
        printf("  save_table stores the pointer as base and offsets: %s\n",
               pointerLoaded && pointerTable.entries.size() == 2 && pointerTable.entries[1].offsets == std::vector<int64_t>{8}
                   ? "OK" : "FAILED");
        std::filesystem::remove(path);

        {
            // repair_pointer: a path whose base moved by 0x80 finds the right
            // slot again when given the value the game shows (321, frozen above).
            std::string module;
            uintptr_t moduleBase = 0;
            std::ifstream maps("/proc/self/maps");
            const std::string self = std::filesystem::read_symlink("/proc/self/exe").string();
            for (std::string line; std::getline(maps, line);) {
                const auto slash = line.find('/');
                if (slash == std::string::npos || line.substr(slash) != self) continue;
                moduleBase = std::stoull(line.substr(0, line.find('-')), nullptr, 16);
                module = std::filesystem::path(self).filename().string();
                break;
            }
            const uintptr_t slot = reinterpret_cast<uintptr_t>(&g_agentPointer) - moduleBase;
            char broken[160];
            std::snprintf(broken, sizeof broken, "[%s+%lX]+8", module.c_str(), static_cast<unsigned long>(slot + 0x80));
            auto hexOf = [](uintptr_t a) { char t[32]; std::snprintf(t, sizeof t, "0x%lx", static_cast<unsigned long>(a)); return std::string(t); };
            auto repaired = tool(session, "repair_pointer", std::string("{\"path\":\"") + broken +
                                 "\",\"value\":\"321\",\"type\":\"i32\",\"window_kib\":64}", &error);
            const auto* candidates = repaired.get("candidates");
            const bool first = candidates && !candidates->arrayValue.empty() &&
                               candidates->arrayValue[0].getInt("base_shift") == -0x80 &&
                               candidates->arrayValue[0].getString("address") ==
                                   std::string(hexOf(reinterpret_cast<uintptr_t>(&g_agentObjects[1][2]))) &&
                               candidates->arrayValue[0].getBool("holds_value") == true;
            printf("  repair_pointer ranks the moved base that holds the value first: %s\n",
                   !error && moduleBase && first ? "OK" : ("FAILED " + ce::json::dump(repaired)).c_str());
            tool(session, "repair_pointer", "{\"path\":\"0x1234\"}", &error);
            printf("  repair_pointer refuses a plain address: %s\n", error ? "OK" : "FAILED");
        }

        // Unfreezing writes nothing, so it works after the path stops resolving.
        char chainPath[64];
        std::snprintf(chainPath, sizeof chainPath, "[[0x%lx]+0]+0",
                      static_cast<unsigned long>(reinterpret_cast<uintptr_t>(&g_agentChain[0])));
        tool(session, "add_record", std::string("{\"address\":\"") + chainPath + "\",\"type\":\"i32\",\"description\":\"Chain\"}", &error);
        bool chainError = error;
        tool(session, "set_frozen", "{\"index\":2,\"frozen\":true}", &error);
        chainError = chainError || error;
        const uintptr_t unmapped = 0x10;
        (void)process.write(reinterpret_cast<uintptr_t>(&g_agentChain[0]), &unmapped, sizeof unmapped);
        auto unfrozen = tool(session, "set_frozen", "{\"index\":2,\"frozen\":false}", &error);
        printf("  set_frozen false works when the path does not resolve: %s\n",
               !chainError && !error && unfrozen.getBool("frozen") == false ? "OK" : "FAILED");

        // A dry run sees the symbols that enabled scripts registered.
        char mark[32];
        std::snprintf(mark, sizeof mark, "%lx", static_cast<unsigned long>(reinterpret_cast<uintptr_t>(&g_agentObjects[0][3])));
        auto registering = tool(session, "aa_enable", std::string("{\"description\":\"Mark\",\"script\":\"[ENABLE]\\ndefine(agentmark,") +
                                mark + ")\\nregistersymbol(agentmark)\\n[DISABLE]\\nunregistersymbol(agentmark)\\n\"}", &error);
        const bool registerError = error;
        tool(session, "aa_check", "{\"script\":\"[ENABLE]\\nagentmark:\\ndd 9\\n[DISABLE]\\n\"}", &error);
        printf("  aa_check resolves a symbol an enabled script registered: %s\n", !registerError && !error ? "OK" : "FAILED");
        tool(session, "aa_disable", "{\"id\":" + std::to_string(registering.getInt("id").value_or(-1)) + "}", &error);

        // The dry run covers the [DISABLE] section, which aa_disable runs.
        char first[32], second[32];
        std::snprintf(first, sizeof first, "%lx", static_cast<unsigned long>(reinterpret_cast<uintptr_t>(&g_agentObjects[0][0])));
        std::snprintf(second, sizeof second, "%lx", static_cast<unsigned long>(reinterpret_cast<uintptr_t>(&g_agentObjects[0][1])));
        auto brokenDisable = tool(session, "aa_check", std::string("{\"script\":\"[ENABLE]\\n") + first +
                                  ":\\ndd 5\\n[DISABLE]\\n" + first + ":\\nnot_an_instruction\\n\"}", &error);
        printf("  aa_check dry-runs the [DISABLE] section: %s\n",
               error && brokenDisable.getString("error").value_or("").find("[DISABLE]") != std::string::npos ? "OK" : "FAILED");
        {
            // A game whose heap fills the 2 GiB above its code (NieR:Automata
            // under Proton): the dry run finds room for alloc(name,size,near)
            // below the hook, as the real allocation does.
            const size_t wall = size_t(1) << 31;
            void* block = mmap(nullptr, wall, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
            bool below = false;
            if (block != MAP_FAILED) {
                char near[32];
                std::snprintf(near, sizeof near, "%lx", static_cast<unsigned long>(reinterpret_cast<uintptr_t>(block)));
                auto walled = tool(session, "aa_check", std::string("{\"script\":\"[ENABLE]\\nalloc(agentwall,$100,") + near +
                                   ")\\nagentwall:\\ndb 90\\n[DISABLE]\\ndealloc(agentwall)\\n\"}", &error);
                below = !error && walled.getInt("would_allocate") == 1;
                munmap(block, wall);
            }
            printf("  aa_check places an alloc below a hook whose 2 GiB above are taken: %s\n", below ? "OK" : "FAILED");
        }
        {
            // Detaching restores the saved bytes without the user's approval,
            // so it does not run the [DISABLE] section (here a write elsewhere).
            const int32_t before[2] = {11, 22};
            (void)process.write(reinterpret_cast<uintptr_t>(&g_agentObjects[0][0]), before, sizeof before);
            ce::AgentSession scripted(options);
            tool(scripted, "attach", "{\"target\":\"" + pid + "\"}", &error);
            const std::string script = std::string("[ENABLE]\\n") + first + ":\\ndd 5\\n[DISABLE]\\n" + second + ":\\ndd 6\\n";
            tool(scripted, "aa_enable", "{\"description\":\"Five\",\"script\":\"" + script + "\"}", &error);
            const bool enabledError = error;
            int32_t during[2] = {}, after[2] = {};
            (void)process.read(reinterpret_cast<uintptr_t>(&g_agentObjects[0][0]), during, sizeof during);
            const auto stuck = scripted.detach();
            (void)process.read(reinterpret_cast<uintptr_t>(&g_agentObjects[0][0]), after, sizeof after);
            printf("  detach restores saved bytes and skips [DISABLE]: %s (%d %d -> %d %d)\n",
                   !enabledError && stuck.empty() && during[0] == 5 && after[0] == 11 && after[1] == 22 ? "OK" : "FAILED",
                   during[0], during[1], after[0], after[1]);
        }

        // Turning writes off ends every freeze.
        session.setAllowWrites(false);
        auto records = tool(session, "list_records", "{}", &error);
        bool anyFrozen = false;
        if (const auto* list = records.get("records"))
            for (const auto& r : list->arrayValue) anyFrozen = anyFrozen || r.getBool("frozen").value_or(false);
        const int32_t changed = 77;
        (void)process.write(address, &changed, sizeof changed);
        usleep(150000);
        int32_t kept = 0;
        (void)process.read(address, &kept, sizeof kept);
        printf("  turning writes off ends freezes: %s (%d)\n", !error && !anyFrozen && kept == 77 ? "OK" : "FAILED", kept);
        session.setAllowWrites(true);

        // A debugger that cannot attach is an error, not "the instruction did
        // not run": here this test traces the child already.
        uintptr_t accessing = 0;
        {
            const auto code = reinterpret_cast<uintptr_t>(&test_scan_review_fixes);
            uint8_t bytes[256];
            auto arch = ce::disassemblerArchFor(process, code);
            auto got = process.read(code, bytes, sizeof bytes);
            if (arch && got && *got == sizeof bytes)
                for (const auto& insn : ce::Disassembler(*arch).disassemble(code, {bytes, sizeof bytes}, 64))
                    if (insn.memory.present) { accessing = insn.address; break; }
        }
        const bool seized = accessing && ptrace(PTRACE_SEIZE, child, nullptr, nullptr) == 0;
        char accessingHex[32];
        std::snprintf(accessingHex, sizeof accessingHex, "0x%lx", static_cast<unsigned long>(accessing));
        auto attachFailed = tool(session, "find_accessed_addresses",
                                 std::string("{\"address\":\"") + accessingHex + "\",\"seconds\":1}", &error);
        printf("  find_accessed_addresses reports a failed attach: %s\n",
               seized && error && attachFailed.getString("error").value_or("").find("could not watch") != std::string::npos
                   ? "OK" : "FAILED");
    }
    {
        // The emulator tools, on a console RAM placed by hand in the child: scan, narrow, read, a cheat code, and writes only when allowed.
        // The child is a copy of this process, so the bytes set here before the tools run are set there through the tools' own writes.
        ce::AgentSessionOptions options;
        options.allowWrites = true;
        ce::AgentSession emulator(options);
        ce::AgentSession looking;
        tool(emulator, "attach", "{\"target\":\"" + pid + "\"}");
        tool(looking, "attach", "{\"target\":\"" + pid + "\"}");
        char host[32];
        std::snprintf(host, sizeof host, "0x%lx", static_cast<unsigned long>(reinterpret_cast<uintptr_t>(&g_agentWram[0])));
        bool error = false;
        const auto before = tool(emulator, "console_scan", "{\"value\":\"99\"}", &error);
        const bool needsRam = error && before.getString("error").value_or("").find("console_ram first") != std::string::npos;
        const auto notEmulator = tool(looking, "console_ram", "{}", &error);
        const bool refused = error && notEmulator.getString("error").value_or("").find("place it by hand") != std::string::npos;
        const std::string place = std::string("{\"console\":\"SNES\",\"console_address\":\"7E0000\",\"host_address\":\"") + host + "\"}";
        const auto placed = tool(emulator, "console_ram", place, &error);
        const bool placedOk = !error && placed.get("regions") && placed.get("regions")->arrayValue.size() == 1 &&
                              placed.get("regions")->arrayValue[0].getString("console").value_or("") == "SNES";
        tool(looking, "console_ram", place);
        // Lives at 7E0DBE, and the same number once more elsewhere.
        const auto w1 = tool(emulator, "console_write", "{\"address\":\"7E0DBE\",\"value\":\"99\",\"type\":\"u8\"}", &error);
        const bool wrote = !error && w1.getInt("value").value_or(0) == 99;
        tool(emulator, "console_write", "{\"address\":\"7E1000\",\"value\":\"99\",\"type\":\"u8\"}");
        const auto first = tool(emulator, "console_scan", "{\"value\":\"99\",\"type\":\"u8\"}", &error);
        const bool two = !error && first.getInt("count").value_or(0) == 2;
        tool(emulator, "console_write", "{\"address\":\"7E0DBE\",\"value\":\"98\",\"type\":\"u8\"}");
        const auto second = tool(emulator, "console_scan", "{\"value\":\"98\",\"type\":\"u8\",\"next\":true}", &error);
        const bool one = !error && second.getInt("count").value_or(0) == 1 && second.get("addresses") &&
                         second.get("addresses")->arrayValue[0].stringValue == "0x7E0DBE";
        // A Pro Action Replay code: shown first, written with apply; a Game Genie code is refused with the reason.
        const auto shown = tool(emulator, "console_cheat", "{\"code\":\"7E0DBE63\"}", &error);
        const bool listed = !error && shown.get("writes") && shown.get("writes")->arrayValue.size() == 1 &&
                            shown.get("writes")->arrayValue[0].getString("address").value_or("") == "0x7E0DBE" && !shown.get("written");
        const auto still = tool(emulator, "console_read", "{\"address\":\"7E0DBE\",\"type\":\"u8\"}");
        const auto applied = tool(emulator, "console_cheat", "{\"code\":\"7E0DBE63\",\"apply\":true}", &error);
        const auto after = tool(emulator, "console_read", "{\"address\":\"7E0DBE\",\"type\":\"u8\"}");
        const bool cheat = listed && still.getInt("value").value_or(0) == 98 && !error && applied.getInt("written").value_or(0) == 1 &&
                           after.getInt("value").value_or(0) == 0x63;
        const auto genie = tool(emulator, "console_cheat", "{\"code\":\"DD62-6DAD\"}", &error);
        const bool refusedCode = error && genie.getString("error").value_or("").find("Game Genie") != std::string::npos;
        // Without writes allowed: reading and scanning work, writing and applying do not.
        const auto readOnlyRead = tool(looking, "console_read", "{\"address\":\"7E0DBE\",\"type\":\"u8\"}", &error);
        const bool reads = !error && readOnlyRead.getInt("value").value_or(0) == 0x63;
        tool(looking, "console_write", "{\"address\":\"7E0DBE\",\"value\":\"1\",\"type\":\"u8\"}", &error);
        const bool noWrite = error;
        tool(looking, "console_cheat", "{\"code\":\"7E0DBE01\",\"apply\":true}", &error);
        const bool noApply = error;
        const auto unchanged = tool(looking, "console_read", "{\"address\":\"7E0DBE\",\"type\":\"u8\"}");
        tool(looking, "console_read", "{\"address\":\"900000\",\"type\":\"u8\"}", &error);
        const bool outside = error;
        const bool consoleOk = needsRam && refused && placedOk && wrote && two && one && cheat && refusedCode && reads && noWrite && noApply &&
                               unchanged.getInt("value").value_or(0) == 0x63 && outside;
        printf("  emulator tools: the console's RAM placed, scanned and narrowed, a cheat code shown and applied, writes only when allowed: %s\n",
               consoleOk ? "OK" : "FAILED");
        if (!consoleOk) printf("    needsRam=%d refused=%d placed=%d wrote=%d two=%d one=%d cheat=%d code=%d reads=%d noWrite=%d noApply=%d outside=%d\n", needsRam, refused,
                               placedOk, wrote, two, one, cheat, refusedCode, reads, noWrite, noApply, outside);
        g_test_failures += consoleOk ? 0 : 1;
    }
    kill(child, SIGKILL);
    waitpid(child, nullptr, 0);
}

void test_recover_store() {
    printf("\n── Test: Exact store recovery (find-what-writes) ──\n");
    // mov edx,[rax]; add edx,1; mov [rax],edx; mov edi,0x7d0
    //   8b 10 | 83 c2 01 | 89 10 | bf d0 07 00 00
    // A hardware watchpoint traps with rip AT the `mov edi` (offset 7). The writer is
    // the 2-byte `mov [rax],edx` at +5, but the longest decode that also ends at rip
    // starts at +1 (a 6-byte `adc`). Recovery must resolve to +5, not the +1 mis-decode.
    const uintptr_t base = 0x400000;
    std::vector<uint8_t> code = {0x8b,0x10, 0x83,0xc2,0x01, 0x89,0x10, 0xbf,0xd0,0x07,0x00,0x00};
    FakeProcessHandle proc({
        {{base, code.size(), MemProt::ReadExec, MemType::Image, MemState::Committed, "test"}, code},
    }, {});
    SymbolResolver resolver;
    resolver.addUserSymbol(base, "func");   // enclosing-function anchor
    auto rec = ce::recoverStoreInstruction(proc, resolver, base + 7, /*is64*/true);
    bool ok = rec.ok && rec.address == base + 5
           && rec.text.find("mov") != std::string::npos
           && rec.text.find("[rax]") != std::string::npos;
    printf("  recovers 'mov [rax],edx' at +5 (not the +1 adc): %s (got +0x%lx '%s')\n",
           ok ? "OK" : "FAILED", (unsigned long)(rec.address - base), rec.text.c_str());

    // Empty/zero rip is a no-op (ok=false), so callers keep the original instruction.
    auto none = ce::recoverStoreInstruction(proc, resolver, 0, true);
    printf("  zero rip -> not recovered: %s\n", (!none.ok) ? "OK" : "FAILED");

    // A trap after a branch stops at its target, where the instruction before
    // did not run. caller: call callee (+0); mov [rax],edx (+5); int3 padding
    // up to callee at +0x10: push rbp.
    {
        const uintptr_t fn = 0x500000, stack = 0x7f0000;
        // Filled in place: GCC 16 reports a false array-bounds error for resize() after a list.
        std::vector<uint8_t> text(0x11, 0xcc);
        const uint8_t code[] = {0xe8,0x0b,0x00,0x00,0x00, 0x89,0x10};
        std::copy(std::begin(code), std::end(code), text.begin());
        text[0x10] = 0x55;
        std::vector<uint8_t> top(16, 0);
        const uint64_t returnAddress = fn + 5;
        std::memcpy(top.data(), &returnAddress, sizeof returnAddress);
        FakeProcessHandle branchy({
            {{fn, text.size(), MemProt::ReadExec, MemType::Image, MemState::Committed, "test"}, text},
            {{stack, top.size(), MemProt::ReadWrite, MemType::Private, MemState::Committed, ""}, top},
        }, {});
        SymbolResolver names;
        names.addUserSymbol(fn, "caller");
        CpuContext atCallee{};
        atCallee.architecture = CpuArchitecture::X86_64;
        atCallee.rip = fn + 0x10;   // the call pushed onto a watched stack slot
        atCallee.rsp = stack;
        auto padding = ce::recoverStoreInstruction(branchy, names, fn + 0x10, true);
        auto viaCall = ce::recoverHardwareAccess(branchy, names, atCallee);
        printf("  trap at a call target names the call, not the padding: %s (got +0x%lx '%s')\n",
               !padding.ok && viaCall.ok && viaCall.address == fn ? "OK" : "FAILED",
               (unsigned long)(viaCall.address - fn), viaCall.text.c_str());

        CpuContext afterReturn = atCallee;
        afterReturn.rip = fn + 5;      // a ret read a watched return address
        afterReturn.rsp = stack + 8;   // no call's return address on top
        auto viaRet = ce::recoverHardwareAccess(branchy, names, afterReturn);
        printf("  trap after a return is labelled, not blamed on the call: %s\n",
               !viaRet.ok && viaRet.branched && !ce::recoverStoreInstruction(branchy, names, fn + 5, true).ok
                   ? "OK" : "FAILED");

        CpuContext afterStore = atCallee;
        afterStore.rip = fn + 7;       // an ordinary store falls through
        auto store = ce::recoverHardwareAccess(branchy, names, afterStore);
        printf("  a store that falls through is kept: %s\n",
               store.ok && !store.branched && store.address == fn + 5 ? "OK" : "FAILED");
    }

    // Disassembler::setArch re-opens the decoder for a different architecture (used by
    // the CodeFinder/Tracer members once the target's bitness is known).
    ce::Disassembler d(ce::Arch::X86_64);
    d.setArch(ce::Arch::ARM64);
    const uint8_t arm[] = {0x20, 0x00, 0x80, 0xd2};   // movz x0, #1
    auto ai = d.disassemble(0x1000, {arm, sizeof(arm)}, 1);
    // Capstone >= 5 aliases "movz x0, #1" to "mov x0, #1"; Capstone 4 prints
    // "movz". Accept either so the fallback (pinned Capstone 5.0.1) and a system
    // Capstone 4 both pass. The arch() check below still distinguishes ARM64.
    bool armOk = !ai.empty() && (ai[0].mnemonic == "movz" || ai[0].mnemonic == "mov") &&
                 d.arch() == ce::Arch::ARM64;
    d.setArch(ce::Arch::X86_32);
    const uint8_t x86[] = {0xb8, 0x01, 0x00, 0x00, 0x00};   // mov eax, 1
    auto xi = d.disassemble(0x1000, {x86, sizeof(x86)}, 1);
    bool x86Ok = !xi.empty() && xi[0].mnemonic == "mov" && d.arch() == ce::Arch::X86_32;
    printf("  Disassembler::setArch re-opens (arm64 movz, then x86-32 mov): %s\n",
           (armOk && x86Ok) ? "OK" : "FAILED");
}

void test_value_codec() {
    printf("\n── Test: Value codecs (obfuscated values) ──\n");
    using C = ce::ValueCodec;

    // encode is the inverse of decode across every op and width.
    bool roundtrip = true;
    const uint64_t samples[] = {0, 1, 100, 1000, 0x7fff, 0xdead, 123456789ull, 0xffffffffull};
    struct { C::Op op; uint64_t key; } cases[] = {
        {C::Op::Xor, 0xDEADBEEFull}, {C::Op::Add, 100}, {C::Op::Add, 0xFFFF},
        {C::Op::Rol, 3}, {C::Op::Ror, 5}, {C::Op::Xor, 0xA5}, {C::Op::Rol, 13},
    };
    for (int bytes : {1, 2, 4, 8})
        for (auto& c : cases) {
            C codec{c.op, c.key};
            for (uint64_t s : samples) {
                uint64_t masked = s & C::maskFor(bytes);
                if (codec.decode(codec.encode(masked, bytes), bytes) != masked) roundtrip = false;
            }
        }
    printf("  encode/decode round-trip (all ops, widths 1/2/4/8): %s\n", roundtrip ? "OK" : "FAILED");

    // Concrete: money = 1000 stored as 1000 xor 0xDEADBEEF (i32). Scanning by 1000
    // means searching for the encoded needle; reading it back decodes to 1000.
    C x{C::Op::Xor, 0xDEADBEEFull};
    uint32_t stored = (uint32_t)x.encode(1000, 4);
    bool xorOk = stored == (uint32_t)(1000u ^ 0xDEADBEEFu) && x.decode(stored, 4) == 1000;
    printf("  xor i32 (1000 <-> stored 0x%x): %s\n", stored, xorOk ? "OK" : "FAILED");

    // ADD wraps within the type width (byte): 200 add 100 = 300 & 0xFF = 44.
    C add{C::Op::Add, 100};
    bool addWrap = add.encode(200, 1) == 44 && add.decode(44, 1) == 200;
    printf("  add byte wraparound (200 add 100 = 44): %s\n", addWrap ? "OK" : "FAILED");

    // ROL is width-local: rol 4 of 0x12 as a byte = 0x21, not smeared into 16 bits.
    C rol{C::Op::Rol, 4};
    bool rolOk = rol.encode(0x12, 1) == 0x21 && rol.decode(0x21, 1) == 0x12;
    printf("  rol byte width-local (0x12 rol 4 = 0x21): %s\n", rolOk ? "OK" : "FAILED");

    // Parsing: valid specs, and malformed ones rejected.
    auto pv = C::parse("xor:0xFF"); auto pa = C::parse("add:12");
    bool parseOk = pv && pv->op == C::Op::Xor && pv->key == 0xFF
                && pa && pa->op == C::Op::Add && pa->key == 12
                && !C::parse("xor") && !C::parse("bogus:1") && !C::parse("add:") && !C::parse("add:xyz");
    printf("  parse valid + reject malformed: %s\n", parseOk ? "OK" : "FAILED");

    // describe() -> parse() round-trips for every active codec. The GUI persists codecs
    // as their describe() spec string and reloads them via parse(), so this must hold.
    bool descRt = true;
    for (auto& c : cases) {
        C codec{c.op, c.key};
        auto back = C::parse(codec.describe());
        if (!back || back->op != codec.op || back->key != codec.key) descRt = false;
    }
    printf("  describe/parse round-trip (persistence): %s\n", descRt ? "OK" : "FAILED");
}

void test_value_transform() {
    printf("\n── Test: Scalar value transform (endianness + codec) ──\n");
    using ce::ValueType;
    using ce::ValueCodec;
    const ValueCodec none;
    const ValueCodec xr{ValueCodec::Op::Xor, 0xDEADBEEFull};

    // Round-trip: decode(encode(v)) == v for every combination of endianness and codec.
    bool rt = true;
    const uint64_t vals[] = {0, 1, 100, 1000, 0x7fffffffull, 0xdeadbeefull};
    for (auto type : {ValueType::Byte, ValueType::Int16, ValueType::Int32, ValueType::Int64})
        for (bool be : {false, true})
            for (const auto* codec : {&none, &xr}) {
                const int w = ce::scalarWidth(type);
                for (uint64_t v : vals) {
                    uint64_t masked = v & ce::ValueCodec::maskFor(w);
                    uint8_t stored[8] = {};
                    ce::encodeScalarBits(type, masked, be, *codec, stored);
                    if (ce::decodeScalarBits(type, stored, be, *codec) != masked) rt = false;
                }
            }
    printf("  decode(encode(v)) round-trips (all types/endian/codec): %s\n", rt ? "OK" : "FAILED");

    // Big-endian layout: i32 1000 stored big-endian is 00 00 03 e8.
    uint8_t be32[4] = {};
    ce::encodeScalarBits(ValueType::Int32, 1000, /*bigEndian*/true, none, be32);
    bool beOk = be32[0] == 0x00 && be32[1] == 0x00 && be32[2] == 0x03 && be32[3] == 0xe8
             && ce::decodeScalarBits(ValueType::Int32, be32, true, none) == 1000;
    printf("  big-endian i32 1000 = 00 00 03 e8: %s\n", beOk ? "OK" : "FAILED");

    // Codec wraps endianness: logical 1000 with xor, stored big-endian, decodes back.
    uint8_t bx[4] = {};
    ce::encodeScalarBits(ValueType::Int32, 1000, true, xr, bx);
    bool bxOk = ce::decodeScalarBits(ValueType::Int32, bx, true, xr) == 1000
             && ce::decodeScalarBits(ValueType::Int32, bx, true, none) != 1000;  // still encoded w/o codec
    printf("  big-endian + xor codec composes: %s\n", bxOk ? "OK" : "FAILED");

    // The codec never touches float/pointer; big-endian still byte-swaps them.
    uint8_t f[4] = {};
    float pi = 3.5f; memcpy(f, &pi, 4);
    uint64_t decoded = ce::decodeScalarBits(ValueType::Float, f, false, xr);  // codec ignored for float
    float back; memcpy(&back, &decoded, 4);
    printf("  codec skipped for float: %s\n", (back == pi) ? "OK" : "FAILED");

    // formatIntegerScalar: the CE ShowAsSigned flag decides signed vs unsigned decimal;
    // hex always shows the width-masked unsigned value.
    bool fmtOk =
        ce::formatIntegerScalar(200, 1, /*signed*/true,  false) == "-56"  &&
        ce::formatIntegerScalar(200, 1, /*signed*/false, false) == "200"  &&
        ce::formatIntegerScalar(0xFFFFFFFFull, 4, true,  false) == "-1"    &&
        ce::formatIntegerScalar(0xFFFFFFFFull, 4, false, false) == "4294967295" &&
        ce::formatIntegerScalar(0xFFFFull, 2, true, false) == "-1"         &&
        ce::formatIntegerScalar(0x1Full, 1, true, /*hex*/true) == "0x1f"   &&
        ce::formatIntegerScalar(0xFFFFFFFFull, 4, false, /*hex*/true) == "0xffffffff";
    printf("  formatIntegerScalar signed/unsigned/hex: %s\n", fmtOk ? "OK" : "FAILED");

    // parseIntegerScalar (the input side): in hex-display mode a bare token is hex; a
    // "0x" prefix is always hex; signs and decimal work; junk sets ok=false.
    bool pok = false;
    auto pv = [&pok](const char* s, bool hex) { return ce::parseIntegerScalar(s, hex, pok); };
    bool parseOk =
        (pv("1a", true) == 26 && pok) &&                 // bare hex in hex mode
        (pv("26", false) == 26 && pok) &&                // decimal in decimal mode
        (pv("0x1a", false) == 26 && pok) &&              // 0x forces hex even in decimal mode
        (pv("-56", false) == -56 && pok) &&              // signed decimal
        (uint8_t)pv("-56", false) == 200 &&              // ...casts to the byte the user meant
        (pv("ff", true) == 255 && pok);
    (void)pv("1a", false); bool rejectDecimal = !pok;    // "1a" is junk in decimal mode
    (void)pv("xyz", true); bool rejectJunk = !pok;
    printf("  parseIntegerScalar hex/decimal/signed: %s\n",
           (parseOk && rejectDecimal && rejectJunk) ? "OK" : "FAILED");

    // Round-trip: format(bits) -> string -> parse -> the same width-masked bytes, for the
    // signed and unsigned display and hex and decimal input. This ties the two halves of
    // the value pipeline together (the source of several fixed hex/signed bugs).
    bool rtInt = true;
    for (int w : {1, 2, 4, 8}) {
        uint64_t mask = (w >= 8) ? ~0ull : ((1ull << (w * 8)) - 1);
        const uint64_t samples[] = {0, 1, 127, 128, 200, 255, 0x7fff, 0x8000,
                                    0xdeadbeefu, 0x80000000u, 0xffffffffu, ~0ull};
        for (uint64_t raw : samples) {
            uint64_t bits = raw & mask;
            for (bool sgn : {false, true})
                for (bool hex : {false, true}) {
                    std::string s = ce::formatIntegerScalar(bits, w, sgn, hex);
                    bool ok = false;
                    int64_t v = ce::parseIntegerScalar(s, hex, ok);
                    if (!ok || (static_cast<uint64_t>(v) & mask) != bits) rtInt = false;
                }
        }
    }
    printf("  format<->parse integer round-trip (all widths/signs/bases): %s\n",
           rtInt ? "OK" : "FAILED");

    // Canonical type names match CE's wording (and the Change-address dialog), so the
    // Type column no longer says "Text"/"Array of Bytes" while the dialog says "String".
    bool nameOk =
        std::string(ce::valueTypeName(ValueType::Int32)) == "4 Bytes" &&
        std::string(ce::valueTypeName(ValueType::String)) == "String" &&
        std::string(ce::valueTypeName(ValueType::UnicodeString)) == "Unicode String" &&
        std::string(ce::valueTypeName(ValueType::ByteArray)) == "Array of byte";
    printf("  valueTypeName matches CE wording: %s\n", nameOk ? "OK" : "FAILED");

    // formatFloatScalar trims trailing zeros (CE), so a round float reads cleanly.
    bool floatFmtOk =
        ce::formatFloatScalar(100.0, false) == "100" &&
        ce::formatFloatScalar(99.5, false) == "99.5" &&
        ce::formatFloatScalar(0.0, true) == "0" &&
        ce::formatFloatScalar(-2.5, true) == "-2.5" &&
        ce::formatFloatScalar(std::nan(""), false) == "nan";
    printf("  formatFloatScalar trims trailing zeros: %s\n", floatFmtOk ? "OK" : "FAILED");
}

void test_ns_attach() {
    printf("\n── Test: Namespace-aware path resolution ──\n");
    const pid_t self = getpid();

    // Non-absolute pseudo-paths and empty are passed through untouched.
    bool passthrough = ce::resolveProcPath(self, "[heap]") == "[heap]"
                    && ce::resolveProcPath(self, "") == ""
                    && ce::resolveProcPath(self, "[stack]") == "[stack]";
    printf("  non-file paths passthrough: %s\n", passthrough ? "OK" : "FAILED");

    // The identical backing file is returned as-is for a normal process.
    bool hostPath = ce::resolveProcPath(self, "/proc/self/status") == "/proc/self/status";
    printf("  existing host path unchanged: %s\n", hostPath ? "OK" : "FAILED");

    // Missing target files remain scoped to the target, preventing host fallback.
    bool missing = ce::resolveProcPath(self, "/no/such/file/xyzzy") ==
        "/proc/"+std::to_string(self)+"/root/no/such/file/xyzzy";
    printf("  missing path stays target-scoped: %s\n", missing ? "OK" : "FAILED");
    bool inaccessible=ce::resolveProcPath(-1,"/proc/self/status")=="/proc/-1/root/proc/self/status";
    printf("  inaccessible target never uses an existing host file: %s\n",inaccessible ? "OK" : "FAILED");

    // We are not sandboxed, so the inner-namespace pid is our own and we report as
    // not namespaced.
    bool nsSelf = ce::nsInnerPid(self) == self && !ce::isPidNamespaced(self);
    printf("  self not namespaced: %s\n", nsSelf ? "OK" : "FAILED");

    // processDescendants: fork a child that waits, and confirm it shows up as our
    // descendant (the multi-process discovery primitive).
    pid_t child = fork();
    if (child == 0) { pause(); _exit(0); }   // child: block until killed
    bool found = false;
    for (int i = 0; i < 200 && !found; ++i) {
        auto d = ce::processDescendants(self);
        found = std::find(d.begin(), d.end(), child) != d.end();
        if (!found) usleep(500);
    }
    printf("  forked child seen as a descendant: %s\n", found ? "OK" : "FAILED");
    kill(child, SIGKILL);
    int status = 0; waitpid(child, &status, 0);
}

void test_dolphin_guest_ram() {
    printf("\n── Test: Dolphin guest-RAM adapter ──\n");
    const size_t MEM1 = 24u << 20, MEM2 = 64u << 20;
    // Child poses as Dolphin: a /dev/shm/dolphin-emu shm holding MEM1+MEM2, each mapped
    // twice (cached/uncached mirrors), plus an unrelated 32 MB anon region. The adapter
    // must return exactly the two DISTINCT shm regions (mirrors collapsed by offset) and
    // exclude the anon.
    pid_t child = fork();
    if (child == 0) {
        prctl(PR_SET_NAME, "dolphin-emu", 0, 0, 0);
        shm_unlink("/dolphin-emu-cetest");
        int fd = shm_open("/dolphin-emu-cetest", O_CREAT | O_RDWR, 0600);
        if (fd < 0 || ftruncate(fd, MEM1 + MEM2)) _exit(1);
        mmap(nullptr, MEM1, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
        mmap(nullptr, MEM1, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
        mmap(nullptr, MEM2, PROT_READ | PROT_WRITE, MAP_SHARED, fd, MEM1);
        mmap(nullptr, MEM2, PROT_READ | PROT_WRITE, MAP_SHARED, fd, MEM1);
        mmap(nullptr, 32u << 20, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        for (;;) pause();
    }
    bool ok = false;
    for (int i = 0; i < 300 && !ok; ++i) {
        auto prof = ce::probeTarget(child);
        if (prof.emulator == "Dolphin" && prof.guestCandidates.size() == 2 &&
            prof.guestCandidates[0].size == MEM2 && prof.guestCandidates[1].size == MEM1 &&
            prof.guestCandidates[0].guestBase == 0x90000000u &&   // MEM2 console base
            prof.guestCandidates[1].guestBase == 0x80000000u)     // MEM1 console base
            ok = true;
        if (!ok) usleep(1000);
    }
    printf("  MEM1+MEM2 deduped from mirrors, anon excluded: %s\n", ok ? "OK" : "FAILED");
    kill(child, SIGKILL);
    int st = 0; waitpid(child, &st, 0);
    shm_unlink("/dolphin-emu-cetest");
}

void test_yuzu_guest_ram() {
    printf("\n── Test: yuzu/Citra guest-RAM adapter ──\n");
    // The yuzu/Citra family (suyu, sudachi, citron, Lime3DS, Azahar) backs guest RAM with
    // a memfd_create("HostMemory") mapped MAP_FIXED into a large virtual reservation, with
    // fastmem mirrors. In /proc/pid/maps that shows as "/memfd:HostMemory (deleted)". The
    // child poses as yuzu: a HostMemory memfd holding two guest regions, each mapped twice
    // (mirrors), plus an unrelated 32 MB anon region. Switch/3DS are little-endian with no
    // fixed console base, so the adapter must return the two DISTINCT regions (mirrors
    // collapsed by offset), guestBase 0, and exclude the anon.
    const size_t RA = 32u << 20, RB = 48u << 20;
    pid_t child = fork();
    if (child == 0) {
        prctl(PR_SET_NAME, "yuzu", 0, 0, 0);
        int fd = static_cast<int>(syscall(SYS_memfd_create, "HostMemory", 0u));
        if (fd < 0 || ftruncate(fd, RA + RB)) _exit(1);
        mmap(nullptr, RA, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
        mmap(nullptr, RA, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
        mmap(nullptr, RB, PROT_READ | PROT_WRITE, MAP_SHARED, fd, RA);
        mmap(nullptr, RB, PROT_READ | PROT_WRITE, MAP_SHARED, fd, RA);
        mmap(nullptr, 32u << 20, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        for (;;) pause();
    }
    bool ok = false, memfdUnsupported = false;
    for (int i = 0; i < 300 && !ok; ++i) {
        auto prof = ce::probeTarget(child);
        if (prof.emulator == "yuzu" && prof.guestCandidates.size() == 2 &&
            prof.guestCandidates[0].size == RB && prof.guestCandidates[1].size == RA &&
            prof.guestCandidates[0].fileBacked && prof.guestCandidates[1].fileBacked &&
            prof.guestCandidates[0].guestBase == 0 && prof.guestCandidates[1].guestBase == 0)
            ok = true;
        // Detect a dead child early (e.g. SYS_memfd_create absent on an ancient kernel):
        // don't fail the suite for a missing kernel feature, just note it.
        if (!ok) { int s = 0; if (waitpid(child, &s, WNOHANG) == child) { memfdUnsupported = true; break; } usleep(1000); }
    }
    if (memfdUnsupported)
        printf("  HostMemory memfd (skipped: memfd_create unsupported here)\n");
    else
        printf("  HostMemory regions deduped from mirrors, anon excluded, guestBase 0: %s\n",
               ok ? "OK" : "FAILED");
    kill(child, SIGKILL);
    int st = 0; waitpid(child, &st, 0);
}

void test_rpcs3_mirror_dedup() {
    printf("\n── Test: RPCS3-style mirror dedup (generic path, by inode) ──\n");
#ifdef __SANITIZE_ADDRESS__
    // Skipped under ASan: this forks a child and has probeTarget introspect
    // /proc/<child>/maps. ASan gives the forked child a ~20 TB shadow reservation
    // plus extra allocator arenas that pollute the unnamed-memfd inode/anon heuristic,
    // so the guest-candidate counts come out unreliable. The normal (uninstrumented)
    // build job exercises the real path; the product code (inode-based mirror dedup)
    // is proven correct there. Named-memfd detection (test_yuzu_guest_ram) keys on the
    // name and is unaffected, so only this inode-keyed case needs the guard.
    printf("  (skipped under ASan: forked child's maps polluted by shadow/arenas)\n");
    return;
#endif
    // RPCS3 backs PS3 guest RAM with UNNAMED memfds (memfd_create("") / "2M"), mapped at
    // both g_base_addr and a g_sudo write-mirror -- one backing object, two virtual
    // addresses. With no named shm marker the generic path can't key on the name, so it
    // must collapse the mirror by the backing object's INODE. A distinct second memfd and
    // an anonymous arena (inode 0) must survive as separate regions. Sizes are odd so they
    // can't collide with any incidental region the forked child inherits.
    const size_t A = 33u << 20, B = 50u << 20;
    pid_t child = fork();
    if (child == 0) {
        prctl(PR_SET_NAME, "rpcs3", 0, 0, 0);
        // A reservation of 128 GiB (never touched), mapped first: not guest RAM.
        mmap(nullptr, size_t(128) << 30, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
        int fa = static_cast<int>(syscall(SYS_memfd_create, "", 0u));   // unnamed, like RPCS3
        int fb = static_cast<int>(syscall(SYS_memfd_create, "", 0u));   // distinct object
        if (fa < 0 || fb < 0 || ftruncate(fa, A) || ftruncate(fb, B)) _exit(1);
        mmap(nullptr, A, PROT_READ | PROT_WRITE, MAP_SHARED, fa, 0);   // g_base view
        mmap(nullptr, A, PROT_READ | PROT_WRITE, MAP_SHARED, fa, 0);   // g_sudo mirror
        mmap(nullptr, B, PROT_READ | PROT_WRITE, MAP_SHARED, fb, 0);
        mmap(nullptr, 17u << 20, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        for (;;) pause();
    }
    bool ok = false, unsupported = false;
    for (int i = 0; i < 300 && !ok; ++i) {
        auto prof = ce::probeTarget(child);
        if (prof.emulator == "RPCS3") {
            int nA = 0, nB = 0;
            int huge = 0;
            for (const auto& g : prof.guestCandidates) { if (g.size == A) nA++; if (g.size == B) nB++; if (g.size > (size_t(64) << 30)) huge++; }
            // memfd A's two mirror views collapse to exactly one; distinct memfd B
            // survives; the reservation is left out.
            if (nA == 1 && nB == 1 && huge == 0) ok = true;
        }
        if (!ok) { int s = 0; if (waitpid(child, &s, WNOHANG) == child) { unsupported = true; break; } usleep(1000); }
    }
    if (unsupported)
        printf("  (skipped: memfd_create unsupported here)\n");
    else
        printf("  unnamed-memfd mirror collapsed by inode, distinct memfd kept, a 128 GiB reservation left out: %s\n",
               ok ? "OK" : "FAILED");
    kill(child, SIGKILL);
    int st = 0; waitpid(child, &st, 0);
}

void test_parser_fuzz() {
    printf("\n── Test: untrusted-parser negative-input / mutation fuzz ──\n");
    // .CT/.CETRAINER tables and a target's ELF/PE modules are loaded from untrusted
    // sources (downloaded tables, the game's own binaries), so the hand-rolled parsers
    // must never crash on malformed input (CONTRIBUTING.md: treat these as untrusted,
    // bounds-checked). This is a deterministic, seeded mutation fuzz plus a hand-picked
    // pathological corpus; reaching the end without a SIGSEGV/abort is the pass, and
    // under the CI sanitizers (ASan/UBSan) job it additionally gates memory safety.
    // (Also validated out-of-band with 400k .CT + 300k ELF ASan/UBSan iterations
    //  incl. loadAuto/loadJson; this is the fast CI-friendly distillation of that.)
    uint64_t rs = 0x123456789abcdef0ull;
    auto rnd = [&]() -> uint32_t { rs ^= rs << 13; rs ^= rs >> 7; rs ^= rs << 17; return (uint32_t)(rs >> 32); };
    auto mutate = [&](std::string m) -> std::string {
        int n = 1 + rnd() % 12;
        for (int k = 0; k < n && !m.empty(); ++k) {
            switch (rnd() % 6) {
                case 0: m[rnd() % m.size()] = (char)(rnd() & 0xff); break;                       // byte flip
                case 1: m.erase(rnd() % m.size(), 1 + rnd() % 7); break;                         // delete run
                case 2: m.insert(rnd() % m.size(), std::string(1 + rnd() % 8, (char)(rnd() & 0xff))); break;
                case 3: m.resize(rnd() % (m.size() + 1)); break;                                 // truncate
                case 4: { static const char* big[] = {"999999999999", "-1", "0x7fffffffffffffff", "4294967296"};
                          m.insert(rnd() % m.size(), big[rnd() % 4]); break; }                   // huge count/offset
                case 5: if (m.size() >= 8) { size_t a = rnd() % (m.size() - 7); uint64_t v = ~0ull >> (8 * (rnd() % 8));
                          for (int b = 0; b < 8; ++b) m[a + b] = (char)(v >> (8 * b)); } break;  // smash a 64-bit field
            }
        }
        return m;
    };

    // --- .CT XML parser (loadFromString): pathological corpus + mutation fuzz ---
    static const char* kEvil[] = {
        "", "<", "<CheatTable", "<CheatTable>", "<CheatEntries>", "<CheatEntries",
        "<CheatTable><CheatEntries>", "<CheatEntries></CheatEntries>",
        "<CheatTable><CheatEntries><CheatEntry>",
        "<CheatEntries><CheatEntry><Offsets><Offset>",
        "<CheatEntries><CheatEntry><Address>game.exe+",
        "<CheatTable><Structures><Structure><Elements><Element Offset=\"",
        "<CheatEntries><CheatEntry><VariableType>String</VariableType><Length>999999999999</Length></CheatEntry></CheatEntries>",
        "<CheatEntries><CheatEntry><Description>\"</Description></CheatEntry></CheatEntries>",
    };
    for (const char* e : kEvil) { CheatTable t; t.loadFromString(e); }
    const std::string ctSeed =
        "<?xml version=\"1.0\"?><CheatTable><CheatEntries>"
        "<CheatEntry><ID>1</ID><Description>\"H\"</Description><VariableType>4 Bytes</VariableType>"
        "<Address>game.exe+1C</Address><Offsets><Offset>10</Offset><Offset>8</Offset></Offsets></CheatEntry>"
        "<CheatEntry><ID>2</ID><Description>\"S\"</Description><VariableType>String</VariableType>"
        "<Length>16</Length><Address>00401000</Address></CheatEntry>"
        "</CheatEntries><LuaScript>print(1)</LuaScript></CheatTable>";
    for (int i = 0; i < 6000; ++i) { CheatTable t; t.loadFromString(mutate(ctSeed)); }
    printf("  .CT XML parser: %zu pathological + 6000 mutations, no crash: OK\n",
           sizeof(kEvil) / sizeof(kEvil[0]));

    // --- ELF module parser (loadModule): seed from our own binary, corrupt + truncate ---
    std::ifstream exeIn("/proc/self/exe", std::ios::binary);
    std::string exe((std::istreambuf_iterator<char>(exeIn)), std::istreambuf_iterator<char>());
    if (!exe.empty()) {
        auto tmp = std::filesystem::temp_directory_path() / "ce_fuzz_elf.tmp";
        auto feed = [&](const std::string& bytes) {
            { std::ofstream o(tmp, std::ios::binary); o.write(bytes.data(), (std::streamsize)bytes.size()); }
            SymbolResolver r; r.loadModule(tmp.string(), "m", 0x400000);
        };
        // Truncations at boundary lengths (empty / partial header / partway / full).
        size_t lens[] = {0, 1, 4, 15, 16, 52, 63, 64, 120, 4096, exe.size() / 4, exe.size() / 2};
        for (size_t len : lens) feed(exe.substr(0, len > exe.size() ? exe.size() : len));
        // Structural mutations of a bounded prefix (keeps the per-iteration file small).
        std::string prefix = exe.substr(0, exe.size() < (64u << 10) ? exe.size() : (64u << 10));
        for (int i = 0; i < 1500; ++i) feed(mutate(prefix));
        std::error_code ec; std::filesystem::remove(tmp, ec);
        printf("  ELF module parser: %zu truncations + 1500 mutations, no crash: OK\n",
               sizeof(lens) / sizeof(lens[0]));
    } else {
        printf("  ELF module parser: (skipped: /proc/self/exe unreadable)\n");
    }
}

void test_target_profile() {
    printf("\n── Test: Target capability probe ──\n");
    // Probe ourselves: a valid x86-64 native process, not Wine, not an emulator,
    // and (normally) not traced by anyone else.
    auto self = ce::probeTarget(getpid());
    bool selfOk = self.valid
        && self.arch == ce::TargetProfile::Arch::X86_64
        && self.endianness == ce::TargetProfile::Endian::Little
        && !self.wine && self.emulator.empty()
        && !self.pidNamespaced && self.nsInnerPid == getpid()   // not sandboxed
        && self.guestCandidates.empty();   // only emulator targets get these
    printf("  probe self: %s (%s)\n", selfOk ? "OK" : "FAILED", self.summary().c_str());

    // A bogus pid probes as invalid with no notes.
    auto bad = ce::probeTarget(999999);
    printf("  probe bogus pid: %s\n",
           (!bad.valid && bad.notes.empty()) ? "OK" : "FAILED");

    // archName()/summary() are always non-empty for a valid target.
    printf("  arch/summary strings: %s\n",
           (!self.archName().empty() && !self.summary().empty()) ? "OK" : "FAILED");
}

void test_eflags_decode() {
    printf("\n── Test: EFLAGS decode ──\n");
    // Standard x86 status/control flag bits, decoded for the debugger's flags display.
    bool a = ce::describeEflags(0x246) == "PF ZF IF";   // typical "result was zero" flags
    bool b = ce::describeEflags(0x1)   == "CF";
    bool c = ce::describeEflags(0x0)   == "";
    bool d = ce::describeEflags(0xC0)  == "ZF SF";      // 0x40 | 0x80
    bool e = ce::describeEflags(0x8D5) == "CF PF AF ZF SF OF";
    printf("  0x246 -> \"PF ZF IF\": %s\n", a ? "OK" : "FAILED");
    printf("  0x1   -> \"CF\":       %s\n", b ? "OK" : "FAILED");
    printf("  0x0   -> \"\":         %s\n", c ? "OK" : "FAILED");
    printf("  0xC0  -> \"ZF SF\":    %s\n", d ? "OK" : "FAILED");
    printf("  0x8D5 -> full set:    %s\n", e ? "OK" : "FAILED");
}

// Emulator cheat codes as console RAM writes, and RetroArch cheat files.
// Cheat codes for the newer consoles: Action Replay DS, CWCheat (PSP), raw
// PlayStation 2 codes and .pnach lines, Gecko and Action Replay (GameCube and
// Wii), CodeBreaker (Dreamcast), and Pro Action Replay for the Master System.
void test_console_cheats_newer() {
    printf("\n── Test: cheat codes for Nintendo DS, PSP, PlayStation 2, GameCube and Wii, Dreamcast ──\n");
    bool ok = true;
    using Compare = ce::ConsoleCheatCondition::Compare;
    auto expect = [&](std::string_view console, std::string_view code, uint64_t address, unsigned size, uint64_t value) {
        auto r = ce::parseConsoleCheat(console, code);
        const bool good = r && r->size() == 1 && (*r)[0].address == address && (*r)[0].size == size && (*r)[0].value == value && !(*r)[0].when;
        if (!good) { ok = false; printf("  FAILED: %.*s %.*s -> %s\n", int(console.size()), console.data(), int(code.size()), code.data(),
                                        r ? "a different write" : r.error().c_str()); }
    };
    auto refuse = [&](std::string_view console, std::string_view code, std::string_view why) {
        auto r = ce::parseConsoleCheat(console, code);
        if (r || r.error().find(why) == std::string::npos) {
            ok = false;
            printf("  FAILED: %.*s should be refused (%.*s): %s\n", int(code.size()), code.data(), int(why.size()), why.data(), r ? "read" : r.error().c_str());
        }
    };
    auto check = [&](const char* what, bool good) { if (!good) { ok = false; printf("  FAILED: %s\n", what); } };

    // Nintendo DS: writes of three sizes; a condition that holds until D2; the code types that need the running game.
    expect("Nintendo DS", "02123456 000003E7", 0x02123456, 4, 0x3E7);
    expect("Nintendo DS", "12123456 0000FFFF", 0x02123456, 2, 0xFFFF);
    expect("Nintendo DS", "22123456 00000063", 0x02123456, 1, 0x63);
    expect("Nintendo DS", "02123456:63", 0x02123456, 1, 0x63);
    {
        auto held = ce::parseConsoleCheat("Nintendo DS", "94000130 0000FFFB\n02111111 00000001\n12111120 00000002\nD2000000 00000000\n22111130 00000003");
        check("DS: a condition covers the codes until D2, not the one after",
              held && held->size() == 3 && (*held)[0].when && (*held)[0].when->address == 0x04000130 && (*held)[0].when->size == 2 &&
                  (*held)[0].when->value == 0xFFFB && (*held)[0].when->compare == Compare::Equal && (*held)[1].when && !(*held)[2].when);
        auto less = ce::parseConsoleCheat("Nintendo DS", "32000100 00000064+02000200 00000001");
        check("DS: 'the code's value is greater than memory' is memory being less, on 32 bits",
              less && less->size() == 1 && (*less)[0].when && (*less)[0].when->compare == Compare::Less && (*less)[0].when->size == 4 &&
                  (*less)[0].when->holds(0x63) && !(*less)[0].when->holds(0x64) && !(*less)[0].when->holds(0x100000063ull + 1));
        auto stray = ce::parseConsoleCheat("Nintendo DS", "02000200 00000001+D2000000 00000000");
        check("DS: an end code without a condition is harmless", stray && stray->size() == 1);
    }
    refuse("Nintendo DS", "B2123456 00000000", "pointer code");
    refuse("Nintendo DS", "E2123456 00000008", "patch code");
    refuse("Nintendo DS", "72123456 00FF0001+02000200 00000001", "bit mask");
    refuse("Nintendo DS", "52000100 00000001+62000104 00000002+02000200 00000001", "inside another");
    refuse("Nintendo DS", "D4000000 00000001", "data register");
    {
        // The offset register: D3 sets it, DC adds to it, D2 ends the codes and clears it; a condition at address 0 reads at it.
        auto moved = ce::parseConsoleCheat("Nintendo DS", "D3000000 02100000+00000010 00000005+20000020 00000001+D2000000 00000000+00000010 00000007");
        check("DS: writes after D3 add the offset, and D2 clears it",
              moved && moved->size() == 3 && (*moved)[0].address == 0x02100010 && (*moved)[0].size == 4 && (*moved)[0].value == 5 &&
                  (*moved)[1].address == 0x02100020 && (*moved)[1].size == 1 && (*moved)[2].address == 0x10 && (*moved)[2].value == 7);
        auto added = ce::parseConsoleCheat("Nintendo DS", "D3000000 02100000+DC000000 00000100+10000004 00000009");
        check("DS: DC adds to the offset", added && added->size() == 1 && (*added)[0].address == 0x02100104 && (*added)[0].size == 2);
        auto atOffset = ce::parseConsoleCheat("Nintendo DS", "D3000000 02100000+90000000 0000FFFB+00000200 00000001+D2000000 00000000");
        check("DS: a condition at address 0 reads at the offset",
              atOffset && atOffset->size() == 1 && (*atOffset)[0].address == 0x02100200 && (*atOffset)[0].when && (*atOffset)[0].when->address == 0x02100000 &&
                  (*atOffset)[0].when->size == 2);
    }
    refuse("Nintendo DS", "90000000 0000FFFB+02000200 00000001", "no offset set");
    refuse("Nintendo DS", "0212345G 000003E7", "Action Replay code");

    // PSP: the address counts from 0x08800000; a series from two lines; a condition for the next code.
    expect("PSP", "_L 0x00123456 0x000000FF", 0x08923456, 1, 0xFF);
    expect("PSP", "_L 0x10123456 0x0000270F", 0x08923456, 2, 0x270F);
    expect("PSP", "0x20123456 0x05F5E0FF", 0x08923456, 4, 0x05F5E0FF);
    expect("PSP", "20123456 05F5E0FF", 0x08923456, 4, 0x05F5E0FF);
    {
        auto wide = ce::parseConsoleCheat("PSP", "_L 0x40001000 0x00030002\n_L 0x00000063 0x00000001");
        check("PSP: a 32-bit series: three writes, 8 bytes apart, the value one higher each",
              wide && wide->size() == 3 && (*wide)[0].address == 0x08801000 && (*wide)[1].address == 0x08801008 && (*wide)[2].address == 0x08801010 &&
                  (*wide)[0].size == 4 && (*wide)[0].value == 0x63 && (*wide)[2].value == 0x65);
        auto narrow = ce::parseConsoleCheat("PSP", "_L 0x80002000 0x00040001+_L 0x10000009 0x00000000");
        auto bytes = ce::parseConsoleCheat("PSP", "_L 0x80002000 0x00020003+_L 0x000000FF 0x00000001");
        check("PSP: a 16-bit and an 8-bit series",
              narrow && narrow->size() == 4 && (*narrow)[3].address == 0x08802006 && (*narrow)[3].size == 2 && (*narrow)[3].value == 9 &&
                  bytes && bytes->size() == 2 && (*bytes)[1].address == 0x08802003 && (*bytes)[1].size == 1 && (*bytes)[1].value == 0);
        auto when = ce::parseConsoleCheat("PSP", "_L 0xD0003000 0x00200064+_L 0x00003004 0x00000001+_L 0x00003008 0x00000002");
        check("PSP: a condition (16 bits, less than) for the next code only",
              when && when->size() == 2 && (*when)[0].when && (*when)[0].when->address == 0x08803000 && (*when)[0].when->compare == Compare::Less &&
                  (*when)[0].when->value == 0x64 && !(*when)[1].when);
    }
    refuse("PSP", "_L 0x40001000 0x00030002", "without its second line");
    refuse("PSP", "_L 0x40001000 0x00000002+_L 0x00000063 0x00000001", "count of 0");
    refuse("PSP", "_L 0x40001000 0x10000001+_L 0x00000063 0x00000001", "more than 256");
    refuse("PSP", "_L 0xD0000001 0x10000040+_L 0x00003004 0x00000001", "joker");
    refuse("PSP", "_L 0x60123456 0x00000001", "pointer code");
    refuse("PSP", "_L 0xE1010064 0x00003000", "several lines");

    // PlayStation 2: raw codes, the same as .pnach lines, conditions for one and for several codes.
    expect("PlayStation 2", "00345678 000000FF", 0x00345678, 1, 0xFF);
    expect("PlayStation 2", "10345678 0000270F", 0x00345678, 2, 0x270F);
    expect("PlayStation 2", "20345678 000F423F", 0x00345678, 4, 0x000F423F);
    expect("PlayStation 2", "patch=1,EE,20345678,extended,000F423F", 0x00345678, 4, 0x000F423F);
    expect("PlayStation 2", "patch=1,EE,00345678,word,000F423F", 0x00345678, 4, 0x000F423F);
    expect("PlayStation 2", "patch=0,EE,00345678,short,270F", 0x00345678, 2, 0x270F);
    expect("PlayStation 2", "patch=1,EE,00345678,byte,7F", 0x00345678, 1, 0x7F);
    {
        auto one = ce::parseConsoleCheat("PlayStation 2", "D0345000 0000FFFE+20345678 00000001+20345680 00000002");
        check("PS2: a D condition covers one code", one && one->size() == 2 && (*one)[0].when && (*one)[0].when->size == 2 &&
                                                      (*one)[0].when->value == 0xFFFE && !(*one)[1].when);
        auto two = ce::parseConsoleCheat("PlayStation 2", "E102007F 10345000+20345678 00000001+20345680 00000002+20345688 00000003");
        check("PS2: an E condition (8 bits, not equal) covers its number of codes",
              two && two->size() == 3 && (*two)[0].when && (*two)[1].when && !(*two)[2].when && (*two)[0].when->size == 1 &&
                  (*two)[0].when->value == 0x7F && (*two)[0].when->compare == Compare::NotEqual && (*two)[0].when->address == 0x00345000);
    }
    refuse("PlayStation 2", "patch=1,IOP,00345678,word,1", "second processor");
    refuse("PlayStation 2", "patch=1,EE,00345678,double,1", "does not read");
    refuse("PlayStation 2", "patch=1,EE,0034,word", "patch=1,EE,ADDRESS,TYPE,VALUE");
    refuse("PlayStation 2", "60345678 00000000", "pointer code");
    refuse("PlayStation 2", "90123456 0C0D0E0F", "master or enable");

    // GameCube and Wii: Gecko writes at 0x80000000, a fill, a condition until E0.
    expect("GameCube / Wii", "04345678 000003E7", 0x80345678, 4, 0x3E7);
    expect("GameCube / Wii", "05345678 000003E7", 0x81345678, 4, 0x3E7);
    expect("GameCube / Wii", "02345678 00000063", 0x80345678, 2, 0x63);
    expect("GameCube / Wii", "00345678 000000FF", 0x80345678, 1, 0xFF);
    {
        auto fill = ce::parseConsoleCheat("GameCube / Wii", "02345678 0002270F");
        check("Gecko: a 16-bit fill writes the value count+1 times", fill && fill->size() == 3 && (*fill)[2].address == 0x8034567C && (*fill)[2].value == 0x270F);
        auto held = ce::parseConsoleCheat("GameCube / Wii", "28345000 00000400\n04345678 00000001\nE0000000 80008000\n04345680 00000002");
        check("Gecko: a 16-bit condition until the terminator",
              held && held->size() == 2 && (*held)[0].when && (*held)[0].when->address == 0x80345000 && (*held)[0].when->value == 0x400 && !(*held)[1].when);
        auto greater = ce::parseConsoleCheat("GameCube / Wii", "24345000 00000010+04345678 00000001");
        check("Gecko: 24 is 'greater than' on 32 bits", greater && greater->size() == 1 && (*greater)[0].when &&
                                                          (*greater)[0].when->compare == Compare::Greater && (*greater)[0].when->size == 4);
    }
    refuse("GameCube / Wii", "C2345678 00000002", "inserts program code");
    refuse("GameCube / Wii", "14345678 00000001", "relative to its pointer");
    refuse("GameCube / Wii", "28345000 FF000400+04345678 00000001", "bit mask");
    refuse("GameCube / Wii", "00345678 01FF00FF", "more than 256");

    // GameCube and Wii, Action Replay (decrypted) with "AR:" in front: writes, fills, conditions over one, two or all lines.
    expect("GameCube / Wii", "AR:04345678 000003E7", 0x80345678, 4, 0x3E7);
    expect("GameCube / Wii", "ar: 05345678 000003E7", 0x81345678, 4, 0x3E7);
    expect("GameCube / Wii", "AR:00345678 000000FF", 0x80345678, 1, 0xFF);
    {
        auto bytes = ce::parseConsoleCheat("GameCube / Wii", "AR:00345678 000002FF");
        auto gecko = ce::parseConsoleCheat("GameCube / Wii", "00345678 000002FF");
        check("AR: an 8-bit fill writes NN+1 bytes (the same words as Gecko write one)",
              bytes && bytes->size() == 3 && (*bytes)[2].address == 0x8034567A && (*bytes)[2].value == 0xFF && gecko && gecko->size() == 1);
        auto halves = ce::parseConsoleCheat("GameCube / Wii", "AR:02345678 0001270F");
        check("AR: a 16-bit fill", halves && halves->size() == 2 && (*halves)[1].address == 0x8034567A && (*halves)[1].size == 2 && (*halves)[1].value == 0x270F);
        auto all = ce::parseConsoleCheat("GameCube / Wii", "AR:8A345000 00000400+04345678 00000001+00000000 40000000+04345680 00000002");
        check("AR: a 16-bit condition over every line until 00000000 40000000",
              all && all->size() == 2 && (*all)[0].when && (*all)[0].when->address == 0x80345000 && (*all)[0].when->size == 2 &&
                  (*all)[0].when->value == 0x400 && (*all)[0].when->compare == Compare::Equal && !(*all)[1].when);
        auto oneLine = ce::parseConsoleCheat("GameCube / Wii", "AR:10345000 000000FF+04345678 00000001+04345680 00000002");
        check("AR: an 8-bit 'not equal' over one line",
              oneLine && oneLine->size() == 2 && (*oneLine)[0].when && (*oneLine)[0].when->size == 1 && (*oneLine)[0].when->compare == Compare::NotEqual &&
                  !(*oneLine)[1].when);
        auto twoLines = ce::parseConsoleCheat("GameCube / Wii", "AR:74345000 00000010+04345678 00000001+04345680 00000002+04345684 00000003");
        check("AR: a 32-bit 'above' over two lines",
              twoLines && twoLines->size() == 3 && (*twoLines)[0].when && (*twoLines)[0].when->size == 4 && (*twoLines)[0].when->compare == Compare::Greater &&
                  (*twoLines)[1].when && !(*twoLines)[2].when);
    }
    refuse("GameCube / Wii", "AR:42345678 00000001", "pointer code");
    refuse("GameCube / Wii", "AR:18345000 00000001+04345678 00000001", "signed");
    refuse("GameCube / Wii", "AR:C4345678 00000000", "master code");
    refuse("GameCube / Wii", "AR:00000000 80000000", "fill and slide");

    // Master System and Game Gear: Pro Action Replay at $C000-$DFFF (and its mirror); Game Genie codes patch the cartridge.
    expect("Master System", "00C0-1E05", 0xC01E, 1, 5);
    expect("Master System", "00C01E:05", 0xC01E, 1, 5);
    expect("Master System", "00E01E05", 0xC01E, 1, 5);
    expect("Master System", "C01E:05", 0xC01E, 1, 5);
    expect("Game Gear", "00DFFF-FF", 0xDFFF, 1, 0xFF);
    refuse("Master System", "00801E05", "cartridge ROM patch");
    refuse("Master System", "01C01E05", "starts with 00");
    refuse("Game Gear", "3E2-B4F-3BE", "Game Genie");

    // Dreamcast: CodeBreaker writes at 0x8C000000, listed from 0x0C000000.
    expect("Dreamcast", "00123456 000000FF", 0x0C123456, 1, 0xFF);
    expect("Dreamcast", "01123456 0000270F", 0x0C123456, 2, 0x270F);
    expect("Dreamcast", "02123456 000F423F", 0x0C123456, 4, 0x000F423F);
    {
        auto when = ce::parseConsoleCheat("Dreamcast", "0D123400 0000FFFB+02123456 00000001");
        check("Dreamcast: a condition for the next code", when && when->size() == 1 && (*when)[0].when && (*when)[0].when->address == 0x0C123400);
    }
    refuse("Dreamcast", "0E123456 00000001", "other than 00, 01, 02");

    // Sega Saturn: Pro Action Replay 1 (16 bits), 3 (8 bits), D (condition) at the console's address.
    expect("Sega Saturn", "16081234 03E7", 0x06081234, 2, 0x03E7);
    expect("Sega Saturn", "36081236 0063", 0x06081236, 1, 0x63);
    {
        auto when = ce::parseConsoleCheat("Sega Saturn", "D6081000 0001+16081234 0063");
        check("Saturn: a condition for the next code", when && when->size() == 1 && (*when)[0].when && (*when)[0].when->address == 0x06081000 &&
                                                       (*when)[0].when->value == 1 && (*when)[0].address == 0x06081234);
    }
    refuse("Sega Saturn", "F6000914 C305", "master code");
    refuse("Sega Saturn", "26081234 0001", "other than 1, 3");
    // Commodore 64: BASIC POKEs (decimal or $hex), several joined with ':', or a hex ADDRESS:VALUE.
    expect("Commodore 64", "POKE 53280,0", 0xD020, 1, 0);
    expect("Commodore 64", "poke $c000, 255", 0xC000, 1, 0xFF);
    expect("Commodore 64", "C000:3C", 0xC000, 1, 0x3C);
    {
        auto two = ce::parseConsoleCheat("Commodore 64", "POKE 2049,1:POKE 2050,2");
        check("two POKEs joined with ':'", two && two->size() == 2 && (*two)[1].address == 2050 && (*two)[1].value == 2);
    }
    refuse("Commodore 64", "POKE 70000,1", "0 to 65535");
    refuse("Commodore 64", "POKE 1024,300", "0 to 255");
    refuse("Commodore 64", "POKE 1024", "POKE address,value");
    // Sega 32X: its games' codes are the Mega Drive's, mostly for the 68K RAM.
    expect("Sega 32X", "FF0F46:0009", 0xFF0F46, 2, 9);
    check("the second RAM's table symbol", ce::consoleRamSymbol(0) == "CONSOLE_RAM" && ce::consoleRamSymbol(1) == "CONSOLE_RAM_2");

    // A cheat with a 32-bit condition as a table script: the size reaches the read.
    {
        auto held = ce::parseConsoleCheat("Nintendo DS", "52000100 00000064+02000200 00000001");
        const std::string script = held ? ce::consoleCheatScript(*held, "ds") : std::string();
        check("a 32-bit condition is read with 4 bytes in the script",
              script.find("readConsoleRam(0x2000100, 4)") != std::string::npos && script.find("== 0x64 then writeConsoleRam(0x2000200, 4, 0x1)") != std::string::npos);
    }
    printf("  writes, series, conditions and the refused code types of six consoles: %s\n", ok ? "OK" : "FAILED");
    // Cheat files of the emulators: PCSX2 .pnach (sections, and the older comments), PPSSPP's CWCheat file, Dolphin's [Gecko].
    bool files = true;
    {
        std::string kind;
        const auto pnach = ce::parseConsoleCheatFile("gametitle=A Game\n[Infinite Health]\ndescription=Never die\npatch=1,EE,20345678,extended,000F423F\n"
                                                     "patch=1,EE,00345680,byte,7F\n\n[Max Money]\npatch=1,EE,00345690,word,0098967F\n[Widescreen]\ngsaspectratio=16:9\n", &kind);
        const bool sections = pnach && kind == "PCSX2 patches" && pnach->size() == 2 && (*pnach)[0].description == "Infinite Health" &&
                              (*pnach)[0].code == "patch=1,EE,20345678,extended,000F423F+patch=1,EE,00345680,byte,7F" && (*pnach)[1].description == "Max Money";
        const auto read = sections ? ce::parseConsoleCheat("PlayStation 2", (*pnach)[0].code) : ce::parseConsoleCheat("", "");
        const auto older = ce::parseConsoleCheatFile("gametitle=A Game\ncomment=by someone\n//Infinite Health\npatch=1,EE,20345678,extended,000F423F\n//Max Money\n"
                                                     "patch=1,EE,00345690,word,0098967F\npatch=1,EE,00345694,word,1\n");
        const bool comments = older && older->size() == 2 && (*older)[0].description == "Infinite Health" && (*older)[1].description == "Max Money" &&
                              (*older)[1].code.find('+') != std::string::npos;
        const auto cw = ce::parseConsoleCheatFile("_S ULUS-10000\n_G A PSP Game\n_C0 Infinite HP\n_L 0x20123456 0x000003E7\n_C1 All items\n_L 0x80002000 0x00020003\n"
                                                  "_L 0x000000FF 0x00000001\n_C0 Nothing here\n", &kind);
        const bool psp = cw && kind == "CWCheat (PPSSPP)" && cw->size() == 2 && (*cw)[0].description == "Infinite HP" && !(*cw)[0].enabled &&
                         (*cw)[1].enabled && (*cw)[1].description == "All items";
        const auto items = psp ? ce::parseConsoleCheat("PSP", (*cw)[1].code) : ce::parseConsoleCheat("", "");
        const auto dolphin = ce::parseConsoleCheatFile("[Core]\nCPUThread = True\n[Gecko]\n$Infinite Health [someone]\n04345678 000003E7\n*a note\n$Moon Jump\n"
                                                       "28345000 00000400\n04345680 41000000\nE0000000 80008000\n[Gecko_Enabled]\n$Moon Jump\n[ActionReplay]\n$Other\n04000000 00000000\n", &kind);
        const bool gecko = dolphin && kind == "Dolphin Gecko and Action Replay codes" && dolphin->size() == 3 && (*dolphin)[0].description == "Infinite Health" &&
                           !(*dolphin)[0].enabled && (*dolphin)[1].description == "Moon Jump" && (*dolphin)[1].enabled &&
                           (*dolphin)[2].description == "Other" && (*dolphin)[2].code == "AR:04000000 00000000" && !(*dolphin)[2].enabled;
        const auto arOnly = ce::parseConsoleCheatFile("[ActionReplay]\n$Max Coins\n02345678 0000270F\n$Off\n04345680 00000001\n[ActionReplay_Enabled]\n$Max Coins\n", &kind);
        const bool actionReplay = arOnly && kind == "Dolphin Action Replay codes" && arOnly->size() == 2 && (*arOnly)[0].enabled && !(*arOnly)[1].enabled &&
                                  [&] { auto w = ce::parseConsoleCheat("GameCube / Wii", (*arOnly)[0].code); return w && w->size() == 1 && (*w)[0].size == 2; }();
        const auto jump = gecko ? ce::parseConsoleCheat("GameCube / Wii", (*dolphin)[1].code) : ce::parseConsoleCheat("", "");
        const auto cht = ce::parseConsoleCheatFile("cheats = 1\ncheat0_desc = \"Lives\"\ncheat0_code = \"7E0DBE:63\"\ncheat0_enable = false\n", &kind);
        const bool retro = cht && kind == "RetroArch cheats" && cht->size() == 1 && (*cht)[0].description == "Lives";
        const bool refused = !ce::parseConsoleCheatFile("just some text\n") && !ce::parseConsoleCheatFile("") &&
                             !ce::parseConsoleCheatFile("[Gecko]\n$Empty\n") && !ce::parseConsoleCheatFile(std::string((1 << 20) + 1, 'a'));
        files = sections && read && read->size() == 2 && comments && psp && items && items->size() == 2 && gecko && jump && jump->size() == 1 &&
                (*jump)[0].when && retro && refused && actionReplay;
        if (!files) printf("    sections=%d read=%d comments=%d psp=%d items=%d gecko=%d jump=%d retro=%d refused=%d ar=%d\n", sections, bool(read), comments, psp,
                           bool(items), gecko, bool(jump), retro, refused, actionReplay);
    }
    printf("  cheat files of PCSX2, PPSSPP, Dolphin and RetroArch give their cheats, on or off: %s\n", files ? "OK" : "FAILED");
    ok = ok && files;
    g_test_failures += ok ? 0 : 1;
}

void test_console_cheats() {
    printf("\n── Test: emulator cheat codes ──\n");
    bool ok = true;
    auto expect = [&](std::string_view console, std::string_view code, uint64_t address, unsigned size, uint64_t value) {
        auto r = ce::parseConsoleCheat(console, code);
        const bool good = r && r->size() == 1 && (*r)[0].address == address && (*r)[0].size == size && (*r)[0].value == value;
        if (!good) { ok = false; printf("  FAILED: %.*s %.*s -> %s\n", int(console.size()), console.data(), int(code.size()), code.data(),
                                        r ? "a different write" : r.error().c_str()); }
    };
    auto refuse = [&](std::string_view console, std::string_view code, std::string_view why) {
        auto r = ce::parseConsoleCheat(console, code);
        if (r || r.error().find(why) == std::string::npos) {
            ok = false;
            printf("  FAILED: %.*s should be refused (%.*s)\n", int(code.size()), code.data(), int(why.size()), why.data());
        }
    };
    expect("SNES", "7E0DBE63", 0x7E0DBE, 1, 0x63);           // Pro Action Replay
    expect("SNES", "000DBE09", 0x7E0DBE, 1, 0x09);           // bank 00 mirrors WRAM
    expect("SNES", "7E0DBE:63", 0x7E0DBE, 1, 0x63);
    refuse("SNES", "DD62-6DAD", "Game Genie");
    refuse("SNES", "008000FF", "ROM");
    expect("Nintendo 64", "8033B21E 0008", 0x8033B21E, 1, 0x08);   // GameShark 8-bit
    expect("Nintendo 64", "8133B218 0400", 0x8033B218, 2, 0x0400); // 16-bit
    refuse("Nintendo 64", "D033AFA1 0020", "no code after it");   // a condition alone
    refuse("Nintendo 64", "DE000400 0000", "boot");
    refuse("Nintendo 64", "50000302 0001", "no code after it");   // a repeat alone
    refuse("PlayStation", "50000000 0000+8009C3E8 0001", "count of 0");
    {
        // "Have all items": the next code for a row of addresses. 3 times, 2 bytes further, the value 1 higher.
        auto row = ce::parseConsoleCheat("Nintendo 64", "50000302 0001+8033B21E 0010");
        const bool rowOk = row && row->size() == 3 && (*row)[0].address == 0x8033B21E && (*row)[0].value == 0x10 &&
                           (*row)[1].address == 0x8033B220 && (*row)[1].value == 0x11 &&
                           (*row)[2].address == 0x8033B222 && (*row)[2].value == 0x12 && (*row)[2].size == 1;
        // On the PlayStation, with a condition before it: every write of the row waits for the condition.
        auto held = ce::parseConsoleCheat("PlayStation", "D009C3E8 0100+50000204 0000+8009C400 03E7+3009C500 0001");
        const bool heldOk = held && held->size() == 3 && (*held)[0].when && (*held)[1].when && !(*held)[2].when &&
                            (*held)[1].address == 0x8009C404 && (*held)[1].value == 0x03E7 && (*held)[2].address == 0x8009C500;
        // A byte value wraps in its byte; 255 writes is the most one code gives, and too many are refused.
        auto wrap = ce::parseConsoleCheat("Nintendo 64", "50000201 0001+8033B21E 00FF");
        const bool wrapOk = wrap && wrap->size() == 2 && (*wrap)[1].value == 0x00;
        const bool capOk = ce::parseConsoleCheat("Nintendo 64", "5000FF01 0000+8033B21E 0001").has_value() &&
                           !ce::parseConsoleCheat("Nintendo 64", "5000FF01 0000+8033B21E 0001+5000FF01 0000+8033C21E 0001");
        if (!(rowOk && heldOk && wrapOk && capOk)) {
            ok = false;
            printf("  FAILED: repeat codes (row=%d held=%d wrap=%d cap=%d)\n", rowOk, heldOk, wrapOk, capOk);
        }
    }
    expect("Mega Drive", "FFFA2E:0009", 0xFFFA2E, 2, 0x0009);
    refuse("Mega Drive", "ACBT-AA9L", "Game Genie");
    expect("NES", "0075:09", 0x0075, 1, 0x09);
    refuse("NES", "SXIOPO", "Game Genie");
    expect("Game Boy", "01FF16D0", 0xD016, 1, 0xFF);
    expect("Game Boy Advance", "32003A80 0063", 0x2003A80, 1, 0x63);
    expect("Game Boy Advance", "82003A80 1234", 0x2003A80, 2, 0x1234);
    refuse("Game Boy Advance", "72003A80 0001", "no code after it");
    refuse("Game Boy Advance", "42003A80 0001", "without its second line");
    refuse("Game Boy Advance", "42003A80 0001+00010000 0002", "count of 0");
    refuse("Game Boy Advance", "42003A80 0001+0001FFFF 0002", "too many");
    refuse("Game Boy Advance", "62003A80 00FF", "AND");
    refuse("Game Boy Advance", "9A3B5C7D 1234", "master or encryption");
    {
        // CodeBreaker: "while the buttons word is 03FB (Select held), 99 lives", and a slide code.
        using Compare = ce::ConsoleCheatCondition::Compare;
        auto held = ce::parseConsoleCheat("Game Boy Advance", "74000130 03FB+32003A80 0063");
        const bool heldOk = held && held->size() == 1 && (*held)[0].when && (*held)[0].when->address == 0x4000130 &&
                            (*held)[0].when->size == 2 && (*held)[0].when->value == 0x03FB && (*held)[0].when->compare == Compare::Equal;
        auto unless = ce::parseConsoleCheat("Game Boy Advance", "A2003A90 0000+82003A80 1234");
        const bool unlessOk = unless && unless->size() == 1 && (*unless)[0].when && (*unless)[0].when->compare == Compare::NotEqual;
        // 3 values from 2003A80, 4 bytes apart, starting at 0100 and 1 higher each; a code after it is not part of it.
        auto slide = ce::parseConsoleCheat("Game Boy Advance", "42003A80 0100+00010003 0004+32003B00 0007");
        const bool slideOk = slide && slide->size() == 4 && (*slide)[0].address == 0x2003A80 && (*slide)[0].value == 0x100 &&
                             (*slide)[0].size == 2 && (*slide)[1].address == 0x2003A84 && (*slide)[1].value == 0x101 &&
                             (*slide)[2].address == 0x2003A88 && (*slide)[2].value == 0x102 && (*slide)[3].address == 0x2003B00 &&
                             !(*slide)[0].when;
        auto heldSlide = ce::parseConsoleCheat("Game Boy Advance", "74000130 03FB+42003A80 FFFF+00010002 0002");
        const bool heldSlideOk = heldSlide && heldSlide->size() == 2 && (*heldSlide)[0].when && (*heldSlide)[1].when &&
                                 (*heldSlide)[1].value == 0x0000;   // FFFF + 1 wraps in 16 bits
        if (!(heldOk && unlessOk && slideOk && heldSlideOk)) {
            ok = false;
            printf("  FAILED: CodeBreaker conditions and slide codes (held=%d unless=%d slide=%d heldSlide=%d)\n", heldOk, unlessOk, slideOk, heldSlideOk);
        }
    }
    expect("PlayStation", "8009C3E8 03E7", 0x8009C3E8, 2, 0x03E7);
    expect("PlayStation", "3009C3E8 0063", 0x8009C3E8, 1, 0x63);
    refuse("PlayStation", "D009C3E8 0000", "no code after it");
    refuse("PlayStation", "D009C3E8 0000+E009C3E8 0001+8009C3E8 03E7", "two conditional codes");
    refuse("PlayStation", "D509C3E8 0000+8009C3E8 03E7", "D4-DF");
    {
        // "While L is held, 99 lives": the condition goes onto the code after it, not onto later ones.
        using Compare = ce::ConsoleCheatCondition::Compare;
        auto n64 = ce::parseConsoleCheat("Nintendo 64", "D033AFA1 0020+8033B21E 0063+8133B218 0400");
        const bool n64Ok = n64 && n64->size() == 2 && (*n64)[0].address == 0x8033B21E && (*n64)[0].when &&
                           (*n64)[0].when->address == 0x8033AFA1 && (*n64)[0].when->size == 1 && (*n64)[0].when->value == 0x20 &&
                           (*n64)[0].when->compare == Compare::Equal && !(*n64)[1].when;
        auto n64Not = ce::parseConsoleCheat("Nintendo 64", "D333AFA0 1234\n8133B218 0400");
        const bool notOk = n64Not && n64Not->size() == 1 && (*n64Not)[0].when && (*n64Not)[0].when->size == 2 &&
                           (*n64Not)[0].when->compare == Compare::NotEqual && (*n64Not)[0].when->value == 0x1234;
        auto psx = ce::parseConsoleCheat("PlayStation", "E209C3E8 0005+3009C3EA 0009");
        const bool psxOk = psx && psx->size() == 1 && (*psx)[0].when && (*psx)[0].when->compare == Compare::Less &&
                           (*psx)[0].when->size == 1 && (*psx)[0].when->address == 0x8009C3E8 &&
                           (*psx)[0].when->text() == "[0x8009C3E8] < 0x5 (1 byte)";
        const ce::ConsoleCheatCondition less{0, 1, 5, Compare::Less}, above{0, 2, 0x100, Compare::Greater},
                                        same{0, 1, 0x20, Compare::Equal}, other{0, 2, 0x20, Compare::NotEqual};
        const bool holds = less.holds(4) && !less.holds(5) && less.holds(0x104) /* only the low byte counts */ &&
                           above.holds(0x101) && !above.holds(0x100) && same.holds(0x20) && !same.holds(0x21) &&
                           other.holds(0x21) && !other.holds(0x20);
        const std::string script = n64 ? ce::consoleCheatScript(*n64, "9; os.exit() --") : "";
        const bool scripted = script.find("wolfCode_9osexit = createTimer(nil, false)") != std::string::npos &&
                              script.find("if (readConsoleRam(0x8033AFA1, 1) or -1) == 0x20 then writeConsoleRam(0x8033B21E, 1, 0x63) end") != std::string::npos &&
                              script.find("\n    writeConsoleRam(0x8033B218, 2, 0x400)\n") != std::string::npos &&
                              script.find("[DISABLE]") != std::string::npos && script.find("os.exit") == std::string::npos;
        if (!(n64Ok && notOk && psxOk && holds && scripted)) {
            ok = false;
            printf("  FAILED: conditional codes (n64=%d not=%d psx=%d holds=%d script=%d)\n", n64Ok, notOk, psxOk, holds, scripted);
        }
    }
    {
        auto two = ce::parseConsoleCheat("SNES", "7E0DBE63+7E0DBF09");
        if (!two || two->size() != 2 || (*two)[1].address != 0x7E0DBF) { ok = false; printf("  FAILED: joined codes\n"); }
    }
    const std::string cht = "cheats = 3\n\ncheat0_desc = \"Infinite Lives\"\ncheat0_code = \"7E0DBE63\"\ncheat0_enable = false\n"
                            "cheat1_desc = \"Both\"\ncheat1_code = \"7E0DBE63+7E0DBF09\"\ncheat1_enable = true\n"
                            "cheat2_desc = \"No code\"\ncheat2_enable = true\ncheat99999999_code = \"x\"\n";
    auto list = ce::parseRetroArchCht(cht);
    if (!list || list->size() != 2 || (*list)[0].description != "Infinite Lives" || !(*list)[1].enabled || (*list)[1].code != "7E0DBE63+7E0DBF09") {
        ok = false;
        printf("  FAILED: RetroArch .cht (%s)\n", list ? "contents" : list.error().c_str());
    }
    if (ce::parseRetroArchCht("cheats = 0\n") || ce::parseConsoleCheat("SNES", std::string(5000, '7'))) {
        ok = false;
        printf("  FAILED: empty file or a huge code was accepted\n");
    }
    printf("  RAM codes for seven consoles, conditions on the next code, ROM patches refused, .cht files: %s\n", ok ? "OK" : "FAILED");
}

// Console RAM as emulator cores store it: by console address, with N64's
// host-order 32-bit words and the Mega Drive's host-order 16-bit words.
void test_table_catalog() {
    printf("\n── Test: shared tables: the review and the catalog ──\n");
    using namespace ce;
    auto kinds = [](const std::vector<TableReviewFinding>& found) {
        std::string out;
        for (const auto& f : found) out += f.kind + " ";
        return out;
    };
    // What a table's Lua may not do without a person looking at it.
    const bool shell = kinds(reviewLua("shellExecute('xdg-open', 'x')", "t")) == "shell " &&
                       kinds(reviewLua("os.execute('rm -rf ~')", "t")) == "shell " &&
                       kinds(reviewLua("local p = io.popen('id')", "t")) == "shell ";
    const bool files = kinds(reviewLua("local f = io.open('/etc/passwd')", "t")) == "file " &&
                       kinds(reviewLua("os.remove(path)", "t")) == "file " &&
                       kinds(reviewLua("ms.saveToFile('x')", "t")) == "file " &&
                       kinds(reviewLua("writeBytesLocal(a, 1)", "t")) == "file ";
    const bool network = kinds(reviewLua("local i = getInternet() local t = i.getURL('https://example.org/x')", "t")) == "network network network " &&
                         kinds(reviewLua("local http = require('socket.http')", "t")).find("network") != std::string::npos;
    const bool library = kinds(reviewLua("injectDLL('x.dll')", "t")) == "library " && kinds(reviewLua("local ffi = require 'ffi'", "t")) == "library ";
    // Hidden code: encoded data run through load, number escapes, bytecode.
    const std::string blob(400, 'Q');
    std::string escapes;
    for (int i = 0; i < 120; ++i) escapes += "\\104";
    const bool hidden = kinds(reviewLua("load(decode('" + blob + "'))()", "t")) == "obfuscated " &&
                        kinds(reviewLua("local s = '" + escapes + "'", "t")) == "obfuscated " &&
                        kinds(reviewLua("decodeFunction('abc')()", "t")) == "obfuscated " &&
                        kinds(reviewLua("local s = '\\27Lua'", "t")) == "obfuscated ";
    // Ordinary table code is clean: memory reads and writes, timers, forms,
    // a link in a text, the same names inside comments or as parts of words.
    const bool clean = reviewLua("local hp = readInteger('game.exe+1234')\nwriteFloat(a + 8, 100)\n"
                                 "local t = createTimer(nil) t.Interval = 100 t.OnTimer = function() end\n"
                                 "-- os.execute('x') is not used here\n--[[ io.open(x) ]]\n"
                                 "showMessage('see https://example.org for the guide')\n"
                                 "local pos = {} pos.executed = true local studio = {} studio.opened = 1\n"
                                 "local reloadfile = 1 local f = load('return 1')", "t").empty();
    printf("  Lua: shell, files, network, libraries and hidden code found; ordinary code clean: %s\n",
           shell && files && network && library && hidden && clean ? "OK" : "FAILED");
    if (!(shell && files && network && library && hidden && clean))
        printf("    shell %d files %d network %d library %d hidden %d clean %d\n", shell, files, network, library, hidden, clean);

    // Auto Assembler: its {$lua} blocks are Lua; loadlibrary and {$c} are named.
    const auto aa = reviewAutoAssembler("[ENABLE]\n{$lua}\nos.execute('x')\n{$asm}\nloadlibrary(evil.dll)\n// loadbinary(x) in a comment\n"
                                        "alloc(newmem,2048)\nnewmem:\n  mov eax,1\n[DISABLE]\ndealloc(newmem)\n", "cheat 'x'");
    const bool aaOk = kinds(aa) == "shell library " && aa[0].where.find("{$lua}") != std::string::npos &&
                      reviewAutoAssembler("[ENABLE]\nalloc(newmem,64)\nnewmem:\n  nop\n  jmp return\n[DISABLE]\ndealloc(newmem)\n", "c").empty();
    printf("  Auto Assembler: {$lua} blocks read as Lua, loadlibrary named, a plain hook clean: %s\n", aaOk ? "OK" : "FAILED");

    // A whole table, and its bytes.
    CheatTable table;
    table.gameName = "Test Game";
    table.author = "someone";
    table.luaScript = "local x = readInteger(0x1000)";
    CheatEntry group; group.isGroup = true; group.description = "Player";
    CheatEntry health; health.description = "Infinite health"; health.autoAsmScript = "[ENABLE]\nnop\n[DISABLE]\nnop\n";
    CheatEntry bad; bad.description = "Bonus"; bad.luaScript = "shellExecute('curl', 'x')";
    table.entries = {group, health};
    const std::string xml = "<?xml version=\"1.0\"?>\n<CheatTable></CheatTable>\n";
    const TableReview good = reviewSharedTable(table, xml);
    table.entries.push_back(bad);
    const TableReview flagged = reviewSharedTable(table, xml);
    const TableReview binary = reviewTableBytes(std::string("<CheatTable>") + std::string("\0\1\2", 3) + "</CheatTable>");
    const TableReview embedded = reviewTableBytes("<CheatTable><Files><File Encoding=\"Ascii85\">abc</File></Files></CheatTable>");
    const TableReview notTable = reviewTableBytes("#!/bin/sh\nrm -rf ~\n");
    const TableReview scriptsOnly = reviewTableScripts(table);
    const bool whole = scriptsOnly.findings.size() == 1 && scriptsOnly.cheats == 2 && good.clean() && good.cheats == 1 && good.scripts == 1 && good.luaScripts == 1 && !flagged.clean() &&
                       flagged.findings.size() == 1 && flagged.findings[0].kind == "shell" && flagged.findings[0].where == "cheat 'Bonus'" &&
                       !binary.clean() && binary.findings[0].kind == "binary" && !embedded.clean() && !notTable.clean() &&
                       formatTableReview(good, "t").find("clean") != std::string::npos &&
                       formatTableReview(flagged, "t").find("[shell] cheat 'Bonus'") != std::string::npos &&
                       tableReviewJson(flagged).find("\"clean\":false") != std::string::npos;
    printf("  a table: counts, the cheat a finding is in, bytes that are not text, embedded files: %s\n", whole ? "OK" : "FAILED");

    // The catalog: what is written reads back; what could leave the folder is refused.
    TableCatalog catalog;
    CatalogEntry a = catalogEntryFor(table, xml, "tables/test-game/Test Game.CT");
    a.game = "Test Game"; a.processes = {"testgame.exe", "TestGame.x86_64"}; a.steamAppId = 12345; a.updated = "2026-12-01";
    CatalogEntry b = a;
    b.file = "tables/other/other.wce"; b.game = "Other Adventure"; b.title = "Infinite gold"; b.processes = {"other"}; b.updated = "2026-11-01"; b.steamAppId = 0;
    catalog.entries = {a, b};
    const auto back = parseTableCatalog(writeTableCatalog(catalog));
    const bool roundTrip = back && back->entries.size() == 2 && back->entries[0].file == a.file && back->entries[0].sha256 == a.sha256 &&
                           back->entries[0].size == xml.size() && back->entries[0].cheats == 2 && back->entries[0].steamAppId == 12345 &&
                           back->entries[0].processes.size() == 2 && a.sha256.size() == 64;
    auto withFile = [&](const std::string& file) {
        TableCatalog c;
        CatalogEntry e = a;
        e.file = file;
        c.entries = {e};
        return parseTableCatalog(writeTableCatalog(c)).has_value();
    };
    const bool paths = catalogPathAllowed("tables/hollow-knight/Hollow Knight (1.5).CT") && catalogPathAllowed("tables/x/y.wce") &&
                       !withFile("tables/../../etc/passwd.CT") && !withFile("/etc/passwd.CT") && !withFile("tables/x/.hidden.CT") &&
                       !withFile("tables/x/run.sh") && !withFile("other/x.CT") && !withFile("tables/x/y.CT?z") &&
                       !withFile("tables/x/y%2e%2e.CT") && !withFile("tables//x.CT");
    const bool refusals = !parseTableCatalog("[]") && !parseTableCatalog("{\"version\":2,\"tables\":[]}") &&
                          !parseTableCatalog("{\"version\":1}") && parseTableCatalog("{\"version\":1,\"tables\":[]}") &&
                          !parseTableCatalog("{\"version\":1,\"tables\":[{\"file\":\"tables/x/y.CT\",\"game\":\"G\",\"size\":10,\"sha256\":\"abc\"}]}") &&
                          !parseTableCatalog(std::string(kTableCatalogMaxBytes + 1, ' '));
    printf("  the catalog: written and read back, paths outside the tables folder and bad entries refused: %s\n",
           roundTrip && paths && refusals ? "OK" : "FAILED");
    if (!(roundTrip && paths && refusals)) printf("    round trip %d paths %d refusals %d\n", roundTrip, paths, refusals);

    // Search: words in the game, the title or the author; the running game first.
    const auto byWord = searchTableCatalog(*back, "adventure gold");
    const auto byProcess = searchTableCatalog(*back, "", "/games/TestGame/testgame.exe");
    const auto proton = searchTableCatalog(*back, "", "other.exe");
    const auto all = searchTableCatalog(*back, "");
    const auto first = searchTableCatalog(*back, "e", "testgame");
    const bool search = byWord.size() == 1 && byWord[0]->game == "Other Adventure" && byProcess.size() == 1 &&
                        byProcess[0]->game == "Test Game" && proton.size() == 1 && proton[0]->game == "Other Adventure" &&
                        all.size() == 2 && all[0]->game == "Other Adventure" && first.size() == 2 && first[0]->game == "Test Game" &&
                        searchTableCatalog(*back, "nothing here").empty();
    RunningGame steam; steam.steamAppId = 12345;
    RunningGame titled; titled.title = "other  adventure!";
    RunningGame byNames; byNames.processes = {"wine64-preloader", "TESTGAME.EXE"};
    RunningGame stranger; stranger.processes = {"bash"}; stranger.title = "ot";
    const bool running = searchTableCatalog(*back, "", steam).size() == 1 && searchTableCatalog(*back, "", steam)[0]->game == "Test Game" &&
                         searchTableCatalog(*back, "", titled).size() == 1 && searchTableCatalog(*back, "", titled)[0]->game == "Other Adventure" &&
                         searchTableCatalog(*back, "", byNames).size() == 1 && searchTableCatalog(*back, "", stranger).empty() &&
                         searchTableCatalog(*back, "", RunningGame{}).size() == 2;
    const auto own = ce::os::processProgramNames(getpid());
    const bool ownNames = !own.empty() && std::find(own.begin(), own.end(), "cecore_test") != own.end() &&
                          ce::os::processProgramNames(0x3fffff).empty();
    printf("  search: by words, by the running game's process, Steam app ID or title, that game first: %s\n",
           search && running && ownNames ? "OK" : "FAILED");

    // Addresses: only this repository's raw files; a download is checked against its entry.
    const CatalogSource source;
    const std::string url = catalogFileUrl(source, a);
    CatalogSource odd; odd.repository = "evil/../x";
    CatalogSource branch; branch.branch = "main/../../other";
    const bool urls = catalogIndexUrl(source) == "https://raw.githubusercontent.com/wolfyrion/Wolf-CE-tables/main/index.json" &&
                      url == "https://raw.githubusercontent.com/wolfyrion/Wolf-CE-tables/main/tables/test-game/Test%20Game.CT" &&
                      catalogUrlAllowed(source, url) && catalogUrlAllowed(source, catalogIndexUrl(source)) &&
                      !catalogUrlAllowed(source, "http://raw.githubusercontent.com/wolfyrion/Wolf-CE-tables/main/index.json") &&
                      !catalogUrlAllowed(source, "https://raw.githubusercontent.com/someone/else/main/tables/x/y.CT") &&
                      !catalogUrlAllowed(source, "https://raw.githubusercontent.com/wolfyrion/Wolf-CE-tables/main/tables/../../../x/y.CT") &&
                      !catalogUrlAllowed(source, "https://raw.githubusercontent.com.evil.example/wolfyrion/Wolf-CE-tables/main/index.json") &&
                      !catalogUrlAllowed(source, "https://raw.githubusercontent.com/wolfyrion/Wolf-CE-tables/main/README.md") &&
                      !catalogUrlAllowed(source, "https://raw.githubusercontent.com/wolfyrion/Wolf-CE-tables/main/tables/%2e%2E/%2e%2e/x.CT") &&
                      !catalogUrlAllowed(source, "https://raw.githubusercontent.com/wolfyrion/Wolf-CE-tables/main/tables/x%2Fy.CT") &&
                      catalogIndexUrl(odd).empty() && catalogIndexUrl(branch).empty() && catalogFileUrl(odd, a).empty() &&
                      catalogRepositoryAllowed("wolfyrion/Wolf-CE-tables") && !catalogRepositoryAllowed("a/b/c") && !catalogRepositoryAllowed("a b/c");
    std::string changed = xml;
    changed[5] = 'X';
    CatalogEntry binaryEntry = catalogEntryFor(table, std::string("<a>\0</a>", 8), "tables/x/y.CT");
    const bool download = checkDownloadedTable(a, xml).has_value() && !checkDownloadedTable(a, changed) && !checkDownloadedTable(a, xml + " ") &&
                          !checkDownloadedTable(binaryEntry, std::string("<a>\0</a>", 8)) &&
                          catalogDownloadName(a) == "Test Game.CT";
    CatalogEntry hand; hand.file = "../../.bashrc";
    const bool names = catalogDownloadName(hand) == "bashrc" || catalogDownloadName(hand).find('/') == std::string::npos;
    printf("  addresses: this repository's raw files only; a download must match its size and SHA-256 and be text: %s\n",
           urls && download && names ? "OK" : "FAILED");
    if (!(urls && download && names)) printf("    urls %d download %d names %d (%s)\n", urls, download, names, url.c_str());
}

void test_console_ram_layout() {
    printf("\n── Test: console RAM layouts (libretro cores) ──\n");
    bool ok = true;
    auto check = [&](bool cond, const char* what) { if (!cond) { ok = false; printf("  FAILED: %s\n", what); } };
    // N64: RDRAM bytes 0x80000000.. = 11 22 33 44 55 66 77 88, stored as host
    // little-endian words: 44 33 22 11 88 77 66 55.
    alignas(8) uint8_t rdram[8] = {0x44, 0x33, 0x22, 0x11, 0x88, 0x77, 0x66, 0x55};
    const auto n64 = ce::libretroCoreLayout("/usr/lib/libretro/mupen64plus_next_libretro.so");
    check(n64 && n64->console == "Nintendo 64" && n64->swizzle == 3 && n64->consoleBase == 0x80000000, "N64 layout");
    ce::ConsoleRam r{"Nintendo 64", "test", "system RAM", reinterpret_cast<uintptr_t>(rdram), sizeof(rdram), 0x80000000, 3, true};
    auto read = [&](uint64_t a, size_t n) -> uint64_t {
        auto h = r.hostAddress(a, n);
        if (!h) return ~0ull;
        uint64_t v = 0;
        std::memcpy(&v, reinterpret_cast<void*>(*h), n);
        return v;
    };
    check(read(0x80000000, 4) == 0x11223344 && read(0x80000004, 4) == 0x55667788, "N64 words");
    check(read(0x80000000, 2) == 0x1122 && read(0x80000002, 2) == 0x3344 && read(0x80000006, 2) == 0x7788, "N64 halfwords");
    check(read(0x80000000, 1) == 0x11 && read(0x80000003, 1) == 0x44 && read(0x80000005, 1) == 0x66, "N64 bytes");
    check(read(0x80000001, 2) == 0x2233, "N64 halfword inside a word");
    {
        ce::os::LinuxProcessHandle self(getpid());
        const auto words = r.scan(self, 4, 0x55667788);
        const auto bytes = r.scan(self, 1, 0x66);
        const std::vector<uint64_t> among = {0x80000000, 0x80000004};
        const auto narrowed = r.scan(self, 4, 0x11223344, &among);
        check(words == std::vector<uint64_t>{0x80000004} && bytes == std::vector<uint64_t>{0x80000005} &&
              narrowed == std::vector<uint64_t>{0x80000000}, "N64 scan by console value");
    }
    check(!r.hostAddress(0x80000003, 2) && !r.hostAddress(0x80000002, 4) && !r.hostAddress(0x80000000, 8) &&
          !r.hostAddress(0x80000008, 1) && !r.hostAddress(0x7FFFFFFF, 1), "N64 misaligned or outside");
    // Mega Drive: 68K RAM bytes FF0000.. = AA BB CC DD stored as AA BB swapped per word.
    alignas(4) uint8_t wram[4] = {0xBB, 0xAA, 0xDD, 0xCC};
    ce::ConsoleRam md{"Mega Drive", "test", "system RAM", reinterpret_cast<uintptr_t>(wram), sizeof(wram), 0xFF0000, 1, true};
    r = md;
    check(read(0xFF0000, 2) == 0xAABB && read(0xFF0002, 2) == 0xCCDD && read(0xFF0001, 1) == 0xBB && read(0xFF0002, 1) == 0xCC,
          "Mega Drive words and bytes");
    {
        // A 32-bit Mega Drive value spans two stored words: read and written whole.
        ce::os::LinuxProcessHandle self(getpid());
        check(md.readValue(self, 0xFF0000, 4) == std::optional<uint64_t>(0xAABBCCDD), "Mega Drive long read");
        check(md.writeValue(self, 0xFF0000, 4, 0x11223344) && wram[0] == 0x22 && wram[1] == 0x11 && wram[2] == 0x44 &&
              wram[3] == 0x33, "Mega Drive long write");
        check(!md.readValue(self, 0xFF0001, 4) && !md.readValue(self, 0xFF0004, 1), "Mega Drive misaligned or outside");
    }
    // SNES: plain little-endian bytes.
    const auto snes = ce::libretroCoreLayout("snes9x_libretro.so");
    check(snes && snes->console == "SNES" && snes->consoleBase == 0x7E0000 && snes->swizzle == 0, "SNES layout");
    alignas(4) uint8_t sram[4] = {0x34, 0x12, 0x5A, 0x5A};
    r = ce::ConsoleRam{"SNES", "test", "system RAM", reinterpret_cast<uintptr_t>(sram), sizeof(sram), 0x7E0000, 0, false};
    check(read(0x7E0000, 4) == 0x5A5A1234 && read(0x7E0001, 2) == 0x5A12, "SNES any alignment");
    check(!ce::libretroCoreLayout("libc.so.6") && !ce::libretroCoreLayout("unknowncore_libretro.so"), "unknown cores");
    {
        const auto saturn = ce::libretroCoreLayout("/usr/lib/libretro/yabause_libretro.so");
        const auto kronos = ce::libretroCoreLayout("kronos_libretro.so");
        check(saturn && kronos && saturn->console == "Sega Saturn" && saturn->consoleBase == 0x06000000 && saturn->swizzle == 1 &&
              saturn->bigEndianConsole && ce::canonicalConsoleAddress("Sega Saturn", 0x26080000) == 0x06080000,
              "Yabause and Kronos are the Saturn, its high work RAM from 0x06000000, the cache-through mirror folded");
        // Big-endian words stored with their bytes swapped (swizzle 1): the word 0x5A5A1234 at 0x06000000.
        alignas(4) uint8_t wram[4] = {0x5A, 0x5A, 0x34, 0x12};
        r = ce::ConsoleRam{"Sega Saturn", "test", "high work RAM", reinterpret_cast<uintptr_t>(wram), sizeof(wram), 0x06000000, 1, true};
        ce::os::LinuxProcessHandle self(getpid());
        check(r.readValue(self, 0x06000000, 4) == std::optional<uint64_t>(0x5A5A1234) && read(0x06000002, 2) == 0x1234 && read(0x06000003, 1) == 0x34,
              "Saturn words read big-endian");
        // A 32X game in PicoDrive: its SDRAM and the Mega Drive's 68K RAM; each
        // address is taken in the RAM that holds it (or its cache-through mirror).
        alignas(4) uint8_t sdram[4] = {0x5A, 0x5A, 0x34, 0x12}, m68k[4] = {0x12, 0x34, 0x56, 0x78};
        const std::vector<ce::ConsoleRam> both = {
            {"Sega 32X", "test", "SDRAM", reinterpret_cast<uintptr_t>(sdram), sizeof(sdram), 0x06000000, 1, true},
            {"Mega Drive", "test", "system RAM", reinterpret_cast<uintptr_t>(m68k), sizeof(m68k), 0xFF0000, 1, true}};
        check(&ce::consoleRamAt(both, 0x06000002) == &both[0] && &ce::consoleRamAt(both, 0x26000000) == &both[0] &&
              &ce::consoleRamAt(both, 0xFF0002) == &both[1] && &ce::consoleRamAt(both, 0x1234) == &both[0] &&
              ce::consoleRamAt(both, 0xFF0000).readValue(self, 0xFF0000, 2) == std::optional<uint64_t>(0x3412) &&
              both[0].readValue(self, 0x06000000, 4) == std::optional<uint64_t>(0x5A5A1234) &&
              ce::consoleCpu(both[0]) == ce::consoleCpu(ce::ConsoleRam{"Sega Saturn"}),
              "32X: the SDRAM or the 68K RAM by address, the first when neither holds it; SH-2 code");
    }
    {
        const auto ps2 = ce::libretroCoreLayout("/usr/lib/libretro/play_libretro.so");
        check(ps2 && ps2->console == "PlayStation 2" && ps2->consoleBase == 0 && ce::canonicalConsoleAddress("PlayStation 2", 0x20200000) == 0x00200000 &&
              ce::canonicalConsoleAddress("PlayStation 2", 0x80200000) == 0x00200000, "the Play! core is the PlayStation 2, its RAM from 0, mirrors folded");
    }
    {
        // mGBA: 256 KiB is an Advance game; 32 KiB a Game Boy game, or with
        // the Advance's 96 KiB of video RAM (newer cores) an Advance game.
        const auto big = ce::libretroCoreLayout("mgba_libretro.so", 0x40000);
        const auto gb = ce::libretroCoreLayout("mgba_libretro.so", 0x8000, 0x4000);
        const auto old = ce::libretroCoreLayout("mgba_libretro.so", 0x8000);
        const auto newer = ce::libretroCoreLayout("mgba_libretro.so", 0x8000, ce::kGbaVideoRamSize);
        check(big && big->console == "Game Boy Advance" && gb && gb->console == "Game Boy" && old && old->console == "Game Boy" &&
              newer && newer->console == "Game Boy Advance" && newer->consoleBase == 0x02000000,
              "mGBA: an Advance game by its video RAM when the core names 32 KiB");
    }
    {
        const auto gc = ce::libretroCoreLayout("dolphin_libretro.so");
        check(gc && gc->console == "GameCube / Wii" && gc->consoleBase == 0x80000000 && gc->bigEndianConsole && gc->swizzle == 0 &&
              ce::canonicalConsoleAddress("GameCube / Wii", 0xC0100000) == 0x80100000 &&
              ce::canonicalConsoleAddress("GameCube / Wii", 0x00100000) == 0x80100000 &&
              ce::canonicalConsoleAddress("GameCube / Wii", 0x90000010) == 0x90000010,
              "the Dolphin core is the GameCube, big-endian from 0x80000000, mirrors folded");
    }
    {
        // Play!'s JIT code is writable and executable but not readable
        // ("-wxp"): it is read all the same, and a page with no access is not.
        const long page = sysconf(_SC_PAGESIZE);
        auto* code = static_cast<uint8_t*>(mmap(nullptr, page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
        auto* none = static_cast<uint8_t*>(mmap(nullptr, page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
        const uint8_t bytes[4] = {0x89, 0x48, 0x04, 0xC3};
        std::memcpy(code + 0x110, bytes, sizeof(bytes));
        mprotect(code, page, PROT_WRITE | PROT_EXEC);
        mprotect(none, page, PROT_NONE);
        ce::os::LinuxProcessHandle self(getpid());
        uint8_t got[4] = {};
        const auto read = self.read(reinterpret_cast<uintptr_t>(code) + 0x110, got, sizeof(got));
        const auto refused = self.read(reinterpret_cast<uintptr_t>(none), got + 0, 1);
        check(read && *read == sizeof(got) && std::memcmp(got, bytes, sizeof(bytes)) == 0 && !refused,
              "code mapped without read permission is read, a page without access is not");
        munmap(code, page);
        munmap(none, page);
    }
    {
        // A core that runs two consoles says which by its RAM's size; the byte-wide consoles.
        const auto mega = ce::libretroCoreLayout("genesis_plus_gx_libretro.so", 0x10000), master = ce::libretroCoreLayout("genesis_plus_gx_libretro.so", 0x2000),
                   unsized = ce::libretroCoreLayout("picodrive_libretro.so"), gba = ce::libretroCoreLayout("mgba_libretro.so", 0x40000),
                   gb = ce::libretroCoreLayout("mgba_libretro.so", 0x8000), ngp = ce::libretroCoreLayout("mednafen_ngp_libretro.so", 0x3000),
                   atari = ce::libretroCoreLayout("stella_libretro.so", 0x80), ds = ce::libretroCoreLayout("melondsds_libretro.so");
        check(mega && mega->console == "Mega Drive" && mega->swizzle == 1 && master && master->console == "Master System" && master->consoleBase == 0xC000 &&
                  master->swizzle == 0 && !master->bigEndianConsole && unsized && unsized->console == "Mega Drive",
              "Genesis Plus GX with 8 KiB of RAM runs a Master System game");
        check(gba && gba->console == "Game Boy Advance" && gb && gb->console == "Game Boy" && gb->consoleBase == 0xC000, "mGBA with a Game Boy's RAM");
        check(ngp && ngp->console == "Neo Geo Pocket" && ngp->consoleBase == 0x4000 && atari && atari->console == "Atari 2600" && atari->consoleBase == 0x80 &&
                  ds && ds->console == "Nintendo DS", "more cores and consoles");
        bool listed = false;
        for (const auto& layout : ce::knownConsoleLayouts()) listed = listed || (layout.console == "Master System" && layout.consoleBase == 0xC000);
        check(listed, "the new consoles can be placed by hand");
    }
    {
        // Placed by one known value: a SNES WRAM buffer whose console byte
        // 0x7E1234 is at a known host address.
        ce::os::LinuxProcessHandle self(getpid());
        static uint8_t snesRam[0x20000];
        snesRam[0x1234] = 0x77;
        auto placed = ce::placeConsoleRam(self, "SNES", 0x7E1234, reinterpret_cast<uintptr_t>(&snesRam[0x1234]));
        check(placed && placed->hostBase == reinterpret_cast<uintptr_t>(snesRam) && placed->size == 0x20000 &&
              placed->readValue(self, 0x7E1234, 1) == std::optional<uint64_t>(0x77), "placed SNES RAM");
        // N64 through the uncached mirror: rounded down to a word, as a 32-bit scan finds it.
        static uint32_t n64Ram[(8u << 20) / 4];
        n64Ram[0x100] = 0x5A5A1234;
        auto n64Placed = ce::placeConsoleRam(self, "Nintendo 64", 0xA0000402, reinterpret_cast<uintptr_t>(&n64Ram[0x100]));
        check(n64Placed && n64Placed->hostBase == reinterpret_cast<uintptr_t>(n64Ram) &&
              n64Placed->readValue(self, 0x80000400, 4) == std::optional<uint64_t>(0x5A5A1234), "placed N64 RAM (mirror)");
        check(!ce::placeConsoleRam(self, "SNES", 0x7D0000, reinterpret_cast<uintptr_t>(snesRam)) &&
              !ce::placeConsoleRam(self, "Atari Jaguar", 0, reinterpret_cast<uintptr_t>(snesRam)) &&
              !ce::placeConsoleRam(self, "SNES", 0x7E0000, 0x1000), "placement outside, unknown console or unmapped refused");
        check(ce::knownConsoleLayouts().size() >= 12, "known console layouts");
        // An Amiga's chip RAM, kept in the Amiga's (big-endian) byte order as UAE keeps it.
        static uint8_t chip[512u << 10];
        const uint8_t marker[] = {0x5A, 0x5A, 0x12, 0x34};
        std::memcpy(&chip[0x60000], marker, 4);
        auto amiga = ce::placeConsoleRam(self, "Amiga", 0x60000, reinterpret_cast<uintptr_t>(&chip[0x60000]));
        check(amiga && amiga->hostBase == reinterpret_cast<uintptr_t>(chip) && amiga->size == (512u << 10) &&
                  amiga->readValue(self, 0x60000, 4) == std::optional<uint64_t>(0x5A5A1234) &&
                  ce::consolePointerSize(*amiga) == 4 && !ce::placeConsoleRam(self, "Amiga", 0x80000, reinterpret_cast<uintptr_t>(chip)),
              "placed Amiga chip RAM (big-endian, 512 KiB)");
        // The Atari 2600's 128 bytes at 0x80: its pointers are 16 bits.
        static uint8_t riot[0x80];
        riot[0x10] = 0x42;
        auto vcs = ce::placeConsoleRam(self, "Atari 2600", 0x90, reinterpret_cast<uintptr_t>(&riot[0x10]));
        check(vcs && vcs->hostBase == reinterpret_cast<uintptr_t>(riot) && vcs->readValue(self, 0x90, 1) == std::optional<uint64_t>(0x42) &&
                  ce::consolePointerSize(*vcs) == 2,
              "placed Atari 2600 RAM (Stella), 16-bit pointers");
    }
    {
        // Scans of every value type in the console's byte order: N64 RDRAM
        // (32-bit words in host order) holding "WOLF" at 0x80000011 and the
        // big-endian float 2.5 at 0x80000020.
        ce::os::LinuxProcessHandle self(getpid());
        alignas(8) static uint8_t rd[64];
        std::memset(rd, 0, sizeof rd);
        const char* text = "WOLF";
        for (int i = 0; i < 4; ++i) rd[(0x11 + i) ^ 3] = static_cast<uint8_t>(text[i]);
        const uint32_t floatBits = 0x40200000;   // 2.5f
        std::memcpy(rd + 0x20, &floatBits, 4);   // a host-order word = the console's big-endian value
        ce::ConsoleRam n{"Nintendo 64", "test", "RDRAM", reinterpret_cast<uintptr_t>(rd), sizeof rd, 0x80000000, 3, true};
        auto textQuery = ce::parseConsoleScanQuery("string", "WOLF");
        auto floatQuery = ce::parseConsoleScanQuery("f32", "2.5");
        auto bytesQuery = ce::parseConsoleScanQuery("bytes", "4f 4c");
        check(textQuery && floatQuery && bytesQuery, "scan queries parse");
        if (textQuery && floatQuery && bytesQuery) {
            const auto textHits = ce::scanConsoleRam(self, n, *textQuery);
            const auto floatHits = ce::scanConsoleRam(self, n, *floatQuery);
            const auto bytesHits = ce::scanConsoleRam(self, n, *bytesQuery);
            check(textHits == std::vector<uint64_t>{0x80000011} && floatHits == std::vector<uint64_t>{0x80000020} &&
                  bytesHits == std::vector<uint64_t>{0x80000012}, "text, float and byte scans in the console's order");
            check(n.readBytes(self, 0x80000011, 4) == "WOLF", "console-order bytes across words");
            rd[0x12 ^ 3] = 'X';
            check(ce::scanConsoleRam(self, n, *textQuery, &textHits).empty(), "next text scan drops a changed one");
        }
        auto negative = ce::parseConsoleScanQuery("u16", "-1");
        check(negative && negative->value == 0xFFFF && negative->length == 2, "negative u16 query");
        check(!ce::parseConsoleScanQuery("u32", "12abc") && !ce::parseConsoleScanQuery("bytes", "5") &&
              !ce::parseConsoleScanQuery("string", "") && !ce::parseConsoleScanQuery("i9", "1"), "bad queries refused");
        auto dbl = ce::parseConsoleScanQuery("f64", "1.5");
        alignas(8) static uint8_t le[16] = {};
        const double one5 = 1.5;
        std::memcpy(le + 8, &one5, 8);
        ce::ConsoleRam psx{"PlayStation", "test", "main RAM", reinterpret_cast<uintptr_t>(le), sizeof le, 0x80000000, 0, false};
        check(dbl && ce::scanConsoleRam(self, psx, *dbl) == std::vector<uint64_t>{0x80000008}, "double scan");
    }
    {
        // Pointer paths in console addresses: PlayStation RAM where 0x80000100
        // points at 0x80001000 and 0x80000300 points at 0x80000100 (through
        // the uncached mirror 0xA0000100, as games may store it).
        ce::os::LinuxProcessHandle self(getpid());
        static uint8_t ram[2u << 20];
        std::memset(ram, 0, 0x2000);
        const uint32_t p1 = 0x80001000, p2 = 0xA0000100;
        std::memcpy(ram + 0x100, &p1, 4);
        std::memcpy(ram + 0x300, &p2, 4);
        ce::ConsoleRam psx{"PlayStation", "test", "main RAM", reinterpret_cast<uintptr_t>(ram), sizeof ram, 0x80000000, 0, false};
        const auto paths = ce::consolePointerScan(self, psx, 0x80001010, 2, 0x100);
        std::vector<std::string> texts;
        for (const auto& path : paths) texts.push_back(ce::formatConsolePointerPath(path));
        auto has = [&](const char* text) { return std::find(texts.begin(), texts.end(), text) != texts.end(); };
        check(has("[0x80000100]+0x10") && has("[[0x80000300]+0x0]+0x10"), "pointer paths, one and two levels");
        const auto parsed = ce::parseConsolePointerPath("[[0x80000300]+0x0]+0x10");
        check(parsed && ce::resolveConsolePointerPath(self, psx, *parsed) == std::optional<uint64_t>(0x80001010),
              "pointer path resolves");
        const uint32_t moved = 0x80002000;
        std::memcpy(ram + 0x100, &moved, 4);
        check(ce::resolveConsolePointerPath(self, psx, *parsed) == std::optional<uint64_t>(0x80002010), "path follows a moved value");
        check(!ce::parseConsolePointerPath("0x80000100]+4") && !ce::parseConsolePointerPath("[0x80000100+0x4") &&
              !ce::parseConsolePointerPath("[0x1]+0x4 junk"), "malformed paths refused");
        // SNES near pointers into the WRAM bank: 0x7E0040 holds 0x0200.
        static uint8_t wram[0x20000];
        wram[0x40] = 0x00, wram[0x41] = 0x02;
        ce::ConsoleRam snes{"SNES", "test", "WRAM", reinterpret_cast<uintptr_t>(wram), sizeof wram, 0x7E0000, 0, false};
        const auto near = ce::consolePointerScan(self, snes, 0x7E0208, 1, 0x10);
        check(near.size() == 1 && ce::formatConsolePointerPath(near.front()) == "[0x7E0040]+0x8", "SNES near pointer");
    }
    {
        // The console's own code: N64 RDRAM (host-order words) holding
        // lui $t0, 0x8010; ARM assembled into DS RAM; refusals with the reason.
        ce::os::LinuxProcessHandle self(getpid());
        alignas(8) static uint32_t rdram[64];
        rdram[0] = 0x3C088010;   // a host-order word = the console's big-endian instruction
        ce::ConsoleRam n64{"Nintendo 64", "test", "RDRAM", reinterpret_cast<uintptr_t>(rdram), sizeof rdram, 0x80000000, 3, true};
        auto code = ce::disassembleConsole(self, n64, 0x80000000, 1);
        check(code && code->size() == 1 && code->front().text.rfind("lui", 0) == 0 && code->front().text.find("0x8010") != std::string::npos,
              "N64 MIPS disassembly through the word swizzle");
        auto mips = ce::assembleConsole(self, n64, 0x80000010, "addiu $t0, $t0, 1");
        check(mips && *mips == std::string("\x25\x08\x00\x01", 4) && rdram[4] == 0x25080001, "N64 MIPS assembly through the swizzle");
        alignas(8) static uint8_t dsram[64] = {};
        ce::ConsoleRam ds{"Nintendo DS", "test", "main RAM", reinterpret_cast<uintptr_t>(dsram), sizeof dsram, 0x02000000, 0, false};
        auto bytes = ce::assembleConsole(self, ds, 0x02000010, "mov r0, #1");
        check(bytes && *bytes == std::string("\x01\x00\xa0\xe3", 4) && dsram[0x13] == 0xE3, "ARM assembly into DS RAM");
        auto back = ce::disassembleConsole(self, ds, 0x02000010, 1);
        check(back && back->front().text == "mov r0, #1", "ARM disassembly of it");
        alignas(4) static uint8_t md[16] = {};
        ce::ConsoleRam mega{"Mega Drive", "test", "68K RAM", reinterpret_cast<uintptr_t>(md), sizeof md, 0xFF0000, 1, true};
        ce::ConsoleRam gb{"Game Boy", "test", "WRAM", reinterpret_cast<uintptr_t>(md), sizeof md, 0xC000, 0, false};
        check(!ce::assembleConsole(self, mega, 0xFF0000, "nop") && !ce::disassembleConsole(self, gb, 0xC000, 1) &&
              !ce::disassembleConsole(self, ds, 0x03000000, 1) && !ce::assembleConsole(self, ds, 0x02000000, "bogus r9, r9"),
              "disassembly and assembly refusals");
    }
    printf("  console RAM by console address (N64, Mega Drive, SNES, placed): %s\n", ok ? "OK" : "FAILED");
}

void test_guest_view() {
    printf("\n── Test: Emulator guest view (endianness) ──\n");
    bool bs = ce::bswap32(0x12345678u) == 0x78563412u
           && ce::bswap16(0x1234) == 0x3412
           && ce::bswap64(0x1122334455667788ull) == 0x8877665544332211ull;
    printf("  byteswap primitives: %s\n", bs ? "OK" : "FAILED");

    // A guest view over our own memory (self process), guest = big-endian.
    uint8_t buffer[64] = {0};
    ce::os::LinuxProcessHandle self(getpid());
    ce::GuestView gv{ &self, reinterpret_cast<uintptr_t>(buffer), sizeof(buffer), /*bigEndian=*/true };

    bool wrote = gv.write<uint32_t>(4, 0x11223344u);
    // The host bytes must be laid out big-endian: 11 22 33 44.
    bool rawOk = wrote && buffer[4] == 0x11 && buffer[5] == 0x22
              && buffer[6] == 0x33 && buffer[7] == 0x44;
    printf("  big-endian write layout: %s\n", rawOk ? "OK" : "FAILED");

    auto back = gv.read<uint32_t>(4);
    printf("  read-back round trip: %s\n", (back && *back == 0x11223344u) ? "OK" : "FAILED");

    // A read-only shared mapping of a regular file (an asset pack, an SQLite
    // database): a write that the page refuses must fail, never go through to
    // the file on disk.
    {
        const auto dataPath = std::filesystem::read_symlink("/proc/self/exe").parent_path() /
            ("cecore-shared-ro-" + std::to_string(getpid()) + ".bin");
        { std::ofstream out(dataPath, std::ios::binary); out << std::string(4096, 'A'); }
        int ready[2]; bool piped = ::pipe(ready) == 0;
        pid_t child = piped ? fork() : -1;
        if (child == 0) {
            int fd = ::open(dataPath.c_str(), O_RDONLY | O_CLOEXEC);
            void* view = fd >= 0 ? ::mmap(nullptr, 4096, PROT_READ, MAP_SHARED, fd, 0) : MAP_FAILED;
            uintptr_t at = view == MAP_FAILED ? 0 : reinterpret_cast<uintptr_t>(view);
            (void)!::write(ready[1], &at, sizeof(at));
            for (;;) pause();
        }
        uintptr_t at = 0;
        if (child > 0) (void)!::read(ready[0], &at, sizeof(at));
        bool refused = false;
        if (at) {
            ce::os::LinuxProcessHandle target(child);
            const char patch[4] = {'B', 'B', 'B', 'B'};
            auto w = target.write(at, patch, sizeof(patch));
            refused = !w || *w != sizeof(patch);
        }
        if (child > 0) { kill(child, SIGKILL); waitpid(child, nullptr, 0); }
        if (piped) { ::close(ready[0]); ::close(ready[1]); }
        std::ifstream in(dataPath, std::ios::binary);
        std::string content((std::istreambuf_iterator<char>(in)), {});
        std::filesystem::remove(dataPath);
        printf("  a read-only shared file mapping is never written through to disk: %s\n",
               at && refused && content == std::string(4096, 'A') ? "OK" : "FAILED");
    }

    // A zero-initialised global past the executable's last file page lives in
    // an anonymous mapping; it is still part of the module (pointer-scan statics).
    {
        static volatile char bssProbe[1 << 16];
        bssProbe[sizeof(bssProbe) - 1] = 1;
        const auto probe = reinterpret_cast<uintptr_t>(&bssProbe[sizeof(bssProbe) - 1]);
        bool inside = false;
        for (const auto& m : self.modules())
            if (m.path.find("cecore_test") != std::string::npos && probe >= m.base && probe - m.base < m.size) inside = true;
        printf("  an executable's .bss counts as part of its module: %s\n", inside ? "OK" : "FAILED");
    }

    // Our own executable also mapped as data (a game reading its binary): the
    // module keeps the loaded image's base and extent, and appears once.
    {
        const int exeFd = ::open("/proc/self/exe", O_RDONLY | O_CLOEXEC);
        void* view = exeFd >= 0 ? ::mmap(nullptr, 4096, PROT_READ, MAP_PRIVATE, exeFd, 0) : MAP_FAILED;
        const auto code = reinterpret_cast<uintptr_t>(&ce::bswap64);
        int images = 0;
        bool containsCode = false, viewIsModule = false;
        for (const auto& m : self.modules()) {
            if (code >= m.base && code - m.base < m.size) containsCode = m.size < (size_t(1) << 30);
            if (view != MAP_FAILED && reinterpret_cast<uintptr_t>(view) >= m.base &&
                reinterpret_cast<uintptr_t>(view) - m.base < m.size && m.path.find("cecore_test") != std::string::npos)
                viewIsModule = true;
            if (m.path.find("cecore_test") != std::string::npos) ++images;
        }
        printf("  a data view of the executable is not its module: %s\n",
               view != MAP_FAILED && containsCode && images == 1 && !viewIsModule ? "OK" : "FAILED");
        if (view != MAP_FAILED) ::munmap(view, 4096);
        if (exeFd >= 0) ::close(exeFd);
    }

    // Bounds: a read that runs off the end of the region fails, and toHost maps right.
    bool bounds = !gv.read<uint32_t>(62).has_value()
               && gv.toHost(8) == reinterpret_cast<uintptr_t>(buffer) + 8;
    printf("  bounds + address translation: %s\n", bounds ? "OK" : "FAILED");

    // Exact scan: place the same big-endian value at two aligned offsets, plus a
    // decoy at an unaligned one, and confirm the scan finds exactly the aligned two.
    uint8_t ram[256] = {0};
    ce::GuestView be{ &self, reinterpret_cast<uintptr_t>(ram), sizeof(ram), /*bigEndian=*/true };
    be.write<uint32_t>(0x10, 0xCAFEBABEu);
    be.write<uint32_t>(0x40, 0xCAFEBABEu);
    be.writeBytes(0x51, "\xCA\xFE\xBA\xBE", 4);           // unaligned decoy (offset 0x51)
    auto hits = ce::guestScanExact<uint32_t>(be, 0xCAFEBABEu, /*alignment=*/4);
    bool scanOk = hits.size() == 2 && hits[0] == 0x10 && hits[1] == 0x40;
    // Same value scanned little-endian should NOT match the big-endian bytes.
    ce::GuestView le = be; le.bigEndian = false;
    bool leOk = ce::guestScanExact<uint32_t>(le, 0xCAFEBABEu, 4).empty();
    printf("  exact guest scan (aligned, BE): %s\n", scanOk ? "OK" : "FAILED");
    printf("  endianness affects matches: %s\n", leOk ? "OK" : "FAILED");

    // Next scan: change one of the two matches, then narrow. Only the unchanged one
    // (0x40) still equals the value.
    be.write<uint32_t>(0x10, 0x00000001u);   // 0x10 no longer 0xCAFEBABE
    auto narrowed = ce::guestNextExact<uint32_t>(be, hits, 0xCAFEBABEu);
    bool nextOk = narrowed.size() == 1 && narrowed[0] == 0x40;
    printf("  guest next-scan narrows: %s\n", nextOk ? "OK" : "FAILED");

    // Comparison next-scan: two candidates (0x60=10, 0x64=20); bump one, drop the
    // other, then keep by increased / decreased.
    std::vector<std::pair<uint64_t, int32_t>> cand = {{0x60, 10}, {0x64, 20}};
    be.write<int32_t>(0x60, 15);   // increased
    be.write<int32_t>(0x64, 5);    // decreased
    auto inc = ce::guestNextCompare<int32_t>(be, cand, ce::GuestCompare::Increased);
    auto dec = ce::guestNextCompare<int32_t>(be, cand, ce::GuestCompare::Decreased);
    bool cmpOk = inc.size() == 1 && inc[0].first == 0x60 && inc[0].second == 15
              && dec.size() == 1 && dec[0].first == 0x64 && dec[0].second == 5;
    printf("  compare next-scan (increased/decreased): %s\n", cmpOk ? "OK" : "FAILED");

    // Unknown-value scan: snapshot the whole region, change some values, compare
    // buffers to narrow (here: which offsets increased).
    uint8_t r2[64] = {0};
    ce::GuestView lev{ &self, reinterpret_cast<uintptr_t>(r2), sizeof(r2), /*bigEndian=*/false };
    lev.write<int32_t>(0x08, 100);
    lev.write<int32_t>(0x0C, 100);
    auto snap = ce::guestReadRegion(lev);
    lev.write<int32_t>(0x08, 120);   // increased
    lev.write<int32_t>(0x0C, 80);    // decreased
    auto now = ce::guestReadRegion(lev);
    auto up = ce::guestCompareBuffers<int32_t>(snap, now, false, ce::GuestCompare::Increased, 4);
    bool unkOk = snap.size() == sizeof(r2) && up.size() == 1
              && up[0].first == 0x08 && up[0].second == 120;
    printf("  unknown-value scan (snapshot + compare): %s\n", unkOk ? "OK" : "FAILED");

    // An unreadable page inside guest RAM does not end the snapshot: offsets after
    // it are still compared, offsets in it never are. Caps bound the snapshot and
    // the hit lists.
    const size_t page = 4096;
    auto* ram3 = static_cast<uint8_t*>(::mmap(nullptr, 3 * page, PROT_READ | PROT_WRITE,
                                              MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
    bool gapOk = ram3 != MAP_FAILED;
    if (gapOk) {
        std::memset(ram3, 0, 3 * page);
        gapOk = ::mprotect(ram3 + page, page, PROT_NONE) == 0;
        ce::GuestView gap{ &self, reinterpret_cast<uintptr_t>(ram3), 3 * page, /*bigEndian=*/false };
        auto before = ce::guestSnapshotRegion(gap);
        int32_t raised = 7;
        std::memcpy(ram3 + 2 * page + 8, &raised, sizeof(raised));
        auto after = ce::guestSnapshotRegion(gap);
        auto inc = ce::guestCompareSnapshots<int32_t>(before, after, false, ce::GuestCompare::Increased, 4);
        auto same = ce::guestCompareSnapshots<int32_t>(before, after, false, ce::GuestCompare::Unchanged, 4);
        gapOk = gapOk && before.readable.size() == 2 && before.readableBytes() == 2 * page &&
                !before.truncated && inc.size() == 1 && inc[0].first == 2 * page + 8 &&
                same.size() == (2 * page) / 4 - 1;
        bool hitsCut = false, cmpCut = false;
        auto capped = ce::guestScanExact<int32_t>(gap, 0, 4, 3, &hitsCut);
        auto cappedCmp = ce::guestCompareSnapshots<int32_t>(before, after, false, ce::GuestCompare::Unchanged,
                                                            4, 5, &cmpCut);
        auto small = ce::guestSnapshotRegion(gap, page);
        gapOk = gapOk && capped.size() == 3 && hitsCut && cappedCmp.size() == 5 && cmpCut &&
                small.truncated && small.bytes.size() == page;
        ::munmap(ram3, 3 * page);
    }
    printf("  guest snapshot skips unreadable pages and caps its size and hits: %s\n", gapOk ? "OK" : "FAILED");
}

void test_cheat_table_json() {
    printf("\n── Test: CheatTable Round Trip ──\n");

    CheatTable table;
    table.gameName = "Example Game";
    table.gameVersion = "1.2.3";
    table.author = "cecore";
    table.comment = "Lua table metadata";
    table.luaScript = "print('table lua')\nreturn 7\n";

    CheatEntry entry;
    entry.id = 7;
    entry.description = "Health \"current\"";
    entry.address = 0x1234;
    entry.type = ValueType::Int32;
    entry.value = "100\n200";
    entry.active = true;
    // A data record (address + type) and an Auto Assembler record are mutually
    // exclusive in CE's format: a record with an <AssemblerScript> IS an "Auto
    // Assembler Script" record and carries no numeric address/type. Keep this
    // entry a pure data record; AA-record round-trip is covered by
    // test_ce_table_import's fidelity checks and the real-table corpus.
    entry.luaScript = "print('entry lua')\n";
    entry.color = "FF00AA";
    entry.dropdownList = "0:Off;1:On";
    entry.hotkeyKeys = "Ctrl+H";
    entry.increaseHotkeyKeys = "Ctrl+Up";
    entry.decreaseHotkeyKeys = "Ctrl+Down";
    entry.hotkeyStep = "5";
    entry.showAsSigned = false;   // non-default (CE <ShowAsSigned>0</ShowAsSigned>) must survive
    table.entries.push_back(entry);

    StructureDefinition structure;
    structure.name = "Player";
    structure.size = 16;
    structure.fields.push_back({"health", 0, ValueType::Int32, 4});
    structure.fields.push_back({"mana", 4, ValueType::Float, 4});
    structure.fields[0].displayMethod = "unsigned";
    structure.fields.push_back({"position", 8, ValueType::ByteArray, 8});
    structure.fields[2].nestedStructure = "Vector2";
    table.structures.push_back(structure);

    table.disassemblerComments.push_back({"libgame.so+0x1234", "loop start \"here\"", ""});
    table.disassemblerComments.push_back({"0x400500", "", "InitPlayer"});

    auto jsonPath = std::filesystem::temp_directory_path() /
        ("cecore-table-" + std::to_string(getpid()) + ".json");
    auto xmlPath = std::filesystem::temp_directory_path() /
        ("cecore-table-" + std::to_string(getpid()) + ".CT");
    auto protectedPath = std::filesystem::temp_directory_path() /
        ("cecore-table-" + std::to_string(getpid()) + ".CETRAINER");

    // A build without the cipher refuses to save a protected table at all.
    const bool sealing = CheatTable::protectedTablesAvailable();
    if (!table.saveJson(jsonPath.string()) || !table.save(xmlPath.string()) ||
        sealing != table.saveProtected(protectedPath.string(), "secret")) {
        printf("  Save FAILED\n");
        return;
    }

    auto matchesTable = [&table, &entry](const CheatTable& loaded) {
        return loaded.gameName == table.gameName &&
            loaded.gameVersion == table.gameVersion &&
            loaded.author == table.author &&
            loaded.comment == table.comment &&
            loaded.luaScript == table.luaScript &&
            loaded.structures.size() == 1 &&
            loaded.structures[0].name == "Player" &&
            loaded.structures[0].size == 16 &&
            loaded.structures[0].fields.size() == 3 &&
            loaded.structures[0].fields[0].name == "health" &&
            loaded.structures[0].fields[0].offset == 0 &&
            loaded.structures[0].fields[0].type == ValueType::Int32 &&
            loaded.structures[0].fields[0].displayMethod == "unsigned" &&
            loaded.structures[0].fields[1].name == "mana" &&
            loaded.structures[0].fields[1].offset == 4 &&
            loaded.structures[0].fields[1].type == ValueType::Float &&
            loaded.structures[0].fields[2].name == "position" &&
            loaded.structures[0].fields[2].nestedStructure == "Vector2" &&
            loaded.entries.size() == 1 &&
            loaded.entries[0].id == entry.id &&
            loaded.entries[0].description == entry.description &&
            loaded.entries[0].address == entry.address &&
            loaded.entries[0].type == entry.type &&
            loaded.entries[0].value == entry.value &&
            loaded.entries[0].active == entry.active &&
            loaded.entries[0].showAsSigned == entry.showAsSigned &&
            loaded.entries[0].autoAsmScript == entry.autoAsmScript &&
            loaded.entries[0].luaScript == entry.luaScript &&
            loaded.entries[0].color == entry.color &&
            loaded.entries[0].dropdownList == entry.dropdownList &&
            loaded.entries[0].hotkeyKeys == entry.hotkeyKeys &&
            loaded.entries[0].increaseHotkeyKeys == entry.increaseHotkeyKeys &&
            loaded.entries[0].decreaseHotkeyKeys == entry.decreaseHotkeyKeys &&
            loaded.entries[0].hotkeyStep == entry.hotkeyStep &&
            loaded.disassemblerComments.size() == 2 &&
            loaded.disassemblerComments[0].address == "libgame.so+0x1234" &&
            loaded.disassemblerComments[0].comment == "loop start \"here\"" &&
            loaded.disassemblerComments[0].label.empty() &&
            loaded.disassemblerComments[1].address == "0x400500" &&
            loaded.disassemblerComments[1].comment.empty() &&
            loaded.disassemblerComments[1].label == "InitPlayer";
    };

    CheatTable jsonLoaded;
    bool jsonOk = jsonLoaded.loadJson(jsonPath.string()) && matchesTable(jsonLoaded);
    CheatTable xmlLoaded;
    bool xmlOk = xmlLoaded.load(xmlPath.string()) && matchesTable(xmlLoaded);
    std::ifstream xmlFile(xmlPath);
    std::string xmlText((std::istreambuf_iterator<char>(xmlFile)), {});
    bool xmlTypeNamesOk =
        xmlText.find("<VariableType>4 Bytes</VariableType>") != std::string::npos &&
        xmlText.find("<Type>4 Bytes</Type>") != std::string::npos &&
        xmlText.find("<Type>Float</Type>") != std::string::npos &&
        xmlText.find("<Type>Array of byte</Type>") != std::string::npos;

    // A CE .CT that omits <ShowAsSigned> loads as signed (our default); an explicit
    // <ShowAsSigned>0</ShowAsSigned> loads as unsigned.
    CheatTable absentTag;
    absentTag.loadFromString(
        "<CheatTable><CheatEntries><CheatEntry><ID>1</ID><Description>\"x\"</Description>"
        "<VariableType>4 Bytes</VariableType><Address>400000</Address></CheatEntry>"
        "</CheatEntries></CheatTable>");
    CheatTable zeroTag;
    zeroTag.loadFromString(
        "<CheatTable><CheatEntries><CheatEntry><ID>1</ID><Description>\"x\"</Description>"
        "<VariableType>4 Bytes</VariableType><Address>400000</Address>"
        "<ShowAsSigned>0</ShowAsSigned></CheatEntry></CheatEntries></CheatTable>");
    bool signedDefaultOk = absentTag.entries.size() == 1 && absentTag.entries[0].showAsSigned &&
                           zeroTag.entries.size() == 1 && !zeroTag.entries[0].showAsSigned;

    // Group collapse persists: <Collapsed>1</Collapsed> loads true (absent loads false),
    // and a collapsed group survives a save + reload round-trip.
    CheatTable collapseLoad;
    collapseLoad.loadFromString(
        "<CheatTable><CheatEntries>"
        "<CheatEntry><ID>1</ID><Description>\"g1\"</Description><GroupHeader>1</GroupHeader>"
        "<Collapsed>1</Collapsed></CheatEntry>"
        "<CheatEntry><ID>2</ID><Description>\"g2\"</Description><GroupHeader>1</GroupHeader>"
        "</CheatEntry></CheatEntries></CheatTable>");
    bool collapseOk = collapseLoad.entries.size() == 2 &&
                      collapseLoad.entries[0].collapsed && !collapseLoad.entries[1].collapsed;
    auto collapsePath = std::filesystem::temp_directory_path() /
        ("cecore-collapse-" + std::to_string(getpid()) + ".CT");
    CheatTable collapseReload;
    collapseOk = collapseOk && collapseLoad.save(collapsePath.string()) &&
                 collapseReload.load(collapsePath.string()) &&
                 collapseReload.entries.size() == 2 &&
                 collapseReload.entries[0].collapsed && !collapseReload.entries[1].collapsed;
    std::filesystem::remove(collapsePath);

    // CE writes the dropdown options as <DropDownList> (PascalCase, like every other
    // tag); a real CE file's options must import. The mis-cased <DropdownList> older
    // builds of this port wrote is still accepted as a fallback.
    CheatTable ddCE, ddOld;
    ddCE.loadFromString(
        "<CheatTable><CheatEntries><CheatEntry><ID>1</ID><Description>\"d\"</Description>"
        "<VariableType>4 Bytes</VariableType><Address>400000</Address>"
        "<DropDownList>0:Off\n1:On</DropDownList></CheatEntry></CheatEntries></CheatTable>");
    ddOld.loadFromString(
        "<CheatTable><CheatEntries><CheatEntry><ID>1</ID><Description>\"d\"</Description>"
        "<VariableType>4 Bytes</VariableType><Address>400000</Address>"
        "<DropdownList>0:Off\n1:On</DropdownList></CheatEntry></CheatEntries></CheatTable>");
    bool dropdownOk = ddCE.entries.size() == 1 && ddCE.entries[0].dropdownList == "0:Off\n1:On" &&
                      ddOld.entries.size() == 1 && ddOld.entries[0].dropdownList == "0:Off\n1:On";

    // CE group <Options>: parse the two cascade flags, and preserve the whole element
    // verbatim so unmodeled flags (moRecursiveSetValue, ...) survive a load + save.
    CheatTable optLoad;
    optLoad.loadFromString(
        "<CheatTable><CheatEntries><CheatEntry><ID>1</ID><Description>\"g\"</Description>"
        "<GroupHeader>1</GroupHeader>"
        "<Options moHideChildren=\"0\" moActivateChildrenAsWell=\"0\" "
        "moDeactivateChildrenAsWell=\"1\" moRecursiveSetValue=\"1\"/>"
        "</CheatEntry></CheatEntries></CheatTable>");
    bool optOk = optLoad.entries.size() == 1 &&
                 !optLoad.entries[0].activateChildren && optLoad.entries[0].deactivateChildren &&
                 optLoad.entries[0].optionsXml.find("moRecursiveSetValue=\"1\"") != std::string::npos;
    auto optPath = std::filesystem::temp_directory_path() /
        ("cecore-options-" + std::to_string(getpid()) + ".CT");
    CheatTable optReload;
    optOk = optOk && optLoad.save(optPath.string()) && optReload.load(optPath.string()) &&
            optReload.entries.size() == 1 &&
            !optReload.entries[0].activateChildren && optReload.entries[0].deactivateChildren &&
            optReload.entries[0].optionsXml.find("moRecursiveSetValue=\"1\"") != std::string::npos;
    std::filesystem::remove(optPath);

    // CE string/AoB <Length>, and <Unicode>1 on a "String" type -> our UnicodeString.
    // Type + length must survive a save+reload (UnicodeString writes as String+Unicode).
    CheatTable strCE;
    strCE.loadFromString(
        "<CheatTable><CheatEntries>"
        "<CheatEntry><ID>1</ID><Description>\"name\"</Description>"
        "<VariableType>String</VariableType><Length>10</Length><Unicode>1</Unicode>"
        "<Address>400000</Address></CheatEntry>"
        "<CheatEntry><ID>2</ID><Description>\"tag\"</Description>"
        "<VariableType>String</VariableType><Length>8</Length><Address>400010</Address></CheatEntry>"
        "<CheatEntry><ID>3</ID><Description>\"sig\"</Description>"
        "<VariableType>Array of byte</VariableType><Length>4</Length><Address>400020</Address></CheatEntry>"
        "</CheatEntries></CheatTable>");
    bool strOk = strCE.entries.size() == 3 &&
        strCE.entries[0].type == ValueType::UnicodeString && strCE.entries[0].length == 10 &&
        strCE.entries[1].type == ValueType::String && strCE.entries[1].length == 8 &&
        strCE.entries[2].type == ValueType::ByteArray && strCE.entries[2].length == 4;
    auto strPath = std::filesystem::temp_directory_path() /
        ("cecore-strlen-" + std::to_string(getpid()) + ".CT");
    CheatTable strReload;
    strOk = strOk && strCE.save(strPath.string()) && strReload.load(strPath.string()) &&
        strReload.entries.size() == 3 &&
        strReload.entries[0].type == ValueType::UnicodeString && strReload.entries[0].length == 10 &&
        strReload.entries[1].type == ValueType::String && strReload.entries[1].length == 8 &&
        strReload.entries[2].type == ValueType::ByteArray && strReload.entries[2].length == 4;
    std::filesystem::remove(strPath);

    // CE nested <Hotkeys>: each <Hotkey> has an mrh Action + VK <Key> codes (+ Value);
    // they map to our toggle/set/increase/decrease slots with Qt key-sequence strings.
    CheatTable hkCE;
    hkCE.loadFromString(
        "<CheatTable><CheatEntries><CheatEntry><ID>1</ID><Description>\"h\"</Description>"
        "<VariableType>4 Bytes</VariableType><Address>400000</Address>"
        "<Hotkeys>"
        "<Hotkey><Action>0</Action><Keys><Key>17</Key><Key>72</Key></Keys><ID>0</ID></Hotkey>"
        "<Hotkey><Action>5</Action><Keys><Key>116</Key></Keys><Value>100</Value><ID>1</ID></Hotkey>"
        "<Hotkey><Action>6</Action><Keys><Key>17</Key><Key>38</Key></Keys><Value>10</Value></Hotkey>"
        "<Hotkey><Action>7</Action><Keys><Key>17</Key><Key>40</Key></Keys><Value>10</Value></Hotkey>"
        "</Hotkeys></CheatEntry></CheatEntries></CheatTable>");
    bool hkOk = hkCE.entries.size() == 1 &&
        hkCE.entries[0].hotkeyKeys == "Ctrl+H" &&
        hkCE.entries[0].setValueHotkeyKeys == "F5" && hkCE.entries[0].setValueHotkeyValue == "100" &&
        hkCE.entries[0].increaseHotkeyKeys == "Ctrl+Up" && hkCE.entries[0].hotkeyStep == "10" &&
        hkCE.entries[0].decreaseHotkeyKeys == "Ctrl+Down";
    // Our save now emits CE's nested <Hotkey> structure (VK codes), not the old flat tag.
    auto hkPath = std::filesystem::temp_directory_path() /
        ("cecore-hkw-" + std::to_string(getpid()) + ".CT");
    std::string savedXml;
    if (hkCE.save(hkPath.string())) {
        std::ifstream in(hkPath.string());
        savedXml.assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
    }
    std::filesystem::remove(hkPath);
    hkOk = hkOk && savedXml.find("<Hotkey>") != std::string::npos &&
                   savedXml.find("<Action>Toggle Activation</Action>") != std::string::npos &&
                   savedXml.find("<Key>17</Key>") != std::string::npos &&
                   savedXml.find("<Key>72</Key>") != std::string::npos;

    // XML special characters in a description/value must escape and round-trip
    // losslessly, including the quote-wrapping CE puts around descriptions.
    CheatTable specialsSave, specialsLoad;
    {
        CheatEntry se;
        se.description = "HP & <max> \"cur\" it's here";
        se.type = ValueType::Int32;
        se.address = 0x9000;
        se.value = "a<b>&c\"d";
        specialsSave.entries.push_back(se);
    }
    auto spPath = std::filesystem::temp_directory_path() /
        ("cecore-specials-" + std::to_string(getpid()) + ".CT");
    bool specialsOk = specialsSave.save(spPath.string()) && specialsLoad.load(spPath.string()) &&
        specialsLoad.entries.size() == 1 &&
        specialsLoad.entries[0].description == "HP & <max> \"cur\" it's here" &&
        specialsLoad.entries[0].value == "a<b>&c\"d";
    std::filesystem::remove(spPath);

    CheatTable protectedLoaded;
    bool protectedOk = !sealing || (protectedLoaded.loadProtected(protectedPath.string(), "secret") &&
        matchesTable(protectedLoaded));
    CheatTable wrongPassword;
    bool wrongPasswordOk = !wrongPassword.loadProtected(protectedPath.string(), "wrong");
    // The file is CETRAINER2: no record text in the clear, and one changed
    // byte makes it fail to open rather than load something else.
    std::string sealedBytes;
    { std::ifstream in(protectedPath, std::ios::binary); sealedBytes.assign(std::istreambuf_iterator<char>(in), {}); }
    bool sealedOk = !sealing || (sealedBytes.rfind("CETRAINER2\n", 0) == 0 && !table.gameName.empty() &&
                                 sealedBytes.find(table.gameName) == std::string::npos);
    if (sealing) {
        std::string tampered = sealedBytes;
        tampered[tampered.size() / 2] ^= 0x01;
        const auto changedPath = protectedPath.string() + ".changed";
        { std::ofstream out(changedPath, std::ios::binary); out << tampered; }
        CheatTable changed;
        sealedOk = sealedOk && !changed.loadProtected(changedPath, "secret");
        std::filesystem::remove(changedPath);
    }
    // A CETRAINER1 file from an older version still loads: built here the way
    // that version wrote it (xorshift64 keystream seeded by fnv1a(password)).
    bool legacyOk = false;
    {
        std::string json;
        { std::ifstream in(jsonPath, std::ios::binary); json.assign(std::istreambuf_iterator<char>(in), {}); }
        auto fnv = [](const std::string& text) {
            uint64_t hash = 1469598103934665603ULL;
            for (unsigned char c : text) { hash ^= c; hash *= 1099511628211ULL; }
            return hash;
        };
        uint64_t state = fnv("secret");
        std::string legacy = "CETRAINER1\n" + std::to_string(fnv("secret")) + "\n";
        for (char c : json) {
            state ^= state << 13; state ^= state >> 7; state ^= state << 17;
            legacy.push_back(static_cast<char>(static_cast<unsigned char>(c) ^ static_cast<uint8_t>(state & 0xff)));
        }
        const auto legacyPath = protectedPath.string() + ".v1";
        { std::ofstream out(legacyPath, std::ios::binary); out << legacy; }
        CheatTable legacyLoaded, legacyWrong;
        legacyOk = legacyLoaded.loadProtected(legacyPath, "secret") && matchesTable(legacyLoaded) &&
                   !legacyWrong.loadProtected(legacyPath, "wrong");
        std::filesystem::remove(legacyPath);
    }
    std::filesystem::remove(jsonPath);
    std::filesystem::remove(xmlPath);
    std::filesystem::remove(protectedPath);

    printf("  JSON round trip: %s\n", jsonOk ? "OK" : "FAILED");
    printf("  CT XML round trip: %s\n", xmlOk ? "OK" : "FAILED");
    printf("  ShowAsSigned default/override: %s\n", signedDefaultOk ? "OK" : "FAILED");
    printf("  group Collapsed round-trips: %s\n", collapseOk ? "OK" : "FAILED");
    printf("  CE <DropDownList> import (+ old-cased fallback): %s\n", dropdownOk ? "OK" : "FAILED");
    printf("  CE group <Options> flags parse + verbatim round-trip: %s\n", optOk ? "OK" : "FAILED");
    printf("  CE String/AoB <Length> + <Unicode> import + round-trip: %s\n", strOk ? "OK" : "FAILED");
    printf("  CE nested <Hotkeys> (VK codes + actions) import: %s\n", hkOk ? "OK" : "FAILED");
    printf("  XML special chars (& < > \") in desc/value round-trip: %s\n", specialsOk ? "OK" : "FAILED");
    printf("  CT XML CE type names: %s\n", xmlTypeNamesOk ? "OK" : "FAILED");
    printf("  CETRAINER protected round trip: %s\n", (protectedOk && wrongPasswordOk) ? "OK" : "FAILED");
    printf("  CETRAINER2 is encrypted and authenticated; CETRAINER1 files still load: %s\n",
           sealedOk && legacyOk ? "OK" : "FAILED");
}

// A pointer-scan result added to the address list must go in AS its pointer
// expression, not the resolved numeric address, so it survives a restart. Verify
// PointerPath::toString() produces an expression ExpressionParser resolves back to the
// same target the scan found.
// Perf maps are written by the target (untrusted): malformed, oversized and
// unnamed lines are skipped, and a recompiled function's latest entry wins.
// W^X JIT layout (CoreCLR): one memfd page mapped twice, a writable view that
// is dropped after writing code and a read-only executable view that runs it.
// Forced remote writes refuse shared read-only mappings; writes and software
// breakpoints must land through the file behind both views.
void test_wx_double_mapped_code() {
    printf("\n── Test: W^X double-mapped JIT code ──\n");
    int commands[2], replies[2];
    if (pipe(commands) || pipe(replies)) { printf("  W^X code: FAILED (pipes)\n"); return; }
    pid_t child = fork();
    if (child == 0) {
        close(commands[1]); close(replies[0]);
        int fd = memfd_create("ce-wx-code", 0);
        if (fd < 0 || ftruncate(fd, 4096) < 0) _exit(1);
        auto* rw = static_cast<uint8_t*>(mmap(nullptr, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0));
        void* rx = mmap(nullptr, 4096, PROT_READ | PROT_EXEC, MAP_SHARED, fd, 0);
        if (rw == MAP_FAILED || rx == MAP_FAILED) _exit(2);
        const uint8_t code[] = {0xb8, 42, 0, 0, 0, 0xc3};   // mov eax, 42; ret
        std::memcpy(rw, code, sizeof(code));
        munmap(rw, 4096);   // only the read-only executable view remains
        // Shared memory the target can write but maps read-only and never runs.
        int dataFd = memfd_create("ce-wx-data", 0);
        if (dataFd < 0 || ftruncate(dataFd, 4096) < 0 || pwrite(dataFd, "D", 1, 0) != 1) _exit(5);
        void* data = mmap(nullptr, 4096, PROT_READ, MAP_SHARED, dataFd, 0);
        if (data == MAP_FAILED) _exit(6);
        uintptr_t address = reinterpret_cast<uintptr_t>(rx), dataAddress = reinterpret_cast<uintptr_t>(data);
        if (::write(replies[1], &address, sizeof(address)) != sizeof(address) ||
            ::write(replies[1], &dataAddress, sizeof(dataAddress)) != sizeof(dataAddress)) _exit(3);
        for (char command; ::read(commands[0], &command, 1) == 1;) {
            int result = reinterpret_cast<int (*)()>(rx)();
            if (::write(replies[1], &result, sizeof(result)) != sizeof(result)) _exit(4);
        }
        _exit(0);
    }
    close(commands[0]); close(replies[1]);
    uintptr_t rx = 0, data = 0;
    bool started = ::read(replies[0], &rx, sizeof(rx)) == sizeof(rx) &&
                   ::read(replies[0], &data, sizeof(data)) == sizeof(data);
    auto call = [&]() {
        int result = -1;
        char command = 'c';
        if (::write(commands[1], &command, 1) != 1 || ::read(replies[0], &result, sizeof(result)) != sizeof(result)) return -1;
        return result;
    };
    ce::os::LinuxProcessHandle proc(child);
    const uint8_t seven[] = {7, 0, 0, 0};
    auto written = started ? proc.write(rx + 1, seven, sizeof(seven)) : ce::Result<size_t>(std::unexpected(std::error_code()));
    bool writeOk = written && *written == sizeof(seven) && call() == 7;
    printf("  a write to the read-only shared code view lands through its backing file: %s\n", writeOk ? "OK" : "FAILED");

    std::atomic<uintptr_t> hit{0};
    ce::DebugSession session;
    session.setEventCallback([&](const ce::DebugEvent& event) {
        if (event.type == ce::DebugEventType::BreakpointHit) hit = event.address;
    });
    bool attached = started && session.attach(child, &proc);
    int id = attached ? session.setSoftwareBreakpoint(rx) : -1;
    if (attached) session.continueExecution();
    char command = 'c';
    bool sent = id >= 0 && ::write(commands[1], &command, 1) == 1;
    for (int i = 0; i < 500 && sent && !hit; ++i) usleep(10000);
    bool stopped = hit == rx;
    if (attached) { if (id >= 0) session.removeSoftwareBreakpoint(id); session.continueExecution(); }
    int result = -1;
    bool completed = sent && ::read(replies[0], &result, sizeof(result)) == sizeof(result) && result == 7;
    if (attached) session.detach();
    printf("  a software breakpoint in the read-only shared code view stops and the call completes: %s\n",
           stopped && completed ? "OK" : "FAILED");

    // /proc/PID/mem refuses the forced write with EIO, which must reach the
    // file fallback too: Auto Assembler patches go through writeCode().
    const uint8_t nine[] = {9, 0, 0, 0}, eleven[] = {11, 0, 0, 0};
    auto patched = started ? proc.writeCode(rx + 1, nine, sizeof(nine)) : ce::Result<size_t>(std::unexpected(std::error_code()));
    bool codeOk = patched && *patched == sizeof(nine) && call() == 9;
    auto image = ce::os::pinNativeMemoryImage(proc);
    auto imaged = image && *image ? (*image)->write(rx + 1, eleven, true) : ce::Result<size_t>(std::unexpected(std::error_code()));
    bool imageOk = imaged && *imaged == sizeof(eleven) && call() == 11;
    printf("  writeCode and a pinned image write the read-only shared code view: %s\n", codeOk && imageOk ? "OK" : "FAILED");

    // Read-only shared memory with no executable view is not code: its file stays untouched.
    const uint8_t edit = 'E';
    uint8_t seen = 0;
    bool refused = started && !proc.write(data, &edit, 1) && proc.read(data, &seen, 1) && seen == 'D';
    printf("  a read-only shared mapping that is never executable refuses writes: %s\n", refused ? "OK" : "FAILED");
    kill(child, SIGKILL);
    waitpid(child, nullptr, 0);
    close(commands[1]); close(replies[0]);
}

// Lua deAlloc(address) passes no size: free() releases the block that
// allocate() returned there, and refuses an address it did not allocate.
void test_free_without_size() {
    printf("\n── Test: free without a size ──\n");
    pid_t child = fork();
    if (child == 0) { for (;;) pause(); }
    ce::os::LinuxProcessHandle proc(child);
    const size_t page = static_cast<size_t>(sysconf(_SC_PAGESIZE));
    auto block = proc.allocate(3 * page, ce::MemProt::Read | ce::MemProt::Write);
    auto other = proc.allocate(page, ce::MemProt::Read | ce::MemProt::Write);
    bool freed = block && proc.free(*block, 0) && !proc.queryRegion(*block) && !proc.queryRegion(*block + 2 * page);
    bool again = block && !proc.free(*block, 0);
    bool unknown = block && !proc.free(*block + page, 0);
    bool sized = other && proc.free(*other, page) && !proc.queryRegion(*other) && !proc.free(*other, 0);
    printf("  free(address, 0) releases a whole allocated block once: %s\n", freed && again ? "OK" : "FAILED");
    printf("  free(address, 0) refuses an address it did not allocate; explicit sizes still work: %s\n",
           unknown && sized ? "OK" : "FAILED");
    kill(child, SIGKILL);
    waitpid(child, nullptr, 0);
}

// The Wine memory helper's machine code is embedded (its file must build
// without Keystone); it has to stay the assembly of the source kept beside it.
void test_wine_memory_helper() {
    printf("\n── Test: Wine memory helper image ──\n");
    ce::Assembler assembler(ce::AsmArch::X86_64);
    auto assembled = assembler.assemble(std::string(ce::os::wineHelperSource()), 0x401000);
    const auto code = ce::os::wineHelperCode();
    bool same = assembled && assembled->size() == code.size() && std::equal(code.begin(), code.end(), assembled->begin());
    printf("  embedded helper code is the assembly of its source: %s\n", same ? "OK" : "FAILED");
    ce::os::WineHelperRequest request;
    request.operation = 1; request.windowsPid = 0x124; request.preferred = 0x400000; request.low = 0x10000;
    request.high = 0x7fff0000; request.size = 0x1000; request.protection = 0x40;
    auto image = ce::os::wineHelperImage(request);
    auto u32 = [&](size_t at) { uint32_t v = 0; std::memcpy(&v, image.data() + at, 4); return v; };
    auto u64 = [&](size_t at) { uint64_t v = 0; std::memcpy(&v, image.data() + at, 8); return v; };
    bool headers = image.size() == 0x1800 && image[0] == 'M' && image[1] == 'Z' && u32(0x3c) == 0x80 &&
        std::memcmp(image.data() + 0x80, "PE\0\0", 4) == 0 && u32(0x98 + 16) == 0x1000 && u64(0x98 + 24) == 0x400000;
    bool code0 = std::equal(code.begin(), code.end(), image.begin() + 0x400);
    bool data = u64(0x1400) == 1 && u64(0x1408) == 0x124 && u64(0x1410) == 0x400000 && u64(0x1428) == 0x1000 &&
        u64(0x1430) == 0x40 && std::memcmp(image.data() + 0x1440, "CEWINEAL", 8) == 0;
    // Import address table slot i must name the i-th function the code calls.
    const char* names[] = {"GetStdHandle", "WriteFile", "ExitProcess", "OpenProcess", "VirtualAllocEx", "VirtualFreeEx", "GetLastError",
                           "CreateRemoteThread"};
    bool imports = std::strcmp(reinterpret_cast<const char*>(image.data() + 0x1640), "kernel32.dll") == 0;
    for (size_t i = 0; i < std::size(names) && imports; ++i) {
        const uint64_t hint = u64(0x1600 + 0x140 + i * 8);
        imports = hint >= 0x3080 && hint < 0x3100 && u64(0x1600 + 0x190 + i * 8) == hint &&
            std::strcmp(reinterpret_cast<const char*>(image.data() + 0x1600 + (hint - 0x3000) + 2), names[i]) == 0;
    }
    imports = imports && u64(0x1600 + 0x140 + std::size(names) * 8) == 0 && u64(0x1600 + 0x190 + std::size(names) * 8) == 0 &&
              u32(0x1600) == 0x3190;
    printf("  helper PE32+ headers, code, parameters and imports are laid out: %s\n",
           headers && code0 && data && imports ? "OK" : "FAILED");
}

void test_wine_mono_bridge() {
    printf("\n── Test: Mono bridge for Wine/Proton games ──\n");
    // The agent and its pieces assemble (the bridge does this at run time).
    ce::Assembler assembler(ce::AsmArch::X86_64);
    auto agent = assembler.assemble(ce::os::WineMono::agentSource(), 0x7f0000008000);
    const bool assembled = agent && agent->size() > 100 && agent->size() < 0xc00 && agent->back() == 0xc3;
    printf("  agent assembles within its slot: %s\n", assembled ? "OK" : "FAILED");
    // The 32-bit agent (32-bit Windows programs): a stdcall thread entry
    // (ret 4) that restores the stack after each call, and its callback.
    ce::Assembler assembler32(ce::AsmArch::X86_32);
    auto agent32 = assembler32.assemble(ce::os::WineMono::agentSource32(), 0x10008000);
    auto collect32 = assembler32.assemble(ce::os::WineMono::collectSource32(), 0x10008c00);
    const uint8_t ret4[] = {0xc2, 0x04, 0x00};
    const bool assembled32 = agent32 && collect32 && agent32->size() > 100 && agent32->size() < 0xc00 &&
                             std::equal(std::begin(ret4), std::end(ret4), agent32->end() - 3) && collect32->back() == 0xc3;
    printf("  32-bit agent and its callback assemble within their slots: %s\n", assembled32 ? "OK" : "FAILED");
    // The native agent: the block's address is in its code, and it sleeps
    // with nanosleep (0x23; the assembler reads bare numbers as hex, so a
    // decimal 35 would be socketpair and the agent would spin).
    auto native = assembler.assemble(ce::os::WineMono::nativeAgentSource(0x7f1234560000), 0x7f1234568000);
    const uint8_t sleepCall[] = {0xb8, 0x23, 0x00, 0x00, 0x00, 0x0f, 0x05};
    const uint8_t blockAddress[] = {0x48, 0xbb, 0x00, 0x00, 0x56, 0x34, 0x12, 0x7f, 0x00, 0x00};
    const bool nativeOk = native && native->size() > 100 && native->size() < 0xc00 && native->back() == 0xc3 &&
                          std::search(native->begin(), native->end(), std::begin(sleepCall), std::end(sleepCall)) != native->end() &&
                          std::search(native->begin(), native->end(), std::begin(blockAddress), std::end(blockAddress)) != native->end();
    printf("  native agent assembles, knows its block and sleeps with nanosleep: %s\n", nativeOk ? "OK" : "FAILED");
    // CE's symbol split: the last ':' separates the method, earlier ':' are
    // namespace dots, the last '.' before it separates the class.
    struct Case { const char* symbol; const char* ns; const char* klass; const char* method; };
    const Case cases[] = {
        {"Framework.Managers.Core:Update", "Framework.Managers", "Core", "Update"},
        {"UI:CurrencyDisplay:Update", "UI", "CurrencyDisplay", "Update"},
        {"Player:Awake", "", "Player", "Awake"},
        {"Game.Player.Update", "Game", "Player", "Update"},
        {"Game.Player..ctor", "Game", "Player", ".ctor"},
        {"List[Game.Item]:Add(int)", "", "List[Game.Item]", "Add"},
    };
    bool split = true;
    for (const auto& c : cases) {
        auto r = ce::os::WineMono::splitSymbol(c.symbol);
        if (r.ns != c.ns || r.klass != c.klass || r.method != c.method) {
            split = false;
            printf("    %s -> [%s] [%s] [%s]\n", c.symbol, r.ns.c_str(), r.klass.c_str(), r.method.c_str());
        }
    }
    printf("  Class:Method names split as in CE: %s\n", split ? "OK" : "FAILED");
    // CE's module-qualified names: module.symbol, any case, with or
    // without the extension, and module!symbol.
    {
        ce::SymbolResolver r;
        r.loadModule("/proc/self/exe", "cecore_test", 0x1000000);
        const uintptr_t plain = r.lookup("main");
        const bool qualified = plain && r.lookup("cecore_test.main") == plain && r.lookup("CECORE_TEST.main") == plain &&
                               r.lookup("cecore_test!main") == plain && r.lookup("nosuchmodule.main") == 0;
        printf("  module.symbol names resolve as in CE: %s\n", qualified ? "OK" : "FAILED");
    }
    // glibc's IFUNC functions (strlen, wcslen) resolve to the implementation
    // the loader picked, the same one dlsym returns.
    {
        ce::os::LinuxProcessHandle self(getpid());
        ce::SymbolResolver r;
        r.loadProcess(self);
        const auto expected = reinterpret_cast<uintptr_t>(dlsym(RTLD_DEFAULT, "strlen"));
        const bool ifunc = expected && r.lookup("strlen") == expected &&
                           r.lookup("wcslen") == reinterpret_cast<uintptr_t>(dlsym(RTLD_DEFAULT, "wcslen"));
        printf("  glibc IFUNC names resolve to the chosen implementation: %s\n", ifunc ? "OK" : "FAILED");
        if (!ifunc) printf("    strlen %#lx vs %#lx\n", (unsigned long)r.lookup("strlen"), (unsigned long)expected);
    }
    // A process without Mono says so instead of failing somewhere later.
    auto none = ce::os::WineMono::attach(getpid());
    printf("  a process without Mono is refused with a reason: %s\n",
           !none && none.error().find("no Mono runtime") != std::string::npos ? "OK" : "FAILED");

    // Handles a script passes are checked before Mono reads them in the game:
    // the domain (what mono_class_getStaticFieldAddress(domain, nil) used to
    // pass as the class, freezing a Proton game), an image, unmapped memory.
    {
        const std::vector<uintptr_t> images{0x7000100000, 0x7000200000};
        const bool checked =
            ce::os::monoHandleProblem(0x7000000000, "class", 0x7000000000, images, true).find("is the Mono domain") != std::string::npos &&
            ce::os::monoHandleProblem(0x7000200000, "class", 0x7000000000, images, true).find("is a Mono image") != std::string::npos &&
            ce::os::monoHandleProblem(0x7000300000, "class", 0x7000000000, images, false).find("nothing is there") != std::string::npos &&
            ce::os::monoHandleProblem(0x1234, "method", 0x7000000000, images, true).find("not a method") != std::string::npos &&
            ce::os::monoHandleProblem(0x7000300000, "class", 0x7000000000, images, true).empty();
        printf("  the domain, an image or unmapped memory is never passed on as a class: %s\n", checked ? "OK" : "FAILED");
    }
    // A class that mono_findClass did not find: (domain, nil) fails in Lua
    // with the reason, without reaching the game, and a {$lua} block's error
    // names that last Mono failure (the Skul table's "got nil").
    {
        ce::LuaEngine lua;
        const std::string twoArgs = lua.execute(R"lua(
            local a, why = mono_class_getStaticFieldAddress(0x7000000000, nil)
            assert(a == nil and why:find('no class'), tostring(why))
            local b, why2 = mono_class_getStaticFieldAddress(nil)
            assert(b == nil and why2:find('no class'), tostring(why2))
        )lua");
        // The first failure is named, not the ones it caused after it.
        auto blockError = lua.evalToString("local p = mono_class_getStaticFieldAddress(0x7000000000, nil)\n"
                                           "local q, why = mono_findClass('Nope')   -- no game: fails differently\n"
                                           "assert(q == nil and why)\n"
                                           "return p + 8");
        const bool named = !blockError && blockError.error().find("arithmetic on a nil value") != std::string::npos &&
                           blockError.error().find("the first Mono call that failed: mono_class_getStaticFieldAddress: no class (did") !=
                               std::string::npos;
        auto clean = lua.evalToString("error('plain')");
        const bool cleared = !clean && clean.error().find("Mono") == std::string::npos;
        printf("  a missing class fails before the game, and a script's error names it: %s\n",
               twoArgs.empty() && named && cleared ? "OK" : "FAILED");
        if (!twoArgs.empty()) printf("    %s\n", twoArgs.c_str());
        if (!named) printf("    %s\n", blockError ? "(no error)" : blockError.error().c_str());
    }
}

void test_proton_patterns() {
    printf("\n── Test: Windows Unity patterns rewritten for Proton ──\n");
    // Blasphemous, verified in the game under Proton 11.
    auto stats = ce::protonPattern("55 48 8B EC 56 57 48 8B F1 48 B8 ?? ?? ?? ?? ?? ?? ?? ?? 0F B6 00 85 C0 0F 84 ?? ?? ?? ?? "
                                   "33 FF E9 ?? ?? ?? ?? 66 66 90 48 8B 46 18");
    // The pattern that matched once in the game (Proton copy of the table).
    const bool statsOk = stats.pattern == "55 48 8B EC 56 57 48 8B F1 B8 ?? ?? ?? ?? 48 0F B6 00 85 C0 0F 84 ?? ?? ?? ?? 33 FF E9 ?? ?? ?? ??";
    auto spike = ce::protonPattern("C6 47 31 01 48 8B CF 48 83 EC 20 49 BB ?? ?? ?? ?? ?? ?? ?? ?? 41 FF D3 48 83 C4 20 "
                                   "48 B8 ?? ?? ?? ?? ?? ?? ?? ?? 48 8B 00 48 8B C8 48 BA ?? ?? ?? ?? ?? ?? ?? ?? "
                                   "49 B8 ?? ?? ?? ?? ?? ?? ?? ?? 48 83 EC 20 83 38 00");
    const bool spikeOk = spike.pattern ==
        "C6 47 31 01 48 8B CF 48 83 EC 20 49 BB ?? ?? ?? ?? ?? ?? ?? ?? 41 FF D3 48 83 C4 20 48 8B 04 25 ?? ?? ?? ?? "
        "48 8B C8 BA ?? ?? ?? ?? 41 B8 ?? ?? ?? ?? 48 83 EC 20 83 38 00";
    const bool unchanged = ce::protonPattern("55 48 8B EC 56 41 57 48 83 EC 10").pattern.empty();
    printf("  Player Stats and spike patterns become the Proton ones: %s\n", statsOk && spikeOk && unchanged ? "OK" : "FAILED");
    if (!statsOk) printf("    stats: %s\n", stats.pattern.c_str());
    if (!spikeOk) printf("    spike: %s\n", spike.pattern.c_str());
    // The Proton copy: patterns replaced on aobscan lines only, the rest of
    // the file byte for byte; the copy's name.
    const std::string table =
        "<CheatTable>\r\n  <AssemblerScript>aobscanmodule(INJECT,GameAssembly.dll,48 B8 ?? ?? ?? ?? ?? ?? ?? ?? 0F B6 00)\r\n"
        "// 48 B8 ?? ?? ?? ?? ?? ?? ?? ?? 0F B6 00 in a comment\r\n</AssemblerScript>\n</CheatTable>";
    size_t replaced = 0;
    const std::string copy = ce::rewriteTablePatterns(
        table, {{"48 B8 ?? ?? ?? ?? ?? ?? ?? ?? 0F B6 00", "B8 ?? ?? ?? ?? 48 0F B6 00"}}, &replaced);
    const bool rewriteOk = replaced == 1 &&
        copy == "<CheatTable>\r\n  <AssemblerScript>aobscanmodule(INJECT,GameAssembly.dll,B8 ?? ?? ?? ?? 48 0F B6 00)\r\n"
                "// 48 B8 ?? ?? ?? ?? ?? ?? ?? ?? 0F B6 00 in a comment\r\n</AssemblerScript>\n</CheatTable>";
    const bool pathOk = ce::protonCopyPath("/t/Blasphemous.CT") == "/t/Blasphemous (Proton).CT" &&
                        ce::protonCopyPath("/t/Blasphemous (Proton).CT") == "/t/Blasphemous (Proton).CT";
    printf("  Proton copy: aobscan lines rewritten, the rest kept, its name: %s\n", rewriteOk && pathOk ? "OK" : "FAILED");
}

// Binary records (CE bit fields): read and written in place, other bits kept.
static void test_bit_records() {
    alignas(8) static uint8_t bytes[4] = {0xB4, 0x01, 0xFF, 0x00};   // 1011 0100, 0000 0001
    LinuxProcessHandle self(getpid());
    const auto at = reinterpret_cast<uintptr_t>(bytes);
    ce::ValueIoOptions o;
    o.bitStart = 2; o.bitLength = 3;
    auto three = ce::readTypedValue(self, at, ce::ValueType::Binary, o);          // bits 2..4 of 0xB4: 101
    auto wrote = ce::writeTypedValue(self, at, ce::ValueType::Binary, "010", o);
    const bool inPlace = bytes[0] == 0xA8 && bytes[1] == 0x01;                     // 1010 1000: only bits 2..4 changed
    ce::ValueIoOptions span;
    span.bitStart = 6; span.bitLength = 4; span.showAsBinary = false;             // bits 6,7 of byte 0 and 0,1 of byte 1
    auto across = ce::readTypedValue(self, at, ce::ValueType::Binary, span);      // 10 from byte 0 (bits 7,6), 01 from byte 1 -> 0110 = 6
    auto tooBig = ce::writeTypedValue(self, at, ce::ValueType::Binary, "16", span);
    auto set = ce::writeTypedValue(self, at, ce::ValueType::Binary, "15", span);
    const bool spanOk = across && *across == "6" && !tooBig && set && bytes[0] == 0xE8 && bytes[1] == 0x03 && bytes[2] == 0xFF;
    // A .CT Binary record keeps its bits through a save and a load.
    ce::CheatTable t;
    t.loadFromString("<CheatTable><CheatEntries><CheatEntry><ID>1</ID><Description>\"f\"</Description>"
                     "<VariableType>Binary</VariableType><BitStart>5</BitStart><BitLength>2</BitLength>"
                     "<ShowAsBinary>0</ShowAsBinary><Address>400000</Address></CheatEntry></CheatEntries></CheatTable>");
    const bool parsed = t.entries.size() == 1 && t.entries[0].bitStart == 5 && t.entries[0].bitLength == 2 &&
                        !t.entries[0].showAsBinary && t.entries[0].extraXml.find("BitStart") == std::string::npos;
    printf("  bit records: read, written in place (also across bytes), range-checked, kept in .CT: %s\n",
           three && *three == "101" && wrote && inPlace && spanOk && parsed ? "OK" : "FAILED");
}

// Native IL2CPP statics: the game's il2cpp_* exports called in a stand-in
// game (test/fake_il2cpp_game.c with test/fake_gameassembly.c).
static void test_native_il2cpp_statics() {
#if defined(CE_FAKE_IL2CPP_GAME) && defined(__x86_64__) && !defined(__ILP32__)
    int out[2];
    if (pipe(out)) { printf("  native IL2CPP statics: FAILED (pipe)\n"); return; }
    const pid_t game = fork();
    if (!game) {
        dup2(out[1], 1); close(out[0]); close(out[1]);
        execl(CE_FAKE_IL2CPP_GAME, CE_FAKE_IL2CPP_GAME, CE_FAKE_GAMEASSEMBLY, nullptr);
        _exit(127);
    }
    close(out[1]);
    char ready[8] = {};
    fd_set fds; FD_ZERO(&fds); FD_SET(out[0], &fds);
    timeval wait{5, 0};
    const bool up = select(out[0] + 1, &fds, nullptr, nullptr, &wait) > 0 && read(out[0], ready, 6) == 6;
    bool ok = up && std::string(ready, 5) == "READY";
    std::string detail;
    if (ok) {
        LinuxProcessHandle proc(game);
        auto data = ce::os::nativeIl2CppStaticFieldData(proc, "Assembly-CSharp", "Game", "Player");
        char bytes[4] = {};
        ok = data && *data && proc.read(*data, bytes, 4) && std::memcmp(bytes, "WOLF", 4) == 0;
        if (!data) detail = data.error();
        auto again = ce::os::nativeIl2CppStaticFieldData(proc, "Assembly-CSharp", "Game", "Player");
        auto missing = ce::os::nativeIl2CppStaticFieldData(proc, "Assembly-CSharp", "Game", "Nobody");
        ok = ok && again && *again == *data && !missing && missing.error().find("no class") != std::string::npos &&
             ::kill(game, 0) == 0;   // still running after the calls
        // The IL2CPP agent: the runtime's own classes and fields, as the
        // Unity browser asks for them when global-metadata.dat cannot be read.
        bool runtime = false;
        auto agent = ce::os::wineIl2CppAttach(game);
        if (!agent) detail = agent.error();
        if (agent) {
            auto images = (*agent)->enumImages();
            auto table = images && images->size() == 1 ? (*agent)->typeDefTable((*images)[0].handle)
                                                        : std::expected<std::vector<ce::os::WineMono::TypeDefEntry>, std::string>(std::unexpected("no image"));
            auto boss = table && table->size() == 2 ? (*agent)->classOfRow((*images)[0].handle, 1) : std::expected<uintptr_t, std::string>(0);
            auto fields = boss && *boss ? (*agent)->enumFields(*boss, true) : std::expected<std::vector<ce::os::WineMono::Field>, std::string>(std::unexpected("no class"));
            auto vtable = boss && *boss ? (*agent)->classVTable(*boss) : std::expected<uintptr_t, std::string>(0);
            runtime = images && (*images)[0].name == "Assembly-CSharp" && table && (*table)[0].ns == "Game" &&
                      (*table)[0].name == "Player" && (*table)[1].name == "Boss" && fields && fields->size() == 4 &&
                      (*fields)[0].name == "hp" && (*fields)[0].offset == 0x18 && (*fields)[0].monotype == 0xC &&
                      (*fields)[1].name == "health" && (*fields)[1].offset == 0x10 && (*fields)[3].isStatic &&
                      (*agent)->className(*boss) == "Boss" && vtable && *vtable == *boss && (*agent)->isIl2Cpp() &&
                      ::kill(game, 0) == 0;
            if (!runtime && detail.empty())
                detail = !images ? images.error() : !table ? table.error() : !fields ? fields.error() : "unexpected classes or fields";
            (*agent)->stop();
        }
        printf("  native IL2CPP agent: the runtime's images, classes and fields (base classes too): %s\n", runtime ? "OK" : "FAILED");
        {
            // Lua: unityClasses and unityFields fall back to the runtime when the
            // game's files cannot be read.
            ce::LuaEngine lua;
            lua.setProcess(&proc);
            const std::string error = lua.execute(R"lua(
                local c = unityClasses("boss")
                assert(#c == 1 and c[1] == "Game.Boss", "classes " .. #c)
                local f = unityFields("Game.Boss")
                assert(#f == 4 and f[1].Name == "hp" and f[1].Offset == 0x18 and f[1].Type == "System.Single", "fields")
                assert(f[2].Name == "health" and f[2].Owner == "Game.Player" and f[2].Type == "System.Int32", "inherited")
                assert(not pcall(unityFields, "Game.Nobody"), "missing class")
                local p = unityPlayerClasses()
                assert(p[1] == "Game.Player", "player classes " .. tostring(p[1]))
            )lua");
            printf("  Lua unityClasses and unityFields from the IL2CPP runtime: %s%s\n", error.empty() ? "OK" : "FAILED ",
                   error.c_str());
            runtime = runtime && error.empty();
        }
        ok = ok && runtime;
    }
    kill(game, SIGKILL);
    while (waitpid(game, nullptr, 0) < 0 && errno == EINTR) {}
    close(out[0]);
    printf("  native IL2CPP statics (class looked up, static constructor run once, missing class an error): %s%s\n",
           ok ? "OK" : "FAILED", detail.empty() ? "" : (" (" + detail + ")").c_str());
#endif
}

// Live IL2CPP objects: the class read from the object's class pointer, and
// field values (strings, references, arrays, vectors) laid out from the files.
static void test_live_il2cpp_objects() {
    constexpr uintptr_t B = 0x10000000;
    std::vector<uint8_t> mem(0x1000, 0);
    auto put64 = [&](uintptr_t at, uint64_t v) { std::memcpy(mem.data() + (at - B), &v, 8); };
    auto put32 = [&](uintptr_t at, uint32_t v) { std::memcpy(mem.data() + (at - B), &v, 4); };
    auto putF = [&](uintptr_t at, float v) { std::memcpy(mem.data() + (at - B), &v, 4); };
    auto putS = [&](uintptr_t at, const char* t) { std::memcpy(mem.data() + (at - B), t, std::strlen(t) + 1); };
    put64(B, 1);   // an image
    putS(B + 0x100, "Player"); putS(B + 0x110, "Game"); putS(B + 0x120, "String"); putS(B + 0x130, "System");
    putS(B + 0x140, "Weapon"); putS(B + 0x150, "Int32[]");
    auto klass = [&](uintptr_t at, uintptr_t name, uintptr_t ns) { put64(at, B); put64(at + 0x10, name); put64(at + 0x18, ns); };
    klass(B + 0x200, B + 0x100, B + 0x110);   // Game.Player
    klass(B + 0x240, B + 0x120, B + 0x130);   // System.String
    klass(B + 0x280, B + 0x140, B + 0x110);   // Game.Weapon
    klass(B + 0x2c0, B + 0x150, B + 0x130);   // System.Int32[]
    const uintptr_t player = B + 0x400, str = B + 0x600, weapon = B + 0x700, scores = B + 0x800;
    put64(player, B + 0x200); put32(player + 0x10, 7); putF(player + 0x14, 12.5f); put64(player + 0x18, str);
    put64(player + 0x20, weapon); put64(player + 0x28, scores); mem[player + 0x30 - B] = 1;
    putF(player + 0x34, 1); putF(player + 0x38, 2); putF(player + 0x3c, 3);
    put64(str, B + 0x240); put32(str + 0x10, 3);
    const uint16_t text[] = {'W', 0xF6, 'l'};
    std::memcpy(mem.data() + (str + 0x14 - B), text, sizeof text);
    put64(weapon, B + 0x280);
    put64(scores, B + 0x2c0); put64(scores + 0x18, 5);
    ce::MemoryRegion region; region.base = B; region.size = mem.size(); region.protection = ce::MemProt::Read;
    FakeProcessHandle proc({{region, mem}}, {});

    ce::Il2CppBinaryLayout layout;
    layout.ok = true;
    auto field = [](const char* name, int32_t offset, uint8_t type, const char* typeName, bool isStatic = false) {
        ce::Il2CppResolvedField f; f.name = name; f.offset = offset; f.typeEnum = type; f.typeName = typeName; f.isStatic = isStatic;
        return f;
    };
    ce::Il2CppClassLayout entity; entity.namespaceName = "Game"; entity.name = "Entity";
    entity.fields = {field("_id", 0x10, 0x08, "System.Int32")};
    ce::Il2CppClassLayout cls; cls.namespaceName = "Game"; cls.name = "Player"; cls.parentName = "Game.Entity";
    cls.fields = {field("health", 0x14, 0x0c, "System.Single"), field("name", 0x18, 0x0e, "System.String"),
                  field("weapon", 0x20, 0x12, "Game.Weapon"), field("scores", 0x28, 0x1d, "System.Int32[]"),
                  field("alive", 0x30, 0x02, "System.Boolean"), field("pos", 0x34, 0x11, "UnityEngine.Vector3"),
                  field("target", 0x40, 0x12, "Game.Player"), field("Instance", 0, 0x12, "Game.Player", true)};
    layout.classes = {entity, cls};

    auto found = ce::readIl2CppObjectClass(proc, player);
    auto view = ce::viewIl2CppObject(proc, layout, player);
    std::map<std::string, ce::Il2CppLiveField> by;
    if (view) for (const auto& f : view->fields) by[f.name] = f;
    const bool cls_ok = found && found->fullName() == "Game.Player" && found->klass == B + 0x200;
    const bool values = view && view->inLayout && view->fields.size() == 8 && !by.count("Instance") &&
                        by["_id"].value == "7" && by["_id"].declaringType == "Game.Entity" && by["health"].value == "12.5" &&
                        by["name"].value == "\"W\xC3\xB6l\"" && by["weapon"].referenceClass == "Game.Weapon" &&
                        by["weapon"].reference == weapon && by["scores"].value.find("length 5") != std::string::npos &&
                        by["alive"].value == "true" && by["pos"].value == "(1, 2, 3)" && by["target"].value == "null";
    const bool refuses = !ce::readIl2CppObjectClass(proc, B + 0x100) && !ce::readIl2CppObjectClass(proc, 0xdead0000) &&
                         !ce::viewIl2CppObject(proc, layout, B + 0x101) && ce::readIl2CppString(proc, str) == "W\xC3\xB6l" &&
                         !ce::readIl2CppString(proc, weapon);
    printf("  live object: class from its class pointer: %s\n", cls_ok ? "OK" : "FAILED");
    printf("  live object: fields with base classes, strings, references, arrays, vectors, null: %s\n", values ? "OK" : "FAILED");
    printf("  live object: memory that is not an object is refused: %s\n", refuses ? "OK" : "FAILED");
}

void test_il2cpp_bridge() {
    printf("\n── Test: IL2CPP bridge (CE's mono_* from a game's files) ──\n");
    test_native_il2cpp_statics();
    test_live_il2cpp_objects();
    test_bit_records();
    ce::Il2CppBinaryLayout layout;
    layout.ok = true;
    ce::Il2CppClassLayout page;
    page.image = "Assembly-CSharp.dll"; page.namespaceName = "VampireSurvivors.UI"; page.name = "LevelUpPage";
    page.methods = {{"Awake", 0x1000}, {"Reroll", 0x6cf3660}};
    ce::Il2CppResolvedField coins; coins.name = "_coins"; coins.offset = 0x48;
    ce::Il2CppResolvedField shared; shared.name = "Instance"; shared.offset = 0; shared.isStatic = true;
    page.fields = {coins, shared};
    ce::Il2CppClassLayout vec;
    vec.image = "UnityEngine.CoreModule.dll"; vec.namespaceName = "UnityEngine"; vec.name = "Vector3";
    layout.classes = {page, vec};
    auto b = ce::Il2CppBridge::fromLayout(layout, 0x7f0000000000, "GameAssembly.so");
    const uintptr_t reroll = 0x7f0000000000 + 0x6cf3660;
    bool symbols = b->resolveSymbol("VampireSurvivors.UI.LevelUpPage.Reroll") == reroll &&
                   b->resolveSymbol("VampireSurvivors.UI.LevelUpPage:Reroll") == reroll &&
                   b->resolveSymbol("VampireSurvivors.UI:LevelUpPage:Reroll") == reroll &&
                   b->resolveSymbol("VampireSurvivors.UI.LevelUpPage:_coins") == 0x48 &&
                   b->resolveSymbol("VampireSurvivors.UI.LevelUpPage:Instance") == 0 &&   // statics need the runtime
                   b->resolveSymbol("VampireSurvivors.UI.LevelUpPage:Missing") == 0;
    printf("  method and field names resolve (dotted and colon forms): %s\n", symbols ? "OK" : "FAILED");
    bool handles = false;
    for (const auto& image : b->images())
        if (b->imageName(image.handle) == "Assembly-CSharp") {
            auto classes = b->classes(image.handle);
            const uintptr_t klass = b->findClass("VampireSurvivors.UI", "LevelUpPage");
            const uintptr_t method = b->findMethod(klass, "Reroll");
            handles = classes.size() == 1 && classes[0].handle == klass && b->methods(klass).size() == 2 &&
                      b->methodAddress(method) == reroll && b->classOf(klass)->name == "LevelUpPage" &&
                      !b->classOf(method) && b->findClass("", "LevelUpPage") == 0;
        }
    printf("  images, classes and methods by handle: %s\n", handles ? "OK" : "FAILED");
}

// Table update checks: a source suggested from the table, the table files a
// page lists, the comparison with the last check and the saved state.
// Gamepad: buttons from key and hat events, combinations, triggers, and
// Wolf CE's cheat combinations. Events are made here; no device is opened
// except a scan of a folder without controllers.
// The in-game overlay: the text Wolf CE writes and the box the Vulkan layer
// copies into frames (the layer itself needs a GPU; see docs/OVERLAY.md).
// Wolf CE tables (.wce): every field of the model survives a round trip, a
// .CT exported from it equals one written directly, bad files are refused,
// and each cheat lists the programs it needs (comments do not count).
// Checking a table against the game version: the build fingerprint changes
// with the program file, each aobscanmodule pattern is searched in its module,
// a module the game lacks is "another game", comments hold no patterns.
// Auto Assembler mistakes that change a game for good, from the shapes of the
// Remnant table: skipped game code nobody else writes, a deliberate
// replacement, a wrong restore length.
void test_script_safety() {
    printf("\n── Test: Auto Assembler script safety ──\n");
    const std::string dax =
        "{ Game : Win64-Shipping.exe }\n[ENABLE]\naobscanmodule(plaw,Game.exe,48 8B 00 48 8B 00)\nalloc(newmem,$1000,plaw)\n"
        "registersymbol(plaw Dax)\nlabel(code Dax)\nlabel(return)\n\nnewmem:\n  mov [Dax],rax\n  jmp return\n\n  Dax:\n  dq 0\n\n"
        "code:\nmov rax,[rax]\nmov rax,[rax]\n  test rax,rax\n  jmp return\n\nplaw:\n  jmp newmem\n  nop\nreturn:\n\n"
        "[DISABLE]\nplaw:\n  db 48 8B 00 48 85 C0\nunregistersymbol(plaw Dax)\ndealloc(newmem)\n";
    std::string fixed = dax;
    fixed.replace(fixed.find("  mov [Dax],rax\n  jmp return"), std::strlen("  mov [Dax],rax\n  jmp return"),
                  "  mov [Dax],rax\n  mov rax,[rax]\n  mov rax,[rax]\n  jmp return");
    const std::string faster =
        "[ENABLE]\naobscanmodule(P,Game.exe,F3 0F 11 B3)\nalloc(newmem,$100,P)\nlabel(code)\nlabel(return)\nnewmem:\n"
        "  mov [rbx+c0],(float)2\n  jmp return\ncode:\n  movss [rbx+000000C0],xmm6\n  jmp return\nP:\n  jmp newmem\n  nop 3\n"
        "return:\n[DISABLE]\nP:\n  db F3 0F 11 B3 C0 00 00 00\n";
    std::string shortRestore = faster;
    shortRestore.replace(shortRestore.find("db F3 0F 11 B3 C0 00 00 00"), std::strlen("db F3 0F 11 B3 C0 00 00 00"), "db F3 0F 11 B3 C0");
    const std::string normal =
        "[ENABLE]\nalloc(newmem,64)\nlabel(code)\nlabel(return)\nnewmem:\n  mov eax,1\ncode:\n  mov [rbx],eax\n  jmp return\n"
        "INJECT:\n  jmp newmem\nreturn:\n[DISABLE]\nINJECT:\n  db 89 03 90 90 90\n";
    const auto w1 = ce::scriptSafetyWarnings(dax);
    const bool daxWarned = w1.size() == 1 && w1[0].find("'code:'") != std::string::npos && w1[0].find("writes rax") != std::string::npos;
    const bool quiet = ce::scriptSafetyWarnings(fixed).empty() && ce::scriptSafetyWarnings(faster).empty() &&
                       ce::scriptSafetyWarnings(normal).empty();
    const auto w2 = ce::scriptSafetyWarnings(shortRestore);
    const bool length = w2.size() == 1 && w2[0].find("writes back 5 bytes") != std::string::npos &&
                        w2[0].find("overwrites 8") != std::string::npos;
    const auto restores = ce::disableRestores(dax);
    const bool parsed = restores.size() == 1 && restores[0].place == "plaw" &&
                        restores[0].bytes == std::vector<uint8_t>{0x48, 0x8B, 0x00, 0x48, 0x85, 0xC0};
    printf("  skipped game code nothing else writes (Dax_PeT3R) is found: %s\n", daxWarned ? "OK" : "FAILED");
    printf("  the fixed script, a deliberate replacement and a fall-through template pass: %s\n", quiet ? "OK" : "FAILED");
    printf("  a restore shorter than the hook and the restore bytes: %s\n", length && parsed ? "OK" : "FAILED");
    // An in-place patch: what [ENABLE] writes is known, so a game that holds
    // those bytes is "cheat on", not a wrong restore.
    const auto patches = ce::enablePatches("[ENABLE]\naobscanmodule(kill,game.exe,75 0A ?? ?? 8B 87)\nkill+2:\n  db 83 A7\n  db 0F 1F\n"
                                           "[DISABLE]\nkill+2:\n  db 85 DB 7E 06\n");
    printf("  the bytes an in-place patch writes on enable: %s\n",
           patches.size() == 1 && patches[0].place == "kill+2" && patches[0].bytes == std::vector<uint8_t>{0x83, 0xA7, 0x0F, 0x1F} ? "OK" : "FAILED");
}

void test_game_build_check() {
    printf("\n── Test: table patterns against the game version ──\n");
    const std::string exe = "/tmp/wolfce_build_" + std::to_string(getpid()) + "_Game.exe";
    { std::ofstream f(exe, std::ios::binary); f << "MZ version 1"; }
    constexpr uintptr_t base = 0x140000000;
    std::vector<uint8_t> code(0x2000, 0xCC);
    const uint8_t hook[] = {0x48, 0x8B, 0x00, 0x48, 0x85, 0xC0, 0xC3};
    std::memcpy(code.data() + 0x1234, hook, sizeof hook);
    ce::MemoryRegion region; region.base = base; region.size = code.size(); region.state = ce::MemState::Committed;
    region.protection = ce::MemProt::ReadExec;
    ce::ModuleInfo wine; wine.name = "start.exe"; wine.base = 0x7000000; wine.size = 0x1000; wine.path = "/nonexistent";
    ce::ModuleInfo game; game.name = "Game.exe"; game.base = base; game.size = code.size(); game.path = exe;
    FakeProcessHandle proc({{region, code}}, {wine, game});
    ce::CheatTable t;
    ce::CheatEntry a; a.id = 1; a.description = "Works";
    a.autoAsmScript = "[ENABLE]\naobscanmodule(INJECT,Game.exe,48 8B 00 ?? 85 C0) // should be unique\n{ aobscan(old,AA BB CC) }\n[DISABLE]\n";
    ce::CheatEntry b; b.id = 2; b.description = "Broken by the update";
    b.autoAsmScript = "[ENABLE]\naobscanmodule(gone,Game.exe,11 22 33 44)\n[DISABLE]\n";
    ce::CheatEntry c; c.id = 3; c.description = "For the sequel"; c.autoAsmScript = "aobscanmodule(x,Game2.exe,48 8B 00)";
    ce::CheatEntry d; d.id = 4; d.description = "Plain aobscan"; d.autoAsmScript = "aobscan(any,48 85 C0 C3)";
    // Its [DISABLE] writes back other bytes than the game has (Dax_PeT3R's mistake).
    a.autoAsmScript += "INJECT:\n  db 48 8B 00 48 8B 00\n";
    ce::CheatEntry e; e.id = 5; e.description = "Restores right";
    e.autoAsmScript = "[ENABLE]\naobscanmodule(good,Game.exe,48 85 C0 C3)\n[DISABLE]\ngood:\n  db 48 85 C0 C3\n";
    t.entries = {a, b, c, d, e};
    const auto checks = ce::checkTableInGame(proc, t);
    const bool restore = checks.size() == 5 && checks[0].restoreDiffers && checks[0].restoreWritten == "48 8B 00 48 8B 00" &&
                         checks[0].gameBytes == "48 8B 00 48 85 C0" && !checks[4].restoreDiffers && checks[4].matches == 1 &&
                         ce::wrongRestoreCheats(checks) == std::vector<std::string>{"Works"};
    printf("  a restore that differs from the game's bytes is found, a right one is not: %s\n", restore ? "OK" : "FAILED");
    const bool counted = checks.size() == 5 && checks[0].matches == 1 && checks[0].module == "Game.exe" && checks[1].matches == 0 &&
                         checks[2].otherGame && checks[3].matches == 1 &&
                         ce::brokenCheats(checks) == std::vector<std::string>{"Broken by the update"};
    printf("  patterns in their module, another game's skipped, comments ignored, broken cheats named: %s\n", counted ? "OK" : "FAILED");
    // $process is the game's own program (the Expedition 33 table).
    ce::CheatTable byProcess;
    ce::CheatEntry p; p.id = 6; p.description = "Any build"; p.autoAsmScript = "aobscanmodule(x,$process,48 85 C0 C3)";
    byProcess.entries = {p};
    const auto processChecks = ce::checkTableInGame(proc, byProcess);
    const bool process = processChecks.size() == 1 && !processChecks[0].otherGame && processChecks[0].matches == 1;
    printf("  aobscanmodule(x,$process,...) searches the game's program: %s\n", process ? "OK" : "FAILED");
    {
        // A cheat that patches in place and is on now (NieR:Automata's one
        // hit kills): the game holds the bytes [ENABLE] writes. That is not a
        // wrong restore, and a repair must leave its [DISABLE] alone.
        std::vector<uint8_t> patched(0x2000, 0xCC);
        const uint8_t on[] = {0x75, 0x0A, 0x83, 0xA7, 0x58, 0x08, 0x00, 0x00, 0x00, 0x0F, 0x1F, 0x00, 0x8B, 0x87};
        std::memcpy(patched.data() + 0x1500, on, sizeof on);
        FakeProcessHandle running({{region, patched}}, {wine, game});
        ce::CheatTable onTable;
        ce::CheatEntry k; k.id = 7; k.description = "On now";
        k.autoAsmScript = "[ENABLE]\naobscanmodule(kill,Game.exe,75 0A ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? 8B 87)\nkill+2:\n"
                          "  db 83 A7 58 08 00 00 00 0F 1F 00\n[DISABLE]\nkill+2:\n  db 85 DB 7E 06 29 9F 58 08 00 00\n";
        onTable.entries = {k};
        const auto onChecks = ce::checkTableInGame(running, onTable);
        printf("  an in-place patch that is on is not a wrong restore: %s\n",
               onChecks.size() == 1 && onChecks[0].matches == 1 && !onChecks[0].restoreDiffers &&
               ce::wrongRestoreCheats(onChecks).empty() ? "OK" : "FAILED");
    }
    auto first = ce::gameBuild(proc);
    { std::ofstream f(exe, std::ios::binary); f << "MZ version 2 (patched)"; }
    auto second = ce::gameBuild(proc);
    std::remove(exe.c_str());
    const bool build = first && first->program == "Game.exe" && second && first->id != second->id &&
                       ce::gameProgram(proc.modules())->name == "Game.exe";
    printf("  the game's program (not Wine's) and a build id that changes with the file: %s\n", build ? "OK" : "FAILED");
    {
        // A Windows program names its version; a day comes from its header when that is a real date.
        auto bytes = testPeWithVersion({{"ProductName", "Game"}, {"ProductVersion", " 2.7.2.0 "}, {"FileVersion", "9.9"}});
        const uint32_t linked = 1718841600;   // 2024-06-20
        std::memcpy(bytes.data() + 0x88, &linked, 4);
        { std::ofstream f(exe, std::ios::binary); f.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size())); }
        const auto named = ce::gameBuild(proc);
        const uint32_t hash = 0xE1B2C3D4;     // a reproducible build's hash, not a date
        std::memcpy(bytes.data() + 0x88, &hash, 4);
        { std::ofstream f(exe, std::ios::binary); f.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size())); }
        const auto hashed = ce::gameBuild(proc);
        std::remove(exe.c_str());
        const bool versions = named && named->version == "2.7.2.0" && named->built == "2024-06-20" &&
                              named->label() == "version 2.7.2.0, built 2024-06-20" &&
                              hashed && hashed->built.empty() && hashed->label() == "version 2.7.2.0" &&
                              second && second->label().empty() &&
                              ce::gameVersionOf({{"ProductVersion", "++UE5+Release-5.0-CL-0"}}).empty() &&
                              ce::gameVersionOf({{"ProductVersion", "Dev-CL-0"}, {"FileVersion", "0,0,0,0"}}).empty() &&
                              ce::gameVersionOf({{"FileVersion", "1.4"}, {"ProductVersion", "0.0.0.0"}}) == "1.4" &&
                              ce::gameVersionOf({{"ProductVersion", "GoW-4757534-Wed May 25 11:52:20 2022"}}) == "GoW-4757534-Wed May 25 11:52:20 2022" &&
                              ce::gameVersionOf({{"ProductVersion", "1.0\n2"}}).empty();
        printf("  a Windows game's version and build day, for messages: %s\n", versions ? "OK" : "FAILED");
        // After a game update: the repaired copy that is whole on this build is opened, not the broken original.
        // Named records: GCC 16 with -O3 and -Werror takes a list of temporaries here for a dangling pointer.
        auto record = [](const char* build, int broken) { ce::TableBuildRecord r; r.checkedBuild = build; r.broken = broken; return r; };
        std::vector<ce::TableBuildRecord> known, noWhole;
        for (const auto& [build, broken] : {std::pair{"b2", 2}, {"b1", 0}, {"b2", 0}, {"b2", 0}, {"", -1}}) known.push_back(record(build, broken));
        noWhole.push_back(record("b2", 3)); noWhole.push_back(record("b2", 1));
        const bool follows = ce::tableForBuild(known, 0, "b2") == 2 &&     // broken here, a whole one exists
                             ce::tableForBuild(known, 0, "b3") == 0 &&     // not checked on that build: stays
                             ce::tableForBuild(known, 1, "b2") == 1 &&     // never checked on this build: stays
                             ce::tableForBuild(known, 4, "b2") == 4 && ce::tableForBuild(known, 2, "b2") == 2 &&
                             ce::tableForBuild(noWhole, 0, "b2") == 0 &&   // no whole one
                             ce::tableForBuild(known, 9, "b2") == 9 && ce::tableForBuild(known, 0, "") == 0;
        const bool names = ce::versionForFileName("2.7.2.0") == "2.7.2.0" &&
                           ce::versionForFileName("GoW-4757534-Wed May 25 11:52:20 2022") == "GoW-4757534-Wed May 25 115220 2022" &&
                           ce::versionForFileName("../../etc/passwd") == "etcpasswd" && ce::versionForFileName(" .. ").empty() &&
                           ce::versionForFileName(std::string(100, '1')).size() == 40;
        printf("  the table that is whole on the running game version is the one opened: %s\n", follows ? "OK" : "FAILED");
        printf("  a game version as part of a file name: %s\n", names ? "OK" : "FAILED");
    }

    // Unreal's crash reporter starts with the game's Steam app ID when the
    // game dies (Remnant: From the Ashes); it is never taken for the game.
    const bool reporters = ce::isGameHelperProcess("CrashReportClient.exe") &&
                           ce::isGameHelperProcess("CrashReportClie") &&   // /proc keeps 15 characters
                           ce::isGameHelperProcess("UnityCrashHandler64.exe") && ce::isGameHelperProcess("xalia.exe") &&
                           !ce::isGameHelperProcess("Remnant-Win64-Shipping.exe") &&
                           !ce::isGameHelperProcess("Remnant-Win64-S") && !ce::isGameHelperProcess("Crash") &&
                           !ce::isGameHelperProcess("");
    printf("  crash reporters and Proton helpers are not the game: %s\n", reporters ? "OK" : "FAILED");
}

// One table for several game versions (core/script_versions): the other
// scripts are kept through a save and a load, and on a game each cheat takes
// the script whose patterns find their code there.
// A newer Wolf CE (core/app_update): the release's description, versions,
// which hosts may be asked, the file for each kind of install, its checksum
// and how it is put in place.
void test_app_update() {
    printf("\n── Test: updating Wolf CE itself ──\n");
    {
        // What's new: the changelog's sections by version, and the ones a user gets after an update.
        const std::string changelog =
            "# Changelog\n\nIntro.\n\n## Unreleased\n\n- Not out yet.\n\n"
            "## v2.3.0: a new thing (2026-12-20)\n\n- New thing.\n\n```\n## not a heading\n```\n\n"
            "## v2.2.18: fixes (2026-12-10)\n\n- Fix.\n\n"
            "## v2.2.17: choose when (2026-12-06)\n\n- Updates.\n\n"
            "## Older releases\n\n- Summed up.\n";
        const auto all = ce::changelogReleases(changelog);
        const bool parsed = all.size() == 3 && all[0].version == "2.3.0" && all[0].title == "a new thing" && all[0].date == "2026-12-20" &&
                            all[0].text.find("- New thing.") == 0 && all[0].text.find("## not a heading") != std::string::npos &&
                            all[2].version == "2.2.17" && all[2].text == "- Updates.";
        const auto since = ce::releaseNotesSince(changelog, "2.2.17", "2.3.0");
        const auto first = ce::releaseNotesSince(changelog, "", "2.2.18");
        const auto none = ce::releaseNotesSince(changelog, "2.3.0", "2.3.0");
        const auto capped = ce::releaseNotesSince(changelog, "1.0.0", "2.3.0", 2);
        const bool picked = since.size() == 2 && since[0].version == "2.3.0" && since[1].version == "2.2.18" && first.size() == 1 &&
                            first[0].version == "2.2.18" && none.empty() && capped.size() == 2 && capped[1].version == "2.2.18";
        const auto built = ce::changelogReleases(ce::builtInChangelog());
        const bool builtIn = !built.empty() && ce::compareVersions(built[0].version, CECORE_VERSION) <= 0 && !built[0].text.empty();
        printf("  what's new: the changelog's sections, the ones since the last version seen, and the built-in changelog: %s\n",
               parsed && picked && builtIn ? "OK" : "FAILED");
        g_test_failures += parsed && picked && builtIn ? 0 : 1;
    }
    {
        using S = ce::UpdateSchedule;
        // The setting: its text, else the yes or no of 2.2.16 and older.
        const bool parsed = ce::updateScheduleFrom("off", true) == S::Off && ce::updateScheduleFrom("hourly", false) == S::Hourly &&
                            ce::updateScheduleFrom("start", false) == S::AtStart && ce::updateScheduleFrom("", true) == S::AtStart &&
                            ce::updateScheduleFrom("", false) == S::Off && ce::updateScheduleFrom("weekly", true) == S::AtStart &&
                            ce::updateScheduleFrom(ce::updateScheduleName(S::Hourly), false) == S::Hourly;
        const bool due = !ce::updateCheckDue(S::Off, true, -1) && ce::updateCheckDue(S::AtStart, true, -1) &&
                         ce::updateCheckDue(S::AtStart, true, 3600) && !ce::updateCheckDue(S::AtStart, true, 60) &&
                         !ce::updateCheckDue(S::AtStart, false, 7200) && ce::updateCheckDue(S::Hourly, false, 3590) &&
                         !ce::updateCheckDue(S::Hourly, false, 1800) && ce::updateCheckDue(S::Hourly, true, 900);
        printf("  the check's schedule: off, at each start, or also every hour: %s\n", parsed && due ? "OK" : "FAILED");
        g_test_failures += parsed && due ? 0 : 1;

        const bool versions = ce::versionOfPackageEntry("wolf-ce-bin-2.2.16-1", "wolf-ce-bin") == "2.2.16" &&
                              ce::versionOfPackageEntry("wolf-ce-2.2.17-3", "wolf-ce") == "2.2.17" &&
                              ce::versionOfPackageEntry("wolf-ce-bin-2.2.16-1", "wolf-ce").empty() &&
                              ce::versionOfPackageEntry("wolf-ce-1:2.3.0-1", "wolf-ce") == "2.3.0" &&
                              ce::versionOfPackageEntry("wolf-ce-", "wolf-ce").empty() &&
                              ce::dpkgVersionOf("Package: wolfcex\nVersion: 9.9.9-1\n\nPackage: wolfce\nStatus: install ok installed\nVersion: 2.2.16\n\n", "wolfce") == "2.2.16" &&
                              ce::dpkgVersionOf("Package: other\nVersion: 1.0\n", "wolfce").empty();
        ce::InstallFacts local;
        local.program = "/home/u/.local/bin/wolfce";
        local.aurOwns = true;
        local.packageVersion = "2.2.16";
        ce::InstallFacts samePackage = local;
        samePackage.packageVersion = "2.2.14";
        ce::InstallFacts package;
        package.program = "/usr/bin/wolfce";
        package.aurOwns = true;
        package.packageVersion = "2.2.17";
        ce::InstallFacts packageShadowed = package;
        packageShadowed.firstInPath = "/home/u/.local/bin/wolfce";
        const std::string olderNote = ce::shadowedPackageNote(local, "2.2.14");
        const std::string shadowNote = ce::shadowedPackageNote(packageShadowed, "2.2.17");
        const bool notes = olderNote.find("Wolf CE 2.2.16 is installed") != std::string::npos && olderNote.find("install_manifest") != std::string::npos &&
                           ce::shadowedPackageNote(samePackage, "2.2.14").empty() && ce::shadowedPackageNote(package, "2.2.17").empty() &&
                           shadowNote.find("/home/u/.local/bin/wolfce") != std::string::npos && ce::shadowedPackageNote(ce::InstallFacts{}, "2.2.17").empty();
        printf("  an older copy that hides the installed package is named: %s\n", versions && notes ? "OK" : "FAILED");
        g_test_failures += versions && notes ? 0 : 1;
    }
    auto asset = [](const std::string& name, uint64_t size) {
        return "{\"name\":\"" + name + "\",\"size\":" + std::to_string(size) + ",\"url\":\"https://api.github.com/repos/wolfyrion/Wolf-CE/releases/assets/1\","
               "\"browser_download_url\":\"https://github.com/wolfyrion/Wolf-CE/releases/download/v2.2.0/" + name + "\"}";
    };
    const std::string json = "{\"tag_name\":\"v2.2.0\",\"name\":\"Wolf CE 2.2.0\",\"draft\":false,\"prerelease\":false,"
        "\"html_url\":\"https://github.com/wolfyrion/Wolf-CE/releases/tag/v2.2.0\",\"published_at\":\"2026-11-30T14:00:00Z\","
        "\"body\":\"## What is new\\n- Things\",\"assets\":[" +
        asset("WolfCE-2.2.0-x86_64.AppImage", 50000000) + "," + asset("WolfCE-2.2.0-x86_64.AppImage.sha256", 95) + "," +
        asset("wolfce_2.2.0_amd64.deb", 40000000) + "," + asset("wolfce_2.2.0_amd64.deb.sha256", 89) + "," +
        asset("WolfCE-2.2.0-x86_64-portable.tar.gz", 46000000) + "," + asset("WolfCE-2.2.0-x86_64-portable.tar.gz.sha256", 102) + "," +
        asset("wolf-ce-2.2.0-1-x86_64.pkg.tar.zst", 30000000) + "," + asset("wolf-ce-2.2.0-1-x86_64.pkg.tar.zst.sha256", 101) + "," +
        asset("../evil.AppImage", 10) + "," + asset("huge-x86_64.AppImage", 900000000000ull) + "," +
        "{\"name\":\"elsewhere-x86_64.AppImage\",\"size\":5,\"url\":\"https://evil.example/a\",\"browser_download_url\":\"http://github.com/a\"}]}";
    const auto release = ce::parseReleaseInfo(json);
    const bool parsed = release && release->tag == "v2.2.0" && release->version == "2.2.0" && release->title == "Wolf CE 2.2.0" &&
                        release->published == "2026-11-30" && release->notes.find("- Things") != std::string::npos &&
                        release->page == "https://github.com/wolfyrion/Wolf-CE/releases/tag/v2.2.0" && release->assets.size() == 8;
    printf("  a release's description is read; files with odd names, sizes or hosts are left out: %s\n", parsed ? "OK" : "FAILED");
    const auto denied = ce::parseReleaseInfo("{\"message\":\"Not Found\",\"documentation_url\":\"https://docs.github.com\"}");
    const bool refused = !denied && denied.error().find("Not Found") != std::string::npos && !ce::parseReleaseInfo("[1,2]") && !ce::parseReleaseInfo("") &&
                         !ce::parseReleaseInfo("{\"tag_name\":\"nightly\"}") && !ce::parseReleaseInfo("{\"tag_name\":\"v2<img src=x>\"}") && !ce::parseReleaseInfo("{\"tag_name\":\"v3.0.0\",\"prerelease\":true}") &&
                         !ce::parseReleaseInfo(std::string(ce::kMaxReleaseJson + 1, ' '));
    printf("  GitHub's refusal is passed on; other answers, test releases and oversized text are refused: %s\n", refused ? "OK" : "FAILED");

    const bool versions = ce::compareVersions("2.2.0", "2.1.14") > 0 && ce::compareVersions("v2.10.0", "2.9.3") > 0 && ce::compareVersions("2.1.14", "2.1.14") == 0 &&
                          ce::compareVersions("2.1", "2.1.0") == 0 && ce::compareVersions("2.1.9", "2.1.10") < 0 && ce::compareVersions("2.2.0-rc1", "2.2.0") == 0 &&
                          ce::compareVersions("", "0.0.0") == 0 && ce::compareVersions("99999999999999999999.1", "1.0") > 0;
    printf("  versions compare by their numbers, not as text: %s\n", versions ? "OK" : "FAILED");

    const bool hosts = ce::updateUrlAllowed("https://api.github.com/repos/wolfyrion/Wolf-CE/releases/latest") &&
                       ce::updateUrlAllowed("https://objects.githubusercontent.com/github-production-release-asset/1?X-Amz=1") &&
                       ce::updateUrlAllowed("https://github.com/wolfyrion/Wolf-CE/releases/download/v2.2.0/a.deb") &&
                       !ce::updateUrlAllowed("http://github.com/a") && !ce::updateUrlAllowed("https://github.com.evil.example/a") &&
                       !ce::updateUrlAllowed("https://evilgithubusercontent.com/a") && !ce::updateUrlAllowed("https://user@github.com/a") &&
                       !ce::updateUrlAllowed("https://github.com:444/a") && !ce::updateUrlAllowed("file:///etc/passwd") && !ce::updateUrlAllowed("https://github.com/a b") &&
                       ce::updateTokenAllowed("https://api.github.com/repos/x/y/releases/assets/1") && !ce::updateTokenAllowed("https://objects.githubusercontent.com/a") &&
                       !ce::updateTokenAllowed("https://github.com/a") && !ce::updateTokenAllowed("http://api.github.com/a") &&
                       ce::latestReleaseUrl() == "https://api.github.com/repos/wolfyrion/Wolf-CE/releases/latest";
    printf("  only GitHub's hosts over https are asked, and the token goes to its API alone: %s\n", hosts ? "OK" : "FAILED");

    ce::InstallFacts appImage, portable, deb, arch, local, localUsr;
    appImage.program = "/tmp/.mount_WolfCEabc/usr/bin/wolfce"; appImage.appImage = "/home/u/Apps/WolfCE.AppImage"; appImage.dpkgOwns = true;
    portable.program = "/home/u/WolfCE-2.1.14-x86_64/usr/bin/wolfce"; portable.portableReadme = true;
    deb.program = "/usr/bin/wolfce"; deb.dpkgOwns = true;
    arch.program = "/usr/bin/wolfce"; arch.pacmanOwns = true;
    local.program = "/home/u/.local/bin/wolfce"; local.dpkgOwns = true;   // an old package beside a newer own build
    localUsr.program = "/usr/local/bin/wolfce"; localUsr.pacmanOwns = true;
    const bool kinds = ce::installKindOf(appImage) == ce::InstallKind::AppImage && ce::installKindOf(portable) == ce::InstallKind::Portable &&
                       ce::installKindOf(deb) == ce::InstallKind::Deb && ce::installKindOf(arch) == ce::InstallKind::ArchPackage &&
                       ce::installKindOf(local) == ce::InstallKind::Local && ce::installKindOf(localUsr) == ce::InstallKind::Local &&
                       ce::installKindOf(ce::installFacts()) == ce::InstallKind::Local && !ce::installFacts().program.empty();
    printf("  how this copy was installed: AppImage, portable folder, .deb, Arch package or a build from source: %s\n", kinds ? "OK" : "FAILED");

    bool files = false, plans = false;
    if (release) {
        const auto forDeb = ce::updateFilesFor(*release, ce::InstallKind::Deb), forImage = ce::updateFilesFor(*release, ce::InstallKind::AppImage),
                   forFolder = ce::updateFilesFor(*release, ce::InstallKind::Portable), forArch = ce::updateFilesFor(*release, ce::InstallKind::ArchPackage);
        ce::ReleaseInfo bare = *release;
        bare.assets.erase(std::remove_if(bare.assets.begin(), bare.assets.end(), [](const ce::ReleaseAsset& a) { return a.name == "wolfce_2.2.0_amd64.deb.sha256"; }),
                          bare.assets.end());
        files = forDeb && forDeb->package.name == "wolfce_2.2.0_amd64.deb" && forDeb->checksum.name == "wolfce_2.2.0_amd64.deb.sha256" &&
                forImage && forImage->package.name == "WolfCE-2.2.0-x86_64.AppImage" && forFolder && forFolder->package.name == "WolfCE-2.2.0-x86_64-portable.tar.gz" &&
                forArch && forArch->package.name == "wolf-ce-2.2.0-1-x86_64.pkg.tar.zst" && !ce::updateFilesFor(*release, ce::InstallKind::Local) &&
                !ce::updateFilesFor(bare, ce::InstallKind::Deb);   // no checksum beside it: not offered
        const auto image = ce::updatePlanFor(ce::InstallKind::AppImage, appImage, "/tmp/new.AppImage", "/usr/bin/pkexec");
        const auto folder = ce::updatePlanFor(ce::InstallKind::Portable, portable, "/tmp/new.tar.gz", "");
        const std::string hex(64, 'a');
        const auto package = ce::updatePlanFor(ce::InstallKind::Deb, deb, "/tmp/wolfce_2.2.0_amd64.deb", "/usr/bin/pkexec", hex);
        const auto pacman = ce::updatePlanFor(ce::InstallKind::ArchPackage, arch, "/tmp/wolf-ce.pkg.tar.zst", "/usr/bin/pkexec", hex);
        const auto byHand = ce::updatePlanFor(ce::InstallKind::Deb, deb, "/tmp/wolfce_2.2.0_amd64.deb", "");
        const auto source = ce::updatePlanFor(ce::InstallKind::Local, local, "", "/usr/bin/pkexec");
        ce::InstallFacts aur;
        aur.program = "/usr/bin/wolfce"; aur.aurOwns = true;
        const auto fromAur = ce::updatePlanFor(ce::installKindOf(aur), aur, "", "/usr/bin/pkexec");
        const bool aurPlan = ce::installKindOf(aur) == ce::InstallKind::Local && fromAur.step == ce::UpdatePlan::Step::None &&
                             fromAur.explain.find("AUR") != std::string::npos && source.explain.find("AUR") == std::string::npos;
        printf("  an install from the AUR is told to update there, and nothing is installed over it: %s\n", aurPlan ? "OK" : "FAILED");
        if (!aurPlan) ++g_test_failures;
        plans = image.step == ce::UpdatePlan::Step::ReplaceFile && image.target == "/home/u/Apps/WolfCE.AppImage" && image.restart &&
                folder.step == ce::UpdatePlan::Step::ReplaceFolder && folder.target == "/home/u/WolfCE-2.1.14-x86_64" &&
                folder.explain.find("WolfCE-2.1.14-x86_64.old") != std::string::npos &&
                package.step == ce::UpdatePlan::Step::PackageManager &&
                // Root installs its own checked copy: the values are arguments of the script, not in its text.
                package.command == std::vector<std::string>{"/usr/bin/pkexec", "/bin/sh", "-c", ce::packageInstallScript("apt-get install -y"), "wolfce-update",
                                                            "/tmp/wolfce_2.2.0_amd64.deb", hex, "wolfce_2.2.0_amd64.deb"} &&
                pacman.command == std::vector<std::string>{"/usr/bin/pkexec", "/bin/sh", "-c", ce::packageInstallScript("pacman -U --noconfirm"), "wolfce-update",
                                                           "/tmp/wolf-ce.pkg.tar.zst", hex, "wolf-ce.pkg.tar.zst"} &&
                package.command[3].find("/tmp/") == std::string::npos && package.command[3].find(hex) == std::string::npos &&
                byHand.step == ce::UpdatePlan::Step::None && byHand.explain.find("sudo apt-get install -y /tmp/wolfce_2.2.0_amd64.deb") != std::string::npos &&
                source.step == ce::UpdatePlan::Step::None && source.explain.find("git pull") != std::string::npos && source.command.empty();
    }
    printf("  the release's file for each kind of install, only with its checksum beside it: %s\n", files ? "OK" : "FAILED");
    printf("  what installing takes: a file replaced, a folder swapped, the package manager, or by hand: %s\n", plans ? "OK" : "FAILED");

    // The checksum file as sha256sum writes it, and a file checked against it.
    namespace fs = std::filesystem;
    const fs::path dir = fs::temp_directory_path() / ("wolfce-update-" + std::to_string(getpid()));
    std::error_code ec;
    fs::create_directories(dir, ec);
    const std::string hello = "hello\n";   // sha256: 5891b5b5...
    const std::string sum = "5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03  hello.txt\n";
    { std::ofstream(dir / "hello.txt", std::ios::binary) << hello; }
    const auto digest = ce::parseSha256File(sum);
    std::array<uint8_t, 32> other{};
    const bool sums = digest && ce::sha256Matches(reinterpret_cast<const uint8_t*>(hello.data()), hello.size(), *digest) &&
                      ce::fileSha256Matches((dir / "hello.txt").string(), *digest) && !ce::fileSha256Matches((dir / "hello.txt").string(), other) &&
                      !ce::fileSha256Matches((dir / "missing").string(), *digest) && !ce::parseSha256File("5891b5b5") && !ce::parseSha256File("") &&
                      !ce::parseSha256File(std::string(64, 'z')) && !ce::parseSha256File(std::string(70, 'a')) && ce::parseSha256File("  " + std::string(64, 'A') + "\n");
    printf("  a checksum file is read and a file is checked against it: %s\n", sums ? "OK" : "FAILED");

    // Signed releases: the publisher's signature on the checksum file.
    if (ce::sign::available()) {
        const auto pair = ce::sign::generate();
        const auto stranger = ce::sign::generate();
        const std::string named = "5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03  WolfCE-2.3.0-x86_64.AppImage\n";
        const auto signature = pair ? ce::signChecksum(pair->secretKey, named) : std::nullopt;
        std::string changed = named;
        changed[0] = '6';
        // The same key's signature of the bare bytes (as a trainer's would be) is not a release signature.
        const std::vector<uint8_t> bare(named.begin(), named.end());
        const auto plain = pair ? ce::sign::sign(pair->secretKey, bare) : std::nullopt;
        const bool signedOk = pair && stranger && signature && signature->size() == 129 && ce::parseSignatureFile(*signature) &&
                              ce::checksumSigned(pair->publicKey, named, *signature) &&
                              !ce::checksumSigned(stranger->publicKey, named, *signature) &&
                              !ce::checksumSigned(pair->publicKey, changed, *signature) &&
                              !ce::checksumSigned(pair->publicKey, named, "") && !ce::checksumSigned(pair->publicKey, named, signature->substr(0, 100)) &&
                              plain && !ce::checksumSigned(pair->publicKey, named, ce::sign::toHex(*plain));
        printf("  a release's checksum is signed by its publisher; another key, another text and a trainer's signature are refused: %s\n",
               signedOk ? "OK" : "FAILED");
        // A "key" that is a point of small order (all zero bytes is one) would
        // accept signatures anyone can write: no message verifies under it,
        // whichever such signature is tried (found by fuzz_app_update).
        {
            const ce::sign::PublicKey zero{};
            ce::sign::PublicKey one{};
            one[0] = 1;
            ce::sign::Signature zeros{}, neutral{};
            neutral[0] = 1;
            int accepted = 0;
            for (int i = 0; i < 256; ++i) {
                const std::vector<uint8_t> message{static_cast<uint8_t>(i), 0x5a};
                for (const auto& weak : {zero, one})
                    for (const auto& forged : {zeros, neutral})
                        if (ce::sign::verify(weak, message, forged)) ++accepted;
            }
            const std::string fuzzed = "\t" + std::string(128, '0') + "\t\t";
            printf("  a public key of small order verifies nothing, also not a signature of zeros: %s\n",
                   accepted == 0 && !ce::checksumSigned(ce::ReleaseKey{}, fuzzed, fuzzed) && signedOk ? "OK" : "FAILED");
            if (accepted) printf("    %d forged signatures were accepted\n", accepted);
        }
        const bool names = ce::checksumNames(named, "WolfCE-2.3.0-x86_64.AppImage") && !ce::checksumNames(named, "WolfCE-2.2.0-x86_64.AppImage") &&
                           !ce::checksumNames(named, "") && !ce::checksumNames(named + named, "WolfCE-2.3.0-x86_64.AppImage") &&
                           ce::checksumNames(std::string(64, 'a') + " *file.deb\n", "file.deb") && !ce::checksumNames("short", "short") &&
                           !ce::checksumNames(std::string(64, 'a') + "  ../file.deb", "file.deb");
        const auto key = pair ? ce::parseReleaseKey(" " + ce::sign::toHex(pair->publicKey) + "\n") : std::nullopt;
        const bool keys = key && pair && *key == pair->publicKey && !ce::parseReleaseKey("abcd") && !ce::parseReleaseKey(std::string(64, 'g'));
        printf("  a signed checksum counts only for the file it names, and a key is 64 hex digits: %s\n", names && keys ? "OK" : "FAILED");
        // Several keys (while the publisher changes keys): one per line, or with commas; "#" lines are notes; any one's signature counts.
        bool several = false;
        if (pair) {
            const std::string a = ce::sign::toHex(pair->publicKey), b(64, 'b');
            const auto list = ce::parseReleaseKeys("# the old key, then the new one\n" + b + "\n  " + a + "  \n\n");
            const auto commas = ce::parseReleaseKeys(b + "," + a + ", " + a);
            const auto signature = ce::signChecksum(pair->secretKey, named);
            several = list && list->size() == 2 && (*list)[1] == pair->publicKey && commas && commas->size() == 2 && signature &&
                      ce::checksumSignedByAny(*list, named, *signature) && !ce::checksumSignedByAny({(*list)[0]}, named, *signature) &&
                      !ce::checksumSignedByAny({}, named, *signature) && !ce::parseReleaseKeys("") && !ce::parseReleaseKeys("# only a note\n") &&
                      !ce::parseReleaseKeys(a + "\nnot-a-key\n") && !ce::parseReleaseKeys(a + "," + a.substr(2));
        }
        // A build given keys it cannot read installs nothing (an error), which is not the same as a build with no key.
        std::string distinct;
        for (int i = 0; i < 17; ++i) { char tail[3]; std::snprintf(tail, sizeof tail, "%02x", i); distinct += std::string(62, 'a') + tail + "\n"; }
        const auto none = ce::releaseKeysFrom(nullptr), broken = ce::releaseKeysFrom("not-a-key"), tooMany = ce::releaseKeysFrom(distinct.c_str()),
                   sixteen = ce::releaseKeysFrom(distinct.substr(0, 65 * 16).c_str());
        several = several && none && none->empty() && !broken && !broken.error().empty() && !tooMany && sixteen && sixteen->size() == 16 &&
                  !ce::releaseKeysFrom("");
        printf("  several release keys are read, a signature by any of them counts, and unreadable keys install nothing: %s\n", several ? "OK" : "FAILED");
        if (!several) ++g_test_failures;
        // An older signed package offered under a newer tag is not that version's file.
        ce::ReleaseInfo replay;
        replay.version = "9.9.9";
        replay.assets = {{"WolfCE-2.3.0-x86_64.AppImage", "", "", 10}, {"WolfCE-2.3.0-x86_64.AppImage.sha256", "", "", 95},
                         {"WolfCE-2.3.0-x86_64.AppImage.sha256.sig", "", "", 129}};
        const bool versions = !ce::updateFilesFor(replay, ce::InstallKind::AppImage) &&
                              ce::fileOfVersion("WolfCE-2.3.0-x86_64.AppImage", "2.3.0") && ce::fileOfVersion("wolfce_2.3.0_amd64.deb", "2.3.0") &&
                              ce::fileOfVersion("wolf-ce-2.3.0-1-x86_64.pkg.tar.zst", "2.3.0") && ce::fileOfVersion("WolfCE-2.3.0-x86_64-portable.tar.gz", "2.3.0") &&
                              !ce::fileOfVersion("WolfCE-2.3.0.1-x86_64.AppImage", "2.3.0") && !ce::fileOfVersion("WolfCE-12.3.0-x86_64.AppImage", "2.3.0") &&
                              !ce::fileOfVersion("WolfCE-2.3.0-x86_64.AppImage", "") && !ce::fileOfVersion("2.3.0", "2.3.0");
        printf("  a package is an update only when its name carries the release's version: %s\n", versions ? "OK" : "FAILED");
        ce::ReleaseInfo release;
        release.version = "2.3.0";
        release.assets = {{"WolfCE-2.3.0-x86_64.AppImage", "", "", 10}, {"WolfCE-2.3.0-x86_64.AppImage.sha256", "", "", 95},
                          {"WolfCE-2.3.0-x86_64.AppImage.sha256.sig", "", "", 129}};
        const auto withSig = ce::updateFilesFor(release, ce::InstallKind::AppImage);
        release.assets[2].size = 5000;
        const auto bigSig = ce::updateFilesFor(release, ce::InstallKind::AppImage);
        printf("  a release's signature file is found beside its checksum, an oversized one is not taken: %s\n",
               withSig && withSig->signature && withSig->signature->name.ends_with(".sig") && bigSig && !bigSig->signature ? "OK" : "FAILED");
    }

    // The script root runs for a package (here with `test -s` for the package
    // manager, as this user): its own copy is checked, a wrong sum installs nothing.
    auto runScript = [&](const std::string& hex) {
        const std::string script = ce::packageInstallScript("test -s");
        const std::string file = (dir / "hello.txt").string();
        const pid_t child = fork();
        if (child == 0) {
            execl("/bin/sh", "sh", "-c", script.c_str(), "wolfce-update", file.c_str(), hex.c_str(), "hello.txt", static_cast<char*>(nullptr));
            _exit(127);
        }
        int status = 0;
        return child > 0 && waitpid(child, &status, 0) == child && WIFEXITED(status) ? WEXITSTATUS(status) : -1;
    };
    const bool script = runScript("5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03") == 0 && runScript(std::string(64, '0')) == 3 &&
                        runScript("") == 3;
    printf("  a package is installed from root's own checked copy, never from a changed file: %s\n", script ? "OK" : "FAILED");

    // The AppImage replaced in place, executable; a failure leaves the old file as it was.
    { std::ofstream(dir / "WolfCE.AppImage", std::ios::binary) << "old"; std::ofstream(dir / "download", std::ios::binary) << "new version"; }
    const auto swapped = ce::replaceAppImage((dir / "download").string(), (dir / "WolfCE.AppImage").string());
    std::string now;
    { std::ifstream in(dir / "WolfCE.AppImage", std::ios::binary); std::getline(in, now); }
    const bool runs = ::access((dir / "WolfCE.AppImage").c_str(), X_OK) == 0;
    const auto missing = ce::replaceAppImage((dir / "nothing").string(), (dir / "WolfCE.AppImage").string());
    const auto noTarget = ce::replaceAppImage((dir / "download").string(), (dir / "elsewhere" / "x.AppImage").string());
    const bool imageOk = swapped && now == "new version" && runs && !fs::exists(dir / "WolfCE.AppImage.new") && !missing && !noTarget &&
                         fs::exists(dir / "download");
    printf("  the new AppImage takes the place of the old one, executable; a failure changes nothing: %s\n", imageOk ? "OK" : "FAILED");

    // The portable folder swapped, the old one kept; what is not a portable Wolf CE is refused.
    fs::create_directories(dir / "WolfCE" / "usr" / "bin", ec);
    fs::create_directories(dir / "WolfCE.new" / "usr" / "bin", ec);
    fs::create_directories(dir / "junk", ec);
    { std::ofstream(dir / "WolfCE" / "version") << "old"; std::ofstream(dir / "WolfCE.new" / "version") << "new";
      std::ofstream(dir / "WolfCE.new" / "usr" / "bin" / "wolfce") << "x"; std::ofstream(dir / "WolfCE.new" / "wolf-ce") << "x"; }
    const auto junk = ce::replacePortableFolder((dir / "junk").string(), (dir / "WolfCE").string());
    const bool untouched = !junk && fs::exists(dir / "WolfCE" / "version") && !fs::exists(dir / "WolfCE.old");
    const auto moved = ce::replacePortableFolder((dir / "WolfCE.new").string(), (dir / "WolfCE").string());
    std::string version, kept;
    { std::ifstream a(dir / "WolfCE" / "version"); a >> version; std::ifstream b(dir / "WolfCE.old" / "version"); b >> kept; }
    const bool folderOk = untouched && moved && version == "new" && kept == "old" && !fs::exists(dir / "WolfCE.new");
    printf("  the portable folder is swapped and the old one kept; another folder is refused: %s\n", folderOk ? "OK" : "FAILED");
    fs::remove_all(dir, ec);
    g_test_failures += (parsed && refused && versions && hosts && kinds && files && plans && sums && script && imageOk && folderOk) ? 0 : 1;
}

void test_script_versions() {
    printf("\n── Test: one table for several game versions ──\n");
    constexpr uintptr_t base = 0x140000000;
    auto gameWith = [&](std::initializer_list<std::pair<size_t, std::vector<uint8_t>>> code) {
        std::vector<uint8_t> image(0x2000, 0xCC);
        for (const auto& [at, bytes] : code) std::memcpy(image.data() + at, bytes.data(), bytes.size());
        ce::MemoryRegion region; region.base = base; region.size = image.size(); region.state = ce::MemState::Committed;
        region.protection = ce::MemProt::ReadExec;
        ce::ModuleInfo game; game.name = "Game.exe"; game.base = base; game.size = image.size(); game.path = "/nonexistent";
        return FakeProcessHandle({{region, image}}, {game});
    };
    const std::vector<uint8_t> healthOld = {0x89, 0x83, 0xA8, 0x01, 0x00, 0x00, 0x48, 0x8B, 0xCB, 0x90},
                               healthNew = {0x89, 0x83, 0xB0, 0x01, 0x00, 0x00, 0x48, 0x8B, 0xCB, 0x90},
                               ammo = {0x48, 0x8B, 0x00, 0x48, 0x85, 0xC0, 0xC3, 0x11};
    auto oldGame = gameWith({{0x400, healthOld}, {0x800, ammo}}), newGame = gameWith({{0x440, healthNew}, {0x900, ammo}}),
         otherGame = gameWith({{0x100, {0x01, 0x02, 0x03, 0x04}}});
    const std::string oldScript = "[ENABLE]\naobscanmodule(hp,Game.exe,89 83 A8 01 00 00 48 8B CB)\nhp:\n  nop 6\n[DISABLE]\nhp:\n  db 89 83 A8 01 00 00\n";
    const std::string newScript = "[ENABLE]\naobscanmodule(hp,Game.exe,89 83 B0 01 00 00 48 8B CB)\nhp:\n  nop 6\n[DISABLE]\nhp:\n  db 89 83 B0 01 00 00\n";
    const std::string ammoScript = "[ENABLE]\naobscanmodule(ammo,Game.exe,48 8B 00 48 85 C0 C3 11)\n[DISABLE]\n";
    ce::CheatTable oldTable, newTable;
    ce::CheatEntry health; health.id = 1; health.description = "Health"; health.autoAsmScript = oldScript;
    ce::CheatEntry bullets; bullets.id = 2; bullets.description = "Ammo"; bullets.autoAsmScript = ammoScript;
    ce::CheatEntry value; value.id = 3; value.description = "Gold"; value.addressString = "Game.exe+1000";
    oldTable.entries = {health, bullets, value};
    newTable = oldTable;
    newTable.entries[0].autoAsmScript = newScript;
    newTable.entries[0].id = 7;   // the repaired copy numbered it anew: found by its description

    // The repaired table keeps the old script of the cheat that changed, and only of that one.
    ce::CheatTable both = newTable;
    const size_t gained = ce::keepScriptVersions(both, oldTable, "1.0", "1.1");
    auto kept = ce::tableScriptVersions(both);
    const bool keptOk = gained == 1 && kept.size() == 1 && kept[0].recordId == 7 && kept[0].current == "1.1" && kept[0].others.size() == 1 &&
                        kept[0].others[0].label == "1.0" && kept[0].others[0].script == oldScript && both.entries[0].autoAsmScript == newScript &&
                        ce::keepScriptVersions(both, oldTable, "1.0", "1.1") == 0 && ce::tableScriptVersions(both)[0].others.size() == 1;
    printf("  a cheat whose script differs keeps the other table's script as a version, once: %s\n", keptOk ? "OK" : "FAILED");

    // Through a .CT and a .wce file; Cheat Engine's own sections stay.
    both.rawSectionsXml = "  <UserdefinedSymbols/>\n" + both.rawSectionsXml;
    ce::setTableScriptVersions(both, ce::tableScriptVersions(both));
    const std::string file = "/tmp/wolfce-script-versions-" + std::to_string(getpid()) + ".CT";
    ce::CheatTable reloaded;
    const bool saved = both.save(file) && reloaded.load(file);
    std::remove(file.c_str());
    kept = ce::tableScriptVersions(reloaded);
    const bool fileOk = saved && kept.size() == 1 && kept[0].current == "1.1" && kept[0].others.size() == 1 && kept[0].others[0].script == oldScript &&
                        reloaded.rawSectionsXml.find("UserdefinedSymbols") != std::string::npos && reloaded.entries[0].autoAsmScript == newScript &&
                        reloaded.comment.empty();
    printf("  the versions come back from a saved table, beside Cheat Engine's own sections: %s\n", fileOk ? "OK" : "FAILED");
    if (!fileOk) printf("    saved=%d kept=%zu raw=%s\n", saved, kept.size(), reloaded.rawSectionsXml.c_str());

    // On the old game the cheat takes its old script and keeps the new one; on the new game nothing changes;
    // back on the new game it switches back; a game neither fits is left alone; a cheat that is on is not touched.
    ce::CheatTable onOld = reloaded;
    const auto toOld = ce::chooseScriptVersions(oldGame, onOld);
    kept = ce::tableScriptVersions(onOld);
    const bool switched = toOld.size() == 1 && toOld[0].cheat == "Health" && toOld[0].from == "1.1" && toOld[0].to == "1.0" &&
                          onOld.entries[0].autoAsmScript == oldScript && kept.size() == 1 && kept[0].current == "1.0" &&
                          kept[0].others[0].label == "1.1" && kept[0].others[0].script == newScript && onOld.entries[1].autoAsmScript == ammoScript;
    ce::CheatTable onNew = reloaded, back = onOld, elsewhere = reloaded, running = reloaded;
    running.entries[0].active = true;
    const bool restOk = ce::chooseScriptVersions(newGame, onNew).empty() && onNew.entries[0].autoAsmScript == newScript &&
                        ce::chooseScriptVersions(newGame, back).size() == 1 && back.entries[0].autoAsmScript == newScript &&
                        ce::tableScriptVersions(back)[0].current == "1.1" &&
                        ce::chooseScriptVersions(otherGame, elsewhere).empty() && elsewhere.entries[0].autoAsmScript == newScript &&
                        ce::chooseScriptVersions(oldGame, running).empty() && running.entries[0].autoAsmScript == newScript;
    // A repair that changed only what [DISABLE] writes back: the pattern fits both games, the restored bytes one.
    bool restoreOk = false;
    {
        const std::string forOld = "[ENABLE]\naobscanmodule(am,Game.exe,48 8B ?? 48 85 C0 C3 11)\nam:\n  db 90 90 90\n[DISABLE]\nam:\n  db 48 8B 00\n";
        const std::string forNew = "[ENABLE]\naobscanmodule(am,Game.exe,48 8B ?? 48 85 C0 C3 11)\nam:\n  db 90 90 90\n[DISABLE]\nam:\n  db 48 8B 08\n";
        auto changed = gameWith({{0x900, {0x48, 0x8B, 0x08, 0x48, 0x85, 0xC0, 0xC3, 0x11}}});
        ce::CheatTable made, earlier;
        ce::CheatEntry cheat; cheat.id = 5; cheat.description = "Ammo"; cheat.autoAsmScript = forNew;
        made.entries = {cheat};
        earlier = made;
        earlier.entries[0].autoAsmScript = forOld;
        ce::keepScriptVersions(made, earlier, "old", "new");
        ce::CheatTable onChanged = made, onFirst = made;
        const bool stays = ce::chooseScriptVersions(changed, onChanged).empty() && onChanged.entries[0].autoAsmScript == forNew;
        const auto took = ce::chooseScriptVersions(oldGame, onFirst);   // its ammo code is 48 8B 00 ...
        restoreOk = stays && took.size() == 1 && took[0].to == "old" && onFirst.entries[0].autoAsmScript == forOld;
    }
    printf("  a script whose [DISABLE] would write back other bytes than the game's does not fit: %s\n", restoreOk ? "OK" : "FAILED");
    g_test_failures += restoreOk ? 0 : 1;
    printf("  on each game the cheat takes the script that finds its code, and keeps the other: %s\n", switched ? "OK" : "FAILED");
    printf("  nothing changes where the script fits, where none fits, or while the cheat is on: %s\n", restOk ? "OK" : "FAILED");

    // Untrusted sections: versions of records that are not scripts, twice the same record, empty scripts and too many versions.
    ce::CheatTable odd = oldTable;
    std::string section = "  <WolfCEScriptVersions><Record ID=\"3\"><Version Label=\"x\">a</Version></Record>"
                          "<Record ID=\"99\"><Version>a</Version></Record><Record ID=\"1\" Current=\"now\nnext\"><Version Label=\"\"></Version>";
    for (int i = 0; i < 40; ++i) section += "<Version Label=\"v" + std::to_string(i) + "\">script " + std::to_string(i) + "</Version>";
    section += "</Record><Record ID=\"1\"><Version>again</Version></Record></WolfCEScriptVersions>\n";
    odd.rawSectionsXml = section;
    const auto cleaned = ce::tableScriptVersions(odd);
    ce::CheatTable broken = oldTable;
    broken.rawSectionsXml = "<WolfCEScriptVersions><Record ID=\"1\"><Version>";
    ce::CheatTable none = oldTable;
    ce::setTableScriptVersions(none, {});
    const bool untrusted = cleaned.size() == 1 && cleaned[0].recordId == 1 && cleaned[0].current == "nownext" &&
                           cleaned[0].others.size() == ce::kMaxVersionsPerRecord && cleaned[0].others[0].script == "script 0" &&
                           ce::tableScriptVersions(broken).empty() && none.rawSectionsXml.find("WolfCEScriptVersions") == std::string::npos &&
                           ce::scriptVersionsReport(both).find("also: 1.0") != std::string::npos &&
                           ce::scriptVersionsReport(oldTable).find("one script per cheat") != std::string::npos;
    printf("  a section from a file is cleaned: only script records, each once, capped versions: %s\n", untrusted ? "OK" : "FAILED");
    g_test_failures += (keptOk && fileOk && switched && restOk && untrusted) ? 0 : 1;
}

void test_table_repair() {
    printf("\n── Test: a repaired table copy after a game update ──\n");
    constexpr uintptr_t base = 0x140000000;
    std::vector<uint8_t> code(0x2000, 0xCC);
    // The update changed byte 13 (an offset after the hook) and, at a second hook, byte 3 (inside it).
    const uint8_t moved[] = {0xF3, 0x0F, 0x11, 0xB3, 0xC0, 0x00, 0x00, 0x00, 0x48, 0x8B, 0x5C, 0x24, 0x38, 0x48, 0x83, 0xC4, 0x20, 0x5F, 0xC3};
    const uint8_t inside[] = {0x89, 0x83, 0xB0, 0x01, 0x00, 0x00, 0x48, 0x8B, 0xCB, 0xE8, 0x11, 0x22, 0x33, 0x44, 0x90, 0x91};
    const uint8_t same[] = {0x48, 0x8B, 0x00, 0x48, 0x85, 0xC0, 0xC3};
    std::memcpy(code.data() + 0x400, moved, sizeof moved);
    std::memcpy(code.data() + 0x800, inside, sizeof inside);
    std::memcpy(code.data() + 0x1234, same, sizeof same);
    ce::MemoryRegion region; region.base = base; region.size = code.size(); region.state = ce::MemState::Committed;
    region.protection = ce::MemProt::ReadExec;
    ce::ModuleInfo game; game.name = "Game.exe"; game.base = base; game.size = code.size(); game.path = "/nonexistent";
    FakeProcessHandle proc({{region, code}}, {game});
    ce::CheatTable t;
    ce::CheatEntry a; a.id = 1; a.description = "Faster";
    a.autoAsmScript = "[ENABLE]\r\n// aobscanmodule(INJECT,Game.exe,F3 0F 11 B3 C0 00 00 00 48 8B 5C 24 30 48 83 C4 20 5F C3)\r\n"
                      "aobscanmodule(INJECT,Game.exe,F3 0F 11 B3 C0 00 00 00 48 8B 5C 24 30 48 83 C4 20 5F C3)\r\n"
                      "INJECT:\r\n  jmp newmem\r\n  nop 3\r\n[DISABLE]\r\nINJECT:\r\n  db F3 0F 11 B3 C0 00 00 00\r\n";
    ce::CheatEntry b; b.id = 2; b.description = "Health";
    b.autoAsmScript = "[ENABLE]\naobscanmodule(hp,Game.exe,89 83 A8 01 00 00 48 8B CB E8 11 22 33 44 90 91)\n"
                      "[DISABLE]\nhp:\n  db 89 83 A8 01 00 00\n";
    ce::CheatEntry c; c.id = 3; c.description = "Ammo";
    c.autoAsmScript = "[ENABLE]\naobscanmodule(ammo,Game.exe,48 8B 00 ?? 85 C0)\n[DISABLE]\nammo:\n  db 48 8B 00\n  db 48 8B 00\n";
    ce::CheatEntry d; d.id = 4; d.description = "Gone";
    d.autoAsmScript = "[ENABLE]\naobscanmodule(gone,Game.exe,11 22 33 44 55 66 77 88 99 AA)\n[DISABLE]\n";
    t.entries = {a, b, c, d};
    const auto checks = ce::checkTableInGame(proc, t);
    const bool near = checks.size() == 4 && checks[0].matches == 0 && checks[0].suggestedAt == base + 0x400 &&
                      checks[0].suggested == "F3 0F 11 B3 C0 00 00 00 48 8B 5C 24 ?? 48 83 C4 20 5F C3" &&
                      checks[0].changedBytes == std::vector<int>{12} && checks[0].sameBytes == 18 &&
                      checks[1].suggestedAt == base + 0x800 && checks[1].changedBytes == std::vector<int>{2} &&
                      checks[2].restoreDiffers && checks[2].restorePlace == "ammo" && checks[3].suggested.empty();
    printf("  the closest place of a broken pattern, as a pattern that finds only it: %s\n", near ? "OK" : "FAILED");
    const auto repair = ce::repairTable(t, checks);
    const auto& fixedA = repair.table.entries[0].autoAsmScript;
    const bool patternFixed = fixedA.find("aobscanmodule(INJECT,Game.exe,F3 0F 11 B3 C0 00 00 00 48 8B 5C 24 ?? 48 83 C4 20 5F C3)\r\n") != std::string::npos &&
                              fixedA.find("// aobscanmodule(INJECT,Game.exe,F3 0F 11 B3 C0 00 00 00 48 8B 5C 24 30") != std::string::npos &&
                              t.entries[0].autoAsmScript == a.autoAsmScript;
    const bool restoreFixed = repair.table.entries[2].autoAsmScript.find("ammo:\n  db 48 8B 00 48 85 C0\n") != std::string::npos &&
                              repair.table.entries[2].autoAsmScript.find("db 48 8B 00\n  db") == std::string::npos;
    const bool handFix = repair.changes.size() == 2 && repair.needsHandFix.size() == 2 &&
                         repair.needsHandFix[0].find("'Health'") != std::string::npos &&
                         repair.needsHandFix[0].find("inside the bytes the cheat overwrites") != std::string::npos &&
                         repair.needsHandFix[1].find("'Gone'") != std::string::npos &&
                         repair.table.entries[1].autoAsmScript == b.autoAsmScript;
    printf("  a moved pattern is replaced (not the one in a comment), the original table is unchanged: %s\n", patternFixed ? "OK" : "FAILED");
    printf("  wrong [DISABLE] bytes become the game's, in one db line: %s\n", restoreFixed ? "OK" : "FAILED");
    printf("  a change inside the hook and code that is gone are left for a fix by hand: %s\n", handFix ? "OK" : "FAILED");
    {
        const auto brokenNow = ce::brokenCheats(checks);
        const bool counted = brokenNow.size() == 3 && ce::repairedBrokenCheats(repair, brokenNow) == 1 &&
                             ce::repairedBrokenCheats(repair, {}) == 0 && ce::repairedBrokenCheats({}, brokenNow) == 0;
        printf("  of the broken cheats, the ones a repair fixes are counted: %s\n", counted ? "OK" : "FAILED");
        if (!counted) printf("    broken=%zu repaired=%zu\n", brokenNow.size(), ce::repairedBrokenCheats(repair, brokenNow));
    }
    // Two places equally close: no suggestion.
    std::vector<uint8_t> twice(256, 0xCC);
    const std::vector<uint8_t> pat = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10}, mask(10, 0xFF);
    for (size_t at : {16u, 128u}) { std::copy(pat.begin(), pat.end(), twice.begin() + at); twice[at + 9] = 0x77; }
    const bool tie = !ce::nearestMatch(twice.data(), twice.size(), pat, mask);
    twice[128 + 8] = 0x66;
    const auto one = ce::nearestMatch(twice.data(), twice.size(), pat, mask);
    const bool picked = one && one->offset == 16 && one->same == 9 && one->changed == std::vector<int>{9};
    const bool text = ce::formatPattern({0x48, 0x8B, 0x00, 0x4F}, {0xFF, 0x00, 0xF0, 0x0F}) == "48 ?? 0? ?F";
    printf("  a tie gives no suggestion, the closer place wins, patterns as text: %s\n", tie && picked && text ? "OK" : "FAILED");
    // Memory that cannot be read (no permission): not checked, not broken, nothing to repair.
    ce::MemoryRegion closed = region;
    FakeProcessHandle denied({{closed, {}}}, {game});
    const auto none = ce::checkTableInGame(denied, t);
    const bool unreadable = none.size() == 4 && std::all_of(none.begin(), none.end(), [](const ce::BuildPatternCheck& x) { return x.unreadable; }) &&
                            ce::brokenCheats(none).empty() && ce::repairTable(t, none).needsHandFix.empty();
    printf("  memory that cannot be read is reported as not checked, not as broken: %s\n", unreadable ? "OK" : "FAILED");
}

void test_table_share_and_trainer() {
    printf("\n── Test: sharing a table and exporting a trainer ──\n");
    ce::CheatTable t;
    t.gameName = "Remnant"; t.author = "wolfuser"; t.comment = "Notes in /home/wolfuser/tables";
    t.luaScript = "-- loads /home/wolfuser/x.lua\nprint(1)";
    ce::CheatEntry g; g.id = 1; g.description = "Player"; g.isGroup = true; g.childIds = {2, 3};
    ce::CheatEntry hp; hp.id = 2; hp.parentId = 1; hp.description = "Health"; hp.active = true; hp.hotkeyKeys = "F1";
    hp.autoAsmScript = "[ENABLE]\naobscanmodule(hp,Remnant-Win64-Shipping.exe,48 8B 00)\n[DISABLE]\n";
    ce::CheatEntry ammo; ammo.id = 3; ammo.parentId = 1; ammo.description = "Ammo"; ammo.addressString = "10";
    ce::CheatEntry other; other.id = 4; other.description = "Sequel only (wolfuser's)";
    other.autoAsmScript = "aobscanmodule(x,Remnant2-Win64-Shipping.exe,90)";
    t.entries = {g, hp, ammo, other};
    ce::WceExtras x;
    x.favorites = {2};
    x.presets = {{"Boss", {2}, {}}, {"All", {2, 4}, {}}};
    x.checks = {{"Remnant-Win64-Shipping.exe", "build-1", "2026-11-19 09:00", 3, {"Ammo"}, {}}};
    const auto shared = ce::shareableTable(t, x, {"/home/wolfuser", "wolfuser"});
    const bool cleaned = shared.table.comment == "Notes in ~/tables" && !shared.table.entries[1].active && shared.extras.favorites.empty() &&
                         t.entries[1].active && shared.changed.size() == 3;
    const bool warned = shared.warnings.size() == 2 && shared.warnings[0].find("Lua script") != std::string::npos &&
                        shared.warnings[0].find("line 1") != std::string::npos &&
                        shared.warnings[1].find("author") != std::string::npos &&
                        shared.table.luaScript == t.luaScript;
    const std::string summary = ce::shareSummary(shared.table, shared.extras, "Remnant");
    auto versioned = shared.extras;
    versioned.checks[0].version = "version 275957, built 2021-05-28";
    const bool summed = summary.find("Remnant: 3 cheat(s)") == 0 &&
                        ce::shareSummary(shared.table, versioned, "Remnant").find(
                            "Remnant-Win64-Shipping.exe (version 275957, built 2021-05-28) on 2026-11-19 09:00: ") != std::string::npos &&
                        summary.find("Remnant-Win64-Shipping.exe on 2026-11-19 09:00: 1 cheat(s) need an update (Ammo)") != std::string::npos;
    printf("  the shared copy starts off, leaves out favorites, writes the home folder as ~: %s\n", cleaned ? "OK" : "FAILED");
    printf("  scripts and the author naming the sharer are listed, not changed: %s\n", warned ? "OK" : "FAILED");
    printf("  a summary with the cheats and the game version results: %s\n", summed ? "OK" : "FAILED");

    // A trainer of the Player group: its cheats, not the sequel's.
    ce::TrainerOptions options;
    options.title = "Remnant: \"Best\" $(rm)";
    options.cheats = {1};
    const auto pkg = ce::makeTrainer(t, x, options);
    const bool picked = pkg.table.entries.size() == 3 && !pkg.table.entries[1].active && pkg.table.luaScript == t.luaScript &&
                        pkg.extras.trainer.programs == std::vector<std::string>{"Remnant-Win64-Shipping.exe"} &&
                        pkg.extras.presets.size() == 1 && pkg.extras.presets[0].name == "Boss" && pkg.extras.favorites.empty();
    const bool safe = pkg.baseName == "Remnant_ _Best_ _(rm)";
    const std::string file = "/tmp/wolfce_trainer_" + std::to_string(getpid()) + ".wce";
    std::string error;
    ce::CheatTable back; ce::WceExtras backX;
    const bool written = ce::saveTrainer(file, pkg, nullptr, &error) && ce::loadWce(file, back, backX) &&
                         backX.trainer.title == options.title && backX.trainer.programs == pkg.extras.trainer.programs &&
                         back.entries.size() == 3 && !ce::checkWceSignature(back, backX).isSigned;
    // Signed: unchanged after a round trip through the file; any change to a cheat is noticed.
    bool signedOk = !ce::sign::available();
    if (auto key = ce::sign::generate()) {
        auto signedPkg = pkg;
        signedPkg.extras.trainer.author = "wolf";
        ce::CheatTable st; ce::WceExtras sx;
        const bool saved = ce::saveTrainer(file, signedPkg, &key->secretKey, &error) && ce::loadWce(file, st, sx);
        const auto good = ce::checkWceSignature(st, sx);
        std::string text;
        { std::ifstream f(file); text.assign(std::istreambuf_iterator<char>(f), {}); }
        text.replace(text.find("Health"), 6, "Wealth");
        ce::CheatTable bt; ce::WceExtras bx;
        const bool reread = ce::readWce(text, bt, bx);
        const auto bad = ce::checkWceSignature(bt, bx);
        signedOk = saved && good.isSigned && good.valid && good.author == "wolf" && good.fingerprint == ce::sign::fingerprint(key->publicKey) &&
                   reread && bad.isSigned && !bad.valid;
    }
    std::remove(file.c_str());
    printf("  a trainer keeps the picked cheats, their groups and presets, all off: %s\n", picked ? "OK" : "FAILED");
    printf("  its file name is safe from the title: %s\n", safe ? "OK" : "FAILED");
    printf("  one .wce with its trainer title and programs, not signed unless asked: %s%s\n", written ? "OK" : "FAILED",
           error.empty() ? "" : (" (" + error + ")").c_str());
    printf("  a signed trainer checks out after a round trip; a changed cheat does not: %s\n", signedOk ? "OK" : "FAILED");
}

void test_trainer_signing_and_pack() {
    printf("\n── Test: signed program trainers (runner + data) ──\n");
    namespace fs = std::filesystem;
    bool keys = !ce::sign::available();   // without OpenSSL there is nothing to sign with
    std::optional<ce::sign::KeyPair> pair, other;
    if (ce::sign::available()) {
        pair = ce::sign::generate();
        other = ce::sign::generate();
        const std::vector<uint8_t> msg = {'h', 'i'};
        auto sig = pair ? ce::sign::sign(pair->secretKey, msg) : std::nullopt;
        std::vector<uint8_t> changed = msg;
        changed[0] = 'H';
        ce::sign::SecretKey parsed{};
        std::string author;
        keys = pair && other && sig && ce::sign::verify(pair->publicKey, msg, *sig) && !ce::sign::verify(pair->publicKey, changed, *sig) &&
               !ce::sign::verify(other->publicKey, msg, *sig) && ce::sign::publicKeyOf(pair->secretKey) == pair->publicKey &&
               ce::sign::parseKeyText(ce::sign::keyText(pair->secretKey, "wolf\nx"), parsed, author) && parsed == pair->secretKey &&
               author == "wolfx" && ce::sign::fingerprint(pair->publicKey).size() == 19;
    }
    printf("  Ed25519 keys sign; a changed message or another key does not verify; key text: %s\n", keys ? "OK" : "FAILED");

    // Trainer data: written, read back, and refused when it is not what a runner can do safely.
    ce::TrainerData d;
    d.title = "Game"; d.author = "wolf"; d.wolfce = "1.2.0"; d.programs = {"Game.exe"};
    ce::TrainerDataCheat freeze; freeze.name = "Health"; freeze.hotkey = "F1"; freeze.key = ce::TrainerKey{59, false, false, false};
    freeze.freeze = ce::TrainerFreeze{"Game.exe", 0x1a0, {8, -0x10}, {0xe8, 0x03, 0, 0}, "i32", 1};
    ce::TrainerDataCheat patch; patch.name = "No recoil";
    patch.patch = ce::TrainerPatch{{{"Game.exe", {0xf3, 0x0f}, {0xff, 0x00}}}, {{0, "", 2, {0x90, 0x90}}}};
    d.cheats = {freeze, patch};
    const std::string text = ce::writeTrainerData(d);
    ce::TrainerData back;
    std::string error;
    const bool round = ce::readTrainerData(text, back, error) && back.cheats.size() == 2 && back.cheats[0].freeze &&
                       back.cheats[0].freeze->path == std::vector<int64_t>{8, -0x10} && back.cheats[0].freeze->direction == 1 &&
                       back.cheats[0].key && back.cheats[0].key->code == 59 && back.cheats[1].patch &&
                       back.cheats[1].patch->writes[0].scan == 0 && back.cheats[1].patch->scans[0].mask[1] == 0;
    auto refused = [&](const std::string& doc) { ce::TrainerData x; std::string e; return !ce::readTrainerData(doc, x, e); };
    std::string noScan = text;
    noScan.replace(noScan.find("\"scan\":0"), 8, "\"scan\":5");
    std::string deep = "{\"format\":\"wolfce-trainer\",\"version\":1,\"programs\":[\"g\"],\"cheats\":[{\"name\":\"x\",\"freeze\":{\"module\":\"\","
                       "\"offset\":\"10\",\"path\":[";
    for (int i = 0; i < 33; ++i) deep += std::string(i ? "," : "") + "\"8\"";
    deep += "],\"bytes\":\"00\"}}]}";
    const bool refuses = refused("{\"format\":\"other\",\"version\":1}") && refused(noScan) && refused(deep) &&
                         refused("{\"format\":\"wolfce-trainer\",\"version\":2,\"cheats\":[]}") &&
                         refused("{\"format\":\"wolfce-trainer\",\"version\":1,\"cheats\":[{\"name\":\"x\"}]}") &&
                         refused("{\"format\":\"wolfce-trainer\",\"version\":1,\"cheats\":[{\"name\":\"x\",\"freeze\":{\"offset\":\"zz\",\"bytes\":\"00\"}}]}");
    printf("  trainer data round trip; bad patterns, deep paths, unknown versions refused: %s\n", round && refuses ? "OK" : "FAILED");
    // Names cannot rewrite the runner's screen: escape sequences, line breaks, C1 codes and direction marks become spaces.
    ce::TrainerData sly = d;
    sly.title = "Game\x1b[2J\x1b[H";
    sly.author = "wolf\nSigned by key 0000";
    sly.programs = {"Game.exe\r"};
    sly.cheats[0].name = "Health\x1b[1A\x1b[2K\xc2\x9b" "1A\xe2\x80\xae" "evil\xe2\x81\xa6" " caf\xc3\xa9";
    ce::TrainerData shown;
    std::string shownError;
    const bool cleaned = ce::readTrainerData(ce::writeTrainerData(sly), shown, shownError) && shown.title == "Game [2J [H" &&
                         shown.author == "wolf Signed by key 0000" && shown.programs == std::vector<std::string>{"Game.exe "} &&
                         shown.cheats[0].name == "Health [1A [2K 1A evil  caf\xc3\xa9";
    printf("  a trainer's names cannot carry terminal escapes, line breaks or direction marks: %s\n", cleaned ? "OK" : "FAILED");
    // A signature the system cannot check is shown as no signature, never as "Signed" with a warning.
    using TS = ce::TrainerSignature;
    const std::string unchecked = ce::trainerSignatureLine(TS::CannotCheck, "AB12 CD34", "wolf");
    const bool lines2 = unchecked.rfind("Not signed", 0) == 0 && unchecked.find("AB12") == std::string::npos &&
                        ce::trainerSignatureLine(TS::None, "", "").rfind("Not signed", 0) == 0 &&
                        ce::trainerSignatureLine(TS::Valid, "AB12 CD34", "wolf") == "Signed by key AB12 CD34 (calls itself 'wolf'), unchanged since signing." &&
                        ce::trainerSignatureLine(TS::Invalid, "", "").rfind("CHANGED AFTER SIGNING", 0) == 0;
    printf("  a signature the system cannot check is shown as not signed: %s\n", lines2 ? "OK" : "FAILED");
    if (!cleaned || !lines2) ++g_test_failures;
    if (!cleaned) { printf("    title='%s' name='%s'\n", shown.title.c_str(), shown.cheats.empty() ? "" : shown.cheats[0].name.c_str()); }
    const auto lines = ce::describeTrainerCheats(d);
    const bool described = lines.size() == 2 && lines[0].find("going below") != std::string::npos &&
                           lines[0].find("Game.exe+1A0, then the pointer path 8, -10") != std::string::npos &&
                           lines[1].find("puts them back") != std::string::npos;
    printf("  what each cheat does, in words: %s\n", described ? "OK" : "FAILED");

    // Packing and checking: same runner, another runner, unsigned, changed after signing, not a trainer.
    const std::string dir = "/tmp/wolfce_pack_" + std::to_string(getpid());
    fs::create_directories(dir);
    { std::ofstream r(dir + "/runner", std::ios::binary); r << std::string(200, 'R'); }
    { std::ofstream r(dir + "/other", std::ios::binary); r << std::string(200, 'O'); }
    bool packed = false;
    if (pair) {
        const bool built = ce::packTrainerProgram(dir + "/runner", d, &pair->secretKey, dir + "/t", &error) &&
                           ce::packTrainerProgram(dir + "/runner", d, nullptr, dir + "/u", &error);
        const auto good = ce::checkTrainerProgram(dir + "/t", dir + "/runner");
        const auto otherRunner = ce::checkTrainerProgram(dir + "/t", dir + "/other");
        const auto unsignedOne = ce::checkTrainerProgram(dir + "/u", dir + "/runner");
        std::string bytes;
        { std::ifstream f(dir + "/t", std::ios::binary); bytes.assign(std::istreambuf_iterator<char>(f), {}); }
        bytes[bytes.find("Health")] = 'h';
        { std::ofstream f(dir + "/bad", std::ios::binary); f << bytes; }
        const auto bad = ce::checkTrainerProgram(dir + "/bad", dir + "/runner");
        const auto notOne = ce::checkTrainerProgram(dir + "/runner", dir + "/runner");
        packed = built && ce::trainerLooksGenuine(good) && good.fingerprint == ce::sign::fingerprint(pair->publicKey) &&
                 (fs::status(dir + "/t").permissions() & fs::perms::owner_exec) != fs::perms::none &&
                 otherRunner.runner == ce::TrainerCheck::Runner::Different && !ce::trainerLooksGenuine(otherRunner) &&
                 ce::trainerCheckReport(otherRunner).find("NOT THIS WOLF CE'S RUNNER") != std::string::npos &&
                 !unsignedOne.isSigned && ce::trainerCheckReport(unsignedOne).find("Not signed") == 0 &&
                 bad.isSigned && !bad.signatureValid && ce::trainerCheckReport(bad).find("CHANGED AFTER SIGNING") == 0 &&
                 !notOne.isTrainer && ce::trainerCheckReport(notOne).find("not a Wolf CE trainer") != std::string::npos;
    } else {
        packed = true;   // built without OpenSSL: no keys to sign or check with
    }
    fs::remove_all(dir);
    printf("  packed trainers: genuine and signed, another runner, unsigned, changed, not a trainer: %s%s\n", packed ? "OK" : "FAILED",
           error.empty() ? "" : (" (" + error + ")").c_str());
}

// Trainer files come from strangers: random changes to valid ones must never
// crash, throw or hang the readers (CI runs this under ASan and UBSan too).
void test_trainer_fuzz() {
    printf("\n── Test: trainer and table readers against damaged files ──\n");
    std::mt19937 rng(20261119);
    auto mutate = [&](std::string s) {
        const int edits = 1 + static_cast<int>(rng() % 8);
        for (int k = 0; k < edits && !s.empty(); ++k) {
            const size_t at = rng() % s.size();
            switch (rng() % 7) {
                case 0: s[at] = static_cast<char>(rng()); break;                                  // a byte
                case 1: s.erase(at, 1 + rng() % 16); break;                                       // a gap
                case 2: s.insert(at, s.substr(rng() % s.size(), 1 + rng() % 32)); break;          // a repeat
                case 3: s.resize(at); break;                                                      // cut short
                case 4: s.insert(at, "99999999999999999999999"); break;                          // a huge number
                case 5: s.insert(at, std::string(1 + rng() % 64, s[at] == '[' ? '[' : '{')); break; // nesting
                default: if (std::isdigit(static_cast<unsigned char>(s[at]))) s[at] = '-'; break;
            }
        }
        return s;
    };
    // Seeds: trainer data, a .wce, and a program trainer file.
    ce::TrainerData d;
    d.title = "Game"; d.programs = {"Game.exe"};
    ce::TrainerDataCheat f; f.name = "Health"; f.key = ce::TrainerKey{59, true, false, false};
    f.freeze = ce::TrainerFreeze{"Game.exe", 0x1a0, {8, 0x30}, {1, 2, 3, 4}, "i32", -1};
    ce::TrainerDataCheat p; p.name = "Patch";
    p.patch = ce::TrainerPatch{{{"Game.exe", {0x90, 0x90}, {0xff, 0xff}}}, {{0, "", 1, {0xc3}}, {-1, "Game.exe", 0x10, {0x90}}}};
    d.cheats = {f, p};
    const std::string data = ce::writeTrainerData(d);
    ce::CheatTable t;
    ce::CheatEntry e; e.id = 1; e.description = "Health"; e.addressString = "Game.exe+10"; e.offsets = {8}; e.type = ce::ValueType::Int32;
    e.value = "100"; e.hotkeyKeys = "F1";
    ce::CheatEntry g; g.id = 2; g.description = "Group"; g.isGroup = true; g.childIds = {3};
    ce::CheatEntry c; c.id = 3; c.parentId = 2; c.description = "Script"; c.autoAsmScript = "[ENABLE]\naobscan(x,90)\nx:\ndb 90\n[DISABLE]\n";
    t.entries = {e, g, c};
    ce::WceExtras x;
    x.trainer.title = "Game"; x.trainer.programs = {"Game.exe"};
    x.presets = {{"p", {1}, {{1, "5"}}}};
    std::string wce;
    ce::writeWce(t, x, wce);
    const std::string runner(64, 'R');
    ce::TrainerFooter footer;
    footer.runnerSize = runner.size();
    footer.dataSize = data.size();
    const auto tail = ce::encodeFooter(footer);
    const std::string program = runner + data + std::string(tail.begin(), tail.end());

    int thrown = 0, iterations = 0;
    const auto start = std::chrono::steady_clock::now();
    for (int i = 0; i < 3000; ++i, ++iterations) {
        try {
            ce::TrainerData out; std::string err;
            ce::readTrainerData(mutate(data), out, err);
            ce::CheatTable tt; ce::WceExtras xx;
            if (ce::readWce(mutate(wce), tt, xx, &err)) { (void)ce::checkWceSignature(tt, xx); (void)ce::planTrainerCheats(tt); }
        } catch (...) { ++thrown; }
    }
    // Program files go through the checker as files: damaged anywhere, and with
    // footers whose sizes lie (one near 2^64 wraps a sum around to the file size).
    const std::string path = "/tmp/wolfce_fuzz_" + std::to_string(getpid());
    auto checkFile = [&](const std::string& bytes) {
        { std::ofstream o(path, std::ios::binary); o << bytes; }
        try { (void)ce::trainerCheckReport(ce::checkTrainerProgram(path, "")); } catch (...) { ++thrown; }
    };
    for (int i = 0; i < 300; ++i, ++iterations) checkFile(mutate(program));
    // A footer claiming more data than the file holds, with a runner size that
    // wraps so that runner + data + footer still adds up to the file's size.
    ce::TrainerFooter lying = footer;
    lying.dataSize = program.size();
    lying.runnerSize = uint64_t(program.size()) - ce::kTrainerFooterSize - lying.dataSize;   // wraps below zero
    const auto bad = ce::encodeFooter(lying);
    const std::string wrapped = runner + data + std::string(bad.begin(), bad.end());
    checkFile(wrapped);
    const bool wrapRefused = !ce::checkTrainerProgram(path, "").isTrainer;
    for (uint64_t size : {uint64_t(0), uint64_t(1), uint64_t(UINT64_MAX), uint64_t(program.size())}) {
        ce::TrainerFooter liar = footer;
        liar.dataSize = size;
        const auto b2 = ce::encodeFooter(liar);
        checkFile(runner + data + std::string(b2.begin(), b2.end()));
    }
    std::remove(path.c_str());
    const auto seconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count();
    printf("  %d damaged trainer data, tables and program files: no exception, no crash (%.1f s): %s\n", iterations, seconds,
           thrown == 0 && seconds < 60 ? "OK" : "FAILED");
    printf("  a footer whose sizes wrap around past 2^64 is refused: %s\n", wrapRefused ? "OK" : "FAILED");
}

void test_wce_format() {
    printf("\n── Test: Wolf CE tables (.wce) ──\n");
    ce::CheatTable t;
    t.gameName = "Remnant"; t.author = "Wolf"; t.comment = "notes \"quoted\""; t.luaScript = "print(1)";
    t.rawFormsXml = "<Forms><Form1/></Forms>"; t.rawSectionsXml = "<UserdefinedSymbols/>";
    t.disassemblerComments = {{"game.exe+10", "a comment", "label1"}};
    ce::StructureDefinition sd; sd.name = "Player"; sd.size = 16; sd.fields = {{"hp", 8, ce::ValueType::Float, 4, "dec", ""}};
    t.structures = {sd};
    ce::CheatEntry g; g.id = 1; g.description = "Remnant 1"; g.isGroup = true; g.collapsed = true; g.activateChildren = false;
    g.optionsXml = "<Options moHideChildren=\"1\"/>"; g.childIds = {2, 3};
    ce::CheatEntry s; s.id = 2; s.parentId = 1; s.description = "Dax";
    s.autoAsmScript = "{ Game : Old.exe }\n[ENABLE]\naobscanmodule(p,Remnant-Win64-Shipping.exe,48 8B 00) // Other.exe\n[DISABLE]\n";
    s.asyncScript = true; s.hotkeyKeys = "Ctrl+F1"; s.extraHotkeysXml = "<Hotkey><Action>Activate</Action></Hotkey>";
    ce::CheatEntry v; v.id = 3; v.parentId = 1; v.description = "Health"; v.addressString = "Dax_PeT3R";
    v.offsets = {0x870, 0x360, 0x10}; v.type = ce::ValueType::Float; v.value = "100"; v.freezeMode = ce::FreezeMode::NeverDecrease;
    v.showAsHex = true; v.showAsSigned = false; v.dataByteOrder = ce::ByteOrder::Big; v.pointerWidth = 8; v.color = "FF8000";
    v.dropdownList = "0:Off\n1:On"; v.dropdownAttributes = "DisplayValueAsItem=\"1\""; v.extraXml = "<CodePage>1</CodePage>";
    v.increaseHotkeyKeys = "F2"; v.hotkeyStep = "5";
    ce::CheatEntry b; b.id = 4; b.description = "Flags"; b.address = 0x140001000; b.addressString = "140001000";
    b.type = ce::ValueType::Binary; b.bitStart = 3; b.bitLength = 2; b.showAsBinary = false; b.active = true;
    ce::CheatEntry str; str.id = 5; str.description = "Name"; str.addressString = "game.exe+20"; str.type = ce::ValueType::String; str.length = 16;
    t.entries = {g, s, v, b, str};
    ce::WceExtras x; x.favorites = {3}; x.source = "https://opencheattables.com/viewtopic.php?t=1";
    x.presets = {{"Boss", {2, 3}, {{3, "999"}}}};
    ce::WceGameCheck gc;
    gc.program = "Game.exe"; gc.build = "123-456-00ff"; gc.checked = "2026-11-19 07:30"; gc.patterns = 3;
    gc.broken = {"Old hook"}; gc.wrongRestore = {"Bad restore"};
    gc.version = "version 2.7.2.0, built 2024-06-20";
    x.checks = {gc};

    std::string text, error;
    const bool wrote = ce::writeWce(t, x, text, &error);
    ce::CheatTable r;
    ce::WceExtras rx;
    const bool read = wrote && ce::readWce(text, r, rx, &error);
    // The same .CT from the original and from the round trip.
    const std::string a = "/tmp/wolfce_wce_a_" + std::to_string(getpid()) + ".CT", bpath = "/tmp/wolfce_wce_b_" + std::to_string(getpid()) + ".CT";
    auto slurp = [](const std::string& p) { std::ifstream f(p, std::ios::binary); std::stringstream ss; ss << f.rdbuf(); return ss.str(); };
    const bool sameCt = read && t.save(a) && r.save(bpath) && slurp(a) == slurp(bpath);
    std::remove(a.c_str()); std::remove(bpath.c_str());
    const bool extras = read && rx.favorites == std::vector<int>{3} && rx.source == x.source && rx.presets.size() == 1 &&
                        rx.presets[0].name == "Boss" && rx.presets[0].on == std::vector<int>{2, 3} && rx.presets[0].values.size() == 1 &&
                        rx.presets[0].values[0].second == "999" && rx.checks.size() == 1 && rx.checks[0].program == "Game.exe" &&
                        rx.checks[0].build == gc.build && rx.checks[0].version == gc.version && rx.checks[0].patterns == 3 && rx.checks[0].broken == gc.broken &&
                        rx.checks[0].wrongRestore == gc.wrongRestore && rx.checks[0].checked == gc.checked;
    const bool tree = read && r.entries.size() == 5 && r.entries[1].parentId == 1 && r.entries[0].childIds == std::vector<int>{2, 3} &&
                      r.entries[2].offsets == v.offsets && r.entries[3].address == 0x140001000;
    const bool readable = text.find("\"type\": \"float\"") != std::string::npos && text.find("\"freeze\": \"never-decrease\"") != std::string::npos &&
                          text.find("\"offsets\": [\"10\", \"360\", \"870\"]") != std::string::npos &&
                          text.find("\"needs\": [\"Remnant-Win64-Shipping.exe\"]") != std::string::npos;
    printf("  round trip keeps every field, the .CT written from it is the same: %s%s\n", sameCt && tree ? "OK" : "FAILED",
           error.empty() ? "" : (" (" + error + ")").c_str());
    printf("  favorites, source page, presets and game version results: %s\n", extras ? "OK" : "FAILED");
    printf("  readable names, offsets first applied first, needs without comments: %s\n", readable ? "OK" : "FAILED");

    auto refused = [](const std::string& doc, const char* want) {
        ce::CheatTable tt; ce::WceExtras xx; std::string e;
        return !ce::readWce(doc, tt, xx, &e) && e.find(want) != std::string::npos;
    };
    std::string deep = "{\"format\":\"wolfce-table\",\"version\":1,\"cheats\":[";
    for (int i = 0; i < 70; ++i) deep += "{\"id\":" + std::to_string(i) + ",\"children\":[";
    for (int i = 0; i < 70; ++i) deep += "]}";
    deep += "]}";
    const bool refuses =
        refused("{\"format\":\"other\",\"version\":1}", "not a Wolf CE table") &&
        refused("{\"format\":\"wolfce-table\",\"version\":9}", "newer Wolf CE") &&
        refused("{\"format\":\"wolfce-table\",\"version\":1,\"cheats\":[{\"id\":1},{\"id\":1}]}", "two cheats") &&
        refused("{\"format\":\"wolfce-table\",\"version\":1,\"cheats\":[{\"id\":1,\"type\":\"quad\"}]}", "unknown type") &&
        refused("{\"format\":\"wolfce-table\",\"version\":1,\"cheats\":[{\"id\":1,\"offsets\":[\"zz\"]}]}", "not hex") &&
        (refused(deep, "64 levels") || refused(deep, "not valid JSON")) && refused("not json", "not valid JSON");
    printf("  wrong format, newer version, repeated ids, bad types and offsets, deep nesting: %s\n", refuses ? "OK" : "FAILED");
    // Numbers out of range from an untrusted file are dropped or refused, never thrown.
    bool bigNumbers = false;
    try {
        ce::CheatTable bt; ce::WceExtras bx; std::string be;
        const bool kept = ce::readWce("{\"format\":\"wolfce-table\",\"version\":1,\"cheats\":[{\"id\":1,\"kind\":\"value\","
                                      "\"address\":\"10\",\"type\":\"int32\"}],\"wolf\":{\"favorites\":[99999999999999999999,1],"
                                      "\"presets\":[{\"name\":\"p\",\"on\":[1e400,1],\"values\":{\"99999999999999999999\":\"5\"}}]}}", bt, bx, &be);
        ce::CheatTable bt2; ce::WceExtras bx2;
        const bool badId = !ce::readWce("{\"format\":\"wolfce-table\",\"version\":1,\"cheats\":[{\"id\":99999999999999999999}]}", bt2, bx2, &be);
        bigNumbers = kept && bx.favorites == std::vector<int>{1} && bx.presets.size() == 1 && bx.presets[0].on == std::vector<int>{1} &&
                     bx.presets[0].values.empty() && badId;
    } catch (...) {}
    printf("  numbers too big for an id are dropped or refused, not thrown: %s\n", bigNumbers ? "OK" : "FAILED");
    // loadAuto opens .wce like the other formats.
    const std::string w = "/tmp/wolfce_wce_" + std::to_string(getpid()) + ".wce";
    ce::CheatTable viaAuto;
    const bool autoLoad = ce::saveWce(w, t, x) && viaAuto.loadAuto(w) && viaAuto.entries.size() == 5 && ce::looksLikeWce(slurp(w));
    std::remove(w.c_str());
    printf("  saved to a file and opened by loadAuto: %s\n", autoLoad ? "OK" : "FAILED");
}

void test_overlay_text() {
    printf("\n── Test: in-game overlay text and box ──\n");
    const std::string text = ce::composeOverlayText("game.exe", {"Infinite health", "Gold \xC3\xA9", "A", "B"}, "On: Gold", 2);
    const bool composed = text == "Wolf CE: game.exe\nOn: Infinite health\nOn: Gold ?\n+2 more\nOn: Gold\n" &&
                          ce::composeOverlayText("", {}, "") == "Wolf CE\nNo cheats on\n";
    printf("  text: title, cheats that are on, more, message, ASCII only: %s\n", composed ? "OK" : "FAILED");
    const bool keys = ce::composeOverlayText("game", {}, "God Mode ON", 8, {}, {{"F1", "God Mode", true}, {"Ctrl+2", "Infinite Stamina", false}}) ==
                      "Wolf CE: game\n+[F1] God Mode\n-[Ctrl+2] Infinite Stamina\nGod Mode ON\n";
    // The box draws a '+' line in the on colour, a '-' line in the off colour, without the mark.
    const auto marks = ce::overlay::renderText({"T", "+A", "-A", "A"}, 1);
    const auto plainA = ce::overlay::renderText({"T", "A"}, 1);
    auto has = [&](const ce::overlay::TextBox& b, ce::overlay::Rgba c) {
        for (const auto& px : b.pixels) if (px.r == c.r && px.g == c.g && px.b == c.b) return true;
        return false;
    };
    const bool coloured = marks.width == plainA.width && has(marks, ce::overlay::kOn) && has(marks, ce::overlay::kOff) &&
                          has(marks, ce::overlay::kText) && !has(plainA, ce::overlay::kOn);
    printf("  overlay text lists hotkey cheats, on and off marked and coloured: %s\n", keys && coloured ? "OK" : "FAILED");
    const bool pinned = ce::composeOverlayText("game", {"God mode"}, "", 8, {{"Health", "100"}, {"Gold \xC3\xA9", "9999"}}) ==
                            "Wolf CE: game\nOn: God mode\nHealth: 100\nGold ?: 9999\n" &&
                        ce::composeOverlayText("game", {}, "", 8, {{"Health", "5"}}) == "Wolf CE: game\nHealth: 5\n";
    printf("  pinned values as name: value lines: %s\n", pinned ? "OK" : "FAILED");
    const std::string path = "/tmp/wolfce_overlay_test_" + std::to_string(getpid()) + ".txt";
    const bool wrote = ce::writeOverlayText(path, text);
    std::string back;
    if (FILE* f = std::fopen(path.c_str(), "rb")) { char b[512]; back.assign(b, std::fread(b, 1, sizeof b, f)); std::fclose(f); }
    const bool removed = ce::writeOverlayText(path, "") && access(path.c_str(), F_OK) != 0;
    printf("  file written whole and removed with empty text: %s\n", wrote && back == text && removed ? "OK" : "FAILED");

    auto lines = ce::overlay::overlayLines("Title\r\nline\twith tab\n\xC3\xA9t\xC3\xA9\n\n\n", 12, 8);
    const bool parsed = lines == std::vector<std::string>{"Title", "line wit", "?t?"};
    printf("  lines: CRLF, tabs, UTF-8, length cut, trailing blanks: %s\n", parsed ? "OK" : "FAILED");
    std::string sized = "@top-right -1\nWolf CE\n";
    int step = 9;
    const bool scales = ce::overlay::overlayScaleFor(720) == 2 && ce::overlay::overlayScaleFor(1080) == 2 &&
                        ce::overlay::overlayScaleFor(1440) == 2 && ce::overlay::overlayScaleFor(2160) == 3 &&
                        ce::overlay::overlayScaleFor(8000) == 6 && ce::overlay::overlayScaleFor(1440, -1) == 1 &&
                        ce::overlay::overlayScaleFor(1440, 1) == 3 &&
                        ce::overlay::takePlacement(sized, &step) == ce::overlay::Placement::TopRight && step == -1 && sized == "Wolf CE\n";
    printf("  overlay text scales with the picture's height (2 up to 1440p, 3 at 2160p) and a size step: %s\n", scales ? "OK" : "FAILED");
    {
        std::string placed = "@bottom-right\nWolf CE: game\nOn: God Mode\n", plain = "Wolf CE\n";
        const auto where = ce::overlay::takePlacement(placed);
        const auto byDefault = ce::overlay::takePlacement(plain);
        int x = 0, y = 0, cx = 0, cy = 0, bigX = -1, bigY = -1;
        ce::overlay::placeBox(where, 2560, 1440, 300, 100, 16, x, y);
        ce::overlay::placeBox(byDefault, 2560, 1440, 300, 100, 16, cx, cy);
        ce::overlay::placeBox(ce::overlay::Placement::TopRight, 200, 50, 300, 100, 16, bigX, bigY);
        const bool placedOk = where == ce::overlay::Placement::BottomRight && placed == "Wolf CE: game\nOn: God Mode\n" &&
                              x == 2560 - 300 - 16 && y == 1440 - 100 - 16 && byDefault == ce::overlay::Placement::TopCenter &&
                              plain == "Wolf CE\n" && cx == (2560 - 300) / 2 && cy == 16 && bigX == 0 && bigY == 16;
        printf("  overlay box: placed by a leading @line, top centre by default, kept inside the frame: %s\n", placedOk ? "OK" : "FAILED");
    }
    auto box = ce::overlay::renderText({"Hi", "A"}, 2);
    // Padding 8, cells 12 wide (6 at scale 2) and 20 high (10 at scale 2).
    const bool size = box.width == 8 * 2 + 2 * 12 - 2 && box.height == 8 * 2 + 2 * 20 - 6;
    auto at = [&](int x, int y) { return box.pixels[static_cast<size_t>(y) * box.width + x]; };
    const auto corner = at(0, 0), hTop = at(8, 8), aTop = at(8 + 4, 8 + 20);   // 'H' left column; 'A' top middle
    const bool pixels = corner.r == ce::overlay::kBackground.r && hTop.r == ce::overlay::kTitle.r &&
                        hTop.g == ce::overlay::kTitle.g && aTop.r == ce::overlay::kText.r;
    auto bgra = ce::overlay::packPixels(box, ce::overlay::PixelFormat::Bgra8);
    auto rgba = ce::overlay::packPixels(box, ce::overlay::PixelFormat::Rgba8);
    auto ten = ce::overlay::packPixels(box, ce::overlay::PixelFormat::A2b10g10r10);
    const size_t i = (8 * static_cast<size_t>(box.width) + 8) * 4;
    uint32_t packed = 0;
    std::memcpy(&packed, ten.data() + i, 4);
    const bool formats = bgra[i] == ce::overlay::kTitle.b && bgra[i + 2] == ce::overlay::kTitle.r && rgba[i] == ce::overlay::kTitle.r &&
                         (packed & 1023) == ce::overlay::kTitle.r * 1023u / 255u && (packed >> 30) == 3;
    printf("  box: size, glyph pixels, title color, swapchain formats: %s\n", size && pixels && formats ? "OK" : "FAILED");
}

void test_gamepad() {
    printf("\n── Test: gamepad buttons and combinations ──\n");
    ce::GamepadState pad;
    auto ev = [](int type, int code, int value) { input_event e{}; e.type = type; e.code = code; e.value = value; return e; };
    std::vector<std::string> combos;
    auto feed = [&](input_event e) {
        for (const auto& p : pad.feed(e)) if (p.pressed) combos.push_back(p.combo);
    };
    feed(ev(EV_KEY, BTN_SELECT, 1));
    feed(ev(EV_KEY, BTN_SOUTH, 1));
    feed(ev(EV_KEY, BTN_SOUTH, 2));   // autorepeat: no new press
    feed(ev(EV_KEY, BTN_SOUTH, 0));
    feed(ev(EV_ABS, ABS_HAT0Y, -1));  // D-pad as a hat
    feed(ev(EV_ABS, ABS_HAT0Y, 0));
    feed(ev(EV_KEY, BTN_SELECT, 0));
    feed(ev(EV_ABS, ABS_RZ, 200));    // right trigger past half
    feed(ev(EV_ABS, ABS_RZ, 210));
    feed(ev(EV_KEY, BTN_START, 1));
    const bool order = combos.size() == 5 && combos[0] == "Back" && combos[1] == "Back+A" && combos[2] == "Back+Up" &&
                       combos[3] == "RT" && combos[4] == "RT+Start";
    printf("  presses, hat D-pad, trigger threshold, held buttons first: %s\n", order ? "OK" : "FAILED");
    const bool slots = ce::gamepadCheatSlot("Back+A") == 0 && ce::gamepadCheatSlot("Back+Up") == 4 &&
                       ce::gamepadCheatSlot("Back+RB") == 9 && ce::gamepadCheatSlot("A") == -1 &&
                       ce::gamepadCheatSlot("Back+LB+A") == -1 && ce::gamepadAllOffCombo("Back+Start") &&
                       ce::gamepadCheatCombo(3) == "Back+Y" && ce::padButtonFromName("select") == ce::PadButton::Back &&
                       ce::gamepadOverlayCombo("Back+RStick") && !ce::gamepadOverlayCombo("RStick") &&
                       ce::gamepadCheatSlot("Back+RStick") == -1;
    printf("  cheat combinations (Back + button, Back+Start, Back+R3 for the overlay): %s\n", slots ? "OK" : "FAILED");
    char dir[] = "/tmp/wolfce_pad_XXXXXX";
    const bool empty = mkdtemp(dir) && ce::findGamepads(dir).empty() && ce::findGamepads("/nonexistent").empty();
    rmdir(dir);
    printf("  no controllers in a folder without devices: %s\n", empty ? "OK" : "FAILED");

    // A controller's state for getXBox360ControllerState: buttons, a hat
    // D-pad, analog triggers (and a digital one), sticks with up positive.
    {
        std::vector<bool> keys(KEY_MAX + 1);
        keys[BTN_SOUTH] = keys[BTN_TR] = keys[BTN_TR2] = true;
        std::vector<ce::AxisReading> axes(ABS_CNT);
        axes[ABS_HAT0X] = {true, -1, -1, 1};
        axes[ABS_HAT0Y] = {true, 1, -1, 1};
        axes[ABS_Z] = {true, 1023, 0, 1023};                // left trigger fully in (0..1023 pad)
        axes[ABS_X] = {true, -32768, -32768, 32767};       // left stick fully left
        axes[ABS_Y] = {true, -32768, -32768, 32767};       // evdev: fully up
        axes[ABS_RX] = {true, 128, 0, 255};                 // 0..255 pad, centred
        axes[ABS_RY] = {true, 255, 0, 255};                 // fully down
        const auto snap = ce::controllerSnapshot(keys, axes);
        auto held = [&](ce::PadButton b) { return snap.held[static_cast<int>(b)]; };
        const bool state = held(ce::PadButton::A) && held(ce::PadButton::RB) && !held(ce::PadButton::B) &&
                           held(ce::PadButton::Left) && held(ce::PadButton::Down) && !held(ce::PadButton::Up) &&
                           snap.leftTrigger == 255 && snap.rightTrigger == 255 && held(ce::PadButton::LT) &&
                           snap.thumbLeftX == -32768 && snap.thumbLeftY == 32767 &&
                           snap.thumbRightX > -300 && snap.thumbRightX < 300 && snap.thumbRightY == -32768;
        const auto none = ce::controllerSnapshot(std::vector<bool>(KEY_MAX + 1), std::vector<ce::AxisReading>(ABS_CNT));
        const bool idle = none == ce::ControllerSnapshot{} && !ce::readController(0, dir) && !ce::setControllerRumble(0, 100, 100, dir);
        printf("  a controller's buttons, triggers and sticks as CE reports them: %s\n", state && idle ? "OK" : "FAILED");
        if (!state)
            printf("    lt %d rt %d lx %d ly %d rx %d ry %d\n", snap.leftTrigger, snap.rightTrigger, snap.thumbLeftX,
                   snap.thumbLeftY, snap.thumbRightX, snap.thumbRightY);
    }
}

void test_table_updates() {
    printf("\n── Test: table update checks ──\n");
    const std::string table =
        "<CheatTable><Comments>Made for v1.2 https://opencheattables.com/viewtopic.php?t=1234&amp;p=99, "
        "tip me at https://ko-fi.com/someone or https://www.paypal.me/x; video https://www.youtube.com/watch?v=1 "
        "also https://github.com/someone/tables</Comments></CheatTable>";
    auto suggested = ce::suggestTableSources(table);
    const bool suggest = suggested.size() == 2 && suggested[0] == "https://opencheattables.com/viewtopic.php?t=1234&p=99" &&
                         suggested[1] == "https://github.com/someone/tables";
    printf("  source suggested from the table's links (donations and videos left out): %s\n", suggest ? "OK" : "FAILED");

    const bool safety = !ce::tableSourceProblem("https://opencheattables.com/viewtopic.php?t=1") &&
                        ce::tableSourceProblem("http://opencheattables.com/") && ce::tableSourceProblem("https://localhost/x") &&
                        ce::tableSourceProblem("https://192.168.1.2/x") && ce::tableSourceProblem("https://user:pw@site.com/") &&
                        ce::tableSourceProblem("https://[::1]/") && ce::tableSourceProblem("https://router/") &&
                        ce::tableSourceProblem("https://nas.local/t.CT") && ce::tableSourceProblem("https://a.com/a b") &&
                        ce::tableSourceProblem("https://127.0.0.1./x") && ce::tableSourceProblem("https://127.1/x") &&
                        ce::tableSourceProblem("https://0x7f.0.0.1/x") && ce::tableSourceProblem("https://localhost./x") &&
                        !ce::tableSourceProblem("https://github.com./x");
    printf("  only public https pages are checked: %s\n", safety ? "OK" : "FAILED");

    const std::string page =
        "<div class=\"post\">Read the .CT file notes. <dl class=\"file\"><dt><a class=\"postlink\" "
        "href=\"./download/file.php?id=5501\">Game v1.2.CT</a></dt></dl> old: <a href=\"https://x.com/files/Game%20v1.1.CT\">"
        "Game v1.1.CT</a> and <a href=\"./download/file.php?id=5480&amp;mode=view\">Trainer.CETRAINER</a></div>";
    auto files = ce::tableFilesOnPage("https://opencheattables.com/viewtopic.php?t=1234", page);
    const std::vector<std::string> expected = {"Game v1.1.CT", "Game v1.2.CT", "Trainer.CETRAINER", "attachment 5480", "attachment 5501"};
    printf("  table files on a forum page (names, attachments; not words in a sentence): %s\n", files == expected ? "OK" : "FAILED");
    auto direct1 = ce::tableFilesOnPage("https://raw.githubusercontent.com/a/b/Game.CT", "<?xml?><CheatTable>1</CheatTable>");
    auto direct2 = ce::tableFilesOnPage("https://raw.githubusercontent.com/a/b/Game.CT", "<?xml?><CheatTable>2</CheatTable>");
    printf("  a direct table link is compared by its contents: %s\n",
           direct1.size() == 1 && direct1 != direct2 && direct1[0].rfind("contents ", 0) == 0 ? "OK" : "FAILED");

    ce::TableSource source;
    source.url = "https://opencheattables.com/viewtopic.php?t=1234";
    auto first = ce::recordTableCheck(source, files, "2026-11-18 20:00");
    auto same = ce::recordTableCheck(source, files, "2026-11-19 20:00");
    auto blank = ce::recordTableCheck(source, {}, "2026-11-20 20:00");
    auto newer = files;
    newer.push_back("Game v1.3.CT");
    std::sort(newer.begin(), newer.end());
    auto update = ce::recordTableCheck(source, newer, "2026-11-21 20:00");
    const bool compare = first.first && !first.changed() && !same.first && !same.changed() && source.status.find("new: Game v1.3.CT") == 0 &&
                         blank.added.empty() && update.added == std::vector<std::string>{"Game v1.3.CT"} &&
                         source.checked == "2026-11-21 20:00" && source.files == newer;
    printf("  first check remembers, a new file is reported, an empty page keeps the list: %s\n", compare ? "OK" : "FAILED");

    const std::string path = "/tmp/wolfce_table_sources_" + std::to_string(getpid()) + ".json";
    std::map<std::string, ce::TableSource> all{{"Game.CT", source}};
    const bool saved = ce::saveTableSources(path, all);
    auto loaded = ce::loadTableSources(path);
    std::remove(path.c_str());
    const bool roundTrip = saved && loaded.size() == 1 && loaded["Game.CT"].url == source.url &&
                           loaded["Game.CT"].files == source.files && loaded["Game.CT"].checkedOnce &&
                           loaded["Game.CT"].status == source.status && ce::loadTableSources("/nonexistent/x.json").empty();
    printf("  sources saved and loaded: %s\n", roundTrip ? "OK" : "FAILED");
}

void test_embedded_table_files() {
    printf("\n── Test: files embedded in a CE table ──\n");
    // A module as Cheat Engine stores it: raw deflate of (size, bytes) in CE's
    // Base85 alphabet. Made for this test, not taken from a table.
    const std::string sections =
        "<Files><Module.lua Encoding=\"Ascii85\">)[(y=)A8B*%{q+8Nl8sn$jwhF%{M1dN-ZfZ%2TLTNX#oPPc2fgRWLD9sO16x</Module.lua></Files>";
    const std::string expected = "-- embedded module\nreturn { answer = 42 }\n";
    auto files = ce::tableFilesFromXml(sections);
    auto data = files.count("Module.lua") ? ce::decodeTableFile(files["Module.lua"]) : std::nullopt;
    printf("  decoded as Cheat Engine stores it: %s\n", data && *data == expected ? "OK" : "FAILED");
    ce::EmbeddedTableFile damaged{"x.lua", "Ascii85", "~~~~"};
    printf("  damaged text is refused: %s\n", !ce::decodeTableFile(damaged) ? "OK" : "FAILED");
    // The way tables load their modules: findTableFile, then the stream's
    // memory read locally (properties in any case, as in CE).
    ce::LuaEngine lua;
    lua.setTableSections(sections);
    auto err = lua.execute(
        "local f = findTableFile('module.lua')\n"
        "assert(f and f.Name == 'Module.lua')\n"
        "local s = f.stream\n"
        "local m = assert(load(readStringLocal(s.memory, s.size)))()\n"
        "assert(m.answer == 42 and s.Size == s.size)\n"
        "assert(findTableFile('missing.lua') == nil)\n");
    printf("  findTableFile loads an embedded module: %s\n", err.empty() ? "OK" : "FAILED");
    if (!err.empty()) printf("    %s\n", err.c_str());
    // A table names its game for CE's auto attach; the watcher reads it.
    auto err2 = lua.execute("getAutoAttachList().add('Sam2.exe'); assert(getAutoAttachList().Count == 1 or getAutoAttachList().getCount() == 1)");
    const auto names = ce::autoAttachNames(lua.state());
    printf("  getAutoAttachList reaches the game watcher: %s\n",
           err2.empty() && names.size() == 1 && names[0] == "Sam2.exe" ? "OK" : "FAILED");
    if (!err2.empty()) printf("    %s\n", err2.c_str());
}

void test_table_forms() {
    printf("\n── Test: forms stored in a CE table ──\n");
    // A form stream as Lazarus writes it ("TPF0", objects with their class,
    // name, properties and children), built here byte by byte.
    auto ss = [](const std::string& s) { return std::string(1, char(s.size())) + s; };
    auto i32 = [](int32_t v) { std::string out(1, '\x04'); for (int i = 0; i < 4; ++i) out += char(uint32_t(v) >> (8 * i)); return out; };
    auto lstr = [](const std::string& s) { std::string out(1, '\x0C'); for (int i = 0; i < 4; ++i) out += char(s.size() >> (8 * i)); return out + s; };
    std::string stream = "TPF0" + ss("TCEForm") + ss("UDF1")
        + ss("Left") + "\x02\x0A" + ss("Width") + "\x03\x2C\x01" + ss("Height") + i32(-5)
        + ss("Caption") + "\x06" + ss("It's mine") + ss("Visible") + "\x08"
        + ss("BorderIcons") + "\x0B" + ss("biSystemMenu") + ss("biMinimize") + std::string(1, '\0')
        + ss("Position") + "\x07" + ss("poScreenCenter") + ss("OnClose") + "\x07" + ss("FormClose")
        + ss("Icon.Data") + "\x0A" + std::string("\x02\x00\x00\x00\xAB\xCD", 6)
        + ss("Hint") + lstr("two\r\nlines")
        + std::string(1, '\0')
        // A child with a list and a collection.
        + ss("TCEMemo") + ss("CEMemo1") + ss("Lines.Strings") + "\x01" + "\x06" + ss("first") + "\x06" + ss("second") + std::string(1, '\0')
        + ss("Columns") + "\x0E" + "\x01" + ss("Caption") + "\x06" + ss("Name") + std::string(1, '\0') + std::string(1, '\0')
        + std::string(1, '\0')     // end of the memo's properties
        + std::string(1, '\0')     // the memo has no children
        + std::string(1, '\0');    // end of the form's children
    const std::string expected =
        "object UDF1: TCEForm\n"
        "  Left = 10\n  Width = 300\n  Height = -5\n  Caption = 'It''s mine'\n  Visible = False\n"
        "  BorderIcons = [biSystemMenu, biMinimize]\n  Position = poScreenCenter\n  OnClose = FormClose\n"
        "  Icon.Data = {ABCD}\n  Hint = 'two'#13#10'lines'\n"
        "  object CEMemo1: TCEMemo\n    Lines.Strings = (\n      'first'\n      'second')\n"
        "    Columns = <\n      item\n        Caption = 'Name'\n      end>\n  end\n"
        "end\n";
    std::string error;
    auto text = ce::formStreamToText(stream, &error);
    printf("  a form stream as Lazarus form text: %s\n", text && *text == expected ? "OK" : "FAILED");
    if (!text || *text != expected) printf("    %s\n", text ? text->c_str() : error.c_str());
    // As a table keeps it: the size in front, raw deflate, CE's Base85.
    const auto encoded = ce::encodeTableFile(stream);
    const auto forms = encoded ? ce::tableFormsFromXml("<UDF1 Class=\"TCEForm\" Encoding=\"Ascii85\">" + *encoded +
                                                       "</UDF1><Old Class=\"TCEForm\"><Width>10</Width></Old>")
                               : std::vector<ce::TableForm>{};
    const bool listed = forms.size() == 2 && forms[0].name == "UDF1" && forms[0].className == "TCEForm" && forms[1].name == "Old";
    text = listed ? ce::tableFormText(forms[0]) : std::nullopt;
    printf("  a table's <Forms> listed and decoded: %s\n", listed && text && *text == expected ? "OK" : "FAILED");
    error.clear();
    printf("  the old XML layout is named, not read: %s\n",
           listed && !ce::tableFormText(forms[1], &error) && error.find("old XML") != std::string::npos ? "OK" : "FAILED");
    // Damaged and hostile streams are refused with a reason.
    bool refused = true;
    for (size_t cut = 0; cut < stream.size(); cut += 7) refused = refused && !ce::formStreamToText(stream.substr(0, cut));
    std::string deep = "TPF0";
    for (int i = 0; i < 100; ++i) deep += ss("TPanel") + ss("P") + std::string(1, '\0');
    error.clear();
    refused = refused && !ce::formStreamToText(deep, &error) && error.find("deep") != std::string::npos;
    refused = refused && !ce::formStreamToText("TPF0" + ss("TForm") + ss("F") + ss("Bad name") + "\x08" + std::string(2, '\0'));
    refused = refused && !ce::formStreamToText("TPF0" + ss("TForm") + ss("F") + ss("Hint") + "\x0C\xFF\xFF\xFF\x7F" + "x");
    refused = refused && !ce::formStreamToText("TPF0" + ss("TForm") + ss("F") + ss("X") + "\x7F" + std::string(2, '\0'));
    refused = refused && !ce::formStreamToText("TPF1" + stream.substr(4));
    error.clear();
    refused = refused && !ce::formStreamToText(stream, &error, 40) && error.find("too large") != std::string::npos;
    printf("  damaged, deep, oversized and unknown streams refused: %s\n", refused ? "OK" : "FAILED");

    // The way back: form text to a stream, which reads as the same text.
    error.clear();
    auto again = ce::formTextToStream(expected, &error);
    auto back = again ? ce::formStreamToText(*again) : std::nullopt;
    bool ok = back && *back == expected;
    printf("  form text to a form stream and back: %s\n", ok ? "OK" : "FAILED");
    if (!ok) { printf("    %s\n", back ? back->c_str() : error.c_str()); ++g_test_failures; }
    // Numbers, joined texts, Unicode, nameless and inherited objects.
    const std::string varied =
        "inherited F: TForm [2]\n  Big = 5000000000\n  Neg = -129\n  Hex = $FF\n  Ratio = 1.5\n"
        "  Caption = 'a' +\n    'b'#8217'c'\n  Empty = ''\n  Set = []\n  Items = <\n    item\n    end>\n"
        "  object : TTimer\n  end\nend\n";
    again = ce::formTextToStream(varied, &error);
    back = again ? ce::formStreamToText(*again) : std::nullopt;
    ok = back && back->find("inherited F: TForm [2]") == 0 && back->find("Big = 5000000000") != std::string::npos &&
         back->find("Neg = -129") != std::string::npos && back->find("Hex = 255") != std::string::npos &&
         back->find("Ratio = 1.5") != std::string::npos && back->find("Caption = 'ab\xE2\x80\x99" "c'") != std::string::npos &&
         back->find("object : TTimer") != std::string::npos;
    printf("  numbers, joined texts, Unicode and nameless objects: %s\n", ok ? "OK" : "FAILED");
    if (!ok) { printf("    %s\n", back ? back->c_str() : error.c_str()); ++g_test_failures; }
    bool refusedText = !ce::formTextToStream("object F: TForm\n  X = 'open\nend\n") &&
                       !ce::formTextToStream("object F: TForm\n  X = {ABC}\nend\n") &&
                       !ce::formTextToStream("object F: TForm\n") &&
                       !ce::formTextToStream("object F: TForm\nend\nend\n") &&
                       !ce::formTextToStream(expected, nullptr, 20);
    std::string deepText;
    for (int i = 0; i < 100; ++i) deepText += "object P: TPanel\n";
    for (int i = 0; i < 100; ++i) deepText += "end\n";
    error.clear();
    refusedText = refusedText && !ce::formTextToStream(deepText, &error) && error.find("deep") != std::string::npos;
    printf("  broken, deep and oversized form text refused: %s\n", refusedText ? "OK" : "FAILED");
    g_test_failures += refusedText ? 0 : 1;

    // saveCurrentStateAsDesign: the state written over the stored design,
    // which keeps what the state does not say (a font, a handler, a control
    // Wolf CE does not model) but not the state it decides (Visible).
    const std::string state =
        "object UDF1: TCEForm\n  Left = 20\n  Caption = 'Now'\n"
        "  object CEMemo1: TCEMemo\n    Lines.Strings = (\n      'new')\n  end\nend\n";
    const std::string design =
        "object UDF1: TCEForm\n  Left = 10\n  Caption = 'Then'\n  Visible = False\n  Font.Height = -12\n  OnClose = FormClose\n"
        "  object CEMemo1: TCEMemo\n    Lines.Strings = (\n      'old')\n    ScrollBars = ssBoth\n  end\n"
        "  object CEImage1: TCEImage\n    Stretch = True\n  end\nend\n";
    auto merged = ce::mergeFormDesign(state, design, &error);
    ok = merged && merged->find("Left = 20") != std::string::npos && merged->find("Left = 10") == std::string::npos &&
         merged->find("'Now'") != std::string::npos && merged->find("Visible") == std::string::npos &&
         merged->find("Font.Height = -12") != std::string::npos && merged->find("OnClose = FormClose") != std::string::npos &&
         merged->find("'new'") != std::string::npos && merged->find("'old'") == std::string::npos &&
         merged->find("ScrollBars = ssBoth") != std::string::npos && merged->find("object CEImage1: TCEImage") != std::string::npos;
    printf("  the state merged over the stored design: %s\n", ok ? "OK" : "FAILED");
    if (!ok) { printf("    %s\n", merged ? merged->c_str() : error.c_str()); ++g_test_failures; }
    // In a table's <Forms>: replaced in place with its class, or added.
    const auto designStream = ce::formTextToStream(design);
    const auto designText = designStream ? ce::encodeTableFile(*designStream) : std::nullopt;
    const std::string formsXml = "<UDF1 Class=\"TTrainerForm\" Encoding=\"Ascii85\">" + designText.value_or("") +
                                 "</UDF1><Other Class=\"TCEForm\" Encoding=\"Ascii85\">x</Other>";
    auto updated = ce::withTableForm(formsXml, "UDF1", "TCEForm", state, &error);
    auto listedNow = updated ? ce::tableFormsFromXml(*updated) : std::vector<ce::TableForm>{};
    auto savedText = listedNow.size() == 2 ? ce::tableFormText(listedNow[0]) : std::nullopt;
    ok = listedNow.size() == 2 && listedNow[0].name == "UDF1" && listedNow[0].className == "TTrainerForm" &&
         listedNow[1].name == "Other" && listedNow[1].text == "x" && savedText && savedText->find("'Now'") != std::string::npos &&
         savedText->find("Font.Height = -12") != std::string::npos;
    updated = ce::withTableForm("", "UDF2", "TCEForm", state, &error);
    listedNow = updated ? ce::tableFormsFromXml(*updated) : std::vector<ce::TableForm>{};
    ok = ok && listedNow.size() == 1 && listedNow[0].name == "UDF2" && listedNow[0].className == "TCEForm" &&
         ce::tableFormText(listedNow[0]) == std::optional<std::string>(state);
    ok = ok && !ce::withTableForm("", "bad name", "TCEForm", state) && !ce::withTableForm("<open", "UDF1", "TCEForm", state);
    printf("  a table's form replaced in place, added, bad names refused: %s\n", ok ? "OK" : "FAILED");
    g_test_failures += ok ? 0 : 1;
}

void test_perf_map_symbols() {
    printf("\n── Test: JIT perf-map symbols ──\n");
    char path[] = "/tmp/ce-perfmap-XXXXXX";
    int fd = mkstemp(path);
    if (fd < 0) { printf("  perf map: FAILED (temp file)\n"); return; }
    std::string text =
        "7f0000001000 40 JS:*hotLoop game.js:3:1\n"
        "0x7f0000002000 0x20 Interpreter::ceJitWriter (I)I\n"
        "not-a-number 10 bogus\n"
        "7f0000003000 10\n"
        "7f0000004000 zz broken size\n"
        "7f0000001000 40 JS:*hotLoopRecompiled game.js:3:1\r\n" +
        std::string(5000, 'x') + "\n";
    bool written = write(fd, text.data(), text.size()) == static_cast<ssize_t>(text.size());
    close(fd);
    ce::SymbolResolver resolver;
    resolver.loadPerfMap(path);
    unlink(path);
    bool ok = written && resolver.count() == 2 &&
        resolver.lookup("JS:*hotLoopRecompiled game.js:3:1") == 0x7f0000001000 &&
        resolver.lookup("Interpreter::ceJitWriter (I)I") == 0x7f0000002000 &&
        resolver.resolve(0x7f0000001010) == "[jit]!JS:*hotLoopRecompiled game.js:3:1+0x10" &&
        resolver.lookup("bogus") == 0;
    printf("  perf map entries, recompiled names and malformed lines: %s\n", ok ? "OK" : "FAILED");

    // Anyone can create the file: a FIFO there must not block the loader.
    char fifo[] = "/tmp/ce-perfmap-fifo-XXXXXX";
    if (int temp = mkstemp(fifo); temp >= 0) {
        close(temp);
        unlink(fifo);
        if (mkfifo(fifo, 0600) == 0) {
            auto loaded = std::async(std::launch::async, [&] { ce::SymbolResolver fifoResolver; fifoResolver.loadPerfMap(fifo); });
            const bool returned = loaded.wait_for(std::chrono::seconds(5)) == std::future_status::ready;
            if (!returned) { int unblock = open(fifo, O_WRONLY | O_NONBLOCK); if (unblock >= 0) close(unblock); }
            printf("  a FIFO in place of the perf map does not block: %s\n", returned ? "OK" : "FAILED");
            loaded.wait();
            unlink(fifo);
        }
    }
}

// A mapped device (a GPU's /dev/dri node in a real game) is not a module: a
// blocking read on it would hang module enumeration.
void test_device_mapping_not_module() {
    printf("\n── Test: Mapped devices are not modules ──\n");
    int ready[2];
    if (pipe(ready) != 0) return;
    const pid_t child = fork();
    if (child == 0) {
        prctl(PR_SET_PDEATHSIG, SIGKILL);
        int fd = open("/dev/zero", O_RDWR);
        void* shared = fd >= 0 ? mmap(nullptr, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0) : MAP_FAILED;
        if (write(ready[1], shared == MAP_FAILED ? "n" : "y", 1) != 1) _exit(1);
        for (;;) pause();
    }
    char byte = 'n';
    if (read(ready[0], &byte, 1) != 1) byte = 'n';
    close(ready[0]); close(ready[1]);
    if (byte == 'y') {
        ce::os::LinuxProcessHandle proc(child);
        bool deviceModule = false, deletedName = false;
        for (const auto& m : proc.modules()) {
            deviceModule = deviceModule || m.path.rfind("/dev/", 0) == 0;
            deletedName = deletedName || m.name.find(" (deleted)") != std::string::npos;
        }
        printf("  no module for a mapped device, no \"(deleted)\" in names: %s\n",
               !deviceModule && !deletedName ? "OK" : "FAILED");
    } else {
        printf("  no module for a mapped device: SKIPPED (no /dev/zero mapping)\n");
    }
    kill(child, SIGKILL);
    waitpid(child, nullptr, 0);
}

void test_pointer_path_expression() {
    printf("\n── Test: PointerPath toString resolves via ExpressionParser ──\n");
    const uintptr_t moduleBase = 0x400000;
    const uintptr_t node1 = 0x500000;
    std::vector<uint8_t> module(0x100, 0), n1(0x100, 0);
    std::memcpy(module.data() + 0x10, &node1, sizeof(node1));   // [game+0x10] -> node1
    FakeProcessHandle proc({
        {{moduleBase, module.size(), MemProt::Read, MemType::Image, MemState::Committed, "/tmp/game"}, module},
        {{node1, n1.size(), MemProt::ReadWrite, MemType::Private, MemState::Committed, "[heap]"}, n1},
    }, {
        {moduleBase, module.size(), "game", "/tmp/game", true},
    });

    PointerPath path;
    path.module = "game"; path.moduleBase = moduleBase; path.baseOffset = 0x10;
    path.offsets = {0x8};                    // final address = [game+0x10] + 0x8 = node1 + 0x8
    std::string expr = path.toString();
    ce::ExpressionParser parser(&proc, nullptr);
    auto resolved = parser.parse(expr);
    uintptr_t want = node1 + 0x8;
    bool ok = resolved && *resolved == want;
    printf("  '%s' resolves to the scanned target: %s (got 0x%lx want 0x%lx)\n",
           expr.c_str(), ok ? "OK" : "FAILED",
           (unsigned long)(resolved ? *resolved : 0), (unsigned long)want);

    // A module name with '+' (libstdc++.so.6) is quoted so the path parses back.
    FakeProcessHandle plusProc({
        {{moduleBase, module.size(), MemProt::Read, MemType::Image, MemState::Committed, "/tmp/libstdc++.so.6"}, module},
        {{node1, n1.size(), MemProt::ReadWrite, MemType::Private, MemState::Committed, "[heap]"}, n1},
    }, {
        {moduleBase, module.size(), "libstdc++.so.6", "/tmp/libstdc++.so.6", true},
    });
    PointerPath plusPath = path;
    plusPath.module = "libstdc++.so.6";
    const std::string plusExpr = plusPath.toString();
    auto plusResolved = ce::ExpressionParser(&plusProc, nullptr).parse(plusExpr);
    printf("  '%s' (a module name with '+') resolves: %s\n", plusExpr.c_str(),
           plusResolved && *plusResolved == want ? "OK" : "FAILED");
}

void test_ce_table_import() {
    printf("\n── Test: Real CE .CT import ──\n");
    // Exactly as Cheat Engine itself writes an entry: the Description is wrapped
    // in double quotes, the type is a name ("4 Bytes"), the address is bare hex.
    const char* ct =
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n"
        "<CheatTable>\n"
        "  <CheatEntries>\n"
        "    <CheatEntry>\n"
        "      <ID>1</ID>\n"
        "      <Description>\"Player Health\"</Description>\n"
        "      <VariableType>4 Bytes</VariableType>\n"
        "      <Address>00401000</Address>\n"
        "    </CheatEntry>\n"
        "    <CheatEntry>\n"
        "      <ID>2</ID>\n"
        "      <Description>\"Ammo (pointer)\"</Description>\n"
        "      <VariableType>4 Bytes</VariableType>\n"
        "      <Address>game.exe+1C</Address>\n"
        "      <Offsets>\n"
        "        <Offset>10</Offset>\n"
        "        <Offset>8</Offset>\n"
        "      </Offsets>\n"
        "    </CheatEntry>\n"
        "  </CheatEntries>\n"
        "</CheatTable>\n";
    auto path = std::filesystem::temp_directory_path() / "ce_import_test.CT";
    { std::ofstream o(path); o << ct; }
    CheatTable t;
    bool loaded = t.load(path.string());
    std::filesystem::remove(path);
    bool ok = loaded && t.entries.size() == 2 &&
        t.entries[0].description == "Player Health" &&      // CE's quotes stripped
        t.entries[0].type == ValueType::Int32 &&
        t.entries[0].address == 0x401000;
    // Pointer entry: symbolic base preserved, offsets parsed (hex).
    bool ptrOk = t.entries[1].description == "Ammo (pointer)" &&
        t.entries[1].addressString == "game.exe+1C" &&
        t.entries[1].offsets == std::vector<int64_t>({0x10, 0x8});
    printf("  loads CE-authored .CT (quoted desc, 4 Bytes, hex addr): %s\n", ok ? "OK" : "FAILED");
    printf("  loads CE pointer entry (symbolic base + offsets): %s\n", ptrOk ? "OK" : "FAILED");

    // Pointer expression built from base+offsets must match CE's resolution order.
    bool exprOk =
        ce::buildPointerExpression("game.exe+1C", {}) == "game.exe+1C" &&
        ce::buildPointerExpression("game.exe+1C", {0x10}) == "[game.exe+1C]+10" &&
        ce::buildPointerExpression("game.exe+1C", {0x10, 0x8}) == "[[game.exe+1C]+8]+10";
    printf("  pointer expression matches CE offset order: %s\n", exprOk ? "OK" : "FAILED");

    // parsePointerExpression is the exact inverse: it round-trips every built chain,
    // rejects a plain (non-bracketed) address, and reads negative offsets.
    auto roundtrips = [](const std::string& base, const std::vector<int64_t>& offs) {
        auto p = ce::parsePointerExpression(ce::buildPointerExpression(base, offs));
        return p && p->base == base && p->offsets == offs;
    };
    bool parseOk =
        roundtrips("game.exe+1C", {0x10}) &&
        roundtrips("game.exe+1C", {0x10, 0x8}) &&
        roundtrips("mono.dll", {0x0, 0x18, 0x4}) &&
        !ce::parsePointerExpression("game.exe+1C").has_value() &&   // plain addr, not a chain
        !ce::parsePointerExpression("00400000").has_value();
    // Negative offsets survive the round-trip.
    auto pn = ce::parsePointerExpression("[base]-8");
    bool negOk = pn && pn->base == "base" && pn->offsets.size() == 1 && pn->offsets[0] == -8;
    printf("  parsePointerExpression inverts buildPointerExpression: %s\n",
           (parseOk && negOk) ? "OK" : "FAILED");

    // CE nests child entries inside a group's <CheatEntries>. Loading a grouped
    // table must yield the group AND its child, with the child parented correctly.
    const char* grouped =
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n"
        "<CheatTable>\n"
        "  <CheatEntries>\n"
        "    <CheatEntry>\n"
        "      <ID>10</ID>\n"
        "      <Description>\"Cheats\"</Description>\n"
        "      <GroupHeader>1</GroupHeader>\n"
        "      <CheatEntries>\n"
        "        <CheatEntry>\n"
        "          <ID>11</ID>\n"
        "          <Description>\"God Mode\"</Description>\n"
        "          <VariableType>4 Bytes</VariableType>\n"
        "          <Address>00500000</Address>\n"
        "        </CheatEntry>\n"
        "      </CheatEntries>\n"
        "    </CheatEntry>\n"
        "  </CheatEntries>\n"
        "</CheatTable>\n";
    auto gpath = std::filesystem::temp_directory_path() / "ce_group_test.CT";
    { std::ofstream o(gpath); o << grouped; }
    CheatTable gt;
    bool gloaded = gt.load(gpath.string());
    std::filesystem::remove(gpath);
    bool groupOk = gloaded && gt.entries.size() == 2;
    // find the group and child
    if (groupOk) {
        const CheatEntry* grp = nullptr; const CheatEntry* child = nullptr;
        for (auto& e : gt.entries) {
            if (e.description == "Cheats") grp = &e;
            if (e.description == "God Mode") child = &e;
        }
        groupOk = grp && child && grp->isGroup && !child->isGroup &&
                  child->address == 0x500000 && child->parentId == grp->id;
    }
    printf("  loads nested CE group (parent+child hierarchy): %s\n", groupOk ? "OK" : "FAILED");

    // Save a grouped table and reload it: the parent/child hierarchy must survive
    // (saver must nest children, not write a flat list).
    CheatTable st;
    CheatEntry sg; sg.id = 1; sg.description = "Folder"; sg.isGroup = true; sg.parentId = -1;
    CheatEntry sc; sc.id = 2; sc.description = "Coins"; sc.parentId = 1;
    sc.address = 0x1000; sc.type = ValueType::Int32;
    st.entries = {sg, sc};
    auto spath = std::filesystem::temp_directory_path() / "ce_group_save.CT";
    bool saved = st.save(spath.string());
    CheatTable rt;
    bool reloaded = rt.load(spath.string());
    std::filesystem::remove(spath);
    bool saveHierOk = saved && reloaded && rt.entries.size() == 2;
    if (saveHierOk) {
        const CheatEntry* g = nullptr; const CheatEntry* c = nullptr;
        for (auto& e : rt.entries) { if (e.description == "Folder") g = &e; if (e.description == "Coins") c = &e; }
        saveHierOk = g && c && g->isGroup && c->parentId == g->id && c->address == 0x1000;
    }
    printf("  save/reload preserves group hierarchy: %s\n", saveHierOk ? "OK" : "FAILED");

    // Save an entry with a symbolic base + pointer offsets, reload: both must
    // survive (verifies the SAVE side emits <Address>text and <Offsets>).
    CheatTable pt;
    CheatEntry pe; pe.id = 1; pe.description = "Ptr"; pe.type = ValueType::Int32;
    pe.addressString = "game.exe+1C"; pe.offsets = {0x10, 0x8};
    pe.freezeMode = ce::FreezeMode::DecreaseOnly;  // directional freeze must persist
    pe.showAsHex = true;                          // show-as-hex flag must persist too
    pe.setValueHotkeyKeys = "Ctrl+H"; pe.setValueHotkeyValue = "999";  // set-value hotkey persists
    pt.entries = {pe};
    auto ppath = std::filesystem::temp_directory_path() / "ce_ptr_save.CT";
    bool psaved = pt.save(ppath.string());
    CheatTable pr;
    bool preloaded = pr.load(ppath.string());
    std::filesystem::remove(ppath);
    bool ptrSaveOk = psaved && preloaded && pr.entries.size() == 1 &&
        pr.entries[0].addressString == "game.exe+1C" &&
        pr.entries[0].freezeMode == ce::FreezeMode::DecreaseOnly &&  // freezeMode round-trips
        pr.entries[0].showAsHex == true &&  // showAsHex round-trips
        pr.entries[0].setValueHotkeyKeys == "Ctrl+H" && pr.entries[0].setValueHotkeyValue == "999" &&
        pr.entries[0].offsets == std::vector<int64_t>({0x10, 0x8});
    printf("  save/reload preserves symbolic base + offsets: %s\n", ptrSaveOk ? "OK" : "FAILED");

    // Round-trip fidelity bugs found against 14 real downloaded CE tables:
    //  1. a quoted module base ("ac_client.exe"+X) was XML-escaped on save, so the
    //     next load saw &quot; literally. CE writes the address RAW.
    //  2. an Auto Assembler record was re-saved as <Address>0</Address> +
    //     <VariableType>4 Bytes</VariableType> instead of "Auto Assembler Script".
    //  3. a negative pointer offset (-60) was saved as 64-bit unsigned hex, which
    //     overflowed the loader on reload and dropped the offset.
    CheatTable f;
    CheatEntry q; q.id = 1; q.description = "Quoted base";
    q.type = ValueType::Int32; q.addressString = "\"ac_client.exe\"+0x17E254";
    CheatEntry aa; aa.id = 2; aa.description = "God Mode";
    aa.autoAsmScript = "[ENABLE]\nnop\n[DISABLE]\ndb 89 01";   // no address -> AA record
    CheatEntry ng; ng.id = 3; ng.description = "Neg offset ptr";
    ng.type = ValueType::Float; ng.addressString = "EDF5.exe+125AB70";
    ng.offsets = {0x1F8, 0x0, -0x60};                         // trailing NEGATIVE offset
    f.entries = {q, aa, ng};
    auto fpath = std::filesystem::temp_directory_path() / "ce_fidelity.CT";
    bool fsaved = f.save(fpath.string());
    // The on-disk address must be raw (no &quot;) and the AA type name present.
    std::string disk; { std::ifstream in(fpath); disk.assign(
        std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()); }
    bool rawAddr = disk.find("&quot;") == std::string::npos &&
                   disk.find("\"ac_client.exe\"+0x17E254") != std::string::npos;
    bool aaType  = disk.find("Auto Assembler Script") != std::string::npos &&
                   disk.find("<Address>0</Address>") == std::string::npos;
    bool negHex  = disk.find("-60") != std::string::npos;
    CheatTable fr;
    bool freloaded = fr.load(fpath.string());
    std::filesystem::remove(fpath);
    bool fidelityOk = fsaved && freloaded && fr.entries.size() == 3 &&
        fr.entries[0].addressString == "\"ac_client.exe\"+0x17E254" &&   // raw quotes survive
        !fr.entries[1].autoAsmScript.empty() &&                          // AA script survives
        fr.entries[2].offsets == std::vector<int64_t>({0x1F8, 0x0, -0x60}); // negative offset survives
    printf("  saver: raw address (no over-escape): %s\n", rawAddr ? "OK" : "FAILED");
    printf("  saver: AA record keeps its type, no bogus address: %s\n", aaType ? "OK" : "FAILED");
    printf("  saver: negative offset survives round-trip: %s\n", (negHex && fidelityOk) ? "OK" : "FAILED");
}

// loadFromString parses .CT XML held in memory. The clipboard path relies on it
// accepting a bare <CheatEntries> fragment (what CE copies), not just a full
// <CheatTable> document.
// Fields of the same name in nested sections, odd offsets and ids, and a
// table nested too deep for the loader.
void test_ct_review_fixes() {
    printf("\n── Test: Cheat table fields, ids and nesting ──\n");
    const std::string table =
        "<CheatTable><CheatEntries>"
        "<CheatEntry><ID>1</ID><Description>\"Health\"</Description><VariableType>4 Bytes</VariableType>"
        "<Address>1000</Address><Length>268435456</Length><freezeMode>9</freezeMode>"
        "<Hotkeys><Hotkey><Action>5</Action><Keys><Key>112</Key></Keys><Value>999</Value></Hotkey></Hotkeys></CheatEntry>"
        "<CheatEntry><Description>\"Group\"</Description><GroupHeader>1</GroupHeader><CheatEntries>"
        "<CheatEntry><Description>\"A\"</Description><VariableType>4 Bytes</VariableType><Address>2000</Address></CheatEntry>"
        "<CheatEntry><Description>\"B\"</Description><VariableType>4 Bytes</VariableType><Address>3000</Address></CheatEntry>"
        "</CheatEntries></CheatEntry>"
        "<CheatEntry><ID>9</ID><Description>\"Ptr\"</Description><VariableType>4 Bytes</VariableType><Address>game+10</Address>"
        "<Offsets><Offset>10</Offset><Offset>player_ofs</Offset></Offsets></CheatEntry>"
        "</CheatEntries>"
        "<DisassemblerComments><DisassemblerComment><Address>401000</Address><Comment>not the table's</Comment>"
        "</DisassemblerComment></DisassemblerComments></CheatTable>";
    CheatTable t;
    const bool loaded = t.loadFromString(table);
    const bool fields = loaded && t.entries.size() == 5 && t.entries[0].value.empty() &&
        t.entries[0].setValueHotkeyValue == "999" && t.entries[0].length == 65536 &&
        t.entries[0].freezeMode == FreezeMode::Normal && t.comment.empty();
    printf("  a hotkey's Value and a disassembler Comment stay theirs: %s\n", fields ? "OK" : "FAILED");
    // The group and its children had no ids: each gets its own, and both
    // children hang off the group.
    const bool ids = loaded && t.entries.size() == 5 && t.entries[1].id != t.entries[2].id &&
        t.entries[2].id != t.entries[3].id && t.entries[2].parentId == t.entries[1].id &&
        t.entries[3].parentId == t.entries[1].id;
    printf("  records without ids keep their hierarchy: %s\n", ids ? "OK" : "FAILED");
    const bool offsets = loaded && t.entries.size() == 5 && t.entries[4].offsets.empty() && t.entries[4].address == 0 &&
        t.entries[4].addressString.find("unsupported offset player_ofs") != std::string::npos;
    printf("  an offset that cannot be read leaves no wrong address: %s\n", offsets ? "OK" : "FAILED");

    std::string deep = "<CheatTable><CheatEntries>";
    for (int i = 0; i < 5000; ++i) deep += "<CheatEntry><GroupHeader>1</GroupHeader><CheatEntries>";
    for (int i = 0; i < 5000; ++i) deep += "</CheatEntries></CheatEntry>";
    deep += "</CheatEntries></CheatTable>";
    CheatTable tooDeep;
    printf("  a table nested too deep is refused: %s\n", !tooDeep.loadFromString(deep) ? "OK" : "FAILED");

    // Markup characters in an address survive a save and load as text.
    CheatTable markup;
    CheatEntry odd;
    odd.id = 1;
    odd.addressString = "1<2&3";
    odd.type = ValueType::Int32;
    markup.entries = {odd};
    const auto path = std::filesystem::temp_directory_path() / "ce_markup.CT";
    CheatTable back;
    const bool roundTrip = markup.save(path.string()) && back.load(path.string()) && back.entries.size() == 1 &&
        back.entries[0].addressString == "1<2&3";
    std::filesystem::remove(path);
    printf("  markup in an address is escaped: %s\n", roundTrip ? "OK" : "FAILED");

    // Keypad, punctuation and the plus key survive a save and load, and so do
    // Cheat Engine sections we do not model.
    CheatTable keys;
    keys.rawSectionsXml = "  <UserdefinedSymbols><SymbolEntry><Name>player</Name><Address>1000</Address></SymbolEntry></UserdefinedSymbols>\n";
    // "Ctrl++" is the =/+ key (VK_OEM_PLUS), which reads back as "Ctrl+=".
    const std::vector<std::string> sequences = {"Ctrl+Num+0", "Ctrl+Num++", "Ctrl+-", "Ctrl+=", "Shift+F13", "Alt+;"};
    for (size_t i = 0; i < sequences.size(); ++i) {
        CheatEntry e;
        e.id = static_cast<int>(i) + 1;
        e.addressString = "1000";
        e.address = 0x1000;
        e.type = ValueType::Int32;
        e.hotkeyKeys = sequences[i] == "Ctrl+=" ? "Ctrl++" : sequences[i];
        keys.entries.push_back(e);
    }
    const auto keysPath = std::filesystem::temp_directory_path() / "ce_keys.CT";
    CheatTable keysBack;
    bool keysOk = keys.save(keysPath.string()) && keysBack.load(keysPath.string()) &&
                  keysBack.entries.size() == sequences.size();
    for (size_t i = 0; keysBack.entries.size() == sequences.size() && i < sequences.size(); ++i)
        if (keysBack.entries[i].hotkeyKeys != sequences[i]) {
            printf("    %s came back as %s\n", sequences[i].c_str(), keysBack.entries[i].hotkeyKeys.c_str());
            keysOk = false;
        }
    std::string keysDisk;
    { std::ifstream in(keysPath); keysDisk.assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()); }
    std::filesystem::remove(keysPath);
    printf("  keypad and punctuation hotkeys round-trip: %s\n", keysOk ? "OK" : "FAILED");
    printf("  Cheat Engine sections we do not model are kept: %s\n",
           keysBack.rawSectionsXml.find("<SymbolEntry><Name>player</Name>") != std::string::npos &&
           keysDisk.find("<UserdefinedSymbols>") != std::string::npos ? "OK" : "FAILED");
    // CE writes an empty symbol list as <UserdefinedSymbols /> (with a space)
    // before the table's Lua script; that script must survive (Like a Dragon,
    // Grimrock, Days Gone, Sam 2 tables lost theirs).
    ce::CheatTable selfClosed;
    const bool parsed = selfClosed.loadFromString(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<CheatTable CheatEngineTableVersion=\"45\">\n"
        "  <CheatEntries>\n    <CheatEntry>\n      <ID>1</ID>\n      <Description>\"x\"</Description>\n"
        "      <GroupHeader>1</GroupHeader>\n    </CheatEntry>\n  </CheatEntries>\n"
        "  <UserdefinedSymbols />\n  <Files a=\"1\"/>\n  <LuaScript>print('table script')\n</LuaScript>\n</CheatTable>\n");
    // A PINCE table (.pct): a pointer (PINCE lists the first offset first),
    // a hex 4-byte value, a UTF-16 string, a bit field, a script row and a
    // bookmark; loadAuto finds it among the JSON tables.
    const std::string pct = std::filesystem::temp_directory_path() / "wolf_pince_test.pct";
    {
        std::ofstream out(pct);
        out << R"PCT({"version": 3, "notes": "found with PINCE", "process_name": "game",
                  "bookmarks": {"4096": {"comment": "player update", "symbol": "",
                      "address_region_details": {"region_name": "/games/libgame.so", "offset_in_region": "0x1a0", "region_index": 0}}},
                  "address_tree": [
                    ["Player", ["libgame.so+0x1000", [16, 8, 4]], [2, 10, true, 1, 0], [
                       ["Gold", 140737488355328, [2, 10, true, 2, 0], []],
                       ["Name", "0x7f0000001000", [8, 12, true, 0, 0], []],
                       ["Flags", "0x7f0000002000", [12, 3, 2, 0], []]]],
                    ["God mode", "", [2, 10, true, 0, 0], {"script": "[ENABLE]\nprint(1)"}, []]],
                  "structures": {}})PCT";
    }
    ce::CheatTable p;
    const bool pinceLoaded = p.loadAuto(pct);
    std::filesystem::remove(pct);
    bool pinceOk = pinceLoaded && p.entries.size() == 5 && p.comment == "found with PINCE";
    if (pinceOk) {
        const auto& player = p.entries[0];
        pinceOk = player.addressString == "libgame.so+0x1000" && player.offsets == std::vector<int64_t>{4, 8, 16} &&
                  player.type == ce::ValueType::Int32 && player.showAsSigned && player.childIds.size() == 3 &&
                  p.entries[1].addressString == "800000000000" && p.entries[1].showAsHex && p.entries[1].parentId == player.id &&
                  p.entries[2].type == ce::ValueType::UnicodeString && p.entries[2].length == 12 &&
                  p.entries[3].type == ce::ValueType::Binary && p.entries[3].bitStart == 2 && p.entries[3].bitLength == 3 &&
                  !p.entries[3].showAsBinary && p.entries[3].description == "Flags" &&
                  p.entries[4].isGroup && p.entries[4].description.find("PINCE script") != std::string::npos &&
                  p.disassemblerComments.size() == 1 && p.disassemblerComments[0].address == "libgame.so+1a0" &&
                  p.disassemblerComments[0].comment == "player update";
    }
    ce::CheatTable legacy;
    const bool legacyOk = legacy.loadPinceFromString(R"([["HP", "0x1000", [2, 10, true, 0], []]])") && legacy.entries.size() == 1 &&
                          !ce::CheatTable().loadPinceFromString(R"({"version": 9, "address_tree": []})");
    // The shape of a real table from PINCE's archive (Dead Cells): a 4-field
    // value type, empty bookmarks, a six-step pointer into libhl.so.
    ce::CheatTable archive;
    const bool archiveOk = archive.loadPinceFromString(
        R"PCT({"version": 3, "notes": "", "bookmarks": {}, "address_tree": [["coins", ["libhl.so+0x27c780",
              [488, 888, 192, 232, 136, 72]], [2, 10, true, 0], []]], "process_name": "", "structures": {}})PCT") &&
        archive.entries.size() == 1 && archive.entries[0].type == ce::ValueType::Int32 && !archive.entries[0].showAsSigned &&
        ce::buildPointerExpression(archive.entries[0].addressString, archive.entries[0].offsets) ==
            "[[[[[[libhl.so+0x27c780]+1e8]+378]+c0]+e8]+88]+48";
    printf("  PINCE .pct tables load (pointers, types, bit fields, scripts, bookmarks; old list form; archive shape): %s\n",
           pinceOk && legacyOk && archiveOk ? "OK" : "FAILED");
    printf("  a self-closed <UserdefinedSymbols /> keeps the table Lua script after it: %s\n",
           parsed && selfClosed.luaScript == "print('table script')\n" ? "OK" : "FAILED");
}

void test_ct_load_from_string() {
    printf("\n── Test: CheatTable::loadFromString (clipboard fragment) ──\n");

    // A bare <CheatEntries> block, exactly as Cheat Engine puts on the clipboard
    // when you Ctrl+C selected records (no <?xml?> header, no <CheatTable> wrapper).
    const char* fragment =
        "<CheatEntries>\n"
        "  <CheatEntry>\n"
        "    <ID>7</ID>\n"
        "    <Description>\"Gold\"</Description>\n"
        "    <VariableType>4 Bytes</VariableType>\n"
        "    <Address>1234ABCD</Address>\n"
        "  </CheatEntry>\n"
        "  <CheatEntry>\n"
        "    <ID>8</ID>\n"
        "    <Description>\"Lives\"</Description>\n"
        "    <VariableType>2 Bytes</VariableType>\n"
        "    <Address>game.exe+20</Address>\n"
        "    <Offsets><Offset>4</Offset></Offsets>\n"
        "  </CheatEntry>\n"
        "</CheatEntries>\n";
    CheatTable frag;
    bool fragOk = frag.loadFromString(fragment) && frag.entries.size() == 2 &&
        frag.entries[0].description == "Gold" &&
        frag.entries[0].type == ValueType::Int32 &&
        frag.entries[0].address == 0x1234ABCD &&
        frag.entries[1].description == "Lives" &&
        frag.entries[1].type == ValueType::Int16 &&
        frag.entries[1].addressString == "game.exe+20" &&
        frag.entries[1].offsets == std::vector<int64_t>({0x4});
    printf("  parses a bare <CheatEntries> clipboard fragment: %s\n", fragOk ? "OK" : "FAILED");

    // A full <CheatTable> document still parses (the refactor kept load() working).
    CheatTable full;
    bool fullOk = full.loadFromString(
        "<CheatTable><CheatEntries><CheatEntry><ID>1</ID>"
        "<Description>\"HP\"</Description><VariableType>Float</VariableType>"
        "<Address>DEAD00</Address></CheatEntry></CheatEntries></CheatTable>") &&
        full.entries.size() == 1 && full.entries[0].type == ValueType::Float &&
        full.entries[0].address == 0xDEAD00;
    printf("  parses a full <CheatTable> document: %s\n", fullOk ? "OK" : "FAILED");

    // Non-table text is rejected (so the clipboard paste can fall back to JSON).
    bool rejectsOk = !CheatTable().loadFromString("just some text, not a table") &&
                     !CheatTable().loadFromString("[{\"address\":\"0x1000\"}]");
    printf("  rejects non-table text: %s\n", rejectsOk ? "OK" : "FAILED");
}

// The Mono dissector's dump parser (the in-process agent's IMG/CLS/FLD output ->
// a structured model). Pure + offline; the live inject path is validated by hand
// against a real mono process.
void test_unity_player_classes() {
    printf("\n── Test: Unity classes that likely hold the player ──\n");
    const std::vector<std::string> names = {
        "PlayerUI", "GuildMaster", "Game.PlayerData", "HeroController", "MainMenu", "PlayerInputHandler",
        "Enemy", "Player", "CameraFollowPlayer", "PlayerStats", "GameManager", "CharacterController_CreationUtils",
        "<>c__DisplayClass1", "Hero", "PlayerPrefs", "InControl.UnityDeviceProfiles.NexusPlayerAndroidUnityProfile",
        "GlobalEnums.HeroTransitionState", "PlayerCleanupCachedData", "Rewired.Player", "Photon.Realtime.Player",
        "Characters.Operations.FindOptions.Player", "Tutorials.Hero", "TwoDLaserPack.DemoPlayerHealth",
        "XInputDotNetPure.PlayerIndex", "Characters.CharacterStatus",
        "Epic.OnlineServices.Presence.PresenceInfo", "Epic.OnlineServices.PlayerDataStorage.PlayerDataStorageInterface",
        "Epic.OnlineServices.Sessions.SessionDetailsInfo", "PlayerCharacterState"};
    auto ranked = ce::likelyPlayerClasses(names, 10);
    std::vector<std::string> order;
    for (size_t index : ranked) order.push_back(names[index]);
    auto pos = [&](const char* name) { auto it = std::find(order.begin(), order.end(), name); return it == order.end() ? 99 : int(it - order.begin()); };
    bool topOk = order.size() >= 4 && pos("Player") < 4 && pos("Game.PlayerData") < 4 && pos("PlayerStats") < 4 && pos("Hero") < 4;
    bool restOk = pos("HeroController") < pos("GameManager") && pos("GameManager") < 99;
    bool droppedOk = pos("PlayerUI") == 99 && pos("GuildMaster") == 99 && pos("MainMenu") == 99 && pos("Enemy") == 99 &&
        pos("PlayerInputHandler") == 99 && pos("CameraFollowPlayer") == 99 && pos("<>c__DisplayClass1") == 99 &&
        pos("CharacterController_CreationUtils") == 99 && pos("PlayerPrefs") == 99 &&
        pos("InControl.UnityDeviceProfiles.NexusPlayerAndroidUnityProfile") == 99 && pos("GlobalEnums.HeroTransitionState") == 99 &&
        pos("PlayerCleanupCachedData") == 99 &&
        // Libraries' own player classes (Rewired.Player was first on Blasphemous).
        pos("Rewired.Player") == 99 && pos("Photon.Realtime.Player") == 99 &&
        // Skul: a Player among find options, a tutorial's Hero, a demo and an index.
        pos("Characters.Operations.FindOptions.Player") == 99 && pos("Tutorials.Hero") == 99 &&
        pos("TwoDLaserPack.DemoPlayerHealth") == 99 && pos("XInputDotNetPure.PlayerIndex") == 99 &&
        pos("Characters.CharacterStatus") < 99 &&
        // Disco Elysium: the game's own class, not the online service's.
        pos("PlayerCharacterState") < 99 && pos("Epic.OnlineServices.Presence.PresenceInfo") == 99 &&
        pos("Epic.OnlineServices.PlayerDataStorage.PlayerDataStorageInterface") == 99;
    // C++ games (names from RTTI): the engine's prefix, FromSoftware's
    // instances, and no middleware, templates or network classes.
    {
        const std::vector<std::string> cpp = {
            "CS::PlayerIns", "CS::PlayerGameData", "FromNet::FNPlayer", "hkbCharacterData", "idPlayer", "idPlayerProfile",
            "CR4Player", "CPlayer", "PlayerCharacter", "PlayerRegionState", "MoviePlayer", ".?AV?$Foo@VPlayer@@@@",
            "std::vector<Player>", "Frpg2RequestMessage::PlayerStatus", "CS::ChrIns", "UIPlayerHpGauge", "CriMvEasyPlayer",
            "PlayerPuppet", "PlayerClimbInfo", "IsPlayerMovingPrereqState", "icu_64::CharacterIterator",
            "icu_64::StringCharacterIterator", "CharacterIterator"};
        std::vector<std::string> ranked;
        for (size_t index : ce::likelyCppPlayerClasses(cpp, 20)) ranked.push_back(cpp[index]);
        auto at = [&](const char* name) { auto it = std::find(ranked.begin(), ranked.end(), name); return it == ranked.end() ? 99 : int(it - ranked.begin()); };
        const bool cppOk = at("CS::PlayerIns") < at("CS::PlayerGameData") + 2 && at("CS::PlayerIns") < 6 && at("idPlayer") < at("idPlayerProfile") &&
                           at("CPlayer") < 6 && at("CR4Player") < 6 && at("PlayerCharacter") < at("PlayerRegionState") &&
                           at("PlayerCharacter") < at("MoviePlayer") &&
                           at("PlayerPuppet") < at("PlayerClimbInfo") && at("PlayerPuppet") < at("IsPlayerMovingPrereqState") &&
                           at("FromNet::FNPlayer") == 99 && at("hkbCharacterData") == 99 && at(".?AV?$Foo@VPlayer@@@@") == 99 &&
                           at("std::vector<Player>") == 99 && at("Frpg2RequestMessage::PlayerStatus") == 99 &&
                           at("UIPlayerHpGauge") == 99 && at("CriMvEasyPlayer") == 99 && at("CS::ChrIns") == 99 &&
                           // Clair Obscur: ICU's text iterators are not characters.
                           at("icu_64::CharacterIterator") == 99 && at("icu_64::StringCharacterIterator") == 99 &&
                           at("CharacterIterator") == 99;
        printf("  C++ names: PlayerIns, idPlayer, CR4Player and PlayerCharacter, without middleware and network classes: %s\n", cppOk ? "OK" : "FAILED");
        if (!cppOk) for (const auto& name : ranked) printf("    %d %s\n", ce::cppPlayerClassScore(name), name.c_str());
    }
    printf("  Player, PlayerData, PlayerStats and Hero first: %s\n", topOk ? "OK" : "FAILED");
    printf("  controllers and the game manager after them: %s\n", restOk ? "OK" : "FAILED");
    printf("  menus, input, cameras, compiler and library classes left out: %s\n", droppedOk ? "OK" : "FAILED");
}

// The appearance finder: look fields found by name, ranked, read and written
// through a source the test makes over its own memory.
void test_appearance_finder() {
    printf("\n── Test: appearance finder (hair, skin, eyes, body, outfit, colours) ──\n");
    auto part = [](const char* name) -> std::string {
        auto m = ce::lookFieldMatch(name);
        return m ? ce::lookPartName(m->part) : "-";
    };
    const bool fieldsOk = part("hairColor") == "hair" && part("m_SkinTone") == "skin" && part("eyeIndex") == "eyes" &&
                          part("BodyMorphs") == "body" && part("OutfitId") == "outfit" && part("bHasBeard") == "hair" &&
                          part("tint") == "color" && part("blendShapeWeights") == "body" && part("noseWidth") == "face" &&
                          part("_tattooIndex") == "skin" && part("appearancePreset") == "preset";
    const bool vetoOk = part("LookAtTarget") == "-" && part("BaseEyeHeight") == "-" && part("healthBarColor") == "-" &&
                        part("skinWidth") == "-" && part("maxCarryWeight") == "-" && part("jumpHeight") == "-" &&
                        part("cameraFaceOffset") == "-" && part("speed") == "-" && part("height") == "-" &&
                        part("hairAnimSpeed") == "-" && part("faceDirection") == "-";
    printf("  field names: hair, skin, eyes, body, outfit, colour and preset words: %s\n", fieldsOk ? "OK" : "FAILED");
    printf("  camera, interface, physics and timing names left out: %s\n", vetoOk ? "OK" : "FAILED");
    auto cls = [](const char* name) -> std::string {
        auto m = ce::lookClassMatch(name);
        return m ? ce::lookPartName(m->part) : "-";
    };
    const bool classesOk = cls("Game.CharacterAppearance") == "preset" && cls("/Script/Game.BP_HairComponent_C") == "hair" &&
                           cls("UnityEngine.Color") == "-" && cls("/Script/Engine.SkeletalMeshComponent") == "-" &&
                           cls("CustomizationView") == "-" && cls("IAppearance") == "-" && cls("Game.Enemy") == "-" &&
                           cls("Default__BP_HairComponent_C") == "-";
    printf("  class names: the game's look classes, not the engine's, interfaces or views: %s\n", classesOk ? "OK" : "FAILED");

    // Objects in this process: a look class, a stats class with one colour, an enemy.
    struct Appearance { uint64_t header[2]; int32_t hairStyle; float skin[4]; float height; } appearance{};
    struct Stats { uint64_t header[2]; int32_t health; uint8_t eyeColor[4]; uint8_t ueColor[4]; } stats{};
    struct Enemy { uint64_t header[2]; float speed; } enemy{};
    appearance.hairStyle = 3;
    appearance.skin[0] = 0.5f; appearance.skin[1] = 0.25f; appearance.skin[2] = 1; appearance.skin[3] = 1;
    appearance.height = 1.75f;
    stats.health = 100;
    stats.eyeColor[0] = 10; stats.eyeColor[1] = 20; stats.eyeColor[2] = 30; stats.eyeColor[3] = 255;
    stats.ueColor[0] = 1; stats.ueColor[1] = 2; stats.ueColor[2] = 3; stats.ueColor[3] = 4;   // b, g, r, a
    enemy.speed = 4;
    struct Source final : ce::LookSource {
        std::vector<ce::LookClassInfo> list;
        std::map<uintptr_t, uintptr_t> objectOf;
        std::string engine() const override { return "Test"; }
        std::vector<ce::LookClassInfo> classes() override { return list; }
        std::vector<ce::LookObject> objects(const ce::LookClassInfo& c, size_t) override {
            return {{objectOf[c.id], "object"}};
        }
    } source;
    auto field = [](const char* name, int32_t offset, ce::ValueType type, ce::LookShape shape = ce::LookShape::Scalar) {
        ce::LookFieldInfo f; f.name = name; f.offset = offset; f.type = type; f.shape = shape; return f;
    };
    ce::LookClassInfo a; a.name = "Game.CharacterAppearance"; a.id = 1;
    a.fields = {field("hairStyle", offsetof(Appearance, hairStyle), ce::ValueType::Int32),
                field("skin", offsetof(Appearance, skin), ce::ValueType::Float, ce::LookShape::Color),
                field("height", offsetof(Appearance, height), ce::ValueType::Float)};
    ce::LookClassInfo b; b.name = "Game.PlayerStats"; b.id = 2;
    b.fields = {field("health", offsetof(Stats, health), ce::ValueType::Int32),
                field("eyeColor", offsetof(Stats, eyeColor), ce::ValueType::Byte, ce::LookShape::Color32),
                field("BodyColor", offsetof(Stats, ueColor), ce::ValueType::Byte, ce::LookShape::ColorBgra)};
    ce::LookClassInfo c; c.name = "Game.Enemy"; c.id = 3;
    c.fields = {field("speed", offsetof(Enemy, speed), ce::ValueType::Float)};
    source.list = {c, b, a};
    source.objectOf = {{1, reinterpret_cast<uintptr_t>(&appearance)}, {2, reinterpret_cast<uintptr_t>(&stats)},
                       {3, reinterpret_cast<uintptr_t>(&enemy)}};
    const auto ranked = ce::rankLookClasses(source.list);
    const bool rankOk = ranked.size() == 2 && source.list[ranked[0]].name == "Game.CharacterAppearance";
    printf("  classes ranked: the look class first, the enemy left out: %s\n", rankOk ? "OK" : "FAILED");

    ce::os::LinuxProcessHandle self(getpid());
    auto found = ce::findLooks(self, source);
    std::map<std::string, ce::LookField> by;
    for (const auto& f : found) by[f.name] = f;
    const bool foundOk = found.size() == 5 && by.count("hairStyle") && by.count("skin") && by.count("height") &&
                         by.count("eyeColor") && by.count("BodyColor") && !by.count("health") && !by.count("speed") &&
                         by["hairStyle"].value == "3" && by["skin"].value == "(0.5, 0.25, 1, 1)" &&
                         by["eyeColor"].value == "(10, 20, 30, 255)" && by["BodyColor"].value == "(3, 2, 1, 4)" &&
                         by["hairStyle"].part == ce::LookPart::Hair && by["eyeColor"].part == ce::LookPart::Eyes &&
                         by["skin"].address == reinterpret_cast<uintptr_t>(&appearance.skin);
    printf("  live look fields with values: colours of floats, bytes and b, g, r, a; stats and the enemy left out: %s\n",
           foundOk ? "OK" : "FAILED");
    if (!foundOk)
        for (const auto& f : found) printf("    %s %s %s score %d\n", f.name.c_str(), ce::lookPartName(f.part), f.value.c_str(), f.score);
    ce::LookOptions eyes; eyes.part = ce::LookPart::Eyes;
    const auto onlyEyes = ce::findLooks(self, source, eyes);
    printf("  one part only: %s\n", onlyEyes.size() == 1 && onlyEyes[0].name == "eyeColor" ? "OK" : "FAILED");

    // A value behind a reference (a .NET game's NetInt wrapper, found with
    // Stardew Valley's Farmer.hair): the field is where the wrapper keeps it.
    {
        struct NetInt { uint64_t header[2]; int32_t value; } wrapped{}, unused{};
        struct Farmer { uint64_t header; NetInt* hair; NetInt* skin; } farmer{};
        wrapped.value = 12;
        farmer.hair = &wrapped;
        farmer.skin = nullptr;
        (void)unused;
        Source wrappedSource;
        ce::LookClassInfo f; f.name = "Game.FarmerAppearance"; f.id = 1;
        auto hair = field("hair", offsetof(Farmer, hair), ce::ValueType::Int32);
        hair.inner = offsetof(NetInt, value);
        auto skin = field("skin", offsetof(Farmer, skin), ce::ValueType::Int32);
        skin.inner = offsetof(NetInt, value);
        f.fields = {hair, skin};
        wrappedSource.list = {f};
        wrappedSource.objectOf = {{1, reinterpret_cast<uintptr_t>(&farmer)}};
        auto looks = ce::findLooks(self, wrappedSource);
        const bool wrappedOk = looks.size() == 1 && looks[0].name == "hair" && looks[0].value == "12" &&
                               looks[0].address == reinterpret_cast<uintptr_t>(&wrapped.value) &&
                               ce::writeLookValue(self, looks[0], "5").has_value() && wrapped.value == 5;
        printf("  a value behind a reference is read and written where its wrapper keeps it; a null one is left out: %s\n",
               wrappedOk ? "OK" : "FAILED");
    }

    bool writeOk = foundOk;
    if (foundOk) {
        writeOk = ce::writeLookValue(self, by["skin"], "#FF0000").has_value() && appearance.skin[0] == 1.0f &&
                  appearance.skin[1] == 0.0f && appearance.skin[3] == 1.0f &&
                  ce::writeLookValue(self, by["eyeColor"], "(1, 2, 3, 4)").has_value() && stats.eyeColor[2] == 3 &&
                  ce::writeLookValue(self, by["BodyColor"], "#0A141E").has_value() && stats.ueColor[2] == 10 &&
                  stats.ueColor[0] == 30 && stats.ueColor[3] == 255 &&
                  ce::writeLookValue(self, by["hairStyle"], "7").has_value() && appearance.hairStyle == 7 &&
                  !ce::writeLookValue(self, by["skin"], "1, 2").has_value() &&
                  !ce::writeLookValue(self, by["eyeColor"], "1, 2, x, 4").has_value() && stats.eyeColor[0] == 1 &&
                  !ce::writeLookValue(self, by["hairStyle"], "").has_value();
        const auto records = ce::lookRecords(by["BodyColor"]);
        writeOk = writeOk && records.size() == 4 && records[0].address == reinterpret_cast<uintptr_t>(&stats.ueColor[2]) &&
                  records[0].description == "Body: BodyColor (PlayerStats).r" && ce::lookRecords(by["hairStyle"]).size() == 1;
    }
    printf("  edits: numbers, #RRGGBB, components; nothing written when a component is wrong; records per component: %s\n",
           writeOk ? "OK" : "FAILED");

    // IL2CPP from the game's files: plain fields, enums by their width, colours.
    ce::Il2CppBinaryLayout layout;
    layout.ok = true;
    auto il = [](const char* name, int32_t offset, uint8_t type, const char* typeName, bool isStatic = false) {
        ce::Il2CppResolvedField f; f.name = name; f.offset = offset; f.typeEnum = type; f.typeName = typeName; f.isStatic = isStatic;
        return f;
    };
    ce::Il2CppClassLayout hairEnum; hairEnum.namespaceName = "Game"; hairEnum.name = "HairStyle";
    hairEnum.fields = {il("value__", 0x10, 0x05, "System.Byte")};
    ce::Il2CppClassLayout look; look.namespaceName = "Game"; look.name = "CharacterAppearance";
    look.fields = {il("style", 0x10, 0x11, "Game.HairStyle"), il("skin", 0x14, 0x11, "UnityEngine.Color"),
                   il("eyes", 0x24, 0x11, "UnityEngine.Color32"), il("mesh", 0x28, 0x12, "UnityEngine.Mesh"),
                   il("Default", 0, 0x12, "Game.CharacterAppearance", true), il("pos", 0x30, 0x11, "UnityEngine.Vector3"),
                   il("odd", 0x40, 0x11, "Game.Unknown")};
    ce::Il2CppClassLayout color; color.namespaceName = "UnityEngine"; color.name = "Color";
    color.fields = {il("r", 0x10, 0x0c, "System.Single")};
    layout.classes = {hairEnum, look, color};
    auto il2cpp = ce::il2cppLookSource(self, layout);
    const auto ilClasses = il2cpp->classes();
    const bool ilOk = ilClasses.size() == 1 && ilClasses[0].name == "Game.CharacterAppearance" && ilClasses[0].fields.size() == 4 &&
                      ilClasses[0].fields[0].type == ce::ValueType::Byte && ilClasses[0].fields[1].shape == ce::LookShape::Color &&
                      ilClasses[0].fields[2].shape == ce::LookShape::Color32 && ilClasses[0].fields[3].shape == ce::LookShape::Vector &&
                      il2cpp->engine() == "Unity IL2CPP";
    printf("  IL2CPP classes: enums by width, Color, Color32, Vector3; references, statics and enums themselves left out: %s\n",
           ilOk ? "OK" : "FAILED");

    // Managed runtimes' field type codes (Mono, CoreCLR): numbers, and a
    // value type only when its name says colour (floats for Unity, bytes for XNA).
    {
        ce::LookFieldInfo f1, f2, f3, f4;
        const bool managedOk = ce::managedLookField(0x08, "hairStyle", 0x10, f1) && f1.type == ce::ValueType::Int32 &&
                               ce::managedLookField(0x11, "skinColor", 0x18, f2) && f2.shape == ce::LookShape::Color &&
                               ce::managedLookField(0x11, "hairColor", 0x18, f3, true) && f3.shape == ce::LookShape::Color32 &&
                               !ce::managedLookField(0x11, "position", 0x18, f4) && !ce::managedLookField(0x12, "mesh", 0x20, f4) &&
                               !ce::managedLookField(0x08, "hairStyle", 0, f4);
        printf("  managed field types: numbers, colours by name, references left out: %s\n", managedOk ? "OK" : "FAILED");
    }

    // The agent tools: this test is neither Unity nor Unreal, so the finder says so.
    auto args = [](const std::string& text) { ce::json::Value v; ce::json::parse(text, v); return v; };
    ce::AgentSession session;
    session.call("attach", args("{\"target\":\"" + std::to_string(getpid()) + "\"}"));
    auto none = session.call("find_appearance", args("{}"));
    auto badPart = session.call("find_appearance", args("{\"part\":\"tail\"}"));
    auto early = session.call("set_appearance", args("{\"index\":0,\"value\":\"1\"}"));
    const auto* error = none.content.get("error");
    const bool agentOk = none.isError && error && error->stringValue.find("found none of them") != std::string::npos &&
                         badPart.isError && early.isError && ce::AgentChat::needsApproval("set_appearance", args("{}")) &&
                         !ce::AgentChat::needsApproval("find_appearance", args("{}"));
    printf("  agent tools find_appearance and set_appearance (asked first in the assistant): %s\n", agentOk ? "OK" : "FAILED");
    if (!agentOk) printf("    %s\n", ce::json::dump(none.content).substr(0, 300).c_str());
}

// "Change the look, Wolf CE spots what changed": a colour and an index that
// change with the look, a counter that changes on its own.
void test_look_changes() {
    printf("\n── Test: spotting what changed with the look ──\n");
    // The guesses alone: a colour of four floats, a slider, an index, a byte.
    {
        float before[8] = {0.2f, 0.3f, 0.4f, 1.0f, 0.5f, 0, 0, 0}, after[8] = {0.8f, 0.3f, 0.4f, 1.0f, 0.75f, 0, 0, 0};
        uint32_t ib = 3, ia = 7;
        std::memcpy(&before[5], &ib, 4); std::memcpy(&after[5], &ia, 4);
        uint32_t big = 0x41414141, big2 = 0x41424141;   // not a slider or an index: a byte
        std::memcpy(&before[6], &big, 4); std::memcpy(&after[6], &big2, 4);
        const uint32_t high = 0xFFFFFFFF;   // with it the 8-byte word is no pointer
        std::memcpy(&before[7], &high, 4); std::memcpy(&after[7], &high, 4);
        std::vector<size_t> offsets;
        auto* a = reinterpret_cast<const uint8_t*>(before);
        auto* b = reinterpret_cast<const uint8_t*>(after);
        for (size_t i = 0; i < sizeof before; ++i) if (a[i] != b[i]) offsets.push_back(i);
        const auto guesses = ce::guessLookPlaces(0x1000, a, b, sizeof before, offsets);
        const bool ok = guesses.size() == 4 && guesses[0].shape == ce::LookShape::Color && guesses[0].address == 0x1000 &&
                        guesses[1].type == ce::ValueType::Float && guesses[1].address == 0x1010 &&
                        guesses[2].type == ce::ValueType::Int32 && guesses[2].address == 0x1014 &&
                        guesses[3].type == ce::ValueType::Byte && guesses[3].address == 0x101a;
        // A pointer that moved is not the look.
        uint64_t p1 = 0x7f0012345000, p2 = 0x7f0012346000;
        std::vector<size_t> changedPointer = {1};
        const bool pointer = ce::guessLookPlaces(0x2000, reinterpret_cast<const uint8_t*>(&p1),
                                                 reinterpret_cast<const uint8_t*>(&p2), 8, changedPointer).empty();
        printf("  guesses: a colour, a slider, an index and a byte; a moved pointer left out: %s\n", ok && pointer ? "OK" : "FAILED");
    }
    // The game: a child that changes its look or only a counter on command.
    struct Look { float color[4]; int32_t hair; uint32_t pad; double counter; };
    static Look look{};
    look.color[0] = 0.2f; look.color[1] = 0.3f; look.color[2] = 0.4f; look.color[3] = 1;
    look.hair = 3;
    int commands[2], acks[2];
    bool ok = false, colour = false, hair = false, counter = false;
    if (pipe(commands) == 0 && pipe(acks) == 0) {
        const pid_t child = fork();
        if (child == 0) {
            close(commands[1]); close(acks[0]);
            char c;
            while (read(commands[0], &c, 1) == 1) {
                if (c == 'c') { look.color[0] = 0.9f; look.hair = 5; }
                if (c == 'b') { look.color[0] = 0.2f; look.hair = 3; }
                look.counter += 1;
                asm volatile("" : : "r"(&look) : "memory");
                if (write(acks[1], &c, 1) != 1) break;
            }
            _exit(0);
        }
        close(commands[0]); close(acks[1]);
        auto step = [&](char c) { char r; return write(commands[1], &c, 1) == 1 && read(acks[0], &r, 1) == 1; };
        ce::os::LinuxProcessHandle game(child);
        // Under a sanitizer this test's own memory, which the child shares,
        // is past the default 1 GiB: a snapshot cut there says so, and the
        // one used here holds all of it.
        ce::LookChangeFinder small(game, 4096);
        const bool smallStarted = small.start().has_value();
        const bool smallCut = small.snapshotCut();
        const auto smallChanged = small.changed();
        const bool cutSaid = smallStarted && smallCut && smallChanged && *smallChanged == 0 &&
                             small.nextStep().find("more memory than was compared") != std::string::npos;
        if (!cutSaid)
            printf("    small: started %d cut %d changed %s: %s\n", smallStarted, smallCut,
                   smallChanged ? std::to_string(*smallChanged).c_str() : smallChanged.error().c_str(), small.nextStep().c_str());
        ce::LookChangeFinder finder(game, uint64_t(8) << 30);
        const auto startResult = finder.start();
        const std::string startError = startResult ? "" : startResult.error();
        const bool started = startResult.has_value() && finder.started();
        step('q');
        auto learned = finder.unchanged();
        step('c');
        auto first = finder.changed();
        step('q');
        auto quiet = finder.unchanged();
        step('b');
        auto back = finder.changedBack();
        const auto list = finder.candidates(5000);
        for (const auto& c : list) {
            if (c.field.address == reinterpret_cast<uintptr_t>(look.color) && c.field.shape == ce::LookShape::Color &&
                c.first == "(0.2, 0.3, 0.4, 1)" && c.field.value == "(0.2, 0.3, 0.4, 1)")
                colour = true;
            if (c.field.address == reinterpret_cast<uintptr_t>(&look.hair) && c.field.type == ce::ValueType::Int32) hair = true;
            if (c.field.address >= reinterpret_cast<uintptr_t>(&look.counter) &&
                c.field.address < reinterpret_cast<uintptr_t>(&look.counter) + 8)
                counter = true;
        }
        ok = cutSaid && !finder.snapshotCut() && started && learned && first && *first > 0 && quiet && back && colour && hair && !counter &&
             !list.empty() && list.front().field.shape != ce::LookShape::Scalar;
        if (!ok) {
            printf("    look at %p, cut said %d\n", static_cast<void*>(&look), cutSaid);
        }
        if (!ok)
            printf("    started %d (%s) learned %s first %s\n", started, startError.c_str(),
                   learned ? "yes" : learned.error().c_str(), first ? "yes" : first.error().c_str());
        if (!ok)
            printf("    first %zu quiet %zu back %zu colour %d hair %d counter %d (%zu left)\n", first ? *first : 0,
                   quiet ? *quiet : 0, back ? *back : 0, colour, hair, counter, finder.count());
        close(commands[1]);
        waitpid(child, nullptr, 0);
        close(acks[0]);
    }
    printf("  in another process: the colour and the hair index kept, the counter dropped, colours first: %s\n",
           ok ? "OK" : "FAILED");
    ce::os::LinuxProcessHandle self(getpid());
    {
        auto args = [](const std::string& text) { ce::json::Value v; ce::json::parse(text, v); return v; };
        ce::AgentSession session;
        session.call("attach", args("{\"target\":\"" + std::to_string(getpid()) + "\"}"));
        auto early = session.call("spot_look_change", args("{\"action\":\"back\"}"));
        auto bad = session.call("spot_look_change", args("{\"action\":\"jump\"}"));
        printf("  agent tool spot_look_change refuses steps out of order: %s\n", early.isError && bad.isError ? "OK" : "FAILED");
    }
    ce::LookChangeFinder fresh(self);
    const bool order = !fresh.changed() && !fresh.changedBack() && !fresh.nextStep().empty();
    printf("  steps out of order are refused: %s\n", order ? "OK" : "FAILED");
}

// Game profiles: the built-in ones, the shared file format, the user's
// folder, and their looks as hints for the appearance finder.
void test_game_profiles() {
    printf("\n── Test: game profiles ──\n");
    const auto& builtin = ce::builtinGameProfiles();
    bool allUntested = builtin.size() == 32;
    for (const auto& p : builtin) allUntested = allUntested && !p.tested() && !p.executables.empty() && !p.whereToChange.empty();
    printf("  32 built-in profiles, all marked untested, each with its executables: %s\n", allUntested ? "OK" : "FAILED");
    const auto* elden = ce::matchGameProfile(builtin, "/games/ELDEN RING/Game/ELDENRING.EXE");
    const auto* stardew = ce::matchGameProfile(builtin, "Stardew Valley");
    const bool matchOk = elden && elden->id == "elden-ring" && elden->hasAntiCheat() &&
                         ce::antiCheatWarning(*elden).find("does not work around anti-cheat") != std::string::npos &&
                         stardew && !stardew->hasAntiCheat() && ce::antiCheatWarning(*stardew).empty() &&
                         !ce::matchGameProfile(builtin, "bash") && !ce::matchGameProfile(builtin, "");
    printf("  matched by executable in any case; anti-cheat warned about: %s\n", matchOk ? "OK" : "FAILED");

    ce::GameProfile own;
    own.name = "Wolf's Night";
    own.engine = "Unity IL2CPP";
    own.executables = {"wolfsnight.x86_64"};
    own.steamIds = {12345};
    own.whereToChange = "The wardrobe.";
    own.finder = "names";
    own.looks = {{"hair", "Hair colour", "Appearance", "m_val", ""}};
    own.tools = {{"BepInEx", "loader", ""}};
    auto again = ce::parseGameProfile(ce::writeGameProfile(own));
    const bool roundTrip = again && again->id == "wolfs-night" && again->name == own.name && again->executables == own.executables &&
                           again->steamIds == own.steamIds && again->finder == "names" && again->looks.size() == 1 &&
                           again->looks[0].field == "m_val" && again->tools.size() == 1 && !again->tested();
    const bool refused = !ce::parseGameProfile("[]") && !ce::parseGameProfile("{\"format\":\"other\",\"name\":\"x\"}") &&
                         !ce::parseGameProfile("{\"format\":\"wolfce-game-profile\",\"version\":2,\"name\":\"x\"}") &&
                         !ce::parseGameProfile("{\"format\":\"wolfce-game-profile\"}") &&
                         !ce::parseGameProfile(std::string(ce::kMaxProfileBytes + 1, ' '));
    printf("  written and read back; other files, newer versions and huge files refused: %s\n", roundTrip && refused ? "OK" : "FAILED");

    ce::GameProfile merged = own;
    ce::mergeProfileLooks(merged, {{"eyes", "Eye", "Appearance", "m_val", ""}, {"skin", "Skin", "Appearance", "tone", ""}});
    const bool mergeOk = merged.looks.size() == 2 && merged.looks[0].part == "eyes";
    char dir[] = "/tmp/wolfce-profiles-XXXXXX";
    bool folderOk = false;
    if (mkdtemp(dir)) {
        ce::GameProfile tested = *elden;
        tested.status = "tested";
        auto saved = ce::saveGameProfile(dir, tested);
        { std::ofstream bad(std::string(dir) + "/broken.json"); bad << "{"; }
        std::vector<std::string> problems;
        const auto all = ce::allGameProfiles(dir, &problems);
        const auto* found = ce::matchGameProfile(all, "eldenring.exe");
        folderOk = saved && all.size() == 32 && found && found->tested() && problems.size() == 1 &&
                   problems[0].find("broken.json") != std::string::npos;
        std::filesystem::remove_all(dir);
    }
    printf("  looks merged; the user's folder replaces a built-in by id, a broken file reported: %s\n",
           mergeOk && folderOk ? "OK" : "FAILED");

    // A profile's look found although its name says nothing.
    struct Obj { uint64_t header[2]; int32_t val; } obj{{0, 0}, 4};
    struct Source final : ce::LookSource {
        uintptr_t object = 0;
        std::string engine() const override { return "Test"; }
        std::vector<ce::LookClassInfo> classes() override {
            ce::LookClassInfo cls; cls.name = "Game.Appearance"; cls.id = 1;
            ce::LookFieldInfo f; f.name = "m_val"; f.offset = offsetof(Obj, val); f.type = ce::ValueType::Int32;
            cls.fields = {f};
            ce::LookClassInfo other; other.name = "Game.Inventory"; other.id = 2; other.fields = {f};
            return {other, cls};
        }
        std::vector<ce::LookObject> objects(const ce::LookClassInfo&, size_t) override { return {{object, ""}}; }
    } source;
    source.object = reinterpret_cast<uintptr_t>(&obj);
    ce::os::LinuxProcessHandle self(getpid());
    ce::LookOptions options;
    options.hints = ce::profileHints(own);
    const auto hinted = ce::findLooks(self, source, options);
    const bool hintOk = hinted.size() == 1 && hinted[0].name == "m_val" && hinted[0].part == ce::LookPart::Hair &&
                        hinted[0].value == "4" && ce::findLooks(self, source).size() == 1 &&
                        ce::profileLookOf(hinted[0]).className == "Appearance";
    printf("  a profile's look searched first and listed by its field name: %s\n", hintOk ? "OK" : "FAILED");
    {
        // A new profile from the names of a game's files.
        namespace fs = std::filesystem;
        const fs::path root = fs::temp_directory_path() / ("wolfce_folders_" + std::to_string(getpid()));
        fs::remove_all(root);
        auto file = [&](const std::string& relative, size_t bytes = 1) {
            fs::create_directories((root / relative).parent_path());
            std::ofstream f(root / relative, std::ios::binary);
            f << std::string(bytes, 'x');
        };
        // Unreal: the -Shipping program under Binaries, a starter at the top, anti-cheat beside the project.
        file("Lies/LOP.exe"); file("Lies/LiesofP/Binaries/Win64/LOP-Win64-Shipping.exe", 4000);
        file("Lies/LiesofP/Binaries/Win64/CrashReportClient.exe"); file("Lies/EasyAntiCheat/settings.json");
        // Unity IL2CPP beside its program.
        file("Vamp/VampireSurvivors.exe"); file("Vamp/UnityPlayer.dll"); file("Vamp/GameAssembly.dll"); file("Vamp/UnityCrashHandler64.exe");
        // The game's program one level down, a Unity extra next to it in another folder (Elden Ring).
        file("ELDEN RING/Game/eldenring.exe", 5000); file("ELDEN RING/Game/start_protected_game.exe");
        file("ELDEN RING/Game/EasyAntiCheat/x.bin"); file("ELDEN RING/AdvGuide/Guide.exe"); file("ELDEN RING/AdvGuide/UnityPlayer.dll");
        // Godot: <name>.pck beside <name>.exe; another engine's sound .pck is not Godot.
        file("Until/UntilThen.exe"); file("Until/UntilThen.pck"); file("Doom/Doom.exe"); file("Doom/base/sound.pck");
        // More data files than the cap before the program's name comes up.
        for (int i = 0; i < 60; ++i) file("Big/a_data/chunk" + std::to_string(i) + ".bin");
        file("Big/zz.exe");
        // An Unreal program that says its version, and one that says another product's.
        auto program = [&](const std::string& relative, const std::vector<std::pair<std::string, std::string>>& strings) {
            fs::create_directories((root / relative).parent_path());
            const auto bytes = testPeWithVersion(strings);
            std::ofstream f(root / relative, std::ios::binary);
            f.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
        };
        program("Five/Game/Binaries/Win64/Game-Win64-Shipping.exe", {{"ProductVersion", "++UE5+Release-5.1-CL-0"}});
        program("Odd/Game/Binaries/Win64/Odd-Win64-Shipping.exe", {{"ProductName", "Odd"}, {"ProductVersion", "275957"}});
        const bool versions = ce::gameFolderFacts((root / "Five").string()).engine == "Unreal Engine 5.1" &&
                              ce::gameFolderFacts((root / "Five").string()).finder == "names" &&
                              ce::gameFolderFacts((root / "Odd").string()).engine == "Unreal Engine";
        printf("  an Unreal game's program names the engine's version: %s\n", versions ? "OK" : "FAILED");
        // Unreal linked into one program at the top (Ace Combat 7); a pak folder alone is not Unreal.
        file("Ace/Ace7Game.exe"); file("Ace/Engine/Config/x.ini"); file("Ace/Game/Content/Paks/a.pak");
        file("NotUe/Game.exe"); file("NotUe/Data/Content/Paks/a.pak");
        // The Ruby-based RPG Makers, by their archive.
        file("Ruby/Game.exe"); file("Ruby/Game.rgss3a"); file("Ruby/Launcher.exe");
        // Source, Source 2, Frostbite and the Chrome Engine by their engine files.
        file("Portal/hl2_linux"); file("Portal/bin/engine.so"); file("Portal/portal/gameinfo.txt");
        file("Dota/game/bin/win64/dota2.exe"); file("Dota/game/bin/win64/engine2.dll");
        file("Space/Dead Space.exe"); file("Space/Data/layout.toc");
        file("Dying/DyingLightGame.exe"); file("Dying/engine_x64_rwdi.dll");
        file("NotSource/Game.exe"); file("NotSource/engine.dll");
        // Programs that come with a game and are not it.
        file("Extras/bg3.exe", 900); file("Extras/DriverVersionChecker.exe"); file("Extras/testapp2.exe");
        file("Extras/replication-server.exe"); file("Extras/Game Digital Artbook & Soundtrack.exe"); file("Extras/d3dconfig.exe");
        // REDengine 4 by its compiled scripts; the profile says where the class names are.
        file("Cyber/bin/x64/Cyberpunk2077.exe", 900); file("Cyber/r6/cache/final.redscripts");
        const bool red4 = ce::gameFolderFacts((root / "Cyber").string()).engine == "REDengine 4" &&
                          ce::profileFromFolder((root / "Cyber").string(), "").notes.front().find("redscripts") != std::string::npos;
        printf("  REDengine 4 by its script bundle, with a note where its class names are: %s\n", red4 ? "OK" : "FAILED");
        const bool extras = ce::gameFolderFacts((root / "Extras").string()).executables == std::vector<std::string>{"bg3.exe"};
        printf("  driver checkers, test programs and extras are not listed as the game: %s\n", extras ? "OK" : "FAILED");
        const bool layouts = ce::gameFolderFacts((root / "Ace").string()).engine == "Unreal Engine" &&
                             ce::gameFolderFacts((root / "NotUe").string()).engine.empty() &&
                             ce::gameFolderFacts((root / "Ruby").string()).engine == "RPG Maker VX Ace";
        printf("  Unreal in one program at the top, and RPG Maker VX Ace by its archive: %s\n", layouts ? "OK" : "FAILED");
        const bool moreEngines = ce::gameFolderFacts((root / "Portal").string()).engine == "Source" &&
                                 ce::gameFolderFacts((root / "Dota").string()).engine == "Source 2" &&
                                 ce::gameFolderFacts((root / "Space").string()).engine == "Frostbite" &&
                                 ce::gameFolderFacts((root / "Dying").string()).engine == "Chrome Engine" &&
                                 ce::gameFolderFacts((root / "NotSource").string()).engine.empty();
        printf("  Source, Source 2, Frostbite and the Chrome Engine by their engine files: %s\n", moreEngines ? "OK" : "FAILED");
        const auto lies = ce::gameFolderFacts((root / "Lies").string());
        const auto vamp = ce::gameFolderFacts((root / "Vamp").string());
        const auto elden = ce::gameFolderFacts((root / "ELDEN RING").string());
        const auto until = ce::gameFolderFacts((root / "Until").string());
        const auto doom = ce::gameFolderFacts((root / "Doom").string());
        const auto big = ce::gameFolderFacts((root / "Big").string());
        const bool engines = lies.engine == "Unreal Engine" && lies.finder == "names" && vamp.engine == "Unity (IL2CPP)" &&
                             elden.engine.empty() && elden.finder == "changes" && until.engine == "Godot" && doom.engine.empty();
        const bool programs = !lies.executables.empty() && lies.executables.front() == "LOP-Win64-Shipping.exe" &&
                              vamp.executables == std::vector<std::string>{"VampireSurvivors.exe"} &&
                              !elden.executables.empty() && elden.executables.front() == "eldenring.exe" &&
                              big.executables == std::vector<std::string>{"zz.exe"};
        const bool guards = lies.antiCheat == "Easy Anti-Cheat" && elden.antiCheat == "Easy Anti-Cheat" && vamp.antiCheat.empty();
        printf("  a game's folder names its engine, its own program and an installed anti-cheat: %s\n",
               engines && programs && guards ? "OK" : "FAILED");
        // The engine by the class names in a C++ game's program.
        {
            std::vector<std::string> from(60, "DLRF::DLRuntimeClass"), id(60, "idDeclEntityDef"), plain(250, "Game::Thing");
            from.push_back("CS::PlayerIns"); id.push_back("idPlayer");
            printf("  class names tell the engine of a C++ game: %s\n",
                   ce::engineFromCppClassNames(from) == "FromSoftware engine" && ce::engineFromCppClassNames(id) == "id Tech" &&
                   ce::engineFromCppClassNames({"CR4Player", "CActor"}) == "REDengine 3" &&
                   ce::engineFromCppClassNames({"TESForm", "PlayerCharacter", "Actor"}) == "Creation Engine" &&
                   ce::engineFromCppClassNames({"RTTIRefObject", "RTTIObject", "Player"}) == "Decima" &&
                   ce::engineFromCppClassNames(plain) == "C++ (class names in the program)" &&
                   ce::engineFromCppClassNames({"TESForm"}).empty() && ce::engineFromCppClassNames({}).empty() ? "OK" : "FAILED");
        }
        const auto made = ce::profileFromFolder((root / "ELDEN RING").string(), "", 1245620);
        const auto again = ce::parseGameProfile(ce::writeGameProfile(made));
        printf("  the profile made from it is untested, warns of the anti-cheat and reads back: %s\n",
               made.id == "elden-ring" && !made.tested() && made.hasAntiCheat() && !made.offline.empty() &&
               made.steamIds == std::vector<uint32_t>{1245620} && again && again->executables == made.executables ? "OK" : "FAILED");
        printf("  the game's folder from its program's path: %s\n",
               ce::gameFolderOf("/lib/steamapps/common/Lies of P/LiesofP/Binaries/Win64/LOP-Win64-Shipping.exe") == "/lib/steamapps/common/Lies of P" &&
               ce::gameFolderOf("/games/Thing/Proj/Binaries/Win64/Thing-Win64-Shipping.exe") == "/games/Thing" &&
               ce::gameFolderOf("/games/Plain/plain.exe") == "/games/Plain" ? "OK" : "FAILED");
        // A picture of a game outside Steam, from its own files.
        file("Port/out/bb-probe"); file("Port/out/bloodborne.ico"); file("Port/out/notes.txt");
        file("Dump/sce_sys/icon0.png"); file("Dump/pic.png");
        file("Unity/Game.x86_64"); file("Unity/Game_Data/Resources/UnityPlayer.png");
        file("Art/a.png"); file("Art/b.png"); file("Art/c.png"); file("Art/d.ico"); file("Art/tool");
        const std::string port = (root / "Port/out").string(), dump = (root / "Dump").string();
        printf("  a game's picture among its files: a console dump's icon, the one icon beside the program, Unity's: %s\n",
               ce::gameFolderPicture({port}, "bb-probe") == port + "/bloodborne.ico" &&
               ce::gameFolderPicture({port, dump}, "bb-probe") == port + "/bloodborne.ico" &&
               ce::gameFolderPicture({dump, port}, "bb-probe") == dump + "/sce_sys/icon0.png" &&
               ce::gameFolderPicture({(root / "Unity").string()}, "Game.x86_64") == (root / "Unity/Game_Data/Resources/UnityPlayer.png").string() &&
               ce::gameFolderPicture({(root / "Art").string()}, "tool").empty() &&
               ce::gameFolderPicture({(root / "missing").string()}, "x").empty() ? "OK" : "FAILED");
        fs::remove_all(root);
    }
}

// The modding guide, and IPS and BPS ROM patches applied to a copy.
void test_rom_patches_and_guide() {
    printf("\n── Test: modding guide and ROM patches ──\n");
    const std::string guide = ce::moddingGuideMarkdown();
    bool guideOk = ce::moddingGuide().size() >= 8 && guide.find("BepInEx") != std::string::npos &&
                   guide.find("MelonLoader") != std::string::npos && guide.find("UE4SS") != std::string::npos &&
                   guide.find("Dolphin") != std::string::npos && guide.find("BPS") != std::string::npos &&
                   guide.find("\xE2\x80\x94") == std::string::npos && guide.find("\xE2\x80\x93") == std::string::npos;
    const auto* unity = ce::guideSectionForEngine("Unity (Mono)");
    const auto* unreal = ce::guideSectionForEngine("Unreal Engine 4");
    guideOk = guideOk && unity && unity->id == "unity" && unreal && unreal->id == "unreal" &&
              ce::guideSectionForEngine(".NET (MonoGame)") && !ce::guideSectionForEngine("FromSoftware engine");
    printf("  the guide: loaders, assets, texture packs, patches; a section per engine; no dashes: %s\n", guideOk ? "OK" : "FAILED");
    {
        auto args = [](const std::string& text) { ce::json::Value v; ce::json::parse(text, v); return v; };
        ce::AgentSession session;
        auto list = session.call("modding_guide", args("{}"));
        auto unreal = session.call("modding_guide", args("{\"section\":\"Unreal Engine 5\"}"));
        auto none = session.call("modding_guide", args("{\"section\":\"nope\"}"));
        const auto* text = unreal.content.get("text");
        const bool agentOk = !list.isError && list.content.get("sections") && !unreal.isError && text &&
                             text->stringValue.find("UE4SS") != std::string::npos && none.isError;
        printf("  agent tool modding_guide, without a game attached: %s\n", agentOk ? "OK" : "FAILED");
    }

    std::vector<uint8_t> rom(32);
    for (size_t i = 0; i < rom.size(); ++i) rom[i] = static_cast<uint8_t>(i);
    auto bytes = [](std::initializer_list<int> list) { std::vector<uint8_t> v; for (int b : list) v.push_back(static_cast<uint8_t>(b)); return v; };
    auto ipsOf = [&](std::vector<uint8_t> body, bool eof = true) {
        std::vector<uint8_t> out = {'P', 'A', 'T', 'C', 'H'};
        out.insert(out.end(), body.begin(), body.end());
        if (eof) { out.push_back('E'); out.push_back('O'); out.push_back('F'); }
        return out;
    };
    // A record at 2 (3 bytes), a run of five 0x7a at 0x28 (past the end: the ROM grows).
    auto ips = ipsOf(bytes({0, 0, 2, 0, 3, 'a', 'b', 'c', 0, 0, 0x28, 0, 0, 0, 5, 0x7a}));
    auto applied = ce::applyRomPatch(rom, ips);
    const bool ipsOk = applied && applied->format == ce::RomPatchFormat::Ips && applied->data.size() == 0x2d &&
                       applied->data[2] == 'a' && applied->data[4] == 'c' && applied->data[5] == 5 &&
                       applied->data[0x28] == 0x7a && applied->data[0x2c] == 0x7a && applied->data[0x20] == 0;
    auto truncated = ipsOf(bytes({0, 0, 0, 0, 1, 9}));
    truncated.insert(truncated.end(), {0, 0, 0x10});
    auto cut = ce::applyRomPatch(rom, truncated);
    const bool ipsEdges = cut && cut->data.size() == 0x10 && cut->data[0] == 9 &&
                          !ce::applyRomPatch(rom, ipsOf(bytes({0, 0, 2, 0, 9, 'a'}), false)) &&
                          !ce::applyRomPatch(rom, ipsOf(bytes({0, 0, 2}), false)) && !ce::applyRomPatch(rom, bytes({'n', 'o'}));
    printf("  IPS: records, runs, growing and truncating; cut-short patches refused: %s\n", ipsOk && ipsEdges ? "OK" : "FAILED");

    // BPS: SourceRead 4, TargetRead "XY", SourceCopy 3 from 10, TargetCopy 6 from 7 (overlapping what it writes).
    auto num = [](std::vector<uint8_t>& out, uint64_t v) {
        for (;;) {
            const uint8_t x = v & 0x7f;
            v >>= 7;
            if (v == 0) { out.push_back(0x80 | x); return; }
            out.push_back(x);
            --v;
        }
    };
    std::vector<uint8_t> target = {0, 1, 2, 3, 'X', 'Y', 10, 11, 12, 11, 12, 11, 12, 11, 12};
    auto bpsFor = [&](const std::vector<uint8_t>& source, bool damage) {
        std::vector<uint8_t> p = {'B', 'P', 'S', '1'};
        num(p, source.size()); num(p, target.size()); num(p, 0);
        num(p, (3u << 2) | 0);                                   // SourceRead 4
        num(p, (1u << 2) | 1); p.push_back('X'); p.push_back('Y');   // TargetRead 2
        num(p, (2u << 2) | 2); num(p, 10u << 1);                 // SourceCopy 3 from +10
        num(p, (5u << 2) | 3); num(p, 7u << 1);                  // TargetCopy 6 from +7
        auto put = [&](uint32_t v) { for (int i = 0; i < 4; ++i) p.push_back(static_cast<uint8_t>(v >> (8 * i))); };
        put(ce::crc32Of(source.data(), source.size()));
        put(ce::crc32Of(target.data(), target.size()));
        put(ce::crc32Of(p.data(), p.size()));
        if (damage) p[6] ^= 1;
        return p;
    };
    auto bps = ce::applyRomPatch(rom, bpsFor(rom, false));
    auto other = rom; other[0] = 0xff;
    const bool bpsOk = bps && bps->format == ce::RomPatchFormat::Bps && bps->data == target &&
                       !ce::applyRomPatch(other, bpsFor(rom, false)) &&
                       ce::applyRomPatch(rom, bpsFor(rom, false), true).has_value() &&
                       !ce::applyRomPatch(rom, bpsFor(rom, true)) && ce::crc32Of(reinterpret_cast<const uint8_t*>("123456789"), 9) == 0xCBF43926u;
    printf("  BPS: every action, checksums of the source, result and patch: %s\n", bpsOk ? "OK" : "FAILED");

    char dir[] = "/tmp/wolfce-rompatch-XXXXXX";
    bool filesOk = false;
    if (mkdtemp(dir)) {
        const std::string romPath = std::string(dir) + "/game.sfc", patchPath = std::string(dir) + "/game.ips",
                          outPath = std::string(dir) + "/game-patched.sfc";
        { std::ofstream f(romPath, std::ios::binary); f.write(reinterpret_cast<const char*>(rom.data()), rom.size()); }
        { std::ofstream f(patchPath, std::ios::binary); f.write(reinterpret_cast<const char*>(ips.data()), ips.size()); }
        auto done = ce::applyRomPatchFiles(romPath, patchPath, outPath);
        std::ifstream in(romPath, std::ios::binary);
        std::vector<uint8_t> still((std::istreambuf_iterator<char>(in)), {});
        filesOk = done && std::filesystem::file_size(outPath) == 0x2d && still == rom &&
                  !ce::applyRomPatchFiles(romPath, patchPath, romPath);
        std::filesystem::remove_all(dir);
    }
    printf("  files: a patched copy written, the original untouched and never overwritten: %s\n", filesOk ? "OK" : "FAILED");
}

// The emulators of consoles that need a BIOS: recognized by their
// executable, and the yuzu family's DRAM found in its HostMemory view (the
// rest are checked on the emulators themselves, tools/check-bios-emulators.sh).
void test_bios_emulators() {
    printf("\n── Test: BIOS emulators recognized, Switch DRAM from shared memory ──\n");
    auto console = [](const char* exe) -> std::string {
        auto e = ce::os::biosEmulatorOf(exe);
        return e ? std::string(e->console) : "-";
    };
    const bool names = console("/opt/duckstation/duckstation-qt") == "PlayStation" && console("pcsx2-qt") == "PlayStation 2" &&
                       console("rpcs3") == "PlayStation 3" && console("dolphin-emu") == "GameCube / Wii" &&
                       console("Cemu") == "Wii U" && console("xemu") == "Xbox" && console("azahar") == "Nintendo 3DS" &&
                       console("eden") == "Nintendo Switch" && console("citron") == "Nintendo Switch" &&
                       console("retroarch") == "-" && console("") == "-" && console("bash") == "-";
    printf("  emulators by executable, other programs not: %s\n", names ? "OK" : "FAILED");

    std::vector<uint8_t> dram(4096, 0);
    ce::MemoryRegion view; view.base = 0x40000000; view.size = 1ull << 30; view.protection = ce::MemProt::ReadWrite;
    view.path = "/memfd:HostMemory (deleted)"; view.fileOffset = 0;
    ce::MemoryRegion other = view; other.base = 0x90000000; other.fileOffset = 0x1000;   // another view, not from the start
    ce::ModuleInfo exe; exe.name = "eden"; exe.path = "/tmp/AppDir/shared/bin/eden";
    FakeProcessHandle eden({{view, dram}, {other, dram}}, {exe});
    bool recognized = false;
    std::string why;
    auto found = ce::os::findBiosEmulatorRam(eden, recognized, why);
    const bool switchOk = recognized && found.size() == 1 && found[0].hostBase == 0x40000000 && found[0].consoleBase == 0x80000000 &&
                          found[0].console == "Nintendo Switch" && found[0].region == "DRAM";
    // Azahar: FCRAM is the anonymous mapping one page longer than 256 MiB,
    // after malloc's 16-byte header.
    ce::MemoryRegion fcram; fcram.base = 0x50000000; fcram.size = (256u << 20) + 0x1000; fcram.protection = ce::MemProt::ReadWrite;
    ce::MemoryRegion heap = fcram; heap.base = 0x70000000; heap.size = 200u << 20;
    ce::ModuleInfo azahar; azahar.name = "azahar"; azahar.path = "/emu/usr/bin/azahar";
    FakeProcessHandle threeDs({{heap, dram}, {fcram, dram}}, {azahar});
    auto fc = ce::os::findBiosEmulatorRam(threeDs, recognized, why);
    const bool azaharOk = recognized && fc.size() == 1 && fc[0].hostBase == 0x50000010 && fc[0].size == (256u << 20) &&
                          fc[0].consoleBase == 0x20000000;
    printf("  Azahar's FCRAM from its malloc block: %s\n", azaharOk ? "OK" : "FAILED");
    ce::ModuleInfo xemu; xemu.name = "xemu"; xemu.path = "/usr/bin/xemu";
    FakeProcessHandle xbox({}, {xemu});
    auto none = ce::os::findBiosEmulatorRam(xbox, recognized, why);
    ce::ModuleInfo shell; shell.name = "bash"; shell.path = "/bin/bash";
    FakeProcessHandle bash({}, {shell});
    bool other2 = true;
    std::string why2;
    ce::os::findBiosEmulatorRam(bash, other2, why2);
    const bool restOk = none.empty() && recognized && why.find("Console RAM scan") != std::string::npos && !other2;
    printf("  Switch DRAM from its HostMemory view; xemu recognized and pointed to the scan; other programs left alone: %s\n",
           switchOk && restOk ? "OK" : "FAILED");
}

void test_mono_dissector_parse() {
    printf("\n── Test: Mono dissector dump parser ──\n");
    bool busyOk = ce::monoInjectionBusy("no thread is running user code outside the C library to host the call; retry") &&
        !ce::monoInjectionBusy("no thread is running user code (x); native call and private frame retained for recovery") &&
        !ce::monoInjectionBusy("dlopen not found in target process symbols");
    printf("  injection retried only while every thread is parked: %s\n", busyOk ? "OK" : "FAILED");
    const char* dump =
        "# ready pid=123\n"
        "IMG Assembly-CSharp\n"
        "CLS .Player\n"
        "FLD 0x18 - System.Int32 health\n"
        "FLD 0x10 - System.String playerName\n"
        "FLD 0x0 S System.Int32 instanceCount\n"
        "CLS Game.Enemies.Boss\n"
        "FLD 0x20 - System.Single hp\n"
        "IMG mscorlib\n"
        "CLS System.String\n"
        "# done\n";
    auto d = ce::parseMonoDump(dump);
    bool structOk = d.ready && d.error.empty() && d.images.size() == 2 &&
        d.images[0].name == "Assembly-CSharp" && d.images[0].classes.size() == 2 &&
        d.classCount() == 3;
    const ce::MonoClassInfo* p = d.findClass("Player");
    bool fieldOk = p && p->fields.size() == 3 &&
        p->fields[0].name == "health" && p->fields[0].offset == 0x18 &&
        !p->fields[0].isStatic && p->fields[0].typeName == "System.Int32" &&
        p->fields[2].name == "instanceCount" && p->fields[2].isStatic &&
        p->fields[2].offset == 0;
    const ce::MonoClassInfo* boss = d.findClass("Game.Enemies.Boss");
    bool nsOk = boss && boss->namespaceName == "Game.Enemies" && boss->name == "Boss";
    printf("  parses images/classes/fields + ready marker: %s\n", structOk ? "OK" : "FAILED");
    printf("  field offset/type/static-flag parsed: %s\n", fieldOk ? "OK" : "FAILED");
    printf("  namespaced class name split: %s\n", nsOk ? "OK" : "FAILED");
}

// Conditional breakpoint evaluation (the interactive debugger auto-continues when
// a breakpoint's condition is false).
void test_breakpoint_condition() {
    printf("\n── Test: conditional breakpoint evaluation ──\n");
    ce::CpuContext ctx{};
    ctx.rax = 5; ctx.rbx = 10; ctx.rip = 0x1234;
    bool trueCond  = ce::evaluateBreakpointCondition("rax == 5", ctx, ctx.rip);
    bool falseCond = ce::evaluateBreakpointCondition("rax == 6", ctx, ctx.rip);
    bool upper     = ce::evaluateBreakpointCondition("RAX == 5 and RBX > 5", ctx, ctx.rip);
    bool empty     = ce::evaluateBreakpointCondition("", ctx, ctx.rip);
    bool malformed = ce::evaluateBreakpointCondition("$$ not lua", ctx, ctx.rip);
    printf("  register condition true/false: %s\n", (trueCond && !falseCond) ? "OK" : "FAILED");
    printf("  uppercase register names + logic: %s\n", upper ? "OK" : "FAILED");
    printf("  empty condition always breaks: %s\n", empty ? "OK" : "FAILED");
    printf("  malformed condition fails safe (breaks): %s\n", malformed ? "OK" : "FAILED");
}

// createSimpleHook / removeSimpleHook against a live forked child. noipa keeps the
// caller from constant-propagating the return, so the detour is observable.
static volatile int g_hooktest_result = 0;
__attribute__((noinline, noipa)) static int hooktest_getval() { return 5; }
void test_simple_hook() {
    printf("\n── Test: createSimpleHook / removeSimpleHook (live detour) ──\n");
    int fds[2];
    if (pipe(fds) != 0) { printf("  pipe FAILED\n"); return; }
    pid_t child = fork();
    if (child == 0) {
        close(fds[0]);
        char c = 'x'; ssize_t w = write(fds[1], &c, 1); (void)w;
        for (;;) { g_hooktest_result = hooktest_getval(); usleep(3000); }
        _exit(0);
    }
    close(fds[1]);
    char c = 0; ssize_t r = read(fds[0], &c, 1); (void)r; close(fds[0]);
    usleep(60000);

    ce::os::LinuxProcessHandle proc(child);
    auto res = [&] { int v = 0; proc.read(reinterpret_cast<uintptr_t>(&g_hooktest_result), &v, 4); return v; };
    const uintptr_t fnAddr = reinterpret_cast<uintptr_t>(&hooktest_getval);
    int before = res(), hooked = -1, after = -1;
    bool fired = false, restored = false, refused_bad = false;

    auto cave = proc.allocate(16, ce::MemProt::Read | ce::MemProt::Write | ce::MemProt::Exec, fnAddr);
    if (cave) {
        unsigned char stub[6] = {0xB8, 0x63, 0x00, 0x00, 0x00, 0xC3};  // mov eax,99; ret
        proc.write(*cave, stub, sizeof(stub));
        if (auto h = ce::installSimpleHook(proc, fnAddr, *cave)) {
            usleep(60000); hooked = res(); fired = (hooked == 99);
            ce::removeSimpleHook(proc, *h);
            usleep(60000); after = res(); restored = (after == before && before == 5);
        }
    }
    // Safety: refuse to hook a location whose displaced instructions include a
    // relative branch (a jmp at the very entry) rather than corrupt it.
    unsigned char reljmp[8] = {0xEB, 0x00, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90};
    if (auto bad = proc.allocate(64, ce::MemProt::Read | ce::MemProt::Write | ce::MemProt::Exec, fnAddr)) {
        proc.write(*bad, reljmp, sizeof(reljmp));
        refused_bad = !ce::installSimpleHook(proc, *bad, fnAddr).has_value();
    }

    kill(child, SIGKILL); int st = 0; waitpid(child, &st, 0);
    printf("  detour fires (5 -> 99): %s (before=%d hooked=%d)\n", fired ? "OK" : "FAILED", before, hooked);
    printf("  remove restores (-> 5): %s (after=%d)\n", restored ? "OK" : "FAILED", after);
    printf("  refuses position-dependent displaced code: %s\n", refused_bad ? "OK" : "FAILED");
}

// CE stringlist object: add/count/get (0-based)/set/remove/destroy.
void test_lua_stringlist() {
    printf("\n── Test: Lua stringlist API ──\n");
    ce::LuaEngine eng;
    auto run = [&](const char* c) { return eng.evalToString(c); };
    eng.execute("sl=createStringlist(); stringlist_add(sl,'a'); stringlist_add(sl,'b'); stringlist_add(sl,'c')");
    int count = 0; if (auto v = run("return stringlist_getCount(sl)")) count = std::atoi(v->c_str());
    std::string first, last;
    if (auto v = run("return stringlist_getString(sl,0)")) first = *v;
    if (auto v = run("return stringlist_getString(sl,2)")) last = *v;
    bool basic = count == 3 && first == "a" && last == "c";
    eng.execute("stringlist_setString(sl,1,'B'); stringlist_remove(sl,0)");
    std::string afterEdit; int afterCount = 0;
    if (auto v = run("return stringlist_getString(sl,0)")) afterEdit = *v;
    if (auto v = run("return stringlist_getCount(sl)")) afterCount = std::atoi(v->c_str());
    bool edit = afterEdit == "B" && afterCount == 2;   // removed 'a', 'b'->'B'
    printf("  add/count/get (0-based): %s\n", basic ? "OK" : "FAILED");
    printf("  set/remove: %s\n", edit ? "OK" : "FAILED");

    // The object form CE tables use: methods with . or :, Text, Count, sl[i].
    auto str = [&](const char* code) { auto v = run(code); return v ? *v : std::string("<nil>"); };
    eng.execute("o=createStringlist(); o.add('beta'); o:add('alpha'); o.insert(0,'first'); o.Text = o.Text .. 'last\\n'");
    const bool object = str("return o.Count") == "4" && str("return o[0]") == "first" &&
                        str("return o.getString(3)") == "last" && str("return o.indexOf('ALPHA')") == "2" &&
                        str("return o.Text") == "first\nbeta\nalpha\nlast\n";
    eng.execute("o.Sorted = true; o.Duplicates = 'dupIgnore'; o.add('alpha'); o.add('zeta')");
    const bool sorted = str("return o.Text") == "alpha\nbeta\nfirst\nlast\nzeta\n";
    eng.execute("o.remove('beta'); o.delete(0); o.Data[0] = 7; stringlist_add(o, 'x')");
    const bool mixed = str("return o.Count") == "4" && str("return o.Data[0]") == "7" &&
                       str("return o.getText()") == "first\nlast\nx\nzeta\n" &&
                       str("return tostring(pcall(function() return o[9] end))") == "false";
    eng.execute("o.clear(); o.addText('a\\r\\nb\\nc')");
    const bool text = str("return #o .. o[2]") == "3c";
    printf("  object form (o.add, o:add, o.Text, o.Count, o[i], indexOf): %s\n", object ? "OK" : "FAILED");
    printf("  Sorted and Duplicates: %s\n", sorted ? "OK" : "FAILED");
    printf("  remove, delete, Data[], the old functions on the object, bounds: %s\n", mixed ? "OK" : "FAILED");
    printf("  addText splits CRLF and LF lines: %s\n", text ? "OK" : "FAILED");
}

// CE timer API: createTimer/timer_onTimer fire from pumpTimers(); disable + destroy.
void test_lua_timers() {
    printf("\n── Test: Lua timer API (createTimer/timer_onTimer/pump) ──\n");
    ce::LuaEngine eng;
    eng.execute("count=0; t=createTimer(20); timer_onTimer(t, function() count=count+1 end)");
    for (int i = 0; i < 6; ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(25));
        eng.pumpTimers();
    }
    int fired = 0;
    if (auto v = eng.evalToString("return count")) fired = std::atoi(v->c_str());
    printf("  timer fires from pump (%d ticks): %s\n", fired, fired >= 4 ? "OK" : "FAILED");

    eng.execute("timer_setEnabled(t, false)");
    int before = fired;
    for (int i = 0; i < 3; ++i) { std::this_thread::sleep_for(std::chrono::milliseconds(25)); eng.pumpTimers(); }
    int after = before;
    if (auto v = eng.evalToString("return count")) after = std::atoi(v->c_str());
    printf("  disabled timer stops firing: %s\n", after == before ? "OK" : "FAILED");

    eng.execute("object_destroy(t)");   // must not crash / must stop firing
    for (int i = 0; i < 2; ++i) { std::this_thread::sleep_for(std::chrono::milliseconds(25)); eng.pumpTimers(); }
    int afterDestroy = after;
    if (auto v = eng.evalToString("return count")) afterDestroy = std::atoi(v->c_str());
    printf("  object_destroy stops + frees the timer: %s\n", afterDestroy == after ? "OK" : "FAILED");
}

// The diagnostic logging facility: level parsing, per-category gating, Off.
void test_logging() {
    printf("\n── Test: diagnostic logging (ce::log) ──\n");
    namespace log = ce::log;

    log::Level lv;
    bool parseOk = log::parseLevel("debug", lv) && lv == log::Level::Debug &&
                   log::parseLevel("WARN", lv)  && lv == log::Level::Warn &&
                   log::parseLevel("Trace", lv) && lv == log::Level::Trace &&
                   !log::parseLevel("nonsense", lv);
    printf("  parseLevel (names, case-insensitive): %s\n", parseOk ? "OK" : "FAILED");

    // Raising one category must not affect another.
    log::setLevelAll(log::Level::Warn);
    log::setLevel(log::Cat::Ptrace, log::Level::Trace);
    bool gateOk =
        log::enabled(log::Cat::Ptrace, log::Level::Trace) &&   // raised -> trace passes
        log::enabled(log::Cat::Ptrace, log::Level::Debug) &&
        !log::enabled(log::Cat::Scan, log::Level::Info) &&     // untouched -> still Warn
        !log::enabled(log::Cat::Scan, log::Level::Debug) &&
        log::enabled(log::Cat::Scan, log::Level::Warn) &&
        log::enabled(log::Cat::Scan, log::Level::Error);       // errors pass at Warn
    printf("  per-category level gating: %s\n", gateOk ? "OK" : "FAILED");

    // Off silences even errors for that category.
    log::setLevel(log::Cat::Lua, log::Level::Off);
    bool offOk = !log::enabled(log::Cat::Lua, log::Level::Error);
    printf("  Off silences a category: %s\n", offOk ? "OK" : "FAILED");

    log::setLevelAll(log::Level::Warn);   // restore baseline for the rest of the suite
}

// Format detection must be driven by file CONTENT, not extension: downloaded CE
// tables are commonly `.CT` (uppercase) or carry a wrong/missing extension, and a
// case-sensitive ".ct" check silently rejected them on Linux (the real bug).
void test_ct_format_detection() {
    printf("\n── Test: table format auto-detection (content, not extension) ──\n");
    namespace fs = std::filesystem;
    const char* xml =
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n"
        "<CheatTable>\n  <CheatEntries>\n    <CheatEntry>\n"
        "      <ID>1</ID>\n      <Description>\"HP\"</Description>\n"
        "      <VariableType>4 Bytes</VariableType>\n      <Address>00401000</Address>\n"
        "    </CheatEntry>\n  </CheatEntries>\n</CheatTable>\n";

    // XML content behind a deliberately WRONG extension must still be detected +
    // loaded via loadAuto (the extension lies; the content doesn't).
    auto wrongExt = fs::temp_directory_path() / "table_but_named.json";
    { std::ofstream o(wrongExt); o << xml; }
    bool xmlByContent = ce::detectTableFormat(wrongExt.string()) == ce::TableFormat::Xml;
    CheatTable a; bool xmlAutoOk = a.loadAuto(wrongExt.string()) &&
        a.entries.size() == 1 && a.entries[0].description == "HP";
    fs::remove(wrongExt);

    // Uppercase .CT (exactly the scenario that returned nil before the fix).
    auto upper = fs::temp_directory_path() / "GAME.CT";
    { std::ofstream o(upper); o << xml; }
    CheatTable b; bool upperOk = b.loadAuto(upper.string()) && b.entries.size() == 1;
    fs::remove(upper);

    // JSON content is detected as JSON, not misparsed as XML.
    CheatTable j; CheatEntry je; je.id = 1; je.description = "Gold";
    je.type = ValueType::Int32; je.address = 0x1000; j.entries = {je};
    auto jpath = fs::temp_directory_path() / "native.json";
    bool jsonSaved = j.saveJson(jpath.string());
    bool jsonDetect = ce::detectTableFormat(jpath.string()) == ce::TableFormat::Json;
    CheatTable jr; bool jsonAutoOk = jr.loadAuto(jpath.string()) &&
        jr.entries.size() == 1 && jr.entries[0].description == "Gold";
    fs::remove(jpath);

    // A password-protected payload is detected as Protected (loadAuto declines it,
    // since it needs a password, rather than silently corrupting).
    CheatTable p; p.entries = {je};
    auto ppath = fs::temp_directory_path() / "secret.CETRAINER";
    // Without the cipher nothing is saved; a CETRAINER1 header still detects.
    bool protSaved = CheatTable::protectedTablesAvailable() ? p.saveProtected(ppath.string(), "pw")
                                                            : (std::ofstream(ppath) << "CETRAINER1\n0\n").good();
    bool protDetect = ce::detectTableFormat(ppath.string()) == ce::TableFormat::Protected;
    CheatTable pr; bool protDeclined = !pr.loadAuto(ppath.string());
    fs::remove(ppath);

    printf("  XML content behind .json extension detected+loaded: %s\n",
           (xmlByContent && xmlAutoOk) ? "OK" : "FAILED");
    printf("  uppercase GAME.CT loads via loadAuto: %s\n", upperOk ? "OK" : "FAILED");
    printf("  JSON detected + loaded (not misparsed): %s\n",
           (jsonSaved && jsonDetect && jsonAutoOk) ? "OK" : "FAILED");
    printf("  protected .CETRAINER detected, loadAuto declines: %s\n",
           (protSaved && protDetect && protDeclined) ? "OK" : "FAILED");
}

// A .CT with an embedded <Forms> block must survive load -> save -> load, so
// editing a table with Delphi forms doesn't silently drop them.
void test_ct_forms_roundtrip() {
    printf("\n── Test: .CT Forms preservation ──\n");
    namespace fs = std::filesystem;
    const std::string formsInner = "<Form><Name>frmMain</Name><Data>AABBCC</Data></Form>";
    auto inPath  = fs::temp_directory_path() / ("cecore-forms-"     + std::to_string(getpid()) + ".CT");
    auto outPath = fs::temp_directory_path() / ("cecore-forms-out-" + std::to_string(getpid()) + ".CT");
    {
        std::ofstream o(inPath);
        o << "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<CheatTable>\n"
          << "  <CheatEntries>\n"
          << "    <CheatEntry><ID>1</ID><Description>\"x\"</Description>"
             "<VariableType>4 Bytes</VariableType><Address>400000</Address></CheatEntry>\n"
          << "  </CheatEntries>\n"
          << "  <Forms>" << formsInner << "</Forms>\n"
          << "</CheatTable>\n";
    }

    CheatTable t1;
    bool loaded    = t1.load(inPath.string());
    bool captured  = t1.rawFormsXml == formsInner;
    bool saved     = t1.save(outPath.string());
    CheatTable t2;
    bool reloaded  = t2.load(outPath.string());
    bool preserved = t2.rawFormsXml == formsInner;

    std::error_code ec; fs::remove(inPath, ec); fs::remove(outPath, ec);
    bool ok = loaded && captured && saved && reloaded && preserved && !t1.entries.empty();
    printf("  <Forms> survives load -> save -> load: %s (captured=%d preserved=%d)\n",
           ok ? "OK" : "FAILED", (int)captured, (int)preserved);
}

void test_trainer_generation() {
    printf("\n── Test: Trainer Generation ──\n");

    CheatTable table;
    table.gameName = "Trainer \"Smoke\"\nGame";
    table.author = "cecore";
    table.luaScript = "print('table trainer lua')\n";

    CheatEntry entry;
    entry.description = "Health \"current\"\nline";
    entry.address = 0x12345678;
    entry.type = ValueType::Int32;
    entry.value = "1337";
    entry.hotkeyKeys = "Ctrl+H";
    table.entries.push_back(entry);

    // Float/Double entries with COMMA-decimal input (as typed under tr_TR): the
    // generator must normalize ','->'.' and emit valid C literals ("2.5f", "1.25"),
    // never "2,5f" (which would fail to compile in generateBinary below).
    CheatEntry fe;
    fe.description = "Speed";
    fe.address = 0x2000;
    fe.type = ValueType::Float;
    fe.value = "2,5";
    table.entries.push_back(fe);

    CheatEntry de;
    de.description = "Gravity";
    de.address = 0x2008;
    de.type = ValueType::Double;
    de.value = "1,25";
    table.entries.push_back(de);

    // Whole-number float: to_chars emits "9999" (no '.'), so the generator must add
    // a fractional part before the 'f' suffix — "9999.0f", never "9999f" (an invalid
    // integer-with-f-suffix that fails to compile). Regression guard for that bug.
    CheatEntry we;
    we.description = "Score";
    we.address = 0x2010;
    we.type = ValueType::Float;
    we.value = "9999";
    table.entries.push_back(we);

    // A pointer-path record as the GUI exports it: the path in addressString,
    // no offsets, and `address` only where it resolved this session.
    CheatEntry ptr;
    ptr.description = "Ammo";
    ptr.address = 0x7f00dead0000;
    ptr.addressString = "[[game+1C]+8]+10";
    ptr.type = ValueType::Int32;
    ptr.value = "99";
    table.entries.push_back(ptr);

    // Data formats: a 32-bit pointer is 4 bytes, a big-endian record is
    // stored reversed, and a directional freeze compares before writing.
    CheatEntry p32; p32.description = "P32"; p32.address = 0x3000; p32.type = ValueType::Pointer;
    p32.pointerWidth = 4; p32.value = "4096"; table.entries.push_back(p32);
    CheatEntry be; be.description = "BE"; be.address = 0x3010; be.type = ValueType::Int32;
    be.dataByteOrder = ByteOrder::Big; be.value = "7"; table.entries.push_back(be);
    CheatEntry floorE; floorE.description = "Floor"; floorE.address = 0x3020; floorE.type = ValueType::Int32;
    floorE.freezeMode = ce::FreezeMode::IncreaseOnly; floorE.value = "50"; table.entries.push_back(floorE);
    // Text and bytes freeze through a byte list the generator prints itself:
    // a quote in the text never reaches the C source, and <Length> bounds it.
    CheatEntry text; text.description = "Name"; text.address = 0x3030; text.type = ValueType::String;
    text.value = "Hi\"x"; table.entries.push_back(text);
    CheatEntry wide; wide.description = "Wide"; wide.address = 0x3040; wide.type = ValueType::UnicodeString;
    wide.value = "A"; table.entries.push_back(wide);
    CheatEntry aob; aob.description = "Bytes"; aob.address = 0x3050; aob.type = ValueType::ByteArray;
    aob.value = "90 90 C3"; aob.length = 2; table.entries.push_back(aob);

    TrainerGenerator generator;
    auto source = generator.generateSource(table);
    printf("  trainer freezes text and bytes from a printed byte list: %s\n",
           source.find("v[4] = {72,105,34,120}; wpm((void*)0x3030, v, 4);") != std::string::npos &&
           source.find("v[2] = {65,0}; wpm((void*)0x3040, v, 2);") != std::string::npos &&
           source.find("v[2] = {144,144}; wpm((void*)0x3050, v, 2);") != std::string::npos ? "OK" : "FAILED");
    printf("  trainer honours pointer width, byte order and freeze direction: %s\n",
           source.find("uint32_t v = 4096u; wpm((void*)0x3000, &v, 4);") != std::string::npos &&
           source.find("wpm((void*)0x3010, b, 4);") != std::string::npos &&
           source.find("cur < v) wpm((void*)0x3020, &v, 4);") != std::string::npos ? "OK" : "FAILED");
    printf("  pointer-path records are not written at a fixed address: %s\n",
           source.find("7f00dead0000") == std::string::npos ? "OK" : "FAILED");
    bool floatOk = source.find("2.5f") != std::string::npos &&
                   source.find("1.25") != std::string::npos &&
                   source.find("2,5") == std::string::npos &&   // comma never leaks into C
                   source.find("9999.0f") != std::string::npos &&
                   source.find("9999f") == std::string::npos;   // no int-with-f-suffix
    bool sourceOk =
        source.find("Trainer \\\"Smoke\\\"\\nGame") != std::string::npos &&
        source.find("Health \\\"current\\\"\\nline") != std::string::npos &&
        source.find("#include <sys/select.h>") != std::string::npos &&
        source.find("find_process_by_name") != std::string::npos &&
        source.find("else target_pid = find_process_by_name") != std::string::npos &&
        source.find("hotkey_matches") != std::string::npos &&
        source.find("\"Ctrl+H\"") != std::string::npos &&
        source.find("print_trainer_ui") != std::string::npos &&
        source.find("[%c]") != std::string::npos &&
        source.find("table trainer lua") == std::string::npos;   // no Lua is carried: a program cannot run it

    // Pointer paths, module offsets and byte patches; what is left out says why.
    CheatEntry modOff; modOff.id = 20; modOff.description = "Gold"; modOff.addressString = "\"Game.exe\"+1A0";
    modOff.offsets = {0x30, 0x8};   // last applied first: read [Game.exe+1A0], +8, read, +30
    modOff.type = ValueType::Int32; modOff.value = "999"; modOff.hotkeyKeys = "F1"; table.entries.push_back(modOff);
    CheatEntry patch; patch.id = 21; patch.description = "No recoil"; patch.hotkeyKeys = "Ctrl+Num+5";
    patch.autoAsmScript = "[ENABLE]\naobscanmodule(RECOIL,Game.exe,F3 0F 11 ?? 30)\nregistersymbol(RECOIL)\nRECOIL+2:\n  db 90 90\n  nop 3\n"
                          "[DISABLE]\nRECOIL:\n  db F3 0F 11 46 30\nunregistersymbol(RECOIL)\n";
    table.entries.push_back(patch);
    CheatEntry cave; cave.id = 22; cave.description = "God mode";
    cave.autoAsmScript = "[ENABLE]\naobscanmodule(HP,Game.exe,29 03)\nalloc(newmem,64,HP)\nnewmem:\n  mov [rbx],eax\n[DISABLE]\n";
    table.entries.push_back(cave);
    CheatEntry viaSymbol; viaSymbol.id = 23; viaSymbol.description = "Speed"; viaSymbol.addressString = "RECOIL+10";
    viaSymbol.type = ValueType::Float; viaSymbol.value = "2"; table.entries.push_back(viaSymbol);
    CheatEntry lua; lua.id = 24; lua.description = "Lua only"; lua.luaScript = "print(1)"; lua.type = ValueType::Int32;
    lua.addressString = "1000"; lua.value = "1"; table.entries.push_back(lua);
    const auto support = generator.support(table);
    auto kindOf = [&](int id) {
        for (const auto& s : support) if (s.recordId == id) return s;
        return ce::TrainerCheatSupport{};
    };
    const bool supportOk = kindOf(20).kind == ce::TrainerCheatSupport::Kind::Freeze && kindOf(21).kind == ce::TrainerCheatSupport::Kind::Patch &&
                           kindOf(22).kind == ce::TrainerCheatSupport::Kind::Unsupported && kindOf(22).reason.find("'alloc'") != std::string::npos &&
                           kindOf(23).kind == ce::TrainerCheatSupport::Kind::Unsupported && kindOf(23).reason.find("registers") != std::string::npos &&
                           kindOf(24).reason.find("Lua") != std::string::npos;
    const auto more = generator.generateSource(table, {"Test Game", {"Game.exe"}});
    const bool pathOk = more.find("module_base(\"Game.exe\");\n    if (!a) return 0;\n    a += 0x1a0ull;") != std::string::npos &&
                        more.find("static const long long offs[] = {8LL, 48LL};") != std::string::npos &&
                        more.find("[[game+1C]+8]+10") == std::string::npos &&   // only in comments, never as code
                        more.find("static const long long offs[] = {8LL, 16LL};") != std::string::npos;
    const bool patchOk = more.find("pat_") != std::string::npos && more.find("{243,15,17,0,48}") != std::string::npos &&
                         more.find("{255,255,255,0,255}") != std::string::npos && more.find("{144,144}") != std::string::npos &&
                         more.find("{144,144,144}") != std::string::npos && more.find("s[0] + 0x2ull;") != std::string::npos &&
                         more.find("s[0] + 0x4ull;") != std::string::npos && more.find("write_code(") != std::string::npos &&
                         more.find("mov [rbx]") == std::string::npos;
    const bool keysOk = more.find("{59, 0, 0, 0, ") != std::string::npos && more.find("{76, 1, 0, 0, ") != std::string::npos &&
                        more.find("static const char* programs[] = {\"Game.exe\", NULL};") != std::string::npos &&
                        more.find("\"--launch\"") != std::string::npos;
    printf("  what a program can do (freeze, patch) and why the rest is left out: %s\n", supportOk ? "OK" : "FAILED");
    printf("  module offsets and pointer paths are resolved in the game, offsets in order: %s\n", pathOk ? "OK" : "FAILED");
    printf("  byte patches: pattern and mask, db and nop at the found place, code writes: %s\n", patchOk ? "OK" : "FAILED");
    printf("  hotkeys as key codes (F1, Ctrl+Num+5), the game's program, --launch: %s\n", keysOk ? "OK" : "FAILED");

    auto outputPath = std::filesystem::temp_directory_path() /
        ("cecore-trainer-" + std::to_string(getpid()));
    // The compiler input lives in a private directory: a user's own file
    // named like "<output>.c" is neither overwritten nor deleted.
    const auto userSource = outputPath.string() + ".c";
    { std::ofstream mine(userSource); mine << "user source\n"; }
    auto error = generator.generateBinary(table, outputPath.string(), {"Test Game", {"Game.exe"}});
    bool binaryOk = error.empty() && std::filesystem::exists(outputPath);
    std::string userText;
    { std::ifstream mine(userSource); std::getline(mine, userText); }
    bool keptUserSource = userText == "user source";

    std::filesystem::remove(outputPath);
    std::filesystem::remove(userSource);
    bool keyLoopOk = source.find("read(0, &c, 1)") != std::string::npos &&
                     source.find("getchar") == std::string::npos &&
                     source.find("if (got == 0 ||") != std::string::npos;

    printf("  source escaping: %s\n", sourceOk ? "OK" : "FAILED");
    printf("  float/double comma-decimal emits valid C: %s\n", floatOk ? "OK" : "FAILED");
    printf("  binary compile: %s\n", binaryOk ? "OK" : "FAILED");
    printf("  trainer build leaves <output>.c alone: %s\n", keptUserSource ? "OK" : "FAILED");
    printf("  trainer key loop reads unbuffered and stops at end of input: %s\n", keyLoopOk ? "OK" : "FAILED");
    if (!error.empty())
        printf("    error: %s\n", error.c_str());
}

void test_code_analysis_references() {
    printf("\n── Test: Code Analysis References ──\n");

    const uintptr_t codeBase = 0x1000;
    const uintptr_t stringBase = 0x2000;
    const uintptr_t callTarget = 0x3000;

    std::vector<uint8_t> code = {
        0x48, 0x8d, 0x05, 0xf9, 0x0f, 0x00, 0x00, // lea rax, [rip + 0xff9] -> 0x2000
        0xe8, 0xf4, 0x1f, 0x00, 0x00,             // call 0x3000
        0xeb, 0x01,                                     // jmp 0x100f
        0xc3                                            // ret
    };
    code.insert(code.end(), 20, 0x00);
    std::vector<uint8_t> text = {'h', 'e', 'l', 'l', 'o', ' ', 'c', 'e', 0};

    ModuleInfo module{codeBase, 0x1000, "fake.so", "/tmp/fake.so", true};
    FakeProcessHandle proc({
        {{codeBase, code.size(), MemProt::ReadExec, MemType::Image, MemState::Committed, module.path}, code},
        {{stringBase, text.size(), MemProt::Read, MemType::Image, MemState::Committed, module.path}, text},
    }, {module});

    CodeAnalyzer analyzer;
    auto strings = analyzer.findReferencedStrings(proc, module);
    auto functions = analyzer.findReferencedFunctions(proc, module);
    auto functionSummary = analyzer.enumerateFunctions(proc, module);
    auto callGraph = analyzer.buildCallGraph(proc, module);
    auto jumps = analyzer.findJumps(proc, module);
    auto ripRelative = analyzer.findRipRelativeInstructions(proc, module);
    auto statics = analyzer.findStatics(proc, module);
    auto assembly = analyzer.findAssemblyPattern(proc, module, "ret");
    auto caves = analyzer.findCodeCaves(proc, module, 16);

    bool stringOk = strings.size() == 1 && strings[0].address == codeBase &&
        strings[0].target == stringBase && strings[0].text == "hello ce";
    bool functionOk = functions.size() == 1 && functions[0].address == codeBase + 7 &&
        functions[0].target == callTarget;
    bool functionSummaryOk = functionSummary.size() == 1 &&
        functionSummary[0].address == callTarget &&
        functionSummary[0].references == 1;
    bool callGraphOk = callGraph.size() == 1 &&
        callGraph[0].caller == codeBase &&
        callGraph[0].callee == callTarget &&
        callGraph[0].callSite == codeBase + 7;
    bool jumpsOk = jumps.size() == 1 && jumps[0].address == codeBase + 12 &&
        jumps[0].target == codeBase + 15;
    bool ripOk = ripRelative.size() == 1 && ripRelative[0].address == codeBase &&
        ripRelative[0].target == stringBase;
    bool assemblyOk = assembly.size() == 1 && assembly[0].address == codeBase + 14;
    bool cavesOk = caves.size() == 1 && caves[0].address == codeBase + 15 && caves[0].size == 20;

    // Relative branches match away from module.base, where the pattern was
    // assembled: the rel field must reach the same target from each candidate.
    auto callHits = analyzer.findAssemblyPattern(proc, module, "call 0x3000");
    auto jmpHits = analyzer.findAssemblyPattern(proc, module, "jmp 0x100f");
    auto wrongTarget = analyzer.findAssemblyPattern(proc, module, "call 0x3001");
    bool relativeOk = callHits.size() == 1 && callHits[0].address == codeBase + 7 &&
        jmpHits.size() == 1 && jmpHits[0].address == codeBase + 12 && wrongTarget.empty();
    printf("  assembly pattern matches relative branches by target: %s\n", relativeOk ? "OK" : "FAILED");

    // 32-bit code: mov eax,[0x80001000] carries a disp32 that Capstone
    // sign-extends; the reference must still resolve to the high address.
    {
        const uintptr_t hiBase = 0x80000000;
        std::vector<uint8_t> code32 = {0x8B, 0x05, 0x00, 0x10, 0x00, 0x80, 0xC3};
        ModuleInfo module32{hiBase, 0x2000, "game.exe", "/tmp/game.exe", false};
        FakeProcessHandle proc32({
            {{hiBase, code32.size(), MemProt::ReadExec, MemType::Image, MemState::Committed, module32.path}, code32},
        }, {module32}, /*is64bit=*/false);
        CodeAnalyzer analyzer32(Arch::X86_32);
        auto refs32 = analyzer32.findRipRelativeInstructions(proc32, module32);
        bool highOk = refs32.size() == 1 && refs32[0].address == hiBase && refs32[0].target == hiBase + 0x1000;
        printf("  32-bit absolute reference above 2 GB resolves: %s\n", highOk ? "OK" : "FAILED");
    }

    // Disassembler resolves the RIP-relative operand to its absolute address and
    // records it in Instruction::ripTarget (the lea at codeBase points to stringBase).
    ce::Disassembler dis(ce::Arch::X86_64);
    auto insns = dis.disassemble(codeBase, {code.data(), code.size()}, 1);
    bool ripResolveOk = insns.size() == 1 &&
        insns[0].ripTarget == stringBase &&
        insns[0].operands.find("0x2000") != std::string::npos &&
        insns[0].operands.find("rip") == std::string::npos;

    printf("  Disassembler RIP resolution: %s\n", ripResolveOk ? "OK" : "FAILED");

    // An indirect branch through a RIP-relative pointer slot (a PLT stub) must
    // resolve ripTarget too, and its operand is a memory reference ('['). The
    // memory browser's "Follow operand" relies on both: parseImmediate bails on the
    // '[' (so it doesn't mistake the displacement 0x2ede for a target) and follows
    // ripTarget (the pointer slot) instead. ff 25 de 2e 00 00 = jmp qword [rip+0x2ede].
    uint8_t pltJmp[] = {0xff, 0x25, 0xde, 0x2e, 0x00, 0x00};
    uintptr_t pltAt = 0x555555000000;
    auto pj = dis.disassemble(pltAt, {pltJmp, sizeof(pltJmp)}, 1);
    bool pltOk = pj.size() == 1 && pj[0].mnemonic == "jmp" &&
        pj[0].ripTarget == pltAt + 6 + 0x2ede &&
        pj[0].operands.find('[') != std::string::npos;
    printf("  Disassembler resolves indirect jmp ripTarget (PLT follow): %s\n", pltOk ? "OK" : "FAILED");

    // Back-disassembly (previousInstruction): nop; nop; mov eax,1 (5B); ret.
    // Layout: c+0 nop, c+1 nop, c+2..c+6 mov, c+7 ret. The read callback refuses
    // out-of-buffer reads, emulating a region boundary (the old fixed-lookback
    // code read unmapped memory there and mis-reported the previous instruction).
    std::vector<uint8_t> backCode = {0x90, 0x90, 0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3};
    const uintptr_t bc = 0x400000;
    auto backRead = [&](uintptr_t a, uint8_t* buf, size_t n) {
        if (a < bc || a + n > bc + backCode.size()) return false;
        std::memcpy(buf, backCode.data() + (a - bc), n);
        return true;
    };
    bool backOk =
        dis.previousInstruction(bc + 7, backRead) == bc + 2 &&   // before ret -> mov start
        dis.previousInstruction(bc + 2, backRead) == bc + 1 &&   // before mov -> 2nd nop
        dis.previousInstruction(bc + 1, backRead) == bc + 0;     // before 2nd nop -> 1st nop
    printf("  Disassembler previousInstruction: %s\n", backOk ? "OK" : "FAILED");

    // emitDataBytes: an undecodable byte (0xFF at a spot Capstone can't start an
    // instruction) becomes "db" and disassembly continues instead of stopping.
    // nop(90); <bad>; nop(90). Without emitDataBytes it stops at the bad byte.
    // 0x0f without a following modrm is an incomplete/undecodable opcode here.
    std::vector<uint8_t> gapCode = {0x90, 0x0f, 0x90};
    auto strict = dis.disassemble(0x1000, {gapCode.data(), gapCode.size()}, 0, /*emitDataBytes=*/false);
    auto filled = dis.disassemble(0x1000, {gapCode.data(), gapCode.size()}, 0, /*emitDataBytes=*/true);
    // strict stops early (fewer than 3 entries, never reaches the trailing nop);
    // filled emits a db for the 0x0f and continues to the final nop at 0x1002.
    bool gapOk = filled.size() > strict.size() &&
                 std::any_of(filled.begin(), filled.end(),
                     [](const ce::Instruction& i){ return i.mnemonic == "db"; }) &&
                 filled.back().address == 0x1002 && filled.back().mnemonic == "nop";
    printf("  Disassembler emitDataBytes (db fallback): %s\n", gapOk ? "OK" : "FAILED");

    // Round-trip: a RIP-relative instruction is displayed with its operand
    // rewritten to [0x<abs>]. Re-assembling that resolved text at the same address
    // should reproduce the original bytes (so "Assemble" on such an insn is safe).
    {
        ce::Assembler rtAsm(ce::AsmArch::X86_64);
        const uintptr_t A = 0x401000;
        auto orig = rtAsm.assemble("lea rax, [rip+0x100]", A);
        bool rtOk = false;
        if (orig) {
            auto di = dis.disassemble(A, {orig->data(), orig->size()}, 1);
            if (!di.empty() && di[0].ripTarget != 0) {
                std::string text = di[0].mnemonic + " " + di[0].operands;  // lea rax, [0x401107]
                auto re = rtAsm.assemble(text, A);
                rtOk = re && *re == *orig;
            }
        }
        printf("  RIP-resolved operand re-assembles to same bytes: %s\n", rtOk ? "OK" : "FAILED");
    }

    // Relocation invariant — the crux of RIP-relative code injection. Because the
    // disassembler rewrites [rip+disp] to its absolute [0x<abs>], a stolen
    // RIP-relative instruction re-assembled at a DIFFERENT address (the cave)
    // still points at the SAME absolute target (Keystone recomputes the disp for
    // the new site). Without the absolute rewrite it would silently retarget.
    {
        ce::Assembler rtAsm(ce::AsmArch::X86_64);
        const uintptr_t A = 0x401000, B = 0x410000;  // cave within ±2GB of target
        auto orig = rtAsm.assemble("mov eax, dword ptr [rip+0x1234]", A);
        bool relocOk = false;
        if (orig) {
            auto dA = dis.disassemble(A, {orig->data(), orig->size()}, 1);
            if (!dA.empty() && dA[0].ripTarget != 0) {
                std::string text = dA[0].mnemonic + " " + dA[0].operands;  // [0x<abs>]
                auto atB = rtAsm.assemble(text, B);
                if (atB) {
                    auto dB = dis.disassemble(B, {atB->data(), atB->size()}, 1);
                    // The relocated insn must reference the SAME absolute target.
                    // Compare by the resolved address in the operand text, not
                    // ripTarget: Keystone may pick the moffs (absolute) encoding at
                    // the new site, which has no RIP base but still hits 0x<abs>.
                    char tgt[32];
                    std::snprintf(tgt, sizeof(tgt), "0x%llx",
                                  (unsigned long long)dA[0].ripTarget);
                    relocOk = !dB.empty() &&
                              dB[0].operands.find(tgt) != std::string::npos;
                }
            }
        }
        printf("  RIP-relative stolen insn keeps target when relocated to cave: %s\n",
               relocOk ? "OK" : "FAILED");
    }

    // A relative branch more than 2 GiB away is an error, not a wrapped
    // displacement that lands somewhere else.
    {
        ce::Assembler far(ce::AsmArch::X86_64);
        auto jumpFar = far.assemble("jmp 0x100000000000", 0x1000);
        auto callFar = far.assemble("call 0x100000000000", 0x1000);
        auto jumpNear = far.assemble("jmp 0x2000", 0x1000);
        printf("  a branch out of rel32 reach fails instead of wrapping: %s\n",
               !jumpFar && !callFar && jumpNear ? "OK" : "FAILED");
    }

    // Assemble<->disassemble round-trip idempotency for instructions common in
    // code injection. assemble(text) -> bytes -> disassemble -> text2 ->
    // assemble(text2) -> bytes2; bytes2 must equal bytes (the canonical
    // disassembly must re-assemble to the same encoding). Catches asm/disasm
    // encoding drift without depending on exact textual equality of the original.
    {
        ce::Assembler rt(ce::AsmArch::X86_64);
        ce::Disassembler rd(ce::Arch::X86_64);
        const uintptr_t A = 0x401000;
        const char* insns[] = {
            "push rbp", "pop rbp", "mov eax, 1", "xor eax, eax", "add rax, rbx",
            "sub rsp, 0x20", "ret", "nop", "lea rax, [rbx+rcx*4+0x10]",
            "mov [rax+8], rbx", "cmp rax, 0x10", "test eax, eax", "call 0x401234",
            "jmp 0x401500", "jne 0x401050", "movzx eax, byte ptr [rdx]",
            // SSE / float math (common in game code injection)
            "movss xmm0, dword ptr [rax]", "addss xmm0, xmm1", "mulss xmm0, dword ptr [rbx]",
            "movsd xmm0, qword ptr [rax]", "cvtsi2ss xmm0, eax", "comiss xmm0, xmm1",
            "subps xmm0, xmm1", "movaps xmm2, xmm3",
            // Prefixed instructions (appear throughout real code / injection sites)
            "lock inc dword ptr [rax]", "lock xadd qword ptr [rbx], rcx",
            "rep movsb", "rep stosd", "pause", "lock cmpxchg dword ptr [rdi], esi",
            // x64-specific: 64-bit immediates, bit ops, shifts, misc
            "movabs rax, 0x123456789abcdef0", "cqo", "cdqe", "rdtsc", "bswap eax",
            "bt rax, 5", "shld rax, rbx, 4", "imul rax, rbx, 0x10", "shl rax, cl",
            // Segment override + size specifier (stripPtrKeyword must not corrupt these)
            "mov qword ptr fs:[0x28], rax", "mov eax, dword ptr gs:[0x10]",
            // AVX / VEX-encoded (modern game code — 256-bit ymm and 3-operand forms)
            "vmovups ymm0, ymmword ptr [rax]", "vaddps ymm0, ymm1, ymm2",
            "vxorps xmm0, xmm0, xmm0", "vmovaps ymm5, ymm6", "vmulsd xmm0, xmm1, xmm2",
        };
        // Safety property: re-assembling the canonical disassembly must EITHER
        // reproduce the original bytes OR cleanly fail — never silently succeed
        // with wrong/empty bytes (which would let the GUI NOP-pad over real code).
        int match = 0, safeErr = 0, unsafe = 0;
        for (const char* ins : insns) {
            auto b1 = rt.assemble(ins, A);
            if (!b1) continue;                 // Keystone can't encode it -> skip
            auto d = rd.disassemble(A, {b1->data(), b1->size()}, 1);
            if (d.empty()) continue;
            std::string text = d[0].operands.empty() ? d[0].mnemonic
                                                      : d[0].mnemonic + " " + d[0].operands;
            auto b2 = rt.assemble(text, A);
            if (b2 && *b2 == *b1) ++match;
            else if (!b2)         ++safeErr;   // clean error -> GUI shows a message
            else                  ++unsafe;    // BAD: success with different/empty bytes
        }
        printf("  asm<->disasm round-trip safe (match=%d safeErr=%d unsafe=%d): %s\n",
               match, safeErr, unsafe, (unsafe == 0 && safeErr == 0) ? "OK" : "FAILED");

        // Direct exact-encoding check that the assembler uses the target address for
        // the rel32 (the memory-view "Assemble" path passes the instruction address):
        // jmp 0x401500 @ 0x401000 -> e9 <0x401500-(0x401000+5)=0x4fb> = e9 fb 04 00 00.
        auto jrel = rt.assemble("jmp 0x401500", 0x401000);
        bool jrelOk = jrel && jrel->size() == 5 &&
            (*jrel)[0] == 0xe9 && (*jrel)[1] == 0xfb && (*jrel)[2] == 0x04 &&
            (*jrel)[3] == 0x00 && (*jrel)[4] == 0x00;
        // Same instruction one page higher must encode a different rel32 (address is
        // actually consumed, not ignored): jmp 0x401500 @ 0x402000 -> negative rel.
        auto jrel2 = rt.assemble("jmp 0x401500", 0x402000);
        bool addrUsed = jrel2 && jrel2->size() == 5 && (*jrel2) != (*jrel);
        printf("  assembler uses branch address for rel32: %s\n",
               (jrelOk && addrUsed) ? "OK" : "FAILED");
    }
    printf("  Referenced strings: %s\n", stringOk ? "OK" : "FAILED");
    printf("  Referenced functions: %s\n", functionOk ? "OK" : "FAILED");
    printf("  Function enumeration: %s\n", functionSummaryOk ? "OK" : "FAILED");
    printf("  Call graph: %s\n", callGraphOk ? "OK" : "FAILED");
    printf("  Jump detection: %s\n", jumpsOk ? "OK" : "FAILED");
    printf("  RIP-relative instructions: %s\n", ripOk ? "OK" : "FAILED");

    // findStatics aggregates RIP-relative targets by reference count. Here the one
    // rip-relative insn (the lea) points at stringBase, referenced once.
    bool staticsOk = statics.size() == 1 && statics[0].address == stringBase &&
                     statics[0].references == 1;
    printf("  Find statics (referenced static addresses): %s\n", staticsOk ? "OK" : "FAILED");
    printf("  Assembly pattern scan: %s\n", assemblyOk ? "OK" : "FAILED");
    printf("  Code caves: %s\n", cavesOk ? "OK" : "FAILED");
}

// Static "find what references this address": a module with a rip-relative load
// and a call, both targeting the same data address. findReferencesTo must return
// both referencing instructions (no runtime execution).
void test_find_references_static() {
    printf("\n── Test: static find-references ──\n");
    const uintptr_t base = 0x400000, target = base + 0x800;
    std::vector<uint8_t> code(0x1000, 0x90);   // nop sled
    // @0x100: mov rax,[rip+disp] -> target. len 7; disp = target-(base+0x100+7).
    uint32_t disp = (uint32_t)(target - (base + 0x100 + 7));
    uint8_t rip[7] = {0x48, 0x8B, 0x05,
                      (uint8_t)disp, (uint8_t)(disp >> 8), (uint8_t)(disp >> 16), (uint8_t)(disp >> 24)};
    std::memcpy(code.data() + 0x100, rip, 7);
    // @0x200: call rel32 -> target. len 5; rel = target-(base+0x200+5).
    uint32_t rel = (uint32_t)(target - (base + 0x200 + 5));
    uint8_t call[5] = {0xE8, (uint8_t)rel, (uint8_t)(rel >> 8), (uint8_t)(rel >> 16), (uint8_t)(rel >> 24)};
    std::memcpy(code.data() + 0x200, call, 5);

    FakeProcessHandle proc({
        {{base, code.size(), MemProt::ReadExec, MemType::Image, MemState::Committed, "/tmp/game"}, code},
    }, {
        {base, code.size(), "game", "/tmp/game", true},
    });

    ce::CodeAnalyzer an;
    ce::ModuleInfo mod{base, code.size(), "game", "/tmp/game", true};
    auto refs = an.findReferencesTo(proc, mod, target);
    bool hasRip = false, hasCall = false;
    for (const auto& r : refs) {
        if (r.address == base + 0x100) hasRip = true;
        if (r.address == base + 0x200) hasCall = true;
    }
    printf("  finds rip-relative + call references to a data address: %s (%zu refs)\n",
           (hasRip && hasCall) ? "OK" : "FAILED", refs.size());
}

// Decoding an instruction's memory operand + resolving the address it accesses
// from register state (the primitive behind "find what addresses this
// instruction accesses" and richer disassembly display).
// The disassembler is multi-arch (Capstone). Verify it decodes x86-32, ARM32,
// and ARM64 — the non-hardware, testable slices of #25 (ARM) and #26 (32-bit).
// Arches Capstone was built without are reported SKIPPED, not FAILED.
void test_disassembler_multiarch() {
    printf("\n── Test: multi-arch disassembly ──\n");
    auto tryOne = [](Arch arch, std::vector<uint8_t> bytes, const std::string& mnem) -> int {
        try {
            Disassembler dis(arch);
            auto insns = dis.disassemble(0x1000, {bytes.data(), bytes.size()}, 1);
            if (insns.empty()) return 0;
            return insns[0].mnemonic == mnem ? 1 : 0;
        } catch (const std::exception&) { return -1; }   // arch unsupported by Capstone
    };
    int x32 = tryOne(Arch::X86_32, {0xC3}, "ret");                     // ret
    int a32 = tryOne(Arch::ARM32,  {0x00, 0xF0, 0x20, 0xE3}, "nop");   // 0xE320F000
    int a64 = tryOne(Arch::ARM64,  {0x1F, 0x20, 0x03, 0xD5}, "nop");   // 0xD503201F
    auto s = [](int r) { return r == 1 ? "OK" : r == 0 ? "FAILED" : "SKIPPED"; };
    bool ok = x32 == 1 && a32 != 0 && a64 != 0;   // x86-32 must work; ARM OK or skipped
    printf("  x86-32/ARM32/ARM64 decode: %s (x32=%s arm32=%s arm64=%s)\n",
           ok ? "OK" : "FAILED", s(x32), s(a32), s(a64));
}

void test_effective_address() {
    printf("\n── Test: instruction effective-address ──\n");
    Disassembler dis(Arch::X86_64);

    // mov eax, [rbx + rcx*4 + 0x10]  ->  8B 44 8B 10
    uint8_t code1[] = {0x8B, 0x44, 0x8B, 0x10};
    auto i1 = dis.disassemble(0x1000, code1, 1);
    bool ok1 = false;
    if (!i1.empty()) {
        CpuContext ctx{}; ctx.rbx = 0x2000; ctx.rcx = 0x3;
        uintptr_t ea = computeEffectiveAddress(i1[0], ctx);
        ok1 = i1[0].memory.present && !i1[0].memory.ripRelative &&
              i1[0].memory.baseReg == "rbx" && i1[0].memory.indexReg == "rcx" &&
              i1[0].memory.scale == 4 &&
              ea == static_cast<uintptr_t>(0x2000 + 0x3 * 4 + 0x10);
    }
    printf("  base+index*scale+disp: %s\n", ok1 ? "OK" : "FAILED");

    // mov eax, [rip + 0x100]  ->  8B 05 00 01 00 00  (EA = next_rip + 0x100)
    uint8_t code2[] = {0x8B, 0x05, 0x00, 0x01, 0x00, 0x00};
    auto i2 = dis.disassemble(0x1000, code2, 1);
    bool ok2 = false;
    if (!i2.empty()) {
        uintptr_t ea = computeEffectiveAddress(i2[0], CpuContext{});
        ok2 = i2[0].memory.present && i2[0].memory.ripRelative &&
              ea == static_cast<uintptr_t>(0x1000 + i2[0].size + 0x100);
    }
    printf("  rip-relative: %s\n", ok2 ? "OK" : "FAILED");

    // nop  ->  90  (no memory operand)
    uint8_t code3[] = {0x90};
    auto i3 = dis.disassemble(0x1000, code3, 1);
    bool ok3 = !i3.empty() && !i3[0].memory.present &&
               computeEffectiveAddress(i3[0], CpuContext{}) == 0;
    printf("  no-memory instruction: %s\n", ok3 ? "OK" : "FAILED");

    // mov rax, fs:[0x28] -> 64 48 8B 04 25 28 00 00 00: thread-local, and the
    // context has no fs base, so no address rather than 0x28.
    uint8_t code4[] = {0x64, 0x48, 0x8B, 0x04, 0x25, 0x28, 0x00, 0x00, 0x00};
    auto i4 = dis.disassemble(0x1000, code4, 1);
    CpuContext ctx4{}; ctx4.fs = 0x53;
    bool ok4 = !i4.empty() && i4[0].memory.present && i4[0].memory.segmentReg == "fs" &&
               computeEffectiveAddress(i4[0], ctx4) == 0;
    printf("  fs-relative operand reports no address: %s\n", ok4 ? "OK" : "FAILED");
}

void test_managed_runtime_detection() {
    printf("\n── Test: Managed runtime detection ──\n");

    FakeProcessHandle proc({}, {
        {0x100000, 0x20000, "libmonosgen-2.0.so", "/usr/lib/libmonosgen-2.0.so", true},
        {0x200000, 0x30000, "libclrjit.so", "/opt/dotnet/shared/Microsoft.NETCore.App/libclrjit.so", true},
        {0x300000, 0x10000, "libnative.so", "/tmp/libnative.so", true},
    });
    auto runtimes = detectManagedRuntimes(proc);

    FakeProcessHandle nativeOnly({}, {
        {0x400000, 0x10000, "libc.so.6", "/usr/lib/libc.so.6", true},
    });
    auto none = detectManagedRuntimes(nativeOnly);

    bool monoOk = std::any_of(runtimes.begin(), runtimes.end(), [](const ManagedRuntimeInfo& info) {
        return info.kind == ManagedRuntimeKind::Mono &&
            info.name == "Mono" &&
            info.moduleName == "libmonosgen-2.0.so";
    });
    bool coreClrOk = std::any_of(runtimes.begin(), runtimes.end(), [](const ManagedRuntimeInfo& info) {
        return info.kind == ManagedRuntimeKind::CoreCLR &&
            info.name == "CoreCLR" &&
            info.moduleName == "libclrjit.so";
    });

    printf("  Mono/CoreCLR modules: %s\n",
        (monoOk && coreClrOk && none.empty()) ? "OK" : "FAILED");
}

void test_managed_object_enumeration() {
    printf("\n── Test: Managed object enumeration ──\n");

    constexpr uintptr_t metadataBase = 0x500000;
    constexpr uintptr_t heapBase = 0x800000;
    std::vector<uint8_t> metadata(0x200, 0);
    std::vector<uint8_t> heap(0x200, 0);

    uintptr_t playerType = metadataBase + 0x40;
    uintptr_t inventoryType = metadataBase + 0x90;
    uintptr_t nativePointer = 0x12345678;
    std::memcpy(heap.data() + 0x20, &playerType, sizeof(playerType));
    std::memcpy(heap.data() + 0x80, &inventoryType, sizeof(inventoryType));
    std::memcpy(heap.data() + 0xc0, &nativePointer, sizeof(nativePointer));

    FakeProcessHandle proc({
        {{metadataBase, metadata.size(), MemProt::Read, MemType::Image, MemState::Committed, "/opt/dotnet/System.Private.CoreLib.dll"}, metadata},
        {{heapBase, heap.size(), MemProt::ReadWrite, MemType::Private, MemState::Committed, "[managed heap]"}, heap},
    }, {
        {metadataBase, metadata.size(), "System.Private.CoreLib.dll", "/opt/dotnet/System.Private.CoreLib.dll", true},
    });

    ManagedObjectEnumerationConfig config;
    config.runtimeKind = ManagedRuntimeKind::CoreCLR;
    auto objects = enumerateManagedObjects(proc, config);

    config.heapStart = heapBase + 0x70;
    config.heapEnd = heapBase + 0x100;
    config.maxObjects = 1;
    auto bounded = enumerateManagedObjects(proc, config);

    bool playerOk = std::any_of(objects.begin(), objects.end(), [&](const ManagedObjectInfo& object) {
        return object.address == heapBase + 0x20 &&
            object.typeHandle == playerType &&
            object.runtimeKind == ManagedRuntimeKind::CoreCLR &&
            object.regionPath == "[managed heap]";
    });
    bool inventoryOk = std::any_of(objects.begin(), objects.end(), [&](const ManagedObjectInfo& object) {
        return object.address == heapBase + 0x80 && object.typeHandle == inventoryType;
    });
    bool boundedOk = bounded.size() == 1 &&
        bounded.front().address == heapBase + 0x80 &&
        bounded.front().typeHandle == inventoryType;

    printf("  object headers: %s\n",
        (objects.size() == 2 && playerOk && inventoryOk && boundedOk) ? "OK" : "FAILED");
}

void test_managed_type_extraction() {
    printf("\n── Test: Managed type extraction ──\n");

    constexpr uintptr_t metadataBase = 0x510000;
    constexpr uintptr_t heapBase = 0x810000;
    std::vector<uint8_t> metadata(0x300, 0);
    std::vector<uint8_t> heap(0x200, 0);

    uintptr_t playerType = metadataBase + 0x40;
    uintptr_t inventoryType = metadataBase + 0x80;
    uintptr_t playerName = metadataBase + 0x140;
    uintptr_t playerNamespace = metadataBase + 0x180;
    uintptr_t inventoryName = metadataBase + 0x1c0;
    uintptr_t inventoryNamespace = metadataBase + 0x200;

    std::memcpy(metadata.data() + 0x40, &playerName, sizeof(playerName));
    std::memcpy(metadata.data() + 0x48, &playerNamespace, sizeof(playerNamespace));
    std::memcpy(metadata.data() + 0x80, &inventoryName, sizeof(inventoryName));
    std::memcpy(metadata.data() + 0x88, &inventoryNamespace, sizeof(inventoryNamespace));
    std::memcpy(metadata.data() + 0x140, "Player", sizeof("Player"));
    std::memcpy(metadata.data() + 0x180, "Game.Entities", sizeof("Game.Entities"));
    std::memcpy(metadata.data() + 0x1c0, "Inventory", sizeof("Inventory"));
    std::memcpy(metadata.data() + 0x200, "Game.Items", sizeof("Game.Items"));

    std::memcpy(heap.data() + 0x20, &playerType, sizeof(playerType));
    std::memcpy(heap.data() + 0x80, &inventoryType, sizeof(inventoryType));
    std::memcpy(heap.data() + 0xa0, &playerType, sizeof(playerType));

    FakeProcessHandle proc({
        {{metadataBase, metadata.size(), MemProt::Read, MemType::Image, MemState::Committed, "/opt/dotnet/System.Private.CoreLib.dll"}, metadata},
        {{heapBase, heap.size(), MemProt::ReadWrite, MemType::Private, MemState::Committed, "[managed heap]"}, heap},
    }, {
        {metadataBase, metadata.size(), "System.Private.CoreLib.dll", "/opt/dotnet/System.Private.CoreLib.dll", true},
    });

    ManagedObjectEnumerationConfig objectConfig;
    objectConfig.runtimeKind = ManagedRuntimeKind::CoreCLR;
    auto objects = enumerateManagedObjects(proc, objectConfig);

    ManagedTypeExtractionConfig typeConfig;
    typeConfig.runtimeKind = ManagedRuntimeKind::CoreCLR;
    auto types = extractManagedObjectTypes(proc, objects, typeConfig);

    bool playerOk = std::any_of(types.begin(), types.end(), [&](const ManagedTypeInfo& type) {
        return type.typeHandle == playerType &&
            type.name == "Player" &&
            type.namespaceName == "Game.Entities" &&
            type.runtimeKind == ManagedRuntimeKind::CoreCLR;
    });
    bool inventoryOk = std::any_of(types.begin(), types.end(), [&](const ManagedTypeInfo& type) {
        return type.typeHandle == inventoryType &&
            type.name == "Inventory" &&
            type.namespaceName == "Game.Items";
    });

    printf("  type names: %s\n",
        (objects.size() == 3 && types.size() == 2 && playerOk && inventoryOk) ? "OK" : "FAILED");
}

void test_gdb_remote_client() {
    printf("\n── Test: GDB remote client ──\n");

    auto checksum = [](const std::string& payload) {
        uint8_t sum = 0;
        for (unsigned char c : payload)
            sum = static_cast<uint8_t>(sum + c);
        return sum;
    };
    auto sendPacket = [&](int fd, const std::string& payload) {
        char suffix[4];
        std::snprintf(suffix, sizeof(suffix), "#%02x", checksum(payload));
        std::string packet = "$" + payload + suffix;
        ::send(fd, packet.data(), packet.size(), 0);
        char ack = 0;
        ::recv(fd, &ack, 1, MSG_WAITALL);
    };
    auto readPacket = [](int fd) {
        char c = 0;
        do {
            if (::recv(fd, &c, 1, MSG_WAITALL) != 1)
                return std::string{};
        } while (c != '$');

        std::string payload;
        while (::recv(fd, &c, 1, MSG_WAITALL) == 1 && c != '#')
            payload.push_back(c);
        char ignored[2] = {};
        ::recv(fd, ignored, 2, MSG_WAITALL);
        ::send(fd, "+", 1, 0);
        return payload;
    };

    int server = ::socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    bool setupOk = server >= 0 &&
        ::bind(server, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0 &&
        ::listen(server, 1) == 0;
    socklen_t addrLen = sizeof(addr);
    if (setupOk)
        setupOk = ::getsockname(server, reinterpret_cast<sockaddr*>(&addr), &addrLen) == 0;

    if (!setupOk) {
        if (server >= 0) ::close(server);
        printf("  packet exchange: FAILED\n");
        return;
    }

    bool serverOk = false;
    std::thread stub([&]() {
        int client = ::accept(server, nullptr, nullptr);
        if (client < 0)
            return;

        auto first = readPacket(client);
        sendPacket(client, "01020304");
        auto second = readPacket(client);
        sendPacket(client, "11223344");
        // gdbserver run-length encodes 14 more zeros with the count '+'.
        auto third = readPacket(client);
        sendPacket(client, "10*+");

        serverOk = first == "g" && second == "m1000,4" && third == "m2000,8";
        ::close(client);
    });

    GdbRemoteClient client;
    std::string error;
    bool connected = client.connectTcp("127.0.0.1", ntohs(addr.sin_port), error);
    std::expected<std::string, std::string> regs = std::unexpected(error);
    std::expected<std::vector<uint8_t>, std::string> mem = std::unexpected(error);
    std::expected<std::vector<uint8_t>, std::string> runLength = std::unexpected(error);
    if (connected) {
        regs = client.readRegisters();
        mem = client.readMemory(0x1000, 4);
        runLength = client.readMemory(0x2000, 8);
    }
    stub.join();
    bool disconnectOk = connected && !client.readRegisters() && !client.readRegisters();
    client.close();
    ::close(server);

    bool ok = connected &&
        regs && *regs == "01020304" &&
        mem && *mem == std::vector<uint8_t>({0x11, 0x22, 0x33, 0x44}) &&
        serverOk;
    printf("  packet exchange: %s\n", ok ? "OK" : "FAILED");
    printf("  run-length counts '+' and '-' as gdbserver sends them: %s\n",
           runLength && *runLength == std::vector<uint8_t>({0x10, 0, 0, 0, 0, 0, 0, 0}) ? "OK" : "FAILED");
    printf("  disconnected GDB peer returns errors without SIGPIPE: %s\n", disconnectOk ? "OK" : "FAILED");
}

// Only our own processes are opened, even with cap_sys_ptrace (the .deb sets
// it on the binaries to get past Yama).
void test_process_owner_check() {
    printf("\n── Test: Other users' processes are refused ──\n");
    const bool self = ce::processOwnedByCaller(getpid());
    bool foreign = true;
    if (getuid() != 0) {
        ce::os::LinuxProcessHandle init(1);   // root's
        uint8_t byte = 0;
        foreign = !ce::processOwnedByCaller(1) && init.targetDescription().otherOwner && !init.read(0x1000, &byte, 1) &&
                  ce::seizeIfOwned(1, 0) == -1 && errno == EPERM &&
                  ce::targetOperationError(init, ce::TargetFeature::ReadMemory).find("another user") != std::string::npos;
    }
    printf("  own processes allowed, another user's refused: %s\n", self && foreign ? "OK" : "FAILED");
}

void test_ceserver_client() {
    printf("\n── Test: ceserver TCP client ──\n");

    int server = ::socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    bool setupOk = server >= 0 &&
        ::bind(server, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0 &&
        ::listen(server, 1) == 0;
    socklen_t addrLen = sizeof(addr);
    if (setupOk)
        setupOk = ::getsockname(server, reinterpret_cast<sockaddr*>(&addr), &addrLen) == 0;

    if (!setupOk) {
        if (server >= 0) ::close(server);
        printf("  version handshake: FAILED\n");
        return;
    }

    bool serverOk = false;
    std::thread stub([&]() {
        int client = ::accept(server, nullptr, nullptr);
        if (client < 0)
            return;

        uint8_t command = 0xff;
        ::recv(client, &command, sizeof(command), MSG_WAITALL);
        int32_t protocol = 6;
        const std::string version = "CHEATENGINE Network 2.3";
        uint8_t size = static_cast<uint8_t>(version.size());
        ::send(client, &protocol, sizeof(protocol), 0);
        ::send(client, &size, sizeof(size), 0);
        ::send(client, version.data(), version.size(), 0);
        serverOk = command == 0;
        ::close(client);
    });

    CEServerClient client;
    std::string error;
    bool connected = client.connectTcp("127.0.0.1", ntohs(addr.sin_port), error);
    std::expected<CEServerVersionInfo, std::string> version = std::unexpected(error);
    if (connected)
        version = client.getVersion();
    stub.join();
    bool disconnectOk = connected && !client.getVersion() && !client.getVersion();
    client.close();
    ::close(server);

    bool ok = connected &&
        version &&
        version->protocolVersion == 6 &&
        version->versionString == "CHEATENGINE Network 2.3" &&
        serverOk;
    printf("  version handshake: %s\n", ok ? "OK" : "FAILED");
    printf("  disconnected ceserver peer returns errors without SIGPIPE: %s\n", disconnectOk ? "OK" : "FAILED");
}

// Exercises the Mono soft-debugger client against an in-process mock agent that
// speaks the real wire framing (13-byte handshake, then 11-byte packet headers).
// Verifies the handshake, VM/Version string+ints decode, VM/AllThreads id decode,
// empty-reply commands, and that a non-zero agent error code is surfaced rather
// than parsed as a body. It cannot prove the cmdset/cmd numbers match a real
// Mono runtime (that needs a live target), but it locks the framing + parsing.
void test_mono_debugger_client() {
    printf("\n── Test: Mono soft-debugger client ──\n");

    int server = ::socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    bool setupOk = server >= 0 &&
        ::bind(server, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0 &&
        ::listen(server, 1) == 0;
    socklen_t addrLen = sizeof(addr);
    if (setupOk)
        setupOk = ::getsockname(server, reinterpret_cast<sockaddr*>(&addr), &addrLen) == 0;
    if (!setupOk) {
        if (server >= 0) ::close(server);
        printf("  setup: FAILED\n");
        return;
    }

    bool handshakeSeen = false;
    std::thread stub([&]() {
        int client = ::accept(server, nullptr, nullptr);
        if (client < 0) return;

        auto recvExact = [&](void* buf, size_t n) {
            size_t got = 0; auto* p = static_cast<uint8_t*>(buf);
            while (got < n) {
                ssize_t r = ::recv(client, p + got, n - got, MSG_WAITALL);
                if (r <= 0) return false;
                got += static_cast<size_t>(r);
            }
            return true;
        };
        auto be32 = [](std::vector<uint8_t>& v, uint32_t x) {
            v.push_back(static_cast<uint8_t>(x >> 24));
            v.push_back(static_cast<uint8_t>(x >> 16));
            v.push_back(static_cast<uint8_t>(x >> 8));
            v.push_back(static_cast<uint8_t>(x));
        };

        // Handshake: the client sends first, the agent echoes it back.
        char hs[13] = {0};
        if (!recvExact(hs, 13)) { ::close(client); return; }
        handshakeSeen = std::memcmp(hs, "DWP-Handshake", 13) == 0;
        ::send(client, "DWP-Handshake", 13, 0);

        for (;;) {
            uint8_t hdr[11];
            if (!recvExact(hdr, 11)) break;
            uint32_t len = static_cast<uint32_t>(hdr[0]) << 24 |
                           static_cast<uint32_t>(hdr[1]) << 16 |
                           static_cast<uint32_t>(hdr[2]) << 8  | hdr[3];
            int32_t id = static_cast<int32_t>(
                static_cast<uint32_t>(hdr[4]) << 24 | static_cast<uint32_t>(hdr[5]) << 16 |
                static_cast<uint32_t>(hdr[6]) << 8  | hdr[7]);
            uint8_t cmdset = hdr[9], cmd = hdr[10];
            std::vector<uint8_t> payload(len > 11 ? len - 11 : 0);
            if (!payload.empty() && !recvExact(payload.data(), payload.size())) break;

            std::vector<uint8_t> body;
            uint16_t error = 0;
            // Real mono CmdVM numbers: VERSION=1, ALL_THREADS=2, SUSPEND=3, RESUME=4.
            if (cmdset == 1 && cmd == 1) {              // VM/Version
                const std::string ver = "Mono mock 1.0";
                be32(body, static_cast<uint32_t>(ver.size()));
                body.insert(body.end(), ver.begin(), ver.end());
                be32(body, 2);   // major
                be32(body, 55);  // minor
            } else if (cmdset == 1 && cmd == 2) {       // VM/AllThreads
                be32(body, 2);
                be32(body, 0x1111u);   // 4-byte object ids (buffer_add_id)
                be32(body, 0x2222u);
            } else if (cmdset == 1 && (cmd == 3 || cmd == 4)) {
                // VM/Suspend, VM/Resume: success with an empty body.
            } else {
                error = 57;                              // unknown command
            }

            std::vector<uint8_t> reply;
            be32(reply, static_cast<uint32_t>(11 + body.size()));
            be32(reply, static_cast<uint32_t>(id));
            reply.push_back(0x80);                       // reply flag
            reply.push_back(static_cast<uint8_t>(error >> 8));
            reply.push_back(static_cast<uint8_t>(error));
            reply.insert(reply.end(), body.begin(), body.end());
            ::send(client, reply.data(), reply.size(), 0);
        }
        ::close(client);
    });

    ce::os::MonoDebuggerClient mono;
    bool connOk = mono.connectTcp("127.0.0.1", ntohs(addr.sin_port)).has_value();

    auto ver = mono.getVersion();
    bool verOk = ver && ver->vmVersion == "Mono mock 1.0" &&
        ver->majorVersion == 2 && ver->minorVersion == 55;

    auto threads = mono.vmAllThreads();
    bool threadsOk = threads && threads->size() == 2 &&
        (*threads)[0] == 0x1111 && (*threads)[1] == 0x2222;

    bool suspendOk = mono.vmSuspend().has_value() && mono.vmResume().has_value();

    // An unknown command must surface the agent's error code, not decode garbage.
    auto bad = mono.sendCommand(99, 99, {});
    bool errorOk = !bad.has_value() && bad.error().find("57") != std::string::npos;

    mono.close();
    stub.join();
    ::close(server);

    printf("  handshake + connect: %s\n", (connOk && handshakeSeen) ? "OK" : "FAILED");
    printf("  VM/Version parse: %s\n", verOk ? "OK" : "FAILED");
    printf("  VM/AllThreads parse: %s\n", threadsOk ? "OK" : "FAILED");
    printf("  suspend/resume: %s\n", suspendOk ? "OK" : "FAILED");
    printf("  agent error surfaced: %s\n", errorOk ? "OK" : "FAILED");
}

// ProcessWatcher polls /proc for a newly-appearing process whose comm matches a
// name. Testing it deterministically hinges on comm being inherited across fork:
// if the test process sets ITS OWN name to the target before forking, the child
// is born already matching, so the watcher's single read-on-first-sighting can
// never race a not-yet-renamed child. start() snapshots the baseline
// synchronously before spawning its thread, so a child forked after start()
// returns is guaranteed to be a NEW pid (not in the baseline) and must fire.
void test_process_watcher() {
    printf("\n── Test: process watcher ──\n");

    char original[16] = {0};
    prctl(PR_GET_NAME, original, 0, 0, 0);
    const char* target = "ceprocwatch";   // <= 15 chars (TASK_COMM_LEN limit)
    prctl(PR_SET_NAME, target, 0, 0, 0);

    ce::os::ProcessWatcher watcher;
    std::atomic<pid_t> firedPid{0};
    watcher.start(target, [&](pid_t pid, const std::string&) {
        pid_t expected = 0;
        firedPid.compare_exchange_strong(expected, pid);  // record the first hit
    }, /*pollIntervalMs=*/25);

    // Baseline is already captured; a child forked now inherits "ceprocwatch".
    pid_t child = fork();
    if (child == 0) {
        prctl(PR_SET_PDEATHSIG, SIGKILL);  // don't linger if the test process dies
        for (;;) pause();                  // hold the inherited comm until killed
        _exit(0);
    }
    prctl(PR_SET_NAME, original, 0, 0, 0); // restore ours; child keeps its copy

    bool detected = false;
    if (child > 0) {
        for (int i = 0; i < 500 && !detected; ++i) {
            if (firedPid.load() == child) detected = true;
            else usleep(10 * 1000);        // up to ~5s
        }
    }

    watcher.stop();
    if (child > 0) { kill(child, SIGKILL); waitpid(child, nullptr, 0); }

    printf("  detects a newly-launched matching process: %s\n", detected ? "OK" : "FAILED");

    // A program name longer than comm's 15 characters still matches, through
    // argv[0]. A copy of sleep under a long name stands in for the game.
    const auto program = std::filesystem::temp_directory_path() / "ce_a_rather_long_game_name";
    std::error_code ec;
    // A copy of busybox (Alpine's sleep) runs no applet under another name.
    const bool busybox = std::filesystem::canonical("/bin/sleep", ec).filename() == "busybox";
    if (busybox) printf("  matches a program name longer than 15 characters: SKIPPED (sleep is busybox here)\n");
    if (!busybox) std::filesystem::copy_file("/bin/sleep", program, std::filesystem::copy_options::overwrite_existing, ec);
    if (!busybox && !ec) {
        ce::os::ProcessWatcher longWatcher;
        std::atomic<pid_t> found{0};
        longWatcher.start("ce_a_rather_long_game_name", [&](pid_t pid, const std::string&) {
            pid_t expected = 0;
            found.compare_exchange_strong(expected, pid);
        }, 25);
        pid_t game = fork();
        if (game == 0) {
            prctl(PR_SET_PDEATHSIG, SIGKILL);
            execl(program.c_str(), program.c_str(), "30", (char*)nullptr);
            _exit(127);
        }
        bool longDetected = false;
        for (int i = 0; i < 500 && !longDetected && game > 0; ++i) {
            if (found.load() == game) longDetected = true;
            else usleep(10 * 1000);
        }
        longWatcher.stop();
        if (game > 0) { kill(game, SIGKILL); waitpid(game, nullptr, 0); }
        std::filesystem::remove(program, ec);
        printf("  matches a program name longer than 15 characters: %s\n", longDetected ? "OK" : "FAILED");
    }
}

// Validates MonoDebuggerClient against a REAL mono soft-debugger agent (not just
// the mock): compiles a tiny C# program, runs it under mono with
// --debugger-agent server=y,suspend=y, and confirms the client's handshake +
// VM/Version + VM/AllThreads framing decodes the genuine agent's replies. Proves
// the wire framing matches real mono, not only our own encoder. Skips without a
// mono runtime (e.g. in CI, which does not install mono).
void test_mono_debugger_real_agent() {
    printf("\n── Test: Mono soft-debugger client vs real mono agent ──\n");

    if (std::system("which mono mcs >/dev/null 2>&1") != 0) {
        printf("  real handshake + VM/Version + AllThreads: SKIPPED (no mono runtime)\n");
        return;
    }

    auto dir = std::filesystem::temp_directory_path();
    auto cs  = dir / "ce_mono_probe.cs";
    auto exe = dir / "ce_mono_probe.exe";
    {
        std::ofstream o(cs);
        o << "class CeMonoProbe { static void Main() {"
             " System.Threading.Thread.Sleep(60000); } }\n";
    }
    if (std::system(("mcs -out:'" + exe.string() + "' '" + cs.string() + "' 2>/dev/null").c_str()) != 0) {
        printf("  real handshake + VM/Version + AllThreads: SKIPPED (mcs compile failed)\n");
        std::filesystem::remove(cs);
        return;
    }

    // Reserve an ephemeral loopback port (bind then close) for the agent.
    int probe = ::socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    ::bind(probe, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
    socklen_t al = sizeof(addr);
    ::getsockname(probe, reinterpret_cast<sockaddr*>(&addr), &al);
    uint16_t port = ntohs(addr.sin_port);
    ::close(probe);

    std::string agentArg = "--debugger-agent=transport=dt_socket,server=y,address=127.0.0.1:" +
        std::to_string(port) + ",suspend=y";
    pid_t mono = fork();
    if (mono == 0) {
        execlp("mono", "mono", agentArg.c_str(), exe.string().c_str(), (char*)nullptr);
        _exit(127);
    }

    bool ok = false;
    std::string detail;
    if (mono > 0) {
        ce::os::MonoDebuggerClient client;
        bool connected = false;
        for (int i = 0; i < 80 && !connected; ++i) {   // up to ~8s for the agent
            if (client.connectTcp("127.0.0.1", port)) connected = true;
            else usleep(100 * 1000);
        }
        if (connected) {
            auto ver = client.getVersion();
            auto threads = client.vmAllThreads();
            ok = ver.has_value() && !ver->vmVersion.empty() && ver->majorVersion >= 1 &&
                 threads.has_value() && !threads->empty();
            if (!ver) detail = "getVersion: " + ver.error();
            else if (!threads) detail = "vmAllThreads: " + threads.error();
            else detail = "version='" + ver->vmVersion + "' threads=" +
                          std::to_string(threads->size());
        } else {
            detail = "could not connect to agent";
        }
        client.close();
        kill(mono, SIGKILL);
        waitpid(mono, nullptr, 0);
    }

    printf("  real handshake + VM/Version + AllThreads: %s (%s)\n",
           ok ? "OK" : "FAILED", detail.c_str());

    std::filesystem::remove(cs);
    std::filesystem::remove(exe);
}

// Cheat Engine's built-in big-endian custom types ("4 Byte Big Endian" and
// the others, common in emulator tables) load as typed big-endian records
// and save back as CE's Custom type.
void test_ce_big_endian_custom_types() {
    printf("\n── Test: CE big-endian custom types ──\n");
    const std::string xml =
        "<CheatTable><CheatEntries>"
        "<CheatEntry><ID>1</ID><Description>\"HP\"</Description><VariableType>Custom</VariableType>"
        "<CustomType>4 Byte Big Endian</CustomType><Address>80001000</Address></CheatEntry>"
        "<CheatEntry><ID>2</ID><Description>\"Speed\"</Description><VariableType>Custom</VariableType>"
        "<CustomType>Float Big Endian</CustomType><Address>80001004</Address></CheatEntry>"
        "<CheatEntry><ID>3</ID><Description>\"Lives\"</Description><VariableType>Custom</VariableType>"
        "<CustomType>2 Byte Big Endian</CustomType><Address>80001008</Address></CheatEntry>"
        "<CheatEntry><ID>4</ID><Description>\"Other\"</Description><VariableType>Custom</VariableType>"
        "<CustomType>My Own Type</CustomType><Address>8000100C</Address></CheatEntry>"
        "</CheatEntries></CheatTable>";
    ce::CheatTable table;
    const bool loaded = table.loadFromString(xml) && table.entries.size() == 4;
    auto find = [&](int id) -> const ce::CheatEntry* {
        for (const auto& e : table.entries) if (e.id == id) return &e;
        return nullptr;
    };
    if (loaded && (!find(1) || !find(2) || !find(3) || !find(4))) {
        printf("  big-endian custom types: FAILED (ids:");
        for (const auto& e : table.entries) printf(" %d", e.id);
        printf(")\n");
        return;
    }
    if (!loaded) { printf("  big-endian custom types: FAILED (not loaded, %zu entries)\n", table.entries.size()); return; }
    const bool typed = loaded && find(1)->type == ValueType::Int32 && find(1)->dataByteOrder == ByteOrder::Big &&
                       find(2)->type == ValueType::Float && find(3)->type == ValueType::Int16 &&
                       find(4)->type == ValueType::Custom && find(4)->customTypeName == "My Own Type";
    const std::string file = (std::filesystem::temp_directory_path() / "wolfce_bigendian.CT").string();
    ce::CheatTable again;
    std::string saved;
    if (loaded && table.save(file)) {
        std::ifstream in(file);
        saved.assign(std::istreambuf_iterator<char>(in), {});
        again.load(file);
    }
    std::filesystem::remove(file);
    const bool roundTrip = saved.find("<VariableType>Custom</VariableType>") != std::string::npos &&
                           saved.find("<CustomType>4 Byte Big Endian</CustomType>") != std::string::npos &&
                           saved.find("<VariableType>4 Bytes</VariableType>") == std::string::npos &&
                           again.entries.size() == 4 && again.entries[0].type == ValueType::Int32 &&
                           again.entries[0].dataByteOrder == ByteOrder::Big;
    // Changed to a plain little-endian record, it is saved as one.
    ce::CheatTable changed = table;
    changed.entries[0].dataByteOrder = ByteOrder::Little;
    std::string plain;
    const std::string file2 = file + "2";
    if (changed.save(file2)) { std::ifstream in(file2); plain.assign(std::istreambuf_iterator<char>(in), {}); }
    std::filesystem::remove(file2);
    const bool edited = plain.find("<VariableType>4 Bytes</VariableType>") != std::string::npos;
    printf("  big-endian custom types load typed and save as CE wrote them: %s\n", typed && roundTrip && edited ? "OK" : "FAILED");

    // <DropDownListLink>: the record shows the linked record's list, and is
    // saved with its link only.
    const std::string linked =
        "<CheatTable><CheatEntries>"
        "<CheatEntry><ID>1</ID><Description>\"Mode\"</Description><DropDownList>0:Off\n1:On</DropDownList>"
        "<VariableType>Byte</VariableType><Address>10</Address></CheatEntry>"
        "<CheatEntry><ID>2</ID><Description>\"Other\"</Description><DropDownListLink>Mode</DropDownListLink>"
        "<VariableType>Byte</VariableType><Address>11</Address></CheatEntry>"
        "</CheatEntries></CheatTable>";
    ce::CheatTable links;
    std::string linkSaved;
    const std::string file3 = file + "3";
    const bool linkLoaded = links.loadFromString(linked) && links.entries.size() == 2 && links.entries[1].dropdownList == "0:Off\n1:On";
    if (linkLoaded && links.save(file3)) { std::ifstream in(file3); linkSaved.assign(std::istreambuf_iterator<char>(in), {}); }
    std::filesystem::remove(file3);
    size_t lists = 0;
    for (size_t at = linkSaved.find("<DropDownList>"); at != std::string::npos; at = linkSaved.find("<DropDownList>", at + 1)) ++lists;
    const bool linkOk = linkLoaded && lists == 1 && linkSaved.find("<DropDownListLink>Mode</DropDownListLink>") != std::string::npos;
    printf("  a linked dropdown list shows the other record's list and saves as its link: %s\n", linkOk ? "OK" : "FAILED");

    // Hotkey sounds: read from the hotkey, kept through a save, and found
    // (Wolf CE's own tone for CE's built-in "Activate", a file embedded in
    // the table by name).
    const std::string sounds =
        "<CheatTable><CheatEntries><CheatEntry><ID>1</ID><Description>\"God\"</Description>"
        "<VariableType>4 Bytes</VariableType><Address>10</Address><Hotkeys><Hotkey><Action>Toggle Activation</Action>"
        "<Keys><Key>112</Key></Keys><ID>0</ID><ActivateSound>Activate</ActivateSound>"
        "<DeactivateSound TTS=\"EN\">God mode off</DeactivateSound></Hotkey></Hotkeys></CheatEntry>"
        "</CheatEntries></CheatTable>";
    ce::CheatTable soundTable;
    bool soundsOk = soundTable.loadFromString(sounds) && soundTable.entries.size() == 1;
    if (soundsOk) {
        const auto hotkeys = ce::recordHotkeys(soundTable.entries[0]);
        soundsOk = hotkeys.size() == 1 && hotkeys[0].activateSound == "Activate" && !hotkeys[0].activateSpeak &&
                   hotkeys[0].deactivateSound == "God mode off" && hotkeys[0].deactivateSpeak;
        const std::string file4 = file + "4";
        std::string text;
        if (soundTable.save(file4)) { std::ifstream in(file4); text.assign(std::istreambuf_iterator<char>(in), {}); }
        std::filesystem::remove(file4);
        soundsOk = soundsOk && text.find("<ActivateSound>Activate</ActivateSound>") != std::string::npos &&
                   text.find("<DeactivateSound TTS=\"EN\">God mode off</DeactivateSound>") != std::string::npos;
        // Edited in the Hotkeys dialog and stored again, the sounds stay.
        ce::CheatEntry edited = soundTable.entries[0];
        ce::setRecordHotkeys(edited, hotkeys);
        soundsOk = soundsOk && ce::recordHotkeys(edited) == hotkeys;
    }
    const auto cache = std::filesystem::temp_directory_path() / "wolfce_sound_cache";
    const char* oldCache = std::getenv("XDG_CACHE_HOME");
    const std::string savedCache = oldCache ? oldCache : "";
    setenv("XDG_CACHE_HOME", cache.c_str(), 1);
    const std::string tone = ce::hotkeySoundFile("Activate", "");
    std::string header;
    if (!tone.empty()) { std::ifstream in(tone, std::ios::binary); header.resize(4); in.read(header.data(), 4); }
    auto sections = ce::withTableFile("", "Beep.wav", std::string("RIFFfakeWAVE"));
    const std::string embedded = sections ? ce::hotkeySoundFile("Beep", *sections) : std::string();
    std::string embeddedData;
    if (!embedded.empty()) { std::ifstream in(embedded, std::ios::binary); embeddedData.assign(std::istreambuf_iterator<char>(in), {}); }
    const bool found = header == "RIFF" && embeddedData == "RIFFfakeWAVE" && ce::hotkeySoundFile("NoSuchSound", "").empty();
    if (oldCache) setenv("XDG_CACHE_HOME", savedCache.c_str(), 1); else unsetenv("XDG_CACHE_HOME");
    std::filesystem::remove_all(cache);
    printf("  hotkey sounds are read, kept through a save and an edit, and found: %s\n", soundsOk && found ? "OK" : "FAILED");

    // CE's <Comments> and <CheatCodes> (its code list) survive a load and a save.
    const std::string extras =
        "<CheatTable><CheatEntries><CheatEntry><ID>1</ID><Description>\"A\"</Description><VariableType>4 Bytes</VariableType>"
        "<Address>10</Address></CheatEntry></CheatEntries>"
        "<CheatCodes><CodeEntry><Description>Code :mov [rax],ecx</Description><AddressString>game.exe+10</AddressString>"
        "<Before><Byte>48</Byte></Before><Actual><Byte>89</Byte></Actual><After><Byte>08</Byte></After></CodeEntry></CheatCodes>"
        "<Comments>Made by someone &amp; friends</Comments></CheatTable>";
    ce::CheatTable extrasTable;
    std::string extrasSaved;
    const std::string file5 = file + "5";
    const bool extrasLoaded = extrasTable.loadFromString(extras) && extrasTable.comment == "Made by someone & friends";
    if (extrasLoaded && extrasTable.save(file5)) { std::ifstream in(file5); extrasSaved.assign(std::istreambuf_iterator<char>(in), {}); }
    std::filesystem::remove(file5);
    const bool extrasOk = extrasLoaded && extrasSaved.find("<Comments>Made by someone &amp; friends</Comments>") != std::string::npos &&
                          extrasSaved.find("<CodeEntry><Description>Code :mov [rax],ecx</Description>") != std::string::npos;
    ce::CheatTable oldWolf;   // a table Wolf CE wrote before, with <Comment>
    const bool oldComment = oldWolf.loadFromString("<CheatTable><Comment>old</Comment><CheatEntries></CheatEntries></CheatTable>") &&
                            oldWolf.comment == "old";
    printf("  the table's comments and CE's code list survive a save: %s\n", extrasOk && oldComment ? "OK" : "FAILED");

    // CE writes some records with attributes (<CheatEntry NoCheckbox="1">):
    // they load with their children, and the attributes are written back.
    const std::string attributed =
        "<CheatTable><CheatEntries><CheatEntry><ID>1</ID><Description>\"Script\"</Description>"
        "<VariableType>Auto Assembler Script</VariableType><AssemblerScript>[ENABLE]\n[DISABLE]\n</AssemblerScript><CheatEntries>"
        "<CheatEntry NoCheckbox=\"1\"><ID>2</ID><Description>\"Info\"</Description><GroupHeader>1</GroupHeader><CheatEntries>"
        "<CheatEntry AllowIncreaseOnActivate=\"1\"><ID>3</ID><Description>\"Gold\"</Description><VariableType>4 Bytes</VariableType><Address>10</Address></CheatEntry>"
        "<CheatEntry/>"
        "</CheatEntries></CheatEntry>"
        "<CheatEntry><ID>4</ID><Description>\"After\"</Description><VariableType>4 Bytes</VariableType><Address>20</Address></CheatEntry>"
        "</CheatEntries></CheatEntry></CheatEntries></CheatTable>";
    ce::CheatTable attrTable;
    std::string attrSaved;
    const std::string file6 = file + "6";
    bool attrOk = attrTable.loadFromString(attributed) && attrTable.entries.size() == 4;
    if (attrOk) {
        attrOk = attrTable.entries[1].entryAttributes == "NoCheckbox=\"1\"" && attrTable.entries[1].parentId == 1 &&
                 attrTable.entries[2].parentId == 2 && attrTable.entries[3].parentId == 1;
        attrTable.entries[2].entryAttributes = "A=\"1\"><Evil/";   // not attributes: not written
        if (attrTable.save(file6)) { std::ifstream in(file6); attrSaved.assign(std::istreambuf_iterator<char>(in), {}); }
    }
    std::filesystem::remove(file6);
    attrOk = attrOk && attrSaved.find("<CheatEntry NoCheckbox=\"1\">") != std::string::npos && attrSaved.find("Evil") == std::string::npos;
    printf("  records with attributes on <CheatEntry> load with their children and keep them: %s\n", attrOk ? "OK" : "FAILED");
}

// Update-proof tables (core/update_proof): a record on "game.exe"+2000 gets a
// symbol that a script finds from the instruction that reads the base. After
// an "update" that moves both that code and the base, the same script finds
// the new place; when the code itself changed, it says which base is lost.
void test_update_proof() {
    printf("\n── Test: update-proof table copies ──\n");
    const uintptr_t image = 0x140000000, heap = 0x500000;
    // mov rax,[rip+disp]; test rax,rax; je +5; mov eax,[rax+0x10]; ret
    auto build = [&](uint32_t code, uint32_t slot, bool changedCode) {
        std::vector<uint8_t> pe(0x3000, 0xCC);
        const uint8_t body[] = {0x48, 0x8B, 0x05, 0, 0, 0, 0, 0x48, 0x85, 0xC0, 0x74, 0x05, 0x8B, 0x40, 0x10, 0xC3};
        std::memcpy(pe.data() + code, body, sizeof(body));
        const int32_t disp = static_cast<int32_t>(slot) - static_cast<int32_t>(code + 7);
        std::memcpy(pe.data() + code + 3, &disp, 4);
        if (changedCode) pe[code + 1] = 0x8D;   // lea instead of mov: the instruction changed
        const uint64_t pointer = heap;
        std::memcpy(pe.data() + slot, &pointer, 8);
        std::vector<uint8_t> data(0x100, 0);
        const int32_t health = 100;
        std::memcpy(data.data() + 0x10, &health, 4);
        return std::make_unique<FakeProcessHandle>(
            std::vector<FakeProcessHandle::Segment>{
                {{image, pe.size(), MemProt::ReadExec, MemType::Image, MemState::Committed, "game.exe"}, pe},
                {{heap, data.size(), MemProt::ReadWrite, MemType::Private, MemState::Committed, ""}, data}},
            std::vector<ModuleInfo>{{image, 0x3000, "game.exe", "game.exe", true}});
    };

    ce::CheatTable table;
    ce::CheatEntry health;
    health.id = 1; health.description = "Health"; health.addressString = "game.exe+2000"; health.offsets = {0x10};
    ce::CheatEntry orphan;
    orphan.id = 2; orphan.description = "Nothing reads this"; orphan.addressString = "\"game.exe\"+2800";
    ce::CheatEntry plain;
    plain.id = 4; plain.description = "A plain address"; plain.addressString = "500010";
    ce::CheatEntry symbolic;
    symbolic.id = 3; symbolic.description = "A registered symbol"; symbolic.addressString = "player+10";
    table.entries = {health, orphan, symbolic, plain};

    auto v1 = build(0x1000, 0x2000, false);
    const auto result = ce::makeUpdateProof(*v1, table);
    const auto* first = result.table.entries.empty() ? nullptr : &result.table.entries.front();
    auto entry = [&](int id) -> const ce::CheatEntry* {
        for (const auto& e : result.table.entries) if (e.id == id) return &e;
        return nullptr;
    };
    bool made = result.anchors.size() == 1 && result.anchors[0].symbol == "wolf_game_2000" &&
                result.anchors[0].pattern.rfind("48 8B 05", 0) == 0 && result.anchors[0].adjust == 0 &&
                result.skipped.size() == 1 && result.skipped[0].find("no instruction") != std::string::npos &&
                first && first->id == 5 && result.scriptRecordId == 5 && !first->autoAsmScript.empty() &&
                entry(1) && entry(1)->addressString == "wolf_game_2000" && entry(1)->offsets == std::vector<int64_t>{0x10} &&
                entry(2) && entry(2)->addressString == "\"game.exe\"+2800" &&
                entry(3) && entry(3)->addressString == "player+10" && entry(4) && entry(4)->addressString == "500010" &&
                table.entries[0].addressString == "game.exe+2000";
    printf("  the base read by code gets a symbol and a script; the rest is kept: %s\n", made ? "OK" : "FAILED");
    if (!made) printf("%s\n", ce::updateProofReport(result).c_str());

    // The script's Lua, run against each version of the game.
    const std::string script = ce::updateProofScript(result.anchors);
    const size_t lua = script.find("{$lua}"), asmEnd = script.find("{$asm}");
    const std::string enable = lua == std::string::npos || asmEnd == std::string::npos ? "" : script.substr(lua + 6, asmEnd - lua - 6);
    auto runOn = [&](ProcessHandle& game, std::string& error) -> uintptr_t {
        SymbolResolver resolver;
        ce::LuaEngine engine;
        engine.setProcess(&game);
        engine.setResolver(&resolver);
        error = engine.execute(enable);
        auto found = engine.evalToString("return tostring(getAddressSafe('wolf_game_2000'))");
        return found && *found != "nil" ? static_cast<uintptr_t>(std::stoull(*found)) : 0;
    };
    std::string error1, error2, error3;
    const uintptr_t at1 = runOn(*v1, error1);
    auto v2 = build(0x1480, 0x2640, false);   // the update: code and base both moved
    const uintptr_t at2 = runOn(*v2, error2);
    auto v3 = build(0x1480, 0x2640, true);    // an update that changed the instruction
    const uintptr_t at3 = runOn(*v3, error3);
    bool found = !enable.empty() && error1.empty() && at1 == image + 0x2000 && error2.empty() && at2 == image + 0x2640 &&
                 at3 == 0 && error3.find("wolf_game_2000") != std::string::npos;
    printf("  after an update the script finds the moved base; changed code names the lost base: %s\n", found ? "OK" : "FAILED");
    if (!found) printf("    %s | %s | %s | %llx %llx\n", error1.c_str(), error2.c_str(), error3.c_str(),
                       (unsigned long long)at1, (unsigned long long)at2);

    auto a = ce::parseModuleBase("game.exe+1A2B"), b = ce::parseModuleBase("\"Game Name.exe\" + 0x10"),
         c = ce::parseModuleBase("libstdc++.so.6+20");
    bool parse = a && a->module == "game.exe" && a->offset == 0x1A2B && b && b->module == "Game Name.exe" && b->offset == 0x10 &&
                 c && c->module == "libstdc++.so.6" && c->offset == 0x20 && !ce::parseModuleBase("500010") &&
                 !ce::parseModuleBase("[game.exe+10]+4") && !ce::parseModuleBase("game.exe+zz") &&
                 ce::parseModuleBase("prog+10") && ce::parseModuleBase("prog+10")->module == "prog" &&
                 ce::makeUpdateProof(*v1, ce::CheatTable{}).anchors.empty();
    printf("  module bases parsed; symbols and numbers left alone: %s\n", parse ? "OK" : "FAILED");
    {
        // A machine Wolf CE has no disassembler for: every base is skipped
        // with a reason, nothing is thrown (found by fuzz_update_proof).
        struct NoMachine final : FakeProcessHandle {
            using FakeProcessHandle::FakeProcessHandle;
            TargetDescription targetDescription() override { return ProcessHandle::targetDescription(); }
        };
        NoMachine unknown(std::vector<FakeProcessHandle::Segment>{}, std::vector<ModuleInfo>{{image, 0x3000, "game.exe", "game.exe", true}});
        bool skipped = false;
        try {
            const auto none = ce::makeUpdateProof(unknown, table);
            skipped = none.anchors.empty() && !none.skipped.empty() &&
                      none.skipped.front().find("only x86") != std::string::npos;
        } catch (const std::exception&) {}
        printf("  a machine with no disassembler: the bases are skipped, nothing thrown: %s\n", skipped ? "OK" : "FAILED");
        g_test_failures += skipped ? 0 : 1;
    }

    // Self-repairing tables (core/base_signatures): the plain table remembers
    // the signature, keeps it through a save and a load, and Repair a Copy...
    // moves the record when an update moved the base. Changed code is listed.
    auto remembered = ce::rememberBaseSignatures(*v1, table);
    const auto saved = ce::tableBaseSignatures(remembered.table);
    const std::string file = (std::filesystem::temp_directory_path() / "wolfce_base_signatures.CT").string();
    ce::CheatTable reloaded, reloadedJson;
    const std::string jsonFile = file + ".json";
    const bool roundTrip = remembered.table.save(file) && reloaded.load(file) && ce::tableBaseSignatures(reloaded).size() == 1 &&
                           remembered.table.saveJson(jsonFile) && reloadedJson.loadAuto(jsonFile) &&
                           ce::tableBaseSignatures(reloadedJson).size() == 1 && reloaded.comment.empty();
    std::filesystem::remove(file);
    std::filesystem::remove(jsonFile);
    const bool rememberedOk = remembered.added.size() == 1 && saved.size() == 1 && saved[0].offset == 0x2000 &&
                              saved[0].pattern.rfind("48 8B 05", 0) == 0 && remembered.skipped.size() == 1 &&
                              remembered.table.entries.size() == table.entries.size() &&
                              remembered.table.entries[0].addressString == "game.exe+2000" && roundTrip;
    ce::TableRepair moved;
    moved.table = reloaded;
    ce::addSignatureRepairs(*v2, moved);
    auto movedEntry = [&](int id) -> std::string {
        for (const auto& e : moved.table.entries) if (e.id == id) return e.addressString;
        return {};
    };
    const auto after = ce::tableBaseSignatures(moved.table);
    const bool repaired = moved.changes.size() == 1 && moved.changes[0].what == "signature" && movedEntry(1) == "game.exe+2640" &&
                          movedEntry(2) == "\"game.exe\"+2800" && after.size() == 1 && after[0].offset == 0x2640 &&
                          moved.needsHandFix.empty() && ce::repairReport(moved).find("game.exe+2640") != std::string::npos;
    ce::TableRepair same;
    same.table = reloaded;
    ce::addSignatureRepairs(*v1, same);   // nothing moved: nothing changes
    ce::TableRepair lost;
    lost.table = reloaded;
    ce::addSignatureRepairs(*v3, lost);
    const bool listed = same.changes.empty() && same.needsHandFix.empty() && lost.changes.empty() && lost.needsHandFix.size() == 1 &&
                        lost.needsHandFix[0].find("no longer has the code") != std::string::npos;
    // A table file is untrusted: a bad signature is dropped, not used.
    ce::CheatTable hostile;
    hostile.rawSectionsXml = "  <WolfCEBaseSignatures><BaseSignature Module=\"game.exe\" Offset=\"zz\" Pattern=\"48\" Field=\"3\" Size=\"7\"/>"
                             "<BaseSignature Module=\"game.exe\" Offset=\"10\" Pattern=\"48;rm\" Field=\"3\" Size=\"7\"/>"
                             "<BaseSignature Module=\"game.exe\" Offset=\"10\" Pattern=\"48 8B\" Field=\"9\" Size=\"7\"/></WolfCEBaseSignatures>\n";
    const bool dropped = ce::tableBaseSignatures(hostile).empty();
    printf("  self-repairing: the signature is remembered and saved, the record follows a moved base, lost code is listed: %s\n",
           rememberedOk && repaired && listed && dropped ? "OK" : "FAILED");
    if (!(rememberedOk && repaired && listed && dropped))
        printf("    remembered=%d repaired=%d listed=%d dropped=%d\n%s\n%s\n", rememberedOk, repaired, listed, dropped,
               ce::rememberBasesReport(remembered).c_str(), ce::repairReport(moved).c_str());
}

// Live objects of an IL2CPP class (analysis/il2cpp_instances) and the Unity
// Lua functions over them (scripting/lua_unity.cpp): the runtime class found
// from its name in the metadata strings, its objects in the heap, and
// player.field symbols. Decoys: a class whose name ends the same
// ("LocalPlayer"), the class pointing at itself, and a module's data slot.
void test_il2cpp_instances() {
    printf("\n── Test: Unity IL2CPP live objects and player.field symbols ──\n");
    auto put64 = [](std::vector<uint8_t>& m, size_t at, uint64_t v) { std::memcpy(m.data() + at, &v, 8); };
    const uintptr_t strings = 0x100000, classes = 0x200000, heap = 0x300000, data = 0x400000;
    std::vector<uint8_t> text(0x100, 0), klasses(0x400, 0), objects(0x200, 0), moduleData(0x100, 0);
    const char names[] = "\0Game\0Player\0LocalPlayer\0Assembly-CSharp\0Hero";
    std::memcpy(text.data(), names, sizeof(names));
    const uintptr_t sGame = strings + 1, sPlayer = strings + 6, sLocal = strings + 13;
    // Il2CppClass: image, gc_desc, name, namespaze ... and a pointer to itself.
    const uintptr_t player = classes, local = classes + 0x200;
    put64(klasses, 0x000, strings + 25); put64(klasses, 0x010, sPlayer); put64(klasses, 0x018, sGame);
    put64(klasses, 0x040, player);   // element_class: the class pointing at itself
    put64(klasses, 0x200, strings + 25); put64(klasses, 0x210, sLocal); put64(klasses, 0x218, sGame);
    // Game.Hero derives from Player: its class holds Player at 0x58 (Il2CppClass.parent).
    const uintptr_t hero = classes + 0x2c0;
    put64(klasses, 0x2c0, strings + 25); put64(klasses, 0x2d0, strings + 41); put64(klasses, 0x2d8, sGame);
    put64(klasses, 0x2c0 + 0x58, player);
    // Objects: two players and a local player.
    put64(objects, 0x00, player); objects[0x10] = 100; put64(objects, 0x18, heap + 0x40);   // target: an object
    put64(objects, 0x40, local);
    put64(objects, 0x80, player); objects[0x90] = 55; put64(objects, 0x98, heap + 0x40);
    put64(objects, 0x100, hero); objects[0x110] = 77; put64(objects, 0x118, heap + 0x40);   // a Hero
    put64(moduleData, 0x08, player);   // a type table in GameAssembly's data: not an object
    // The runtime's per-method records, 0x58 bytes each, also point at the class:
    // closer together than a Player can be, so not objects.
    const uintptr_t records = 0x500000;
    std::vector<uint8_t> methodRecords(0x58 * 5, 0);
    for (size_t i = 0; i < 5; ++i) put64(methodRecords, i * 0x58, player);
    // Two more records, far enough apart, whose "target" is not an object.
    const uintptr_t sparse = 0x600000;
    std::vector<uint8_t> sparseRecords(0x300, 0);
    for (size_t at : {size_t(0), size_t(0x180)}) { put64(sparseRecords, at, player); put64(sparseRecords, at + 0x18, sparse + 0x2f0); }
    auto segment = [](uintptr_t base, std::vector<uint8_t> bytes, MemProt prot, MemType type) {
        return FakeProcessHandle::Segment{{base, bytes.size(), prot, type, MemState::Committed, ""}, std::move(bytes)};
    };
    FakeProcessHandle game({segment(strings, text, MemProt::Read, MemType::Mapped),
                            segment(classes, klasses, MemProt::ReadWrite, MemType::Private),
                            segment(heap, objects, MemProt::ReadWrite, MemType::Private),
                            segment(data, moduleData, MemProt::ReadWrite, MemType::Image),
                            segment(records, methodRecords, MemProt::ReadWrite, MemType::Private),
                            segment(sparse, sparseRecords, MemProt::ReadWrite, MemType::Private)}, {});
    const auto found = ce::findIl2CppRuntimeClasses(game, "Game", "Player");
    // A Player is at least 0x61 bytes and its target (at 0x18) is an object.
    const auto live = ce::findIl2CppInstancesOf(game, "Game.Player", 64, 0x61, {0x18});
    const auto sizedOnly = ce::findIl2CppInstancesOf(game, "Game.Player", 64, 0x61);
    const auto unsized = ce::findIl2CppInstancesOf(game, "Game.Player");
    // With its subclasses: the Hero too, named; without the subclass named, not.
    const auto withHero = ce::findIl2CppInstancesWithSubclasses(game, "Game.Player", {"Game.Hero"}, 64, 0x61, {0x18});
    const auto withoutHero = ce::findIl2CppInstancesWithSubclasses(game, "Game.Player", {}, 64, 0x61, {0x18});
    // Player as an abstract class: only the Hero, its subclass's object.
    const auto abstractPlayer = ce::findIl2CppInstancesWithSubclasses(game, "Game.Player", {"Game.Hero"}, 64, 0x61, {0x18}, false);
    const bool subclasses = abstractPlayer.size() == 1 && abstractPlayer[0].className == "Game.Hero" && withHero.size() == 3 && withHero[0].address == heap && withHero[1].address == heap + 0x80 &&
                            withHero[2].address == heap + 0x100 && withHero[2].className == "Game.Hero" &&
                            withHero[2].klass == hero && withHero[0].className == "Game.Player" && withoutHero.size() == 2;
    printf("  live objects of a class and its subclasses, each with its own class: %s\n", subclasses ? "OK" : "FAILED");
    if (!subclasses) printf("    with=%zu without=%zu\n", withHero.size(), withoutHero.size());
    std::vector<uintptr_t> spaced = {0x1000, 0x1100, 0x1158, 0x11b0, 0x2000};
    ce::dropOverlappingObjects(spaced, 0x60);
    bool instances = found == std::vector<uintptr_t>{player} && live == std::vector<uintptr_t>{heap, heap + 0x80} &&
                     unsized.size() == 9 && sizedOnly.size() == 4 && spaced == std::vector<uintptr_t>{0x1000, 0x2000} &&
                     !ce::il2cppReferencesLookLive(game, sparse, {0x18}) && ce::il2cppReferencesLookLive(game, heap, {0x18}) &&
                     ce::findIl2CppInstancesOf(game, "Game.LocalPlayer") == std::vector<uintptr_t>{heap + 0x40} &&
                     ce::findIl2CppInstancesOf(game, "Other.Player").empty() && ce::findIl2CppInstances(game, 0).empty();
    printf("  the class from its name, its objects in the heap, decoys and the runtime's records refused: %s\n",
           instances ? "OK" : "FAILED");
    if (!instances) printf("    live=%zu unsized=%zu sized=%zu spaced=%zu\n", live.size(), unsized.size(), sizedOnly.size(), spaced.size());

    ce::Il2CppBinaryLayout layout;
    layout.ok = true;
    ce::Il2CppClassLayout cls;
    cls.image = "Assembly-CSharp.dll"; cls.namespaceName = "Game"; cls.name = "Player";
    ce::Il2CppResolvedField health; health.name = "health"; health.offset = 0x10; health.typeEnum = 8; health.typeName = "System.Int32";
    ce::Il2CppResolvedField speed; speed.name = "speed"; speed.offset = 0x14; speed.typeEnum = 0xC; speed.typeName = "System.Single";
    ce::Il2CppResolvedField count; count.name = "count"; count.isStatic = true;
    ce::Il2CppResolvedField score; score.name = "score"; score.offset = 0x60; score.typeEnum = 8; score.typeName = "System.Int32";
    ce::Il2CppResolvedField target; target.name = "target"; target.offset = 0x18; target.typeEnum = 0x12; target.typeName = "Game.LocalPlayer";
    cls.fields = {health, speed, count, score, target};
    ce::Il2CppClassLayout localCls = cls;
    localCls.name = "LocalPlayer";
    // A static class whose name the heap's records match (Vampire Survivors'
    // CharacterController_CreationUtils): no objects, nothing to register.
    ce::Il2CppClassLayout staticCls = localCls;
    staticCls.canHaveObjects = false;
    layout.classes = {cls, localCls};
    ce::cacheIl2CppBridge(game, ce::Il2CppBridge::fromLayout(layout, 0x7f0000000000, "GameAssembly.so"));
    SymbolResolver resolver;
    ce::LuaEngine lua;
    lua.setProcess(&game);
    lua.setResolver(&resolver);
    const std::string error = lua.execute(R"lua(
        local c = unityClasses("player")
        assert(#c == 2 and c[1] == "Game.Player", "classes")
        local p = unityPlayerClasses()
        assert(#p == 2 and p[1] == "Game.Player" and p[2] == "Game.LocalPlayer", "player classes")
        local f = unityFields("Player")
        assert(#f == 5 and f[1].Name == "health" and f[1].Offset == 0x10, "fields")
        -- The method records 0x58 apart are closer than a Player (through score at 0x60),
        -- and the spaced-out ones have no object as their target.
        assert(#unityInstances("Game.Player") == 2, "instances " .. #unityInstances("Game.Player"))
        local at, n = unityRegister("Player", "player")
        assert(at == 0x300000 and n == 5, "register " .. tostring(at) .. " " .. tostring(n))
        assert(getAddress("player.health") == 0x300010 and getAddress("player.speed") == 0x300014, "field symbols")
        assert(readBytes("player.health", 1) == 100, "value")
        local second = unityRegister("Player", "other", 2)
        assert(second == 0x300080 and readBytes("other.health", 1) == 55, "second object")
        assert(unityRegister("Player", "third", 3) == nil, "no third")
        unityUnregister("player")
        assert(getAddressSafe("player.health") == nil, "unregistered")
        assert(not pcall(unityFields, "Nothing"), "unknown class")
    )lua");
    // The same game, LocalPlayer now a static class: its record in the heap is no object.
    layout.classes = {cls, staticCls};
    ce::cacheIl2CppBridge(game, ce::Il2CppBridge::fromLayout(layout, 0x7f0000000000, "GameAssembly.so"));
    const std::string staticError = lua.execute(R"lua(
        assert(#unityInstances("Game.LocalPlayer") == 0, "static class objects " .. #unityInstances("Game.LocalPlayer"))
        assert(unityRegister("Game.LocalPlayer", "nobody") == nil, "static class registered")
        assert(#unityInstances("Game.Player") == 2, "Player still found")
    )lua");
    printf("  an abstract or static class has no objects of its own (unityInstances, unityRegister): %s\n",
           staticError.empty() ? "OK" : "FAILED");
    if (!staticError.empty()) printf("    %s\n", staticError.c_str());
    ce::cacheIl2CppBridge(game, nullptr);
    printf("  unityClasses, unityPlayerClasses, unityFields, unityInstances, unityRegister and unityUnregister: %s\n", error.empty() ? "OK" : "FAILED");
    if (!error.empty()) printf("    %s\n", error.c_str());
}

// Find a Value (core/value_finder): every numeric type at once. A 4-byte
// integer, a float and a double in a small fake game are found from the
// number the game shows; an unknown value by how it changed; undo goes back
// one step; and each candidate shows as its likely type.
void test_value_finder() {
    printf("\n── Test: Find a Value, without knowing the type ──\n");
    const uintptr_t heap = 0x500000;
    std::vector<uint8_t> memory(0x1000, 0);
    auto put = [&](size_t at, auto value) { std::memcpy(memory.data() + at, &value, sizeof(value)); };
    put(0x100, int32_t(731942));        // health
    put(0x200, 731942.0f + 0.5f);       // a float that shows as 731942
    put(0x300, double(2048.25));        // gold, a double
    put(0x400, int32_t(5));             // lives
    put(0x404, int32_t(5));             // a decoy with the same value
    // A fake game whose memory the test changes, as the player would.
    struct WritableGame : FakeProcessHandle {
        uintptr_t base;
        std::vector<uint8_t>& bytes;
        WritableGame(uintptr_t b, std::vector<uint8_t>& m)
            : FakeProcessHandle({{{b, m.size(), MemProt::ReadWrite, MemType::Private, MemState::Committed, ""}, m}}, {}), base(b), bytes(m) {}
        Result<size_t> read(uintptr_t address, void* buffer, size_t size) override {
            if (address < base || address - base >= bytes.size()) return std::unexpected(std::make_error_code(std::errc::bad_address));
            const size_t n = std::min(size, bytes.size() - (address - base));
            std::memcpy(buffer, bytes.data() + (address - base), n);
            return n;
        }
        Result<size_t> write(uintptr_t address, const void* buffer, size_t size) override {
            if (address < base || address - base + size > bytes.size()) return std::unexpected(std::make_error_code(std::errc::bad_address));
            std::memcpy(bytes.data() + (address - base), buffer, size);
            return size;
        }
    };
    auto game = std::make_unique<WritableGame>(heap, memory);
    ce::ValueFinder finder(*game);
    auto first = finder.start("731942");
    auto found = finder.candidates();
    bool shown = first && *first == 2 && found.size() == 2 && found[0].address == heap + 0x100 &&
                 found[0].type == ValueType::Int32 && found[0].value == "731942" && found[1].type == ValueType::Float &&
                 finder.nextStep().find("2 places left") != std::string::npos;
    printf("  the number the game shows finds an integer and a float shown rounded: %s\n", shown ? "OK" : "FAILED");

    ce::ValueFinder gold(*game);
    auto g = gold.start("2048.25");
    bool doubleOk = g && *g == 1 && gold.candidates()[0].type == ValueType::Double &&
                    gold.nextStep().rfind("Found it: a double at 0x500300", 0) == 0;
    printf("  a double, and the sentence that says it is found: %s\n", doubleOk ? "OK" : "FAILED");

    // Lives without a number: unknown, then "it went down" after the game takes one.
    ce::ValueFinder lives(*game);
    auto all = lives.start("");
    const int32_t four = 4;
    game->write(heap + 0x400, &four, 4);
    auto down = lives.refine(ScanCompare::Decreased);
    auto left = lives.candidates();
    bool unknown = all && *all > 100 && down && *down >= 1 &&
                   std::any_of(left.begin(), left.end(), [&](const ce::FoundValue& f) { return f.address == heap + 0x400 && f.type == ValueType::Int32; }) &&
                   std::none_of(left.begin(), left.end(), [&](const ce::FoundValue& f) { return f.address == heap + 0x404; });
    const int32_t three = 3;
    game->write(heap + 0x400, &three, 4);
    auto exact = lives.refine("3");
    bool undone = exact && *exact == 1 && lives.undo() && lives.count() == *down && !lives.undo() &&
                  !lives.refine("not a number") && !lives.refine(ScanCompare::Exact) && !ce::ValueFinder(*game).refine("1");
    printf("  an unknown value by how it changed, undo, and wrong input refused: %s\n", unknown && undone ? "OK" : "FAILED");

    bool likely = ce::likelyValueType(0b111111) == ValueType::Int32 && ce::likelyValueType(0b110000) == ValueType::Float &&
                  ce::likelyValueType(0b100000) == ValueType::Double && ce::likelyValueType(0b000011) == ValueType::Int16 &&
                  ce::likelyValueType(0b000001) == ValueType::Byte;
    printf("  the likely type of each candidate: %s\n", likely ? "OK" : "FAILED");
}

// Scan threads leave the game the CPU: they run at a lower priority (nice
// +10, WOLFCE_SCAN_NICE to change) and, by default, leave a few hardware
// threads free (scanner/memory_scanner).
void test_scan_thread_priority() {
    printf("\n── Test: scan threads give the game the CPU first ──\n");
    const bool counts = ce::defaultScanThreads(32) == 28 && ce::defaultScanThreads(64) == 56 &&
                        ce::defaultScanThreads(4) == 2 && ce::defaultScanThreads(2) == 1 &&
                        ce::defaultScanThreads(1) == 1 && ce::defaultScanThreads(0) == 1;
    printf("  all but a few hardware threads by default: %s\n", counts ? "OK" : "FAILED");

    errno = 0;
    const int base = getpriority(PRIO_PROCESS, static_cast<id_t>(syscall(SYS_gettid)));
    auto niceOfWorker = [](const char* setting) {
        if (setting) setenv("WOLFCE_SCAN_NICE", setting, 1); else unsetenv("WOLFCE_SCAN_NICE");
        int reported = -100, measured = -100;
        std::thread([&] {
            reported = ce::lowerThreadPriorityForScan();
            measured = getpriority(PRIO_PROCESS, static_cast<id_t>(syscall(SYS_gettid)));
        }).join();
        unsetenv("WOLFCE_SCAN_NICE");
        return std::make_pair(reported, measured);
    };
    const auto lowered = niceOfWorker(nullptr), kept = niceOfWorker("0"), five = niceOfWorker("5");
    const int after = getpriority(PRIO_PROCESS, static_cast<id_t>(syscall(SYS_gettid)));
    const bool priority = lowered.first == std::min(19, base + 10) && lowered.second == lowered.first &&
                          kept.second == base && five.second == std::min(19, base + 5) && after == base;
    printf("  a scan thread runs at nice +10 (or WOLFCE_SCAN_NICE), the caller keeps its own: %s\n",
           priority ? "OK" : "FAILED");
    if (!priority)
        printf("    base %d, lowered %d/%d, kept %d, five %d, after %d\n", base, lowered.first, lowered.second,
               kept.second, five.second, after);

    // A scan still finds its value with the workers lowered.
    LinuxProcessHandle self(getpid());
    static volatile int32_t markers[256];
    for (auto& m : markers) m = 0x5CA9F00D;
    ce::MemoryScanner scanner(4);
    ce::ScanConfig config;
    config.valueType = ce::ValueType::Int32;
    config.compareType = ce::ScanCompare::Exact;
    config.intValue = 0x5CA9F00D;
    config.startAddress = reinterpret_cast<uintptr_t>(markers);
    config.stopAddress = config.startAddress + sizeof markers - 1;
    auto result = scanner.firstScan(self, config);
    const bool found = result.count() == 256 && result.address(0) == reinterpret_cast<uintptr_t>(markers);
    printf("  a scan with lowered workers still finds its value: %s\n", found ? "OK" : "FAILED");

#if !defined(__SANITIZE_ADDRESS__) && !defined(__SANITIZE_THREAD__)
    // Under an address-space limit the system refuses most scan threads
    // (each thread's allocator reserves memory of its own): the workers it
    // refuses run on the calling thread, and the scan finds everything.
    // In a child, so the limit stays there.
    const pid_t child = fork();
    if (child == 0) {
        long vmKiB = 0;
        if (FILE* status = std::fopen("/proc/self/status", "r")) {
            char line[256];
            while (std::fgets(line, sizeof line, status))
                if (std::sscanf(line, "VmSize: %ld kB", &vmKiB) == 1) break;
            std::fclose(status);
        }
        // 64 MiB to scan, so the scan wants all its threads, with a marker
        // in each MiB; allocated before the limit.
        const size_t bytes = size_t(64) << 20;
        auto* area = static_cast<int32_t*>(mmap(nullptr, bytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
        if (area == MAP_FAILED) _exit(2);
        for (size_t i = 0; i < bytes / sizeof(int32_t); ++i) area[i] = 1;
        for (size_t mib = 0; mib < 64; ++mib) area[(mib << 20) / sizeof(int32_t)] = 0x5CA9F00D;
        const rlim_t limit = static_cast<rlim_t>(vmKiB + 64 * 1024 + 96 * 1024) * 1024;
        const rlimit as{limit, limit};
        if (vmKiB <= 0 || setrlimit(RLIMIT_AS, &as) != 0) _exit(2);
        bool ok = false;
        try {
            LinuxProcessHandle me(getpid());
            ce::MemoryScanner many(32);
            ce::ScanConfig wide = config;
            wide.startAddress = reinterpret_cast<uintptr_t>(area);
            wide.stopAddress = wide.startAddress + bytes - 1;
            auto limited = many.firstScan(me, wide);
            ok = limited.count() == 64 && limited.address(0) == reinterpret_cast<uintptr_t>(area);
        } catch (...) {}
        _exit(ok ? 0 : 1);
    }
    int status = -1;
    const bool limitedOk = child > 0 && waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0;
    printf("  under an address-space limit the refused scan threads run on the caller: %s\n", limitedOk ? "OK" : "FAILED");
#endif
}

void test_table_search_links() {
    printf("\n── Test: Find tables online ──\n");
    const bool names = ce::tableSearchName("Clair Obscur: Expedition 33") == "Clair Obscur: Expedition 33" &&
                       ce::tableSearchName("/games/E33/Sandfall/Binaries/Win64/SandFall-Win64-Shipping.exe") == "SandFall" &&
                       ce::tableSearchName("Terraria.bin.x86_64") == "Terraria" &&
                       ce::tableSearchName("Hollow_Knight.x86_64") == "Hollow Knight" &&
                       ce::tableSearchName("DOOM 64.exe") == "DOOM 64" && ce::tableSearchName("").empty();
    printf("  a game's search name from its title or program: %s\n", names ? "OK" : "FAILED");
    const auto links = ce::tableSearchLinks("Clair Obscur: Expedition 33");
    const bool built = links.size() == 3 &&
        links[0].url == "https://fearlessrevolution.com/search.php?keywords=Clair+Obscur%3A+Expedition+33&terms=all&sf=titleonly" &&
        links[1].url == "https://github.com/search?type=code&q=%22Clair+Obscur%3A+Expedition+33%22+extension%3ACT" &&
        links[2].url.starts_with("https://duckduckgo.com/?q=Clair+Obscur%3A+Expedition+33+cheat+engine+table") &&
        ce::tableSearchLinks("").empty() && ce::urlQueryEncode("a&b=c é") == "a%26b%3Dc+%C3%A9";
    printf("  search links, with the name encoded: %s\n", built ? "OK" : "FAILED");
}

void test_cheat_creator_request() {
    printf("\n── Test: AI cheat creator request ──\n");
    const std::string longWish(130, 'a');
    const std::string accented = std::string(119, 'b') + "\xC3\xA9";   // é crossing the 120-byte limit
    const bool cleaned = ce::cleanCheatWish("  Infinite \"health\"\n now ") == "Infinite health now" &&
                         ce::cleanCheatWish(longWish).size() == 120 && ce::cleanCheatWish(accented) == std::string(119, 'b') &&
                         ce::cleanCheatWish(" \t ").empty();
    printf("  a wish becomes one clean line: %s\n", cleaned ? "OK" : "FAILED");
    const std::string r = ce::cheatCreatorRequest("Infinite health", "Clair Obscur: Expedition 33");
    const bool built = r.starts_with("Create a cheat for Clair Obscur: Expedition 33: \"Infinite health\".") &&
                       r.find("hunt_value start") != std::string::npos && r.find("set_frozen") != std::string::npos &&
                       r.find("find_what_writes") != std::string::npos && r.find("described as \"Infinite health\"") != std::string::npos &&
                       r.find("every change asks me first") != std::string::npos && ce::cheatCreatorRequest("", "Game").empty() &&
                       ce::cheatCreatorRequest("Lots of money", "").starts_with("Create a cheat: \"Lots of money\".") &&
                       ce::cheatCreatorSuggestions().size() >= 4;
    printf("  the request walks the model through the cheat: %s\n", built ? "OK" : "FAILED");

    // The cheat's name: the first sentence, at most 40 characters at a word
    // (LM Studio's model named one "Meat stays at 500. The Meat shown in the game is now 36.").
    const std::string longRequest = ce::cheatCreatorRequest("Meat stays at 500. The Meat shown in the game is now 36.", "");
    const bool named = ce::cheatCreatorName("Meat stays at 500. The Meat shown in the game is now 36.") == "Meat stays at 500" &&
                       ce::cheatCreatorName("Infinite health") == "Infinite health" &&
                       ce::cheatCreatorName("Version 1.5 health stays full") == "Version 1.5 health stays full" &&
                       ce::cheatCreatorName("Keep my gold, ammo, health, stamina and mana always at their highest values") ==
                           "Keep my gold, ammo, health, stamina and" &&
                       ce::cheatCreatorName(std::string(50, 'x')).size() == 40 && ce::cheatCreatorName("  ").empty() &&
                       longRequest.find("described as \"Meat stays at 500\"") != std::string::npos &&
                       longRequest.find("\"Meat stays at 500. The Meat shown in the game is now 36.\"") != std::string::npos;
    printf("  the cheat is named after the wish's first sentence: %s\n", named ? "OK" : "FAILED");
}

// A CPython 3 interpreter's modules and variables (analysis/python_reader)
// on this machine's python3, run as a child with a "store" module as Ren'Py
// makes one. Skipped when there is no python3.
void test_python_reader() {
    printf("\n── Test: Python 3 modules and variables (Ren'Py store) ──\n");
    if (::access("/usr/bin/python3", X_OK) != 0) { printf("  python reader: SKIPPED (no /usr/bin/python3)\n"); return; }
    int fds[2];
    if (pipe(fds) != 0) { printf("  python reader: FAILED (pipe)\n"); return; }
    const pid_t child = fork();
    if (child == 0) {
        dup2(fds[1], 1);
        close(fds[0]);
        execl("/usr/bin/python3", "python3", "-c",
              "import sys, types, time\n"
              "store = types.ModuleType('store'); sys.modules['store'] = store\n"
              "store.gold = 1234; store.health = 87.5; store.name = 'Eileen'; store.title = 'Caf\\u00e9 \\u03a9'\n"
              "store.big = 2 ** 70; store.neg = -42; store.flag = True; store.huge = 123456789012345678\n"
              "print('ready', flush=True)\n"
              "time.sleep(30)\n",
              static_cast<char*>(nullptr));
        _exit(127);
    }
    close(fds[1]);
    char ready[6] = {};
    const bool started = child > 0 && read(fds[0], ready, 5) == 5;
    close(fds[0]);
    std::string error;
    if (!started) error = "python3 did not start";
    LinuxProcessHandle proc(child);
    std::optional<ce::PythonRuntime> runtime;
    std::vector<ce::PythonModule> modules;
    if (error.empty()) {
        runtime = ce::findPythonRuntime(proc);
        if (!runtime) error = "no runtime";
        else modules = ce::pythonModules(proc, *runtime);
    }
    const ce::PythonModule* store = nullptr;
    bool sys = false;
    for (const auto& m : modules) {
        if (m.name == "store") store = &m;
        if (m.name == "sys") sys = true;
    }
    if (error.empty() && (!store || !sys)) error = "modules: no store or sys among " + std::to_string(modules.size());
    std::map<std::string, ce::PythonVariable> vars;
    if (error.empty())
        for (auto& v : ce::pythonDictVariables(proc, *runtime, store->dict)) vars[v.name] = v;
    auto is = [&](const char* name, const char* type, const char* value) {
        auto it = vars.find(name);
        if (it == vars.end()) return std::string(name) + " missing; ";
        if (it->second.type != type || it->second.value != value)
            return std::string(name) + " = " + it->second.type + " " + it->second.value + "; ";
        return std::string();
    };
    if (error.empty()) {
        error = is("gold", "int", "1234") + is("health", "float", "87.5") + is("name", "str", "Eileen") +
                is("title", "str", "Caf\xC3\xA9 \xCE\xA9") + is("neg", "int", "-42") + is("flag", "bool", "True") +
                is("huge", "int", "123456789012345678") + is("big", "int", "(a large int)") + is("__name__", "str", "store");
        double health = 0;
        if (error.empty() && (!vars["health"].valueAddress ||
                              !proc.read(vars["health"].valueAddress, &health, sizeof health) || health != 87.5))
            error = "the float's address";
    }
    if (error.empty()) {
        ce::LuaEngine lua;
        lua.setProcess(&proc);
        error = lua.execute(
            "local seen = false for _, m in ipairs(pythonModules()) do if m.Name == 'store' then seen = true end end\n"
            "assert(seen, 'pythonModules')\n"
            "local v = {} for _, x in ipairs(pythonVariables('store')) do v[x.Name] = x end\n"
            "assert(v.gold.Value == '1234' and v.gold.Type == 'int', 'gold')\n"
            "assert(readDouble(v.health.Address) == 87.5, 'health')\n"
            "local none, why = pythonVariables('nothing') assert(none == nil and why, 'no module')\n");
    }
    if (child > 0) { kill(child, SIGKILL); waitpid(child, nullptr, 0); }
    printf("  store module found, ints, floats, strings and bools read, from C++ and Lua: %s\n", error.empty() ? "OK" : "FAILED");
    if (!error.empty()) printf("    %s\n", error.c_str());
}

// The layouts of Python 3.6 to 3.10 (Ren'Py 8 ships 3.9), on a memory image:
// dict keys with dk_size and 24-byte entries, a str's text 48 bytes in,
// ints with ob_size. And the 3.12+ layouts on the same shape.
void test_python_reader_layouts() {
    printf("\n── Test: Python dict, str and int layouts before and after 3.11/3.12 ──\n");
    auto image = [](bool old) {
        const uintptr_t B = 0x10000;
        std::vector<uint8_t> img(0x2000);
        auto q = [&](size_t off, uint64_t v) { std::memcpy(img.data() + off, &v, 8); };
        auto c = [&](size_t off, const char* t) { std::memcpy(img.data() + off, t, std::strlen(t) + 1); };
        const std::pair<size_t, const char*> types[] = {{0x100, "type"}, {0x200, "dict"}, {0x300, "str"}, {0x400, "module"},
                                                        {0x500, "int"}, {0x600, "float"}};
        size_t name = 0x800;
        for (auto [off, n] : types) { q(off, 1); q(off + 8, B + 0x100); q(off + 24, B + name); c(name, n); name += 0x10; }
        const size_t text = old ? 48 : 40;
        auto str = [&](size_t off, const char* t) {
            q(off, 1); q(off + 8, B + 0x300); q(off + 16, std::strlen(t)); q(off + 24, 0);
            const uint32_t state = 0x64; std::memcpy(img.data() + off + 32, &state, 4);
            c(off + text, t);
        };
        auto integer = [&](size_t off, int64_t v) {
            q(off, 1); q(off + 8, B + 0x500);
            const uint64_t mag = static_cast<uint64_t>(v < 0 ? -v : v);
            const uint32_t d0 = mag & 0x3FFFFFFF, d1 = static_cast<uint32_t>(mag >> 30);
            const int n = d1 ? 2 : 1;
            if (old) q(off + 16, static_cast<uint64_t>(v < 0 ? -n : n));
            else q(off + 16, (static_cast<uint64_t>(n) << 3) | (v < 0 ? 2 : 0));
            std::memcpy(img.data() + off + 24, &d0, 4); std::memcpy(img.data() + off + 28, &d1, 4);
        };
        q(0x1000, 1); q(0x1008, B + 0x400); q(0x1010, B + 0x1100);                 // the module
        q(0x1100, 1); q(0x1108, B + 0x200); q(0x1110, 3); q(0x1120, B + 0x1200);   // its dict
        size_t entries;
        if (old) {   // dk_refcnt, dk_size 8, dk_lookup, dk_usable, dk_nentries 3, 8 one-byte indices
            q(0x1200, 1); q(0x1208, 8); q(0x1210, 0); q(0x1218, 2); q(0x1220, 3);
            entries = 0x1228 + 8;
        } else {     // dk_refcnt, log2 sizes 3, kind 0 (general: 24-byte entries), usable, nentries 3
            q(0x1200, 1); img[0x1208] = 3; img[0x1209] = 3; img[0x120a] = 0; q(0x1210, 2); q(0x1218, 3);
            entries = 0x1220 + 8;
        }
        const std::pair<size_t, size_t> kv[] = {{0x1400, 0x1480}, {0x1500, 0x1580}, {0x1600, 0x1680}};
        for (size_t i = 0; i < 3; ++i) { q(entries + i * 24, i); q(entries + i * 24 + 8, B + kv[i].first); q(entries + i * 24 + 16, B + kv[i].second); }
        str(0x1400, "__name__"); str(0x1480, "store");
        str(0x1500, "gold"); integer(0x1580, 1234567890123);
        str(0x1600, "debt"); integer(0x1680, -7);
        MemoryRegion region{B, img.size(), MemProt::ReadWrite, MemType::Image, MemState::Committed, "libpython3.so"};
        return FakeProcessHandle::Segment{region, img};
    };
    for (bool old : {true, false}) {
        FakeProcessHandle fake({image(old)}, {});
        auto runtime = ce::findPythonRuntime(fake);
        std::string got;
        if (runtime) {
            for (const auto& m : ce::pythonModules(fake, *runtime))
                if (m.name == "store")
                    for (const auto& v : ce::pythonDictVariables(fake, *runtime, m.dict)) got += v.name + "=" + v.value + " ";
        }
        const bool here = runtime && runtime->strData == (old ? 48u : 40u) && runtime->longTag == !old &&
                          got == "__name__=store gold=1234567890123 debt=-7 ";
        printf("  %s: %s%s\n", old ? "3.6 to 3.10 (Ren'Py 8's 3.9)" : "3.12 and later", here ? "OK" : "FAILED",
               here ? "" : (" (" + got + ")").c_str());
    }
}

// RPG Maker MV and MZ saves (core/rpgmaker_save): LZString round trips,
// a save written in each format and read back, its summary, and changes by
// path, including an array grown past its end.
void test_rpgmaker_saves() {
    printf("\n── Test: RPG Maker MV and MZ saves ──\n");
    bool lz = true;
    for (const std::string& text : {std::string(""), std::string("a"), std::string("hello hello hello"),
                                   std::string("{\"party\":{\"_gold\":123}}"), std::string("Caf\xC3\xA9 \xE2\x82\xAC \xF0\x9F\x90\xBA"),
                                   std::string(5000, 'x') + "abcabcabc"}) {
        const auto packed = ce::lzStringCompressToBase64(text);
        const auto back = ce::lzStringDecompressFromBase64(packed);
        lz = lz && back && *back == text && packed.size() % 4 == 0;
    }
    printf("  LZString Base64 round trips (ASCII, accents, emoji, long runs): %s\n", lz ? "OK" : "FAILED");

    const std::string json =
        "{\"system\":{\"@\":\"Game_System\",\"_framesOnSave\":3600},"
        "\"switches\":{\"@\":\"Game_Switches\",\"_data\":[null,true,false,true]},"
        "\"variables\":{\"@\":\"Game_Variables\",\"_data\":[null,0,42,\"text\"]},"
        "\"actors\":{\"@\":\"Game_Actors\",\"_data\":[null,{\"@\":\"Game_Actor\",\"_actorId\":1,\"_name\":\"Harold\",\"_level\":5,\"_hp\":120,\"_mp\":30,\"_tp\":0}]},"
        "\"party\":{\"@\":\"Game_Party\",\"_gold\":350,\"_steps\":900,\"_actors\":[1],\"_items\":{\"1\":3,\"7\":1},\"_weapons\":{},\"_armors\":{\"2\":1}},"
        "\"map\":{\"@\":\"Game_Map\",\"_mapId\":4},\"player\":{\"@\":\"Game_Player\",\"_x\":10,\"_y\":12}}";
    std::string error;
    bool formats = true;
    for (auto format : {ce::RpgMakerSaveFormat::MV, ce::RpgMakerSaveFormat::MZ, ce::RpgMakerSaveFormat::MZRawZlib}) {
        ce::RpgMakerSave save;
        save.format = format;
        formats = formats && ce::json::parse(json, save.contents);
        const auto bytes = ce::writeRpgMakerSave(save);
        auto back = ce::parseRpgMakerSave(bytes, &error);
        formats = formats && back && back->format == format && ce::json::dump(back->contents) == ce::json::dump(save.contents);
        if (format == ce::RpgMakerSaveFormat::MZ)   // no raw byte above 0x7F: they are two UTF-8 bytes
            formats = formats && !bytes.empty() && static_cast<unsigned char>(bytes[0]) == 0x78;
    }
    printf("  written and read back as MV, MZ and raw zlib: %s%s\n", formats ? "OK" : "FAILED", formats ? "" : (" " + error).c_str());

    ce::RpgMakerSave save;
    ce::json::parse(json, save.contents);
    const auto s = ce::summarizeRpgMakerSave(save);
    const bool summary = s.gold == 350 && s.items.size() == 2 && s.items[0] == std::make_pair(1, int64_t(3)) && s.armors.size() == 1 &&
                         s.partyMembers == std::vector<int>{1} && s.actors.size() == 1 && s.actors[0].name == "Harold" &&
                         s.actors[0].hp == 120 && s.variables.size() == 2 && s.variables[0] == std::make_pair(2, std::string("42")) &&
                         s.switchesOn == std::vector<int>{1, 3} && s.mapId == 4 && s.playerX == 10 && s.playtimeFrames == 3600;
    printf("  the summary: gold, items, party, actors, variables, switches, map: %s\n", summary ? "OK" : "FAILED");

    const bool set = ce::setRpgMakerValue(save, "party._gold", "99999") && ce::setRpgMakerValue(save, "variables._data.10", "7") &&
                     ce::setRpgMakerValue(save, "actors._data.1._hp", "999") && ce::setRpgMakerValue(save, "party._items.5", "99") &&
                     ce::setRpgMakerValue(save, "actors._data.1._name", "\"Wolf\"") &&
                     !ce::setRpgMakerValue(save, "party._gold", "not json", &error) && !ce::setRpgMakerValue(save, "nothing.here.x", "1") &&
                     !ce::setRpgMakerValue(save, "variables._data.999999", "1");
    auto reread = ce::parseRpgMakerSave(ce::writeRpgMakerSave(save));
    const auto after = reread ? ce::summarizeRpgMakerSave(*reread) : ce::RpgMakerSummary{};
    const auto* grown = reread ? ce::rpgMakerValue(*reread, "variables._data.10") : nullptr;
    const auto* gap = reread ? ce::rpgMakerValue(*reread, "variables._data.9") : nullptr;
    const bool changed = set && reread && after.gold == 99999 && after.actors[0].hp == 999 && after.actors[0].name == "Wolf" &&
                         grown && grown->stringValue == "7" && gap && gap->isNull() && after.items.size() == 3;
    printf("  values changed by path and kept in the written save: %s\n", changed ? "OK" : "FAILED");

    const bool rejects = !ce::parseRpgMakerSave("not a save at all", &error) && !ce::parseRpgMakerSave("", &error) &&
                         !ce::parseRpgMakerSave(std::string("\x78\x9c garbage", 10), &error) &&
                         !ce::parseRpgMakerSave(ce::lzStringCompressToBase64("[1,2,3]"), &error);
    printf("  other files are refused: %s\n", rejects ? "OK" : "FAILED");

    // From Lua and wolfce-cli's code path: a file on disk.
    char path[] = "/tmp/wolfce-rpgsave-XXXXXX";
    const int fd = mkstemp(path);
    std::string luaError = "no file";
    if (fd >= 0) {
        ce::RpgMakerSave mv;
        ce::json::parse(json, mv.contents);
        const auto bytes = ce::writeRpgMakerSave(mv);
        (void)!write(fd, bytes.data(), bytes.size());
        close(fd);
        ce::LuaEngine lua;
        luaError = lua.execute(std::string("local s = rpgmakerSave('") + path + "')\n"
            "assert(s.Format == 'MV' and s.Gold == 350 and s.Actors[1].Name == 'Harold' and s.Items[1] == 3, 'summary')\n"
            "assert(s.Variables[2] == '42' and s.Switches[3] == true and s.Party[1] == 1, 'variables')\n"
            "assert(rpgmakerSaveValue('" + path + "', 'player._x') == '10', 'value')\n"
            "local none, why = rpgmakerSave('/no/such/save') assert(none == nil and why, 'missing')\n");
        std::remove(path);
    }
    printf("  read from Lua: %s\n", luaError.empty() ? "OK" : "FAILED");
    if (!luaError.empty()) printf("    %s\n", luaError.c_str());
}

// A small data.win: GEN8 (bytecode 17), OBJT, ROOM, SCPT, VARI, FUNC, an
// empty CODE (a YYC game) and STRG, names as absolute string offsets.
static std::string buildGameMakerData() {
    std::string out = "FORM";
    out.append(4, '\0');
    std::vector<std::pair<size_t, std::string>> patches;   // where a string offset goes, and the string
    auto u32 = [&](uint32_t v) { out.append(reinterpret_cast<const char*>(&v), 4); };
    auto name = [&](const std::string& s) { patches.emplace_back(out.size(), s); u32(0); };
    auto set32 = [&](size_t at, uint32_t v) { std::memcpy(out.data() + at, &v, 4); };
    auto chunk = [&](const char* id, auto&& body) {
        out += id;
        const size_t sizeAt = out.size();
        u32(0);
        body();
        set32(sizeAt, static_cast<uint32_t>(out.size() - sizeAt - 4));
    };
    chunk("GEN8", [&] {
        out += '\0'; out += char(17); out.append(2, '\0');   // debugger disabled, bytecode 17
        name("wolfgame"); name("Default"); u32(100000); u32(10000000); u32(4242);
        out.append(16, '\0');                                 // GUID
        name("Wolf Game"); u32(2); u32(3); u32(4); u32(5);    // name, version
        u32(640); u32(480); u32(0); u32(0); out.append(16, '\0'); out.append(8, '\0');
        name("Wolf Game: The Night");
    });
    auto list = [&](const std::vector<std::string>& names) {
        u32(static_cast<uint32_t>(names.size()));
        const size_t table = out.size();
        for (size_t i = 0; i < names.size(); ++i) u32(0);
        for (size_t i = 0; i < names.size(); ++i) {
            if (names[i].empty()) continue;   // a deleted asset: offset 0
            set32(table + i * 4, static_cast<uint32_t>(out.size()));
            name(names[i]);
            u32(0);
        }
    };
    chunk("OBJT", [&] { list({"obj_player", "", "obj_enemy"}); });
    chunk("ROOM", [&] { list({"rm_start", "rm_forest"}); });
    chunk("SCPT", [&] { list({"scr_damage"}); });
    chunk("VARI", [&] {
        u32(2); u32(2); u32(1);
        auto var = [&](const char* n, int32_t type, int32_t id) { name(n); u32(static_cast<uint32_t>(type)); u32(static_cast<uint32_t>(id)); u32(3); u32(0); };
        var("gold", -5, 0); var("hp", -1, 1); var("speed", -1, 2); var("i", -7, 0); var("gold", -5, 0);
    });
    chunk("FUNC", [&] { u32(2); name("instance_create"); u32(1); u32(0); name("show_debug_message"); u32(1); u32(0); u32(0); });
    chunk("CODE", [&] {});
    std::map<std::string, uint32_t> at;
    chunk("STRG", [&] {
        std::vector<std::string> unique;
        for (const auto& [pos, s] : patches) if (!at.count(s)) { at[s] = 0; unique.push_back(s); }
        u32(static_cast<uint32_t>(unique.size()));
        const size_t table = out.size();
        for (size_t i = 0; i < unique.size(); ++i) u32(0);
        for (size_t i = 0; i < unique.size(); ++i) {
            set32(table + i * 4, static_cast<uint32_t>(out.size()));
            u32(static_cast<uint32_t>(unique[i].size()));
            at[unique[i]] = static_cast<uint32_t>(out.size());
            out += unique[i];
            out += '\0';
        }
    });
    for (const auto& [pos, s] : patches) set32(pos, at[s]);
    set32(4, static_cast<uint32_t>(out.size() - 8));
    return out;
}

void test_java_attach() {
    printf("\n── Test: Java games: the JVM asked as jcmd asks it ──\n");
    using namespace ce::os;
    const bool names = javaSourceClassName("[I") == "int[]" && javaSourceClassName("[[Ljava.lang.String;") == "java.lang.String[][]" &&
                       javaSourceClassName("com.game.Player") == "com.game.Player" && javaSourceClassName("[Q") == "[Q";
    const bool allowed = javaCommandAllowed("VM.version") && javaCommandAllowed("GC.class_histogram -all") &&
                         !javaCommandAllowed("GC.heap_dump /tmp/x") && !javaCommandAllowed("VM.set_flag Foo 1") &&
                         !javaCommandAllowed("JFR.start") && !javaCommandAllowed("Thread.print filename=/x");
    const auto rows = parseJavaClassHistogram(
        " num     #instances         #bytes  class name (module)\n"
        "-------------------------------------------------------\n"
        "   1:          1200          96000  [B (java.base@21)\n"
        "   2:             3             72  Game$WolfPlayer\n"
        "Total          1203          96072\n");
    const bool parsed = rows.size() == 2 && rows[0].name == "byte[]" && rows[0].instances == 1200 &&
                        rows[1].name == "Game$WolfPlayer" && rows[1].bytes == 72;
    const bool refused = !javaCommand(getpid(), "VM.version") && !isJavaProcess(getpid());   // never signals a non-JVM
    printf("  class names, the read-only commands, the histogram: %s\n", names && allowed && parsed ? "OK" : "FAILED");
    printf("  a process that is not a JVM is refused: %s\n", refused ? "OK" : "FAILED");
    if (::access("/usr/bin/java", X_OK) != 0) { printf("  a real JVM: SKIPPED (no java)\n"); return; }
    char dir[] = "/tmp/wolfce-java-XXXXXX";
    if (!mkdtemp(dir)) { printf("  a real JVM: FAILED (mkdtemp)\n"); return; }
    const std::string source = std::string(dir) + "/Game.java";
    {
        std::ofstream out(source);
        out << "import java.util.ArrayList;\n"
               "public class Game {\n"
               "  static class Entity { float x = 1.5f; }\n"
               "  static class WolfPlayer extends Entity { int health = 100; long gold = 5000; String name = \"Wolf\"; }\n"
               "  static int level = 3;\n"
               "  static final ArrayList<WolfPlayer> players = new ArrayList<>();\n"
               "  public static void main(String[] a) throws Exception {\n"
               "    for (int i = 0; i < 3; ++i) players.add(new WolfPlayer());\n"
               "    System.out.println(\"READY\"); System.out.flush(); Thread.sleep(120000);\n"
               "  }\n"
               "}\n";
    }
    int out[2];
    if (pipe(out)) return;
    const pid_t game = fork();
    if (!game) {
        dup2(out[1], 1); close(out[0]); close(out[1]);
        if (chdir(dir) != 0) _exit(126);
        execl("/usr/bin/java", "java", "Game.java", nullptr);
        _exit(127);
    }
    close(out[1]);
    char ready[6] = {};
    fd_set fds; FD_ZERO(&fds); FD_SET(out[0], &fds);
    timeval wait{30, 0};
    const bool up = select(out[0] + 1, &fds, nullptr, nullptr, &wait) > 0 && read(out[0], ready, 6) == 6 &&
                    std::memcmp(ready, "READY", 5) == 0;
    bool live = false;
    std::string detail;
    if (up) {
        auto version = javaCommand(game, "VM.version");
        auto histogram = version ? javaCommand(game, "GC.class_histogram") : version;
        uint64_t players = 0;
        if (histogram) for (const auto& row : parseJavaClassHistogram(*histogram)) if (row.name == "Game$WolfPlayer") players = row.instances;
        ce::os::LinuxProcessHandle proc(game);
        ce::LuaEngine lua;
        lua.setProcess(&proc);
        const std::string error = lua.execute(R"lua(
            local c = javaClasses("wolfplayer")
            assert(c and #c == 1 and c[1].Instances == 3, "javaClasses")
            assert(javaCommand("VM.uptime"), "javaCommand")
            assert(javaCommand("GC.heap_dump /tmp/x") == nil, "unsafe refused")
        )lua");
        live = version && version->find("VM") != std::string::npos && players == 3 && error.empty() && ::kill(game, 0) == 0;
        if (!live) detail = !version ? version.error() : !histogram ? histogram.error() : error;
        // Wolf CE's helper in the game: fields, objects, a value set.
        const std::string agent = ce::findCompanionLibrary("libwolfce_java_agent.so");
        if (!agent.empty()) {
            auto fields = javaAgentRequest(game, agent, {"fields", "Game$WolfPlayer"});
            const auto list = fields ? parseJavaAgentFields(*fields) : std::vector<JavaFieldValue>{};
            const bool fieldsOk = list.size() == 4 && list[0].name == "health" && javaTypeName(list[0].signature) == "int" &&
                                  list[3].name == "x" && list[3].owner == "Game$Entity";
            std::vector<JavaFieldValue> statics;
            auto objects = javaAgentRequest(game, agent, {"objects", "Game$WolfPlayer", "10"});
            const auto found = objects ? parseJavaAgentObjects(*objects) : std::vector<JavaObjectValues>{};
            const bool objectsOk = found.size() == 3 && found[0].fields.size() == 4 && found[0].fields[0].value == "100" &&
                                   found[0].fields[2].value == "\"Wolf\"";
            bool setOk = false;
            if (objectsOk) {
                auto set = javaAgentRequest(game, agent, {"set", "Game$WolfPlayer", std::to_string(found[0].tag), "health", "9999"});
                auto again = javaAgentRequest(game, agent, {"objects", "Game$WolfPlayer", "10"});
                const auto now = again ? parseJavaAgentObjects(*again) : std::vector<JavaObjectValues>{};
                bool changed = false;
                for (const auto& o : now) if (o.tag == found[0].tag && !o.fields.empty() && o.fields[0].value == "9999") changed = true;
                auto refused = javaAgentRequest(game, agent, {"set", "Game$WolfPlayer", std::to_string(found[0].tag), "name", "x"});
                setOk = set && changed && !refused;
            }
            const std::string luaError = lua.execute(R"lua(
                local objects, statics = javaObjects("Game$WolfPlayer")
                assert(objects and #objects == 3 and objects[1].Fields.gold == 5000, "javaObjects")
                local _, s = javaObjects("Game")
                assert(s.level == 3, "statics")
                assert(javaSetField("Game", "static", "level", 42), "javaSetField")
                local _, s2 = javaObjects("Game")
                assert(s2.level == 42, "static set")
                assert(#javaFields("Game$WolfPlayer") == 4, "javaFields")
                assert(javaFields("NoSuchClass") == nil, "missing class")
                assert(javaFreeze("Game$WolfPlayer", "all", "health", 4321), "javaFreeze")
                local o = javaObjects("Game$WolfPlayer")
                assert(javaSetField("Game$WolfPlayer", o[1].Tag, "health", 1), "a write against the freeze")
                local t = os.clock() + 0.3
                while os.clock() < t do end
                assert(javaObjects("Game$WolfPlayer")[1].Fields.health == 4321, "kept frozen")
                assert(javaUnfreeze("Game$WolfPlayer", "all", "health"), "javaUnfreeze")
                assert(javaFreeze("Game$WolfPlayer", "all", "name", 1) == nil, "a string is not frozen")
            )lua");
            // The agent tools (AI Assistant, MCP): classes read only, the helper's
            // tools refused without writes, then objects, set and freeze.
            bool tools = false;
            {
                auto args = [](const std::string& text) { ce::json::Value v; ce::json::parse(text, v); return v; };
                ce::AgentSession readOnly;
                readOnly.call("attach", args("{\"target\":\"" + std::to_string(game) + "\"}"));
                auto classes = readOnly.call("java_classes", args("{\"search\":\"wolfplayer\"}"));
                auto refused = readOnly.call("java_objects", args("{\"class\":\"Game$WolfPlayer\"}"));
                ce::AgentSessionOptions options;
                options.allowWrites = true;
                ce::AgentSession session(options);
                session.call("attach", args("{\"target\":\"" + std::to_string(game) + "\"}"));
                auto listed = session.call("java_objects", args("{\"class\":\"Game$WolfPlayer\",\"limit\":5}"));
                const ce::json::Value* objs = listed.content.get("objects");
                std::string tag;
                if (objs && !objs->arrayValue.empty()) if (auto* t = objs->arrayValue[0].get("tag")) tag = t->stringValue;
                auto set = session.call("java_set", args("{\"class\":\"Game$WolfPlayer\",\"target\":\"" + tag +
                                                          "\",\"field\":\"gold\",\"value\":\"77\"}"));
                auto frozen = session.call("java_freeze", args("{\"class\":\"Game\",\"target\":\"static\",\"field\":\"level\",\"value\":\"8\"}"));
                auto unfrozen = session.call("java_freeze", args("{\"class\":\"Game\",\"target\":\"static\",\"field\":\"level\",\"frozen\":false}"));
                const ce::json::Value* list = classes.content.get("classes");
                tools = !classes.isError && list && list->arrayValue.size() == 1 && refused.isError && !listed.isError &&
                        objs && objs->arrayValue.size() == 3 && !tag.empty() && !set.isError && !frozen.isError && !unfrozen.isError;
                if (!tools) printf("    agent tools: %s %s %s\n", ce::json::dump(classes.content).c_str(),
                                   ce::json::dump(listed.content).substr(0, 200).c_str(), ce::json::dump(set.content).c_str());
            }
            printf("  agent tools java_classes, java_objects, java_set and java_freeze: %s\n", tools ? "OK" : "FAILED");
            const bool helper = fieldsOk && objectsOk && setOk && luaError.empty() && tools && ::kill(game, 0) == 0;
            printf("  the helper in the game: fields, 3 objects with values, a value set, Lua: %s%s\n", helper ? "OK" : "FAILED",
                   helper ? "" : (" (" + (luaError.empty() ? std::string(fields ? (objects ? "values" : objects.error()) : fields.error()) : luaError) + ")").c_str());
            live = live && helper;
        } else {
            printf("  the helper in the game: SKIPPED (not built: no JDK headers)\n");
        }
    }
    kill(game, SIGTERM);   // a JVM that ends normally removes its /tmp/.java_pid socket
    waitpid(game, nullptr, 0);
    close(out[0]);
    std::filesystem::remove_all(dir);
    printf("  a real JVM: its version, 3 player objects, javaClasses and javaCommand: %s%s\n", live ? "OK" : "FAILED",
           detail.empty() ? "" : (" (" + detail + ")").c_str());
}

void test_v8_values() {
    printf("\n── Test: RPG Maker (V8) whole numbers in memory ──\n");
    // gold 4321 in both slot layouts, the plain int32 4321 (not a Smi in a
    // compressed slot), and a tagged pointer whose bits are 2x+1.
    auto* heap = static_cast<uint64_t*>(std::calloc(16, sizeof(uint64_t)));
    auto* words = reinterpret_cast<uint32_t*>(heap);
    words[2] = 4321 * 2;                          // compressed slot at heap+8
    heap[3] = uint64_t(4321) << 32;               // full slot at heap+24
    words[10] = 4321 * 2 + 1;                     // a pointer, not a Smi
    asm volatile("" : : "r"(heap) : "memory");
    const uintptr_t base = reinterpret_cast<uintptr_t>(heap);
    const ce::V8SmiPlace compressed{base + 8, ce::V8SmiLayout::Compressed}, full{base + 24, ce::V8SmiLayout::Full};
    uint8_t bytes[8];
    std::memcpy(bytes, &words[10], 4);
    const bool unit = ce::encodeV8Smi(-5, ce::V8SmiLayout::Compressed) == uint64_t(uint32_t(-10)) &&
        !ce::encodeV8Smi(int64_t(1) << 30, ce::V8SmiLayout::Compressed) &&
        ce::encodeV8Smi(int64_t(1) << 30, ce::V8SmiLayout::Full) == (uint64_t(1) << 62) &&
        !ce::decodeV8Smi(bytes, ce::V8SmiLayout::Compressed);
    ce::os::LinuxProcessHandle self(getpid());
    auto found = ce::findV8Smis(self, 4321);
    auto has = [&](const std::vector<ce::V8SmiPlace>& list, const ce::V8SmiPlace& p) {
        return std::find(list.begin(), list.end(), p) != list.end();
    };
    const bool first = has(found, compressed) && has(found, full);
    words[2] = 4000 * 2;   // gold spent, in the compressed slot only
    heap[3] = uint64_t(4000) << 32;
    asm volatile("" : : "r"(heap) : "memory");
    auto next = ce::refineV8Smis(self, std::vector<ce::V8SmiPlace>{compressed, full}, 4000);
    const bool refined = next.size() == 2 && ce::readV8Smi(self, compressed) == 4000;
    const bool wrote = ce::writeV8Smi(self, compressed, 99999) && words[2] == 99999u * 2 &&
                       ce::writeV8Smi(self, full, 7) && heap[3] == (uint64_t(7) << 32) &&
                       !ce::writeV8Smi(self, compressed, int64_t(1) << 40);
    ce::LuaEngine lua;
    lua.setProcess(&self);
    char script[640];
    std::snprintf(script, sizeof script, R"lua(
        local p = rpgmakerFindValue(99999)
        local place
        for _, c in ipairs(p) do if c.Address == %llu and c.Layout == "compressed" then place = c end end
        assert(place, "first scan")
        assert(rpgmakerWriteValue(place, 123), "write")
        assert(#rpgmakerFindValue(123, {place}) == 1, "next scan")
        assert(not pcall(rpgmakerFindValue, 0), "zero refused")
    )lua", static_cast<unsigned long long>(base + 8));
    const std::string error = lua.execute(script);
    const bool luaWrote = words[2] == 246;
    // The agent tool: start and refine, both engines' layouts.
    bool agent = false;
    {
        auto args = [](const std::string& text) { ce::json::Value v; ce::json::parse(text, v); return v; };
        words[2] = 31337 * 2;
        asm volatile("" : : "r"(heap) : "memory");
        ce::AgentSession session;
        session.call("attach", args("{\"target\":\"" + std::to_string(getpid()) + "\"}"));
        auto started = session.call("engine_find_value", args("{\"engine\":\"rpgmaker\",\"action\":\"start\",\"value\":\"31337\"}"));
        words[2] = 31000 * 2;
        asm volatile("" : : "r"(heap) : "memory");
        auto refined = session.call("engine_find_value", args("{\"engine\":\"rpgmaker\",\"action\":\"refine\",\"value\":\"31000\"}"));
        auto zero = session.call("engine_find_value", args("{\"engine\":\"gamemaker\",\"action\":\"start\",\"value\":\"0\"}"));
        const ce::json::Value* count = refined.content.get("count");
        char want[32];
        std::snprintf(want, sizeof want, "0x%lx", static_cast<unsigned long>(base + 8));
        const ce::json::Value* places = refined.content.get("places");
        bool listed = false;
        if (places) for (const auto& p : places->arrayValue) if (auto* a = p.get("address"); a && a->stringValue == want) listed = true;
        agent = !started.isError && !refined.isError && count && count->stringValue != "0" && listed && zero.isError;
        if (!agent) printf("    %s\n", ce::json::dump(refined.content).substr(0, 300).c_str());
    }
    printf("  agent tool engine_find_value: %s\n", agent ? "OK" : "FAILED");
    std::free(heap);
    printf("  encode and decode, out of range and tagged pointers refused: %s\n", unit ? "OK" : "FAILED");
    printf("  first scan finds both layouts, next scan keeps them, writes in each layout: %s\n",
           first && refined && wrote ? "OK" : "FAILED");
    printf("  rpgmakerFindValue and rpgmakerWriteValue: %s\n", error.empty() && luaWrote ? "OK" : ("FAILED " + error).c_str());
}

// A version 71 type database built here: classes with a base class, an
// array type and static fields, to check what an object holds.
namespace {
struct ReSampleType { const char* name; const char* space; uint32_t parent, declaring, element, size; };
struct ReSampleField { uint32_t owner; const char* name; uint32_t type, offset; bool isStatic; };

std::vector<uint8_t> reSampleDatabase(const std::vector<ReSampleType>& types, const std::vector<ReSampleField>& fields) {
    // Strings first: offset 0 is the empty name.
    std::vector<uint8_t> strings{0};
    auto text = [&](const char* value) -> uint32_t {
        if (!value || !*value) return 0;
        const uint32_t at = static_cast<uint32_t>(strings.size());
        strings.insert(strings.end(), value, value + std::strlen(value) + 1);
        return at;
    };
    const uint32_t typeCount = static_cast<uint32_t>(types.size()) + 1, fieldCount = static_cast<uint32_t>(fields.size()) + 1;
    std::vector<uint8_t> typeTable(size_t(typeCount) * 0x48, 0), implTable(size_t(typeCount) * 0x30, 0),
                         fieldTable(size_t(fieldCount) * 8, 0), fieldImplTable(size_t(fieldCount) * 12, 0);
    auto put64 = [](std::vector<uint8_t>& into, size_t at, uint64_t value) { std::memcpy(into.data() + at, &value, 8); };
    auto put32 = [](std::vector<uint8_t>& into, size_t at, uint32_t value) { std::memcpy(into.data() + at, &value, 4); };
    // Fields are stored in the order given: a type's own run together.
    for (uint32_t i = 1; i < typeCount; ++i) {
        const ReSampleType& type = types[i - 1];
        uint32_t first = 0, own = 0;
        for (uint32_t f = 0; f < fields.size(); ++f)
            if (fields[f].owner == i) { if (!own) first = f + 1; ++own; }
        put64(typeTable, size_t(i) * 0x48, uint64_t(i) | uint64_t(type.parent) << 19 | uint64_t(type.declaring) << 38);
        put64(typeTable, size_t(i) * 0x48 + 8, uint64_t(type.element) << 19 | uint64_t(i) << 38);   // impl index = its own
        put64(typeTable, size_t(i) * 0x48 + 0x20, uint64_t(first) << 44);
        put32(implTable, size_t(i) * 0x30, text(type.name));
        put32(implTable, size_t(i) * 0x30 + 4, text(type.space));
        put32(implTable, size_t(i) * 0x30 + 8, type.size);
        put64(implTable, size_t(i) * 0x30 + 0x10, uint64_t(own) << 33);
    }
    for (uint32_t f = 1; f < fieldCount; ++f) {
        const ReSampleField& field = fields[f - 1];
        put64(fieldTable, size_t(f) * 8, uint64_t(f) << 19 | uint64_t(field.type) << 38);   // impl index = its own
        const uint16_t flags = field.isStatic ? uint16_t(0x10 << 1) : uint16_t(0);
        std::memcpy(fieldImplTable.data() + size_t(f) * 12 + 2, &flags, 2);
        put32(fieldImplTable, size_t(f) * 12 + 4, field.offset);
        put32(fieldImplTable, size_t(f) * 12 + 8, text(field.name));
    }
    std::vector<uint8_t> image(0x100, 0);
    // The counts the reader does not use (methods and others) say 16, as a
    // real database's header has several counts of that size or more.
    const uint32_t header[10] = {0x00424454, 71, 0, typeCount, 16, fieldCount, typeCount, fieldCount, 16, 16};
    std::memcpy(image.data(), header, sizeof header);
    put32(image, 20 * 4, static_cast<uint32_t>(strings.size()));
    auto add = [&](size_t slot, const std::vector<uint8_t>& table) {
        put64(image, 0x58 + slot * 8, image.size());
        image.insert(image.end(), table.begin(), table.end());
    };
    add(1, typeTable); add(2, implTable); add(5, fieldTable); add(6, fieldImplTable); add(15, strings);
    return image;
}
} // namespace

void test_re_engine_objects() {
    printf("\n── Test: RE Engine: what an object of a class holds ──\n");
    // 1 System.Single, 2 System.Int32, 3 game.Item, 4 game.Item[], 5 game.Base, 6 game.Player : Base, 7 game.Player.State (declared in Player)
    const std::vector<uint8_t> image = reSampleDatabase(
        {{"Single", "System", 0, 0, 0, 4}, {"Int32", "System", 0, 0, 0, 4}, {"Item", "game", 0, 0, 0, 8}, {"", "", 0, 0, 3, 0},
         {"Base", "game", 0, 0, 0, 8}, {"Player", "game", 5, 0, 0, 0x20}, {"State", "", 0, 6, 0, 4}},
        {{5, "id", 2, 0x0, false}, {5, "Count", 2, 0, true}, {6, "items", 4, 0x10, false}, {6, "hp", 1, 0x8, false}, {6, "Default", 6, 0, true},
         {7, "value", 2, 0, false}});
    // WOLFCE_RE_SAMPLE_OUT=<file>: the sample as a file (the fuzz seed and the window's test use it).
    if (const char* out = std::getenv("WOLFCE_RE_SAMPLE_OUT"); out && *out)
        std::ofstream(out, std::ios::binary).write(reinterpret_cast<const char*>(image.data()), static_cast<std::streamsize>(image.size()));
    auto read = [&image](uint64_t offset, void* out, size_t size) {
        if (offset > image.size() || size > image.size() - offset) return false;
        std::memcpy(out, image.data() + offset, size);
        return true;
    };
    const auto db = ce::ReTypeDatabase::open(read);
    bool named = false, held = false, agents = false;
    if (db) {
        const auto array = db->type(4), state = db->type(7), player = db->type(6);
        named = array && array->name == "game.Item[]" && state && state->name == "game.Player.State" && player && player->parent == 5 &&
                db->chain(6) == std::vector<uint32_t>{6, 5} && db->chain(1) == std::vector<uint32_t>{1} && db->chain(0).empty() &&
                db->find("item[]") == std::vector<uint32_t>{4};
        const auto fields = db->objectFields(6);
        held = fields.size() == 3 && fields[0].field.name == "id" && fields[0].field.offset == 0 && fields[0].owner == 5 &&
               fields[1].field.name == "hp" && fields[1].field.offset == 8 && fields[1].owner == 6 &&
               fields[2].field.name == "items" && fields[2].field.offset == 0x10 && db->type(fields[2].field.type)->name == "game.Item[]" &&
               db->objectFields(5).size() == 1 && db->objectFields(99).empty();
        const std::string one = ce::json::dump(ce::reEngineClassesSummary(*db, "", "game.Player", 40));
        const std::string byIndex = ce::json::dump(ce::reEngineClassesSummary(*db, "", "6", 40));
        const std::string list = ce::json::dump(ce::reEngineClassesSummary(*db, "player", "", 40));
        const std::string none = ce::json::dump(ce::reEngineClassesSummary(*db, "", "Nobody", 40));
        const std::string nothing = ce::json::dump(ce::reEngineClassesSummary(*db, "", "", 40));
        agents = one.find("\"class\":\"game.Player\"") != std::string::npos && one.find("\"bases\":[\"game.Base\"]") != std::string::npos &&
                 one.find("\"name\":\"hp\",\"offset\":\"0x8\",\"type\":\"System.Single\"") != std::string::npos &&
                 one.find("\"from\":\"game.Base\"") != std::string::npos && one.find("\"field_count\":3") != std::string::npos &&
                 one.find("\"static_fields\":[{\"name\":\"Default\"") != std::string::npos && one.find("\"size\":32") != std::string::npos &&
                 byIndex.find("\"class\":\"game.Player\"") != std::string::npos &&
                 list.find("\"class\":\"game.Player\"") != std::string::npos && list.find("game.Player.State") != std::string::npos &&
                 none.find("no class named") != std::string::npos && nothing.find("give find") != std::string::npos;
        if (!agents) printf("    %s\n    %s\n", one.c_str(), list.c_str());
    } else {
        printf("    %s\n", db.error().c_str());
    }
    printf("  an array type is named by its elements, a class's base classes are followed: %s\n", named ? "OK" : "FAILED");
    printf("  an object's fields with the inherited ones, by offset, without the statics: %s\n", held ? "OK" : "FAILED");
    printf("  for AI agents: classes by name, one class with its fields, bases and statics: %s\n", agents ? "OK" : "FAILED");
    // Lua on a "game" whose memory holds this database: reEngineFields gives the object's fields with the inherited ones.
    constexpr uintptr_t at = 0x7f0000200000ull;
    std::vector<uint8_t> memory = image;
    memory.resize(0x4000, 0);
    FakeProcessHandle game({FakeProcessHandle::Segment{{at, memory.size(), MemProt::ReadWrite, MemType::Private, MemState::Committed, ""}, memory}}, {});
    ce::LuaEngine lua;
    lua.setProcess(&game);
    const std::string luaError = lua.execute(R"lua(
        local c, why = reEngineFields("game.Player")
        assert(c, why)
        assert(c.Name == "game.Player" and c.Parent == "game.Base" and #c.Fields == 3, "the class")
        local o = c.ObjectFields
        assert(#o == 3 and o[1].Name == "id" and o[1].Offset == 0 and o[1].Class == "game.Base", "the inherited field first")
        assert(o[2].Name == "hp" and o[2].Offset == 8 and o[2].Type == "System.Single" and o[2].Class == "game.Player", "its own field")
        assert(o[3].Name == "items" and o[3].Type == "game.Item[]", "an array type by its elements")
        assert(reEngineTypes("item[]")[1].Name == "game.Item[]", "found by name")
    )lua");
    printf("  Lua: reEngineFields lists what an object holds, with the base classes' fields: %s\n", luaError.empty() ? "OK" : ("FAILED " + luaError).c_str());
    g_test_failures += (named && held && agents && luaError.empty()) ? 0 : 1;
}

void test_re_engine_tdb() {
    printf("\n── Test: RE Engine type database found in memory ──\n");
    // A header as an RE Engine game loads it ("TDB", version 71, counts and
    // pointers), and a "TDB" word in other data that is not one.
    auto* tdb = static_cast<uint32_t*>(std::calloc(32, sizeof(uint32_t)));
    const uint32_t header[] = {0x00424454, 71, 1, 52000, 410000, 160000, 3300, 98000, 0x1234abcd, 0x7ff0abcd};
    std::memcpy(tdb, header, sizeof header);
    auto* decoy = static_cast<uint32_t*>(std::calloc(32, sizeof(uint32_t)));
    decoy[0] = 0x00424454; decoy[1] = 71;   // counts all zero
    asm volatile("" : : "r"(tdb), "r"(decoy) : "memory");
    auto parsed = ce::parseReTypeDbHeader(reinterpret_cast<const uint8_t*>(tdb), 128);
    const bool header_ok = parsed && parsed->version == 71 && parsed->counts.size() == 5 && parsed->counts[0] == 52000 &&
        !ce::parseReTypeDbHeader(reinterpret_cast<const uint8_t*>(decoy), 128) &&
        !ce::parseReTypeDbHeader(reinterpret_cast<const uint8_t*>(tdb), 16);
    ce::os::LinuxProcessHandle self(getpid());
    auto found = ce::findReTypeDatabases(self);
    bool seen = false, decoySeen = false;
    for (const auto& c : found) {
        if (c.address == reinterpret_cast<uintptr_t>(tdb) && c.version == 71) seen = true;
        if (c.address == reinterpret_cast<uintptr_t>(decoy)) decoySeen = true;
    }
    ce::LuaEngine lua;
    lua.setProcess(&self);
    const std::string error = lua.execute(R"lua(
        local t = reEngineTypeDatabases(4096)   -- a sanitizer's old stack frames hold more copies
        local ok = false
        for _, c in ipairs(t) do if c.Version == 71 and c.Counts[1] == 52000 then ok = true end end
        assert(ok, "reEngineTypeDatabases")
        -- The headers above have no tables: the type functions say why, they do not fail.
        local types, why = reEngineTypes("Player")
        assert(types == nil and type(why) == "string" and #why > 0, "reEngineTypes on a header without tables")
        local one, whyOne = reEngineFields("Player")
        assert(one == nil and type(whyOne) == "string", "reEngineFields on a header without tables")
    )lua");
    std::free(tdb);
    std::free(decoy);
    printf("  a header is read, other \"TDB\" words refused: %s\n", header_ok ? "OK" : "FAILED");
    printf("  found in a running process: %s\n", seen && !decoySeen ? "OK" : "FAILED");
    printf("  reEngineTypeDatabases: %s\n", error.empty() ? "OK" : ("FAILED " + error).c_str());
    {
        // The types of a small version 71 database (the layout was checked on
        // Street Fighter 6's program file): game.Player with two fields, a
        // type declared inside it with a static one, and System.Single.
        static const uint8_t sample[] = {
        84, 68, 66, 0, 71, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 10, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0, 3, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 47, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 1, 0, 0, 0, 0, 0, 0, 32, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        224, 2, 0, 0, 0, 0, 0, 0, 248, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 28, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 64, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 128, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 64, 0, 0, 0,
        0, 0, 0, 0, 192, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 32, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 8, 0, 0, 0, 8, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        21, 0, 0, 0, 28, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 35, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        1, 0, 0, 0, 128, 0, 0, 0, 1, 0, 8, 0, 128, 0, 0, 0, 3, 0, 16, 0, 192, 0, 0, 0, 0, 0, 0, 0, 16, 0, 0, 0,
        13, 0, 0, 0, 0, 0, 0, 0, 20, 0, 0, 0, 16, 0, 0, 0, 0, 0, 32, 0, 0, 0, 0, 0, 41, 0, 0, 0, 0, 80, 108, 97,
        121, 101, 114, 0, 103, 97, 109, 101, 0, 104, 112, 0, 110, 97, 109, 101, 0, 83, 105, 110, 103, 108, 101, 0, 83, 121, 115, 116, 101, 109, 0, 83,
        116, 97, 116, 101, 0, 67, 111, 117, 110, 116, 0};
        std::vector<uint8_t> image(sample, sample + sizeof sample);
        auto reader = [&](uint64_t base) {
            return [&image, base](uint64_t offset, void* out, size_t size) {
                if (offset < base) return false;
                const uint64_t at = offset - base;
                if (at > image.size() || size > image.size() - at) return false;
                std::memcpy(out, image.data() + at, size);
                return true;
            };
        };
        auto db = ce::ReTypeDatabase::open(reader(0));
        bool types = false, fields = false, found = false;
        if (db) {
            const auto player = db->type(1), state = db->type(3);
            types = db->typeCount() == 4 && player && player->name == "game.Player" && player->fieldCount == 2 && player->fieldBytes == 8 &&
                    state && state->name == "game.Player.State" && !db->type(0) && !db->type(4);
            const auto pf = db->fields(1), sf = db->fields(3);
            fields = pf.size() == 2 && pf[0].name == "hp" && pf[0].offset == 0x10 && !pf[0].isStatic && pf[1].name == "name" &&
                     pf[1].offset == 0x14 && db->type(pf[0].type) && db->type(pf[0].type)->name == "System.Single" &&
                     sf.size() == 1 && sf[0].name == "Count" && sf[0].isStatic;
            found = db->find("PLAYER") == std::vector<uint32_t>{1, 3} && db->find("game.player") == std::vector<uint32_t>{1, 3} &&
                    db->find("nothing").empty();
        }
        printf("  a version 71 database gives its types with their full names: %s\n", types ? "OK" : "FAILED");
        printf("  a type's fields with names, offsets, types and the static mark: %s\n", fields ? "OK" : "FAILED");
        printf("  types are found by a part of their name, any case: %s\n", found ? "OK" : "FAILED");
        // In a started game the tables are pointers: the same bytes with the
        // database at an address, its table slots rewritten to address + offset.
        const uint64_t address = 0x7f0012340000;
        for (size_t slot : {1, 2, 5, 6, 15}) {
            uint64_t v = 0; std::memcpy(&v, image.data() + 0x58 + slot * 8, 8);
            v += address; std::memcpy(image.data() + 0x58 + slot * 8, &v, 8);
        }
        auto live = ce::ReTypeDatabase::open(reader(0), address);
        printf("  the same database with its tables as pointers (a started game): %s\n",
               live && live->type(1) && live->type(1)->name == "game.Player" ? "OK" : "FAILED");
        // Refused: another version, counts the data does not hold, a string offset outside the pool.
        std::vector<uint8_t> other(sample, sample + sizeof sample);
        other[4] = 84;
        image = other;
        const bool version = !ce::ReTypeDatabase::open(reader(0)) ;
        other.assign(sample, sample + sizeof sample);
        const uint32_t many = 3'000'000; std::memcpy(other.data() + 12, &many, 4);
        image = other;
        const bool counts = !ce::ReTypeDatabase::open(reader(0));
        other.assign(sample, sample + sizeof sample);
        const uint32_t far = 0x7fffffff;
        std::memcpy(other.data() + 0x100 + 4 * 0x48 + 0x30, &far, 4);   // game.Player's name offset
        image = other;
        auto broken = ce::ReTypeDatabase::open(reader(0));
        const bool strings = broken && broken->type(1) && broken->type(1)->name == "game." && broken->fields(1).size() == 2;
        printf("  another version, counts without data and a name outside the strings are handled: %s\n",
               version && counts && strings ? "OK" : "FAILED");
    }
}

void test_lua_pipes() {
    printf("\n── Test: Lua pipes and TCP sockets (createPipe, connectToPipe, createServerSocket, connectToTCPServer) ──\n");
    ce::LuaEngine lua;
    const std::string error = lua.execute(R"lua(
local server = createPipe('test-' .. getCheatEngineProcessID())
assert(server.valid, 'server')
local client = assert(connectToPipe('test-' .. getCheatEngineProcessID(), 2000), 'client')
local talk = assert(server:acceptConnection(true), 'accept')
assert(client:writeDword(0x12345678) == 4)
assert(client:writeString('hello', true) == 6)
assert(client:writeDouble(2.5) == 8)
assert(client:writeBytes({1, 2, 3}) == 3)
assert(talk:readDword() == 0x12345678, 'dword')
assert(talk:readString(6) == 'hello\0', 'string')
assert(talk:readDouble() == 2.5, 'double')
local b = talk:readBytes(3); assert(b[1] == 1 and b[3] == 3, 'bytes')
talk:writeWideString('Wolf', true)
assert(client:readWideString(10) == 'Wolf\0', 'wide')
-- Streams: writeFromStream sends from the stream's position, readIntoStream
-- writes what it reads at the target stream's position.
local out = createMemoryStream() out:writeString('xxstream') out.Position = 2
assert(client:writeFromStream(out) == 6, 'writeFromStream')
local into = createMemoryStream()
assert(talk:readIntoStream(into, 6) == 6 and into.Size == 6, 'readIntoStream')
into.Position = 0 assert(into:readString(6) == 'stream', 'stream bytes')
talk.Timeout = 0.2
assert(talk:readByte() == nil and not talk.Connected, 'timeout')
assert(connectToPipe('no-such-pipe-' .. getCheatEngineProcessID()) == nil, 'missing')
client.destroy(); talk.destroy(); server.destroy()
)lua");
    printf("  a server and a client exchange numbers, strings, bytes; a read times out; a missing pipe is nil: %s%s\n",
           error.empty() ? "OK" : "FAILED ", error.c_str());

    // The socket functions take a descriptor number: one this script did not
    // open (Wolf CE's own connections, its D-Bus session, files) is refused.
    int own[2];
    const bool made = ::pipe(own) == 0;
    const std::string foreign = lua.execute(
        "assert(not pcall(wolfcePipeSend, " + std::to_string(made ? own[1] : 1) + ", 'injected'), 'send')\n"
        "assert(not pcall(wolfcePipeRecv, " + std::to_string(made ? own[0] : 0) + ", 1, 1, 10), 'recv')\n"
        "assert(not pcall(wolfceTcpAccept, " + std::to_string(made ? own[0] : 0) + ", 10), 'accept')\n"
        "wolfcePipeClose(" + std::to_string(made ? own[1] : 1) + ")\n");
    const bool stillOpen = made && ::fcntl(own[1], F_GETFD) != -1;
    if (made) { ::close(own[0]); ::close(own[1]); }
    printf("  a descriptor the script did not open is refused (send, receive, accept) and not closed: %s%s\n",
           foreign.empty() && stillOpen ? "OK" : "FAILED ", foreign.c_str());

    const std::string tcp = lua.execute(R"lua(
local server = assert(createServerSocket(0, true), 'tcp server')
assert(server.Port and server.Port > 0, 'port')
local client = assert(connectToTCPServer('127.0.0.1', server.Port), 'tcp client')
local talk = assert(server:acceptConnection(true), 'tcp accept')
assert(client:writeQword(-5) == 8)
assert(talk:readQword() == -5, 'qword')
talk:writeString('pong')
assert(client:readString(4) == 'pong', 'pong')
client.Timeout = 0.2
assert(client:readByte() == nil and not client.Connected, 'tcp timeout')
client.destroy(); talk.destroy(); server.destroy()
local nothing, why = connectToTCPServer('127.0.0.1', server.Port)
assert(nothing == nil and why:find('cannot connect'), 'closed port')
)lua");
    unsetenv("CECORE_LUA_ALLOW_UNSAFE");   // a table's default: no opt-in
    ce::LuaEngine strict;
    setenv("CECORE_LUA_ALLOW_UNSAFE", "1", 1);   // the suite runs opted in
    const std::string blocked = strict.execute(R"lua(
assert(not pcall(createServerSocket, 0), 'every interface needs the opt-in')
local ok, err = pcall(connectToTCPServer, '192.0.2.1', 80)
assert(not ok and tostring(err):find('blocked'), 'another machine needs the opt-in')
local local_ = assert(createServerSocket(0, true), 'localhost stays open')
local_.destroy()
)lua");
    printf("  TCP: a localhost server and client talk; a closed port is nil: %s%s\n",
           tcp.empty() ? "OK" : "FAILED ", tcp.c_str());
    printf("  TCP without the opt-in: other interfaces and hosts are blocked, localhost is not: %s%s\n",
           blocked.empty() ? "OK" : "FAILED ", blocked.c_str());
}

void test_lua_sql() {
    printf("\n── Test: Lua SQL objects (createSQLite3Connection, createSQLTransaction, createSQLQuery) ──\n");
    if (void* sqlite = dlopen("libsqlite3.so.0", RTLD_NOW | RTLD_LOCAL)) dlclose(sqlite);
    else { printf("  SKIPPED: libsqlite3 is not installed\n"); return; }
    ce::LuaEngine lua;
    const std::string error = lua.execute(R"lua(
local c = createSQLite3Connection()
c.DatabaseName = ':memory:'
c.Connected = true
assert(c.Connected, 'connected')
local t = createSQLTransaction()
c.Transaction = t
t.SQLConnection = c
c:executeDirect("create table cheats(id integer primary key, name text, value real, note text); insert into cheats(name, value) values ('health', 100.5)")
local q = createSQLQuery()
q.SQLConnection = c
q.SQL = "insert into cheats(name, value) values (:name, :value)"
q:paramByName('name').AsString = 'gold'
q:paramByName('value').Value = 9999
q:execSQL()
assert(q:rowsAffected() == 1 and c:getInsertID() == 2, 'insert')
t:startTransaction()
c:executeDirect("insert into cheats(name) values ('rolled back')")
t:rollback()
q.SQL = "select id, name, value, note from cheats order by id"
q:open()
assert(q.RecordCount == 2 and q.Fields.Count == 4, 'rows ' .. q.RecordCount)
assert(q.Fields[1].AsString == 'health' and q:fieldByName('note').IsNull, 'first row')
q:next()
assert(q.FieldValues['value'] == 9999 and q.Fields[0].AsInteger == 2, 'second row')
q:next()
assert(q.EOF, 'eof')
assert(q:locate('name', 'HEALTH', '[loCaseInsensitive]') and q.RecNo == 1, 'locate')
assert(c:getTableNames()[1] == 'cheats', 'tables')
assert(not pcall(c.executeDirect, c, 'select bogus from nowhere'), 'bad sql')
-- CE's dataset members: finds, lookup, the statement kind, read-only rows.
assert(q:findFirst() and q.Found and q.RecNo == 1 and q:findNext() and q.RecNo == 2 and not q:findNext(), 'findNext')
assert(q:findPrior() and q.RecNo == 1 and q:findLast() and q.RecNo == 2, 'findPrior, findLast')
assert(q:lookup('name', 'gold', 'value') == 9999 and q:lookup('name', 'nobody', 'value') == nil and q.RecNo == 2, 'lookup')
assert(q.StatementType == 'stSelect' and q.CanModify == false and q.Modified == false, 'StatementType')
assert(not pcall(q.append, q) and not pcall(q.post, q), 'rows are read only')
q.Filter = "name = 'gold'" q.Filtered = true assert(q.Filter == "name = 'gold'" and q.Filtered, 'Filter kept')
-- A connection's events in order, its login fields kept, Params lists.
local seen = {}
local e = createSQLite3Connection()
e.DatabaseName = ':memory:'
e.BeforeConnect = function(s) seen[#seen + 1] = 'bc' .. tostring(s.Connected) end
e.AfterConnect = function(s) seen[#seen + 1] = 'ac' .. tostring(s.Connected) end
e.BeforeDisconnect = function() seen[#seen + 1] = 'bd' end
e.AfterDisconnect = function() seen[#seen + 1] = 'ad' end
e.UserName, e.HostName = 'me', 'localhost'
e:open() e:close()
assert(table.concat(seen, ',') == 'bcfalse,actrue,bd,ad', 'events ' .. table.concat(seen, ','))
assert(e.UserName == 'me' and e.HostName == 'localhost' and e.Password == '', 'login fields')
assert(e.Params ~= nil and t.Params ~= nil, 'Params lists')
q.SQL = 'select :a'
local p = q.Params:AddParam({Name = 'b', Value = 5})
assert(p.Name == 'b' and p.Value == 5 and q.Params.Count == 2 and q.Params[1].Name == 'b', 'AddParam')
)lua");
    printf("  a memory database: create, params, a rolled back transaction, fields and navigation: %s%s\n",
           error.empty() ? "OK" : "FAILED ", error.c_str());
    g_test_failures += error.empty() ? 0 : 1;
    // Without the opt-in a file opens read-only and ATTACH is off.
    const std::string dir = std::filesystem::temp_directory_path() / ("wolfce-sql-" + std::to_string(getpid()));
    std::filesystem::create_directories(dir);
    const std::string file = dir + "/t.db";
    {
        ce::LuaEngine maker;   // the suite runs opted in
        maker.execute("local c = createSQLite3Connection() c.DatabaseName = '" + file +
                      "' c:executeDirect('create table a(x); insert into a values(7)') c:close()");
    }
    unsetenv("CECORE_LUA_ALLOW_UNSAFE");
    ce::LuaEngine strict;
    setenv("CECORE_LUA_ALLOW_UNSAFE", "1", 1);
    const std::string blocked = strict.execute(R"lua(
local c = createSQLite3Connection()
c.DatabaseName = ')lua" + file + R"lua('
local q = createSQLQuery()
q.SQLConnection = c
q.SQL = 'select x from a'
q:open()
assert(q.Fields[0].Value == 7, 'read')
assert(not pcall(c.executeDirect, c, 'insert into a values(8)'), 'file stays read only')
local m = createSQLite3Connection()
m.DatabaseName = ':memory:'
assert(not pcall(m.executeDirect, m, "attach database ')lua" + dir + R"lua(/new.db' as n"), 'attach')
local missing = createSQLite3Connection()
missing.DatabaseName = ')lua" + dir + R"lua(/missing.db'
assert(not pcall(missing.open, missing), 'no new files')
assert(not pcall(setSQLiteLibraryName, '/tmp/other.so'), 'library path')
)lua");
    const bool noFiles = !std::filesystem::exists(dir + "/new.db") && !std::filesystem::exists(dir + "/missing.db");
    printf("  without the opt-in: files read only, no ATTACH, no new files, no other library: %s%s\n",
           blocked.empty() && noFiles ? "OK" : "FAILED ", blocked.c_str());
    std::filesystem::remove_all(dir);
}

void test_lua_register_assembler() {
    printf("\n── Test: Lua registerAssembler ──\n");
    std::string error;
    {
        ce::LuaEngine lua;
        error = lua.execute(R"lua(
local seen
local id = registerAssembler(function(address, line)
  seen = address
  if line == 'wolfnop' then return {0x90, 0x90} end
end)
local b = assemble('wolfnop', 0x1000)
assert(b and #b == 2 and b[1] == 0x90 and seen == 0x1000, 'assemble')
assert(#assemble('nop') == 1, 'others fall through')
assert(unregisterAssembler(id), 'unregister')
assert(assemble('wolfnop') == nil, 'gone')
registerAssembler(function(address, line) if line == 'wolfint3' then return {0xcc} end end)
)lua");
        // The Auto Assembler asks the same assemblers for every instruction line.
        const auto asked = ce::AutoAssembler::askGlobalAssemblers(0x400000, "wolfint3");
        if (!asked || *asked != std::vector<uint8_t>{0xcc}) error += " the Auto Assembler does not see it";
    }
    // Closing the state removes what it registered.
    const bool removed = !ce::AutoAssembler::askGlobalAssemblers(0x400000, "wolfint3");
    printf("  a Lua assembler is asked first, others fall through, unregister and closing remove it: %s%s\n",
           error.empty() && removed ? "OK" : "FAILED ", error.c_str());
}

void test_lua_script_check() {
    printf("\n── Test: a Lua script checked by line (Lua Studio Check, lua-check) ──\n");
    ce::LuaEngine lua;
    auto a = ce::checkLuaScript("local x = readInteger(0)\n-- missingInComment()\nlocal s = \"notCalled()\"\nmissingOne(x)\n"
                                "local function mine() end\nmine()\nmissingOne(1)\nobj:method()\n", lua.state());
    const bool missing = a.size() == 1 && a[0].line == 4 && a[0].kind == "missing" && a[0].detail == "missingOne";
    auto b = ce::checkLuaScript("local y = 1\nif y then\n  print(y)\n", lua.state());
    const bool syntax = !b.empty() && b[0].kind == "syntax" && b[0].line == 4;
    printf("  a missing function at its first call, not in comments, strings, methods or local functions: %s\n", missing ? "OK" : "FAILED");
    printf("  a syntax error with its line: %s\n", syntax ? "OK" : "FAILED");
}

void test_resident_ranges() {
    printf("\n── Test: the pages a process has touched (resident ranges) ──\n");
    const size_t page = static_cast<size_t>(sysconf(_SC_PAGESIZE));
    const size_t size = page * 4096;   // 16 MiB reserved, four runs touched
    auto* block = static_cast<uint8_t*>(mmap(nullptr, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0));
    if (block == MAP_FAILED) { printf("  mmap: FAILED\n"); return; }
    madvise(block, size, MADV_NOHUGEPAGE);   // single pages, not 2 MiB ones
    for (size_t p : {size_t(0), size_t(5), size_t(6), size_t(4000)}) block[p * page] = 1;
    asm volatile("" : : "r"(block) : "memory");
    ce::os::LinuxProcessHandle self(getpid());
    const uintptr_t base = reinterpret_cast<uintptr_t>(block);
    auto runs = self.residentRanges(base, size);
    const bool ok = runs.size() == 3 && runs[0] == std::make_pair(base, base + page) &&
                    runs[1] == std::make_pair(base + 5 * page, base + 7 * page) &&
                    runs[2] == std::make_pair(base + 4000 * page, base + 4001 * page);
    // Part of the block: clipped to it.
    auto part = self.residentRanges(base + page / 2, 6 * page);
    const bool clipped = part.size() == 2 && part[0].first == base + page / 2 && part[0].second == base + page &&
                         part[1] == std::make_pair(base + 5 * page, base + 6 * page + page / 2);
    munmap(block, size);
    printf("  only the touched pages, merged into runs: %s\n", ok ? "OK" : "FAILED");
    if (!ok) for (const auto& [a, b] : runs) printf("    run +%zu..+%zu\n", size_t((a - base) / page), size_t((b - base) / page));
    printf("  a range inside the block is clipped to it: %s\n", clipped ? "OK" : "FAILED");
}

void test_gamemaker_values() {
    printf("\n── Test: GameMaker numbers in memory (RValue reals) ──\n");
    struct RValue { double real; uint32_t flags; uint32_t kind; };
    static_assert(sizeof(RValue) == 16);
    // Two variables holding 1234.5, the same double as a string's RValue
    // (kind 1) and as a bare double: only the two variables are GameMaker numbers.
    auto* values = static_cast<RValue*>(std::calloc(8, sizeof(RValue)));
    values[1] = {1234.5, 0, 0};
    values[3] = {1234.5, 0, 1};
    values[5] = {1234.5, 0x8, 0x80000000u};   // flag bits above the kind's 24 are ignored
    auto* bare = static_cast<double*>(std::calloc(4, sizeof(double)));
    bare[1] = 1234.5;
    bare[2] = 99.0;
    asm volatile("" : : "r"(values), "r"(bare) : "memory");
    uint8_t bytes[16];
    std::memcpy(bytes, &values[1], 16);
    bool unit = ce::gameMakerRealMatches(bytes, 1234.5, 0) && !ce::gameMakerRealMatches(bytes, 1234.0, 0) &&
                ce::gameMakerRealMatches(bytes, 1234.0, 0.6);
    std::memcpy(bytes, &values[3], 16);
    unit = unit && !ce::gameMakerRealMatches(bytes, 1234.5, 0);
    ce::os::LinuxProcessHandle self(getpid());
    auto found = ce::findGameMakerReals(self, 1234.5);
    auto has = [&](const std::vector<uintptr_t>& list, const void* at) {
        return std::find(list.begin(), list.end(), reinterpret_cast<uintptr_t>(at)) != list.end();
    };
    const bool first = has(found, &values[1]) && has(found, &values[5]) && !has(found, &values[3]) && !has(found, &bare[1]);
    values[1].real = 1200.0;   // the player took damage
    asm volatile("" : : "r"(values) : "memory");   // stored before the search reads it through /proc
    auto refined = ce::refineGameMakerReals(self, found, 1200.0);
    const bool next = refined.size() == 1 && refined[0] == reinterpret_cast<uintptr_t>(&values[1]);
    const bool zero = ce::findGameMakerReals(self, 0.0).empty();
    // Lua: the same first and next scans.
    ce::LuaEngine lua;
    lua.setProcess(&self);
    char script[512];
    std::snprintf(script, sizeof script, R"lua(
        local a = gamemakerFindValue(1200)
        local seen = false
        for _, at in ipairs(a) do if at == %llu then seen = true end end
        assert(seen, "first scan")
        assert(#gamemakerFindValue(1200, a) >= 1, "next scan")
        assert(not pcall(gamemakerFindValue, 0), "zero refused")
    )lua", static_cast<unsigned long long>(reinterpret_cast<uintptr_t>(&values[1])));
    const std::string error = lua.execute(script);
    std::free(values);
    std::free(bare);
    printf("  an RValue real matches, other kinds and bare doubles do not: %s\n", unit ? "OK" : "FAILED");
    printf("  first scan finds the variables only, next scan keeps the changed one: %s\n", first && next ? "OK" : "FAILED");
    printf("  0 is not searched first: %s\n", zero ? "OK" : "FAILED");
    printf("  gamemakerFindValue: %s\n", error.empty() ? "OK" : ("FAILED " + error).c_str());
}

void test_gamemaker_data() {
    printf("\n── Test: GameMaker data.win: names of objects, rooms, scripts and variables ──\n");
    const std::string file = buildGameMakerData();
    std::string error;
    auto data = ce::parseGameMakerData(file, &error);
    const bool read = data && data->name == "Wolf Game" && data->displayName == "Wolf Game: The Night" && data->fileName == "wolfgame" &&
                      data->major == 2 && data->minor == 3 && data->release == 4 && data->build == 5 && data->bytecodeVersion == 17 &&
                      data->gameId == 4242 && data->objects == std::vector<std::string>{"obj_player", "obj_enemy"} &&
                      data->rooms == std::vector<std::string>{"rm_start", "rm_forest"} &&
                      data->scripts == std::vector<std::string>{"scr_damage"} &&
                      data->functions == std::vector<std::string>{"instance_create", "show_debug_message"} &&
                      data->variables.size() == 5 && data->compiled &&
                      ce::gameMakerGlobals(*data) == std::vector<std::string>{"gold"} &&
                      ce::gameMakerInstanceVariables(*data) == std::vector<std::string>{"hp", "speed"};
    printf("  game name and version, objects (a deleted one skipped), rooms, scripts, functions, globals: %s%s\n",
           read ? "OK" : "FAILED", read ? "" : (" " + error).c_str());
    // Damaged files: refused or read in part, never past the end.
    bool damaged = !ce::parseGameMakerData("FORM", &error) && !ce::parseGameMakerData("not a data file at all", &error);
    for (size_t cut : {size_t(12), file.size() / 3, file.size() / 2, file.size() - 7}) {
        std::string part = file.substr(0, cut);
        auto partial = ce::parseGameMakerData(part, &error);
        damaged = damaged && (!partial || partial->name.size() < 64);
    }
    std::string older = file;
    older[8 + 8 + 1] = 14;   // bytecode 14: VARI and FUNC are laid out otherwise and left out
    auto old = ce::parseGameMakerData(older);
    damaged = damaged && old && old->variables.empty() && old->functions.empty() && old->objects.size() == 2;
    printf("  damaged and older files: %s\n", damaged ? "OK" : "FAILED");
    char path[] = "/tmp/wolfce-datawin-XXXXXX";
    const int fd = mkstemp(path);
    std::string luaError = "no file";
    if (fd >= 0) {
        (void)!write(fd, file.data(), file.size());
        close(fd);
        ce::LuaEngine lua;
        luaError = lua.execute(std::string("local d = gamemakerData('") + path + "')\n"
            "assert(d.Name == 'Wolf Game' and d.Version == '2.3.4.5' and d.Objects[2] == 'obj_enemy', 'data')\n"
            "assert(d.Globals[1] == 'gold' and d.InstanceVariables[2] == 'speed' and d.Rooms[1] == 'rm_start', 'names')\n");
        std::remove(path);
    }
    printf("  read from Lua: %s\n", luaError.empty() ? "OK" : "FAILED");
    if (!luaError.empty()) printf("    %s\n", luaError.c_str());
}

// Live Mono objects (analysis/il2cpp_instances keepReferencedObjects): of the
// words that hold a class's vtable, keep those something points at, most
// referenced first; a GC block header (the block's start, then a small word)
// does not count, as dead objects in Boehm's large blocks have one.
void test_mono_live_objects() {
    printf("\n── Test: Mono live objects: referenced ones, most referenced first ──\n");
    const uintptr_t base = 0x10000000;
    std::vector<uint8_t> heap(0x10000, 0);
    auto put = [&](uintptr_t at, uint64_t v) { std::memcpy(heap.data() + (at - base), &v, 8); };
    const uintptr_t once = base + 0x100, twice = base + 0x200, none = base + 0x300, deadBlock = base + 0x4000;
    put(base + 0x2000, once);                                   // a field of another object
    put(base + 0x2010, twice); put(base + 0x2020, twice);
    put(twice + 0x10, twice);                                   // its own field: not counted
    put(base + 0x3000, deadBlock); put(base + 0x3008, 0xe2004); // a block header and its small word
    MemoryRegion region{base, heap.size(), MemProt::ReadWrite, MemType::Private, MemState::Committed, ""};
    FakeProcessHandle fake({{region, heap}}, {});
    std::vector<uintptr_t> objects{none, once, deadBlock, twice};
    ce::keepReferencedObjects(fake, objects);
    const bool ok = objects == std::vector<uintptr_t>{twice, once};
    printf("  referenced objects kept, most referenced first, block headers and own fields not counted: %s\n",
           ok ? "OK" : "FAILED");
}

// Python 2.7 (Ren'Py 7) on a memory image: told by its unicode type; str is
// bytes 36 in, int a C long, long ob_size digits, unicode a pointer to
// UCS-4 text, and the dict an open table of (hash, key, value).
void test_python2_reader() {
    printf("\n── Test: Python 2.7 modules and variables (Ren'Py 7) ──\n");
    const uintptr_t B = 0x20000;
    std::vector<uint8_t> img(0x3000);
    auto q = [&](size_t off, uint64_t v) { std::memcpy(img.data() + off, &v, 8); };
    auto c = [&](size_t off, const char* t) { std::memcpy(img.data() + off, t, std::strlen(t) + 1); };
    const std::pair<size_t, const char*> types[] = {{0x100, "type"}, {0x200, "dict"}, {0x300, "str"}, {0x400, "module"}, {0x500, "int"},
                                                    {0x600, "float"}, {0x700, "long"}, {0x780, "unicode"}, {0x7c0, "bool"}};
    size_t name = 0x900;
    for (auto [off, n] : types) { q(off, 1); q(off + 8, B + 0x100); q(off + 24, B + name); c(name, n); name += 0x10; }
    auto str = [&](size_t off, const char* t) { q(off, 1); q(off + 8, B + 0x300); q(off + 16, std::strlen(t)); c(off + 36, t); };
    q(0x1000, 1); q(0x1008, B + 0x400); q(0x1010, B + 0x1100);                                  // the module
    q(0x1100, 1); q(0x1108, B + 0x200); q(0x1110, 7); q(0x1118, 7); q(0x1120, 7); q(0x1128, B + 0x1200);   // dict: mask 7
    const std::pair<size_t, size_t> kv[] = {{0x1400, 0x1440}, {0x1480, 0x14c0}, {0x1500, 0x1540}, {0x1580, 0x15c0},
                                            {0x1600, 0x1640}, {0x1680, 0x16c0}};
    const size_t slots[] = {0, 2, 3, 5, 6, 7};   // an open table: some slots empty
    for (size_t i = 0; i < 6; ++i) { q(0x1200 + slots[i] * 24, i); q(0x1200 + slots[i] * 24 + 8, B + kv[i].first); q(0x1200 + slots[i] * 24 + 16, B + kv[i].second); }
    str(0x1400, "__name__"); str(0x1440, "store");
    str(0x1480, "gold"); q(0x14c0, 1); q(0x14c8, B + 0x500); q(0x14d0, 1234);                  // int
    str(0x1500, "debt"); q(0x1540, 1); q(0x1548, B + 0x700); q(0x1550, uint64_t(-2));          // long: two digits, negative
    const uint32_t digits[2] = {1234567890123ull & 0x3FFFFFFF, static_cast<uint32_t>(1234567890123ull >> 30)};
    std::memcpy(img.data() + 0x1558, digits, 8);
    str(0x1580, "name"); q(0x15c0, 1); q(0x15c8, B + 0x780); q(0x15d0, 4); q(0x15d8, B + 0x1800);   // unicode "Café"
    const uint32_t cafe[4] = {'C', 'a', 'f', 0xE9};
    std::memcpy(img.data() + 0x1800, cafe, 16);
    str(0x1600, "seen"); q(0x1640, 1); q(0x1648, B + 0x7c0); q(0x1650, 1);                     // bool True
    str(0x1680, "health"); q(0x16c0, 1); q(0x16c8, B + 0x600); const double h = 87.5; std::memcpy(img.data() + 0x16d0, &h, 8);
    // Ren'Py 7's own Python is a UCS-2 build: a name from the script ("money") is a unicode key of 16-bit characters.
    q(0x1700, 1); q(0x1708, B + 0x780); q(0x1710, 5); q(0x1718, B + 0x1900);
    const uint16_t money[6] = {'m', 'o', 'n', 'e', 'y', 0};
    std::memcpy(img.data() + 0x1900, money, sizeof money);
    q(0x1740, 1); q(0x1748, B + 0x500); q(0x1750, 4321);
    q(0x1200 + 1 * 24, 7); q(0x1200 + 1 * 24 + 8, B + 0x1700); q(0x1200 + 1 * 24 + 16, B + 0x1740);
    MemoryRegion region{B, img.size(), MemProt::ReadWrite, MemType::Image, MemState::Committed, "libpython2.7.so"};
    FakeProcessHandle fake({{region, img}}, {});
    auto runtime = ce::findPythonRuntime(fake);
    std::map<std::string, std::string> got;
    if (runtime)
        for (const auto& m : ce::pythonModules(fake, *runtime))
            if (m.name == "store")
                for (const auto& v : ce::pythonDictVariables(fake, *runtime, m.dict)) got[v.name] = v.type + " " + v.value;
    const bool ok = runtime && runtime->python2 && got["gold"] == "int 1234" && got["debt"] == "long -1234567890123" &&
                    got["name"] == "unicode Caf\xC3\xA9" && got["seen"] == "bool True" && got["health"] == "float 87.5" &&
                    got["__name__"] == "str store" && got["money"] == "int 4321";
    std::string all;
    for (const auto& [k, v] : got) all += k + "=" + v + "; ";
    printf("  str, int, long, unicode (UCS-4 and UCS-2), bool and float of a Python 2.7 store: %s%s\n", ok ? "OK" : "FAILED", ok ? "" : (" (" + all + ")").c_str());
}

// A LuaJIT 2.1 (GC64) state as LÖVE and Defold run it, built in this
// process's memory: the main lua_State with its global_State right after it,
// the globals table with "_G", a number, a boolean, a string, a nested table
// and an array part. Read through /proc like a game, written in place, and
// the older string layout (length 16 bytes in) on a fake process.
void test_luajit_reader() {
    printf("\n── Test: LuaJIT globals and tables (LÖVE, Defold) ──\n");
    auto build = [](std::vector<uint64_t>& words, uintptr_t B, size_t lenOffset) {
        auto* img = reinterpret_cast<uint8_t*>(words.data());
        auto q = [&](size_t off, uint64_t v) { std::memcpy(img + off, &v, 8); };
        auto tag = [](uint32_t type, uintptr_t p) { return (uint64_t(type) << 47) | p; };
        auto num = [](double d) { uint64_t v; std::memcpy(&v, &d, 8); return v; };
        size_t next = 0x3000;
        auto str = [&](const char* text) {
            const size_t at = next;
            img[at + 9] = 4;
            const uint32_t len = static_cast<uint32_t>(std::strlen(text));
            std::memcpy(img + at + lenOffset, &len, 4);
            std::memcpy(img + at + 24, text, len + 1);
            next += (24 + len + 1 + 7) & ~size_t(7);
            return tag(~4u, B + at);
        };
        const uint64_t nil = ~uint64_t(0), yes = ~(uint64_t(2) << 47);
        // lua_State at 0x100: gct thread, glref, env.
        img[0x100 + 9] = 6;
        q(0x100 + 16, B + 0x160);
        q(0x100 + 72, B + 0x1000);
        q(0x160 + 0xa0, B + 0x100);   // global_State's mainthref
        // Globals at 0x1000: an array part of 3 and 8 hash nodes.
        img[0x1000 + 9] = 11;
        q(0x1000 + 16, B + 0x1800);
        q(0x1000 + 40, B + 0x2000);
        const uint32_t three = 3, seven = 7, one = 1, zero = 0;
        std::memcpy(img + 0x1000 + 48, &three, 4);
        std::memcpy(img + 0x1000 + 52, &seven, 4);
        q(0x1800, nil); q(0x1808, num(10)); q(0x1810, str("torch"));
        for (size_t i = 0; i < 8; ++i) { q(0x2000 + i * 24, nil); q(0x2000 + i * 24 + 8, nil); }
        auto node = [&](size_t base, size_t i, uint64_t value, uint64_t key) { q(base + i * 24, value); q(base + i * 24 + 8, key); };
        node(0x2000, 0, tag(~11u, B + 0x1000), str("_G"));
        node(0x2000, 1, num(0.5), str("skin_tone"));
        node(0x2000, 2, yes, str("has_key"));
        node(0x2000, 3, tag(~11u, B + 0x1100), str("player"));
        node(0x2000, 4, str("auburn"), str("hair_color"));
        node(0x2000, 5, num(31337), num(7));
        // player at 0x1100: two nodes.
        img[0x1100 + 9] = 11;
        q(0x1100 + 40, B + 0x2200);
        std::memcpy(img + 0x1100 + 48, &zero, 4);
        std::memcpy(img + 0x1100 + 52, &one, 4);
        node(0x2200, 0, num(1234), str("money"));
        node(0x2200, 1, nil, nil);
    };
    std::vector<uint64_t> words(0x8000 / 8, 0);
    const uintptr_t B = reinterpret_cast<uintptr_t>(words.data());
    build(words, B, 20);
    LinuxProcessHandle self(getpid());
    ce::LuaFindOptions options;
    options.ranges = {{B, B + words.size() * 8}};
    const auto states = ce::findLuaJitStates(self, options);
    std::map<std::string, ce::LuaVariable> got;
    if (states.size() == 1)
        for (auto& v : ce::luaTableVariables(self, states[0], states[0].globals)) got[v.name] = v;
    auto has = [&](const char* name, const char* type, const char* value) {
        auto it = got.find(name);
        return it != got.end() && it->second.type == type && it->second.value == value;
    };
    const bool read = states.size() == 1 && states[0].mainThread == B + 0x100 && states[0].strLenOffset == 20 &&
                      has("skin_tone", "number", "0.5") && has("has_key", "boolean", "true") &&
                      has("hair_color", "string", "auburn") && has("[7]", "number", "31337") && has("[1]", "number", "10") &&
                      has("[2]", "string", "torch") && got.count("player") && got["player"].table == B + 0x1100 &&
                      got["skin_tone"].valueAddress == B + 0x2000 + 24;
    printf("  the main state, its globals: numbers, a boolean, a string, number keys and the array part: %s\n", read ? "OK" : "FAILED");
    const auto player = states.empty() ? std::nullopt : ce::luaTableAt(self, states[0], "player");
    std::string money;
    if (player)
        for (const auto& v : ce::luaTableVariables(self, states[0], *player)) if (v.name == "money") money = v.value;
    const bool path = player == B + 0x1100 && money == "1234" && !ce::luaTableAt(self, states.empty() ? ce::LuaJitState{} : states[0], "player.nothing") &&
                      !ce::luaTableAt(self, states.empty() ? ce::LuaJitState{} : states[0], "hair_color");
    printf("  a table by its path, a missing one and a string are not tables: %s\n", path ? "OK" : "FAILED");
    bool wrote = false;
    if (read) {
        const auto skin = got["skin_tone"].valueAddress, key = got["has_key"].valueAddress;
        double now = 0;
        const bool number = ce::writeLuaValue(self, skin, "0.25").has_value();
        std::memcpy(&now, reinterpret_cast<void*>(skin), 8);
        const bool boolean = ce::writeLuaValue(self, key, "false").has_value() &&
                             ce::luaValueText(*reinterpret_cast<uint64_t*>(key)).second == "false";
        const bool refused = !ce::writeLuaValue(self, skin, "lots") && !ce::writeLuaValue(self, key, "1") &&
                             !ce::writeLuaValue(self, B + 0x2000 + 4 * 24, "x");   // the string's slot
        wrote = number && now == 0.25 && boolean && refused;
    }
    printf("  a number and a boolean written in place; text, a wrong value and a string refused: %s\n", wrote ? "OK" : "FAILED");
    // LuaJIT 2.1 before its string hashing change: the length 16 bytes in.
    const uintptr_t F = 0x40000;
    std::vector<uint64_t> old(0x8000 / 8, 0);
    build(old, F, 16);
    std::vector<uint8_t> bytes(reinterpret_cast<uint8_t*>(old.data()), reinterpret_cast<uint8_t*>(old.data()) + old.size() * 8);
    MemoryRegion region{F, bytes.size(), MemProt::ReadWrite, MemType::Private, MemState::Committed, ""};
    FakeProcessHandle fake({{region, bytes}}, {});
    const auto oldStates = ce::findLuaJitStates(fake);
    std::string hair;
    if (oldStates.size() == 1)
        for (const auto& v : ce::luaTableVariables(fake, oldStates[0], oldStates[0].globals)) if (v.name == "hair_color") hair = v.value;
    const bool older = oldStates.size() == 1 && oldStates[0].strLenOffset == 16 && hair == "auburn";
    printf("  the older string layout, told by the _G key: %s\n", older ? "OK" : "FAILED");
    // Not a state: the thread's global state does not link back.
    words[(0x160 + 0xa0) / 8] = 0;
    const bool none = ce::findLuaJitStates(self, options).empty();
    printf("  no state when the global state does not link back to its thread: %s\n", none ? "OK" : "FAILED");
}

// A crash of Wolf CE leaves a report the next start offers (core/crash_report).
void test_crash_report() {
    printf("\n── Test: crash report ──\n");
    const std::string url = ce::crashIssueUrl("owner/repo", {"x", "Wolf CE crashed: SIGSEGV\nprogram: wolfce 1\n" + std::string(20000, 'a')});
    const bool link = url.rfind("https://github.com/owner/repo/issues/new?title=Wolf%20CE%20crashed%3A%20SIGSEGV&body=", 0) == 0 &&
                      url.size() <= 8000 && url.find("%28cut%29") != std::string::npos;
    const bool home = ce::withoutHome("/home/ann/x /home/anna/y /home/ann", "/home/ann") == "~/x /home/anna/y ~";
    printf("  the issue link fits GitHub's limit, the home folder is written as ~: %s\n", link && home ? "OK" : "FAILED");
#if !defined(__SANITIZE_ADDRESS__) && !defined(__SANITIZE_THREAD__)
    char dir[] = "/tmp/wolfce-crash-XXXXXX";
    if (!mkdtemp(dir)) { printf("  a crash writes its report: FAILED (temp)\n"); return; }
    const pid_t child = fork();
    if (child == 0) {
        ce::installCrashHandler(dir, {"wolfce", "9.9.9", "6.9", "table: /fake/home/tables/x.CT\n"});
        volatile int* nowhere = nullptr;
        *nowhere = 1;   // the crash
        _exit(0);
    }
    int status = 0;
    const bool died = child > 0 && waitpid(child, &status, 0) == child && WIFSIGNALED(status) && WTERMSIG(status) == SIGSEGV;
    const auto report = ce::pendingCrashReport(dir, "/fake/home");
    const bool written = died && report && report->text.rfind("Wolf CE crashed: SIGSEGV", 0) == 0 &&
                         report->text.find("program: wolfce 9.9.9") != std::string::npos &&
                         report->text.find("system: ") != std::string::npos &&
                         report->text.find("table: ~/tables/x.CT") != std::string::npos &&
                         report->text.find("fault address: 0x0000000000000000") != std::string::npos &&
                         (report->text.find(" frames)") != std::string::npos ||   // musl has no backtrace
                          report->text.find("(not available: this C library has no backtrace)") != std::string::npos);
    if (report) ce::markCrashReportSeen(report->path);
    const bool once = !ce::pendingCrashReport(dir, "/fake/home");
    std::filesystem::remove_all(dir);
    printf("  a crash writes its report, ends as the signal would, and is offered once: %s\n", written && once ? "OK" : "FAILED");
    if (!written && report) printf("%s\n", report->text.c_str());
#endif
}

// Ruby Marshal 4.8 written by hand here, so the reader is checked against
// the format and not against its own writer.
namespace {
struct MarshalBytes {
    std::string out;
    std::vector<std::string> symbols;
    MarshalBytes& raw(const std::string& s) { out += s; return *this; }
    MarshalBytes& num(int64_t x) {   // Ruby's w_long
        if (x == 0) out += char(0);
        else if (x > 0 && x < 123) out += char(x + 5);
        else if (x < 0 && x > -124) out += char((x - 5) & 0xff);
        else {
            std::string b;
            int i = 1;
            for (; i <= 4; ++i) {
                b += char(x & 0xff);
                x >>= 8;
                if (x == 0 || x == -1) break;
            }
            out += char(x == 0 ? i : -i);
            out += b;
        }
        return *this;
    }
    MarshalBytes& sym(const std::string& s) {
        for (size_t i = 0; i < symbols.size(); ++i) if (symbols[i] == s) { out += ';'; return num(int64_t(i)); }
        symbols.push_back(s);
        out += ':';
        num(int64_t(s.size()));
        out += s;
        return *this;
    }
    MarshalBytes& i(int64_t x) { out += 'i'; return num(x); }
    MarshalBytes& str(const std::string& s) {   // a UTF-8 string, as Ruby 1.9 writes it
        out += "I\"";
        num(int64_t(s.size()));
        out += s;
        num(1);
        sym("E");
        out += 'T';
        return *this;
    }
    MarshalBytes& obj(const std::string& cls, int ivars) { out += 'o'; sym(cls); return num(ivars); }
};
}  // namespace

void test_rpgmaker_ruby_saves() {
    printf("\n── Test: RPG Maker XP, VX and VX Ace saves (Ruby Marshal) ──\n");
    // A VX Ace save (DataManager.save_game): the header, then the contents.
    MarshalBytes h;
    h.raw("\x04\x08{").num(2).sym("characters").raw("[").num(0).sym("playtime_s").str("00:01:00");
    MarshalBytes c;
    c.raw("\x04\x08{").num(8);
    c.sym("system").obj("Game_System", 1).sym("@frames_on_save").i(3600);
    c.sym("switches").obj("Game_Switches", 1).sym("@data").raw("[").num(4).raw("0TFT");
    c.sym("variables").obj("Game_Variables", 1).sym("@data").raw("[").num(3).raw("0").i(0).i(42);
    // The actor's name is linked again below as the party's leader name (object 9:
    // the contents hash 0, system 1, switches 2, its array 3, variables 4, its
    // array 5, actors 6, its array 7, the actor 8, the name 9).
    c.sym("actors").obj("Game_Actors", 1).sym("@data").raw("[").num(2).raw("0");
    c.obj("Game_Actor", 6).sym("@actor_id").i(1).sym("@name").str("Eric").sym("@level").i(5).sym("@hp").i(300)
        .sym("@mp").i(40).sym("@tp").raw("f").num(3).raw("0.0");
    c.sym("party").obj("Game_Party", 6).sym("@gold").i(1234).sym("@steps").i(70000).sym("@actors").raw("[").num(1).i(1);
    c.sym("@items").raw("{").num(2).i(1).i(3).i(5).i(1).sym("@weapons").raw("{").num(0).sym("@leader").raw("@").num(9);
    c.sym("map").obj("Game_Map", 2).sym("@map_id").i(3).sym("@tiles").raw("u").sym("Table").num(4).raw("\x01\x02\x03\x04");
    c.sym("player").obj("Game_Player", 2).sym("@x").i(7).sym("@y").i(-300);
    c.sym("timer").raw("0");
    const std::string bytes = h.out + c.out;

    std::string error;
    auto save = ce::parseRpgMakerSave(bytes, &error);
    const auto s = save ? ce::summarizeRpgMakerSave(*save) : ce::RpgMakerSummary{};
    const bool read = save && save->format == ce::RpgMakerSaveFormat::VXAce && s.gold == 1234 && s.steps == 70000 &&
                      s.actors.size() == 1 && s.actors[0].id == 1 && s.actors[0].name == "Eric" && s.actors[0].level == 5 &&
                      s.actors[0].hp == 300 && s.actors[0].mp == 40 && s.partyMembers == std::vector<int>{1} &&
                      s.items.size() == 2 && s.items[1] == std::make_pair(5, int64_t(1)) && s.switchesOn == std::vector<int>{1, 3} &&
                      s.variables.size() == 1 && s.variables[0].first == 2 && s.mapId == 3 && s.playerX == 7 && s.playerY == -300 &&
                      s.playtimeFrames == 3600;
    printf("  a VX Ace save read into gold, actors, items, switches, variables, map: %s\n", read ? "OK" : "FAILED");
    if (!save) printf("    %s\n", error.c_str());

    const auto* leader = save ? ce::rpgMakerValue(*save, "party._leader") : nullptr;
    const auto* playtime = save ? ce::rpgMakerValue(*save, "header.playtime_s") : nullptr;
    const auto* tiles = save ? ce::rpgMakerValue(*save, "map._tiles") : nullptr;
    const bool shown = leader && leader->isString() && leader->stringValue == "Eric" && playtime && playtime->stringValue == "00:01:00" &&
                       tiles && tiles->getString("@class") == "Table" && tiles->getInt("@bytes") == 4 &&
                       ce::rpgMakerFormatName(save->format) == "RPG Maker VX Ace";
    printf("  a linked object, the header and a Table are shown by path: %s\n", shown ? "OK" : "FAILED");

    const bool same = save && ce::writeRpgMakerSave(*save) == bytes;
    printf("  written again byte for byte: %s\n", same ? "OK" : "FAILED");

    bool set = save && ce::setRpgMakerValue(*save, "party._gold", "999999", &error) &&
               ce::setRpgMakerValue(*save, "actors._data.1._hp", "9999", &error) &&
               ce::setRpgMakerValue(*save, "actors._data.1._name", "\"Wolf\"", &error) &&
               ce::setRpgMakerValue(*save, "actors._data.1._tp", "50.5", &error) &&
               ce::setRpgMakerValue(*save, "switches._data.2", "true", &error) &&
               ce::setRpgMakerValue(*save, "variables._data.6", "7", &error) &&
               ce::setRpgMakerValue(*save, "party._items.9", "99", &error) &&
               ce::setRpgMakerValue(*save, "player._y", "-2147483648", &error);
    if (!set) printf("    %s\n", error.c_str());
    // Refused: what would add objects (and so move the links after them) or change a value's kind.
    set = set && !ce::setRpgMakerValue(*save, "party._gold", "2147483648") && !ce::setRpgMakerValue(*save, "party._gold", "1.5") &&
          !ce::setRpgMakerValue(*save, "party._gold", "\"a lot\"") && !ce::setRpgMakerValue(*save, "variables._data.8", "\"text\"") &&
          !ce::setRpgMakerValue(*save, "actors._data.1._name", "5") && !ce::setRpgMakerValue(*save, "map._tiles", "1") &&
          !ce::setRpgMakerValue(*save, "party._nothing", "1") && !ce::setRpgMakerValue(*save, "nowhere._x", "1");
    auto again = save ? ce::parseRpgMakerSave(ce::writeRpgMakerSave(*save), &error) : std::nullopt;
    const auto a = again ? ce::summarizeRpgMakerSave(*again) : ce::RpgMakerSummary{};
    const auto* tp = again ? ce::rpgMakerValue(*again, "actors._data.1._tp") : nullptr;
    const auto* leaderAfter = again ? ce::rpgMakerValue(*again, "party._leader") : nullptr;
    const auto* gap = again ? ce::rpgMakerValue(*again, "variables._data.4") : nullptr;
    const bool changed = set && again && a.gold == 999999 && a.actors.size() == 1 && a.actors[0].hp == 9999 &&
                         a.actors[0].name == "Wolf" && tp && tp->stringValue == "50.5" && a.switchesOn == std::vector<int>{1, 2, 3} &&
                         a.variables.size() == 2 && a.variables[1] == std::make_pair(6, std::string("7")) && gap && gap->isNull() &&
                         a.items.size() == 3 && a.playerY == -2147483648LL && leaderAfter && leaderAfter->stringValue == "Wolf";
    printf("  values changed (a link follows its object) and others refused: %s\n", changed ? "OK" : "FAILED");

    // XP writes twelve dumps one after another (strings as Ruby 1.8 writes
    // them, without an encoding); RPG Maker's data files are one dump.
    std::string xp;
    for (int part = 0; part < 12; ++part) {
        MarshalBytes p;
        p.raw("\x04\x08");
        if (part == 0) p.raw("[").num(0);
        else if (part == 1) p.i(7200);
        else if (part == 7) p.obj("Game_Actors", 1).sym("@data").raw("[").num(2).raw("0")
                                .obj("Game_Actor", 3).sym("@actor_id").i(1).sym("@name").raw("\"").num(6).raw("Aluxes").sym("@sp").i(12);
        else if (part == 8) p.obj("Game_Party", 2).sym("@gold").i(50).sym("@actors").raw("[").num(0);
        else p.raw("0");
        xp += p.out;
    }
    auto xpSave = ce::parseRpgMakerSave(xp, &error);
    const auto x = xpSave ? ce::summarizeRpgMakerSave(*xpSave) : ce::RpgMakerSummary{};
    const bool xpRead = xpSave && xpSave->format == ce::RpgMakerSaveFormat::XP && x.gold == 50 && x.playtimeFrames == 7200 &&
                        x.actors.size() == 1 && x.actors[0].name == "Aluxes" && x.actors[0].mp == 12 &&
                        ce::writeRpgMakerSave(*xpSave) == xp && ce::setRpgMakerValue(*xpSave, "party._gold", "5000") &&
                        ce::summarizeRpgMakerSave(*xpSave).gold == 5000;
    printf("  an XP save (twelve dumps, SP for MP) read, written again and changed: %s\n", xpRead ? "OK" : "FAILED");

    // VX: fourteen dumps, the party the eleventh.
    std::string vx;
    for (int part = 0; part < 14; ++part) {
        MarshalBytes p;
        p.raw("\x04\x08");
        if (part == 0) p.raw("[").num(0);
        else if (part == 1) p.i(60);
        else if (part == 10) p.obj("Game_Party", 1).sym("@gold").i(8);
        else p.raw("0");
        vx += p.out;
    }
    auto vxSave = ce::parseRpgMakerSave(vx, &error);
    const bool vxRead = vxSave && vxSave->format == ce::RpgMakerSaveFormat::VX && ce::summarizeRpgMakerSave(*vxSave).gold == 8 &&
                        ce::setRpgMakerValue(*vxSave, "party._gold", "80") && ce::parseRpgMakerSave(ce::writeRpgMakerSave(*vxSave)) &&
                        ce::summarizeRpgMakerSave(*ce::parseRpgMakerSave(ce::writeRpgMakerSave(*vxSave))).gold == 80;
    printf("  a VX save (fourteen dumps) read and changed: %s\n", vxRead ? "OK" : "FAILED");

    MarshalBytes db;
    db.raw("\x04\x08[").num(2).raw("0").obj("RPG::Actor", 1).sym("@name").str("Ralph");
    auto data = ce::parseRpgMakerSave(db.out, &error);
    const auto* name = data ? ce::rpgMakerValue(*data, "0.1._name") : nullptr;
    const bool dataRead = data && data->format == ce::RpgMakerSaveFormat::RubyData && name && name->stringValue == "Ralph";
    printf("  a data file (Actors.rvdata2) read by part: %s\n", dataRead ? "OK" : "FAILED");

    // Broken data: cut anywhere, a count past the end, a link to nothing, deep nesting.
    bool refuses = true;
    for (size_t cut = 2; cut < bytes.size(); cut += 7)
        if (ce::parseRpgMakerSave(bytes.substr(0, cut))) refuses = refuses && cut == h.out.size();   // the header alone is whole
    refuses = refuses && !ce::parseRpgMakerSave(std::string("\x04\x08[\x7f", 4)) && !ce::parseRpgMakerSave(std::string("\x04\x08@\x06", 4)) &&
              !ce::parseRpgMakerSave(std::string("\x04\x08;\x00", 4)) && !ce::parseRpgMakerSave(std::string("\x04\x08X", 3)) &&
              !ce::parseRpgMakerSave("\x04\x08" + std::string(100000, '[')) &&
              !ce::parseRpgMakerSave(std::string("\x04\x08i\x00\x04\x07", 6));
    printf("  broken Ruby data is refused: %s\n", refuses ? "OK" : "FAILED");
}

// Archives packed here by the format's description, not by the reader.
namespace {
void putU32(std::string& out, uint32_t v) {
    for (int i = 0; i < 4; ++i) out += char((v >> (8 * i)) & 0xff);
}
std::string xorStream(const std::string& data, uint32_t key) {
    std::string out = data;
    for (size_t i = 0; i < out.size(); i += 4) {
        for (size_t j = 0; j < 4 && i + j < out.size(); ++j) out[i + j] = char(uint8_t(out[i + j]) ^ ((key >> (8 * j)) & 0xff));
        key = key * 7 + 3;
    }
    return out;
}
std::string rgssadV1(const std::vector<std::pair<std::string, std::string>>& files) {
    std::string out("RGSSAD\0\x01", 8);
    uint32_t key = 0xDEADCAFE;
    for (const auto& [name, data] : files) {
        putU32(out, uint32_t(name.size()) ^ key);
        key = key * 7 + 3;
        for (char c : name) { out += char(uint8_t(c) ^ (key & 0xff)); key = key * 7 + 3; }
        putU32(out, uint32_t(data.size()) ^ key);
        key = key * 7 + 3;
        out += xorStream(data, key);
    }
    return out;
}
std::string rgssadV3(const std::vector<std::pair<std::string, std::string>>& files, uint32_t seed) {
    std::string out("RGSSAD\0\x03", 8);
    putU32(out, seed);
    const uint32_t key = seed * 9 + 3;
    size_t index = 12 + 16;   // the end marker
    for (const auto& f : files) index += 16 + f.first.size();
    std::string data;
    uint32_t fileKey = 0x1234567;
    for (const auto& [name, bytes] : files) {
        putU32(out, uint32_t(index + data.size()) ^ key);
        putU32(out, uint32_t(bytes.size()) ^ key);
        putU32(out, fileKey ^ key);
        putU32(out, uint32_t(name.size()) ^ key);
        for (size_t i = 0; i < name.size(); ++i) out += char(uint8_t(name[i]) ^ ((key >> (8 * (i % 4))) & 0xff));
        data += xorStream(bytes, fileKey);
        fileKey = fileKey * 3 + 11;
    }
    putU32(out, key);   // offset 0: the end
    putU32(out, 0); putU32(out, 0); putU32(out, 0);
    return out + data;
}
bool fileBytesEqual(const std::string& path, const std::string& bytes) {
    std::ifstream in(path, std::ios::binary);
    return in && std::string((std::istreambuf_iterator<char>(in)), {}) == bytes;
}
bool writeFile(const std::string& path, const std::string& bytes) {
    FILE* f = std::fopen(path.c_str(), "wb");
    if (!f) return false;
    const bool ok = std::fwrite(bytes.data(), 1, bytes.size(), f) == bytes.size();
    return std::fclose(f) == 0 && ok;
}
}  // namespace

void test_rpgmaker_archives() {
    printf("\n── Test: RPG Maker archives and the game's names ──\n");
    MarshalBytes sys;
    sys.raw("\x04\x08").obj("RPG::System", 3).sym("@game_title").str("Test Quest").sym("@variables").raw("[").num(3)
        .str("").str("Gold Bars").str("Boss HP").sym("@switches").raw("[").num(2).str("").str("Door Open");
    MarshalBytes items;
    items.raw("\x04\x08[").num(3).raw("0").obj("RPG::Item", 1).sym("@name").str("Potion").obj("RPG::Item", 1).sym("@name").str("Ether");
    const std::string seven = "seven b";   // a length that is not a multiple of four
    const std::vector<std::pair<std::string, std::string>> vxAce = {
        {"Data\\System.rvdata2", sys.out}, {"Data\\Items.rvdata2", items.out}, {"Graphics\\odd.png", seven}};
    const std::string v3 = rgssadV3(vxAce, 0xCAFE);
    std::string error;
    auto a3 = ce::parseRgssArchive(v3, &error);
    bool v3ok = a3 && a3->version == 3 && a3->entries.size() == 3 && a3->entries[2].name == "Graphics\\odd.png";
    for (size_t i = 0; v3ok && i < vxAce.size(); ++i) v3ok = ce::rgssExtract(a3->entries[i], v3) == vxAce[i].second;
    v3ok = v3ok && a3->find("data/items.RVDATA2") == &a3->entries[1] && !a3->find("Data/Nothing.rvdata2");
    printf("  a VX Ace archive (version 3) listed and its files taken out: %s\n", v3ok ? "OK" : "FAILED");
    if (!a3) printf("    %s\n", error.c_str());

    const std::vector<std::pair<std::string, std::string>> xp = {{"Data\\System.rxdata", sys.out}, {"Data\\Items.rxdata", items.out},
                                                                 {"Audio\\BGM\\a.mid", seven}};
    const std::string v1 = rgssadV1(xp);
    auto a1 = ce::parseRgssArchive(v1, &error);
    bool v1ok = a1 && a1->version == 1 && a1->entries.size() == 3;
    for (size_t i = 0; v1ok && i < xp.size(); ++i) v1ok = a1->entries[i].name == xp[i].first && ce::rgssExtract(a1->entries[i], v1) == xp[i].second;
    printf("  an XP or VX archive (version 1) listed and its files taken out: %s\n", v1ok ? "OK" : "FAILED");

    // The names, from an archive beside a save, from a Data folder, and from MV's www/data.
    char dir[] = "/tmp/wolfce-rgss-XXXXXX";
    bool fromArchive = false, fromFolder = false, fromMv = false, onDisk = false, none = false, agentRead = false, agentWrite = false, agentLinks = false;
    std::string luaNames = "not run";
    if (mkdtemp(dir)) {
        const std::string root = dir;
        const std::string packed = root + "/packed", plain = root + "/plain", mv = root + "/mv";
        std::filesystem::create_directories(packed);
        std::filesystem::create_directories(plain + "/Data");
        std::filesystem::create_directories(mv + "/www/data");
        std::filesystem::create_directories(mv + "/www/save");
        writeFile(packed + "/Game.rgss3a", v3);
        writeFile(packed + "/Save01.rvdata2", "not read here");
        auto opened = ce::openRgssArchive(packed + "/Game.rgss3a", &error);
        onDisk = opened && opened->entries.size() == 3 && ce::rgssExtract(*opened, opened->entries[2]) == seven;
        auto n = ce::rpgMakerGameNames(packed + "/Save01.rvdata2", &error);
        fromArchive = n && n->title == "Test Quest" && ce::rpgMakerName(n->variables, 1) == "Gold Bars" &&
                      ce::rpgMakerName(n->variables, 2) == "Boss HP" && ce::rpgMakerName(n->switches, 1) == "Door Open" &&
                      ce::rpgMakerName(n->items, 2) == "Ether" && ce::rpgMakerName(n->items, 9).empty() &&
                      n->source == packed + "/Game.rgss3a";
        if (!n) printf("    %s\n", error.c_str());
        writeFile(plain + "/Data/System.rxdata", sys.out);
        writeFile(plain + "/Data/Items.rxdata", items.out);
        auto p = ce::rpgMakerGameNames(plain, &error);
        fromFolder = p && p->title == "Test Quest" && ce::rpgMakerName(p->items, 1) == "Potion";
        writeFile(mv + "/www/data/System.json", "{\"gameTitle\":\"MV Game\",\"variables\":[\"\",\"Score\"],\"switches\":[\"\",\"Lamp\"]}");
        writeFile(mv + "/www/data/Items.json", "[null,{\"id\":1,\"name\":\"Herb\"}]");
        auto m = ce::rpgMakerGameNames(mv + "/www/save/file1.rpgsave", &error);
        fromMv = m && m->title == "MV Game" && ce::rpgMakerName(m->variables, 1) == "Score" && ce::rpgMakerName(m->switches, 1) == "Lamp" &&
                 ce::rpgMakerName(m->items, 1) == "Herb";
        none = !ce::rpgMakerGameNames(root, &error);

        // The agents' tool: a VX Ace save beside the archive, read with its names, changed only with writes on.
        MarshalBytes h, c;
        h.raw("\x04\x08{").num(0);
        c.raw("\x04\x08{").num(3);
        c.sym("party").obj("Game_Party", 2).sym("@gold").i(10).sym("@items").raw("{").num(1).i(2).i(4);
        c.sym("variables").obj("Game_Variables", 1).sym("@data").raw("[").num(2).raw("0").i(77);
        c.sym("switches").obj("Game_Switches", 1).sym("@data").raw("[").num(2).raw("0T");
        const std::string save = packed + "/Save01.rvdata2";
        writeFile(save, h.out + c.out);
        auto args = [](const std::string& text) { ce::json::Value v; ce::json::parse(text, v); return v; };
        ce::AgentSessionOptions readOnly;
        ce::AgentSession reader(readOnly);
        auto r = reader.call("rpgmaker_save", args("{\"path\":\"" + save + "\",\"get\":[\"party._gold\"]}"));
        const auto* items = r.content.get("items");
        const auto* vars = r.content.get("variables");
        const auto* on = r.content.get("switches_on");
        const auto* values = r.content.get("values");
        agentRead = !r.isError && r.content.getString("format") == "RPG Maker VX Ace" && r.content.getString("game") == "Test Quest" &&
                    r.content.getInt("gold") == 10 && items && items->arrayValue.size() == 1 && items->arrayValue[0].getString("name") == "Ether" &&
                    vars && vars->arrayValue.size() == 1 && vars->arrayValue[0].getString("name") == "Gold Bars" &&
                    vars->arrayValue[0].getString("value") == "77" && on && on->arrayValue.size() == 1 &&
                    on->arrayValue[0].getString("name") == "Door Open" && values && values->getString("party._gold") == "10";
        auto refused = reader.call("rpgmaker_save", args("{\"path\":\"" + save + "\",\"set\":[\"party._gold=500\"]}"));
        ce::AgentSessionOptions writable;
        writable.allowWrites = true;
        ce::AgentSession writer(writable);
        auto bad = writer.call("rpgmaker_save", args("{\"path\":\"" + save + "\",\"set\":[\"party._gold=500\",\"party._gold=\\\"x\\\"\"]}"));
        const bool untouched = ce::parseRpgMakerSave(h.out + c.out) && fileBytesEqual(save, h.out + c.out);
        auto w = writer.call("rpgmaker_save", args("{\"path\":\"" + save + "\",\"set\":[\"party._gold=500\",\"switches._data.1=false\"]}"));
        std::ifstream in(save, std::ios::binary);
        const std::string after((std::istreambuf_iterator<char>(in)), {});
        auto reread = ce::parseRpgMakerSave(after);
        agentWrite = refused.isError && bad.isError && untouched && !w.isError && w.content.getInt("changed") == 2 && reread &&
                     ce::summarizeRpgMakerSave(*reread).gold == 500 && ce::summarizeRpgMakerSave(*reread).switchesOn.empty() &&
                     fileBytesEqual(save + ".bak", h.out + c.out) && !std::filesystem::exists(save + ".wolfce-new") &&
                     ce::AgentChat::needsApproval("rpgmaker_save", args("{\"set\":[\"party._gold=1\"]}")) &&
                     !ce::AgentChat::needsApproval("rpgmaker_save", args("{\"get\":[\"party._gold\"]}"));
        // Through a link to the save, with a link left at the copy's name: the save behind the link
        // changes, the link stays, and the file the planted link points at is not written.
        {
            const std::string link = root + "/link.rvdata2", outside = root + "/outside.txt";
            writeFile(outside, "keep");
            std::filesystem::create_symlink(save, link);
            std::filesystem::remove(save + ".bak");
            std::filesystem::create_symlink(outside, save + ".bak");
            auto viaLink = writer.call("rpgmaker_save", args("{\"path\":\"" + link + "\",\"set\":[\"party._gold=77\"]}"));
            std::ifstream again(save, std::ios::binary);
            auto changed = ce::parseRpgMakerSave(std::string((std::istreambuf_iterator<char>(again)), {}));
            agentLinks = !viaLink.isError && std::filesystem::is_symlink(link) && fileBytesEqual(outside, "keep") &&
                         !std::filesystem::is_symlink(save + ".bak") && changed && ce::summarizeRpgMakerSave(*changed).gold == 77;
            if (!agentLinks) printf("    %s\n", ce::json::dump(viaLink.content).c_str());
        }
        if (!agentRead) printf("    %s\n", ce::json::dump(r.content).c_str());
        ce::LuaEngine lua;
        luaNames = lua.execute("local n = rpgmakerGameNames('" + save + "')\n"
            "assert(n.Title == 'Test Quest' and n.Variables[1] == 'Gold Bars' and n.Switches[1] == 'Door Open', 'names')\n"
            "assert(n.Items[2] == 'Ether' and n.Items[9] == nil, 'items')\n"
            "local files, version = rpgmakerArchive('" + packed + "/Game.rgss3a')\n"
            "assert(version == 3 and #files == 3 and files[1].Name and files[3].Size == 7, 'archive')\n"
            "local none, why = rpgmakerArchive('" + save + "') assert(none == nil and why, 'not an archive')\n"
            "local no, err = rpgmakerGameNames('/no/such/folder') assert(no == nil and err, 'missing')\n");
        if (!luaNames.empty()) printf("    %s\n", luaNames.c_str());
        std::filesystem::remove_all(root);
    }
    printf("  an archive read from disk without reading it whole: %s\n", onDisk ? "OK" : "FAILED");
    printf("  names of variables, switches and items from an archive beside a save: %s\n", fromArchive ? "OK" : "FAILED");
    printf("  names from an XP Data folder and from MV's www/data, none elsewhere: %s\n", fromFolder && fromMv && none ? "OK" : "FAILED");
    printf("  the agents' rpgmaker_save reads a save with the game's names: %s\n", agentRead ? "OK" : "FAILED");
    printf("  and changes it only with writes on and the user's Allow, keeping a .bak: %s\n", agentWrite ? "OK" : "FAILED");
    printf("  a change through a link writes the save behind it, never a planted link's target: %s\n", agentLinks ? "OK" : "FAILED");
    printf("  the names and an archive's files from Lua: %s\n", luaNames.empty() ? "OK" : "FAILED");

    bool refuses = !ce::parseRgssArchive("RGSSAD") && !ce::parseRgssArchive(std::string("RGSSAD\0\x02", 8)) &&
                   !ce::parseRgssArchive("not an archive at all");
    for (size_t cut = 9; cut < v3.size(); cut += 5) {
        // Cut in the index: refused. Cut in the data: the index is whole, but a file past the end is refused.
        refuses = refuses && !ce::parseRgssArchive(v3.substr(0, cut));
    }
    for (size_t cut = 9; cut < v1.size(); cut += 3) {
        auto partial = ce::parseRgssArchive(v1.substr(0, cut));
        refuses = refuses && (!partial || partial->entries.size() < 3);
    }
    printf("  cut and broken archives are refused: %s\n", refuses ? "OK" : "FAILED");
}

// Creation Engine plugins (core/bethesda_plugin): a localized plugin with a
// master, a weapon, a global value and a compressed potion, its strings
// file inside a BSA archive beside it, and the agents' bethesda_forms.
void test_bethesda_plugins() {
    printf("\n=== Creation Engine plugins ===\n");
    auto u16 = [](std::string& s, uint16_t v) { s.append(reinterpret_cast<const char*>(&v), 2); };
    auto u32 = [](std::string& s, uint32_t v) { s.append(reinterpret_cast<const char*>(&v), 4); };
    auto u64 = [](std::string& s, uint64_t v) { s.append(reinterpret_cast<const char*>(&v), 8); };
    auto field = [&](const std::string& type, const std::string& data) { std::string f = type; u16(f, uint16_t(data.size())); return f + data; };
    auto record = [&](const std::string& type, uint32_t flags, uint32_t id, const std::string& fields) {
        std::string r = type; u32(r, uint32_t(fields.size())); u32(r, flags); u32(r, id); u32(r, 0); u16(r, 44); u16(r, 0);
        return r + fields;
    };
    auto group = [&](const std::string& label, const std::string& records) {
        std::string g = "GRUP"; u32(g, uint32_t(24 + records.size())); g += label; u32(g, 0); u32(g, 0); u32(g, 0);
        return g + records;
    };
    auto id32 = [&](uint32_t v) { std::string s; u32(s, v); return s; };
    float version = 1.7f, value = 42.5f;
    std::string hedr(reinterpret_cast<const char*>(&version), 4);
    u32(hedr, 3); u32(hedr, 0x800);
    const std::string header = record("TES4", 0x81, 0, field("HEDR", hedr) + field("MAST", std::string("Skyrim.esm\0", 11)));
    const std::string weapon = record("WEAP", 0, 0x01000801, field("EDID", std::string("WolfBlade\0", 10)) + field("FULL", id32(7)));
    const std::string global = record("GLOB", 0, 0x01000802, field("EDID", std::string("WolfGold\0", 9)) +
                                                              field("FLTV", std::string(reinterpret_cast<const char*>(&value), 4)));
    // A compressed record: its size, then a zlib stream with one stored block.
    const std::string plain = field("EDID", std::string("WolfPotion\0", 11)) + field("FULL", id32(8));
    std::string packed;
    u32(packed, uint32_t(plain.size()));
    packed += std::string("\x78\x01\x01", 3);
    u16(packed, uint16_t(plain.size())); u16(packed, uint16_t(~plain.size()));
    packed += plain;
    uint32_t a = 1, b = 0;
    for (unsigned char c : plain) { a = (a + c) % 65521; b = (b + a) % 65521; }
    const uint32_t adler = (b << 16) | a;
    for (int shift = 24; shift >= 0; shift -= 8) packed.push_back(char((adler >> shift) & 0xFF));
    const std::string potion = record("ALCH", 0x40000, 0x00000803, packed);
    const std::string skipped = record("TXST", 0, 0x01000900, field("EDID", std::string("NotRead\0", 8)));
    const std::string plugin = header + group("WEAP", weapon) + group("TXST", skipped) + group("GLOB", global) + group("ALCH", potion);
    // The strings file: ids 7 and 8.
    std::string strings;
    u32(strings, 2); u32(strings, 25);
    u32(strings, 7); u32(strings, 0); u32(strings, 8); u32(strings, 12);
    strings += std::string("Wolf's Fang\0Moon Draught\0", 25);
    // A BSA (version 105) holding it as strings/wolfmod_english.strings.
    const std::string folderName = "strings", fileName = "wolfmod_english.strings";
    std::string bsa = "BSA";
    bsa.push_back('\0');
    u32(bsa, 105); u32(bsa, 36); u32(bsa, 3); u32(bsa, 1); u32(bsa, 1);
    u32(bsa, uint32_t(folderName.size() + 1)); u32(bsa, uint32_t(fileName.size() + 1)); u32(bsa, 0);
    u64(bsa, 0); u32(bsa, 1); u32(bsa, 0); u64(bsa, 0);                 // the folder record
    bsa.push_back(char(folderName.size() + 1)); bsa += folderName; bsa.push_back('\0');
    const size_t fileRecord = bsa.size();
    u64(bsa, 0); u32(bsa, uint32_t(strings.size())); u32(bsa, 0);      // the file record; its offset below
    bsa += fileName; bsa.push_back('\0');
    const uint32_t dataAt = uint32_t(bsa.size());
    std::memcpy(bsa.data() + fileRecord + 12, &dataAt, 4);
    bsa += strings;

    std::string error;
    const auto parsed = ce::parseBethesdaPlugin(std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(plugin.data()), plugin.size()), {}, &error);
    const bool parsedOk = parsed && parsed->localized && parsed->master && parsed->masters.size() == 1 && parsed->masters[0] == "Skyrim.esm" &&
                          parsed->forms.size() == 3 && parsed->records == 3 && parsed->forms[0].editorId == "WolfBlade" &&
                          parsed->forms[0].nameString == 7 && parsed->forms[1].value && *parsed->forms[1].value == 42.5f &&
                          parsed->forms[2].editorId == "WolfPotion" && parsed->forms[2].nameString == 8 &&
                          ce::bethesdaConsoleFormId(*parsed, 0x01000801, 5) == 0x05000801 && ce::bethesdaConsoleFormId(*parsed, 0x00000803, 5) == 0x00000803;
    printf("  a plugin's records: editor names, string ids, a global's value, a compressed record, the console ids: %s\n", parsedOk ? "OK" : "FAILED");
    if (!parsedOk) printf("    error=%s\n", error.c_str());

    char dir[] = "/tmp/wolfce-esm-XXXXXX";
    bool named = false, fromLoose = false, agentOk = false, refusals = false;
    if (mkdtemp(dir)) {
        const std::string root = dir;
        auto put = [](const std::string& path, const std::string& bytes) { std::ofstream(path, std::ios::binary) << bytes; };
        put(root + "/WolfMod.esm", plugin);
        put(root + "/WolfMod - Interface.bsa", bsa);
        auto read = ce::readBethesdaPlugin(root + "/WolfMod.esm", {}, "english", &error);
        named = read && read->forms.size() == 3 && read->forms[0].name == "Wolf's Fang" && read->forms[2].name == "Moon Draught";
        std::string why;
        if (!named) {
            ce::readBsaFile(root + "/WolfMod - Interface.bsa", "strings/wolfmod_english.strings", &why);
            printf("    the archive: %s\n", why.c_str());
        }
        refusals = !ce::readBsaFile(root + "/WolfMod - Interface.bsa", "strings/other.strings", &why) && why.find("not in the archive") != std::string::npos &&
                   !ce::readBsaFile(root + "/WolfMod.esm", "x", &why) && !why.empty() &&
                   !ce::parseBethesdaPlugin(std::span<const uint8_t>(reinterpret_cast<const uint8_t*>("hello"), 5), {}, &why) && !why.empty();
        std::filesystem::remove(root + "/WolfMod - Interface.bsa");
        std::filesystem::create_directories(root + "/Strings");
        put(root + "/Strings/WOLFMOD_ENGLISH.STRINGS", strings);
        auto loose = ce::readBethesdaPlugin(root + "/WolfMod.esm", {"WEAP"});
        fromLoose = loose && loose->forms.size() == 1 && loose->forms[0].name == "Wolf's Fang";
        auto args = [](const std::string& text) { ce::json::Value v; ce::json::parse(text, v); return v; };
        ce::AgentSessionOptions readOnly;
        ce::AgentSession agent(readOnly);
        auto r = agent.call("bethesda_forms", args("{\"plugin\":\"" + root + "/WolfMod.esm\",\"find\":\"fang\",\"load_index\":4}"));
        const auto* forms = r.content.get("forms");
        agentOk = !r.isError && forms && forms->arrayValue.size() == 1 && forms->arrayValue[0].getString("id") == "04000801" &&
                  forms->arrayValue[0].getString("name") == "Wolf's Fang" && forms->arrayValue[0].getString("kind") == "weapon";
        if (!agentOk) printf("    %s\n", ce::json::dump(r.content).c_str());
        std::filesystem::remove_all(root);
    }
    printf("  names from the strings file inside a BSA archive beside the plugin: %s\n", named ? "OK" : "FAILED");
    printf("  names from a loose strings file (any case), one record type: %s\n", fromLoose ? "OK" : "FAILED");
    printf("  other files and missing entries say why: %s\n", refusals ? "OK" : "FAILED");
    printf("  bethesda_forms (agent tool): a form by part of its name, with its console id: %s\n", agentOk ? "OK" : "FAILED");
}
