#include "platform/linux/native_il2cpp.hpp"

#include "platform/linux/injector.hpp"
#include "platform/linux/target_syscall.hpp"
#include "platform/process_api.hpp"
#include "symbols/elf_symbols.hpp"

#include <array>
#include <cstdio>
#include <fstream>
#include <map>
#include <mutex>
#include <vector>

namespace ce::os {
namespace {

struct Runtime {
    uintptr_t domainGet = 0, assemblyOpen = 0, assemblyImage = 0, classFromName = 0, classInit = 0, staticData = 0;
};

// The IL2CPP module of `pid` and its exports, from the file the game mapped
// (inside its container when it has one).
std::expected<Runtime, std::string> runtimeOf(pid_t pid) {
    std::ifstream maps("/proc/" + std::to_string(pid) + "/maps");
    std::string line, path, module;
    uintptr_t base = 0;
    while (std::getline(maps, line)) {
        unsigned long long start = 0, end = 0, offset = 0;
        int at = 0;
        if (std::sscanf(line.c_str(), "%llx-%llx %*s %llx %*s %*s %n", &start, &end, &offset, &at) < 3 || at <= 0) continue;
        if (static_cast<size_t>(at) >= line.size() || line[static_cast<size_t>(at)] != '/') continue;
        const std::string p = line.substr(static_cast<size_t>(at));
        const std::string file = p.substr(p.rfind('/') + 1);
        if (file != "GameAssembly.so" && file != "libil2cpp.so") continue;
        if (!base || start < base) { base = static_cast<uintptr_t>(start); path = p; module = file; }
    }
    if (!base) return std::unexpected("no IL2CPP runtime (GameAssembly.so or libil2cpp.so) in this process");
    std::string file = "/proc/" + std::to_string(pid) + "/root" + path;
    if (!std::ifstream(file)) file = path;
    SymbolResolver symbols;
    symbols.loadModule(file, module, base);
    Runtime rt;
    auto find = [&](const char* name, uintptr_t& out) {
        out = symbols.lookup(name);
        if (!out) out = symbols.lookup(module + "!" + name);
        return out != 0;
    };
    for (auto [name, slot] : {std::pair{"il2cpp_domain_get", &rt.domainGet}, {"il2cpp_domain_assembly_open", &rt.assemblyOpen},
                              {"il2cpp_assembly_get_image", &rt.assemblyImage}, {"il2cpp_class_from_name", &rt.classFromName},
                              {"il2cpp_runtime_class_init", &rt.classInit}, {"il2cpp_class_get_static_field_data", &rt.staticData}})
        if (!find(name, *slot))
            return std::unexpected(module + " does not export " + name +
                                   (std::string(name) == "il2cpp_class_get_static_field_data" ? " (a Unity older than 2021.2)" : ""));
    return rt;
}

// One call; string arguments go as text copied into the game for the call.
std::expected<uint64_t, std::string> call(ProcessHandle& proc, uintptr_t function, std::vector<uint64_t> numbers,
                                          const std::vector<std::pair<int, std::string>>& texts = {}) {
    std::array<uint64_t, 8> args{};
    for (size_t i = 0; i < numbers.size() && i < args.size(); ++i) args[i] = numbers[i];
    std::vector<uint8_t> data;
    uint8_t dataArgs = 0;
    for (const auto& [slot, text] : texts) {
        args[static_cast<size_t>(slot)] = data.size();
        dataArgs |= static_cast<uint8_t>(1u << slot);
        data.insert(data.end(), text.begin(), text.end());
        data.push_back(0);
    }
    return callFunction(proc, function, args, dataArgs, std::move(data), 5000);
}

} // namespace

std::expected<uintptr_t, std::string> nativeIl2CppStaticFieldData(ProcessHandle& proc, const std::string& image,
                                                                  const std::string& ns, const std::string& name) {
    static std::mutex mutex;
    static std::map<std::string, uintptr_t> cache;
    const pid_t pid = proc.pid();
    const auto identity = targetProcessIdentity(pid);
    const std::string key = std::to_string(pid) + "/" + std::to_string(identity ? identity->startTime : 0) + "|" + image + "|" + ns + "|" + name;
    {
        std::lock_guard lock(mutex);
        if (auto it = cache.find(key); it != cache.end()) return it->second;
    }
    auto rt = runtimeOf(pid);
    if (!rt) return std::unexpected(rt.error());
    // Each handle is checked before it is passed on: a null one would crash
    // the game inside IL2CPP.
    auto domain = call(proc, rt->domainGet, {});
    if (!domain) return std::unexpected(domain.error());
    if (!*domain) return std::unexpected("IL2CPP has no domain yet: try again once the game has loaded");
    uint64_t assembly = 0;
    for (const std::string& candidate : {image, image + ".dll"}) {
        auto a = call(proc, rt->assemblyOpen, {*domain, 0}, {{1, candidate}});
        if (!a) return std::unexpected(a.error());
        if ((assembly = *a)) break;
    }
    if (!assembly) return std::unexpected("the game has no assembly " + image);
    auto img = call(proc, rt->assemblyImage, {assembly});
    if (!img) return std::unexpected(img.error());
    if (!*img) return std::unexpected("assembly " + image + " has no image");
    auto klass = call(proc, rt->classFromName, {*img, 0, 0}, {{1, ns}, {2, name}});
    if (!klass) return std::unexpected(klass.error());
    if (!*klass) return std::unexpected("the game has no class " + (ns.empty() ? name : ns + "." + name));
    auto data = call(proc, rt->staticData, {*klass});
    if (!data) return std::unexpected(data.error());
    if (!*data) {
        // Not set up yet: run its static constructor, as its first use would.
        if (auto init = call(proc, rt->classInit, {*klass}); !init) return std::unexpected(init.error());
        data = call(proc, rt->staticData, {*klass});
        if (!data) return std::unexpected(data.error());
    }
    std::lock_guard lock(mutex);
    cache[key] = static_cast<uintptr_t>(*data);
    return static_cast<uintptr_t>(*data);
}

} // namespace ce::os
