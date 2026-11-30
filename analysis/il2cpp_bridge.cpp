#include "analysis/il2cpp_bridge.hpp"

#include "platform/linux/target_syscall.hpp"
#include "platform/linux/wine_mono.hpp"
#include "platform/process_api.hpp"

#include <algorithm>
#include <mutex>

namespace ce {
namespace {

std::string lower(std::string s) {
    for (auto& c : s) c = (char)std::tolower((unsigned char)c);
    return s;
}

} // namespace

std::expected<std::shared_ptr<Il2CppBridge>, std::string> Il2CppBridge::attach(ProcessHandle& proc) {
    std::shared_ptr<Il2CppBridge> bridge(new Il2CppBridge);
    for (const auto& m : proc.modules()) {
        const std::string name = lower(m.name);
        if (name == "gameassembly.dll" || name == "gameassembly.so" || name == "libil2cpp.so") {
            if (!bridge->moduleBase_ || m.base < bridge->moduleBase_) {
                bridge->moduleBase_ = m.base;
                bridge->moduleName_ = m.name;
            }
        }
    }
    if (!bridge->moduleBase_)
        return std::unexpected("no Mono or IL2CPP runtime in this process (no mono*.dll, GameAssembly or libil2cpp)");
    bridge->layout_ = resolveIl2CppForProcess(proc);
    if (!bridge->layout_.ok) return std::unexpected("IL2CPP: " + bridge->layout_.error);
    bridge->index();
    return bridge;
}

std::shared_ptr<Il2CppBridge> Il2CppBridge::fromLayout(Il2CppBinaryLayout layout, uintptr_t base, std::string moduleName) {
    std::shared_ptr<Il2CppBridge> bridge(new Il2CppBridge);
    bridge->layout_ = std::move(layout);
    bridge->moduleBase_ = base;
    bridge->moduleName_ = std::move(moduleName);
    bridge->index();
    return bridge;
}

void Il2CppBridge::index() {
    for (size_t i = 0; i < layout_.classes.size(); ++i) {
        const auto& c = layout_.classes[i];
        byFullName_.try_emplace(c.fullName(), i);
        if (std::find(imageNames_.begin(), imageNames_.end(), c.image) == imageNames_.end()) imageNames_.push_back(c.image);
    }
}

std::vector<Il2CppBridge::Named> Il2CppBridge::images() const {
    std::vector<Named> out;
    for (size_t i = 0; i < imageNames_.size(); ++i) out.push_back({kImageTag | i, {}, imageNames_[i]});
    return out;
}

std::string Il2CppBridge::imageName(uintptr_t image) const {
    if ((image & ~0xffffffffull) != kImageTag) return {};
    const size_t i = image & 0xffffffff;
    std::string name = i < imageNames_.size() ? imageNames_[i] : std::string();
    if (name.size() > 4 && lower(name.substr(name.size() - 4)) == ".dll") name.resize(name.size() - 4);   // as Mono names images
    return name;
}

std::vector<Il2CppBridge::Named> Il2CppBridge::classes(uintptr_t image) const {
    std::vector<Named> out;
    if ((image & ~0xffffffffull) != kImageTag) return out;
    const size_t which = image & 0xffffffff;
    if (which >= imageNames_.size()) return out;
    for (size_t i = 0; i < layout_.classes.size(); ++i)
        if (layout_.classes[i].image == imageNames_[which])
            out.push_back({kClassTag | i, layout_.classes[i].namespaceName, layout_.classes[i].name});
    return out;
}

uintptr_t Il2CppBridge::findClass(const std::string& ns, const std::string& name) const {
    auto it = byFullName_.find(ns.empty() ? name : ns + "." + name);
    return it == byFullName_.end() ? 0 : (kClassTag | it->second);
}

const Il2CppClassLayout* Il2CppBridge::classOf(uintptr_t handle) const {
    if ((handle & ~0xffffffffull) != kClassTag) return nullptr;
    const size_t i = handle & 0xffffffff;
    return i < layout_.classes.size() ? &layout_.classes[i] : nullptr;
}

std::vector<Il2CppBridge::Named> Il2CppBridge::methods(uintptr_t klass) const {
    std::vector<Named> out;
    const auto* c = classOf(klass);
    if (!c) return out;
    const uintptr_t index = klass & 0xffffffff;
    for (size_t m = 0; m < c->methods.size() && m < 0x10000; ++m) out.push_back({kMethodTag | index << 16 | m, {}, c->methods[m].name});
    return out;
}

uintptr_t Il2CppBridge::findMethod(uintptr_t klass, const std::string& name) const {
    for (const auto& m : methods(klass)) if (m.name == name) return m.handle;
    return 0;
}

uintptr_t Il2CppBridge::methodAddress(uintptr_t method) const {
    if ((method & ~0xffffffffffffull) != kMethodTag) return 0;
    const auto* c = classOf(kClassTag | (method & 0xffffffffffffull) >> 16);
    const size_t m = method & 0xffff;
    if (!c || m >= c->methods.size() || !c->methods[m].rva) return 0;
    return moduleBase_ + c->methods[m].rva;
}

uintptr_t Il2CppBridge::resolveSymbol(const std::string& symbol) const {
    const auto split = os::WineMono::splitSymbol(symbol);
    if (split.klass.empty() || split.method.empty()) return 0;
    const uintptr_t klass = findClass(split.ns, split.klass);
    if (!klass) return 0;
    if (uintptr_t method = findMethod(klass, split.method)) return methodAddress(method);
    // Not a method: an instance field's offset, as CE resolves it.
    if (const auto* c = classOf(klass))
        for (const auto& f : c->fields)
            if (f.name == split.method && !f.isStatic && !f.isConst) return static_cast<uintptr_t>(f.offset);
    return 0;
}

namespace {
std::mutex& bridgeMutex() { static std::mutex mutex; return mutex; }
std::map<std::pair<pid_t, uint64_t>, std::shared_ptr<Il2CppBridge>>& bridgeCache() {
    static std::map<std::pair<pid_t, uint64_t>, std::shared_ptr<Il2CppBridge>> bridges;
    return bridges;
}
std::pair<pid_t, uint64_t> bridgeKey(ProcessHandle& proc) {
    auto identity = os::targetProcessIdentity(proc.pid());
    return {proc.pid(), identity ? identity->startTime : 0};
}
} // namespace

void cacheIl2CppBridge(ProcessHandle& proc, std::shared_ptr<Il2CppBridge> bridge) {
    const auto key = bridgeKey(proc);
    std::lock_guard lock(bridgeMutex());
    std::erase_if(bridgeCache(), [&](const auto& e) { return e.first.first == key.first; });
    if (bridge) bridgeCache()[key] = std::move(bridge);
}

std::expected<std::shared_ptr<Il2CppBridge>, std::string> il2cppBridgeFor(ProcessHandle& proc) {
    auto& mutex = bridgeMutex();
    auto& bridges = bridgeCache();
    const auto key = bridgeKey(proc);
    {
        std::lock_guard lock(mutex);
        if (auto it = bridges.find(key); it != bridges.end()) return it->second;
    }
    auto bridge = Il2CppBridge::attach(proc);
    if (!bridge) return bridge;
    std::lock_guard lock(mutex);
    std::erase_if(bridges, [&](const auto& e) { return e.first.first == key.first; });
    bridges[key] = *bridge;
    return *bridge;
}

} // namespace ce
