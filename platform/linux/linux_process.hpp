#pragma once
/// Linux implementation of ProcessHandle, ProcessEnumerator, and Debugger.
/// Uses process_vm_readv/writev and /proc filesystem directly (no ceserver socket).

#include "platform/process_api.hpp"
#include <memory>
#include <atomic>
#include <mutex>
#include <chrono>
#include <vector>
#include <map>

namespace ce::os {
class NativeMemoryImage;

class LinuxProcessHandle : public ProcessHandle {
public:
    explicit LinuxProcessHandle(pid_t pid);
    ~LinuxProcessHandle() override;

    pid_t pid() const override { return pid_; }
    bool is64bit() const override { return is64bit_; }
    bool runs32BitCode() override;
    TargetDescription targetDescription() override;
    TargetMachine machineAt(uintptr_t address) override;

    bool supportsConcurrentReads() const override { return true; }
    Result<size_t> read(uintptr_t address, void* buffer, size_t size) override;
    Result<size_t> write(uintptr_t address, const void* buffer, size_t size) override;
    Result<size_t> writeCode(uintptr_t address,const void* buffer,size_t size) override;
    void readMany(const uintptr_t* addrs, size_t count, size_t size,
                  uint8_t* out, uint8_t* ok) override;

    std::vector<MemoryRegion> queryRegions() override;
    std::optional<MemoryRegion> queryRegion(uintptr_t address) override;
    std::vector<std::pair<uintptr_t, uintptr_t>>
    residentRanges(uintptr_t base, size_t size) override;

    Result<uintptr_t> allocate(size_t size, MemProt protection, uintptr_t preferredBase = 0) override;
    Result<void> free(uintptr_t address, size_t size) override;
    Result<void> protect(uintptr_t address, size_t size, MemProt newProtection) override;
    Result<uintptr_t> allocateInImage(size_t,MemProt,uintptr_t,const NativeMemoryImage*);
    Result<void> freeInImage(uintptr_t,size_t,const NativeMemoryImage*);
    Result<void> protectInImage(uintptr_t,size_t,MemProt,const NativeMemoryImage*);
    Result<void> retryPendingOperations() override;
    Result<void> resumePendingCallSignal(bool deliverSignal) override;

    std::vector<ModuleInfo> modules() override;
    std::optional<uint64_t> loadedElfSpan(uintptr_t base);   // see modules()
    std::vector<ThreadInfo> threads() override;

private:
    pid_t pid_;
    std::atomic<bool> is64bit_{true};
    int pidfd_ = -1;
    uint64_t startTime_ = 0;
    uint64_t exeDevice_ = 0, exeInode_ = 0;
    TargetDescription description_;
    bool programKnown_ = false;
    bool wineHint_ = false;
    std::recursive_mutex metadataMutex_;
    // machineAt() is called for every typed value read; under Wine it needs the
    // PE module ranges, which are rebuilt from /proc at most once a second.
    struct MachineRange { uintptr_t base = 0; size_t size = 0; TargetMachine machine; };
    std::mutex machineCacheMutex_;
    std::chrono::steady_clock::time_point machineCacheTime_{};
    bool machineCacheValid_ = false;
    TargetDescription machineCacheDescription_;
    std::shared_ptr<const std::vector<MachineRange>> machineCacheRanges_;
    // Device mappings (a GPU's /dev/dri/renderD128, /dev/nvidia*): read() and
    // readMany() never touch them. Reading one makes the driver fault buffers
    // in and crashed a D3D12 game under Proton (Clair Obscur: Expedition 33)
    // with a GPU error; they hold no game data. Rebuilt from /proc at most
    // every half second, sorted by start.
    using AddressRanges = std::vector<std::pair<uintptr_t, uintptr_t>>;
    std::mutex deviceCacheMutex_;
    std::chrono::steady_clock::time_point deviceCacheTime_{};
    std::shared_ptr<const AddressRanges> deviceRanges_;
    std::shared_ptr<const AddressRanges> mappedRanges_;   // every mapping, from the same read of the maps
    /// The device mappings, from /proc/<pid>/maps at most 500 ms old, or at
    /// most 50 ms old when [address, address + size) lies outside every
    /// mapping that list knew: memory mapped since then (a new GPU buffer) is
    /// looked at before it is read.
    std::shared_ptr<const AddressRanges> deviceRanges(uintptr_t address = 0, size_t size = 0);
    /// The device and mapping lists, read again when they are 500 ms old, or
    /// 10 ms old when [address, address + size) is not all known memory.
    std::pair<std::shared_ptr<const AddressRanges>, std::shared_ptr<const AddressRanges>>
    guardLists(uintptr_t address = 0, size_t size = 0);
    /// How much of [address, address + size) may be read or written now: up
    /// to the first device (GPU) mapping, with the lists of guardLists.
    size_t guardedLength(uintptr_t address, size_t size);
    /// After this process maps, unmaps or re-protects memory in the target:
    /// the next guarded access reads the maps again.
    void forgetMappings();
    // Blocks allocate() mapped, base to size, so free(address, 0) can release
    // one without its size. Guarded by allocationsMutex_.
    std::mutex allocationsMutex_;
    std::map<uintptr_t, size_t> allocations_;
    void forgetAllocations(uintptr_t address, size_t size);

    MemProt parsePerms(const std::string& perms) const;
    bool sameProcess() const;
    /// Still ours: checked before every access, since a process of ours can exec
    /// a setuid program and keep its pid.
    bool stillOwned() const;
    void refreshMachine();
    // Read Wine PE headers from memory to add real PE modules (base/size/name/
    // bitness) that /proc-maps collapsing would otherwise mis-attribute.
    void enumeratePeModules(std::vector<ModuleInfo>& mods,
                            const std::vector<MemoryRegion>& regions);
};

class LinuxProcessEnumerator : public ProcessEnumerator {
public:
    std::vector<ProcessInfo> list() override;
    std::unique_ptr<ProcessHandle> open(pid_t pid) override;
};

} // namespace ce::os
