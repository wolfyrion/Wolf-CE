#pragma once
/// Mono under Wine and Proton: Cheat Engine's mono_* Lua functions for a
/// Windows Unity game (mono.dll, mono-2.0-bdwgc.dll).
///
/// Mono only answers questions (which class, which method, where is its
/// compiled code, where are the statics) on a thread of the game that it
/// knows. So Wolf CE starts one: a small agent, assembled here, that runs as
/// a Windows thread in the game (started through the Wine helper, which joins
/// a Proton container when needed). The agent attaches to Mono and then
/// waits in a block of memory for a list of calls: each call is an exported
/// Mono function and up to six arguments, where an argument may be the result
/// of an earlier call. It runs the list, writes the results and waits again.
/// After some idle minutes, or when asked, it detaches from Mono and ends.
///
/// A native Linux Mono game (Unity's libmonobdwgc-2.0.so, libmonosgen-2.0.so
/// or a program with Mono built in) gets the same agent in its System V
/// form, started as a pthread in the game (os::createRemoteThread).
///
/// Nothing is shipped or compiled for Windows, and nothing of Cheat Engine's
/// Mono data collector is used.

#include <sys/types.h>

#include <chrono>
#include <cstdint>
#include <expected>
#include <map>
#include <set>
#include <memory>
#include <string>
#include <vector>

namespace ce::os {

/// Why `handle` cannot be a Mono class or method handle, or empty when it
/// may be one: the root domain, one of the images, or not readable in the
/// game. WineMono checks every handle a script passes before Mono sees it.
std::string monoHandleProblem(uintptr_t handle, const char* what, uintptr_t rootDomain,
                              const std::vector<uintptr_t>& images, bool readable);

class WineMono {
public:
    /// Finds the game's Mono runtime and starts the agent. Errors are
    /// sentences for the user ("no Mono runtime (mono*.dll) in this process").
    static std::expected<std::shared_ptr<WineMono>, std::string> attach(pid_t pid);
    /// A native Linux Mono game: Mono's exports from the game's own modules,
    /// the agent as a pthread. The same functions as for Wine.
    static std::expected<std::shared_ptr<WineMono>, std::string> attachNative(pid_t pid);
    /// The agent alone, for any Windows program under Wine or Proton
    /// (executeCodeEx): no Mono functions.
    static std::expected<std::shared_ptr<WineMono>, std::string> attachAgent(pid_t pid);
    /// IL2CPP under Wine or Proton (GameAssembly.dll), or a native Linux
    /// build (GameAssembly.so, libil2cpp.so) with the agent as a pthread: the
    /// agent attaches to the IL2CPP runtime and answers static field
    /// addresses, and the runtime's own classes and fields (enumImages,
    /// typeDefTable, classOfRow, enumFields, className: the same calls as for
    /// Mono, through IL2CPP's il2cpp_* functions), for a game whose
    /// global-metadata.dat cannot be read.
    static std::expected<std::shared_ptr<WineMono>, std::string> attachIl2Cpp(pid_t pid);
    ~WineMono();

    pid_t pid() const { return pid_; }
    uintptr_t monoModuleBase() const { return monoBase_; }
    std::string monoModuleName() const { return monoName_; }

    uintptr_t rootDomain();
    /// The class `name` in namespace `ns` ("" for none), searched in every
    /// loaded assembly; 0 when there is none.
    std::expected<uintptr_t, std::string> findClass(const std::string& ns, const std::string& name);
    /// A method of `klass` by name (any parameter count); 0 when there is none.
    std::expected<uintptr_t, std::string> findMethod(uintptr_t klass, const std::string& name);
    /// The method's native code, compiling it when Mono has not yet.
    std::expected<uintptr_t, std::string> compileMethod(uintptr_t method);
    /// The static fields of `klass` in `domain` (0: the root domain).
    std::expected<uintptr_t, std::string> staticFieldData(uintptr_t domain, uintptr_t klass);
    /// IL2CPP: the static field data of class `ns.name` of assembly `image`
    /// ("Assembly-CSharp"), running its static constructor first as the game
    /// would. 0 when the class has no statics; cached per class.
    std::expected<uintptr_t, std::string> il2cppStaticFieldData(const std::string& image, const std::string& ns,
                                                                const std::string& name);
    /// Loaded images (assemblies' code) and their names ("Assembly-CSharp").
    struct Named { uintptr_t handle = 0; std::string ns, name; };
    std::expected<std::vector<Named>, std::string> enumImages();
    /// Every class an image defines (its TypeDef table).
    std::expected<std::vector<Named>, std::string> enumClasses(uintptr_t image);
    /// "Namespace.Name" of every class called `name` in the game's own
    /// assemblies (Assembly-CSharp*), marked "(nested in another class)" for
    /// a nested one, for the message when a table looks for a class the game
    /// has since moved. Remembered. findClass also finds a nested class by
    /// its own name when exactly one matches: nested classes have no
    /// namespace of their own.
    std::vector<std::string> classesNamed(const std::string& name);
    /// One row of an image's TypeDef table (a class): its row (from 0), name,
    /// namespace and TypeAttributes flags. Nested classes have no namespace.
    struct TypeDefEntry { uint32_t row = 0; std::string ns, name; uint32_t flags = 0; };
    /// Every class an image defines, read from its metadata without loading
    /// any class (Mono's table read directly when its layout checks out,
    /// otherwise through Mono's metadata functions). Cached per image.
    std::expected<std::vector<TypeDefEntry>, std::string> typeDefTable(uintptr_t image);
    /// The class of a TypeDef row, loaded as mono_class_from_name would.
    std::expected<uintptr_t, std::string> classOfRow(uintptr_t image, uint32_t row);
    /// The class's vtable in the root domain (every object of the class
    /// starts with it); 0 when the class cannot have one.
    std::expected<uintptr_t, std::string> classVTable(uintptr_t klass);
    /// A class's methods (handle and name).
    std::expected<std::vector<Named>, std::string> enumMethods(uintptr_t klass);
    /// A class's fields, with its parents' when asked: the offset in the
    /// object, or for a static field its address.
    struct Field {
        uintptr_t handle = 0, klass = 0;
        std::string name;
        uint32_t offset = 0, flags = 0, monotype = 0;
        bool isStatic = false, isConst = false;
        uintptr_t staticAddress = 0;
    };
    std::expected<std::vector<Field>, std::string> enumFields(uintptr_t klass, bool includeParents);
    /// A class's parent class, metadata token and TypeAttributes flags (0
    /// where this Mono does not export the getter).
    struct ClassInfo { uintptr_t parent = 0; uint32_t token = 0, flags = 0; };
    std::expected<ClassInfo, std::string> classInfo(uintptr_t klass);
    /// Methods' metadata tokens and MethodAttributes flags, in order.
    struct MethodInfo { uint32_t token = 0, flags = 0; };
    std::expected<std::vector<MethodInfo>, std::string> methodInfo(const std::vector<uintptr_t>& methods);
    /// CE's injectDotNetDLL: loads the assembly at `path` (a path the game
    /// can open) into the root domain and calls
    /// `public static int method(string parameter)` of `ns.klass`; its
    /// result. Mono only (IL2CPP cannot load assemblies).
    std::expected<int32_t, std::string> runAssemblyMethod(const std::string& path, const std::string& ns,
                                                          const std::string& klass, const std::string& method,
                                                          const std::string& parameter, std::chrono::milliseconds timeout);
    std::string className(uintptr_t klass);
    std::string classNamespace(uintptr_t klass);
    /// "Namespace.Class:Method", "Class:Method" or "Ns:Class:Method" (CE's
    /// symbol forms) to the method's code; cached per session.
    std::expected<uintptr_t, std::string> resolveSymbol(const std::string& symbol);

    /// The game is still there (its memory reads).
    bool alive() const;
    /// Asks the agent to detach from Mono and end (also done on destruction).
    void stop();

    /// CE's split of a symbol: the method after the last ':' (or '.'), the
    /// class after the last '.' before it, the namespace before that.
    struct SplitSymbol { std::string ns, klass, method; };
    static SplitSymbol splitSymbol(const std::string& symbol);

    /// One call of a request: an exported function and
    /// its arguments; bit i of `fromResult` makes argument i the result of
    /// call number args[i] of the same request.
    struct Call { uintptr_t function = 0; uint64_t fromResult = 0; uint64_t args[6] = {}; };
    /// The agent's machine code at `address` for this block (tests assemble it).
    static std::string agentSource();
    /// The same agent for a 32-bit Windows program (stdcall thread entry,
    /// arguments on the stack; the caller's stack is restored after each call
    /// so stdcall and cdecl functions both work). It reads the low half of
    /// the block's 64-bit fields and zero-extends its results.
    static std::string agentSource32();
    static const char* collectSource32();
    /// True for a 32-bit Windows program (the 32-bit agent).
    bool is32() const { return bits32_; }
    /// The native (System V) agent for the block at `block`: the block's
    /// address is in the code, as pthread_create passes no argument here.
    static std::string nativeAgentSource(uintptr_t block);
    /// True for a native Linux game (no Wine).
    bool isNative() const { return native_; }
    /// True for the IL2CPP agent: a class handle is an Il2CppClass*, which
    /// every object of the class starts with (classVTable returns it).
    bool isIl2Cpp() const { return il2cpp_; }

    /// Runs the calls in order on the agent's thread; their return values
    /// (rax). Float and double arguments go as their bits.
    std::expected<std::vector<uint64_t>, std::string> run(const std::vector<Call>& calls,
                                                         std::chrono::milliseconds timeout = std::chrono::seconds(15));
    /// Data for the next request (strings, buffers), in the game; 0 when the
    /// 16 KiB area is full. Freed when that request returns.
    uintptr_t putBytes(const void* data, size_t size);
    uintptr_t putString(const std::string& text);

private:
    WineMono() = default;
    std::expected<void, std::string> startIn(pid_t pid);
    std::expected<void, std::string> startAgent();
    std::expected<void, std::string> initAgent();
    std::expected<void, std::string> refreshImages();
    bool read(uintptr_t address, void* out, size_t size) const;
    bool write(uintptr_t address, const void* data, size_t size) const;
    uintptr_t fn(const char* name) const;
    std::string readCString(uintptr_t address, size_t max = 512) const;
    std::expected<std::vector<std::string>, std::string> names(const char* getter, const std::vector<uintptr_t>& handles);
    std::expected<std::vector<uint64_t>, std::string> each(const char* getter, const std::vector<uintptr_t>& handles);
    std::expected<std::vector<uintptr_t>, std::string> iterate(const char* getter, uintptr_t klass);

    pid_t pid_ = 0;
    bool mono_ = false;
    bool il2cpp_ = false;
    bool native_ = false;
    bool bits32_ = false;
    std::expected<std::vector<uint8_t>, std::string> assembleAgent(uintptr_t block) const;
    std::expected<uintptr_t, std::string> allocateBlock();
    std::map<std::string, uintptr_t> il2cppStatics_;
    uintptr_t block_ = 0;
    uintptr_t monoBase_ = 0;
    std::string monoName_;
    std::map<std::string, uintptr_t> exports_;
    uintptr_t sleep_ = 0;
    uintptr_t collect_ = 0;
    uintptr_t root_ = 0;
    /// Why `handle` cannot be a class or method handle (the root domain, an
    /// image, memory the game has not mapped), or empty when it may be one.
    /// Mono reads whatever it is given inside the game, so a wrong handle
    /// can corrupt or freeze it: nothing that fails this check is passed on.
    std::string notAHandle(uintptr_t handle, const char* what) const;
    size_t stringsUsed_ = 0;
    std::vector<uintptr_t> images_;
    struct TypeDefRow {
        uintptr_t image = 0;
        uint32_t row = 0;      // from 0
        std::string ns;
        bool nested = false;
    };
    std::vector<TypeDefRow> typeDefRows(const std::string& name);
    uintptr_t findNestedClass(const std::string& ns, const std::string& name);
    std::map<std::string, std::vector<TypeDefRow>> typeDefRows_;
    std::map<uintptr_t, std::vector<TypeDefEntry>> typeDefTables_;
    std::map<uintptr_t, std::vector<uintptr_t>> il2cppClassesOfImage_;   // row -> Il2CppClass*
    std::expected<std::vector<TypeDefEntry>, std::string> il2cppClassTable(uintptr_t image);
    static std::expected<std::shared_ptr<WineMono>, std::string> attachIl2CppNative(pid_t pid);
    std::map<std::string, uintptr_t> symbols_;
    std::set<std::string> missing_;
};

/// The Mono bridge of process `pid` when one is attached, else null.
std::shared_ptr<WineMono> wineMonoFor(pid_t pid);
/// The plain agent for `pid` (started on first use), for executeCodeEx.
std::expected<std::shared_ptr<WineMono>, std::string> wineAgentAttach(pid_t pid);
/// Loads a Windows DLL into the Wine or Proton program `pid` (LoadLibraryW on
/// Wolf CE's in-game thread, 64-bit or 32-bit). `path` is a Windows path
/// ("C:\\...") or a Unix one (then through drive Z:). The module's handle,
/// or why it did not load.
std::expected<uintptr_t, std::string> wineLoadLibrary(pid_t pid, const std::string& path);
/// The IL2CPP agent for `pid` (started on first use): static fields, and the
/// runtime's classes and fields. Under Wine or Proton, or native.
std::expected<std::shared_ptr<WineMono>, std::string> wineIl2CppAttach(pid_t pid);
/// Attaches (or returns the attached) bridge for `pid`.
std::expected<std::shared_ptr<WineMono>, std::string> wineMonoAttach(pid_t pid);

} // namespace ce::os
