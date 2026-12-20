cmake_minimum_required(VERSION 3.20)
project(cecore VERSION 2.2.25 LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

# Single source of truth for the version — surfaced via --version in the CLI/GUI.
add_compile_definitions(CECORE_VERSION="${PROJECT_VERSION}")

# ── Options ──
option(CECORE_BUILD_TESTS "Build test programs" ON)
option(CECORE_FORCE_FETCHCONTENT "Always use FetchContent for Capstone/Keystone, even if installed" OFF)
option(CECORE_SANITIZE "Build with AddressSanitizer + UndefinedBehaviorSanitizer" OFF)
if(CECORE_SANITIZE)
    add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=all)
    add_link_options(-fsanitize=address,undefined)
    message(STATUS "Sanitizers: ASan + UBSan enabled")
endif()
option(CECORE_TSAN "Build with ThreadSanitizer (data races)" OFF)
if(CECORE_TSAN)
    if(CECORE_SANITIZE)
        message(FATAL_ERROR "CECORE_TSAN cannot be combined with CECORE_SANITIZE")
    endif()
    add_compile_options(-fsanitize=thread -fno-omit-frame-pointer)
    add_link_options(-fsanitize=thread)
    message(STATUS "Sanitizers: ThreadSanitizer enabled")
endif()
# libFuzzer harnesses for the readers of untrusted input (fuzz/README.md).
# Everything is built with coverage, ASan and UBSan; build only the fuzz_*
# targets with it (cmake --build build-fuzz --target fuzzers).
option(CECORE_FUZZ "Build the libFuzzer harnesses in fuzz/ (needs clang)" OFF)
if(CECORE_FUZZ)
    if(NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang")
        message(FATAL_ERROR "CECORE_FUZZ needs clang (libFuzzer): set CC=clang CXX=clang++")
    endif()
    if(CECORE_SANITIZE OR CECORE_TSAN)
        message(FATAL_ERROR "CECORE_FUZZ already enables ASan and UBSan")
    endif()
    # Only cecore and the harnesses: third-party libraries (Keystone links
    # its shared library with undefined symbols refused) stay uninstrumented.
    set(CECORE_FUZZ_FLAGS -fsanitize=fuzzer-no-link,address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=undefined)
    message(STATUS "Fuzzing: libFuzzer harnesses with ASan + UBSan")
endif()

include(FetchContent)

# Threads::Threads is used by cecore_mono_agent (and others). Import it explicitly
# so the ASan/no-GUI CI configuration, where nothing pulls in Threads transitively
# via Qt/X11, still resolves the target.
find_package(Threads REQUIRED)

# Pinned, vendored XML parser for untrusted GDB target descriptions; Qt-free.
add_library(cecore_tinyxml2 STATIC third_party/tinyxml2/tinyxml2.cpp)
target_include_directories(cecore_tinyxml2 PUBLIC ${CMAKE_SOURCE_DIR}/third_party/tinyxml2)
set_target_properties(cecore_tinyxml2 PROPERTIES POSITION_INDEPENDENT_CODE ON AUTOMOC OFF)

# Capstone and Keystone declare older cmake_minimum_required values that fail
# to configure with CMake >= 3.27 unless this is set. Applies to nested
# FetchContent CMakeLists too.
set(CMAKE_POLICY_VERSION_MINIMUM 3.5)

# ── Capstone ──
# Try system install first; fall back to FetchContent so a fresh checkout
# builds without manual dependency setup.
if(NOT CECORE_FORCE_FETCHCONTENT)
    find_library(CAPSTONE_LIB capstone)
    find_path(CAPSTONE_INCLUDE capstone/capstone.h)
endif()
if(NOT CAPSTONE_LIB OR NOT CAPSTONE_INCLUDE)
    message(STATUS "Capstone: not found via find_library — fetching from upstream")
    set(CAPSTONE_BUILD_TESTS    OFF CACHE BOOL "" FORCE)
    set(CAPSTONE_BUILD_CSTOOL   OFF CACHE BOOL "" FORCE)
    set(CAPSTONE_INSTALL        OFF CACHE BOOL "" FORCE)
    FetchContent_Declare(capstone
        GIT_REPOSITORY https://github.com/capstone-engine/capstone.git
        # Immutable commit SHA that tag 5.0.1 resolves to (a tag is mutable; a
        # SHA is not). GIT_SHALLOW is dropped because shallow fetch of an
        # arbitrary SHA is not reliably supported.
        GIT_TAG        097c04d9413c59a58b00d4d1c8d5dc0ac158ffaa)
    # Always a static, position-independent library linked into libcecore:
    # the Keystone block below sets BUILD_SHARED_LIBS ON in the cache, and a
    # second configure (the release adds the trainer runner) would otherwise
    # turn Capstone into a shared library the installed programs cannot find.
    set(BUILD_SHARED_LIBS OFF)
    set(CMAKE_POSITION_INDEPENDENT_CODE ON)
    FetchContent_MakeAvailable(capstone)
    unset(BUILD_SHARED_LIBS)
    unset(CMAKE_POSITION_INDEPENDENT_CODE)
    set(CAPSTONE_LIB capstone)
    # capstone's own includes pick up automatically through its target.
    set(CAPSTONE_INCLUDE "${capstone_SOURCE_DIR}/include")
else()
    message(STATUS "Capstone: using system ${CAPSTONE_LIB}")
endif()

# ── Keystone ──
if(NOT CECORE_FORCE_FETCHCONTENT)
    find_library(KEYSTONE_LIB keystone)
    find_path(KEYSTONE_INCLUDE keystone/keystone.h)
endif()
if(NOT KEYSTONE_LIB OR NOT KEYSTONE_INCLUDE)
    message(STATUS "Keystone: not found via find_library — fetching from upstream (this can take several minutes the first time)")
    set(BUILD_LIBS_ONLY        ON  CACHE BOOL   "" FORCE)
    # Mips: console code in N64, PlayStation and PSP RAM (core/console_disasm).
    set(LLVM_TARGETS_TO_BUILD  "X86;AArch64;ARM;Mips" CACHE STRING "" FORCE)
    set(BUILD_SHARED_LIBS      ON  CACHE BOOL   "" FORCE)
    FetchContent_Declare(keystone
        GIT_REPOSITORY https://github.com/keystone-engine/keystone.git
        # Immutable commit SHA that tag 0.9.2 resolves to (see capstone note).
        GIT_TAG        dc7932ef2b2c4a793836caec6ecab485005139d6
        # Neutralize upstream's `cmake_policy(SET CMP0051 OLD)` (rejected by
        # CMake >= 4.0) and add the <cstdint> include newer GCC needs. Idempotent.
        PATCH_COMMAND  ${CMAKE_COMMAND} -P "${CMAKE_SOURCE_DIR}/cmake/patch_keystone.cmake")
    FetchContent_MakeAvailable(keystone)
    # FetchContent's patch stamp can survive in CI/developer caches even when
    # patch_keystone.cmake changes. Reapply its idempotent fixes on configure so
    # cached LLVM sources also get the allocator correction.
    execute_process(
        COMMAND ${CMAKE_COMMAND} -P "${CMAKE_SOURCE_DIR}/cmake/patch_keystone.cmake"
        WORKING_DIRECTORY "${keystone_SOURCE_DIR}"
        COMMAND_ERROR_IS_FATAL ANY)
    set(KEYSTONE_LIB keystone)
    set(KEYSTONE_INCLUDE "${keystone_SOURCE_DIR}/include")
else()
    message(STATUS "Keystone: using system ${KEYSTONE_LIB}")
endif()

# ── Optional DWARF support via elfutils' libdw ──
find_path(LIBDW_INCLUDE elfutils/libdw.h)
find_library(LIBDW_LIB dw)
if(LIBDW_INCLUDE AND LIBDW_LIB)
    set(CECORE_HAVE_DWARF ON)
    message(STATUS "DWARF support: enabled (${LIBDW_LIB})")
else()
    set(CECORE_HAVE_DWARF OFF)
    message(STATUS "DWARF support: disabled (install libdw-dev to enable)")
endif()

# ── Optional TinyCC bridge for AA {$ccode} blocks ──
find_path(LIBTCC_INCLUDE libtcc.h)
find_library(LIBTCC_LIB tcc)
if(LIBTCC_INCLUDE AND LIBTCC_LIB)
    set(CECORE_HAVE_TINYCC ON)
    message(STATUS "TinyCC support: enabled (${LIBTCC_LIB})")
else()
    set(CECORE_HAVE_TINYCC OFF)
    message(STATUS "TinyCC support: disabled (install libtcc-dev to enable {$ccode})")
endif()

# ── Optional SoundTouch (pitch-preserving audio resampling for the
#    audiohack LD_PRELOAD library). ──
find_path(SOUNDTOUCH_INCLUDE soundtouch/SoundTouch.h)
find_library(SOUNDTOUCH_LIB SoundTouch)
if(SOUNDTOUCH_INCLUDE AND SOUNDTOUCH_LIB)
    set(CECORE_HAVE_SOUNDTOUCH ON)
    message(STATUS "SoundTouch: enabled (${SOUNDTOUCH_LIB}) — audiohack will pitch-correct")
else()
    set(CECORE_HAVE_SOUNDTOUCH OFF)
    message(STATUS "SoundTouch: disabled (install libsoundtouch-dev to enable pitch correction in audiohack)")
endif()

# ── ALSA dev headers — required for the audiohack target. ──
find_path(ASOUND_INCLUDE alsa/asoundlib.h)
find_library(ASOUND_LIB asound)

# ── Optional CUDA acceleration ──
# When the CUDA toolkit (nvcc + cudart) is present, build the GPU search
# kernel into a separate target and link. The .cu source has its own
# nvcc-driven compile rules; without the toolkit, cuda_search_stub.cpp
# provides the same API as a no-op.
include(CheckLanguage)
check_language(CUDA)
if(CMAKE_CUDA_COMPILER)
    enable_language(CUDA)
    set(CECORE_HAVE_CUDA ON)
    message(STATUS "CUDA support: enabled (${CMAKE_CUDA_COMPILER})")
else()
    set(CECORE_HAVE_CUDA OFF)
    message(STATUS "CUDA support: disabled (install nvidia-cuda-toolkit to enable)")
endif()

# ── Lua 5.3 (vendored, built from source) ──
# Lua 5.3 sources are vendored under third_party/lua and built by CMake, so the
# repo is self-contained (offline builds, no upstream checkout). Override the
# tree with: cmake -B build -DLUA_DIR=/path/to/lua-5.3/src
set(LUA_DIR "${CMAKE_SOURCE_DIR}/third_party/lua/src" CACHE PATH "Lua 5.3 source dir")
if(NOT EXISTS "${LUA_DIR}/lua.h")
    message(FATAL_ERROR "Lua 5.3 sources not found at LUA_DIR='${LUA_DIR}'. "
        "Expected the vendored tree at third_party/lua/src, or pass -DLUA_DIR=/path/to/lua-5.3/src.")
endif()

# Compile Lua into a static PIC library (excluding the interpreter/compiler
# mains). Declared before the project-wide -Wall/-Wextra below so Lua's own C
# sources don't emit warning noise (-w).
file(GLOB LUA_LIB_SOURCES CONFIGURE_DEPENDS "${LUA_DIR}/*.c")
list(REMOVE_ITEM LUA_LIB_SOURCES "${LUA_DIR}/lua.c" "${LUA_DIR}/luac.c")
add_library(lua_static STATIC ${LUA_LIB_SOURCES})
target_compile_definitions(lua_static PRIVATE LUA_USE_LINUX)
target_include_directories(lua_static PUBLIC ${LUA_DIR})
set_target_properties(lua_static PROPERTIES POSITION_INDEPENDENT_CODE ON)
target_compile_options(lua_static PRIVATE -w)

# ── First-party hardening & warnings ──
# Applied only to cecore's own targets (declared below this point); the
# fetched/system Capstone & Keystone targets above are unaffected. Warnings
# fail the build only with CECORE_WARNINGS_AS_ERRORS, which CI turns on for its
# GCC so a new warning is caught where it appears; other compilers and versions
# warn differently, so a source build never fails on one. _FORTIFY_SOURCE needs
# an optimized build, so it is only added for optimized configs.
# Partial aggregate and designated initializers leave the other members at
# their declared defaults on purpose, so that -Wextra check stays off.
option(CECORE_WARNINGS_AS_ERRORS "Fail the build on a warning in cecore's own code" OFF)
add_compile_options(-Wall -Wextra -Wno-missing-field-initializers -fstack-protector-strong)
if(CECORE_WARNINGS_AS_ERRORS)
    # GCC's -Wmaybe-uninitialized reports std::expected payloads after
    # inlining at -O3 that are always set; it stays a warning.
    add_compile_options(-Werror -Wno-error=maybe-uninitialized)
    # Tests ignore some results on purpose (cleanup calls); newer GCC (16)
    # reports each std::expected one. It stays a warning in tests only; the
    # program itself keeps the error.
    file(GLOB CECORE_TEST_SOURCES CONFIGURE_DEPENDS ${CMAKE_SOURCE_DIR}/test/*.cpp)
    set_source_files_properties(${CECORE_TEST_SOURCES} PROPERTIES COMPILE_OPTIONS "-Wno-error=unused-result")
endif()
add_link_options(-Wl,-z,relro -Wl,-z,now -Wl,-z,noexecstack)
if(CMAKE_BUILD_TYPE MATCHES "Release|RelWithDebInfo|MinSizeRel")
    add_compile_definitions(_FORTIFY_SOURCE=2)
endif()

# ── ceserver ──
# The upstream ceserver C daemon sources were dropped in the single-repo
# consolidation: the old ceserver_c target was built but never linked, and
# remote-target support is the first-party C++ client in
# platform/linux/ceserver_client.cpp (no upstream C sources required).

# ── libcecore C++ library ──
add_library(cecore SHARED
    core/target_machine.cpp
    core/cpu_registers.cpp
    debug/thread_inspection.cpp
    core/target_capabilities.cpp
    arch/target_arch.cpp
    arch/aarch64_relocator.cpp
    platform/process_api.cpp
    core/types.cpp
    core/value_io.cpp
    core/autoasm.cpp
    core/aa_templates.cpp
    core/injection_gen.cpp
    core/expression.cpp
    core/ct_file.cpp
    core/table_files.cpp
    core/table_forms.cpp
    core/rpgmaker_save.cpp
    core/bethesda_plugin.cpp
    core/ruby_marshal.cpp
    core/rgss_archive.cpp
    core/gamemaker_data.cpp
    core/gamemaker_values.cpp
    core/v8_values.cpp
    core/proton_patterns.cpp
    core/table_crypto.cpp
    core/json.cpp
    core/agent_tools.cpp
    core/mcp_server.cpp
    core/agent_chat.cpp
    core/log.cpp
    core/simple_hook.cpp
    core/trainer.cpp
    core/table_updates.cpp
    core/gamepad.cpp
    core/x11_windows.cpp
    core/file_process.cpp
    core/x11_input.cpp
    core/overlay_text.cpp
    core/wce_file.cpp
    core/game_build.cpp
    core/table_search.cpp
    core/cheat_creator.cpp
    core/table_repair.cpp
    core/update_proof.cpp
    core/base_signatures.cpp
    core/app_update.cpp
    core/whats_new.cpp
    ${CMAKE_BINARY_DIR}/generated/changelog_text.cpp
    core/crash_report.cpp
    core/script_versions.cpp
    core/console_ram.cpp
    core/console_disasm.cpp
    core/console_cheats.cpp
    core/lua_code.cpp
    core/sound.cpp
    core/pointer_table_repair.cpp
    core/value_finder.cpp
    core/table_share.cpp
    core/table_catalog.cpp
    core/trainer_export.cpp
    core/signing.cpp
    core/trainer_pack.cpp
    core/trainer_data.cpp
    core/script_safety.cpp
    core/game_profile.cpp
    core/modding_guide.cpp
    core/rom_patch.cpp
    analysis/code_analysis.cpp
    analysis/il2cpp_metadata.cpp
    analysis/dotnet_metadata.cpp
    analysis/il2cpp_binary.cpp
    analysis/il2cpp_instances.cpp
    analysis/unity_player.cpp
    analysis/appearance.cpp
    analysis/look_changes.cpp
    analysis/appearance_runtimes.cpp
    analysis/re_engine.cpp
    analysis/signature.cpp
    analysis/pe_exports.cpp
    analysis/rtti.cpp
    analysis/redscripts.cpp
    analysis/decima_types.cpp
    analysis/idtech_types.cpp
    analysis/red4_types.cpp
    analysis/il2cpp_bridge.cpp
    analysis/il2cpp_object.cpp
    analysis/unreal_reader.cpp
    analysis/unreal_finder.cpp
    analysis/godot_reader.cpp
    analysis/python_reader.cpp
    analysis/luajit_reader.cpp
    analysis/managed_runtime.cpp
    analysis/mono_dissector.cpp
    analysis/structure_tools.cpp
    platform/network_compression.cpp
    platform/vulkan_overlay_injector.cpp
    platform/linux/ceserver_client.cpp
    platform/linux/ceserver_server.cpp
    platform/linux/ceserver_process.cpp
    platform/linux/ceserver_debugger.cpp
    platform/linux/mono_debugger_client.cpp
    platform/linux/kernel_driver.cpp
    platform/linux/linux_process.cpp
    platform/linux/game_detect.cpp
    platform/linux/wine_memory.cpp
    platform/linux/wine_mono.cpp
    platform/linux/target_syscall.cpp
    platform/linux/syscall_service.cpp
    platform/linux/code_write.cpp platform/linux/memory_image.cpp
    platform/linux/call_service.cpp
    platform/linux/thread_entry.cpp
    platform/linux/target_profile.cpp
    platform/linux/console_ram_finder.cpp
    platform/linux/console_writers.cpp
    platform/linux/bios_emulators.cpp
    platform/linux/ns_attach.cpp
    platform/linux/ptrace_wrapper.cpp
    platform/linux/target_debug.cpp
    platform/linux/register_image.cpp
    platform/linux/arm64_vector_return.cpp
    platform/linux/injector.cpp
    platform/linux/native_il2cpp.cpp
    platform/linux/jvm_attach.cpp
    platform/linux/process_watcher.cpp
    platform/linux/ceserver_stubs.c
    arch/disassembler.cpp
    arch/assembler.cpp
    symbols/elf_symbols.cpp
    symbols/dwarf_symbols.cpp
    debug/breakpoint_manager.cpp
    debug/code_finder.cpp
    debug/instruction_access.cpp
    debug/code_filter.cpp
    debug/patch.cpp
    debug/stack_trace.cpp
    debug/tracer.cpp
    debug/perf_ring.cpp
    debug/lbr_tracer.cpp
    debug/intel_pt.cpp
    debug/debug_session.cpp
    debug/gdb_remote.cpp
    platform/gdb_process.cpp
    debug/managed_breakpoint.cpp
    symbols/kernel_symbols.cpp
    scanner/memory_scanner.cpp
    scanner/writable_walk.cpp
    scanner/scan_number.cpp
    scanner/pointer_scanner.cpp
    scanner/pointer_repair.cpp
    scanner/snapshot.cpp
    $<$<NOT:$<BOOL:${CECORE_HAVE_CUDA}>>:scanner/cuda_search_stub.cpp>
    scripting/lua_engine.cpp
    scripting/lua_bindings.cpp
    scripting/lua_constants.cpp
    scripting/lua_bindings_memory.cpp
    scripting/lua_bindings_process.cpp
    scripting/lua_bindings_assembler.cpp
    scripting/lua_bindings_utility.cpp
    scripting/lua_bindings_scan.cpp
    scripting/lua_bindings_debug.cpp
    scripting/lua_bindings_addresslist.cpp
    scripting/lua_bindings_runtimes.cpp
    scripting/lua_bindings_analysis.cpp
    scripting/lua_bindings_compat.cpp
    scripting/lua_bindings_threads.cpp
    scripting/lua_wine_mono.cpp
    scripting/lua_unity.cpp
    scripting/lua_compat_more.cpp
    scripting/lua_memrec.cpp
    scripting/lua_streams.cpp
    scripting/lua_snapshot.cpp
    scripting/table_check.cpp
    scripting/gui_lua_globals.cpp
    scripting/table_corpus.cpp
    scripting/lua_bindings_tier1.cpp
    scripting/lua_unreal.cpp
    scripting/lua_godot.cpp
    scripting/lua_python.cpp
    scripting/lua_luajit.cpp
    scripting/lua_rpgmaker.cpp
    scripting/lua_debugger.cpp
    scripting/lua_sync.cpp
    scripting/lua_tier4.cpp
    scripting/lua_sql.cpp
    analysis/coreclr_dac.cpp
    core/write_log.cpp
    scripting/lua_tier3.cpp
    plugins/plugin_loader.cpp
)
target_include_directories(cecore PUBLIC
    ${CMAKE_SOURCE_DIR}
    ${CAPSTONE_INCLUDE}
    ${KEYSTONE_INCLUDE}
    ${LUA_DIR}
)
target_link_libraries(cecore PRIVATE
    dl pthread z ${CAPSTONE_LIB} ${KEYSTONE_LIB}
    lua_static m cecore_tinyxml2  # Vendored libraries; no GUI dependency.
)
target_compile_definitions(cecore PRIVATE CECORE_HAVE_ZLIB)   # embedded table files (core/table_files.cpp)
# Keep the private pinned parser from interposing an embedder's TinyXML2 ABI.
target_link_options(cecore PRIVATE "LINKER:--exclude-libs,libcecore_tinyxml2.a")
target_link_options(cecore PRIVATE "LINKER:--version-script,${CMAKE_SOURCE_DIR}/cmake/private_xml_symbols.map")
set_property(TARGET cecore APPEND PROPERTY LINK_DEPENDS "${CMAKE_SOURCE_DIR}/cmake/private_xml_symbols.map")

# Password-protected tables are encrypted with OpenSSL's libcrypto (scrypt and
# AES-256-GCM). Without it the build works, but protected tables can only be
# read in the older obfuscated format and not saved.
find_package(OpenSSL COMPONENTS Crypto QUIET)
if(OpenSSL_FOUND)
    target_link_libraries(cecore PRIVATE OpenSSL::Crypto)
    target_compile_definitions(cecore PRIVATE CECORE_HAVE_OPENSSL)
    message(STATUS "Protected tables: encrypted with OpenSSL ${OPENSSL_VERSION}")
else()
    message(STATUS "Protected tables: no OpenSSL libcrypto found, saving them is disabled")
endif()

if(CECORE_HAVE_DWARF)
    target_compile_definitions(cecore PUBLIC CECORE_HAVE_DWARF)
    target_include_directories(cecore PRIVATE ${LIBDW_INCLUDE})
    target_link_libraries(cecore PRIVATE ${LIBDW_LIB})
endif()

if(CECORE_HAVE_TINYCC)
    target_compile_definitions(cecore PUBLIC CECORE_HAVE_TINYCC)
    target_include_directories(cecore PRIVATE ${LIBTCC_INCLUDE})
    target_link_libraries(cecore PRIVATE ${LIBTCC_LIB})
endif()

if(CECORE_HAVE_CUDA)
    target_compile_definitions(cecore PUBLIC CECORE_HAVE_CUDA)
    target_sources(cecore PRIVATE scanner/cuda_search.cu)
    set_source_files_properties(scanner/cuda_search.cu PROPERTIES LANGUAGE CUDA)
    set_target_properties(cecore PROPERTIES CUDA_STANDARD 17)
endif()

# ── CLI tool ──
# The program is wolfce-cli; cescan, its old name, stays as a link to it.
add_executable(cescan cli/main.cpp)
target_link_libraries(cescan PRIVATE cecore)
set_target_properties(cescan PROPERTIES OUTPUT_NAME wolfce-cli)
add_custom_command(TARGET cescan POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E create_symlink wolfce-cli $<TARGET_FILE_DIR:cescan>/cescan
    VERBATIM)

# Signed releases: the public keys the publisher signs each release's
# checksum files with (64 hex digits each, from "wolfce-cli release-key <key
# file>"). A build that has them installs an update only with the signature
# of one of them; a build without any checks the SHA-256 alone
# (core/app_update). Several keys (one per line in the file, or separated
# by commas here) let the publisher change keys: list the new one beside
# the old for a release or two, then drop the old.
set(WOLFCE_RELEASE_KEY "" CACHE STRING "The public keys releases are signed with, 64 hex digits each, separated by commas")
set(wolfce_release_keys "${WOLFCE_RELEASE_KEY}")
# The project's own keys, once it has them: packaging/release-key.pub ("#" lines are notes).
if(NOT wolfce_release_keys AND EXISTS ${CMAKE_CURRENT_SOURCE_DIR}/packaging/release-key.pub)
    file(STRINGS ${CMAKE_CURRENT_SOURCE_DIR}/packaging/release-key.pub wolfce_release_lines LIMIT_COUNT 64)
    foreach(line IN LISTS wolfce_release_lines)
        string(STRIP "${line}" line)
        if(line AND NOT line MATCHES "^#")
            list(APPEND wolfce_release_list "${line}")
        endif()
    endforeach()
    list(JOIN wolfce_release_list "," wolfce_release_keys)
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/packaging/release-key.pub)
endif()
if(wolfce_release_keys)
    string(REPLACE " " "" wolfce_release_keys "${wolfce_release_keys}")
    string(REPLACE "," ";" wolfce_release_check "${wolfce_release_keys}")
    list(LENGTH wolfce_release_check wolfce_release_count)
    if(wolfce_release_count GREATER 16)
        message(FATAL_ERROR "WOLFCE_RELEASE_KEY and packaging/release-key.pub hold at most 16 keys")
    endif()
    foreach(key IN LISTS wolfce_release_check)
        string(LENGTH "${key}" key_length)
        if(NOT key MATCHES "^[0-9a-fA-F]+$" OR NOT key_length EQUAL 64)
            message(FATAL_ERROR "WOLFCE_RELEASE_KEY and packaging/release-key.pub hold keys of 64 hex digits each, separated by commas or lines")
        endif()
    endforeach()
    set_source_files_properties(core/app_update.cpp PROPERTIES COMPILE_DEFINITIONS "WOLFCE_RELEASE_KEY=\"${wolfce_release_keys}\"")
endif()

# The changelog in the program, for the What's New window (core/whats_new):
# written again when CMake runs, which a change to CHANGELOG.md makes it do.
file(READ "${CMAKE_SOURCE_DIR}/CHANGELOG.md" wolfce_changelog)
file(WRITE "${CMAKE_BINARY_DIR}/generated/changelog_text.cpp.new"
     "#include \"core/whats_new.hpp\"\nnamespace ce {\nstd::string_view builtInChangelog() {\n    static const char text[] = R\"WOLFCE_CHANGELOG(${wolfce_changelog})WOLFCE_CHANGELOG\";\n    return {text, sizeof(text) - 1};\n}\n} // namespace ce\n")
configure_file("${CMAKE_BINARY_DIR}/generated/changelog_text.cpp.new" "${CMAKE_BINARY_DIR}/generated/changelog_text.cpp" COPYONLY)
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${CMAKE_SOURCE_DIR}/CHANGELOG.md")

# ── Trainer runner ──
# The one fixed program every program trainer starts with (runner/,
# core/trainer_data.hpp); Wolf CE appends a trainer's cheats to it as data.
# It needs only libc at run time (libcrypto is loaded if present, to check
# signatures), so a trainer runs on other distributions.
# A copy of the C++ runtime inside the runner and the Vulkan layer, so they
# run where the system's is older (libstdc++-static on Fedora; other
# systems ship it with g++). Without it both use the system's.
include(CheckCXXSourceCompiles)
set(CMAKE_REQUIRED_FLAGS "-static-libstdc++ -static-libgcc")
check_cxx_source_compiles("#include <string>\nint main(){std::string s;return (int)s.size();}" CECORE_HAVE_STATIC_LIBSTDCXX)
unset(CMAKE_REQUIRED_FLAGS)
if(CECORE_HAVE_STATIC_LIBSTDCXX)
    set(CECORE_STATIC_CXX_RUNTIME -static-libstdc++ -static-libgcc)
else()
    set(CECORE_STATIC_CXX_RUNTIME "")
    message(STATUS "Static C++ runtime: not available (install libstdc++-static); the trainer runner and the Vulkan layer use the system's")
endif()
add_executable(wolfce-trainer-runner runner/wolfce_trainer_runner.cpp core/trainer_data.cpp core/json.cpp)
target_include_directories(wolfce-trainer-runner PRIVATE ${CMAKE_SOURCE_DIR})
target_link_libraries(wolfce-trainer-runner PRIVATE dl)
target_link_options(wolfce-trainer-runner PRIVATE ${CECORE_STATIC_CXX_RUNTIME} -s)
# Releases ship one runner built on an older system (packaging/build-runner.sh)
# in every package; CECORE_TRAINER_RUNNER names that file, which is then
# installed, as is, instead of the runner built here. A rebuild of the tree
# cannot replace it, so the .deb and the AppImage carry the same bytes.
set(CECORE_TRAINER_RUNNER "" CACHE FILEPATH "A prebuilt wolfce-trainer-runner to install instead of the one built here")
if(CECORE_TRAINER_RUNNER)
    if(NOT EXISTS "${CECORE_TRAINER_RUNNER}")
        message(FATAL_ERROR "CECORE_TRAINER_RUNNER: ${CECORE_TRAINER_RUNNER} does not exist")
    endif()
    install(PROGRAMS "${CECORE_TRAINER_RUNNER}" DESTINATION ${CMAKE_INSTALL_BINDIR} RENAME wolfce-trainer-runner)
else()
    install(TARGETS wolfce-trainer-runner RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
endif()

# ── Speedhack .so ──
add_library(speedhack SHARED plugins/speedhack.c)
target_link_libraries(speedhack PRIVATE dl rt)
# -Bsymbolic-functions: the lib's own references to its wrapper functions (e.g.
# taking &nanosleep for the GOT-patch table) must bind to OUR definitions, not
# to libc's global one. Without it, a dlopen-injected lib patches GOT slots back
# to libc (no-op). Exported symbols still interpose for the LD_PRELOAD path.
target_link_options(speedhack PRIVATE -Wl,-Bsymbolic-functions)
set_target_properties(speedhack PROPERTIES PREFIX "lib")

# ── In-process VEH shim (LD_PRELOAD library) ──
add_library(cecore_inprocess_veh SHARED plugins/inprocess_veh.c)
target_link_libraries(cecore_inprocess_veh PRIVATE dl)
set_target_properties(cecore_inprocess_veh PROPERTIES PREFIX "lib")

# ── audiohack (pitch-preserving speedhack companion, ALSA-side) ──
if(ASOUND_INCLUDE AND ASOUND_LIB)
    add_library(cecore_audiohack SHARED plugins/audiohack.cpp)
    target_include_directories(cecore_audiohack PRIVATE ${ASOUND_INCLUDE})
    target_link_libraries(cecore_audiohack PRIVATE dl rt ${ASOUND_LIB})
    set_target_properties(cecore_audiohack PROPERTIES PREFIX "lib")
    if(CECORE_HAVE_SOUNDTOUCH)
        target_compile_definitions(cecore_audiohack PRIVATE CECORE_HAVE_SOUNDTOUCH)
        target_include_directories(cecore_audiohack PRIVATE ${SOUNDTOUCH_INCLUDE})
        target_link_libraries(cecore_audiohack PRIVATE ${SOUNDTOUCH_LIB})
    endif()
else()
    message(STATUS "ALSA headers not found — skipping cecore_audiohack target")
endif()

# ── Sample plugin (regression coverage for the structured plugin ABI) ──
# In-process Mono dissection agent (injected into a Mono/Unity target; resolves
# the mono_* embedding API in-process for ground-truth class/field offsets).
add_library(cecore_mono_agent SHARED plugins/mono_agent.c)
target_link_libraries(cecore_mono_agent PRIVATE ${CMAKE_DL_LIBS} Threads::Threads)
# An injected library must also load into ordinary, unsanitized applications.
target_compile_options(cecore_mono_agent PRIVATE -fno-sanitize=all)
target_link_options(cecore_mono_agent PRIVATE -fno-sanitize=all)
set_target_properties(cecore_mono_agent PROPERTIES AUTOMOC OFF)

# Wolf CE's helper for .NET (CoreCLR) games: runs the game's own
# libmscordaccore.so in a process of its own, without Wolf CE's ptrace
# capability (analysis/coreclr_dac.cpp answers its memory reads).
add_executable(wolfce-dotnet-helper dotnet/dac_helper.cpp)
target_link_libraries(wolfce-dotnet-helper PRIVATE ${CMAKE_DL_LIBS})
target_compile_options(wolfce-dotnet-helper PRIVATE -fno-sanitize=all)
target_link_options(wolfce-dotnet-helper PRIVATE -fno-sanitize=all)
set_target_properties(wolfce-dotnet-helper PROPERTIES AUTOMOC OFF)

# Wolf CE's helper for Java games (JVMTI, loaded by the game's JVM on
# request): built when a JDK's jni.h and jvmti.h are found.
file(GLOB WOLFCE_JDK_INCLUDES /usr/lib/jvm/*/include)
find_path(WOLFCE_JNI_INCLUDE_DIR jvmti.h HINTS $ENV{JAVA_HOME}/include PATHS ${WOLFCE_JDK_INCLUDES})
if(WOLFCE_JNI_INCLUDE_DIR AND EXISTS "${WOLFCE_JNI_INCLUDE_DIR}/linux/jni_md.h")
    add_library(wolfce_java_agent SHARED plugins/java_agent.c)
    target_include_directories(wolfce_java_agent PRIVATE ${WOLFCE_JNI_INCLUDE_DIR} ${WOLFCE_JNI_INCLUDE_DIR}/linux)
    target_compile_options(wolfce_java_agent PRIVATE -fno-sanitize=all)
    target_link_options(wolfce_java_agent PRIVATE -fno-sanitize=all)
    set_target_properties(wolfce_java_agent PROPERTIES PREFIX "lib" AUTOMOC OFF)
    install(TARGETS wolfce_java_agent LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR} COMPONENT JavaAgent)
else()
    message(STATUS "No JDK headers (jni.h, jvmti.h): the Java helper is not built")
endif()

add_library(cecore_sample_plugin SHARED plugins/sample_plugin.c)
target_include_directories(cecore_sample_plugin PRIVATE ${CMAKE_SOURCE_DIR})
set_target_properties(cecore_sample_plugin PROPERTIES PREFIX "lib")

# ── Vulkan explicit overlay layer ──
# A working memory scanner and Qt GUI do not depend on the optional overlay.
# With no Vulkan development headers, skip only this target instead of failing
# the entire build on vulkan/vk_layer.h (common on minimal Arch/CachyOS setups).
include(CheckIncludeFileCXX)
check_include_file_cxx("vulkan/vk_layer.h" CECORE_HAVE_VK_LAYER_HEADER)
if(CECORE_HAVE_VK_LAYER_HEADER)
    add_library(ce_vulkan_overlay_layer SHARED platform/vulkan_overlay_layer.cpp)
    set_target_properties(ce_vulkan_overlay_layer PROPERTIES
        PREFIX "lib"
        OUTPUT_NAME "ce_vulkan_overlay_layer"
        # Loaded into games: only the Vulkan entry points are exported.
        CXX_VISIBILITY_PRESET hidden
        VISIBILITY_INLINES_HIDDEN ON
    )
    target_include_directories(ce_vulkan_overlay_layer PRIVATE ${CMAKE_SOURCE_DIR})
    # Inside a game (and Steam's runtime container) the C++ runtime may be older
    # than the one this was built with: carry its own.
    # -Bsymbolic: the layer's vkGetInstanceProcAddr and vkCreateInstance are its
    # own inside it. A game linked against libvulkan has the loader's symbols of
    # the same names in the global scope, and the layer handed those out.
    target_link_options(ce_vulkan_overlay_layer PRIVATE ${CECORE_STATIC_CXX_RUNTIME} -Wl,--exclude-libs,ALL -Wl,-Bsymbolic)
    # The same layer for 32-bit games (older DXVK titles), when the compiler can
    # build 32-bit code with a static C++ runtime (gcc-multilib), and not
    # under ThreadSanitizer (it has no 32-bit runtime).
    include(CheckCXXSourceCompiles)
    set(CMAKE_REQUIRED_FLAGS "-m32 -static-libstdc++ -static-libgcc")
    check_cxx_source_compiles("#include <vulkan/vk_layer.h>\n#include <string>\nint main(){std::string s;return (int)s.size();}"
                              CECORE_CAN_BUILD_32BIT)
    unset(CMAKE_REQUIRED_FLAGS)
    if(CECORE_CAN_BUILD_32BIT AND NOT CECORE_TSAN)
        add_library(ce_vulkan_overlay_layer32 SHARED platform/vulkan_overlay_layer.cpp)
        set_target_properties(ce_vulkan_overlay_layer32 PROPERTIES
            PREFIX "lib"
            OUTPUT_NAME "ce_vulkan_overlay_layer32"
            CXX_VISIBILITY_PRESET hidden
            VISIBILITY_INLINES_HIDDEN ON)
        target_include_directories(ce_vulkan_overlay_layer32 PRIVATE ${CMAKE_SOURCE_DIR})
        target_compile_options(ce_vulkan_overlay_layer32 PRIVATE -m32)
        target_link_options(ce_vulkan_overlay_layer32 PRIVATE -m32 -static-libstdc++ -static-libgcc -Wl,--exclude-libs,ALL -Wl,-Bsymbolic)
        message(STATUS "Vulkan overlay: 32-bit layer enabled")
        if(CECORE_BUILD_TESTS)
            # Probes for test_vulkan_overlay_bitness: each loads its own system loader.
            add_executable(vk_layer_probe32 test/vk_layer_probe.c)
            set_target_properties(vk_layer_probe32 PROPERTIES AUTOMOC OFF)
            target_compile_options(vk_layer_probe32 PRIVATE -m32)
            target_link_options(vk_layer_probe32 PRIVATE -m32)
            target_link_libraries(vk_layer_probe32 PRIVATE ${CMAKE_DL_LIBS})
            add_executable(vk_layer_probe64 test/vk_layer_probe.c)
            set_target_properties(vk_layer_probe64 PROPERTIES AUTOMOC OFF)
            target_link_libraries(vk_layer_probe64 PRIVATE ${CMAKE_DL_LIBS})
        endif()
    endif()
    message(STATUS "Vulkan overlay: enabled")
else()
    message(STATUS "Vulkan overlay: disabled (install vulkan-headers to enable)")
endif()

# ── Qt6 GUI ──
# Network and DBus (both part of qtbase) carry the AI Assistant's API calls
# and its keyring access.
# The code needs Qt 6.3 (QMenu::addAction with the shortcut first); 6.4 is the
# oldest Qt CI builds with (Ubuntu 24.04).
find_package(Qt6 6.4 COMPONENTS Widgets Network DBus)
if(Qt6_FOUND)
    set(CMAKE_AUTOMOC ON)
    set(CMAKE_AUTORCC ON)   # gui/resources.qrc: the logo in the header, tray and window
    qt_add_executable(wolfce
        gui/resources.qrc
        gui/main.cpp
        gui/single_instance.cpp
        gui/theme.cpp
        gui/i18n.cpp
        gui/mainwindow.cpp
        gui/mainwindow_menus.cpp
        gui/aboutdialog.cpp
        gui/whats_new_dialog.cpp
        gui/mainwindow_process.cpp
        gui/mainwindow_scan.cpp
        gui/mainwindow_table.cpp
        gui/mainwindow_gamepad.cpp
        gui/mainwindow_overlay.cpp
        gui/mainwindow_build_check.cpp
        gui/mainwindow_trainer.cpp
        gui/mainwindow_presets.cpp
        gui/gamepad_control.cpp
        gui/scanresults_model.cpp
        gui/addresslist_model.cpp
        gui/processlistdialog.cpp
        gui/gdbconnectiondialog.cpp
        gui/memorybrowser.cpp
        gui/scripteditor.cpp
        gui/pointerscan_dialog.cpp
        gui/guest_scan_dialog.cpp
        gui/console_ram_dialog.cpp
        gui/registereditor.cpp
        gui/structuredissector.cpp
        gui/monodissector.cpp
        gui/unrealbrowser.cpp
        gui/pointer_repair_dialog.cpp
        gui/unitybrowser.cpp
        gui/godotbrowser.cpp
        gui/cppclassbrowser.cpp
        gui/luaconsole.cpp
        gui/lua_studio.cpp
        gui/engine_windows.cpp
        gui/appearancefinder.cpp
        gui/gameprofiles.cpp
        gui/moddingguide.cpp
        gui/breakpointlist.cpp
        gui/codefinder.cpp
        gui/changedaddresses.cpp
        gui/changeregisters.cpp
        gui/codefilter.cpp
        gui/exceptionlists.cpp
        gui/foundlistprefs.cpp
        gui/hotkeysdialog.cpp
        gui/peinfo.cpp
        gui/structurecompare.cpp
        gui/structuredissectorconfig.cpp
        gui/codereferences.cpp
        gui/advancedoptions.cpp
        gui/changeaddressdialog.cpp
        gui/memviewpreferences.cpp
        gui/graphicalmemoryview.cpp
        gui/heapregions.cpp
        gui/memoryregions.cpp
        gui/modulelist.cpp
        gui/overlay.cpp
        gui/table_updates_dialog.cpp
        gui/stackview.cpp
        gui/threadlist.cpp
        gui/settingsdialog.cpp
        gui/memoryfill.cpp
        gui/tracerwindow.cpp
        gui/branchmapper.cpp
        gui/elfinspector.cpp
        gui/filepatcher.cpp
        gui/formdesigner.cpp
        gui/canvaswidget.cpp
        gui/findstaticswindow.cpp
        gui/globalhotkeys.cpp
        gui/debuggerwindow.cpp
        gui/agent_panel.cpp
        gui/secret_store.cpp
        gui/app_updater.cpp
        gui/table_browser.cpp
        gui/valuegraph.cpp
        gui/toggle_delegate.cpp
        gui/wolf_shell.cpp
        gui/wolf_pages.cpp
        gui/wolf_auto.cpp
        gui/app_paths.cpp
        scripting/lua_gui.cpp
        scripting/lua_bitmap.cpp
    )
    target_include_directories(wolfce PRIVATE ${LUA_DIR})
    target_link_libraries(wolfce PRIVATE cecore Qt6::Widgets Qt6::Network Qt6::DBus)
    # Global hotkeys need X11 (XGrabKey). Optional: without it, hotkeys fall back
    # to Qt::ApplicationShortcut (only active when a wolfce window is focused).
    find_package(X11)
    if(X11_FOUND)
        target_link_libraries(wolfce PRIVATE X11::X11 ${X11_xcb_LIB} xcb)
        target_compile_definitions(wolfce PRIVATE CECORE_HAVE_X11_HOTKEYS)
        message(STATUS "Global hotkeys: enabled (X11)")
    else()
        message(STATUS "Global hotkeys: disabled (X11 not found)")
    endif()
    message(STATUS "Qt6 found — building GUI")

    # ── Tutorial game ──
    # A game to practice on, step by step; also the target of the tutorial
    # gates. It does not link cecore. game.c is the code players change: -O1
    # keeps each of those changes to one plain instruction whatever the build
    # type, and it is never instrumented, so injected code meets the
    # instructions the tutorial describes.
    qt_add_executable(cetutorial
        tutorial/main.cpp
        tutorial/window.cpp
        tutorial/text_mode.cpp
        tutorial/game.c
    )
    set_source_files_properties(tutorial/game.c PROPERTIES COMPILE_OPTIONS "-O1;-falign-functions=16;-fno-sanitize=all")
    target_include_directories(cetutorial PRIVATE ${CMAKE_SOURCE_DIR})
    target_link_libraries(cetutorial PRIVATE Qt6::Widgets Threads::Threads)

    # The graphical tutorial: three small game levels, built the same way.
    qt_add_executable(cegtutorial
        tutorial/graphical/main.cpp
        tutorial/graphical/window.cpp
        tutorial/graphical/text_mode.cpp
        tutorial/graphical/game.c
    )
    set_source_files_properties(tutorial/graphical/game.c PROPERTIES COMPILE_OPTIONS "-O1;-fno-sanitize=all")
    target_include_directories(cegtutorial PRIVATE ${CMAKE_SOURCE_DIR})
    target_link_libraries(cegtutorial PRIVATE Qt6::Widgets Threads::Threads)
    # Wolf CE's own names; the old ones stay as links (the targets keep them).
    set_target_properties(cetutorial PROPERTIES OUTPUT_NAME wolfce-tutorial)
    set_target_properties(cegtutorial PROPERTIES OUTPUT_NAME wolfce-gtutorial)
    foreach(pair "cetutorial;wolfce-tutorial" "cegtutorial;wolfce-gtutorial")
        list(GET pair 0 old)
        list(GET pair 1 new)
        add_custom_command(TARGET ${old} POST_BUILD
            COMMAND ${CMAKE_COMMAND} -E create_symlink ${new} $<TARGET_FILE_DIR:${old}>/${old} VERBATIM)
    endforeach()

    # Headless offscreen smoke test for the interactive debugger window.
    if(CECORE_BUILD_TESTS)
        if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|amd64|AMD64|aarch64|arm64)$")
            qt_add_executable(gui_register_smoke test/gui_register_smoke.cpp
                gui/debuggerwindow.cpp gui/exceptionlists.cpp gui/changeregisters.cpp gui/registereditor.cpp gui/stackview.cpp gui/theme.cpp)
            target_include_directories(gui_register_smoke PRIVATE ${CMAKE_SOURCE_DIR} ${LUA_DIR})
            target_link_libraries(gui_register_smoke PRIVATE cecore Qt6::Widgets)
            target_link_options(gui_register_smoke PRIVATE -rdynamic)
        endif()
        # Exercise target replacement with the same window implementation as the app.
        get_target_property(CE_GUI_TEST_SOURCES wolfce SOURCES)
        list(REMOVE_ITEM CE_GUI_TEST_SOURCES gui/main.cpp gui/resources.qrc)
        qt_add_executable(gui_lifecycle_smoke test/gui_lifecycle_smoke.cpp ${CE_GUI_TEST_SOURCES})
        target_include_directories(gui_lifecycle_smoke PRIVATE ${CMAKE_SOURCE_DIR} ${LUA_DIR})
        target_link_libraries(gui_lifecycle_smoke PRIVATE cecore Qt6::Widgets Qt6::Network Qt6::DBus)

        # The AI Assistant panel with a scripted model, and its keyring client
        # against a mock Secret Service (test/secret_store_gate.py).
        qt_add_executable(gui_agent_smoke test/gui_agent_smoke.cpp gui/agent_panel.cpp gui/secret_store.cpp)
        target_include_directories(gui_agent_smoke PRIVATE ${CMAKE_SOURCE_DIR})
        target_link_libraries(gui_agent_smoke PRIVATE cecore Qt6::Widgets Qt6::Network Qt6::DBus)
        # The updater with a scripted GitHub: check, offer, download, checksum, install.
        qt_add_executable(gui_update_smoke test/gui_update_smoke.cpp gui/app_updater.cpp gui/secret_store.cpp gui/theme.cpp gui/table_browser.cpp gui/app_paths.cpp)
        target_include_directories(gui_update_smoke PRIVATE ${CMAKE_SOURCE_DIR})
        target_link_libraries(gui_update_smoke PRIVATE cecore Qt6::Widgets Qt6::Network Qt6::DBus)
        qt_add_executable(secret_store_test test/secret_store_test.cpp gui/secret_store.cpp)
        target_include_directories(secret_store_test PRIVATE ${CMAKE_SOURCE_DIR})
        target_link_libraries(secret_store_test PRIVATE Qt6::Core Qt6::DBus)

        qt_add_executable(gui_debugger_smoke
            test/gui_debugger_smoke.cpp
            gui/debuggerwindow.cpp
            gui/exceptionlists.cpp
            gui/changeregisters.cpp
            gui/memorybrowser.cpp      # current-instruction highlight is verified here
            gui/memviewpreferences.cpp # (memorybrowser dependency)
            gui/theme.cpp   # debuggerwindow now uses ce::gui::editorPalette()
        )
        target_include_directories(gui_debugger_smoke PRIVATE ${CMAKE_SOURCE_DIR} ${LUA_DIR})
        target_link_libraries(gui_debugger_smoke PRIVATE cecore Qt6::Widgets)

        # End-to-end smoke test for the emulator guest-scan dialog.
        qt_add_executable(gui_guest_scan_smoke
            test/gui_guest_scan_smoke.cpp
            gui/guest_scan_dialog.cpp
            gui/console_ram_dialog.cpp
            gui/theme.cpp   # shared table style and empty-state hints
        )
        target_include_directories(gui_guest_scan_smoke PRIVATE ${CMAKE_SOURCE_DIR} ${LUA_DIR})
        target_link_libraries(gui_guest_scan_smoke PRIVATE cecore Qt6::Widgets)

        # Offscreen smoke test for the Structure Dissector's compare mode
        # (side-by-side per-instance columns with differing cells coloured).
        qt_add_executable(gui_structdissect_smoke
            test/gui_structdissect_smoke.cpp
            gui/structuredissector.cpp
            gui/structuredissectorconfig.cpp
            gui/theme.cpp
        )
        target_include_directories(gui_structdissect_smoke PRIVATE ${CMAKE_SOURCE_DIR} ${LUA_DIR})
        target_link_libraries(gui_structdissect_smoke PRIVATE cecore Qt6::Widgets)

        # Offscreen smoke test of the Unreal Engine browser, on the tables of
        # test/unreal_fixture.c laid out in the test's own memory.
        qt_add_executable(gui_unreal_smoke
            test/gui_unreal_smoke.cpp
            test/unreal_fixture.c
            gui/unrealbrowser.cpp
            gui/appearancefinder.cpp
            gui/structuredissector.cpp
            gui/structuredissectorconfig.cpp
            gui/theme.cpp
        )
        set_source_files_properties(test/unreal_fixture.c PROPERTIES COMPILE_DEFINITIONS UNREAL_FIXTURE_NO_MAIN)
        target_include_directories(gui_unreal_smoke PRIVATE ${CMAKE_SOURCE_DIR} ${LUA_DIR})
        target_link_libraries(gui_unreal_smoke PRIVATE cecore Qt6::Widgets)
        # Offscreen smoke test of Repair Pointer Path... on this process.
        qt_add_executable(gui_pointerrepair_smoke
            test/gui_pointerrepair_smoke.cpp
            gui/pointer_repair_dialog.cpp
            gui/theme.cpp
        )
        target_include_directories(gui_pointerrepair_smoke PRIVATE ${CMAKE_SOURCE_DIR} ${LUA_DIR})
        target_link_libraries(gui_pointerrepair_smoke PRIVATE cecore Qt6::Widgets)

        # Offscreen smoke test: the pointer scan runs off the GUI thread.
        qt_add_executable(gui_pointerscan_smoke
            test/gui_pointerscan_smoke.cpp
            gui/pointerscan_dialog.cpp
            gui/theme.cpp
        )
        target_include_directories(gui_pointerscan_smoke PRIVATE ${CMAKE_SOURCE_DIR} ${LUA_DIR})
        target_link_libraries(gui_pointerscan_smoke PRIVATE cecore Qt6::Widgets)

        # Offscreen smoke test for the hex pane's changed-byte highlight.
        qt_add_executable(gui_hexview_smoke
            test/gui_hexview_smoke.cpp
            gui/memorybrowser.cpp
            gui/memviewpreferences.cpp
            gui/theme.cpp
        )
        target_include_directories(gui_hexview_smoke PRIVATE ${CMAKE_SOURCE_DIR} ${LUA_DIR})
        target_link_libraries(gui_hexview_smoke PRIVATE cecore Qt6::Widgets)

        # Offscreen smoke test for the disassembler's multi-instruction range selection.
        qt_add_executable(gui_disasm_smoke
            test/gui_disasm_smoke.cpp
            gui/memorybrowser.cpp
            gui/memviewpreferences.cpp
            gui/theme.cpp
        )
        target_include_directories(gui_disasm_smoke PRIVATE ${CMAKE_SOURCE_DIR} ${LUA_DIR})
        target_link_libraries(gui_disasm_smoke PRIVATE cecore Qt6::Widgets)

        # Offscreen smoke test for the Lua Console command history (Up/Down recall).
        qt_add_executable(gui_luaconsole_smoke
            test/gui_luaconsole_smoke.cpp
            gui/luaconsole.cpp
            gui/lua_studio.cpp
            gui/theme.cpp
            scripting/lua_gui.cpp
            gui/app_paths.cpp
            gui/canvaswidget.cpp
            scripting/lua_bitmap.cpp
        )
        target_include_directories(gui_luaconsole_smoke PRIVATE ${CMAKE_SOURCE_DIR} ${LUA_DIR})
        target_link_libraries(gui_luaconsole_smoke PRIVATE cecore Qt6::Widgets)
        target_compile_definitions(gui_luaconsole_smoke PRIVATE WOLFCE_SOURCE_DIR="${CMAKE_SOURCE_DIR}")

        # Offscreen smoke test for the find-what-writes results window actions
        # (show-in-disassembler + NOP the instruction).
        qt_add_executable(gui_codefinder_smoke
            test/gui_codefinder_smoke.cpp
            gui/codefinder.cpp
            gui/changedaddresses.cpp
            gui/theme.cpp   # shared table style and empty-state hints
        )
        target_include_directories(gui_codefinder_smoke PRIVATE ${CMAKE_SOURCE_DIR} ${LUA_DIR})
        target_link_libraries(gui_codefinder_smoke PRIVATE cecore Qt6::Widgets)

        # Offscreen smoke test for the memory viewer's wildcard AOB search.
        qt_add_executable(gui_search_smoke
            test/gui_search_smoke.cpp
            gui/memorybrowser.cpp
            gui/memviewpreferences.cpp
            gui/theme.cpp
        )
        target_include_directories(gui_search_smoke PRIVATE ${CMAKE_SOURCE_DIR} ${LUA_DIR})
        target_link_libraries(gui_search_smoke PRIVATE cecore Qt6::Widgets)

        # Offscreen smoke test for the "Change address" dialog (Unicode/length folding).
        qt_add_executable(gui_changeaddr_smoke
            test/gui_changeaddr_smoke.cpp
            gui/changeaddressdialog.cpp
            gui/theme.cpp   # shared table style and empty-state hints
        )
        target_include_directories(gui_changeaddr_smoke PRIVATE ${CMAKE_SOURCE_DIR} ${LUA_DIR})
        target_link_libraries(gui_changeaddr_smoke PRIVATE cecore Qt6::Widgets)

        # Offscreen smoke test for light/dark theme switching.
        qt_add_executable(gui_theme_smoke
            test/gui_theme_smoke.cpp
            gui/theme.cpp
        )
        target_include_directories(gui_theme_smoke PRIVATE ${CMAKE_SOURCE_DIR})
        target_link_libraries(gui_theme_smoke PRIVATE Qt6::Widgets)

        # Offscreen render harness: grabs the real Memory Viewer to a PNG so its
        # layout + light/dark theming can be verified without a window manager.
        # Not run in CI; used for UI review. `gui_browser_shot <out.png> [dark]`.
        qt_add_executable(gui_browser_shot
            test/gui_browser_shot.cpp
            gui/memorybrowser.cpp
            gui/memviewpreferences.cpp
            gui/theme.cpp
        )
        target_include_directories(gui_browser_shot PRIVATE ${CMAKE_SOURCE_DIR} ${LUA_DIR})
        target_link_libraries(gui_browser_shot PRIVATE cecore Qt6::Widgets)

        # Offscreen smoke test of the Unity browser on this process's own heap.
        qt_add_executable(gui_unity_smoke
            test/gui_unity_smoke.cpp
            gui/unitybrowser.cpp
            gui/structuredissector.cpp
            gui/structuredissectorconfig.cpp
            gui/theme.cpp
        )
        target_include_directories(gui_unity_smoke PRIVATE ${CMAKE_SOURCE_DIR} ${LUA_DIR})
        target_link_libraries(gui_unity_smoke PRIVATE cecore Qt6::Widgets)
        # Offscreen smoke test of the Godot browser on objects laid out in this process.
        qt_add_executable(gui_godot_smoke
            test/gui_godot_smoke.cpp
            gui/godotbrowser.cpp
            gui/appearancefinder.cpp
            gui/structuredissector.cpp
            gui/structuredissectorconfig.cpp
            gui/theme.cpp
        )
        target_include_directories(gui_godot_smoke PRIVATE ${CMAKE_SOURCE_DIR} ${LUA_DIR})
        target_link_libraries(gui_godot_smoke PRIVATE cecore Qt6::Widgets)
        # Offscreen smoke test of the C++ class browser on this process's own classes.
        qt_add_executable(gui_cppclasses_smoke
            test/gui_cppclasses_smoke.cpp
            gui/cppclassbrowser.cpp
            gui/theme.cpp
        )
        target_include_directories(gui_cppclasses_smoke PRIVATE ${CMAKE_SOURCE_DIR} ${LUA_DIR})
        target_link_libraries(gui_cppclasses_smoke PRIVATE cecore Qt6::Widgets)
        target_compile_definitions(gui_cppclasses_smoke PRIVATE WOLFCE_SOURCE_DIR="${CMAKE_SOURCE_DIR}")
        # Offscreen smoke test of the engine windows (RPG Maker saves, GameMaker
        # data, the Ren'Py / Python browser).
        qt_add_executable(gui_engines_smoke
            test/gui_engines_smoke.cpp
            gui/engine_windows.cpp
            gui/appearancefinder.cpp
            gui/gameprofiles.cpp
            gui/moddingguide.cpp
            gui/theme.cpp
        )
        target_include_directories(gui_engines_smoke PRIVATE ${CMAKE_SOURCE_DIR} ${LUA_DIR})
        target_compile_definitions(gui_engines_smoke PRIVATE WOLFCE_SOURCE_DIR="${CMAKE_SOURCE_DIR}")
        target_link_libraries(gui_engines_smoke PRIVATE cecore Qt6::Widgets)

        # Offscreen render of the Auto Assembler window, for verifying its console +
        # syntax highlighting follow light/dark. `gui_script_shot <out.png> [dark]`.
        qt_add_executable(gui_mono_shot
            test/gui_mono_shot.cpp
            gui/monodissector.cpp
            gui/theme.cpp
        )
        target_include_directories(gui_mono_shot PRIVATE ${CMAKE_SOURCE_DIR} ${LUA_DIR})
        target_link_libraries(gui_mono_shot PRIVATE cecore Qt6::Widgets)

        qt_add_executable(gui_script_shot
            test/gui_script_shot.cpp
            gui/scripteditor.cpp
            gui/theme.cpp
        )
        target_include_directories(gui_script_shot PRIVATE ${CMAKE_SOURCE_DIR} ${LUA_DIR})
        target_link_libraries(gui_script_shot PRIVATE cecore Qt6::Widgets)
    endif()

    # Wayland global hotkeys via the XDG GlobalShortcuts portal (QtDBus). Under
    # Wayland XGrabKey is unavailable, so this is the only path to shortcuts that
    # fire while the game is focused. Optional: needs the Qt6 DBus module.
    find_package(Qt6 COMPONENTS DBus QUIET)
    if(Qt6DBus_FOUND)
        target_sources(wolfce PRIVATE gui/wayland_global_shortcuts.cpp)
        target_link_libraries(wolfce PRIVATE Qt6::DBus)
        target_compile_definitions(wolfce PRIVATE CECORE_HAVE_WAYLAND_HOTKEYS)
        message(STATUS "Global hotkeys: Wayland portal backend enabled (Qt6::DBus)")
        if(CECORE_BUILD_TESTS)
            qt_add_executable(wayland_shortcuts_test
                test/wayland_shortcuts_test.cpp
                gui/wayland_global_shortcuts.cpp
            )
            target_include_directories(wayland_shortcuts_test PRIVATE ${CMAKE_SOURCE_DIR})
            # Qt6::Gui for QKeySequence (the keySequenceToPortalTrigger mapper).
            target_link_libraries(wayland_shortcuts_test PRIVATE Qt6::Core Qt6::Gui Qt6::DBus)
        endif()
    else()
        message(STATUS "Global hotkeys: Wayland portal backend disabled (Qt6::DBus not found)")
    endif()

    # The interface is English. gui/i18n.cpp still loads a Qt .qm catalogue
    # placed beside the executable or under translations/, but none ships.
else()
    message(STATUS "Qt6 6.4 or newer not found: skipping the GUI build")
endif()

# ── Test programs ──
if(CECORE_BUILD_TESTS)
    add_executable(cecore_test test/main.cpp
        test/cecore_test_core.cpp test/cecore_test_remote.cpp test/cecore_test_debugger.cpp
        test/cecore_test_symbols.cpp test/cecore_test_autoassembler.cpp test/cecore_test_lua_scans.cpp
        test/cecore_test_stub.cpp)
    target_link_libraries(cecore_test PRIVATE cecore)
    # The multithreaded parts of cecore, for the ThreadSanitizer job.
    add_executable(cecore_tsan_test test/tsan_focus_test.cpp)
    target_link_libraries(cecore_tsan_test PRIVATE cecore)
    add_executable(cecore_deep_test test/deep_review_test.cpp test/underlying_review_test.cpp)
    target_link_libraries(cecore_deep_test PRIVATE cecore ${CMAKE_DL_LIBS})
    # The exception logger tests load it from next to the binary.
    add_dependencies(cecore_deep_test cecore_inprocess_veh)
    add_executable(elf_symbol_integration test/elf_symbol_integration.cpp)
    target_link_libraries(elf_symbol_integration PRIVATE cecore)
    add_executable(gdb_transport_integration test/gdb_transport_integration.cpp)
    target_link_libraries(gdb_transport_integration PRIVATE cecore)
    add_executable(ceserver_integration test/ceserver_integration.cpp)
    target_link_libraries(ceserver_integration PRIVATE cecore)
    add_executable(ceserver_connection_integration test/ceserver_connection_integration.cpp)
    target_link_libraries(ceserver_connection_integration PRIVATE cecore)
    add_executable(ceserver_multiclient_integration test/ceserver_multiclient_integration.cpp)
    target_link_libraries(ceserver_multiclient_integration PRIVATE cecore)
    add_executable(cecore_compatibility_test test/target_compatibility_test.cpp)
    target_link_libraries(cecore_compatibility_test PRIVATE cecore)
    add_executable(table_persistence_integration test/table_persistence_integration.cpp)
    target_link_libraries(table_persistence_integration PRIVATE cecore)
    add_executable(table_json_integration test/table_json_integration.cpp)
    target_link_libraries(table_json_integration PRIVATE cecore)
    add_executable(mono_integration test/mono_integration.cpp)
    target_link_libraries(mono_integration PRIVATE cecore)
    add_library(mono_fixture_control SHARED test/mono_fixture_control.c)
    target_compile_options(mono_fixture_control PRIVATE -fno-sanitize=all)
    target_link_options(mono_fixture_control PRIVATE -fno-sanitize=all)
    set_target_properties(mono_fixture_control PROPERTIES AUTOMOC OFF)
    add_executable(mono_embed_fixture test/mono_embed_fixture.c)
    target_link_libraries(mono_embed_fixture PRIVATE ${CMAKE_DL_LIBS})
    target_compile_options(mono_embed_fixture PRIVATE -fno-sanitize=all)
    target_link_options(mono_embed_fixture PRIVATE -fno-sanitize=all)
    set_target_properties(mono_embed_fixture PROPERTIES AUTOMOC OFF)
    # Exercise response overflow against a real runtime without allocating a
    # 64 MiB fixture. This library is test-only and never installed.
    add_library(mono_limit_agent SHARED plugins/mono_agent.c)
    target_compile_definitions(mono_limit_agent PRIVATE CE_MONO_MAX_RESPONSE=1024)
    target_link_libraries(mono_limit_agent PRIVATE ${CMAKE_DL_LIBS} Threads::Threads)
    target_compile_options(mono_limit_agent PRIVATE -fno-sanitize=all)
    target_link_options(mono_limit_agent PRIVATE -fno-sanitize=all)
    set_target_properties(mono_limit_agent PROPERTIES AUTOMOC OFF)
    # Compile the real process API with its syscall owner service independently
    # so foreign-kernel checks do not require the unfinished debugger/call backends.
    if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|amd64|AMD64|aarch64|arm64)$")
        add_executable(code_write_integration test/code_write_integration.cpp
            test/code_write_faults.cpp platform/linux/code_write.cpp platform/linux/memory_image.cpp)
        target_link_libraries(code_write_integration PRIVATE cecore)
        target_link_options(code_write_integration PRIVATE -Wl,--wrap=pwrite -Wl,--export-dynamic)
        add_executable(memory_image_integration test/memory_image_integration.cpp
            test/code_write_faults.cpp platform/linux/memory_image.cpp)
        target_link_libraries(memory_image_integration PRIVATE cecore)
        target_link_options(memory_image_integration PRIVATE -Wl,--wrap=pwrite -Wl,--export-dynamic)
        add_executable(shared_mm_fixture test/shared_mm_fixture.c)
        target_compile_options(shared_mm_fixture PRIVATE -fno-sanitize=all)
        target_link_options(shared_mm_fixture PRIVATE -fno-sanitize=all)
        set_target_properties(shared_mm_fixture PROPERTIES AUTOMOC OFF)
        add_dependencies(memory_image_integration shared_mm_fixture)
        add_executable(native_call_integration test/native_call_integration.cpp)
        target_link_libraries(native_call_integration PRIVATE cecore)
        add_executable(native_call_image_integration test/native_call_image_integration.cpp
            test/code_write_faults.cpp platform/linux/memory_image.cpp)
        target_link_libraries(native_call_image_integration PRIVATE cecore)
        target_link_options(native_call_image_integration PRIVATE -Wl,--wrap=pwrite -Wl,--export-dynamic)
        add_executable(native_call_image_fixture test/native_call_image_fixture.c)
        target_compile_options(native_call_image_fixture PRIVATE -fno-pie -fno-sanitize=all)
        target_link_options(native_call_image_fixture PRIVATE -no-pie -fno-sanitize=all)
        target_link_libraries(native_call_image_fixture PRIVATE Threads::Threads)
        set_target_properties(native_call_image_fixture PROPERTIES AUTOMOC OFF)
        add_dependencies(native_call_image_integration native_call_image_fixture)
        add_executable(native_call_exec_integration test/native_call_exec_integration.cpp
            platform/linux/call_service.cpp platform/linux/target_syscall.cpp)
        target_link_libraries(native_call_exec_integration PRIVATE cecore)
        target_link_options(native_call_exec_integration PRIVATE -Wl,--wrap=ptrace -Wl,--wrap=waitpid)
        add_dependencies(native_call_exec_integration native_call_image_fixture)
        add_executable(native_call_fixture test/native_call_fixture.c)
        target_compile_options(native_call_fixture PRIVATE -fno-sanitize=all)
        target_link_options(native_call_fixture PRIVATE -rdynamic -fno-sanitize=all)
        target_link_libraries(native_call_fixture PRIVATE Threads::Threads)
        add_library(native_call_library SHARED test/native_call_library.c)
        add_library(namespace_symbol_library SHARED test/namespace_symbol_library.c)
        target_compile_options(namespace_symbol_library PRIVATE -fno-sanitize=all)
        target_link_options(namespace_symbol_library PRIVATE -fno-sanitize=all)
        set_target_properties(namespace_symbol_library PROPERTIES AUTOMOC OFF)
        target_compile_options(native_call_library PRIVATE -fno-sanitize=all)
        target_link_options(native_call_library PRIVATE -fno-sanitize=all)
        target_link_libraries(native_call_library PRIVATE ${CMAKE_DL_LIBS})
        set_target_properties(native_call_fixture native_call_library PROPERTIES AUTOMOC OFF)
        add_dependencies(cecore_test native_call_fixture)
        target_compile_definitions(cecore_test PRIVATE CE_NATIVE_CALL_FIXTURE="$<TARGET_FILE:native_call_fixture>")
        # A stand-in native IL2CPP game for the static field calls.
        add_library(fake_gameassembly SHARED test/fake_gameassembly.c)
        set_target_properties(fake_gameassembly PROPERTIES PREFIX "" OUTPUT_NAME GameAssembly AUTOMOC OFF
                              LIBRARY_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/fake_il2cpp)
        add_executable(fake_il2cpp_game test/fake_il2cpp_game.c)
        set_target_properties(fake_il2cpp_game PROPERTIES AUTOMOC OFF)
        target_link_libraries(fake_il2cpp_game PRIVATE ${CMAKE_DL_LIBS})
        foreach(fake fake_gameassembly fake_il2cpp_game)
            target_compile_options(${fake} PRIVATE -fno-sanitize=all)
            target_link_options(${fake} PRIVATE -fno-sanitize=all)
        endforeach()
        add_dependencies(cecore_test fake_gameassembly fake_il2cpp_game)
        if(TARGET gui_unity_smoke)
            add_dependencies(gui_unity_smoke fake_gameassembly fake_il2cpp_game)
            target_compile_definitions(gui_unity_smoke PRIVATE CE_FAKE_IL2CPP_GAME="$<TARGET_FILE:fake_il2cpp_game>"
                                       CE_FAKE_GAMEASSEMBLY="$<TARGET_FILE:fake_gameassembly>")
        endif()
        target_compile_definitions(cecore_test PRIVATE CE_FAKE_IL2CPP_GAME="$<TARGET_FILE:fake_il2cpp_game>"
                                   CE_FAKE_GAMEASSEMBLY="$<TARGET_FILE:fake_gameassembly>")
        add_executable(target_syscall_integration test/target_syscall_integration.cpp
            test/syscall_faults.cpp platform/linux/target_syscall.cpp platform/linux/syscall_service.cpp platform/linux/code_write.cpp platform/linux/memory_image.cpp platform/linux/call_service.cpp platform/linux/thread_entry.cpp
            platform/linux/linux_process.cpp platform/linux/wine_memory.cpp platform/process_api.cpp core/target_machine.cpp
            core/target_capabilities.cpp arch/target_arch.cpp core/log.cpp platform/linux/ns_attach.cpp
            platform/linux/target_debug.cpp platform/linux/register_image.cpp platform/linux/arm64_vector_return.cpp platform/linux/ptrace_wrapper.cpp
            debug/debug_session.cpp debug/tracer.cpp debug/code_finder.cpp debug/stack_trace.cpp
            debug/thread_inspection.cpp core/cpu_registers.cpp arch/disassembler.cpp
            symbols/elf_symbols.cpp analysis/pe_exports.cpp)
        add_dependencies(target_syscall_integration shared_mm_fixture)
        target_include_directories(target_syscall_integration PRIVATE ${CMAKE_SOURCE_DIR} ${CAPSTONE_INCLUDE})
        target_link_libraries(target_syscall_integration PRIVATE Threads::Threads ${CAPSTONE_LIB})
        target_link_options(target_syscall_integration PRIVATE -Wl,--wrap=ptrace -Wl,--wrap=pwrite -Wl,--wrap=_Znwm -Wl,--wrap=stat -Wl,--wrap=waitpid)
    endif()
    if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|amd64|AMD64)$")
        option(CECORE_REQUIRE_NATIVE_CALL_I386 "Require dynamic i386 injection fixtures (needs multilib libc)" OFF)
        include(CheckCSourceCompiles)
        set(_ce_saved_required_flags "${CMAKE_REQUIRED_FLAGS}")
        set(CMAKE_REQUIRED_FLAGS "${CMAKE_REQUIRED_FLAGS} -m32")
        check_c_source_compiles("int main(void) { return 0; }" CECORE_HAVE_DYNAMIC_I386)
        set(CMAKE_REQUIRED_FLAGS "${_ce_saved_required_flags}")
        unset(_ce_saved_required_flags)
        if(CECORE_REQUIRE_NATIVE_CALL_I386 AND NOT CECORE_HAVE_DYNAMIC_I386)
            message(FATAL_ERROR "Dynamic i386 injection checks require a working gcc -m32 libc toolchain")
        endif()
        if(CECORE_HAVE_DYNAMIC_I386)
            add_executable(native_call_image_fixture32 test/native_call_image_fixture.c)
            target_compile_options(native_call_image_fixture32 PRIVATE -m32 -fno-pie -fno-sanitize=all)
            target_link_options(native_call_image_fixture32 PRIVATE -m32 -no-pie -fno-sanitize=all)
            target_link_libraries(native_call_image_fixture32 PRIVATE Threads::Threads)
            set_target_properties(native_call_image_fixture32 PROPERTIES AUTOMOC OFF)
            add_executable(native_call_fixture32 test/native_call_fixture.c)
            target_compile_options(native_call_fixture32 PRIVATE -m32 -fno-sanitize=all)
            target_link_options(native_call_fixture32 PRIVATE -m32 -rdynamic -fno-sanitize=all)
            target_link_libraries(native_call_fixture32 PRIVATE Threads::Threads)
            add_library(native_call_library32 SHARED test/native_call_library.c)
            target_compile_options(native_call_library32 PRIVATE -m32 -fno-sanitize=all)
            target_link_options(native_call_library32 PRIVATE -m32 -fno-sanitize=all)
            target_link_libraries(native_call_library32 PRIVATE ${CMAKE_DL_LIBS})
            set_target_properties(native_call_fixture32 native_call_library32 PROPERTIES AUTOMOC OFF)
            # A 32-bit program that only spins, for the 32-bit {$luacode} stub.
            add_executable(spin_fixture32 test/spin_fixture.c)
            target_compile_options(spin_fixture32 PRIVATE -m32 -fno-sanitize=all)
            target_link_options(spin_fixture32 PRIVATE -m32 -fno-sanitize=all)
            set_target_properties(spin_fixture32 PROPERTIES AUTOMOC OFF)
            if(TARGET cecore_test)
                target_compile_definitions(cecore_test PRIVATE CE_SPIN_FIXTURE32="$<TARGET_FILE:spin_fixture32>")
                add_dependencies(cecore_test spin_fixture32)
            endif()
        endif()
        # The 32-bit fixture needs the kernel's i386 headers (asm/ for -m32,
        # from gcc-multilib on Debian and Ubuntu); without them only the
        # 64-bit one is built and the 32-bit checks that run it are skipped.
        set(_ce_saved_required_flags "${CMAKE_REQUIRED_FLAGS}")
        set(CMAKE_REQUIRED_FLAGS "${CMAKE_REQUIRED_FLAGS} -m32 -ffreestanding")
        check_c_source_compiles("#include <linux/filter.h>\n#include <linux/seccomp.h>\n#include <asm/unistd.h>\nint main(void) { return __NR_exit; }"
                                CECORE_HAVE_I386_KERNEL_HEADERS)
        set(CMAKE_REQUIRED_FLAGS "${_ce_saved_required_flags}")
        unset(_ce_saved_required_flags)
        set(_ce_fixture_bits 64)
        if(CECORE_HAVE_I386_KERNEL_HEADERS)
            list(APPEND _ce_fixture_bits 32)
        endif()
        foreach(bits IN LISTS _ce_fixture_bits)
            add_executable(compatibility_fixture${bits} test/compatibility_fixture.c)
            target_compile_options(compatibility_fixture${bits} PRIVATE
                -m${bits} -ffreestanding -fno-builtin -fno-pie -fno-stack-protector -fomit-frame-pointer -fno-sanitize=all)
            target_link_options(compatibility_fixture${bits} PRIVATE -m${bits} -nostdlib -static -no-pie -fno-sanitize=all)
            set_target_properties(compatibility_fixture${bits} PROPERTIES AUTOMOC OFF)
            add_dependencies(target_syscall_integration compatibility_fixture${bits})
        endforeach()
        add_executable(compatibility_integration test/compatibility_integration.cpp)
        target_link_libraries(compatibility_integration PRIVATE cecore)
        add_executable(wine_integration test/wine_integration.cpp)
        target_link_libraries(wine_integration PRIVATE cecore)
    endif()
    # A program linked with packed relative relocations (DT_RELR), when the
    # linker can, for the file RTTI reader's test.
    include(CheckCXXSourceCompiles)
    set(CMAKE_REQUIRED_LINK_OPTIONS "-Wl,-z,pack-relative-relocs")
    check_cxx_source_compiles("int main(){return 0;}" CECORE_LINKER_HAS_RELR)
    unset(CMAKE_REQUIRED_LINK_OPTIONS)
    if(CECORE_LINKER_HAS_RELR AND TARGET cecore_test)
        add_executable(rtti_relr_fixture test/rtti_relr_fixture.cpp)
        target_link_options(rtti_relr_fixture PRIVATE -pie -Wl,-z,pack-relative-relocs)
        set_target_properties(rtti_relr_fixture PROPERTIES AUTOMOC OFF POSITION_INDEPENDENT_CODE ON)
        add_dependencies(cecore_test rtti_relr_fixture)
        target_compile_definitions(cecore_test PRIVATE CE_RTTI_RELR_FIXTURE="$<TARGET_FILE:rtti_relr_fixture>")
    endif()
    # And one built without PIE (ET_EXEC at a fixed address), as older games are.
    if(TARGET cecore_test)
        add_executable(rtti_nopie_fixture test/rtti_relr_fixture.cpp)
        target_compile_options(rtti_nopie_fixture PRIVATE -fno-pie)
        target_link_options(rtti_nopie_fixture PRIVATE -no-pie)
        set_target_properties(rtti_nopie_fixture PROPERTIES AUTOMOC OFF POSITION_INDEPENDENT_CODE OFF)
        add_dependencies(cecore_test rtti_nopie_fixture)
        target_compile_definitions(cecore_test PRIVATE CE_RTTI_NOPIE_FIXTURE="$<TARGET_FILE:rtti_nopie_fixture>")
    endif()
    # So the example-scripts test can find the repo's examples/ directory.
    target_compile_definitions(cecore_test PRIVATE CE_SOURCE_DIR="${CMAKE_SOURCE_DIR}")

    # When the Vulkan loader is available, the overlay-layer test creates a real
    # VkInstance with our explicit layer enabled and checks the layer's hook ran.
    # It skips gracefully at runtime if no Vulkan driver can create an instance.
    find_package(Vulkan)
    if(Vulkan_FOUND AND TARGET ce_vulkan_overlay_layer)
        add_dependencies(cecore_test ce_vulkan_overlay_layer)
        target_link_libraries(cecore_test PRIVATE Vulkan::Vulkan)
        target_compile_definitions(cecore_test PRIVATE
            CE_HAVE_VULKAN
            CE_VK_OVERLAY_LAYER_SO="$<TARGET_FILE:ce_vulkan_overlay_layer>")
    endif()
    if(TARGET vk_layer_probe32 AND TARGET ce_vulkan_overlay_layer)
        add_dependencies(cecore_test vk_layer_probe32 vk_layer_probe64 ce_vulkan_overlay_layer ce_vulkan_overlay_layer32)
        target_compile_definitions(cecore_test PRIVATE
            CE_VK_LAYER_PROBE32="$<TARGET_FILE:vk_layer_probe32>"
            CE_VK_LAYER_PROBE64="$<TARGET_FILE:vk_layer_probe64>"
            CE_VK_LAYER64_SO="$<TARGET_FILE:ce_vulkan_overlay_layer>"
            CE_VK_LAYER32_SO="$<TARGET_FILE:ce_vulkan_overlay_layer32>")
    endif()

    add_executable(scan_test test/scan_test.cpp)
    target_link_libraries(scan_test PRIVATE cecore)
endif()

# ── Install / embeddability ──
# Makes libcecore.so installable, versioned, and discoverable (pkg-config) so
# other projects can link the engine. NOTE: the whole header set is installed as
# "public" for now; a curated public-API subset + a CMake package config with
# transitive Capstone/Keystone handling is a follow-up.
include(GNUInstallDirs)
# Installed programs find libcecore and the bundled Capstone/Keystone next to
# them (bin/../lib64), so a ~/.local or /opt install runs without LD_LIBRARY_PATH.
if(NOT DEFINED CMAKE_INSTALL_RPATH)
    set_target_properties(cecore PROPERTIES INSTALL_RPATH "$ORIGIN")
    foreach(program wolfce cescan)
        if(TARGET ${program})
            set_target_properties(${program} PROPERTIES INSTALL_RPATH "$ORIGIN/../${CMAKE_INSTALL_LIBDIR}")
        endif()
    endforeach()
endif()
# A fetched Capstone is not a system library: ship it with libcecore.
if(TARGET capstone)
    get_target_property(CE_CAPSTONE_TYPE capstone TYPE)
    if(CE_CAPSTONE_TYPE STREQUAL "SHARED_LIBRARY")
        install(TARGETS capstone LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR})
    endif()
endif()
# The speedhack library is injected into games; the GUI looks for it beside libcecore.
install(TARGETS speedhack LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR})
if(TARGET ce_vulkan_overlay_layer)
    # The in-game overlay; Wolf CE finds it in ../lib next to its binary.
    install(TARGETS ce_vulkan_overlay_layer LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR})
endif()
if(TARGET ce_vulkan_overlay_layer32)
    install(TARGETS ce_vulkan_overlay_layer32 LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR})
endif()
install(FILES third_party/tinyxml2/LICENSE.txt
    DESTINATION ${CMAKE_INSTALL_DATADIR}/licenses/wolfce/tinyxml2)
install(FILES third_party/lua/LICENSE
    DESTINATION ${CMAKE_INSTALL_DATADIR}/licenses/wolfce/lua)
install(FILES LICENSE THIRD_PARTY.md
    DESTINATION ${CMAKE_INSTALL_DATADIR}/licenses/wolfce)
# The licences of the libraries a package carries a copy of (THIRD_PARTY.md).
# Only when they were fetched and built here: a system library has its own.
if(DEFINED capstone_SOURCE_DIR AND EXISTS "${capstone_SOURCE_DIR}/LICENSE.TXT")
    install(FILES "${capstone_SOURCE_DIR}/LICENSE.TXT" DESTINATION ${CMAKE_INSTALL_DATADIR}/licenses/wolfce/capstone)
    if(EXISTS "${capstone_SOURCE_DIR}/LICENSE_LLVM.TXT")
        install(FILES "${capstone_SOURCE_DIR}/LICENSE_LLVM.TXT" DESTINATION ${CMAKE_INSTALL_DATADIR}/licenses/wolfce/capstone)
    endif()
endif()
if(DEFINED keystone_SOURCE_DIR AND EXISTS "${keystone_SOURCE_DIR}/COPYING")
    install(FILES "${keystone_SOURCE_DIR}/COPYING" "${keystone_SOURCE_DIR}/EXCEPTIONS-CLIENT"
            DESTINATION ${CMAKE_INSTALL_DATADIR}/licenses/wolfce/keystone)
    install(FILES "${keystone_SOURCE_DIR}/llvm/LICENSE.TXT"
            DESTINATION ${CMAKE_INSTALL_DATADIR}/licenses/wolfce/keystone RENAME LLVM-LICENSE.TXT)
    install(FILES cmake/patch_keystone.cmake
            DESTINATION ${CMAKE_INSTALL_DATADIR}/licenses/wolfce/keystone RENAME changes-made-by-wolf-ce.cmake)
endif()
set_target_properties(cecore PROPERTIES
    VERSION ${PROJECT_VERSION}
    SOVERSION ${PROJECT_VERSION_MAJOR})
install(TARGETS cecore
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
install(TARGETS cecore_mono_agent
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR} COMPONENT MonoAgent)
install(TARGETS wolfce-dotnet-helper RUNTIME DESTINATION ${CMAKE_INSTALL_LIBDIR})
foreach(dir core platform arch scanner symbols analysis debug scripting plugins)
    install(DIRECTORY ${dir}/
        DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/cecore/${dir}
        FILES_MATCHING PATTERN "*.hpp" PATTERN "*.h")
endforeach()
if(TARGET cescan)
    install(TARGETS cescan RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
    install(CODE "execute_process(COMMAND \${CMAKE_COMMAND} -E create_symlink wolfce-cli
                  \"\$ENV{DESTDIR}\${CMAKE_INSTALL_PREFIX}/${CMAKE_INSTALL_BINDIR}/cescan\")")
endif()
if(TARGET wolfce)
    install(TARGETS wolfce cetutorial cegtutorial RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
    foreach(pair "cetutorial;wolfce-tutorial" "cegtutorial;wolfce-gtutorial")
        list(GET pair 0 old)
        list(GET pair 1 new)
        install(CODE "execute_process(COMMAND \${CMAKE_COMMAND} -E create_symlink ${new}
                      \"\$ENV{DESTDIR}\${CMAKE_INSTALL_PREFIX}/${CMAKE_INSTALL_BINDIR}/${old}\")")
    endforeach()
    install(FILES packaging/wolfce.desktop
            DESTINATION ${CMAKE_INSTALL_DATADIR}/applications)
    install(FILES packaging/wolfce.png   # a 128x128 image
            DESTINATION ${CMAKE_INSTALL_DATADIR}/icons/hicolor/128x128/apps)
    install(FILES packaging/io.github.wolfyrion.WolfCE.metainfo.xml
            DESTINATION ${CMAKE_INSTALL_DATADIR}/metainfo)
    install(FILES packaging/wolfce.mime.xml
            DESTINATION ${CMAKE_INSTALL_DATADIR}/mime/packages)
    # Help opens these offline, and follows the README's links into docs/.
    install(FILES README.md CREDITS.md docs/SCRIPTING.md
            DESTINATION ${CMAKE_INSTALL_DATADIR}/doc/wolfce)
    file(GLOB WOLFCE_USER_DOCS ${CMAKE_CURRENT_SOURCE_DIR}/docs/*.md)
    # The project's working notes are not for users: the list names them.
    if(EXISTS ${CMAKE_CURRENT_SOURCE_DIR}/tools/public-exclude.txt)
        file(STRINGS ${CMAKE_CURRENT_SOURCE_DIR}/tools/public-exclude.txt WOLFCE_NOTES REGEX "^docs/[^ /]+\\.md")
        foreach(note IN LISTS WOLFCE_NOTES)
            string(REGEX REPLACE " .*$" "" note "${note}")
            list(REMOVE_ITEM WOLFCE_USER_DOCS ${CMAKE_CURRENT_SOURCE_DIR}/${note})
        endforeach()
    endif()
    install(FILES ${WOLFCE_USER_DOCS} DESTINATION ${CMAKE_INSTALL_DATADIR}/doc/wolfce/docs)
    # The example Lua scripts (a painted trainer, the IL2CPP and structure helpers).
    install(DIRECTORY examples/ DESTINATION ${CMAKE_INSTALL_DATADIR}/doc/wolfce/examples FILES_MATCHING PATTERN "*.lua")
endif()
# Relocatable: the prefix is found from the .pc file's own directory, so an
# install with --prefix other than the configured one still points at itself.
file(RELATIVE_PATH CECORE_PC_PREFIX_FROM_PCDIR
     "/prefix/${CMAKE_INSTALL_LIBDIR}/pkgconfig" "/prefix")
configure_file(${CMAKE_CURRENT_SOURCE_DIR}/packaging/cecore.pc.in
               ${CMAKE_CURRENT_BINARY_DIR}/cecore.pc @ONLY)
install(FILES ${CMAKE_CURRENT_BINARY_DIR}/cecore.pc
        DESTINATION ${CMAKE_INSTALL_LIBDIR}/pkgconfig)

# ── CPack: apt-installable .deb + tarball ──
# An unsandboxed native package: unlike Flatpak (whose sandbox isolates the app
# in its own PID namespace and blocks ptrace/memory access to other processes,
# defeating a memory scanner), a .deb runs with the user's privileges and works.
set(CPACK_PACKAGE_NAME "wolfce")
set(CPACK_PACKAGE_VENDOR "Wolf CE")
set(CPACK_PACKAGE_DESCRIPTION_SUMMARY "Wolf CE: memory scanner, debugger and trainer for Linux games (opens Cheat Engine tables)")
set(CPACK_PACKAGE_CONTACT "Wolf CE")
set(CPACK_PACKAGE_VERSION "${PROJECT_VERSION}")
set(CPACK_GENERATOR "DEB;TGZ")
set(CPACK_DEBIAN_PACKAGE_SECTION "devel")
set(CPACK_DEBIAN_FILE_NAME DEB-DEFAULT)
# The dependencies, written out rather than detected (SHLIBDEPS): the package
# is built on Ubuntu 24.04, whose 64-bit time names (libqt6gui6t64, libssl3t64)
# Debian 13 does not use for most of them, so each names both. libcap2-bin
# provides setcap, used by the postinst to grant cap_sys_ptrace so the app can
# read other processes' memory without root. Capstone and Keystone are built
# in. Keep this list in step with what dpkg-shlibdeps reports for the binaries.
set(CPACK_DEBIAN_PACKAGE_SHLIBDEPS OFF)
set(CPACK_DEBIAN_PACKAGE_DEPENDS
    "libcap2-bin, libc6 (>= 2.38), libc6-i386 (>= 2.38), libgcc-s1 (>= 4.3), libstdc++6 (>= 13.1), libx11-6, zlib1g (>= 1:1.2.0), \
libdw1t64 (>= 0.126) | libdw1 (>= 0.126), libssl3t64 (>= 3.0.0) | libssl3 (>= 3.0.0), \
libqt6core6t64 (>= 6.4.0) | libqt6core6 (>= 6.4.0), libqt6dbus6t64 (>= 6.4.0) | libqt6dbus6 (>= 6.4.0), \
libqt6gui6t64 (>= 6.4.0) | libqt6gui6 (>= 6.4.0), libqt6network6t64 (>= 6.1.2) | libqt6network6 (>= 6.1.2), \
libqt6widgets6t64 (>= 6.3.0) | libqt6widgets6 (>= 6.3.0)")
# Lua's SQL objects load libsqlite3 when a script uses them.
set(CPACK_DEBIAN_PACKAGE_RECOMMENDS "libsqlite3-0")
# postinst runs setcap cap_sys_ptrace+ep on the installed binaries (dpkg runs it as
# root); postrm/postinst also refresh ldconfig for libcecore.
set(CPACK_DEBIAN_PACKAGE_CONTROL_EXTRA
    "${CMAKE_CURRENT_SOURCE_DIR}/packaging/deb/postinst;${CMAKE_CURRENT_SOURCE_DIR}/packaging/deb/postrm")
set(CPACK_PACKAGE_INSTALL_DIRECTORY "wolfce")
include(CPack)

if(CECORE_FUZZ)
    target_compile_options(cecore PRIVATE ${CECORE_FUZZ_FLAGS})
    target_link_options(cecore PRIVATE -fsanitize=address,undefined)
    set(CECORE_FUZZERS table_catalog json cheat_table wce trainer elf_symbols dwarf cetrainer expression table_file unreal rtti redscripts decima_types idtech_types bethesda_plugin red4_types app_update il2cpp_instances godot python luajit rpgmaker_save ruby_marshal rgss_archive gamemaker_data gamemaker_values re_engine v8_values java_histogram mono_dump dac_reply il2cpp_metadata il2cpp_binary dotnet_metadata pe console_cheats appearance game_profile rom_patch console_query gdb_remote ceserver_thread table_forms table_updates game_build update_proof script_safety agent_chat mcp_server)
    add_custom_target(fuzzers)
    foreach(name IN LISTS CECORE_FUZZERS)
        add_executable(fuzz_${name} fuzz/fuzz_${name}.cpp)
        target_include_directories(fuzz_${name} PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
        target_link_libraries(fuzz_${name} PRIVATE cecore)
        target_compile_options(fuzz_${name} PRIVATE ${CECORE_FUZZ_FLAGS})
        target_link_options(fuzz_${name} PRIVATE -fsanitize=fuzzer,address,undefined)
        set_target_properties(fuzz_${name} PROPERTIES AUTOMOC OFF AUTOUIC OFF AUTORCC OFF)
        add_dependencies(fuzzers fuzz_${name})
    endforeach()
endif()
