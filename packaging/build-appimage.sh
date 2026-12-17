#!/bin/bash
# Build Wolf CE as an AppImage using linuxdeploy + the Qt plugin.
#
# linuxdeploy-plugin-qt bundles the Qt libraries AND the Qt plugins — most
# importantly the platform plugin (platforms/libqxcb.so) — and rewrites rpaths
# correctly. The earlier hand-rolled `ldd | allowlist` copy missed the plugins,
# so the resulting AppImage failed at runtime with
#   "could not find or load the Qt platform plugin \"xcb\"".
# It also produces a versioned, self-contained artifact.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$SCRIPT_DIR/.."
BUILD_DIR="$ROOT/build"
APPDIR="$BUILD_DIR/AppDir"
TOOLS="$BUILD_DIR/appimage-tools"

# Output file name carries the project version (parsed from CMakeLists project()).
VERSION="$(sed -nE 's/^project\(cecore VERSION ([0-9.]+).*/\1/p' "$ROOT/CMakeLists.txt")"
VERSION="${VERSION:-0.0.0}"

echo "Building cecore (Release)..."
cmake -S "$ROOT" -B "$BUILD_DIR" -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX=/usr -DCECORE_FORCE_FETCHCONTENT=ON
# CECORE_BUILD_TARGETS (the release on Ubuntu 22.04): only what the AppImage holds.
cmake --build "$BUILD_DIR" -j"${CECORE_BUILD_JOBS:-1}" ${CECORE_BUILD_TARGETS:+--target $CECORE_BUILD_TARGETS}

echo "Fetching linuxdeploy + Qt plugin + appimagetool (cached in $TOOLS)..."
mkdir -p "$TOOLS"
fetch() {  # fetch <url> <dest>
    [ -x "$2" ] && return 0
    if command -v wget >/dev/null 2>&1; then wget -q -O "$2" "$1"; else curl -sSL -o "$2" "$1"; fi
    chmod +x "$2"
}
LD="https://github.com/linuxdeploy"
fetch "$LD/linuxdeploy/releases/download/continuous/linuxdeploy-x86_64.AppImage"                 "$TOOLS/linuxdeploy"
fetch "$LD/linuxdeploy-plugin-qt/releases/download/continuous/linuxdeploy-plugin-qt-x86_64.AppImage" "$TOOLS/linuxdeploy-plugin-qt"
fetch "https://github.com/AppImage/appimagetool/releases/download/continuous/appimagetool-x86_64.AppImage" "$TOOLS/appimagetool"

# cecore is versioned (SOVERSION); bundle the soname symlink so it resolves.
CECORE_LIB="$(ls "$BUILD_DIR"/libcecore.so.* 2>/dev/null | grep -E 'libcecore\.so\.[0-9]+$' | head -1)"
# The in-game overlay layer, when the build has Vulkan headers.
OVERLAY_LIB="$(ls "$BUILD_DIR"/libce_vulkan_overlay_layer.so 2>/dev/null | head -1)"

echo "Bundling into AppDir with linuxdeploy..."
rm -rf "$APPDIR"
export PATH="$TOOLS:$PATH"
export ARCH=x86_64   # the AppImage is x86_64; usr/lib32 holds the 32-bit overlay layer
export APPIMAGE_EXTRACT_AND_RUN=1   # run the tool AppImages without needing FUSE (CI/containers)
# QMAKE may name a Qt of its own (Qt's binaries on the oldest supported Ubuntu).
export QMAKE="${QMAKE:-$(command -v qmake6 || command -v qmake)}"
QT_PLUGINS="$("$QMAKE" -query QT_INSTALL_PLUGINS 2>/dev/null || true)"
QT_LIBS="$("$QMAKE" -query QT_INSTALL_LIBS 2>/dev/null || true)"
[ -n "$QT_LIBS" ] && export LD_LIBRARY_PATH="$QT_LIBS${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export VERSION
export OUTPUT="$BUILD_DIR/WolfCE-${VERSION}-x86_64.AppImage"
# Native Wayland as well as X11: the Wayland platform plugin, plus the shell
# integration and client-side decoration plugins it needs (without them a
# window on GNOME has no title bar). Qt picks Wayland when WAYLAND_DISPLAY is
# set and falls back to X11 (XWayland) otherwise.
if [ -n "$(find /usr/lib ${QT_PLUGINS:+"$QT_PLUGINS"} -name libqwayland-generic.so -path '*platforms*' 2>/dev/null | head -1)" ]; then
    export EXTRA_PLATFORM_PLUGINS="libqwayland-generic.so"
    export EXTRA_QT_MODULES="waylandclient"
fi

# Help opens these offline from ../share/doc next to the binary.
mkdir -p "$APPDIR/usr/share/doc/wolfce"
cp "$SCRIPT_DIR/../README.md" "$SCRIPT_DIR/../CREDITS.md" "$SCRIPT_DIR/../docs/SCRIPTING.md" "$SCRIPT_DIR/../docs/TRAINERS.md" "$APPDIR/usr/share/doc/wolfce/"
mkdir -p "$APPDIR/usr/share/doc/wolfce/docs"
cp "$SCRIPT_DIR"/../docs/*.md "$APPDIR/usr/share/doc/wolfce/docs/"
# The project's working notes are not for users: the list names them.
if [ -f "$SCRIPT_DIR/../tools/public-exclude.txt" ]; then
    sed -n 's|^docs/\([^ /]*\.md\).*|\1|p' "$SCRIPT_DIR/../tools/public-exclude.txt" | while IFS= read -r note; do
        rm -f "$APPDIR/usr/share/doc/wolfce/docs/$note"
    done
fi

# The 32-bit overlay layer (for 32-bit Vulkan games) goes in usr/lib32, where
# linuxdeploy, which handles 64-bit libraries, leaves it alone. It needs only
# libc and libm, which every system has in 32-bit form where 32-bit games run.
if [ -f "$BUILD_DIR/libce_vulkan_overlay_layer32.so" ]; then
    mkdir -p "$APPDIR/usr/lib32"
    cp "$BUILD_DIR/libce_vulkan_overlay_layer32.so" "$APPDIR/usr/lib32/"
fi


# The Java helper, when the build found a JDK's headers.
JAVA_AGENT=""
[ -f "$BUILD_DIR/libwolfce_java_agent.so" ] && JAVA_AGENT="$BUILD_DIR/libwolfce_java_agent.so"

"$TOOLS/linuxdeploy" --appdir "$APPDIR" \
    --executable "$BUILD_DIR/wolfce" \
    --executable "$BUILD_DIR/wolfce-cli" \
    --executable "$BUILD_DIR/wolfce-tutorial" \
    --executable "$BUILD_DIR/wolfce-gtutorial" \
    ${CECORE_LIB:+--library "$CECORE_LIB"} \
    --library "$BUILD_DIR/libcecore_mono_agent.so" \
    ${JAVA_AGENT:+--library "$JAVA_AGENT"} \
    --library "$BUILD_DIR/libspeedhack.so" \
    ${OVERLAY_LIB:+--library "$OVERLAY_LIB"} \
    --desktop-file "$SCRIPT_DIR/wolfce.desktop" \
    --icon-file "$SCRIPT_DIR/wolfce.png" \
    --plugin qt

# The trainer runner goes in after linuxdeploy, which gives every program in
# usr/bin a RUNPATH: every program trainer starts with these exact bytes, which
# Check a Trainer compares, and it needs only libc. A release's prebuilt runner
# (CECORE_TRAINER_RUNNER in the CMake cache) wins over the one built in the
# tree, as it does in the .deb.
RUNNER="$(sed -n 's/^CECORE_TRAINER_RUNNER:FILEPATH=//p' "$BUILD_DIR/CMakeCache.txt" 2>/dev/null)"
RUNNER="${RUNNER:-$BUILD_DIR/wolfce-trainer-runner}"
cp "$RUNNER" "$APPDIR/usr/bin/wolfce-trainer-runner"

# Built with a newer compiler than the system's (gcc 13 on Ubuntu 22.04): its
# C++ library goes along, used only where the system's is older. A newer
# system keeps its own, which its graphics drivers may need.
if [ "${CECORE_APPIMAGE_BUNDLE_LIBSTDCXX:-0}" = 1 ]; then
    cxx="${CXX:-c++}"
    mkdir -p "$APPDIR/usr/optional/libstdc++"
    for lib in libstdc++.so.6 libgcc_s.so.1; do
        cp -L "$("$cxx" -print-file-name="$lib")" "$APPDIR/usr/optional/libstdc++/$lib"
    done
    # The file name the version comes from (libstdc++.so.6.0.32).
    real="$(basename "$(readlink -f "$("$cxx" -print-file-name=libstdc++.so.6)")")"
    echo "${real#libstdc++.so.}" > "$APPDIR/usr/optional/libstdc++/version"
    mkdir -p "$APPDIR/apprun-hooks"
    cp "$SCRIPT_DIR/appimage-libstdcxx-hook.sh" "$APPDIR/apprun-hooks/wolfce-libstdcxx.sh"
    # AppRun was a link to the program: now a script that makes that choice
    # first. The program is still usr/bin/wolfce, as /proc/self/exe shows.
    rm -f "$APPDIR/AppRun"
    cat > "$APPDIR/AppRun" <<"SH"
#!/bin/sh
APPDIR="${APPDIR:-$(dirname "$(readlink -f "$0")")}"
export APPDIR
for hook in "$APPDIR"/apprun-hooks/*.sh; do
    [ -f "$hook" ] && . "$hook"
done
exec "$APPDIR/usr/bin/wolfce" "$@"
SH
    chmod +x "$APPDIR/AppRun"
fi
"$TOOLS/appimagetool" "$APPDIR" "$OUTPUT"

echo "AppImage created: $OUTPUT"
