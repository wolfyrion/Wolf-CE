#!/bin/bash
# The portable Linux app: the AppImage's files as a folder that runs from
# anywhere (./wolf-ce), packed as WolfCE-<version>-x86_64-portable.tar.gz.
# Used by build-portable.sh and by the release workflow.
#
# Usage: packaging/make-portable.sh <WolfCE-<version>-x86_64.AppImage> <output directory>
set -euo pipefail

appimage="$(readlink -f "$1")"
out="$(mkdir -p "$2" && cd "$2" && pwd)"
here="$(cd "$(dirname "$0")" && pwd)"
version="$(basename "$appimage" | sed -E 's/WolfCE-(.*)-x86_64\.AppImage/\1/')"
name="WolfCE-$version-x86_64"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

cd "$work"
APPIMAGE_EXTRACT_AND_RUN=1 "$appimage" --appimage-extract > /dev/null
mv squashfs-root "$name"
cat > "$name/wolf-ce" <<"SH"
#!/bin/sh
# Start Wolf CE from this folder. Pass "wolfce-cli" (or "cescan"), "wolfce-tutorial"
# or "wolfce-gtutorial" as the first argument to run those tools instead.
here="$(dirname "$(readlink -f "$0")")"
# The C++ library choice of the AppImage's AppRun (built on an older system
# with a newer compiler), also for the command line and the tutorials.
if [ -f "$here/apprun-hooks/wolfce-libstdcxx.sh" ]; then
    APPDIR="$here"
    export APPDIR
    . "$here/apprun-hooks/wolfce-libstdcxx.sh"
fi
case "$1" in
    wolfce-cli|cescan) shift; exec "$here/usr/bin/wolfce-cli" "$@" ;;
    wolfce-tutorial|cetutorial) shift; exec "$here/usr/bin/wolfce-tutorial" "$@" ;;
    wolfce-gtutorial|cegtutorial) shift; exec "$here/usr/bin/wolfce-gtutorial" "$@" ;;
esac
exec "$here/AppRun" "$@"
SH
chmod +x "$name/wolf-ce"
cp "$here/wolf-ce.ico" "$here/wolf-ce.svg" "$name/"
cat > "$name/README.txt" <<"TXT"
Wolf CE Linux, portable build (x86-64)

Unpack anywhere and run; nothing is installed. Runs on any 64-bit Intel or
AMD CPU, on Linux distributions with glibc 2.35 or newer (Ubuntu 22.04+,
Linux Mint 21+, Debian 12, Fedora 36+, SteamOS 3, Arch, CachyOS). Qt and
all other libraries are included.

Start:        ./wolf-ce
Command line: ./wolf-ce wolfce-cli --help
Tutorials:    ./wolf-ce wolfce-tutorial    or    ./wolf-ce wolfce-gtutorial

Attaching to processes you did not start from Wolf CE needs either
root, the cap_sys_ptrace capability, or kernel.yama.ptrace_scope=0.
Wolf CE never changes that setting itself.
TXT
# The folder must start: its command line answers.
"$name/wolf-ce" wolfce-cli --version > /dev/null
tar --owner=0 --group=0 -czf "$out/$name-portable.tar.gz" "$name"
echo "$out/$name-portable.tar.gz"
