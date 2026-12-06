#!/bin/bash
# Run by tools/check-aur.sh in a fresh archlinux:base-devel container: the
# AUR packages of /aur (tools/aur-prepare.sh), the release's package in
# /test, the repository in /src. SOURCE=1 also builds wolf-ce from its tag.
set -euo pipefail
V="${VERSION:?}"
step() { echo "== $*"; }
pacman -Syu --noconfirm --needed qt6-base capstone elfutils openssl zlib hicolor-icon-theme libcap >/dev/null
useradd -m builder
cp -a /aur /home/builder/aur && chown -R builder /home/builder/aur
B=/home/builder/aur/wolf-ce-bin
cp /test/wolf-ce-$V-1-x86_64.pkg.tar.zst $B/ && chown builder $B/*.zst
step "wolf-ce-bin: makepkg"
su builder -c "cd $B && WOLFCE_RELEASE_FILE=wolf-ce-$V-1-x86_64.pkg.tar.zst makepkg -f >/dev/null"
step "install"
pacman -U --noconfirm $B/wolf-ce-bin-$V-1-x86_64.pkg.tar.zst 2>&1 | grep -E "Wolf CE|setcap|Grant|hook" || true
wolfce-cli --version
ls /usr/share/libalpm/hooks/ /usr/share/libalpm/scripts/
pacman -Qi wolf-ce-bin | grep -E "^(Name|Version)"
step "a new install has no capability"
[ -z "$(getcap /usr/bin/wolfce /usr/bin/wolfce-cli)" ] && echo "none: OK"
step "update without the capability: still none"
su builder -c "cd $B && sed -i 's/^pkgrel=1/pkgrel=2/' PKGBUILD && WOLFCE_RELEASE_FILE=wolf-ce-$V-1-x86_64.pkg.tar.zst makepkg -f >/dev/null"
pacman -U --noconfirm $B/wolf-ce-bin-$V-2-x86_64.pkg.tar.zst 2>&1 | grep -iE "ptrace|capab" || true
[ -z "$(getcap /usr/bin/wolfce /usr/bin/wolfce-cli)" ] && echo "none: OK"
step "the user gives it; an update keeps it"
setcap cap_sys_ptrace+ep /usr/bin/wolfce; setcap cap_sys_ptrace+ep /usr/bin/wolfce-cli
getcap /usr/bin/wolfce /usr/bin/wolfce-cli
su builder -c "cd $B && sed -i 's/^pkgrel=2/pkgrel=3/' PKGBUILD && WOLFCE_RELEASE_FILE=wolf-ce-$V-1-x86_64.pkg.tar.zst makepkg -f >/dev/null"
pacman -U --noconfirm $B/wolf-ce-bin-$V-3-x86_64.pkg.tar.zst 2>&1 | grep -iE "ptrace|capab" || true
[ "$(getcap /usr/bin/wolfce /usr/bin/wolfce-cli | grep -c cap_sys_ptrace)" = 2 ] && echo "kept: OK"   # (a program with the capability cannot start in a rootless container)
step "removed"
pacman -R --noconfirm wolf-ce-bin >/dev/null; ls /usr/share/libalpm/hooks/ 2>/dev/null | grep wolf || echo "hooks gone: OK"
if [ "${SOURCE:-}" = 1 ]; then
    step "wolf-ce from source: makedepends"
    pacman -S --noconfirm --needed git cmake ninja qt6-tools python jdk-openjdk base-devel >/dev/null
    git config --system --add safe.directory '*'
    git clone -q --bare /src /tmp/src.git && chown -R builder /tmp/src.git   # the mount is the host user's, unreadable to builder
    W=/home/builder/aur/wolf-ce
    step "makepkg (builds the tag)"
    su builder -c "cd $W && WOLFCE_SOURCE=file:///tmp/src.git makepkg -f > /home/builder/src-build.log 2>&1" || { tail -30 /home/builder/src-build.log; exit 1; }
    pacman -U --noconfirm $W/wolf-ce-$V-1-x86_64.pkg.tar.zst 2>&1 | grep -E "Wolf CE" || true
    wolfce-cli --version
    ls /usr/share/libalpm/hooks/ | grep wolf
    QT_QPA_PLATFORM=offscreen timeout 20 wolfce --version || true
fi
step "done"
