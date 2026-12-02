# Installing Wolf CE

Every [release](https://github.com/wolfyrion/Wolf-CE/releases) has four
downloads, each with its `.sha256`:

| File | For |
| --- | --- |
| `WolfCE-<version>-x86_64-portable.tar.gz` | Any distribution with glibc 2.39 or newer: unpack anywhere and run `./wolf-ce` |
| `WolfCE-<version>-x86_64.AppImage` | The same distributions: one file, `chmod +x` and run |
| `wolf-ce-<version>-1-x86_64.pkg.tar.zst` | Arch Linux, CachyOS, EndeavourOS, Manjaro: `sudo pacman -U` it |
| `wolfce_<version>_amd64.deb` | Ubuntu 24.04+, Debian 13, Linux Mint 22+: `sudo apt install ./` it |

**Portable build (any 64-bit Intel or AMD CPU).** Unpack
`WolfCE-<version>-x86_64-portable.tar.gz` and run `./wolf-ce`, or run the
AppImage. It needs a distribution with glibc 2.39 or newer (Ubuntu 24.04+,
Linux Mint 22+, Debian 13, Fedora 40+, Arch, CachyOS); Ubuntu 22.04 and
Debian 12 are too old. It uses the libraries every desktop has and
carries the rest: X11 and xcb, EGL and OpenGL from libglvnd, HarfBuzz,
FreeType, fontconfig, and the Kerberos and libgpg-error base libraries. A
minimal or server install may need them added. The 2.2.1 AppImage was
started in fresh containers of Fedora, openSUSE Tumbleweed, Arch Linux
and Debian 13 with only those added. Build it yourself with podman or
docker:

```bash
packaging/build-portable.sh       # writes dist/WolfCE-<version>-x86_64.*
```

The portable build includes X11 and native Wayland. On GNOME it uses
XWayland so the window gets GNOME's own title bar; set `WOLF_CE_WAYLAND=1`
to run it on Wayland directly. Other Wayland desktops use Wayland natively.

**Arch Linux and CachyOS:** install the release's package with
`sudo pacman -U wolf-ce-<version>-1-x86_64.pkg.tar.zst`, or build the
checked-out commit:

```bash
cd packaging/arch && makepkg -si
```

**From source** you need a C++23 compiler (GCC 13 or newer) and Qt 6.4 or newer:

```bash
cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build
cmake --install build --prefix ~/.local    # adds Wolf CE to your app menu
```

The packages to build with (Fedora, Debian and Ubuntu checked in fresh
containers on 2 December 2026, Arch on the maintainer's PC):

| System | Packages |
|---|---|
| Fedora 44 | `sudo dnf install gcc-c++ cmake ninja-build git qt6-qtbase-devel openssl-devel elfutils-devel capstone-devel libX11-devel` |
| Debian 13, Ubuntu 24.04 | `sudo apt install g++ cmake ninja-build git qt6-base-dev libssl-dev libdw-dev libcapstone-dev libx11-dev` |
| Arch Linux | `sudo pacman -S --needed base-devel cmake ninja git qt6-base openssl elfutils capstone libx11` |
| Alpine 3.22 (musl) | `sudo apk add g++ cmake samurai git qt6-qtbase-dev openssl-dev elfutils-dev capstone-dev libx11-dev linux-headers` |

On Alpine (musl) Wolf CE builds and its tests pass except four: three
for the speedhack, which does not work in a musl program, and one
pointer-scan check of the test suite (pointer scans of other musl
programs, from the command line and from Lua, find their pointers). Games are glibc programs (or
Windows programs under Wine), so this matters only for musl programs.

Optional: `libstdc++-static` on Fedora (the trainer runner and the Vulkan
overlay then carry their own C++ runtime), and `gcc-multilib` on Debian and
Ubuntu (32-bit test programs and the 32-bit Vulkan overlay).

Capstone and Keystone are downloaded and built automatically if your system
doesn't provide them. Without OpenSSL password-protected tables cannot be
saved, and trainers and releases cannot be signed or checked.

Reading a program you did not start from Wolf CE needs ptrace permission:
start the game from Wolf CE, set `kernel.yama.ptrace_scope=0`,
or give the programs the capability yourself
(`sudo setcap cap_sys_ptrace+ep wolfce cap_sys_ptrace+ep wolfce-cli`; setcap wants the capability before each file). Wolf CE never changes
these settings by itself; if a target can't be read, it explains why.
Running Wolf CE as root works too and is not advised: a table's scripts
would then run as root.
Inside a container (Distrobox, Toolbx, Docker) the `.deb`'s capability
needs the container to allow it (`--cap-add SYS_PTRACE`); without it the
programs do not start ("Operation not permitted").

A program with a capability ignores library paths relative to itself. The
`.deb` and the Arch package keep `libcecore` in the system library
directory, so they are not affected. For an install anywhere else
(`cmake --install build --prefix ~/.local`), configure with the library
directory written out before installing, or the two programs stop starting
once they carry the capability:

```bash
cmake -B build -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_RPATH="$HOME/.local/lib"
```

Installing again replaces the programs and removes the capability. The
portable app and the AppImage cannot carry it; use the other ways there.
