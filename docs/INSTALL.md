# Installing Wolf CE

Every [release](https://github.com/wolfyrion/Wolf-CE/releases) has four
downloads, each with its `.sha256`:

| File | For |
| --- | --- |
| `WolfCE-<version>-x86_64-portable.tar.gz` | Any distribution with glibc 2.35 or newer (Ubuntu 22.04+, Debian 12+): unpack anywhere and run `./wolf-ce` |
| `WolfCE-<version>-x86_64.AppImage` | The same distributions: one file, `chmod +x` and run |
| `wolf-ce-<version>-1-x86_64.pkg.tar.zst` | Arch Linux, CachyOS, EndeavourOS, Manjaro: `sudo pacman -U` it |
| `wolfce_<version>_amd64.deb` | Ubuntu 24.04+, Debian 13, Linux Mint 22+: `sudo apt install ./` it |

**Checking a download.** Each `.sha256` also has a `.sha256.sig`: the
publisher's Ed25519 signature of it, by the key
`8b8ca8922cde5f4788e813b31f5bcdafab84c4277c32e68c95531c37483b228b`
(`packaging/release-key.pub` in the source). Wolf CE's own updater and the
AUR's `wolf-ce-bin` take a release only with that signature. By hand, with
the files in one folder:

```bash
sha256sum -c WolfCE-<version>-x86_64.AppImage.sha256
wolfce-cli release-verify 8b8ca8922cde5f4788e813b31f5bcdafab84c4277c32e68c95531c37483b228b WolfCE-<version>-x86_64.AppImage.sha256
```

or without Wolf CE, with OpenSSL 3 (the signed bytes are the line
`wolfce-release 1` followed by the checksum file):

```bash
f=WolfCE-<version>-x86_64.AppImage.sha256
printf '302A300506032B6570032100%s' 8B8CA8922CDE5F4788E813B31F5BCDAFAB84C4277C32E68C95531C37483B228B | basenc --base16 -d | openssl pkey -pubin -inform DER -out wolfce-release.pem
{ printf 'wolfce-release 1\n'; cat "$f"; } > signed.txt; tr -d '\n' < "$f.sig" | tr a-f A-F | basenc --base16 -d > signature.bin
openssl pkeyutl -verify -pubin -inkey wolfce-release.pem -rawin -in signed.txt -sigfile signature.bin
```

**Steam Deck.** Use the portable build; SteamOS's system is read-only,
so nothing needs installing:

1. In Desktop Mode, unpack `WolfCE-<version>-x86_64-portable.tar.gz` into
   a folder of your own, for example `~/Applications/WolfCE`. Run
   `ldd --version` in Konsole first: the portable build needs glibc 2.35
   or newer.
2. Steam, the game's Properties > Launch Options:
   `/home/deck/Applications/WolfCE/wolf-ce --launch %command%`. Wolf CE
   then starts the game as its child, so it can read it without any
   permission setting, and attaches once the game has loaded.
3. Once, in Desktop Mode: start the game from Steam, open its table in
   Wolf CE (File > Open) and turn a cheat on. From then on Wolf CE loads
   that table by itself whenever the game starts.
4. In Game Mode Wolf CE shows its Steam Deck view by itself. Turn on
   Settings > Gamepad (the cheats with the controller): hold the View
   button and press A, B, X, Y, the D-pad or a bumper for cheat 1 to 10,
   Start for all off, R3 (the right stick pressed in) to show or hide the
   in-game overlay. With "Show my cheats inside the game" on, the overlay
   is drawn into the game's picture (Vulkan games, and Windows games under
   Proton through DXVK or VKD3D-Proton).

Checked on 3 December 2026 with gamescope 3.17 (its Steam Deck display
scripts) running `wolf-ce --launch` in a container: Wolf CE attached to the
game and drew the overlay inside its frames. Not yet on a Steam Deck itself.

**Portable build (any 64-bit Intel or AMD CPU).** Unpack
`WolfCE-<version>-x86_64-portable.tar.gz` and run `./wolf-ce`, or run the
AppImage. It needs a distribution with glibc 2.35 or newer (Ubuntu 22.04+,
Linux Mint 21+, Debian 12+, Fedora 36+, Arch, CachyOS): since 2.2.23 it is
built on Ubuntu 22.04, with Qt 6.8 and gcc 13's C++ library inside (used
only where the system's is older). The 2.2.23 AppImage was started with no
network in plain containers of Ubuntu 22.04, Debian 12 and Fedora 36 with
only a desktop's libraries added (`packaging/check-appimage-base.sh`). It uses the libraries every desktop has and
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

**Arch Linux, CachyOS, EndeavourOS, Manjaro:** from the AUR, with your
AUR helper:

```bash
yay -S wolf-ce-bin    # the release's own package, as built and tested
yay -S wolf-ce        # or built on your machine from the release's source
```

and updates come with `yay -Syu`. Without an AUR helper, pacman takes the
release's package straight from the release page:

```bash
sudo pacman -U https://github.com/wolfyrion/Wolf-CE/releases/download/v<version>/wolf-ce-<version>-1-x86_64.pkg.tar.zst
```

or build the checked-out commit with `cd packaging/arch && makepkg -si`.
To read games you did not start from Wolf CE, give it the ptrace
capability once (the "Grant access" button Wolf CE shows when it cannot
read a game does this, or `sudo setcap cap_sys_ptrace+ep /usr/bin/wolfce
cap_sys_ptrace+ep /usr/bin/wolfce-cli`). An update of any of these
packages keeps it: a pacman hook gives it back to the programs that had it.

**From source** you need a C++23 compiler (GCC 13 or newer) and Qt 6.4 or newer:

```bash
cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build
cmake --install build --prefix ~/.local    # adds Wolf CE to your app menu
```

A copy installed this way comes before a package's in PATH and in the app
menu. To move to a package (the AUR's, the `.deb`) remove it first, in the
folder it was built in; your settings and tables stay:

```bash
xargs rm -v < build/install_manifest.txt
```

Wolf CE tells you when an older copy started although a package holds a
newer one.

Wolf CE's regression suite passes alike on Linux 5.15 (Ubuntu 22.04),
6.1 (Debian 12), 6.6 and 7.3 (checked on 3 December 2026), so an older
kernel is no reason for it not to work.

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
A crash report made on musl has no list of the stack (musl has no
`backtrace`); the rest of the report is the same.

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
