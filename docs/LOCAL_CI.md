# CI on your PC

Wolf CE's tests run on the developer's PC, not on GitHub's machines.
`tools/ci-local.sh` runs the GitHub workflows in `.github/workflows` with
[act](https://github.com/nektos/act), each job in a new rootless Podman
container from the same Ubuntu 24.04 that GitHub uses. GitHub keeps the code
and the releases; on GitHub the workflows only run when started by hand
(Actions, then Run workflow).

## Setup (once)

```bash
sudo pacman -S podman act github-cli    # Arch; other systems: their packages
gh auth login                           # only needed to publish releases
tools/ci-local.sh doctor                # says what is still missing
```

Rootless Podman needs a range of subordinate user IDs. Most systems add it
when the user is created; `doctor` says when one is missing, and then:

```bash
sudo usermod --add-subuids 100000-165535 --add-subgids 100000-165535 "$USER"
podman system migrate
```

For the guest jobs (RISC-V, s390x, POWER, ARM and x32 kernels in QEMU) to run
at full speed, be in the `kvm` group (`sudo usermod -aG kvm "$USER"`, then
log in again). Without it they still run, slower.

The first full run downloads the job image (about 2.5 GB) and each job's
packages; later runs reuse the image and the caches in `~/.cache/wolfce-ci`.

## Everyday use

| Command | What it does | Time on 32 threads |
| --- | --- | --- |
| `tools/ci-local.sh quick` | build and the unit tests on this system, in `build-ci/` | a few minutes |
| `tools/ci-local.sh full` | every job of `build.yml` in containers | about 15 to 25 minutes (first run: 30 to 45) |
| `tools/ci-local.sh job sanitizers fuzz` | only the jobs named (`tools/ci-local.sh list` shows them) | depends |
| `tools/ci-local.sh install-hook` | run `quick` before every `git push` (skip once: `git push --no-verify`) | |

Only one run with containers goes at a time: a second `full`, `job` or
`release` (or the weekly timer starting while you run one) waits for the
first to finish, since two runs would share the Podman service and the
containers' names.

Each run ends with one line per job (PASSED or FAILED, with the failed step)
and the path of its full log in `~/.cache/wolfce-ci/logs/`. Uncommitted
changes are included, so a change can be checked before it is committed.

Your games and the desktop come first: the containers run under `nice` and
idle I/O priority, and a few jobs run at once (`WOLFCE_CI_JOBS`, by default
one per 8 CPUs and 12 GB of memory, at most 6).

## Releases

```bash
# bump the version, CHANGELOG.md section, metainfo <release>; commit; git push
tools/ci-local.sh release v1.2.2
```

`release` checks that the tree is clean, that the tag is the version in
`CMakeLists.txt` and that the commit is on `origin/main`. Then it runs
`release.yml`: every compatibility job, the trainer runner built on Ubuntu
22.04, the `.deb`, the AppImage, the portable app (the AppImage's files as a
folder, `WolfCE-<v>-x86_64-portable.tar.gz`), the Arch Linux package (built
by makepkg in an `archlinux:base-devel` container, then installed with
pacman and started) and the checksums. It checks the checksums,
lists the files and asks before it uploads them with `gh`, which creates the
tag and the release on GitHub. `--yes` skips the question. The files stay in
`~/.cache/wolfce-ci/release-<tag>/`.

## Signed releases

A release's packages each have a `.sha256` file, which Wolf CE checks
before it installs an update. A signature on that file says who published
it. To turn it on, once:

```bash
build/wolfce-cli trainer-key new ~/.config/WolfCE/release.key   # the secret key: keep it, back it up, never commit it
build/wolfce-cli release-key ~/.config/WolfCE/release.key > packaging/release-key.pub
git add packaging/release-key.pub    # the public key: every build from this tree now wants its signature
```

From then on `tools/ci-local.sh release` signs the four checksum files with
the key (`WOLFCE_RELEASE_KEY_FILE` names another place for it), checks the
signatures against `packaging/release-key.pub`, and uploads a `.sha256.sig`
beside each. A copy of Wolf CE built with the key installs an update only
when its checksum file carries that signature and names the package; a
copy built before the key existed goes on checking the SHA-256 alone.
`wolfce-cli release-key` says what a build wants, and
`wolfce-cli release-verify <public key> <file.sha256>` checks a download by
hand.

A copy built with the key says so in the update window: an unsigned
release is shown with its notes and "not signed", without an Install
button, so nothing is downloaded.

Changing keys: `packaging/release-key.pub` may list up to 16 keys, one per
line (`#` lines are notes), and a release signed by any of them is
installed. Add the new key's line beside the old one and go on signing
with the old key for a release or two, so the copies people update to know
both. Then sign with the new key (`WOLFCE_RELEASE_KEY_FILE` names it) and
later remove the old line. A copy that only knows the old key cannot take
a release signed with the new one: it says the signature is not the
publisher's, and its user downloads the new version by hand.

The AUR's `wolf-ce-bin` (`tools/aur-prepare.sh` fills in the keys of
`packaging/release-key.pub`) checks the same signature with OpenSSL before
it installs the release's Arch package, and refuses it without one
(`tools/check-aur.sh` tries a changed signature).

Losing the key means no signed release can follow: installed copies would
refuse every update and their users would have to download by hand. Keep a
copy of it off this PC, and check the copy once:

```bash
gpg --symmetric --output wolfce-release.key.gpg ~/.config/WolfCE/release.key   # a passphrase you keep elsewhere
cp wolfce-release.key.gpg /run/media/$USER/<USB stick>/                      # and/or a password manager's file attachment
gpg --decrypt wolfce-release.key.gpg > /tmp/k && wolfce-cli release-key /tmp/k; shred -u /tmp/k
```

The last line must print the key of `packaging/release-key.pub`.

## What runs where

- The jobs are privileged inside your own rootless Podman: they get ptrace,
  KVM and Podman in Podman, but they run as you, in their own PID namespace.
  They cannot see or touch your processes, games, Steam or Wine prefixes, and
  nothing is installed on your system.
- Two things need GitHub's machines and are skipped locally: the native
  ARM64 job (`arm64-frontends`, a real ARM64 runner; the ARM64 syscall job runs
  locally in QEMU) and the Snap check (snapd needs systemd in the container).
  Start `build` by hand on GitHub to run them.
- Pull requests: in the public repository each pull request gets the whole
  `build` workflow on GitHub's runners (a pull request from a fork gets a
  read-only token and no secrets). In a private copy of the repository
  every job is skipped on a pull request, so no Actions minutes are spent.
- A step that only makes sense in one place says so: `if: ${{ env.ACT }}`
  runs only locally (act sets `ACT`), `if: ${{ !env.ACT }}` only on GitHub.

## Weekly unattended check

`tools/weekly-ci.sh` clones `main` from GitHub into
`~/.cache/wolfce-ci/weekly/src` (never the working tree in use) and runs, at
the lowest CPU and disk priority, every CI job (`ci-local.sh full`, two jobs at
once), each fuzz harness for five minutes, and the console emulator gate
(`tools/check-emulators.sh`). Each run leaves `summary.txt`, the logs and any
new fuzz crash inputs in `~/.cache/wolfce-ci/weekly/<date>/`; the last four
runs are kept, and a desktop notification gives the result. It keeps its own
act caches (`~/.cache/wolfce-ci/weekly/ci`): CMake refuses build folders that
the working tree's runs cached for another path.

```bash
tools/weekly-ci.sh install     # systemd user timer: Sundays 04:00, or at the next start
tools/weekly-ci.sh last        # the last run's summary
tools/weekly-ci.sh run         # now
tools/weekly-ci.sh uninstall
```

## ARM64 without ARM64 hardware

`tools/arm64-vm-frontends.sh` runs the `arm64-frontends` job of
`arm64-compatibility.yml` on this PC: an Ubuntu 24.04 ARM64 cloud image
(checksum verified) boots under QEMU in a throwaway Podman container, builds
Wolf CE natively and runs the same GUI, CLI and Lua gates (GUI debugger and
app, leader exit, code writes, memory image, native calls, frontend targets).
It is software emulation, so it takes about 1.5 hours with 12 CPUs; the
evidence lands in `~/.cache/wolfce-ci/arm64-vm/out`. Settings:
`WOLFCE_ARM64_VM_CPUS`, `WOLFCE_ARM64_VM_MEM`, `WOLFCE_ARM64_VM_TIMEOUT`.
First passed on 24 November 2026.

## When a job fails

- Read the failed step in the summary, then its output in the log
  (`grep -n "❌" ~/.cache/wolfce-ci/logs/<run>.log`).
- Rerun just that job: `tools/ci-local.sh job <name>`. One entry of a
  matrix job: `ACT_MATRIX=isa:armhf tools/ci-local.sh job isa-guest`; a
  job of `release.yml` needs its tag: `RELEASE_TAG=vX.Y.Z tools/ci-local.sh
  job appimage-base`.
- A job that passes on GitHub but not here, or the other way round, usually
  depends on the kernel: your PC runs its own kernel under the containers,
  while GitHub runs Ubuntu's.
