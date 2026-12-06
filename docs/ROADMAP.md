# Wolf CE: roadmap

What is planned, in the order it is likely to be done. Nothing here is a
promise or a date. What exists today is in [FEATURES.md](FEATURES.md), and
what was checked on which target in [COMPATIBILITY.md](COMPATIBILITY.md)
and [ENGINE_GAMES.md](ENGINE_GAMES.md).

## Next

- **Game engines on running games.** Unreal Engine 4.18 to 5.5, Unity (Mono
  and IL2CPP) and Godot 4.1 are read on running games, and so is one game
  of each engine read by its C++ class names (FromSoftware's, REDengine,
  Creation Engine, Source, id Tech, Decima). Open: Unreal 5.6 and later,
  and RE Engine objects on a running game and its other format versions.
- **Cyberpunk 2077.** Classes and fields come from its script files, and
  where the fields sit in memory from the running game's class records;
  its live objects and their fields are found on the running game (from
  2.2.8, in the CLI, the C++ class browser and the agents' tools; checked
  on the game).
- **Tables that follow a game update.** One table keeps a cheat's scripts
  for several game versions and the repair is offered when an update is
  seen. Open: a real game update to confirm it.
- **Emulators.** More consoles by their own memory maps and more cheat
  code formats. Open: commercial games, which are not run here.
- **Updates.** Wolf CE offers its own updates from 2.2.0, and from the
  release after 2.2.3 every release is signed and a copy installs only
  signed ones.
- **Shared tables.** A public list of tables that Wolf CE searches and
  downloads from, with a review of every table before it is listed. The
  window, the review and the list's checks are there from 2.2.6. Open:
  tables from other people.
- **Packages.** On the AUR since 6 December 2026: `wolf-ce-bin` (the
  release's own package) and `wolf-ce` (built from the release's source).

## Wanted, not started

- Reports from other desktops: the cheat keys are checked on GNOME (a real
  session), and on plain X11, Sway, KDE Plasma and Hyprland in containers;
  a key typed on a real KDE or Hyprland session is not.
- ARM64 Linux as a first-class host: the code is built and tested in an
  emulated machine, not on hardware.

## Not planned

- Anything that hides Wolf CE from a game or defeats an anti-cheat system.
  Online games and games with anti-cheat are out of scope.
- Windows or macOS versions. Cheat Engine serves those.
- A Flatpak. Flatpak gives every app its own process namespace, so a
  Flatpak Wolf CE could not see a game running outside it, and it cannot
  be given the permission to read another program's memory. The AppImage
  and the portable folder are the downloads that run everywhere.

## How to help

A report from a game is the most useful thing: which game, which engine,
what worked and what did not (the issue form asks for it). See
[CONTRIBUTING.md](../CONTRIBUTING.md).
