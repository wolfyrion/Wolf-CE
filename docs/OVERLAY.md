# In-game overlay

Wolf CE can show a small box in a corner of the game: the game's name, your
favourite cheats with their hotkeys (green when on, grey when off), the
values watched on the Game page (Watch on a value's card), for six seconds what
just changed, and the key that hides it.
Turn it on with "Show my cheats inside the game" on the Game page (Table
tools) or in Settings > Display. It is off by default. The corner, the
size and how many cheats are listed are chosen next to the switch.

There are two ways the box reaches a game. Wolf CE picks by itself: the
layer when the game has it, else the window.

## The window: any game with a window

For a game that Wolf CE did not start, the box is a small window of Wolf
CE's that belongs to the game's window (X11 and XWayland games, which is
every Proton game and most native ones):

- It sits in the chosen corner of the game's window, on whichever monitor
  that is, and follows the window when it is moved or resized. Its text
  scales with the window's height.
- The window manager keeps it right above the game: it is there whenever the
  game is visible, whichever program has the focus; a window that covers the
  game covers it too, and it is minimised and restored with the game.
- It is only as large as the box, takes no clicks and no keyboard focus, so
  the game's own title bar and edges stay free.
- A game in exclusive fullscreen may draw over it; start such a game through
  Wolf CE to get the layer below.
- A game without an X11 window (a native Wayland program) gets the box above
  all windows in a corner of the first screen, as before 2.1.1.

Checked on NieR:Automata under Proton in a window (GNOME, XWayland) with the
owner on 2026-11-28.

## The layer: games Wolf CE starts

Inside the game's own picture the box is drawn by a Vulkan layer, `libce_vulkan_overlay_layer.so`, which
Wolf CE adds to the games it starts itself:

- from Wolf CE (a game started with `--launch`), or
- from Steam, with the launch option `/path/to/wolf-ce --launch %command%`.

Games that use Vulkan get it: native Vulkan games, and Windows games under
Proton through DXVK (Direct3D 9 to 11) or VKD3D-Proton (Direct3D 12). OpenGL
games do not; for those the desktop overlay (Tools menu) still works on X11.

## How it works

- Wolf CE writes the text to `$XDG_RUNTIME_DIR/wolfce-overlay.txt` when it
  changes and every 10 seconds; the layer reads it again when it changes and
  ignores it once it is 30 seconds old, so a stopped Wolf CE leaves nothing on
  screen. Closing Wolf CE or turning the overlay off removes the file.
- The layer adds transfer-destination use to the game's swapchain (only when
  the surface allows it). Just before each present it copies the box, drawn on
  the CPU in Wolf CE's own 5x7 font, into the frame on the presenting queue,
  after the game's rendering and before the compositor sees it. Nothing
  outside the box changes, and no shader or pipeline is involved.
- Swapchain formats with 8-bit or 10-bit color (BGRA8, RGBA8, A2B10G10R10,
  A2R10G10B10) are drawn; for others (HDR float formats) the layer stays out
  of the way.
- The layer carries its own C++ runtime and exports only its Vulkan entry
  points, so it does not clash with the game's libraries.
- A 32-bit build of the layer (`libce_vulkan_overlay_layer32.so`) is made
  when the compiler can build 32-bit code. Wolf CE writes two manifests with
  the same layer name, marked `library_arch` 64 and 32, so each Vulkan
  loader loads the library of its own bitness: a 32-bit game gets the 32-bit
  layer.

## What it shows

The game's name; your favourite cheats, each with its hotkey, as
`[Ctrl+Alt+Shift+1] God mode` (with no favourites, the cheats that are on); the
values watched on the Game page; for six seconds what just changed ("God Mode
ON", "Echoes: done", a preset's name); and a last line with the key that
hides the box completely and brings it back
(Ctrl+Alt+Shift+0). How many cheats are listed is chosen on the Game page. The
Game page also says whether the attached game has the layer and copies the
Steam launch option.

A cheat that is starred gets a free key by itself (Ctrl+Alt+Shift+1 to 9,
then Ctrl+Shift+F1 to F12); "Hotkey..." on its card changes it. Three keys
held at once are hard to press by accident and collide with no other
program; Settings > Hotkeys > Cheat keys offers Ctrl+Shift+0 to 9 (the
default before 2.1.7) and Ctrl+F1 to F10 instead, and keys Wolf CE gave
before move to the chosen ones by themselves. The keys are taken from the
desktop only while a game is open: without one they stay with your other
programs. The keys work
while the game has the focus: on X11 by a key grab, on Wayland through the
desktop's global shortcuts, which ask you once per key.

Which desktop does what, and how it was checked:

| Desktop | How the keys reach Wolf CE | Checked |
|---|---|---|
| GNOME (Wayland) | the desktop's global shortcuts, one question | on the maintainer's PC |
| Any X11 desktop or window manager | a key grab, no question | in a container (Openbox), `tools/check-desktops.sh` |
| Sway and other desktops without a shortcuts service | keys bound in the desktop's config to `wolfce --press` | in a container (Sway 1.12), `tools/check-desktops.sh` |
| KDE Plasma 6 | the same global shortcuts service as GNOME: KDE asks once, then the keys are in System Settings > Shortcuts | in a container (KWin 6.8, KDE's shortcuts portal), `tools/check-desktops.sh`: KDE's shortcut service runs the key, Wolf CE reacts |
| Hyprland | the same global shortcuts service: the keys are listed by `hyprctl globalshortcuts` as `wolfce:key_...`; bind a key to one in your config (`global` dispatcher) | in a container (Hyprland 0.57), `tools/check-desktops.sh`: Hyprland runs the key, Wolf CE reacts |

A desktop that has no such service (Sway and other wlroots desktops
without the shortcuts portal) cannot give keys to a program. There you bind
the keys in the desktop's own settings to `wolfce --press <keys>` (since
2.1.8), which runs that hotkey in the running Wolf CE without showing its
window. In Sway's config, for example:

```
bindsym Ctrl+Alt+Shift+1 exec wolfce --press Ctrl+Alt+Shift+1
bindsym Ctrl+Alt+Shift+0 exec wolfce --press Ctrl+Alt+Shift+0
```

On GNOME that question is the "Add Keyboard Shortcuts" window. GNOME asks
about every shortcut that was not in the last list a program asked for, so
Wolf CE always asks for the same list in one request: the ten cheat keys,
whatever number of cheats is starred, and every other key you allowed
before. Each shortcut is named after its key, not after a cheat, so another
table or another starred cheat does not bring the question back. It comes
once after installing 2.1.5 (the names changed), once after 2.1.7 (the
default keys changed) or after choosing other cheat keys, and otherwise only
for a key combination you use for the first time. While a hotkey is in use, the keys
on the list go to Wolf CE and not to the game; Settings > Hotkeys shows the
list, and "Forget the other keys" cuts it back to the ten.

The desktop keeps one list per program name. Since 2.1.6 Wolf CE gives its
own name ("wolfce") before it asks, so the list is the same whether it was
started from its icon, from a terminal or as a game's launch command in
Steam. That needs xdg-desktop-portal 1.20 or newer and Wolf CE's desktop
entry installed (the packages and `cmake --install` put it there); without
them, and in 2.1.5, start Wolf CE from its icon, or the desktop files it
under the name of the program that started it and asks again.

A line that starts with `+` or `-` is a cheat with a hotkey that is on or
off: drawn green or grey, without the mark.

The text file may start with a line that places the box and steps its size:
`@top-center` (the default), `@top-left`, `@top-right`, `@bottom-left`,
`@bottom-right`, optionally followed by ` -1` (small) or ` +1` (large).
Wolf CE writes it from the corner and size chosen on the Game page.

## Checking it

`WOLFCE_OVERLAY_LOG=/path/log.txt` makes the layer note each swapchain and
the first drawn frame; `WOLFCE_OVERLAY_DUMP=/path/frame.ppm` also copies the
60th frame (overlay included) back into a file. Both are for diagnosis only.

Checked in Bloodborne on the Lantern engine (native, linked against the
loader, 2560x1440) on 2026-11-28, after the `-Bsymbolic` fix. Checked on an NVIDIA RTX 4090 with `vkcube` (RGBA8 on Wayland, BGRA8 on
XWayland), both directly and started by `wolfce --launch` with the overlay
on. Not yet checked: a game under Proton (the layer and the text file must be
visible inside Steam's runtime container), drawing in a real 32-bit game (the
32-bit layer is checked to load through the 32-bit loader, with a probe), and
AMD or Intel drivers.
