#!/bin/sh
# Run by tools/check-desktops.sh inside a fresh Arch container, with an
# installed Wolf CE at /inst: the cheat keys on Hyprland through its
# shortcuts portal (xdg-desktop-portal-hyprland). Hyprland needs a graphics
# card and refuses root, so it runs as a user, nested in a headless KWin on
# the host's render node. Hyprland then runs the overlay's key the way a
# "global" bind in its config does, and Wolf CE must react.
pacman -Sy --noconfirm --needed hyprland kwin xdg-desktop-portal xdg-desktop-portal-hyprland qt6-base qt6-svg qt6-wayland dbus ttf-dejavu mesa capstone elfutils libxkbcommon-x11 xcb-util-cursor >/tmp/pac.log 2>&1 || { echo "install FAILED"; tail -3 /tmp/pac.log; exit 1; }
useradd -m u
chmod 666 /dev/dri/* 2>/dev/null
# Copies without file capabilities (a container refuses to run those); KWin
# keeps its own name (its platform plugin checks it).
mkdir -p /tmp/kb; cp /usr/bin/kwin_wayland /tmp/kb/kwin_wayland; cp /usr/bin/Hyprland /tmp/Hyprland; chmod 755 /tmp/kb/kwin_wayland /tmp/Hyprland
cat > /tmp/as-user.sh <<'U'
export HOME=/home/u XDG_RUNTIME_DIR=/tmp/run-u LANG=C.UTF-8 PATH=/inst/bin:$PATH LD_LIBRARY_PATH=/inst/lib \
       XDG_DATA_DIRS=/inst/share:/usr/local/share:/usr/share
mkdir -p $XDG_RUNTIME_DIR $HOME/.config/WolfCE $HOME/.config/hypr; chmod 700 $XDG_RUNTIME_DIR
printf '[overlay]\ninGame=true\n[ui]\nsplash=false\n' > $HOME/.config/WolfCE/WolfCE.conf
echo 'hl.config({ misc = { disable_hyprland_logo = true } })' > $HOME/.config/hypr/hyprland.lua
eval "$(dbus-launch --sh-syntax)"
/tmp/kb/kwin_wayland --virtual --no-lockscreen --socket wayland-k >/tmp/kwin.log 2>&1 &
for i in 1 2 3 4 5 6 7 8 9 10; do [ -S $XDG_RUNTIME_DIR/wayland-k ] && break; sleep 1; done
[ -S $XDG_RUNTIME_DIR/wayland-k ] || { echo "kwin did not start"; tail -5 /tmp/kwin.log; exit 1; }
WAYLAND_DISPLAY=wayland-k /tmp/Hyprland >/tmp/hypr.log 2>&1 &
for i in 1 2 3 4 5 6 7 8 9 10 11 12; do
    S=$(ls $XDG_RUNTIME_DIR | grep '^wayland-[0-9]$' | head -1)
    export HYPRLAND_INSTANCE_SIGNATURE=$(ls $XDG_RUNTIME_DIR/hypr 2>/dev/null | head -1)
    [ -n "$S" ] && hyprctl version >/dev/null 2>&1 && break; sleep 1
done
[ -n "$S" ] || { echo "hyprland did not start"; grep -E "CRIT|ERR" /tmp/hypr.log | tail -5; exit 1; }
export WAYLAND_DISPLAY=$S XDG_CURRENT_DESKTOP=Hyprland XDG_SESSION_TYPE=wayland
echo "hyprland: $(hyprctl version | head -1 | cut -c1-60)"
dbus-update-activation-environment WAYLAND_DISPLAY XDG_CURRENT_DESKTOP XDG_SESSION_TYPE 2>/dev/null
/usr/lib/xdg-desktop-portal-hyprland >/tmp/xdph.log 2>&1 &
sleep 1
/usr/lib/xdg-desktop-portal -r >/tmp/xdp.log 2>&1 &
sleep 2
sleep 300 & T=$!
QT_QPA_PLATFORM=wayland wolfce --pid $T >/tmp/wolfce.log 2>&1 &
W=$!
sleep 10
conf() { grep -i '^collapsed' $HOME/.config/WolfCE/WolfCE.conf | tr -d '\r' | head -1; }
echo "shortcuts Hyprland knows: $(hyprctl globalshortcuts | grep -c key_ctrl_alt_shift); before: [$(conf)]"
name=$(hyprctl globalshortcuts | grep -o '[^ ]*key_ctrl_alt_shift_0' | head -1)
# Hyprland 0.57 and later take a Lua dispatcher; older ones "global NAME".
key() { hyprctl dispatch "hl.dsp.global(\"$name\")" 2>&1 | grep -q error && hyprctl dispatch global "$name" >/dev/null 2>&1; }
key; sleep 1.5; A=$(conf); echo "after Hyprland ran the overlay's key ($name): [$A]"
key; sleep 1.5; B=$(conf); echo "after the key again: [$B]"
kill -0 $W || { echo "DESKTOP_HYPRLAND FAILED: Wolf CE ended"; grep -v "^$" /tmp/wolfce.log | tail -5 | cut -c1-160; exit 1; }
[ "$A" = "collapsed=true" ] && [ "$B" = "collapsed=false" ] && { echo "DESKTOP_HYPRLAND OK"; exit 0; }
echo "DESKTOP_HYPRLAND FAILED"; hyprctl globalshortcuts | head -3; grep -v "^$" /tmp/wolfce.log | tail -5 | cut -c1-160; tail -5 /tmp/xdph.log | cut -c1-160; exit 1
U
su u -c "sh /tmp/as-user.sh"
