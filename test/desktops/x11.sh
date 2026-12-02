#!/bin/sh
# Run by tools/check-desktops.sh inside a fresh Arch container, with an
# installed Wolf CE at /inst: the cheat keys on plain X11 (Xvfb and Openbox).
# The overlay's key is pressed from outside while another program is
# attached; Wolf CE writes "collapsed" to its settings file when it reacts.
pacman -Sy --noconfirm --needed qt6-base qt6-svg xorg-server-xvfb openbox xdotool xorg-xprop dbus libxkbcommon-x11 xcb-util-cursor ttf-dejavu capstone elfutils qt6-wayland >/dev/null 2>&1 || { echo "install FAILED"; exit 1; }
export HOME=/root XDG_RUNTIME_DIR=/tmp/run LANG=C.UTF-8 PATH=/inst/bin:$PATH LD_LIBRARY_PATH=/inst/lib
mkdir -p $XDG_RUNTIME_DIR $HOME/.config/WolfCE; chmod 700 $XDG_RUNTIME_DIR
printf '[overlay]\ninGame=true\n[ui]\nsplash=false\n' > $HOME/.config/WolfCE/WolfCE.conf
Xvfb :99 -screen 0 1280x800x24 >/dev/null 2>&1 &
sleep 1; export DISPLAY=:99
eval "$(dbus-launch --sh-syntax)"
openbox >/dev/null 2>&1 &
ldd /inst/bin/wolfce | grep "not found" | head -5
sleep 300 & T=$!
QT_QPA_PLATFORM=xcb wolfce --pid $T >/tmp/wolfce.log 2>&1 &
W=$!
sleep 7
conf() { grep -i '^collapsed' $HOME/.config/WolfCE/WolfCE.conf | tr -d '\r' | head -1; }
echo "windows: $(xdotool search --name 'Wolf CE' 2>/dev/null | wc -l); before: [$(conf)]"
xdotool key ctrl+alt+shift+0; sleep 1.5
A=$(conf); echo "after the key from X11: [$A]"
xdotool key ctrl+alt+shift+0; sleep 1.5
B=$(conf); echo "after the key again: [$B]"
wolfce --press Ctrl+Alt+Shift+0; echo "press rc=$?"; sleep 1.5
C=$(conf); echo "after wolfce --press: [$C]"
kill -0 $W || { echo "DESKTOP_X11 FAILED: Wolf CE ended"; exit 1; }
[ "$A" = "collapsed=true" ] && [ "$B" = "collapsed=false" ] && [ "$C" = "collapsed=true" ] && { echo "DESKTOP_X11 OK"; exit 0; }
echo "DESKTOP_X11 FAILED"; grep -v "^$" /tmp/wolfce.log | tail -6 | cut -c1-160; exit 1
