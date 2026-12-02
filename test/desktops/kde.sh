#!/bin/sh
# Run by tools/check-desktops.sh inside a fresh Arch container, with an
# installed Wolf CE at /inst: the cheat keys on KDE Plasma's compositor
# (KWin, headless on the host's render node) through KDE's shortcuts portal.
# The keys are written to KDE's settings first, as after the user allowed
# them in KDE's dialog once; then KDE's shortcut service runs the overlay's
# key and Wolf CE must react. A key pressed on a keyboard reaches the same
# service in KWin itself; that part is KDE's and is not pressed here.
pacman -Sy --noconfirm --needed kwin kglobalacceld xdg-desktop-portal xdg-desktop-portal-kde qt6-tools qt6-svg qt6-wayland dbus ttf-dejavu mesa capstone elfutils libxkbcommon-x11 xcb-util-cursor >/tmp/pac.log 2>&1 || { echo "install FAILED"; tail -3 /tmp/pac.log; exit 1; }
export HOME=/root XDG_RUNTIME_DIR=/tmp/run LANG=C.UTF-8 PATH=/inst/bin:$PATH LD_LIBRARY_PATH=/inst/lib \
       XDG_CURRENT_DESKTOP=KDE XDG_SESSION_TYPE=wayland XDG_DATA_DIRS=/inst/share:/usr/local/share:/usr/share
mkdir -p $XDG_RUNTIME_DIR $HOME/.config/WolfCE; chmod 700 $XDG_RUNTIME_DIR
printf '[overlay]\ninGame=true\n[ui]\nsplash=false\n' > $HOME/.config/WolfCE/WolfCE.conf
# Wolf CE's keys as KDE stores them once allowed (component = the app ID).
{ echo '[wolfce]'; echo '_k_friendly_name=Wolf CE'
  for k in 0 1 2 3 4 5 6 7 8 9; do echo "key_ctrl_alt_shift_$k=Ctrl+Alt+Shift+$k,Ctrl+Alt+Shift+$k,Wolf CE key $k"; done
} > $HOME/.config/kglobalshortcutsrc
eval "$(dbus-launch --sh-syntax)"
# A copy of KWin without its file capability (a container refuses to run it),
# under its own name (its platform plugin checks the name).
mkdir -p /tmp/kb; cp /usr/bin/kwin_wayland /tmp/kb/kwin_wayland
QT_FORCE_STDERR_LOGGING=1 /tmp/kb/kwin_wayland --virtual --no-lockscreen --socket wayland-k >/tmp/kwin.log 2>&1 &
for i in 1 2 3 4 5 6 7 8 9 10; do [ -S $XDG_RUNTIME_DIR/wayland-k ] && break; sleep 1; done
[ -S $XDG_RUNTIME_DIR/wayland-k ] || { echo "kwin did not start"; tail -5 /tmp/kwin.log; exit 1; }
export WAYLAND_DISPLAY=wayland-k
echo "kwin: $(pacman -Q kwin)"
/usr/lib/kglobalacceld >/tmp/kga.log 2>&1 &
sleep 1
/usr/lib/xdg-desktop-portal-kde >/tmp/xdpk.log 2>&1 &
sleep 1
/usr/lib/xdg-desktop-portal -r >/tmp/xdp.log 2>&1 &
sleep 2
sleep 300 & T=$!
QT_QPA_PLATFORM=wayland wolfce --pid $T >/tmp/wolfce.log 2>&1 &
W=$!
sleep 10
conf() { grep -i '^collapsed' $HOME/.config/WolfCE/WolfCE.conf | tr -d '\r' | head -1; }
key() { qdbus6 org.kde.kglobalaccel /component/wolfce org.kde.kglobalaccel.Component.invokeShortcut key_ctrl_alt_shift_0; }
echo "Wolf CE in KDE's shortcut list: $(qdbus6 --literal org.kde.kglobalaccel /kglobalaccel org.kde.KGlobalAccel.allComponents | grep -c /component/wolfce); before: [$(conf)]"
key; sleep 1.5; A=$(conf); echo "after KDE ran the overlay's key: [$A]"
key; sleep 1.5; B=$(conf); echo "after the key again: [$B]"
kill -0 $W || { echo "DESKTOP_KDE FAILED: Wolf CE ended"; exit 1; }
[ "$A" = "collapsed=true" ] && [ "$B" = "collapsed=false" ] && { echo "DESKTOP_KDE OK"; exit 0; }
echo "DESKTOP_KDE FAILED"; grep -v "^$" /tmp/wolfce.log | tail -6 | cut -c1-160; grep -v PipeWire /tmp/xdpk.log | tail -4 | cut -c1-160; exit 1
