#!/bin/sh
# Run by tools/check-desktops.sh inside a fresh Arch container, with an
# installed Wolf CE at /inst: Wolf CE under Sway, which has no service that
# gives keys to programs. "wolfce --press" must run the overlay's key, also
# from a key bound in Sway's own config (pressed with wtype).
pacman -Sy --noconfirm --needed qt6-base qt6-svg qt6-wayland sway wtype dbus ttf-dejavu capstone elfutils xorg-xwayland libxkbcommon-x11 xcb-util-cursor >/dev/null 2>&1 || { echo "install FAILED"; exit 1; }
export HOME=/root XDG_RUNTIME_DIR=/tmp/run LANG=C.UTF-8 PATH=/inst/bin:$PATH LD_LIBRARY_PATH=/inst/lib
mkdir -p $XDG_RUNTIME_DIR $HOME/.config/WolfCE $HOME/.config/sway; chmod 700 $XDG_RUNTIME_DIR
printf '[overlay]\ninGame=true\n[ui]\nsplash=false\n' > $HOME/.config/WolfCE/WolfCE.conf
cat > $HOME/.config/sway/config <<'S'
bindsym Ctrl+Mod1+Shift+0 exec wolfce --press Ctrl+Alt+Shift+0
S
eval "$(dbus-launch --sh-syntax)"
export WLR_BACKENDS=headless WLR_LIBINPUT_NO_DEVICES=1 WLR_RENDERER=pixman LIBSEAT_BACKEND=noop
cp /usr/bin/sway /tmp/sway-plain && /tmp/sway-plain >/tmp/sway.log 2>&1 &
for i in 1 2 3 4 5 6 7 8 9 10; do S=$(ls $XDG_RUNTIME_DIR/wayland-* 2>/dev/null | grep -v lock | head -1); [ -n "$S" ] && break; sleep 1; done
[ -z "$S" ] && { echo "sway did not start"; tail -5 /tmp/sway.log; exit 1; }
export WAYLAND_DISPLAY=$(basename $S) SWAYSOCK=$(ls $XDG_RUNTIME_DIR/sway-ipc.* | head -1)
echo "sway: $(swaymsg -t get_version | grep -o '"human_readable": "[^"]*"')"
sleep 300 & T=$!
QT_QPA_PLATFORM=wayland wolfce --pid $T >/tmp/wolfce.log 2>&1 &
W=$!
sleep 8
conf() { grep -i '^collapsed' $HOME/.config/WolfCE/WolfCE.conf | tr -d '\r' | head -1; }
echo "wolfce windows in sway: $(swaymsg -t get_tree | grep -c '"app_id": "wolfce"\|"app_id": "io.github') ; before: [$(conf)]"
wolfce --press Ctrl+Alt+Shift+0; echo "press rc=$?"; sleep 1.5
A=$(conf); echo "after wolfce --press: [$A]"
wtype -M ctrl -M alt -M shift -k 0 -m shift -m alt -m ctrl; sleep 2
B=$(conf); echo "after the key bound in sway's config: [$B]"
kill -0 $W || { echo "DESKTOP_SWAY FAILED: Wolf CE ended"; exit 1; }
[ "$A" = "collapsed=true" ] && [ "$B" = "collapsed=false" ] && { echo "DESKTOP_SWAY OK"; exit 0; }
echo "DESKTOP_SWAY FAILED"; grep -v "^$" /tmp/wolfce.log | tail -6 | cut -c1-160; exit 1
