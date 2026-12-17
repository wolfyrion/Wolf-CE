# Sourced by the AppImage's AppRun and the portable app's wolf-ce script, with
# APPDIR set. Wolf CE is built on the oldest supported Ubuntu with a newer
# compiler, whose C++ library (libstdc++) is in usr/optional/libstdc++. It is
# used only when the system's is older: a newer system keeps its own, which its
# graphics drivers may need. Programs Wolf CE starts (games) do not get it.
wolfce_cxx_dir="$APPDIR/usr/optional/libstdc++"
if [ -f "$wolfce_cxx_dir/version" ]; then
    wolfce_cxx_bundled="$(cat "$wolfce_cxx_dir/version")"
    wolfce_cxx_system=""
    for wolfce_cxx_lib in $( (/sbin/ldconfig -p 2>/dev/null || ldconfig -p 2>/dev/null) |
                             sed -n 's/^[[:space:]]*libstdc++\.so\.6 (libc6,x86-64[^)]*) => //p') \
                          /usr/lib/x86_64-linux-gnu/libstdc++.so.6 /usr/lib64/libstdc++.so.6 /usr/lib/libstdc++.so.6; do
        [ -e "$wolfce_cxx_lib" ] || continue
        wolfce_cxx_system="$(basename "$(readlink -f "$wolfce_cxx_lib")")"
        wolfce_cxx_system="${wolfce_cxx_system#libstdc++.so.}"
        break
    done
    # The newer of the two, by version order (6.0.30 < 6.0.32 < 6.0.34).
    if [ -z "$wolfce_cxx_system" ] ||
       [ "$(printf '%s\n%s\n' "$wolfce_cxx_system" "$wolfce_cxx_bundled" | sort -V | tail -n 1)" != "$wolfce_cxx_system" ]; then
        export WOLFCE_BUNDLED_LIBSTDCXX="$wolfce_cxx_dir"
        export LD_LIBRARY_PATH="$wolfce_cxx_dir${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
    fi
    unset wolfce_cxx_bundled wolfce_cxx_system wolfce_cxx_lib
fi
unset wolfce_cxx_dir
