// A stand-in native Unity game: loads the fake GameAssembly.so given as
// argv[1], says READY and keeps a thread running outside system calls, as
// a game's main loop does (Wolf CE calls functions on such a thread).
#include <dlfcn.h>
#include <stdatomic.h>
#include <stdio.h>

_Atomic unsigned long fake_game_frames;

int main(int argc, char** argv) {
    if (argc < 2 || !dlopen(argv[1], RTLD_NOW | RTLD_GLOBAL)) return 1;
    printf("READY\n");
    fflush(stdout);
    for (;;) {
        for (volatile int i = 0; i < 100000; ++i) {}
        atomic_fetch_add(&fake_game_frames, 1);
    }
}
