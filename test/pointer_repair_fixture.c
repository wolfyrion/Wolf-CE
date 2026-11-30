// A small "game" in two versions for test/pointer_repair_gate.py: health lives
// in a heap object two pointers below a static global, [[game+X]+0x20]+0x8.
// Version 2 (-DVERSION2) has more static data before the global, so X moves,
// as it does when a real game is updated. Prints the module offsets of the
// global and of the decoy, one per line.
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <unistd.h>

#ifndef PR_SET_PTRACER
#define PR_SET_PTRACER 0x59616d61
#endif

struct Stats { int64_t pad; int32_t health; };
struct Player { char pad[0x20]; struct Stats* stats; };

#ifdef VERSION2
void* volatile padding[512] = {(void*)1};     // new data in the update
#endif
struct Player* volatile player = (void*)1;   // in .data, not .bss
void* volatile decoy = (void*)1;             // another static pointer: its chain does not lead to health

static uintptr_t moduleBase(void) {
    FILE* maps = fopen("/proc/self/maps", "r");
    char line[512];
    unsigned long start = 0;
    if (maps && fgets(line, sizeof(line), maps)) sscanf(line, "%lx", &start);
    if (maps) fclose(maps);
    return start;
}

int main(void) {
    prctl(PR_SET_PTRACER, (unsigned long)-1, 0, 0, 0);
    struct Player* p = calloc(1, sizeof(*p));
    p->stats = calloc(1, sizeof(*p->stats));
    p->stats->health = 4242;
    player = p;
    struct Player* other = calloc(1, sizeof(*other));
    other->stats = calloc(1, sizeof(*other->stats));
    other->stats->health = 7;
    decoy = other;
    printf("%lx\n", (unsigned long)((uintptr_t)&player - moduleBase()));
    printf("%lx\n", (unsigned long)((uintptr_t)&decoy - moduleBase()));   /* second line: the other record's base */
    fflush(stdout);
    for (;;) pause();
}
