// A test game for test/trainer_gate.py: health that its own code lowers, and
// ammo behind a pointer. Lets any process read it (PR_SET_PTRACER).
#include <stdio.h>
#include <stdlib.h>
#include <sys/prctl.h>
#include <unistd.h>
struct Player { int pad[3]; int ammo; };
volatile int health = 100;
struct Player* volatile player;
__attribute__((noinline)) void hurt(void) { health = health - 1; }
int main(void) {
    prctl(PR_SET_PTRACER, (unsigned long)-1, 0, 0, 0);
    player = calloc(1, sizeof *player);
    player->ammo = 30;
    printf("%p %p %p\n", (void*)&health, (void*)&player, (void*)hurt);
    fflush(stdout);
    for (;;) { hurt(); usleep(20000); }
}
