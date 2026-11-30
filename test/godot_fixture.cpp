// The Godot 4 fixture process for test/godot_gate.py (see
// godot_fixture.hpp). It prints "READY <player ObjectID>", then a line each
// time the script variable "health" changes, so the gate can check a write
// through the address the reader gives.
#include "godot_fixture.hpp"

#include <chrono>
#include <cstring>
#include <thread>

// godot_fixture [--godot3 | --godot45]
int main(int argc, char** argv) {
    g_godot45 = argc > 1 && !std::strcmp(argv[1], "--godot45");
    const FakeGodotGame game = buildFakeGodotGame(argc > 1 && !std::strcmp(argv[1], "--godot3"));
    CharacterBody3D* player = game.player;
    Variant* members = game.members;
    printf("READY %llu\n", (unsigned long long)player->instanceId);
    fflush(stdout);
    volatile uint64_t* health = &members[0].data[0];
    uint64_t last = *health;
    for (int i = 0; i < 6000; ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
        if (*health != last) {
            last = *health;
            printf("health %llu\n", (unsigned long long)last);
            fflush(stdout);
        }
    }
    return 0;
}
