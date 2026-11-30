/* Wolf CE Tutorial: The Pack. The game the tutorial teaches you to change.

   Each lesson allocates its objects on the heap when it starts and keeps them
   in one of this file's static pointers, the way a real game keeps its state.
   Nothing is freed while the tutorial runs, so an address you froze in an
   earlier lesson never lands in reused memory.

   The functions marked GAME_CODE are the code you find and change in lessons
   5, 7 and 9. They stay out of line and this file is built at -O1 without
   sanitizers (see CMakeLists.txt), so each of those changes is one plain
   instruction. Checks read values through LOAD so the compiler cannot assume
   it knows what a changed instruction stored. */

#include "game.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#if defined(__clang__)
#define GAME_CODE __attribute__((noinline, used))
#else
#define GAME_CODE __attribute__((noipa, used))
#endif
#define LOAD(x) (*(volatile __typeof__(x)*)&(x))

/* ── Lesson objects ── */

struct Larder { char owner[24]; int32_t meat; };                         /* lesson 2: meat at +0x18 */
struct Voice { int16_t pitch; int16_t howl; };                           /* lesson 3: howl at +0x2 (2 bytes) */
struct Legs { int32_t age; int32_t pad; double speed; float scent; };   /* lesson 4: +0x8 and +0x10 */
struct Belly { int64_t id; int32_t full; };                              /* lesson 5: +0x8 */
struct Den { int64_t id; int64_t flags; int32_t pups; };                 /* lesson 6: +0x10 */
struct Stash { char log[0x5a0]; int32_t meat; };                         /* lesson 7: +0x5a0 */
struct Hoard { char pad[0x14]; int32_t bones; };                         /* lesson 8, last level */
struct Cave { char pad[0x30]; struct Hoard* hoard; };                    /* +0x30 */
struct Range { struct Cave* cave; };                                     /* +0x0 */
struct Pack { char pad[0x28]; struct Range* range; };                    /* +0x28 */
struct Wolf { int32_t id; char name[12]; float health; int32_t pack; }; /* lesson 9: +0x10 and +0x14 */

static struct Larder* larder;
static struct Voice* voice;
static struct Legs* legs;
static struct Belly* belly;
static struct Den* den;
static struct Stash* stash;
static struct Pack* pack;
static struct Wolf* wolves[4];

static int current_step = 1;
static int step_done = 1;
static int finished = 0;
static long long clock_ms = 0;
static long long check_until = 0;   /* lessons 6 and 8: end of the 3 second window */
static int check_pending = 0;       /* the den moved; the window starts at the next tick */
static long long next_hunger_ms = 0;
static int full_streak = 0;         /* lesson 5: hunger ticks in a row that changed nothing */

/* Lesson 9's fight. Who is out lives here, not in the wolves, so the only
   field that tells the packs apart is the pack. */
static int fight_running = 0;
static int fight_rounds = 0;
static unsigned char wolf_out[4];
static long long next_round_ms = 0;

static uint32_t rng_state = 1;

static uint32_t rnd(void) {
    uint32_t x = rng_state;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    return rng_state = x;
}

static int rnd_range(int lo, int hi) { return lo + (int)(rnd() % (uint32_t)(hi - lo + 1)); }

static void* object(size_t size) {
    void* p = calloc(1, size);
    if (!p) abort();
    return p;
}

/* An object for a pointer lesson, with unused room of random size after it,
   so objects allocated together are not neighbours at fixed distances.
   Otherwise a pointer scan finds shortcuts ([object]+offset into its
   neighbour) that survive a rescan by luck of the allocator. */
static void* scattered(size_t size) {
    return object(size + (size_t)rnd_range(1, 256) * 16);
}

/* ── The code you change ── */

GAME_CODE void tutorial_starve(struct Belly* b) {
    b->full -= 7;                      /* lesson 5: replace this with nothing */
}

GAME_CODE void tutorial_hunt(struct Stash* s, int32_t found) {
    s->meat += found;                  /* lesson 7: make one hunt bring 100 or more */
}

GAME_CODE int tutorial_bite(struct Wolf* w, float amount) {
    w->health -= amount;               /* lesson 9: every wolf's health is written here */
    return LOAD(w->health) <= 0.0f;    /* read back, so skipping the write spares the wolf */
}

/* ── Lessons ── */

static const char* const titles[TUT_STEPS] = {
    "The den",
    "Meat stores",
    "A howl you cannot see",
    "Speed and scent",
    "Hunger",
    "The den moves",
    "Better hunts",
    "Territory",
    "The rival pack",
};

static const char* const texts[TUT_STEPS] = {
    /* 1 */
    "Welcome to the pack. Each lesson is a small problem in this game that you solve with Wolf CE: "
    "finding a value, following a pointer, or changing the code that writes a value.\n\n"
    "Start Wolf CE and choose Pick a game... at the top (or press Ctrl+O). Pick wolfce-tutorial from "
    "the list. Then press Next here.\n\n"
    "You can open any lesson from the lesson list at the top, in any order.",

    /* 2 */
    "The pack's larder holds a few pieces of meat. Hunt brings some back and Feed the pack uses five. "
    "Fill the larder: 500 pieces or more.\n\n"
    "On the Hunt a value page, type the number you see and press Find. Press Hunt here, then tell "
    "Wolf CE the value went up, or type the new number. Repeat until one or two addresses are left, "
    "add one to your table and change its value to 500.",

    /* 3 */
    "The pack leader's howl has a strength, but the game never shows it as a number: it only tells "
    "you how much each howl grew. Make it exactly 30000.\n\n"
    "The howl is a 2 byte value, not 4. Start with an unknown initial value (leave the value empty "
    "on Hunt a value, with 2 Bytes as the type). Press Howl, then use Increased by with the amount "
    "shown. When few addresses are left, set the howl to 30000.",

    /* 4 */
    "Running tires the pack and the wind takes the scent away. Speed is a Double and scent range "
    "a Float. Make both 100 or more.\n\n"
    "Search with the type Double for the speed and Float for the scent. The game shows one "
    "decimal; search for the number you see and Wolf CE matches the rounded value.",

    /* 5 */
    "Hunger grows on its own: every second, the game takes 7 from the wolf's fullness. Setting the "
    "value only helps until the next second. Stop the code that takes it away.\n\n"
    "Find the fullness and add it to your table. Choose Find out what writes to this address and "
    "wait a second or two: the instruction that lowers it appears. Replace it with code that does "
    "nothing (NOP). When three seconds pass without the fullness going down, the lesson is complete.",

    /* 6 */
    "The pack's den is reached through a pointer, and Move the den builds a new den at a new address, "
    "as a game does when it loads a level. Keep 12 pups in the den, even after a move: within "
    "three seconds after Move the den, the den must hold 12 pups.\n\n"
    "Find the pup count, then use Pointers > Pointer scan for its address. Press Move the den, "
    "find the count again, and rescan with its new address: the paths left lead to it. Add one to "
    "your table, set it to 12, freeze it and press Move the den.\n\n"
    "You can also follow the pointer yourself: Find out what accesses this address shows an "
    "instruction such as mov [rdx+10],eax. The pointer is the value of rdx; search for it "
    "(8 Bytes, Hex) to find where the game keeps it.",

    /* 7 */
    "A hunt brings back one to three pieces of meat, never more. Change the code so that a single "
    "hunt brings 100 or more.\n\n"
    "Find the meat in the stash, choose Find out what writes to this address and press Hunt. "
    "The instruction that adds the catch appears (an add on [rdi+5A0]). Open it in the "
    "disassembler and choose Auto Assemble, then a code injection there. In the injected code, add "
    "100 instead of the catch, and enable the script. When one hunt brings 100 or more, the "
    "lesson is complete.",

    /* 8 */
    "Like the den, but the bone hoard is four pointers deep: pack, range, cave, hoard. Move the "
    "pack replaces every one of them. Within three seconds after Move the pack, the hoard must "
    "hold 777 bones.\n\n"
    "A pointer scan with a maximum level of 4 finds the path. Rescan after Move the pack to keep "
    "only the paths that still work, then freeze the bones at 777 through one of them.",

    /* 9 */
    "Luna and Fang (our pack) fight Scar and Ash (the rivals). The rivals kill with one bite, and "
    "a single function deals every bite, to friend and foe alike. Make our pack win: both rivals "
    "out while Luna and Fang are still in.\n\n"
    "Freezing will not help, because one bite is enough. Find Luna's health (Float) and find out "
    "what writes to it during a fight: one instruction writes every wolf's health. Find out what "
    "addresses that instruction accesses: all four wolves. Compare them in the structure "
    "dissector: one field is the same for Luna and Fang and different for the rivals. Inject "
    "code that skips the write for our pack, then press Fight again.",
};

static const char* const wolf_names[4] = {"Luna", "Fang", "Scar", "Ash"};

/* A new count, never the old one and never a lesson's goal (12 pups, 777
   bones), so only the change you make can finish the lesson. */
static int32_t random_count(int32_t old, int lo, int hi) {
    int32_t v;
    do v = rnd_range(lo, hi); while (v == old || v == 12 || v == 777);
    return v;
}

static struct Pack* new_pack(int32_t bones) {
    struct Pack* p = scattered(sizeof *p);
    p->range = scattered(sizeof *p->range);
    p->range->cave = scattered(sizeof *p->range->cave);
    p->range->cave->hoard = scattered(sizeof *p->range->cave->hoard);
    p->range->cave->hoard->bones = bones;
    return p;
}

static void enter_step(int step) {
    current_step = step;
    step_done = step == 1;
    check_pending = 0;
    check_until = 0;
    fight_running = 0;
    full_streak = 0;
    next_hunger_ms = clock_ms + 1000;
    switch (step) {
    case 2:
        if (!larder) larder = object(sizeof *larder);
        strcpy(larder->owner, "The pack");
        larder->meat = rnd_range(10, 40);
        break;
    case 3:
        if (!voice) voice = object(sizeof *voice);
        voice->pitch = 440;
        voice->howl = (int16_t)rnd_range(1000, 9000);
        break;
    case 4:
        if (!legs) legs = object(sizeof *legs);
        legs->age = 4;
        legs->speed = 20.0;
        legs->scent = 35.0f;
        break;
    case 5:
        if (!belly) belly = object(sizeof *belly);
        belly->id = 5;
        belly->full = 900;
        break;
    case 6:
        den = scattered(sizeof *den);
        den->id = 6;
        den->pups = random_count(0, 2, 60);
        break;
    case 7:
        if (!stash) stash = object(sizeof *stash);
        stash->meat = rnd_range(100, 900);
        break;
    case 8:
        pack = new_pack(random_count(0, 100, 999));
        break;
    case 9:
        for (int i = 0; i < 4; ++i) {
            if (!wolves[i]) wolves[i] = object(sizeof *wolves[i]);
            wolves[i]->id = i + 1;
            wolves[i]->pack = i < 2 ? 3 : 8;
            wolves[i]->health = i < 2 ? 100.0f : 200.0f;
            snprintf(wolves[i]->name, sizeof wolves[i]->name, "%s", wolf_names[i]);
            wolf_out[i] = 0;
        }
        fight_rounds = 0;
        break;
    }
}

void tut_init(unsigned seed) {
    rng_state = seed ? seed : (uint32_t)time(NULL) ^ 0x9e3779b9u;
    if (!rng_state) rng_state = 1;
    finished = 0;
    enter_step(1);
}

int tut_step(void) { return current_step; }
int tut_finished(void) { return finished; }
int tut_done(void) { return step_done; }

int tut_next(void) {
    if (!step_done || finished) return 0;
    if (current_step == TUT_STEPS) finished = 1;
    else enter_step(current_step + 1);
    return 1;
}

int tut_goto(int step) {
    if (step < 1 || step > TUT_STEPS) return 0;
    finished = 0;
    enter_step(step);
    return 1;
}

const char* tut_title(int step) { return step >= 1 && step <= TUT_STEPS ? titles[step - 1] : ""; }
const char* tut_text(int step) { return step >= 1 && step <= TUT_STEPS ? texts[step - 1] : ""; }

const char* tut_finished_text(void) {
    return "You finished the tutorial. You can find values of every common type, follow pointers, "
           "and change the code that writes them.\n\n"
           "Try the graphical tutorial (wolfce-gtutorial) next, or open a single-player game. Save "
           "what you find as a table (File, Save) so it works next time.";
}

/* ── Buttons ── */

struct Action { const char* label; const char* command; };

static const struct Action actions[TUT_STEPS][2] = {
    {{0, 0}, {0, 0}},
    {{"Hunt", "hunt"}, {"Feed the pack", "feed"}},
    {{"Howl", "howl"}, {0, 0}},
    {{"Run", "run"}, {"Sniff", "sniff"}},
    {{"Eat", "eat"}, {0, 0}},
    {{"Count the pups", "count"}, {"Move the den", "move"}},
    {{"Hunt", "hunt"}, {0, 0}},
    {{"Count the bones", "count"}, {"Move the pack", "move"}},
    {{"Fight", "fight"}, {0, 0}},
};

int tut_action_count(void) {
    if (finished) return 0;
    int n = 0;
    while (n < 2 && actions[current_step - 1][n].label) ++n;
    return n;
}

const char* tut_action_label(int index) {
    return index >= 0 && index < tut_action_count() ? actions[current_step - 1][index].label : "";
}

const char* tut_action_command(int index) {
    return index >= 0 && index < tut_action_count() ? actions[current_step - 1][index].command : "";
}

static void start_fight(char* message, size_t size) {
    for (int i = 0; i < 4; ++i) {
        wolves[i]->health = i < 2 ? 100.0f : 200.0f;
        wolf_out[i] = 0;
    }
    fight_rounds = 0;
    fight_running = 1;
    next_round_ms = 0;
    snprintf(message, size, "The fight starts.");
}

void tut_action(int index, char* message, size_t size) {
    message[0] = 0;
    if (index < 0 || index >= tut_action_count()) return;
    switch (current_step) {
    case 2:
        if (index == 0) {
            const int found = rnd_range(3, 9);
            larder->meat += found;
            snprintf(message, size, "The hunt brought back %d meat.", found);
        } else if (LOAD(larder->meat) >= 5) {
            larder->meat -= 5;
            snprintf(message, size, "The pack ate 5 meat.");
        } else {
            snprintf(message, size, "There is not enough meat to feed the pack.");
        }
        break;
    case 3: {
        const int grew = rnd_range(20, 200);
        voice->howl = (int16_t)(voice->howl + grew);
        if (LOAD(voice->howl) > 29000 || LOAD(voice->howl) < 0) voice->howl = (int16_t)rnd_range(1000, 9000);
        snprintf(message, size, "Your howl grew by %d.", grew);
        break;
    }
    case 4:
        if (index == 0) {
            const double tired = (double)rnd_range(5, 25) / 10.0;
            legs->speed -= tired;
            snprintf(message, size, "The run tired the pack. Speed fell by %.1f.", tired);
        } else {
            const float lost = (float)rnd_range(1, 10) / 10.0f;
            legs->scent -= lost;
            snprintf(message, size, "The wind took some scent. Scent range fell by %.1f.", (double)lost);
        }
        break;
    case 5:
        belly->full += 50;
        snprintf(message, size, "The wolf ate. Fullness went up by 50.");
        break;
    case 6:
        if (index == 0) {
            den->pups = random_count(LOAD(den->pups), 2, 60);
            snprintf(message, size, "You counted the pups again.");
        } else {
            struct Den* moved = scattered(sizeof *moved);
            moved->id = 6;
            moved->pups = random_count(LOAD(den->pups), 2, 60);
            den = moved;
            check_pending = 1;
            snprintf(message, size, "The pack moved to a new den. It has 3 seconds to hold 12 pups.");
        }
        break;
    case 7: {
        const int32_t before = LOAD(stash->meat);
        tutorial_hunt(stash, rnd_range(1, 3));
        const int32_t after = LOAD(stash->meat);
        if (after - before >= 100) {
            step_done = 1;
            snprintf(message, size, "The hunt brought %d meat at once.", after - before);
        } else {
            snprintf(message, size, "The hunt brought %d meat.", after - before);
        }
        break;
    }
    case 8:
        if (index == 0) {
            struct Hoard* h = pack->range->cave->hoard;
            h->bones = random_count(LOAD(h->bones), 100, 999);
            snprintf(message, size, "You counted the bones again.");
        } else {
            pack = new_pack(random_count(LOAD(pack->range->cave->hoard->bones), 100, 999));
            check_pending = 1;
            snprintf(message, size, "The whole pack moved. The hoard has 3 seconds to hold 777 bones.");
        }
        break;
    case 9:
        start_fight(message, size);
        break;
    }
}

/* ── What the lesson shows ── */

int tut_field_count(void) {
    if (finished) return 0;
    switch (current_step) {
    case 1: return 0;
    case 4: return 2;
    case 9: return 4;
    default: return 1;
    }
}

const char* tut_field_label(int index) {
    if (index < 0 || index >= tut_field_count()) return "";
    switch (current_step) {
    case 2: case 7: return "Meat";
    case 3: return "Howl";
    case 4: return index == 0 ? "Speed" : "Scent";
    case 5: return "Fullness";
    case 6: return "Pups";
    case 8: return "Bones";
    case 9: {
        static const char* const labels[4] = {"Luna (our pack)", "Fang (our pack)", "Scar (rivals)", "Ash (rivals)"};
        return labels[index];
    }
    default: return "";
    }
}

void tut_field_value(int index, char* out, size_t size) {
    out[0] = 0;
    if (index < 0 || index >= tut_field_count()) return;
    switch (current_step) {
    case 2: snprintf(out, size, "%d", LOAD(larder->meat)); break;
    case 3: snprintf(out, size, "???"); break;
    case 4:
        if (index == 0) snprintf(out, size, "%.1f", LOAD(legs->speed));
        else snprintf(out, size, "%.1f", (double)LOAD(legs->scent));
        break;
    case 5: snprintf(out, size, "%d", LOAD(belly->full)); break;
    case 6: snprintf(out, size, "%d", LOAD(den->pups)); break;
    case 7: snprintf(out, size, "%d", LOAD(stash->meat)); break;
    case 8: snprintf(out, size, "%d", LOAD(pack->range->cave->hoard->bones)); break;
    case 9:
        if (wolf_out[index]) snprintf(out, size, "out");
        else snprintf(out, size, "%.1f", (double)LOAD(wolves[index]->health));
        break;
    }
}

/* ── Time ── */

/* The game decides packs by index, never by the pack field the lesson asks
   you to find: changing that field must not win the fight. */
static int pack_of(int i) { return i < 2 ? 1 : 2; }

static int alive(int which) {
    int n = 0;
    for (int i = 0; i < 4; ++i)
        if (pack_of(i) == which && !wolf_out[i]) ++n;
    return n;
}

/* One bite. Turns go Luna, Scar, Fang, Ash, and each wolf fights a fixed
   opponent while it is in, so every fight touches all four wolves. */
static void fight_round(char* message, size_t size) {
    static const int order[4] = {0, 2, 1, 3};
    static const int opponent[4] = {2, 3, 0, 1};
    int attacker = -1;
    for (int tries = 0; tries < 4 && attacker < 0; ++tries) {
        const int candidate = order[fight_rounds % 4];
        ++fight_rounds;
        if (!wolf_out[candidate]) attacker = candidate;
    }
    if (attacker < 0) return;
    int target = opponent[attacker];
    if (wolf_out[target]) target = target ^ 1;   /* the other wolf of that pack */
    if (wolf_out[target]) return;
    const float damage = pack_of(attacker) == 1 ? (float)rnd_range(10, 25) : (float)rnd_range(120, 150);
    if (tutorial_bite(wolves[target], damage)) {
        wolf_out[target] = 1;
        snprintf(message, size, "%s bites %s for %.0f. %s is out.", wolf_names[attacker], wolf_names[target],
                 (double)damage, wolf_names[target]);
    } else {
        snprintf(message, size, "%s bites %s for %.0f.", wolf_names[attacker], wolf_names[target], (double)damage);
    }
}

int tut_tick(long long now_ms, char* message, size_t size) {
    message[0] = 0;
    clock_ms = now_ms;
    if (finished) return 0;
    switch (current_step) {
    case 2:
        if (!step_done && LOAD(larder->meat) >= 500) step_done = 1;
        break;
    case 3:
        if (!step_done && LOAD(voice->howl) == 30000) step_done = 1;
        break;
    case 4:
        if (!step_done && LOAD(legs->speed) >= 100.0 && LOAD(legs->scent) >= 100.0f) step_done = 1;
        break;
    case 5: {
        if (step_done || now_ms < next_hunger_ms) break;
        next_hunger_ms = now_ms + 1000;
        const int32_t before = LOAD(belly->full);
        tutorial_starve(belly);
        const int32_t after = LOAD(belly->full);
        full_streak = after == before ? full_streak + 1 : 0;
        if (after <= 0) {
            belly->full = 900;
            snprintf(message, size, "The wolf grew too hungry and was fed. Fullness is 900 again.");
            return 1;
        }
        if (full_streak >= 3) step_done = 1;
        break;
    }
    case 6:
    case 8: {
        if (step_done || (!check_pending && !check_until)) break;
        if (check_pending) {
            check_pending = 0;
            check_until = now_ms + 3000;
        }
        const int32_t value = current_step == 6 ? LOAD(den->pups) : LOAD(pack->range->cave->hoard->bones);
        const int32_t goal = current_step == 6 ? 12 : 777;
        if (value == goal) {
            step_done = 1;
            check_until = 0;
        } else if (now_ms > check_until) {
            check_until = 0;
            snprintf(message, size, "Three seconds passed and the new %s holds %d, not %d. "
                                    "Freeze the pointer, not the address.",
                     current_step == 6 ? "den" : "hoard", value, goal);
            return 1;
        }
        break;
    }
    case 9: {
        if (!fight_running || now_ms < next_round_ms) break;
        next_round_ms = now_ms + 50;
        fight_round(message, size);
        const int ours = alive(1), rivals = alive(2);
        char result[160] = "";
        if (rivals == 0 && ours == 2) {
            step_done = 1;
            snprintf(result, sizeof result, " Our pack wins with nobody out.");
        } else if (rivals == 0) {
            snprintf(result, sizeof result, " Our pack wins, but lost a wolf. Both must stay in.");
        } else if (ours == 0) {
            snprintf(result, sizeof result, " The rivals win.");
        } else if (fight_rounds >= 400) {
            snprintf(result, sizeof result, " Nobody won after %d bites. Only our pack should be spared.", fight_rounds);
        }
        if (result[0]) {
            fight_running = 0;
            strncat(message, result, size - strlen(message) - 1);
        }
        return message[0] != 0;
    }
    }
    return 0;
}
