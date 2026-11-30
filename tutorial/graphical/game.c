/* Wolf CE Tutorial: The Wolf's Night. The graphical tutorial's game.

   Level objects live on the heap and are reached from this file's static
   pointers; the leap settings of level 3 are a static variable, as game
   constants often are. Built at -O1 without sanitizers, like tutorial/game.c. */

#include "game.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define LOAD(x) (*(volatile __typeof__(x)*)&(x))

struct Swimmer { int32_t kind; int32_t stamina; int32_t max_stamina; float idle; float regain; float drain; };
struct Night { float warmth; float rest; int32_t huddles; float dawn; };
struct Body { float x, y, vx, vy; int32_t on_ground; };
struct Leap { float gravity; float leap_power; float run_speed; };

static struct Swimmer* swimmer;
static struct Night* night;
static struct Body* body;
/* Set when level 3 starts and read through LOAD, so it stays in writable
   memory and a changed value takes effect. */
static struct Leap leap;

static float huddle_wait;
static int keys;
static int level = 1;
static int level_done;
static int finished;
static uint32_t rng_state = 1;

/* Level 1: a bank, the river, the far bank. */
static const GtRect near_bank = {0, 300, 140, 60};
static const GtRect river = {140, 306, 380, 54};
static const GtRect far_bank = {520, 300, 120, 60};
/* Level 3: the floor and the high rock with the den on it. */
static const GtRect floor_rect = {0, 320, GT_WIDTH, 40};
static const GtRect rock = {420, 180, 220, 180};
static const GtRect den = {585, 136, 30, 44};

static const float kNight = 16.0f;   /* seconds from dusk to dawn */

static uint32_t rnd(void) {
    uint32_t x = rng_state;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    return rng_state = x;
}

static void* object(size_t size) {
    void* p = calloc(1, size);
    if (!p) abort();
    return p;
}

static int overlap(GtRect a, GtRect b) {
    return a.x < b.x + b.w && b.x < a.x + a.w && a.y < b.y + b.h && b.y < a.y + a.h;
}

static const char* const titles[GT_LEVELS] = {"Cross the river", "The cold night", "The high rock"};

static const char* const texts[GT_LEVELS] = {
    "The pack waits on the far bank. Swim across with the Right arrow. Swimming uses stamina, "
    "the current pushes you back, and stamina only comes back on the bank: the river is "
    "too wide for a full bar.\n\n"
    "In Wolf CE, pick wolfce-gtutorial and search for an unknown value (4 Bytes). Swim out "
    "and back and search for a decreased value; rest on the bank until the bar is full and "
    "search for an increased value. After a few rounds, give the wolf far more stamina "
    "and swim across.",

    "The night is cold. Warmth (a Float, shown as a bar) falls fast. Huddling with Space "
    "helps, but only once every two seconds, and that is not enough. Keep warmth above zero "
    "until dawn.\n\n"
    "Search for an unknown value of type Float. Huddle (increased), wait (decreased) and "
    "repeat. Freeze the warmth at 100 and wait for dawn.",

    "The den is on a high rock and your leap power is 380: not enough. Raise it.\n\n"
    "Search for the Float 380. Settings a game never changes usually sit in its static "
    "memory, so the address shows as wolfce-gtutorial+offset. Change it to 900, then run "
    "right with the arrow keys and leap (Up) onto the rock and into the den.",
};

static void enter_level(int n) {
    level = n;
    level_done = 0;
    huddle_wait = 0;
    switch (n) {
    case 1:
        if (!swimmer) swimmer = object(sizeof *swimmer);
        *swimmer = (struct Swimmer){1, 600, 600, 0, 0, 0};
        if (!body) body = object(sizeof *body);
        *body = (struct Body){110, near_bank.y - 20, 0, 0, 1};
        break;
    case 2:
        if (!night) night = object(sizeof *night);
        *night = (struct Night){90.0f, 0, 0, 0};
        break;
    case 3:
        if (!body) body = object(sizeof *body);
        leap = (struct Leap){1400.0f, 380.0f, 180.0f};
        *body = (struct Body){40, floor_rect.y - 28, 0, 0, 1};
        break;
    }
}

void gt_init(unsigned seed) {
    rng_state = seed ? seed : (uint32_t)time(NULL) ^ 0x85ebca6bu;
    if (!rng_state) rng_state = 1;
    (void)rnd();
    finished = 0;
    keys = 0;
    enter_level(1);
}

void gt_goto(int n) {
    if (n >= 1 && n <= GT_LEVELS) { finished = 0; enter_level(n); }
}

int gt_level(void) { return level; }
int gt_finished(void) { return finished; }
int gt_done(void) { return level_done; }
const char* gt_title(int n) { return n >= 1 && n <= GT_LEVELS ? titles[n - 1] : ""; }
const char* gt_text(int n) { return n >= 1 && n <= GT_LEVELS ? texts[n - 1] : ""; }

const char* gt_finished_text(void) {
    return "You made it through the wolf's night: a value seen only as a bar, a value you had to "
           "freeze, and a setting the game never changes.";
}

int gt_next(void) {
    if (!level_done || finished) return 0;
    if (level == GT_LEVELS) finished = 1;
    else enter_level(level + 1);
    return 1;
}

void gt_keys(int held) { keys = held; }

static GtRect wolf_rect(void) {
    if (level == 1) return (GtRect){body->x, body->y, 30, 18};
    if (level == 3) return (GtRect){body->x, body->y, 26, 28};
    return (GtRect){305, 302, 30, 18};
}

/* Level 1: swimming costs stamina, the current pushes back, and only the
   banks give stamina back. */
static int swim(float dt, char* message, size_t size) {
    struct Swimmer* s = swimmer;
    struct Body* b = body;
    const int dir = ((keys & GT_RIGHT) ? 1 : 0) - ((keys & GT_LEFT) ? 1 : 0);
    const int in_water = b->x + 15 > river.x && b->x + 15 < river.x + river.w;
    b->x += (float)dir * 100.0f * dt;
    if (in_water) b->x -= 28.0f * dt;   /* the current */
    if (b->x < 0) b->x = 0;
    if (b->x > GT_WIDTH - 30) b->x = GT_WIDTH - 30;
    b->y = (in_water ? river.y - 6 : near_bank.y - 20);
    if (in_water && dir) {
        s->idle = 0;
        s->drain += 150.0f * dt;
        while (s->drain >= 1.0f && s->stamina > 0) { s->stamina -= 1; s->drain -= 1.0f; }
        if (LOAD(s->stamina) <= 0) {
            b->x = 110;
            s->stamina = 0;
            snprintf(message, size, "Out of stamina: the current carried the wolf back to the bank.");
            return 1;
        }
    } else if (!in_water) {
        s->idle += dt;
        if (s->idle > 1.0f && s->stamina < s->max_stamina) {
            s->regain += 120.0f * dt;
            while (s->regain >= 1.0f && s->stamina < s->max_stamina) { s->stamina += 1; s->regain -= 1.0f; }
        }
    }
    if (b->x >= far_bank.x) {
        level_done = 1;
        snprintf(message, size, "The wolf reached the pack on the far bank.");
        return 1;
    }
    return 0;
}

static void move_body(float dt) {
    struct Body* b = body;
    b->vx = (float)(((keys & GT_RIGHT) ? 1 : 0) - ((keys & GT_LEFT) ? 1 : 0)) * LOAD(leap.run_speed);
    if ((keys & GT_JUMP) && b->on_ground) {
        b->vy = -LOAD(leap.leap_power);
        b->on_ground = 0;
    }
    /* Across: the rock is a wall for anyone below its top. */
    float x = b->x + b->vx * dt;
    if (b->y + 28 > rock.y + 0.5f && x + 26 > rock.x && b->x + 26 <= rock.x + 0.5f) x = rock.x - 26;
    if (x < 0) x = 0;
    if (x > GT_WIDTH - 26) x = GT_WIDTH - 26;
    b->x = x;
    /* Down: land on the floor or the rock. */
    b->vy += LOAD(leap.gravity) * dt;
    const float bottom = b->y + 28;
    float y = b->y + b->vy * dt;
    b->on_ground = 0;
    const GtRect grounds[2] = {floor_rect, rock};
    for (int i = 0; i < 2; ++i) {
        const GtRect g = grounds[i];
        if (b->vy >= 0 && bottom <= g.y + 0.5f && y + 28 >= g.y && b->x + 26 > g.x && b->x < g.x + g.w) {
            y = g.y - 28;
            b->vy = 0;
            b->on_ground = 1;
        }
    }
    b->y = y;
}

int gt_tick(float dt, char* message, size_t size) {
    message[0] = 0;
    if (finished || level_done) return 0;
    switch (level) {
    case 1:
        return swim(dt, message, size);
    case 2: {
        struct Night* n = night;
        if (huddle_wait > 0) huddle_wait -= dt;
        if ((keys & GT_FIRE) && huddle_wait <= 0) {
            huddle_wait = 2.0f;
            n->huddles += 1;
            n->warmth += 20.0f;
            if (n->warmth > 100.0f) n->warmth = 100.0f;
        }
        n->warmth -= 15.0f * dt;   /* more than huddling can give back (10 a second) */
        n->dawn += dt;
        if (!(LOAD(n->warmth) > 0.0f)) {
            n->warmth = 90.0f;
            n->dawn = 0;
            snprintf(message, size, "The pack grew too cold. The night starts again.");
            return 1;
        }
        if (n->dawn >= kNight) {
            level_done = 1;
            snprintf(message, size, "Dawn comes. The pack made it through the night.");
            return 1;
        }
        break;
    }
    case 3:
        move_body(dt);
        if (overlap(wolf_rect(), den)) {
            level_done = 1;
            snprintf(message, size, "The wolf reached the den.");
            return 1;
        }
        break;
    }
    return 0;
}

void gt_view(GtView* v) {
    memset(v, 0, sizeof *v);
    if (finished) return;
    v->wolf = wolf_rect();
    if (level == 1) {
        v->show_river = 1;
        v->river = river;
        v->ground[v->ground_count++] = near_bank;
        v->ground[v->ground_count++] = far_bank;
        v->show_stamina = 1;
        const float stamina = (float)LOAD(swimmer->stamina) / (float)swimmer->max_stamina;
        v->stamina = !(stamina > 0) ? 0 : stamina > 1 ? 1 : stamina;   /* NaN after a changed maximum */
    }
    if (level == 2) {
        v->ground[v->ground_count++] = floor_rect;
        v->show_warmth = 1;
        const float warmth = LOAD(night->warmth) / 100.0f;
        v->warmth = !(warmth > 0) ? 0 : warmth > 1 ? 1 : warmth;   /* the warmth may be set to NaN */
        const float progress = night->dawn / kNight;
        v->night = progress < 0 ? 0 : progress > 1 ? 1 : progress;
        v->resting = huddle_wait > 0;
    }
    if (level == 3) {
        v->ground[v->ground_count++] = floor_rect;
        v->ground[v->ground_count++] = rock;
        v->show_den = 1;
        v->den = den;
        v->leap_power = LOAD(leap.leap_power);
    }
}
