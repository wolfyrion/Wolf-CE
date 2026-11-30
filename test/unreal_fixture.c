// A process laid out like an Unreal Engine 4.23+/5 game for test/unreal_gate.py:
// an FNamePool and an FUObjectArray with a package, classes, an actor class
// and a function, Pawn (deriving from Actor) with properties, and a live
// PlayerController whose AcknowledgedPawn is the live Pawn. Prints "names objects" as hex, then waits.
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <unistd.h>

#ifndef PR_SET_PTRACER
#define PR_SET_PTRACER 0x59616d61
#endif

// A UObject, padded to a UStruct (UE 4.25+): SuperStruct at 0x40, ChildProperties at 0x50.
struct Object { void* vtable; uint32_t flags, index; struct Object* cls; int32_t name, number; struct Object* outer;
                uint8_t pad[0x18]; struct Object* super; void* children; void* childProperties; int32_t size, align; };
// FField and FProperty: ClassPrivate 0x08, Next 0x20, NamePrivate 0x28, ArrayDim 0x38, ElementSize 0x3C, Offset 0x4C.
// Built with UNREAL_FIXTURE_SLIM, as newer UE 5: Owner is one pointer tagged
// with bit 0 (8 bytes), so every field after it is 8 bytes lower.
#ifdef UNREAL_FIXTURE_SLIM
#define FIELD_OWNER_BYTES 8
#else
#define FIELD_OWNER_BYTES 0x10
#endif
struct Field { void* vtable; void* cls; uintptr_t owner[FIELD_OWNER_BYTES / 8]; struct Field* next; int32_t name, number; uint64_t flags;
               int32_t arrayDim, elementSize; uint64_t propertyFlags; uint16_t repIndex, pad; int32_t offset; uint8_t rest[0x20]; };
struct FieldClass { int32_t name, number; };
struct Item { struct Object* object; int32_t flags, cluster, serial; };

static uint8_t block[4096];
static size_t cursor;
static struct { uint64_t lock; uint32_t currentBlock, cursor; uint8_t* blocks[8192]; } pool;
static struct Object objects[10];
static struct { struct Object head; uint8_t body[0x300]; } controller;   // a PlayerController: AcknowledgedPawn at 0x2f8
static struct Item items[11];
static struct Field fields[4];
static struct FieldClass floatProperty, intProperty, objectProperty;
static struct Item* chunks[1];
static struct { int32_t firstGC, lastNonGC, maxNotGC; int32_t open; struct Item** objects; struct Item* pre;
                int32_t max, num, maxChunks, numChunks; } array;

static int32_t name(const char* text) {
    cursor = (cursor + 1) & ~(size_t)1;
    const int32_t index = (int32_t)(cursor / 2);
    // Length above bit 6, and a 5-bit lowercase hash in bits 1 to 5, as in a game.
    const uint16_t header = (uint16_t)(strlen(text) << 6 | ((strlen(text) * 5 + 1) & 0x1F) << 1);
    memcpy(block + cursor, &header, 2);
    memcpy(block + cursor + 2, text, strlen(text));
    cursor += 2 + strlen(text);
    return index;
}

static void object(int i, int cls, int32_t n, int outer) {
    objects[i].cls = &objects[cls];
    objects[i].name = n;
    objects[i].outer = outer < 0 ? NULL : &objects[outer];
    items[i].object = &objects[i];
}

static void put(struct Object* target, int cls, int32_t n, int outer, int index) {
    target->cls = &objects[cls];
    target->name = n;
    target->outer = outer < 0 ? NULL : &objects[outer];
    items[index].object = target;
}

// Lays the tables out and gives their addresses. test/gui_unreal_smoke.cpp
// builds this file without main (UNREAL_FIXTURE_NO_MAIN) and reads its own memory.
// The branch string an Unreal build compiles in (UTF-16), as games have it.
const uint16_t unreal_fixture_version[] = {'+', '+', 'U', 'E', '5', '+', 'R', 'e', 'l', 'e', 'a', 's', 'e', '-', '5', '.', '3', 0};

void unreal_fixture_setup(uintptr_t* namesAddress, uintptr_t* objectsAddress) {
    pool.blocks[0] = block;
    name("None");
    name("ByteProperty");   // the second hardcoded name of every UE build
    const int32_t core = name("/Script/CoreUObject"), engine = name("/Script/Engine"), package = name("Package");
    const int32_t klass = name("Class"), function = name("Function"), actor = name("Actor");
    const int32_t get = name("K2_GetActorLocation"), pawn = name("Pawn"), health = name("Health");
    const int32_t speed = name("Speed"), root = name("RootComponent"), pawnObject = name("Pawn_0");
    const int32_t playerController = name("PlayerController"), acknowledged = name("AcknowledgedPawn");
    const int32_t controllerObject = name("PlayerController_0");
    floatProperty.name = name("FloatProperty");
    intProperty.name = name("IntProperty");
    objectProperty.name = name("ObjectProperty");
    object(0, 2, core, -1);
    object(1, 1, klass, 0);
    object(2, 1, package, 0);
    object(3, 2, engine, -1);
    object(4, 1, actor, 3);
    object(5, 1, function, 0);
    object(6, 5, get, 4);
    object(7, 1, pawn, 3);
    object(8, 7, pawnObject, 0);   // a live Pawn (its outer here is just the package)
    object(9, 1, playerController, 3);
    put(&controller.head, 9, controllerObject, 0, 10);   // the live PlayerController, holding the pawn
    memcpy((uint8_t*)&controller + 0x2f8, &(struct Object*){&objects[8]}, sizeof(void*));
    fields[0] = (struct Field){.cls = &floatProperty, .next = &fields[1], .name = health, .arrayDim = 1, .elementSize = 4, .offset = 0x2a0};
    fields[1] = (struct Field){.cls = &intProperty, .name = speed, .arrayDim = 3, .elementSize = 4, .offset = 0x2a4};
    fields[2] = (struct Field){.cls = &intProperty, .name = root, .arrayDim = 1, .elementSize = 4, .offset = 0x130};
    fields[3] = (struct Field){.cls = &objectProperty, .name = acknowledged, .arrayDim = 1, .elementSize = 8, .offset = 0x2f8};
    // Owner: the class each property belongs to (bIsUObject, or bit 0 when slim).
    for (int i = 0; i < 4; ++i) {
        struct Object* owner = i < 2 ? &objects[7] : i == 2 ? &objects[4] : &objects[9];
        fields[i].owner[0] = (uintptr_t)owner | (FIELD_OWNER_BYTES == 8 ? 1 : 0);
        if (FIELD_OWNER_BYTES == 0x10) fields[i].owner[1] = 1;
    }
    objects[7].super = &objects[4];
    objects[7].childProperties = &fields[0];
    objects[4].childProperties = &fields[2];
    objects[9].super = &objects[4];
    objects[9].childProperties = &fields[3];
    chunks[0] = items;
    array.objects = chunks;
    array.num = 11;
    array.max = 11;
    array.numChunks = array.maxChunks = 1;
    (void)*(volatile const uint16_t*)unreal_fixture_version;   // keep it in the image
    *namesAddress = (uintptr_t)&pool;
    *objectsAddress = (uintptr_t)&array;
}

#ifndef UNREAL_FIXTURE_NO_MAIN
int main(void) {
    prctl(PR_SET_PTRACER, (unsigned long)-1, 0, 0, 0);
    uintptr_t names = 0, objects = 0;
    unreal_fixture_setup(&names, &objects);
    printf("%lx %lx\n", (unsigned long)names, (unsigned long)objects);
    fflush(stdout);
    for (;;) pause();
}
#endif
