#pragma once
// A process laid out like a Godot 4 game, for test/godot_gate.py (through
// godot_fixture.cpp) and the Godot browser smoke: ObjectDB (a global pointer
// to 16-byte slotArray), objects that store their ObjectID, nodes with
// StringName names, and a GDScript instance whose variables are Variants.
// The classes are real C++ classes so the reader names them from RTTI, as
// it does in Godot's release builds.
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>

struct StringNameData {
    uint32_t refcount = 1, staticCount = 0;
    const char* cname = nullptr;
    char32_t* name = nullptr;   // String data when there is no cname
};

// Godot 4.5 and later: StringName keeps no cname (its String comes second),
// and CowData has a capacity between the refcount and the size, its data
// aligned to 16 (godot_fixture --godot45).
inline bool g_godot45 = false;

// Godot 4.8: GDScriptInstance keeps its members in a LocalVector (a u32
// count and a u32 capacity, then the data pointer, no CowData header), and a
// small helper script's instance comes before the player's
// (godot_fixture --godot48, which also sets g_godot45).
inline bool g_godot48 = false;

// CowData: a 64-bit refcount and size before the data, as in Godot 4.3; from
// 4.5, refcount, capacity, size and 8 bytes of padding.
template <typename T>
T* cowData(size_t count) {
    if (g_godot45) {
        auto* raw = static_cast<uint64_t*>(std::calloc(1, 32 + count * sizeof(T)));
        raw[0] = 1;
        raw[1] = count + 2;   // capacity
        raw[2] = count;
        raw[3] = 0x1fd8a190;  // padding, left as the allocator had it
        return reinterpret_cast<T*>(raw + 4);
    }
    auto* raw = static_cast<uint64_t*>(std::calloc(1, 16 + count * sizeof(T)));
    raw[0] = 1;
    raw[1] = count;
    return reinterpret_cast<T*>(raw + 2);
}

inline char32_t* godotString(const char* text) {
    const size_t n = std::strlen(text);
    char32_t* data = cowData<char32_t>(n + 1);
    for (size_t i = 0; i < n; ++i) data[i] = char32_t(text[i]);
    return data;
}

inline StringNameData* dynamicName(const char* text);
inline StringNameData* staticName(const char* text) {
    if (g_godot45) return dynamicName(text);   // no cname from 4.5
    auto* d = new StringNameData;
    d->cname = text;
    return d;
}

struct StringNameData45 {
    uint32_t refcount = 1, staticCount = 0;
    char32_t* name = nullptr;
    uint32_t hash = 0;
    void* prev = nullptr;
    void* next = nullptr;
};

inline StringNameData* dynamicName(const char* text) {
    if (g_godot45) {
        auto* d = new StringNameData45;
        d->name = godotString(text);
        return reinterpret_cast<StringNameData*>(d);
    }
    auto* d = new StringNameData;
    d->name = godotString(text);
    return d;
}

struct Variant {
    uint32_t type = 0;
    uint32_t pad = 0;
    uint64_t data[2] = {0, 0};
};
static_assert(sizeof(Variant) == 24);

class Object {
public:
    virtual ~Object() = default;
    char padding[0x50] = {};
    uint64_t instanceId = 0;   // at 0x58
    void* scriptInstance = nullptr;
    uint64_t moreFields[6] = {};
};
class Node : public Object {
public:
    uint64_t nodeFields[5] = {};
    StringNameData* group = staticName("_process");   // the same for every node: not the name
    StringNameData* name = nullptr;
    uint64_t tail[4] = {};
};
class Node3D : public Node {};
class CharacterBody3D : public Node3D {};
class Sprite2D : public Node {};

// HashMapElement<StringName, MemberInfo>: next, prev, key, value.
struct MemberElement {
    MemberElement* next = nullptr;
    MemberElement* prev = nullptr;
    StringNameData* key = nullptr;
    int32_t index = 0;
    int32_t padding = 0;
    uint64_t rest[3] = {};
};

// Godot 3's Map<StringName, MemberInfo> element (a red-black tree).
struct MapElement {
    int32_t color = 0;
    int32_t padding = 0;
    MapElement* right = nullptr;
    MapElement* left = nullptr;
    MapElement* parent = nullptr;
    MapElement* next = nullptr;
    MapElement* prev = nullptr;
    StringNameData* key = nullptr;
    int32_t index = 0;
    int32_t padding2 = 0;
};

class GDScript : public Object {
public:
    uint64_t scriptFields[12] = {};
    MapElement* mapRoot = nullptr;   // Godot 3: member_indices is a Map: its root and nil sentinels
    MapElement* mapNil = nullptr;
    uint64_t moreScriptFields[6] = {};
    MemberElement** elements = nullptr;
    uint32_t* hashes = nullptr;
    MemberElement* head = nullptr;
    MemberElement* tailElement = nullptr;
    uint32_t capacityIndex = 0, count = 0;
};

struct ScriptInstanceBase {
    virtual ~ScriptInstanceBase() = default;
};
struct GDScriptInstance : ScriptInstanceBase {
    uint64_t ownerId = 0;
    Object* owner = nullptr;
    GDScript* script = nullptr;
    uint64_t fields[4] = {};
    void* writeProxy = nullptr;
    Variant* members = nullptr;
};

struct ObjectSlot {
    uint64_t word = 0;   // validator, next free, ref-counted
    Object* object = nullptr;
};

inline ObjectSlot* volatile g_objectSlots = nullptr;   // Godot's ObjectDB::object_slots

// Godot 3's ObjectDB::instances: HashMap<ObjectID, Object*>.
struct ObjectMapElement {
    uint32_t hash = 0;
    ObjectMapElement* next = nullptr;
    uint64_t key = 0;
    Object* object = nullptr;
};
struct ObjectMap {
    ObjectMapElement** table = nullptr;
    uint8_t power = 0;
    uint32_t elements = 0;
};
inline ObjectMap g_godot3Objects;

// Godot 3's CowData: a 32-bit refcount and size before the data.
template <typename T>
T* cowData32(size_t count) {
    auto* raw = static_cast<uint32_t*>(std::calloc(1, 8 + count * sizeof(T)));
    raw[0] = 1;
    raw[1] = uint32_t(count);
    return reinterpret_cast<T*>(raw + 2);
}

inline void addObject3(ObjectMap& map, Object* object, uint64_t id) {
    object->instanceId = id;
    auto* element = new ObjectMapElement;
    element->hash = uint32_t(id);
    element->key = id;
    element->object = object;
    const size_t bucket = id & ((size_t(1) << map.power) - 1);
    element->next = map.table[bucket];
    map.table[bucket] = element;
    ++map.elements;
}

inline void addObject(ObjectSlot* slotArray, uint32_t index, Object* object, uint64_t validator, bool refCounted) {
    slotArray[index].word = validator | (refCounted ? uint64_t(1) << 63 : 0);
    slotArray[index].object = object;
    object->instanceId = (validator << 24) | index | (refCounted ? uint64_t(1) << 63 : 0);
}


struct FakeGodotGame {
    CharacterBody3D* player = nullptr;
    Variant* members = nullptr;
};

// Builds the objects and publishes ObjectDB, laid out as Godot 4 or, with
// `godot3`, as Godot 3 (ObjectDB a HashMap, member names in a Map, 32-bit
// CowData sizes).
inline FakeGodotGame buildFakeGodotGame(bool godot3 = false) {
    auto* slotArray = new ObjectSlot[4096]();
    auto* root = new Node;
    root->name = staticName("root");
    auto* world = new Node3D;
    world->name = dynamicName("World");
    auto* player = new CharacterBody3D;
    player->name = dynamicName("Player");
    auto* badge = new Sprite2D;
    badge->name = dynamicName("Badge");
    auto* script = new GDScript;
    auto* plain = new Object;

    const char* names[] = {"health", "gold", "player_name", "inventory", "target"};
    MemberElement* elements[5];
    for (int i = 0; i < 5; ++i) {
        elements[i] = new MemberElement;
        elements[i]->key = dynamicName(names[i]);
        elements[i]->index = i;
    }
    if (!godot3) {
        // Hash order differs from declaration order.
        script->head = elements[1];
        elements[1]->next = elements[0];
        elements[0]->next = elements[3];
        elements[3]->next = elements[2];
        elements[2]->next = elements[4];
        script->tailElement = elements[4];
        script->count = 5;
    } else {
        // gold at the top, health and player_name its children, inventory
        // player_name's right child; in order they follow next.
        auto* nil = new MapElement;
        auto* root = new MapElement;
        MapElement* e[5];
        for (int i = 0; i < 5; ++i) {
            e[i] = new MapElement;
            e[i]->key = elements[i]->key;
            e[i]->index = i;
            e[i]->left = e[i]->right = nil;
        }
        root->left = e[1];
        root->right = nil;
        e[1]->parent = root;
        e[1]->left = e[0];
        e[1]->right = e[2];
        e[0]->parent = e[2]->parent = e[1];
        e[0]->next = e[1];
        e[1]->next = e[2];
        e[2]->next = e[3];
        e[2]->right = e[3];
        e[3]->parent = e[2];
        e[3]->right = e[4];
        e[4]->parent = e[3];
        e[3]->next = e[4];
        e[4]->prev = e[3];
        e[3]->prev = e[2];
        e[2]->prev = e[1];
        e[1]->prev = e[0];
        script->mapRoot = root;
        script->mapNil = nil;
    }

    Variant* members = godot3 ? cowData32<Variant>(5) : cowData<Variant>(5);
    members[0].type = 2;
    members[0].data[0] = 4242;
    members[1].type = 2;
    members[1].data[0] = 777;
    members[2].type = 4;
    members[2].data[0] = reinterpret_cast<uint64_t>(godotString("Wolf"));
    // inventory = [5, 10, 15]: the Variant points at ArrayPrivate (a
    // refcount, in Godot 4 an empty write proxy, then the Variant data).
    Variant* items = godot3 ? cowData32<Variant>(3) : cowData<Variant>(3);
    for (int i = 0; i < 3; ++i) {
        items[i].type = 2;
        items[i].data[0] = uint64_t(5 * (i + 1));
    }
    auto* arrayPrivate = static_cast<uint64_t*>(std::calloc(4, 8));
    arrayPrivate[0] = 1;
    arrayPrivate[godot3 ? 1 : 2] = reinterpret_cast<uint64_t>(items);
    members[3].type = godot3 ? 19 : 28;
    members[3].data[0] = reinterpret_cast<uint64_t>(arrayPrivate);
    auto* instance = new GDScriptInstance;
    instance->owner = player;
    instance->script = script;
    instance->members = members;
    player->scriptInstance = instance;
    if (g_godot48) {
        // The same Variants without the CowData header; count 5, capacity 8.
        auto* local = static_cast<Variant*>(std::calloc(8, sizeof(Variant)));
        std::memcpy(static_cast<void*>(local), members, 5 * sizeof(Variant));
        members = local;
        instance->members = local;
        instance->writeProxy = reinterpret_cast<void*>((uint64_t(8) << 32) | 5);
    }

    if (godot3) {
        delete[] slotArray;
        ObjectMap map;
        map.power = 3;
        map.table = new ObjectMapElement*[8]();
        Object* all[] = {plain, script, root, world, player, badge};
        for (int i = 0; i < 6; ++i) addObject3(map, all[i], 1201 + uint64_t(i) * 3);
        instance->ownerId = player->instanceId;
        // target = the Badge node: Godot 3 keeps the Object* first.
        members[4].type = 17;
        members[4].data[0] = reinterpret_cast<uint64_t>(badge);
        g_godot3Objects = map;
        return FakeGodotGame{player, members};
    }
    if (g_godot48) {
        // A helper node (a draw helper, say) whose script has one variable,
        // the instance list's first: its offsets must not decide alone.
        auto* helperScript = new GDScript;
        auto* only = new MemberElement;
        only->key = dynamicName("owner_ref");
        helperScript->head = helperScript->tailElement = only;
        helperScript->count = 1;
        auto* helper = new Sprite2D;
        helper->name = dynamicName("Helper");
        auto* helperMembers = static_cast<Variant*>(std::calloc(1, sizeof(Variant)));
        helperMembers[0].type = 2;
        helperMembers[0].data[0] = 7;
        auto* helperInstance = new GDScriptInstance;
        helperInstance->owner = helper;
        helperInstance->script = helperScript;
        helperInstance->members = helperMembers;
        helperInstance->writeProxy = reinterpret_cast<void*>((uint64_t(1) << 32) | 1);
        helper->scriptInstance = helperInstance;
        addObject(slotArray, 3, helperScript, 0x17, true);
        addObject(slotArray, 4, helper, 0x18, false);
        helperInstance->ownerId = helper->instanceId;
    }
    addObject(slotArray, 1, plain, 0x11, false);
    addObject(slotArray, 2, script, 0x12, true);
    addObject(slotArray, 5, root, 0x13, false);
    addObject(slotArray, 6, world, 0x14, false);
    addObject(slotArray, 7, player, 0x15, false);
    addObject(slotArray, 9, badge, 0x16, false);
    instance->ownerId = player->instanceId;
    // target = the Badge node: Godot 4 keeps its ObjectID, then the Object*.
    members[4].type = 24;
    members[4].data[0] = badge->instanceId;
    members[4].data[1] = reinterpret_cast<uint64_t>(badge);
    g_objectSlots = slotArray;

    return FakeGodotGame{player, members};
}
