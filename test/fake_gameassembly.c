// A stand-in GameAssembly.so for the native IL2CPP static field test: the
// exports Wolf CE calls, with one class (Game.Player in Assembly-CSharp)
// whose statics exist only after its static constructor ran.
#include <stdint.h>
#include <string.h>

static int domain, assembly, image, klass;
static uint8_t statics[16] = {0x57, 0x4f, 0x4c, 0x46};   // "WOLF"
int fake_il2cpp_inits;   // how often the static constructor ran

void* il2cpp_domain_get(void) { return &domain; }
void* il2cpp_domain_assembly_open(void* d, const char* name) {
    return d == &domain && name && strcmp(name, "Assembly-CSharp") == 0 ? &assembly : 0;
}
void* il2cpp_assembly_get_image(void* a) { return a == &assembly ? &image : 0; }
void* il2cpp_class_from_name(void* i, const char* ns, const char* name) {
    return i == &image && ns && name && strcmp(ns, "Game") == 0 && strcmp(name, "Player") == 0 ? &klass : 0;
}
void il2cpp_runtime_class_init(void* k) { if (k == &klass) ++fake_il2cpp_inits; }
void* il2cpp_class_get_static_field_data(void* k) { return k == &klass && fake_il2cpp_inits ? statics : 0; }

// The runtime's classes and fields, for the IL2CPP agent: one image with
// Game.Player (health, speed, a static count) and Game.Boss, whose parent
// is Game.Player (a declared field of its own, hp).
typedef struct { const char* name; int offset; int flags; int type; } FakeField;
typedef struct FakeClass { const char* ns; const char* name; struct FakeClass* parent; const FakeField* fields; int count; } FakeClass;
static const FakeField playerFields[] = {{"health", 0x10, 0x1, 8}, {"speed", 0x14, 0x1, 0xC}, {"count", 0x0, 0x11, 8}};
static const FakeField bossFields[] = {{"hp", 0x18, 0x1, 0xC}};
static FakeClass player = {"Game", "Player", 0, playerFields, 3};
static FakeClass boss = {"Game", "Boss", &player, bossFields, 1};
static void* assemblies[1] = {&assembly};
static int types[16];

void** il2cpp_domain_get_assemblies(void* d, size_t* size) {
    if (d != &domain || !size) return 0;
    *size = 1;
    return assemblies;
}
const char* il2cpp_image_get_name(void* i) { return i == &image ? "Assembly-CSharp.dll" : 0; }
size_t il2cpp_image_get_class_count(void* i) { return i == &image ? 2 : 0; }
void* il2cpp_image_get_class(void* i, size_t index) { return i != &image ? 0 : index == 0 ? (void*)&player : index == 1 ? (void*)&boss : 0; }
static FakeClass* fake(void* k) { return k == &player || k == &boss ? (FakeClass*)k : 0; }
const char* il2cpp_class_get_name(void* k) { return fake(k) ? fake(k)->name : 0; }
const char* il2cpp_class_get_namespace(void* k) { return fake(k) ? fake(k)->ns : 0; }
int il2cpp_class_get_flags(void* k) { return fake(k) ? 0x1 : 0; }   // public
void* il2cpp_class_get_parent(void* k) { return fake(k) ? fake(k)->parent : 0; }
const FakeField* il2cpp_class_get_fields(void* k, void** iter) {
    FakeClass* c = fake(k);
    if (!c || !iter) return 0;
    const FakeField* next = *iter ? (const FakeField*)*iter + 1 : c->fields;
    if (next >= c->fields + c->count) return 0;
    *iter = (void*)next;
    return next;
}
const char* il2cpp_field_get_name(const FakeField* f) { return f->name; }
size_t il2cpp_field_get_offset(const FakeField* f) { return (size_t)f->offset; }
int il2cpp_field_get_flags(const FakeField* f) { return f->flags; }
const int* il2cpp_field_get_type(const FakeField* f) { types[f->type & 15] = f->type; return &types[f->type & 15]; }
int il2cpp_type_get_type(const int* t) { return *t; }
void* il2cpp_thread_attach(void* d) { return d == &domain ? &domain : 0; }
