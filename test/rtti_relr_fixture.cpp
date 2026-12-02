// A small C++ program the RTTI file reader is tested on, linked with packed
// relative relocations (-z pack-relative-relocs) and also without PIE,
// as some distributions and older games build: the reader must still
// find its classes in the file (cecore_test, "packed relocations").
#include <cstdio>

namespace wolf_relr_test {
struct Creature { virtual ~Creature() = default; virtual int health() const { return 1; } };
struct Hero : Creature { int health() const override { return 2; } };
} // namespace wolf_relr_test

int main(int argc, char**) {
    wolf_relr_test::Creature* who = argc > 5 ? new wolf_relr_test::Creature : new wolf_relr_test::Hero;
    std::printf("%d\n", who->health());
    delete who;
    return 0;
}
