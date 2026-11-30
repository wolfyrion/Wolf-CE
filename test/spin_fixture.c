// A program that only runs its own code (never parked in a system call), so
// a native call has a thread to run on. Built 32-bit for the {$luacode} test.
int main(void) {
    volatile unsigned long spin = 0;
    for (;;) { spin = spin + 1; }
}
