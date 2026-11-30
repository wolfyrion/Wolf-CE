// A stand-in for a native Linux Unity game on Mono, for test/native_mono_gate.py:
// a class with instance and static fields, a nested class, a method the game
// keeps calling, and a loop busy enough to lend a thread (as a game's frame
// loop does). Built as Assembly-CSharp.dll, as a Unity game's code is; the
// gate's launcher calls Program.Main.
using System;
using System.Threading;
using System.Runtime.CompilerServices;

namespace Wolf.Game {
    public class Player {
        public int Health = 100;
        public long Gold = 4242;
        public static int Lives = 3;
        public static Player Main;
        [MethodImpl(MethodImplOptions.NoInlining)]
        public int TakeDamage(int amount) { Health -= amount; return Health; }
        public class Inventory { public static int Slots = 12; public int Count = 5; }
        public static Inventory Bag = new Inventory();
    }

    public static class Program {
        public static void Main() {
            Player.Main = new Player();
            Console.WriteLine("READY");
            Console.Out.Flush();
            int shown = Player.Main.Health, lives = Player.Lives;
            for (;;) {
                long work = 0;
                for (int i = 0; i < 2000000; ++i) work += i % 7;
                Thread.Sleep(5);
                int health = Player.Main.TakeDamage(0);
                if (health != shown || Player.Lives != lives) {
                    shown = health; lives = Player.Lives;
                    Console.WriteLine("health " + health + " lives " + lives);
                    Console.Out.Flush();
                }
            }
        }
    }
}
