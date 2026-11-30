// A stand-in for a .NET (CoreCLR) game, as Stardew Valley and other XNA/FNA
// games on .NET are, for test/coreclr_gate.py: the same shape as
// native_mono_game.cs (a class with instance and static fields, a nested
// class, a method the game keeps calling), so the .NET data collector is
// checked the same way on both runtimes.
using System;
using System.Threading;
using System.Runtime.CompilerServices;

namespace Wolf.Game {
    public class Actor { public int Level = 7; }
    public class Player : Actor {
        public int Health = 100;
        public long Gold = 4242;
        public string Name = "Wolf";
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
            Player.Main.TakeDamage(0);   // compiled before the checks look for its code
            Console.WriteLine("READY");
            Console.Out.Flush();
            int shown = Player.Main.Health, lives = Player.Lives;
            for (;;) {
                Thread.Sleep(20);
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
