// The source of fuzz/corpus/dotnet_metadata/wolffixture.dll, which
// test_dotnet_metadata reads. Rebuilt with the .NET SDK: a class library
// (net10.0, AssemblyName WolfFixture, Version 1.2.3.4, DebugType none).
using System.Collections.Generic;
namespace Game {
    public class Unit { public int health; public float speed; }
    public class PlayerData : Unit {
        public long gold;
        public string name;
        public static int count;
        public const int MaxLevel = 99;
        public List<Item> items;
        public Dictionary<string, int[]> flags;
        public double[,] grid;
        public Item[] slots;
        public Stats stats;
        public Kind kind;
        public class Inner { public bool open; }
    }
    public class Item { public byte id; }
    public struct Stats { public short attack; public ushort defense; }
    public enum Kind { A, B }
    public interface IThing { }
    public class Box<T> { public T value; }
}
