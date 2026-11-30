// An assembly for injectDotNetDLL in test/native_mono_gate.py: CE's form,
// a public static int method taking one string.
namespace Wolf.Inject {
    public static class Entry {
        public static int Run(string parameter) {
            return int.Parse(parameter) * 2 + (Wolf.Game.Player.Main != null ? 1 : 0);
        }
        public static int Throw(string parameter) { throw new System.Exception(parameter); }
    }
}
