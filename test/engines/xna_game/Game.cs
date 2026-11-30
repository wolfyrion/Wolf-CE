// A small XNA game (MonoGame and FNA) for test/engine_games_gate.py: a player whose look
// (skin tone, hair colour, height) and money Wolf CE must find by name, and
// a frame counter the game moves. It prints what it holds every 30 frames,
// so the gate sees a change Wolf CE made.
using System;
using Microsoft.Xna.Framework;
using Microsoft.Xna.Framework.Graphics;

namespace WolfPack
{
    public class Player
    {
        public float SkinTone = 0.5f;
        public Color HairColor = new Color(165, 42, 42, 255);
        public float Height = 1.75f;
        public int Money = 1234;
    }

    public class WolfGame : Game
    {
        public static Player Hero = new Player();
        public static int Frames;
        readonly GraphicsDeviceManager graphics;

        public WolfGame()
        {
            graphics = new GraphicsDeviceManager(this) { PreferredBackBufferWidth = 320, PreferredBackBufferHeight = 240 };
            IsFixedTimeStep = true;
            TargetElapsedTime = TimeSpan.FromSeconds(1.0 / 30);
        }

        protected override void LoadContent()
        {
            Console.WriteLine("XNA_READY " + Environment.ProcessId);
            base.LoadContent();
        }

        protected override void Update(GameTime time)
        {
            Frames++;
            if (Frames % 30 == 0)
                Console.WriteLine($"skin {Hero.SkinTone:0.00} money {Hero.Money} frames {Frames}");
            base.Update(time);
        }

        protected override void Draw(GameTime time)
        {
            GraphicsDevice.Clear(Hero.HairColor);
            base.Draw(time);
        }
    }

    public static class Program
    {
        public static void Main()
        {
            using var game = new WolfGame();
            game.Run();
        }
    }
}
