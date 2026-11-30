// A Godot 4 C# player for test/godot_csharp_gate.py: fields Wolf CE must
// find by name through .NET (Lua's getDotNetDataCollector, find_appearance,
// the Appearance Finder), and a line whenever one of them changes.
using Godot;
using System;

public partial class Player : CharacterBody3D
{
    public static Player Hero;
    public int Health = 4242;
    public int Money = 1234;
    public float SkinTone = 0.5f;
    public Color HairColor = new Color(0.65f, 0.16f, 0.16f);
    private int lastHealth = 4242;
    private float lastSkin = 0.5f;
    private int frames;

    public override void _Ready()
    {
        Hero = this;
        GD.Print("CSHARP_READY ", OS.GetProcessId());
    }

    public override void _Process(double delta)
    {
        frames++;
        if (Health != lastHealth) { lastHealth = Health; GD.Print("health ", Health); }
        if (SkinTone != lastSkin) { lastSkin = SkinTone; GD.Print($"skin {SkinTone:0.00}"); }
        if (frames > 100000) GetTree().Quit();
    }
}
