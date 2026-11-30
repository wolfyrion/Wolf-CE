# Wolf CE's Ren'Py test game (test/renpy_game_gate.py): a few store
# variables of each kind, one that counts up while the game runs, and no
# menus to click through.
default money = 1234
default affection = 7
default hair_color = "auburn"
default skin_tone = 0.5
default has_key = True
default wolf_marker = 31337
default frames = 0

# Returning from the main menu starts the game at once.
label main_menu:
    return

label start:
    jump tick

# shown is a copy (a new float object): skin_tone's own object is the one
# Wolf CE changes in place, and the game prints what it sees.
default shown = -1.0

label tick:
    $ frames += 1
    if skin_tone != shown:
        $ shown = skin_tone * 1.0
        $ import sys
        $ sys.stdout.write("SKIN %.2f\n" % shown)
        $ sys.stdout.flush()
    $ renpy.pause(0.2, hard=True)
    jump tick
