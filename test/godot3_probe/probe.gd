extends SceneTree
# A tiny Godot 3 "game" for test/godot_gate.py (WOLFCE_GODOT3): a world with
# a player whose script has health, gold, a name and a skin tone. It prints READY, then a
# line each time health changes, and quits after a while.
var player_script = GDScript.new()
var player
var last = 0
var last_skin = 0.5
var frames = 0

func _initialize():
	player_script.source_code = "extends KinematicBody\nvar health = 4242\nvar gold = 777\nvar player_name = \"Wolf\"\nvar inventory = [5, 10, 15]\nvar stats = {\"str\": 12, \"dex\": 9}\nvar skin_tone = 0.5\n"
	player_script.reload()
	var world = Spatial.new()
	world.name = "World"
	player = KinematicBody.new()
	player.name = "Player"
	player.set_script(player_script)
	world.add_child(player)
	var sprite = Sprite.new()
	sprite.name = "Badge"
	world.add_child(sprite)
	root.add_child(world)
	last = player.get("health")
	print("READY ", player.get_instance_id(), " ", last)

func _idle(_delta):
	frames += 1
	var now = player.get("health")
	if now != last:
		last = now
		print("health ", now)
	var skin = player.get("skin_tone")
	if skin != last_skin:
		last_skin = skin
		print("skin %.2f" % skin)
	return frames > 60000
