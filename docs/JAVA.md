# Java games

Minecraft (Java Edition), Project Zomboid, Starsector, Slay the Spire and
many other games run on a Java virtual machine, usually HotSpot (OpenJDK,
Temurin, Oracle). Started on 22 November 2026 with what the JVM itself can
tell, then objects and their values through a helper. The JVM tells: its version, and every class with how many objects of it exist and
how many bytes they take. That points at the class that holds the player
(three `Player` objects in a running game, not three thousand).

```bash
wolfce-cli java <pid>                       # the JVM's version
wolfce-cli java <pid> classes player        # classes whose name holds "player": objects, bytes
wolfce-cli java <pid> VM.flags              # a read-only jcmd command
```

In Wolf CE: Game Engines > Java classes... with the game open; filter by name,
Refresh to count again, or **Find the player** for the game's classes most
likely to hold the player's values (Player, Hero, PlayerData...), best
first (the JDK's own classes left out).

```lua
for _, c in ipairs(javaClasses("player")) do print(c.Name, c.Instances, c.Bytes) end
print(javaCommand("VM.version"))
```

## How

The same way the JDK's `jcmd` does, with no JDK installed: Wolf CE writes
an `.attach_pid<pid>` file in the game's working directory and sends the
JVM SIGQUIT, which HotSpot answers by opening its attach socket
(`/tmp/.java_pid<pid>`, also inside a Steam runtime container), then sends
one diagnostic command and reads the answer. The JVM serves only its own
user. Wolf CE checks first that the process maps `libjvm.so`, as SIGQUIT
would end most other programs.

Only commands that report and change nothing are sent: `VM.version`,
`VM.uptime`, `VM.command_line`, `VM.system_properties`, `VM.flags`,
`GC.class_histogram`, `GC.heap_info`, `Thread.print`,
`VM.classloader_stats` and `help`, with options but no file names or
values. `GC.class_histogram` runs a full collection first, a short pause in
the game, so it counts the objects in use.

A game started with `-XX:+DisableAttachMechanism` does not answer. Checked
on OpenJDK 27 on this project's machine (`cecore_test` starts a small Java
program and counts its objects).

## Objects and their values

Java moves objects in memory whenever it collects, so an address found by a
scan stops being right after a while. Wolf CE reads and changes them through
a small helper the game's JVM loads on request (`libwolfce_java_agent.so`, a
JVMTI agent, through the same attach interface: the "load" command). The
helper names each object by a JVMTI tag, which follows the object when the
collector moves it, so an object found once stays the same object.

In Game Engines > Java classes..., double-click a class: after a Yes, the helper
lists its live objects (after a collection, so only objects in use) with
every field's value, its superclasses' too, and the class's static fields.
Edit a number or a boolean to change it in the game. Strings and references
are shown, not changed.

```bash
wolfce-cli java <pid> fields com.game.Player
wolfce-cli java <pid> objects com.game.Player 10
wolfce-cli java <pid> set com.game.Player <tag> health 9999
wolfce-cli java <pid> set com.game.World static timeOfDay 0.5
```

```lua
local players, statics = javaObjects("com.game.Player")
print(players[1].Tag, players[1].Fields.health, statics.instanceCount)
javaSetField("com.game.Player", players[1].Tag, "health", 9999)
javaSetField("com.game.World", "static", "timeOfDay", 0.5)
for _, f in ipairs(javaFields("com.game.Player")) do print(f.Name, f.Type, f.Owner) end
```

A class is named as Java writes it, an inner class with `$`
(`Game$Hero`). The helper reads only, except for `set`. JDK 21 and later
print a warning when a helper loads this way; a later JDK may refuse it
unless the game runs with `-XX:+EnableDynamicAgentLoading` (add it to the
game's launch options). The helper is built when the JDK's headers are
there at build time (`jni.h`, `jvmti.h`); the release packages include it.
Checked on OpenJDK 27 (`cecore_test` and `gui_engines_smoke` start small Java
programs, read their objects and set a value).

## Freezing a value

An address does not stay right in Java, so a frozen Java value is kept by
the helper itself: its own thread in the game sets the field ten times a
second. In Game Engines > Java classes..., right-click a number: **Freeze at ...**
keeps that object's field now; **Add to Table, Frozen...** adds a table
script that, while enabled, keeps the field of every live object of the
class (or the static field) at that value, and lets go when disabled. It
names the class, not an object, so the script keeps working after the game
restarts.

```bash
wolfce-cli java <pid> freeze com.game.Player all health 9999
wolfce-cli java <pid> frozen
wolfce-cli java <pid> unfreeze com.game.Player all health
```

```lua
javaFreeze("com.game.Player", "all", "health", 9999)   -- or a tag, or "static"
javaUnfreeze("com.game.Player", "all", "health")
```

"all" means the objects alive when it is frozen (after a collection);
numbers and booleans only. A frozen value stays frozen until it is
unfrozen or the game ends.
