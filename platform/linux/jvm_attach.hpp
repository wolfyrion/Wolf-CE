#pragma once
/// A running Java game's JVM (HotSpot: OpenJDK, Oracle, Temurin...), asked
/// the way jcmd asks it, with no JDK installed: Wolf CE makes the JVM start
/// its attach listener (an .attach_pid file and SIGQUIT, which a HotSpot JVM
/// answers by opening /tmp/.java_pid<pid>), then sends a diagnostic command
/// over that socket and reads the answer. The JVM serves only its own user.
///
/// Read only: the commands allowed (javaCommandAllowed) report and change
/// nothing in the game. Objects and fields need Wolf CE's helper in the
/// game (javaAgentRequest), which the user allows first. GC.class_histogram runs a full collection first (a
/// short pause) so it counts the objects in use.
///
/// Never sent to a process that is not a JVM: SIGQUIT ends most programs.

#include <sys/types.h>

#include <cstdint>
#include <expected>
#include <string>
#include <vector>

namespace ce::os {

/// True when `pid` runs a HotSpot JVM (libjvm.so is mapped).
bool isJavaProcess(pid_t pid);

/// Whether a jcmd command line ("VM.version", "GC.class_histogram") is one of
/// the read-only commands Wolf CE sends: VM.version, VM.uptime,
/// VM.command_line, VM.system_properties, VM.flags, GC.class_histogram,
/// GC.heap_info, Thread.print, VM.classloader_stats and help.
bool javaCommandAllowed(const std::string& commandLine);

/// Runs a jcmd command in the JVM of `pid` and returns its text. Starts the
/// JVM's attach listener when it is not running yet.
std::expected<std::string, std::string> javaCommand(pid_t pid, const std::string& commandLine, int timeoutMs = 20000);

struct JavaClassCount {
    std::string name;        // as Java writes it: "com.game.Player", "int[]"
    uint64_t instances = 0;
    uint64_t bytes = 0;
};

/// A field of a Java class, and its value in one object (or the class, for a
/// static field) when the helper read one.
struct JavaFieldValue {
    std::string name;
    std::string signature;   // the JVM's: "I", "D", "Ljava/lang/String;"
    bool isStatic = false;
    std::string value;       // as the helper wrote it: 100, 2.5, true, "text", null, Lcom/game/Item;
    std::string owner;       // the declaring class ("com.game.Entity"), from fields only
};
/// One live object of a class: its tag (the helper's name for it, which
/// follows the object when the collector moves it) and its fields' values.
struct JavaObjectValues {
    long long tag = 0;
    std::vector<JavaFieldValue> fields;
};

/// Runs a command of Wolf CE's Java helper (plugins/java_agent.c), which
/// the JVM loads for it (the attach "load" command): "fields <class>",
/// "objects <class> <limit>" or "set <class> <tag|static> <field> <value>".
/// The helper changes the game only for "set". The answer text, or why not.
std::expected<std::string, std::string> javaAgentRequest(pid_t pid, const std::string& agentPath,
                                                         const std::vector<std::string>& words, int timeoutMs = 30000);
/// The helper's "fields" answer: the class's fields, its superclasses' too.
std::vector<JavaFieldValue> parseJavaAgentFields(const std::string& text);
/// The helper's "objects" answer: the objects, and the statics into `statics`.
std::vector<JavaObjectValues> parseJavaAgentObjects(const std::string& text, std::vector<JavaFieldValue>* statics = nullptr);
/// A field signature as Java writes the type: "I" is "int", "[J" is "long[]",
/// "Ljava/lang/String;" is "java.lang.String".
std::string javaTypeName(const std::string& signature);

/// The rows of GC.class_histogram's text, in its order (most bytes first).
std::vector<JavaClassCount> parseJavaClassHistogram(const std::string& text);
/// A JVM class name as Java source writes it: "[I" is "int[]",
/// "[Ljava.lang.String;" is "java.lang.String[]"; other names as they are.
std::string javaSourceClassName(const std::string& jvmName);

} // namespace ce::os
