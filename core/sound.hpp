#pragma once
/// Sounds for tables: playing a sound file (paplay, else aplay), reading text
/// aloud (spd-say), Wolf CE's own short tones for a cheat switched on and off,
/// and a hotkey's ActivateSound/DeactivateSound as Cheat Engine tables give
/// them (a file embedded in the table, the built-in "Activate"/"Deactivate",
/// or text to speak). Nothing waits: the players run detached.
#include <string>

namespace ce {

/// Plays `path` in the background.
void playSoundFile(const std::string& path);

/// Reads `text` aloud in the background (English when `english`).
void speakText(const std::string& text, bool english);

/// Wolf CE's own tone for switching a cheat on (`activate`) or off: a short
/// generated WAV file in the cache folder (made on first use). Empty when it
/// cannot be written.
std::string builtinToneFile(bool activate);

/// The file to play for a hotkey sound named `name` (CE's ActivateSound or
/// DeactivateSound text): a file of that name embedded in the table
/// (`rawSectionsXml`, with or without ".wav"), written to the cache folder,
/// else Wolf CE's tone for "Activate" or "Deactivate". Empty when none fits.
std::string hotkeySoundFile(const std::string& name, const std::string& rawSectionsXml);

/// What a hotkey does when it switches a record: play `name`, or with
/// `speak` read it aloud.
void playHotkeySound(const std::string& name, bool speak, const std::string& rawSectionsXml);

} // namespace ce
