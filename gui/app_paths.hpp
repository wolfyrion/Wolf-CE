#pragma once
/// Wolf CE's own folders: ~/.local/share/WolfCE (tables) and ~/.config/WolfCE
/// (autorun scripts; settings are ~/.config/WolfCE/WolfCE.conf), named after
/// the organization the application sets (tests set their own, so they never
/// touch the user's folders). migrateOldFolders() copies the tables, autorun
/// scripts and settings of the builds that were still called Cheat Engine.

#include <QString>

namespace ce::gui {

QString wolfDataFolder();     // created when missing
QString wolfConfigFolder();   // created when missing
QString wolfAutorunFolder();  // wolfConfigFolder() + "/autorun" (not created)
/// Once, before the first QSettings use: copies ~/.local/share/cecore/Cheat
/// Engine/tables, ~/.config/cecore/Cheat Engine/autorun and ~/.config/cecore/
/// Cheat Engine.conf to the Wolf CE folders when those do not exist yet, with
/// table paths in the settings pointed at the new tables folder. The old
/// folders stay as they are. Returns what was copied, for the log.
QString migrateOldFolders();

} // namespace ce::gui
