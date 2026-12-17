#include "gui/app_paths.hpp"

#include <QCoreApplication>
#include <QDir>
#include <QDirIterator>
#include <QFile>
#include <QFileInfo>
#include <QStandardPaths>
#include <QStringList>

namespace ce::gui {
namespace {

QString named(QStandardPaths::StandardLocation where) {
    const QString org = QCoreApplication::organizationName().isEmpty() ? QStringLiteral("WolfCE")
                                                                        : QCoreApplication::organizationName();
    const QString dir = QStandardPaths::writableLocation(where) + "/" + org;
    QDir().mkpath(dir);
    return dir;
}

// Copies every file under `from` into `to` (which must not exist yet).
int copyTree(const QString& from, const QString& to) {
    int copied = 0;
    QDirIterator it(from, QDir::Files | QDir::Hidden, QDirIterator::Subdirectories);
    while (it.hasNext()) {
        const QString file = it.next();
        const QString target = to + "/" + QDir(from).relativeFilePath(file);
        QDir().mkpath(QFileInfo(target).absolutePath());
        if (QFile::copy(file, target)) ++copied;
    }
    return copied;
}

} // namespace

QString wolfDataFolder() { return named(QStandardPaths::GenericDataLocation); }
QString wolfConfigFolder() { return named(QStandardPaths::GenericConfigLocation); }
QString wolfAutorunFolder() { return wolfConfigFolder() + "/autorun"; }

QString migrateOldFolders() {
    QStringList done;
    const QString data = QStandardPaths::writableLocation(QStandardPaths::GenericDataLocation);
    const QString config = QStandardPaths::writableLocation(QStandardPaths::GenericConfigLocation);
    const QString oldTables = data + "/cecore/Cheat Engine/tables";
    const QString newTables = wolfDataFolder() + "/tables";
    if (QDir(oldTables).exists() && !QDir(newTables).exists()) {
        const int n = copyTree(oldTables, newTables);
        done << QString("%1 table(s) to %2").arg(n).arg(newTables);
    }
    const QString oldAutorun = config + "/cecore/Cheat Engine/autorun";
    if (QDir(oldAutorun).exists() && !QDir(wolfAutorunFolder()).exists()) {
        const int n = copyTree(oldAutorun, wolfAutorunFolder());
        done << QString("%1 autorun script(s)").arg(n);
    }
    const QString oldSettings = config + "/cecore/Cheat Engine.conf";
    const QString newSettings = wolfConfigFolder() + "/" + QCoreApplication::applicationName() + ".conf";
    if (QFile::exists(oldSettings) && !QFile::exists(newSettings)) {
        QFile in(oldSettings);
        if (in.open(QIODevice::ReadOnly)) {
            QByteArray text = in.readAll();
            // Recent tables, the tables list and per-game choices name files in
            // the old tables folder: point them at the copies.
            text.replace(oldTables.toUtf8(), newTables.toUtf8());
            QFile out(newSettings);
            if (out.open(QIODevice::WriteOnly) && out.write(text) == text.size()) done << "settings";
        }
    }
    return done.join(", ");
}

QProcessEnvironment gameEnvironment(QProcessEnvironment env) {
    const QString bundled = env.value(QStringLiteral("WOLFCE_BUNDLED_LIBSTDCXX"));
    env.remove(QStringLiteral("WOLFCE_BUNDLED_LIBSTDCXX"));
    if (bundled.isEmpty() || !env.contains(QStringLiteral("LD_LIBRARY_PATH"))) return env;
    QStringList kept;
    for (const QString& dir : env.value(QStringLiteral("LD_LIBRARY_PATH")).split(QLatin1Char(':')))
        if (dir != bundled) kept << dir;
    if (kept.isEmpty() || (kept.size() == 1 && kept.first().isEmpty())) env.remove(QStringLiteral("LD_LIBRARY_PATH"));
    else env.insert(QStringLiteral("LD_LIBRARY_PATH"), kept.join(QLatin1Char(':')));
    return env;
}

} // namespace ce::gui
