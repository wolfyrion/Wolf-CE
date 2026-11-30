// Offscreen smoke test for light/dark theme support. Verifies that applyTheme
// actually swaps the application stylesheet (so the Settings toggle has a live
// effect), updates custom-view palettes, and honors the saved theme preference.
// Regression guard for the "theme toggle does nothing" bug.
//
// Run under QT_QPA_PLATFORM=offscreen. Prints one summary line; exits non-zero on
// failure (like gui_debugger_smoke).

#include "gui/theme.hpp"

#include <QApplication>
#include <QSettings>
#include <cstdio>
#include <QTemporaryDir>
#include <QPalette>

int main(int argc, char** argv) {
    qputenv("QT_QPA_PLATFORM", "offscreen");   // no display needed (CI-safe)
    QTemporaryDir config;
    qputenv("XDG_CONFIG_HOME", config.path().toUtf8());
    QApplication app(argc, argv);
    app.setApplicationName("Cheat Engine");
    app.setOrganizationName("cecore");

    // Palette subscribers run on every theme switch, keep their own state, and
    // stop with the object they belong to.
    int notified = 0, ownCount = 0;
    auto* subscriber = new QObject(&app);
    ce::gui::onApplicationPaletteChange(subscriber, [&notified, &ownCount, mine = 0]() mutable {
        ++notified;
        ownCount = ++mine;
    });

    QSettings().setValue(ce::gui::kDarkThemeKey, false);
    ce::gui::applyTheme(false);
    const QString light = app.styleSheet();
    bool lightPalette = !ce::gui::isDarkTheme() && app.palette().color(QPalette::Base).lightness() > 128;
    QSettings().setValue(ce::gui::kCrimsonThemeKey, false);   // plain Dark: the blue colors
    ce::gui::applyTheme(true);
    const QString dark = app.styleSheet();
    bool darkPalette = ce::gui::isDarkTheme() && app.palette().color(QPalette::Base).lightness() < 128;
    // Crimson (Wolf CE's default dark look): the same sheet in crimson colors.
    QSettings().setValue(ce::gui::kCrimsonThemeKey, true);
    ce::gui::applyTheme(true);
    const QString crimson = app.styleSheet();
    const bool crimsonApplied = crimson.contains("#1c1014") && crimson.contains("#e8405a") && !crimson.contains("#89b4fa") &&
                                app.palette().color(QPalette::Base).lightness() < 128 && ce::gui::isCrimsonTheme();
    QSettings().remove(ce::gui::kCrimsonThemeKey);
    // Midnight with the teal accent: the variant's surfaces, the accent in
    // place of the variant's own, and the same in the palette's link color.
    QSettings().setValue(ce::gui::kThemeVariantKey, "midnight");
    QSettings().setValue(ce::gui::kAccentKey, "teal");
    ce::gui::applyTheme(true);
    const QString midnight = app.styleSheet();
    const QString teal = ce::gui::accentColor("teal", true).name();
    const bool variantApplied = midnight.contains("#101114") && midnight.contains(teal) && !midnight.contains("#7aa8ff") &&
                                !midnight.contains("#89b4fa") && app.palette().color(QPalette::Link).name() == teal &&
                                ce::gui::darkVariant() == "midnight" && !ce::gui::isCrimsonTheme();
    // The light theme takes its own shade of the accent.
    ce::gui::applyTheme(false);
    const bool lightAccent = app.styleSheet().contains(ce::gui::accentColor("teal", false).name()) && !app.styleSheet().contains("#2f6fed");
    QSettings().remove(ce::gui::kThemeVariantKey);
    QSettings().remove(ce::gui::kAccentKey);
    if (!variantApplied || !lightAccent) { std::fprintf(stderr, "theme variant=%d lightAccent=%d\n", variantApplied, lightAccent); return 1; }

    // Light sheet: modern soft-grey canvas, no dark base color. Dark sheet: Catppuccin base.
    const bool lightApplied = light.contains("#f4f5f7") && !light.contains("#1e1e2e");
    const bool darkApplied  = dark.contains("#1e1e2e") && dark.contains("#cdd6f4");
    const bool differ       = !light.isEmpty() && !dark.isEmpty() && light != dark;

    // A saved light preference must override the currently active dark palette.
    QSettings s;
    s.setValue(ce::gui::kDarkThemeKey, false);
    ce::gui::applyStoredTheme();
    const bool defaultLight = (ce::gui::isDarkTheme() == false);

    const int notifiedWhileAlive = notified;
    delete subscriber;
    ce::gui::applyTheme(true);
    ce::gui::applyTheme(false);
    const bool paletteNotified = notifiedWhileAlive >= 2 && ownCount == notifiedWhileAlive &&
                                 notified == notifiedWhileAlive;

    const bool ok = lightApplied && darkApplied && differ && defaultLight && lightPalette && darkPalette &&
                    paletteNotified && crimsonApplied;
    std::printf("crimson theme: %s\n", crimsonApplied ? "OK" : "FAILED");
    std::printf("gui theme smoke: %s (lightApplied=%d darkApplied=%d differ=%d defaultLight=%d "
                "paletteNotified=%d [%d/%d])\n",
                ok ? "OK" : "FAILED", lightApplied, darkApplied, differ, defaultLight, paletteNotified,
                notifiedWhileAlive, notified);
    return ok ? 0 : 1;
}
