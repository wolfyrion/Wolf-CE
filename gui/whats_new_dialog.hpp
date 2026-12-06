#pragma once
/// What is new in this version (core/whats_new): shown once on the first
/// start of a new version, and by Help > What's New... at any time.

#include "core/whats_new.hpp"

#include <QDialog>

#include <vector>

class QCheckBox;
class QTextBrowser;

namespace ce::gui {

class WhatsNewDialog : public QDialog {
    Q_OBJECT
public:
    /// `afterUpdate`: opened by itself on the first start of a version, with
    /// the box that stops that.
    WhatsNewDialog(const std::vector<ce::ReleaseNotes>& releases, bool afterUpdate, QWidget* parent = nullptr);

    /// The Markdown shown, for tests.
    QString markdownForTest() const { return markdown_; }

    /// The settings keys: the last version whose notes were seen, and the
    /// user's choice not to see them after updates.
    static constexpr const char* kLastSeenKey = "whatsNew/lastSeen";
    static constexpr const char* kHiddenKey = "whatsNew/hidden";

    /// What to show on this start: the notes of the versions since the last
    /// one seen, or nothing (already seen, switched off, or a first start
    /// ever: `existingUser` false). Records this version as seen.
    static std::vector<ce::ReleaseNotes> notesForStart(const QString& current, bool existingUser);

private:
    QString markdown_;
    QTextBrowser* text_ = nullptr;
    QCheckBox* hide_ = nullptr;
};

} // namespace ce::gui
