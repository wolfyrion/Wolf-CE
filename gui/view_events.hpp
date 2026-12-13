#pragma once
// Events of the Memory Viewer's panes for table Lua (CE's OnAddressChange,
// OnByteSelect, OnSelectionChange), without the panes linking the Lua code:
// the Lua side puts one hook on a pane's "ceViewEvents" property, and the
// pane calls it when what it shows or selects changed.
#include <QImage>
#include <QObject>
#include <QString>
#include <QVariant>
#include <cstdint>
#include <functional>

namespace ce::gui {
using ViewEventHook = std::function<void(QObject* pane, const char* event, uint64_t a, uint64_t b)>;
/// Text a pane is about to draw (CE's OnValueRender, OnCharacterRender):
/// returns the text to draw instead, or `text` itself.
using ViewTextHook = std::function<QString(QObject* pane, const char* event, uint64_t address, const QString& text)>;

/// A picture table Lua draws above or below a disassembler line (CE's
/// OnExtraLineRender). x and y are where in the picture's strip it goes;
/// -1 centres it across the view, or puts it at the strip's top.
struct LineImage {
    QImage image;
    int x = -1;
    int y = -1;
};
using ViewLineImageHook = std::function<LineImage(QObject* pane, uint64_t address, bool above, bool selected)>;

inline void sendViewEvent(QObject* pane, const char* event, uint64_t a, uint64_t b) {
    const QVariant hook = pane->property("ceViewEvents");
    if (!hook.isValid()) return;
    const auto call = hook.value<ViewEventHook>();
    if (call) call(pane, event, a, b);
}
/// The pane's text hook, empty when table Lua set none.
inline ViewTextHook viewTextHook(const QObject* pane) {
    const QVariant hook = pane->property("ceViewText");
    return hook.isValid() ? hook.value<ViewTextHook>() : ViewTextHook();
}
/// The disassembler's picture hook, empty when table Lua set none.
inline ViewLineImageHook viewLineImageHook(const QObject* pane) {
    const QVariant hook = pane->property("ceViewLineImage");
    return hook.isValid() ? hook.value<ViewLineImageHook>() : ViewLineImageHook();
}
} // namespace ce::gui

Q_DECLARE_METATYPE(ce::gui::ViewEventHook)
Q_DECLARE_METATYPE(ce::gui::ViewTextHook)
Q_DECLARE_METATYPE(ce::gui::ViewLineImageHook)
