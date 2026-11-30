#pragma once
// Draws a checkable cell (the address list's Active column) as an on/off
// switch and toggles it with a click or Space, instead of a checkbox.
#include <QStyledItemDelegate>

namespace ce::gui {

class ToggleSwitchDelegate : public QStyledItemDelegate {
    Q_OBJECT
public:
    using QStyledItemDelegate::QStyledItemDelegate;
    void paint(QPainter* painter, const QStyleOptionViewItem& option, const QModelIndex& index) const override;
    QSize sizeHint(const QStyleOptionViewItem& option, const QModelIndex& index) const override;
    /// The switch's rectangle inside a cell (tests and hit testing).
    static QRect switchRect(const QRect& cell);

protected:
    bool editorEvent(QEvent* event, QAbstractItemModel* model, const QStyleOptionViewItem& option,
                     const QModelIndex& index) override;
};

} // namespace ce::gui
