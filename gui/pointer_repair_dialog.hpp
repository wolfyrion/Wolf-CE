#pragma once
/// Repair Pointer Path...: a pointer record that no longer reads after a game
/// update. The game's pointers are read once (in the background), then paths
/// with the record's own offsets from other static slots near the old base
/// are listed, most likely first (scanner/pointer_repair). With the value the
/// user sees in the game, paths that lead to it come first. Nothing changes
/// until the user picks a path.

#include "core/types.hpp"
#include "scanner/pointer_repair.hpp"

#include <QDialog>
#include <QString>

#include <sys/types.h>

class QLabel;
class QLineEdit;
class QPushButton;
class QTableWidget;

namespace ce::gui {

class PointerRepairDialog : public QDialog {
    Q_OBJECT
public:
    PointerRepairDialog(pid_t pid, const ce::PointerPath& broken, ce::ValueType type, QWidget* parent = nullptr);
    ~PointerRepairDialog() override;

    /// Read the game's pointers and list the candidates (in the background;
    /// searchFinished follows).
    void search();
    /// The chosen path as a record address ("[[game.exe+1a0]+0x20]+0x8").
    QString chosenExpression() const { return chosen_; }
    QTableWidget* results() const { return results_; }
    QLineEdit* valueEdit() const { return value_; }
    bool searching() const { return searching_; }

signals:
    void searchFinished(int candidates);

private:
    void showCandidates(const std::vector<ce::PointerRepairCandidate>& found, const std::vector<QString>& values, bool withValue);

    pid_t pid_;
    ce::PointerPath broken_;
    ce::ValueType type_;
    QString chosen_;
    bool searching_ = false;
    std::shared_ptr<bool> alive_;
    QLineEdit* value_;
    QPushButton* find_;
    QPushButton* use_;
    QTableWidget* results_;
    QLabel* status_;
};

} // namespace ce::gui
