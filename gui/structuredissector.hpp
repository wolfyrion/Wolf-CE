#pragma once
#include "platform/process_api.hpp"
#include "analysis/rtti.hpp"
#include "core/types.hpp"
#include "core/ct_file.hpp"
#include "analysis/unreal_finder.hpp"
#include "analysis/godot_reader.hpp"
#include <optional>
#include <QMainWindow>
#include <QTableWidget>
#include <QLineEdit>
#include <QSpinBox>
#include <QTimer>
#include <functional>
#include <memory>

namespace ce::gui {

class StructureDissector : public QMainWindow {
    Q_OBJECT
public:
    explicit StructureDissector(ce::ProcessHandle* proc, uintptr_t baseAddr = 0, QWidget* parent = nullptr);

    /// The target exited (its ProcessHandle is about to be freed): stop the refresh
    /// timer and drop the process pointer so nothing reads the freed handle. The
    /// last dissection stays frozen on screen.
    void detachFromTarget();

    // Called when the user adds a field to the address list.
    using AddToListFn = std::function<void(uintptr_t addr, ce::ValueType type, const QString& desc)>;
    void setAddToListCallback(AddToListFn fn) { addToListCb_ = std::move(fn); }

    // Add every named field to the address list (base+offset, guessed type, field
    // name), so a labelled or type-as'd struct lands in the cheat table in one action.
    // Returns the number of fields added.
    int addAllFieldsToList();

    /// Compare the base structure with these (Changed Addresses' "Open dissect
    /// data with selected addresses").
    void setCompareAddresses(const std::vector<uintptr_t>& addrs) {
        QStringList text;
        for (uintptr_t a : addrs) text << QString("0x%1").arg(static_cast<qulonglong>(a), 0, 16);
        compareEdit_->setText(text.join(", "));
        applyCompareAddresses();
    }

    // Test helpers (offscreen smoke): drive compare mode and inspect the result.
    void setCompareAddressesForTest(std::vector<uintptr_t> addrs) {
        compareAddrs_ = std::move(addrs); if (baseAddr_) populateTable();
    }
    void nameFieldForTest(int offset, const QString& name) { fieldNames_[offset] = name; }
    // Type an expression into the Base Address field, resolve it, and report the base.
    uintptr_t resolveBaseForTest(const QString& expr) {
        addressEdit_->setText(expr); onGotoAddress(); return baseAddr_;
    }
    void typeFieldForTest(int offset, ce::ValueType t) { fieldTypes_[offset] = t; }
    int  columnCountForTest() const { return table_->columnCount(); }
    // Follow the pointer in the cell at (row, col); returns true if it re-based.
    bool followPointerForTest(int row, int col) { return followPointerAt(row, col); }
    uintptr_t baseAddressForTest() const { return baseAddr_; }
    // True if the cell at (row, col) is painted in the "differs from base" colour.
    bool cellDiffColoredForTest(int row, int col) const;
    // True if `row`'s value changed since the previous refresh (live-change highlight).
    bool rowValueChangedForTest(int row) const;
    // True if `row`'s Pointer? cell is painted as a valid pointer (CE-style coloring).
    bool pointerColoredForTest(int row) const;
    QString pointerTextForTest(int row) const;   // the Pointer? cell, in single mode
    void refreshNowForTest() { if (proc_) populateTable(); }
    void setSizeForTest(int bytes) { structSize_ = bytes; if (sizeSpin_) sizeSpin_->setValue(bytes); }
    // Add the field at byte `offset` to the address list as the "auto" context action
    // does (declared type if set else the byte guess; field name if set else generic).
    void addFieldToListForTest(int offset) { addFieldToList(offset, resolveFieldType(offset)); }
    // Type an expression into the Compare field and apply it; returns the column count.
    int setCompareExpressionForTest(const QString& expr) {
        compareEdit_->setText(expr); applyCompareAddresses(); return table_->columnCount();
    }
    // Persist / restore the structure definition to a path (drives the file-dialog slots).
    bool saveDefinitionForTest(const QString& path) { return saveDefinition(path); }
    bool loadDefinitionForTest(const QString& path) { return loadDefinition(path); }

    /// Label the bytes with an engine class's fields, without dialogs (the
    /// buttons ask first). An empty `cls` means the class of the object at
    /// the base address. Mono goes through the game's Mono helper, which the
    /// caller must have the user's Yes for. True when a class was applied;
    /// `why` says what happened otherwise.
    bool typeAsMonoClass(const QString& cls, QString* why = nullptr);
    /// A .NET (CoreCLR) game: the fields of `cls`, or with an empty name of
    /// the object at the base address, through wolfce-dotnet-helper.
    bool typeAsDotNet(const QString& cls, QString* why = nullptr);
    bool typeAsUnrealClass(const QString& cls, QString* why = nullptr);
    /// Godot: the object at the base address's GDScript variables. They live
    /// in an array of their own, so the dissector moves to that array and
    /// labels each variable's value.
    bool typeAsGodotObject(QString* why = nullptr);
    /// The class name the last typeAs* applied ("Wolf.Game.Player").
    QString typedClassName() const { return typedClass_; }
    QString fieldNameForTest(int offset) const { auto it = fieldNames_.find(offset); return it == fieldNames_.end() ? QString() : it->second; }
    ce::ValueType fieldTypeForTest(int offset) const { auto it = fieldTypes_.find(offset); return it == fieldTypes_.end() ? ce::ValueType::Int32 : it->second; }

private slots:
    void onGotoAddress();
    void onRefresh();
    void onContextMenu(const QPoint& pos);
    void onSaveDefinition();
    void onLoadDefinition();
    void onTypeAsIl2Cpp();
    void onTypeAsCStruct();
    void onTypeAsUnreal();
    void onTypeAsGodot();

private:
    bool saveDefinition(const QString& path);   // JSON write, no dialog (testable)
    bool loadDefinition(const QString& path);   // JSON read, no dialog (testable)
    void populateTable();
    QStringList headerLabels() const;
    // The type "Add ... (auto)" uses for a field: its declared type if set, else the
    // byte-pattern guess. Shared by the context menu and the test hook.
    ce::ValueType resolveFieldType(int offset);
    // Add the field at `offset` to the address list with `type` and its name (if set).
    void addFieldToList(int offset, ce::ValueType type);
    // Base address of the struct instance shown in table column `col` (Base col -> the
    // dissector base; a compare column -> that instance's address); 0 if not a value col.
    uintptr_t instanceBaseForColumn(int col) const;
    // If (row, col) holds a pointer, re-base the dissector to the pointed-to address
    // (CE Dissect Data "follow pointer" / spider). Returns true when it followed.
    bool followPointerAt(int row, int col);
    uintptr_t resolveAddress(const QString& text);   // CE-style address expression -> address
    void applyCompareAddresses();                    // parse the Compare field, repopulate
    QString formatValue(const uint8_t* data, int offset, const QString& type) const;
    void onCopyAsCpp();
    ce::ValueType guessType(const uint8_t* data, int offset) const;
    bool looksLikePointer(uintptr_t p) const;
    // The pointer stored at `data`, pointerWidth_ bytes wide.
    uintptr_t pointerAt(const uint8_t* data) const;
    void updatePointerWidth();   // from the target: 4 for 32-bit code (i386, WoW64)

    std::map<int, QString> fieldNames_;       // offset -> user field name
    QString typedClass_;                      // the engine class last applied
    std::optional<ce::UnrealGlobals> unreal_; // found on the first Type as Unreal
    std::optional<ce::GodotObjectDb> godotDb_; // found on the first Type as Godot
    std::vector<ce::GodotObject> godotObjects_;
    ce::GodotLayout godotLayout_;
    // The script variables' array of the Godot object at the base address, and a
    // label ("CharacterBody3D \"Player\""), for the question before moving there.
    std::optional<std::pair<uintptr_t, QString>> godotMembersOf(QString* why);
    void applyStructure(const ce::StructureDefinition& def);
    std::map<int, ce::ValueType> fieldTypes_; // offset -> type (from Type-as; else guessed)
    ce::ProcessHandle* proc_;
    uintptr_t baseAddr_ = 0;
    int structSize_ = 256;
    int validBytes_ = 0;
    size_t pointerWidth_ = sizeof(uintptr_t);
    QLineEdit* addressEdit_;
    QLineEdit* compareEdit_ = nullptr;      // one or more compare struct addresses
    std::vector<uintptr_t> compareAddrs_;   // N instances to diff the base against
    std::vector<std::vector<uint8_t>> compareCaches_;
    QSpinBox* sizeSpin_ = nullptr;
    QTableWidget* table_;
    QTimer* refreshTimer_;
    std::vector<ce::ModuleInfo> moduleCache_;  // for "-> module+offset" on pointer fields
    // C++ class names (RTTI) of the base object and of what pointer fields
    // point to; made again when the base changes, so new memory is seen.
    mutable std::unique_ptr<ce::RttiReader> rtti_;
    uintptr_t rttiBase_ = 0;
    QString baseClass_;
    std::vector<uint8_t> cache_;
    std::vector<uint8_t> prevCache_;        // previous refresh's bytes (live-change hl)
    uintptr_t prevBaseForChange_ = 0;       // base prevCache_ was read at (guards goto)
    AddToListFn addToListCb_;
};

} // namespace ce::gui
