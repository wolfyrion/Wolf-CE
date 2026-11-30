#pragma once
/// Unreal Engine 4 and 5 games: names and objects read from a running game.
///
/// Unreal keeps every name in one global table (GNames) and every object in
/// one global array (GObjects). With both, an object's class, name and outer
/// chain give a full name such as "Function /Script/Engine.Actor.K2_GetActorLocation",
/// which is what tables and the agent tools can use instead of raw addresses.
///
/// Two name tables exist:
///   - FNamePool (UE 4.23 and later, UE 5): blocks of packed entries. A name's
///     index is (block << 16) | (offset / stride); an entry is a 2-byte header
///     (bit 0 wide, length in the top 10 bits) followed by the characters.
///   - TNameEntryArray (before 4.23): chunks of pointers to FNameEntry, whose
///     Index field's bit 0 says wide and whose text starts after a hash link.
///
/// GObjects is an FUObjectArray holding an FChunkedFixedUObjectArray: chunks
/// of FUObjectItem, each pointing to a UObject (class, name, outer at fixed
/// offsets). Every offset lives in UnrealLayout, not in code, so a game that
/// moves a field needs data, not a new build.
///
/// Only memory is read; nothing runs in the game. All input is untrusted:
/// every index, count, length and chain is bounded.
///
/// Callers pass the GNames and GObjects addresses; analysis/unreal_finder
/// finds them.

#include <unordered_map>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace ce {

class ProcessHandle;

enum class UnrealNameTable { NamePool, NameArray };

struct UnrealLayout {
    UnrealNameTable names = UnrealNameTable::NamePool;

    // FNamePool: FRWLock (8 bytes), CurrentBlock, CurrentByteCursor, then Blocks[].
    uint32_t poolBlocks = 0x10;
    uint32_t poolMaxBlocks = 8192;
    uint32_t poolStride = 2;           // alignof(FNameEntry)
    uint32_t poolHeaderBytes = 2;
    uint32_t poolLengthShift = 6;      // FNameEntryHeader: bIsWide:1, probe hash:5, Len:10

    // TNameEntryArray: an array of chunk pointers, each to an array of FNameEntry*.
    uint32_t arrayChunkEntries = 16384;
    uint32_t arrayMaxChunks = 128;
    uint32_t arrayEntryText = 0x10;    // int32 Index, padding, FNameEntry* HashNext
    uint32_t arrayEntryIndex = 0;      // Index (bit 0: wide); some 4.2x builds put HashNext first:
                                       // HashNext at 0, Index at 8, text at 0xC (Remnant: From the Ashes)

    // FUObjectArray: four int32-sized fields, then FChunkedFixedUObjectArray
    // { FUObjectItem** Objects; FUObjectItem* PreAllocated; int32 Max, Num, MaxChunks, NumChunks }.
    uint32_t objectsChunks = 0x10;
    uint32_t objectsCount = 0x24;      // NumElements
    uint32_t objectsChunkElements = 65536;
    uint32_t objectItemSize = 0x18;    // UObject*, Flags, ClusterRootIndex, SerialNumber
    // Before UE 4.20 the array is not chunked: FFixedUObjectArray
    // { FUObjectItem* Objects; int32 Max, Num } (Days Gone, a modified 4.11).
    bool objectsFlat = false;

    // UObject: vtable, ObjectFlags, InternalIndex, ClassPrivate, NamePrivate, OuterPrivate.
    uint32_t objectClass = 0x10;
    uint32_t objectName = 0x18;        // FName { int32 ComparisonIndex; int32 Number; }
    uint32_t objectOuter = 0x20;

    // UStruct (UClass derives from it), UE 4.25+ and 5: SuperStruct, then
    // ChildProperties, the chain of FField/FProperty.
    uint32_t structSuper = 0x40;
    bool childProperties = true;       // FField properties (4.25+); false: UProperty in Children only
    uint32_t structChildProperties = 0x50;
    uint32_t structPropertiesSize = 0x58;
    // Before UE 4.25 properties are UObjects (UProperty) in UStruct::Children,
    // a chain of UField linked by Next, mixed with the struct's functions.
    uint32_t structChildren = 0x48;
    uint32_t uFieldNext = 0x28;
    uint32_t uPropertyArrayDim = 0x30;
    uint32_t uPropertyElementSize = 0x34;
    uint32_t uPropertyOffset = 0x44;
    uint32_t uBoolProperty = 0x70;     // UBoolProperty's FieldSize, ByteOffset, ByteMask, FieldMask
    uint32_t uPropertyTarget = 0x70;   // UObjectPropertyBase::PropertyClass, UStructProperty::Struct
    // FField: ClassPrivate (an FFieldClass, its FName first), Owner, Next,
    // NamePrivate. Owner is an FFieldVariant: a pointer and a bool (16
    // bytes), or in newer UE 5 builds one pointer tagged with bit 0 for a
    // UObject owner (8 bytes), which moves every field after it 8 bytes down.
    bool slimFieldOwner = false;
    uint32_t fieldClass = 0x08;
    uint32_t fieldNext = 0x20;
    uint32_t fieldName = 0x28;
    // FProperty: ArrayDim, ElementSize, Offset_Internal.
    uint32_t propertyArrayDim = 0x38;
    uint32_t propertyElementSize = 0x3C;
    uint32_t propertyOffset = 0x4C;
    // FBoolProperty, right after FProperty: FieldSize, ByteOffset, ByteMask, FieldMask.
    uint32_t boolProperty = 0x78;
    // FObjectPropertyBase::PropertyClass and FStructProperty::Struct, right after FProperty.
    uint32_t propertyTarget = 0x78;
    // FArrayProperty::Inner, FSetProperty::ElementProp, FMapProperty::KeyProp
    // then ValueProp, FEnumProperty::UnderlyingProp then Enum: right after FProperty.
    uint32_t propertyInner = 0x78;
    // The same in UArrayProperty, USetProperty and UMapProperty before UE 4.25.
    uint32_t uPropertyInner = 0x70;

    /// UE 4.23 to 4.27 and UE 5.0 to 5.x with the default (non-case-preserving) names.
    static UnrealLayout namePool() { return {}; }
    /// UE 4.11 to 4.22 (refineUnrealLayout tells 4.22 apart).
    static UnrealLayout nameArray() {
        UnrealLayout layout;
        layout.names = UnrealNameTable::NameArray;
        layout.childProperties = false;
        // UStruct before UE 4.22: no FStructBaseChain, so SuperStruct and
        // Children follow UField (0x30) directly.
        layout.setStructBase(0x30);
        return layout;
    }
    /// The layout of a known engine version: names, UStruct and properties.
    /// `minor` of UE 5 is ignored (5.0 to 5.x share it).
    static UnrealLayout forVersion(int major, int minor) {
        UnrealLayout layout = major > 4 || minor >= 23 ? namePool() : nameArray();
        layout.childProperties = major > 4 || minor >= 25;
        layout.setStructBase(major > 4 || minor >= 22 ? 0x40 : 0x30);   // FStructBaseChain since 4.22
        return layout;
    }
    /// FField::Owner as one tagged pointer (`slim`) or a pointer and a bool:
    /// the FField and FProperty offsets after it.
    void setSlimFieldOwner(bool slim) {
        slimFieldOwner = slim;
        const uint32_t less = slim ? 8 : 0;
        fieldNext = 0x20 - less;
        fieldName = 0x28 - less;
        propertyArrayDim = 0x38 - less;
        propertyElementSize = 0x3C - less;
        propertyOffset = 0x4C - less;
        boolProperty = propertyTarget = propertyInner = 0x78 - less;
    }
    /// SuperStruct at `super`, then Children and ChildProperties.
    void setStructBase(uint32_t super) {
        structSuper = super;
        structChildren = super + 8;
        structChildProperties = super + 0x10;
        structPropertiesSize = super + 0x18;
    }
};

struct UnrealProperty {
    std::string name;       // "Health"
    std::string type;       // its FFieldClass: "FloatProperty", "ObjectProperty", ...
    std::string owner;      // the class or struct that declares it
    int32_t offset = 0;     // from the start of an instance
    int32_t elementSize = 0;
    int32_t arrayDim = 1;
    int bit = -1;           // a bool kept in one bit of a byte: that bit (0 to 7); offset is that byte
    std::string target;     // what an object, class or struct property holds: "BUS_PlayerDataComp", "Vector"
    uintptr_t targetAddress = 0;   // that class, struct or enum, for properties() of a struct
    std::string inner;      // a container's element type: "TArray<ItemSlot>", "TMap<Name, int32>"
    /// The type as a programmer would write it: "float", "Actor*", "TArray<ItemSlot>", "Vector".
    std::string displayType() const;
};

struct UnrealObject {
    uintptr_t address = 0;
    uintptr_t classAddress = 0, outerAddress = 0;
    std::string name;       // its own name: "K2_GetActorLocation"
    std::string className;  // "Function"
    std::string path;       // outers outermost first, joined by '.': "/Script/Engine.Actor.K2_GetActorLocation"
    /// "Function /Script/Engine.Actor.K2_GetActorLocation", as Unreal writes a full name.
    std::string fullName() const { return className.empty() ? path : className + " " + path; }
};

/// A local player: its PlayerController and the pawn (character) it controls.
struct UnrealPlayer {
    UnrealObject controller;
    UnrealObject pawn;
};

class UnrealReader {
public:
    /// `names` is the address of FNamePool or of TNameEntryArray, `objects`
    /// the address of FUObjectArray (GUObjectArray).
    UnrealReader(ProcessHandle& process, uintptr_t names, uintptr_t objects, UnrealLayout layout = {});

    /// The text of name index `comparisonIndex`; `number` > 0 adds "_<number - 1>"
    /// as FName::ToString does. Nothing for an index that does not lead to a name.
    std::optional<std::string> name(uint32_t comparisonIndex, uint32_t number = 0) const;

    /// GObjects' element count, or nothing when it cannot be read or is absurd.
    std::optional<int32_t> objectCount() const;
    /// The UObject at array index `index` (0 for a free slot), or nothing.
    std::optional<uintptr_t> objectAt(int32_t index) const;
    /// The object at `address`: its name, class and outer path.
    std::optional<UnrealObject> object(uintptr_t address) const;

    /// Objects whose full name, path or own name equals `name`, in array order;
    /// at most `limit`, and at most `maxScanned` slots are read.
    std::vector<UnrealObject> findObjects(const std::string& name, size_t limit = 16,
                                          int32_t maxScanned = 2'000'000) const;

    /// The properties of the class or struct at `address` (a UStruct), its own
    /// first and then each SuperStruct's, in declaration order within each:
    /// FProperty in ChildProperties (UE 4.25+ and 5), or else the UProperty
    /// objects in Children (before 4.25; always with the TNameEntryArray
    /// layout). Bounded: at most `maxProperties` in all.
    std::vector<UnrealProperty> properties(uintptr_t address, bool inherited = true,
                                           size_t maxProperties = 4096) const;

    /// The live objects whose class is the class at `classAddress` or derives
    /// from it (through SuperStruct), without class default objects and the
    /// objects inside them ("Default__..." anywhere in the path). Bounded:
    /// `limit` found, `maxScanned` slots read.
    std::vector<UnrealObject> instances(uintptr_t classAddress, size_t limit = 64,
                                        int32_t maxScanned = 2'000'000) const;

    /// Classes and structs (an object whose own class is Class, ScriptStruct
    /// or a ...Class such as BlueprintGeneratedClass) whose name contains
    /// `text`, case-insensitive: for finding the class that holds a value.
    /// The newest first: a game's own classes load after the engine's.
    /// `total`, when given, is set to how many matched (up to 20000), so a
    /// caller can say when it shows only the first `limit`.
    std::vector<UnrealObject> searchClasses(const std::string& text, size_t limit = 50,
                                            int32_t maxScanned = 2'000'000, size_t* total = nullptr) const;

    /// The players: each live PlayerController (/Script/Engine.PlayerController
    /// or a class derived from it) with a pawn, read from its
    /// AcknowledgedPawn property (or Pawn), found by reflection, so no offset
    /// is assumed. Empty in a menu with no pawn yet. At most `limit`.
    std::vector<UnrealPlayer> players(size_t limit = 4, int32_t maxScanned = 2'000'000) const;

    /// The FName stored at `address` (an object's, a field's, an FFieldClass's), as text.
    std::optional<std::string> nameAt(uintptr_t address) const;

private:
    std::optional<std::string> poolName(uint32_t index) const;
    std::optional<std::string> arrayName(uint32_t index) const;
    void boolBit(uintptr_t address, UnrealProperty& property) const;
    void propertyTarget(uintptr_t address, UnrealProperty& property) const;
    void propertyInner(uintptr_t address, bool legacy, UnrealProperty& property) const;
    /// The element property at `address` (an FProperty, or a UProperty when `legacy`), named as displayType() does.
    std::string elementType(uintptr_t address, bool legacy) const;
    std::optional<uintptr_t> readPointer(uintptr_t address) const;
    std::optional<int32_t> readInt32(uintptr_t address) const;

    ProcessHandle& process_;
    uintptr_t names_, objects_;
    UnrealLayout layout_;
    // Name texts by index (before the "_<number>" suffix): a name's text never
    // changes once it is in the table, and the same few thousand names are
    // read for hundreds of thousands of objects. A reader is used by one
    // thread at a time.
    mutable std::unordered_map<uint32_t, std::optional<std::string>> nameCache_;
};

} // namespace ce
