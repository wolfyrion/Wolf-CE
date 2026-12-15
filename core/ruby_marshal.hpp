#pragma once
/// Ruby's Marshal format (version 4.8), read and written again byte for
/// byte, for the saves of RPG Maker XP, VX and VX Ace (core/rpgmaker_save).
///
/// A file is one or more dumps one after another (XP and VX write each
/// part of the game on its own, VX Ace a header and then everything in one
/// hash). Every value becomes a node of `RubyData::nodes`; an object that
/// appears twice is written the second time as a link ("@" and the index
/// of the object in its dump), which stays a link node here, so writing the
/// nodes again gives the same bytes. Symbols are kept by name and written
/// as Ruby writes them (the first time in full, then by index).
///
/// Files are untrusted: sizes, counts and nesting are capped, and a count
/// larger than the bytes left is refused.

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace ce {

struct RubyNode {
    /// The type byte of the format: '0' nil, 'T' true, 'F' false, 'i' a
    /// small integer, 'l' a big one, 'f' a float, '"' a string, ':' a
    /// symbol, '[' an array, '{' a hash ('}' with a default), 'o' an
    /// object, 'u' a class's own _dump bytes (RGSS's Table, Color, Tone),
    /// 'U' marshal_dump, 'S' a struct, '/' a regexp, 'c' a class, 'm' and
    /// 'M' a module, '@' a link to an object of the same dump.
    char type = '0';
    int64_t integer = 0;      ///< 'i'; '@': the linked object's index; '/': its options
    std::string bytes;        ///< '"', 'f' (the float's text), ':', 'u', 'l' (sign byte and words), '/', 'c', 'm', 'M'
    std::string className;    ///< 'o', 'u', 'U', 'S', and a user class ('C') around '"', '[', '{', '/'
    std::vector<std::string> extendedBy;   ///< modules of 'e' in front of the value, outermost first
    std::vector<int> items;   ///< '[': elements; '{' and '}': key, value, key, value...; 'U': the one value
    int hashDefault = -1;     ///< '}'
    /// Instance variables: an object's ('o') and a struct's ('S') members,
    /// and the variables written with "I" around a string, regexp, 'u'...
    std::vector<std::pair<std::string, int>> ivars;
    bool ivarWrapped = false; ///< written with "I" (the ivars belong to that, not to an 'o')
};

struct RubyData {
    std::vector<RubyNode> nodes;
    std::vector<int> roots;                     ///< one node per dump
    std::vector<std::vector<int>> objects;      ///< per dump: the nodes that links count
};

/// Reads every dump of `bytes`; false and why when one is not Marshal 4.8.
std::optional<RubyData> parseRubyMarshal(const std::string& bytes, std::string* error = nullptr);
/// The dumps of `data` as Ruby writes them.
std::string writeRubyMarshal(const RubyData& data);

/// `node`, or the object it links to (in dump `dump`); -1 for a broken link.
int rubyResolve(const RubyData& data, int dump, int node);
/// The instance variable `name` (with or without its "@") of `node`; -1 when none.
int rubyIvar(const RubyData& data, int node, const std::string& name);
/// The value of a hash for a symbol, string or integer key spelled `key`; -1 when none.
int rubyHashValue(const RubyData& data, int dump, int node, const std::string& key);
/// True when the node holds an integer that fits a C++ int64 (small or big).
std::optional<int64_t> rubyInteger(const RubyData& data, int node);
/// A string's bytes (assumed UTF-8, as RGSS writes them).
std::optional<std::string> rubyString(const RubyData& data, int node);
/// A short JSON text of the value, nested at most `depth` levels; links are
/// written as {"@link": N}.
std::string rubyToJson(const RubyData& data, int dump, int node, int depth = 4);

/// The integers written as 'i' (4 bytes at most). They are not objects, as
/// nil, true and false are not, so they can be set or added anywhere
/// without moving the indices of the links after them.
inline constexpr int64_t kRubyFixnumMin = -(int64_t(1) << 31);
inline constexpr int64_t kRubyFixnumMax = (int64_t(1) << 31) - 1;

}  // namespace ce
