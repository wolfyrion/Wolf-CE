#pragma once
/// Forms stored in a Cheat Engine table (<Forms><UDF1 Class="TCEForm"
/// Encoding="Ascii85">...</UDF1></Forms>): the windows a table's Lua shows,
/// such as a trainer's CETrainer or a user form UDF1.
///
/// Each form's text decodes like an embedded file (Cheat Engine's Base85,
/// raw deflate, the size in front; core/table_files) into a binary Lazarus
/// form stream ("TPF0": objects with their class, name, properties and
/// children). formStreamToText writes that stream as Lazarus form text
/// (.LFM: "object UDF1: TCEForm ... end"), which createFormFromFile reads.
///
/// Qt-free. Tables are untrusted: every read is bounds-checked, nesting is
/// capped and the text has a size limit.

#include <optional>
#include <string>
#include <vector>

namespace ce {

struct TableForm {
    std::string name;       // the element's name, the form's global in Lua ("UDF1")
    std::string className;  // its Class attribute ("TCEForm", "TTrainerForm")
    std::string encoding;   // "Ascii85", or empty
    std::string text;       // the encoded form
};

/// The forms of a table's <Forms> section (CheatTable::rawFormsXml, the text
/// between <Forms> and </Forms>), in table order.
std::vector<TableForm> tableFormsFromXml(const std::string& rawFormsXml);

/// A binary form stream ("TPF0"...) as Lazarus form text, or nullopt with
/// `error` set when the stream is damaged, nested deeper than 64 levels or
/// its text would pass `maxText` bytes.
std::optional<std::string> formStreamToText(const std::string& stream, std::string* error = nullptr,
                                            size_t maxText = 64u << 20);

/// One table form as Lazarus form text: decoded and converted.
std::optional<std::string> tableFormText(const TableForm& form, std::string* error = nullptr);

/// The inverse of formStreamToText: Lazarus form text (as formStreamToText
/// and a form's saveToFile write it) as a binary form stream ("TPF0"...),
/// or nullopt with `error` set when the text does not parse, is nested
/// deeper than 64 levels or its stream would pass `maxStream` bytes.
std::optional<std::string> formTextToStream(const std::string& text, std::string* error = nullptr,
                                            size_t maxStream = 64u << 20);

/// `text` (a form's current state as Lazarus form text) completed from
/// `design` (the form as the table stored it): an object of both keeps the
/// design's properties the text does not write, except the state the text
/// decides (place, size, Visible, Enabled, Caption, Text, Checked, Hint,
/// the lines and items, ItemIndex, Min, Max, Position, Interval); a child
/// of the design that the text does not name anywhere is kept (a control
/// Wolf CE does not model). Nullopt with `error` set when either does not
/// parse.
std::optional<std::string> mergeFormDesign(const std::string& text, const std::string& design,
                                           std::string* error = nullptr);

/// rawFormsXml with the form `name` set to `text` (Lazarus form text) as
/// the table stores it (the stream, Base85 of raw deflate): an existing
/// form of that name is completed from its design (mergeFormDesign) and
/// replaced in place, keeping its Class; a new one is added with
/// `className`. Nullopt with `error` set when the forms XML or the text
/// cannot be read.
std::optional<std::string> withTableForm(const std::string& rawFormsXml, const std::string& name,
                                         const std::string& className, const std::string& text,
                                         std::string* error = nullptr);

} // namespace ce
