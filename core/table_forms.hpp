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

} // namespace ce
