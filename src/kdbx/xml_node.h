// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include <string>
#include <string_view>
#include <utility>
#include <vector>

// The XML of a database as a small tree. Both directions go through it so
// that protected values meet the inner stream in document order, whatever
// element they sit in, unknown ones included.
namespace passwords::kdbx {

class InnerStream;

// Nesting deeper than this is refused.
inline constexpr size_t MaxXmlDepth = 256;
// More elements than this are refused.
inline constexpr size_t MaxXmlElements = 8 * 1024 * 1024;

struct XmlNode
{
    std::string name;
    std::vector<std::pair<std::string, std::string>> attributes;
    // The character data; a protected value already in the clear.
    std::string text;
    std::vector<XmlNode> children;

    const XmlNode* child(std::string_view childName) const;
    // Null when absent.
    const std::string* attribute(std::string_view attributeName) const;
    void setAttribute(std::string_view attributeName, std::string value);
    // Whether the value is one the inner stream protects.
    bool isProtected() const;

    XmlNode& add(std::string childName, std::string childText = {});
};

// Parses a whole document or a single element. With a stream, protected
// values are decrypted as they end. Throws a FormatError (Corrupted) for
// anything that is not well formed, has a document type, or is past the
// limits above.
XmlNode parseXml(std::string_view xml, InnerStream* stream);

// With a stream, protected values are encrypted in document order.
// Characters XML cannot carry are dropped.
std::string serializeDocument(const XmlNode& root, InnerStream* stream);
std::string serializeElement(const XmlNode& node);

} // namespace passwords::kdbx
