// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "kdbx/xml_node.h"

#include "kdbx/bytes.h"
#include "kdbx/encoding.h"
#include "kdbx/inner_stream.h"

#include <expat.h>

#include <algorithm>
#include <memory>
#include <optional>

namespace passwords::kdbx {

static constexpr std::string_view ProtectedAttribute = "Protected";
static constexpr size_t ParseChunk = 16 * 1024 * 1024;

const XmlNode* XmlNode::child(std::string_view childName) const
{
    for (const XmlNode& node : children) {
        if (node.name == childName)
            return &node;
    }
    return nullptr;
}

const std::string* XmlNode::attribute(std::string_view attributeName) const
{
    for (const auto& [key, value] : attributes) {
        if (key == attributeName)
            return &value;
    }
    return nullptr;
}

void XmlNode::setAttribute(std::string_view attributeName, std::string value)
{
    for (auto& [key, existing] : attributes) {
        if (key == attributeName) {
            existing = std::move(value);
            return;
        }
    }
    attributes.emplace_back(std::string(attributeName), std::move(value));
}

bool XmlNode::isProtected() const
{
    const std::string* value = attribute(ProtectedAttribute);
    return value && equalsIgnoringCase(trimmed(*value), "true");
}

XmlNode& XmlNode::add(std::string childName, std::string childText)
{
    XmlNode& node = children.emplace_back();
    node.name = std::move(childName);
    node.text = std::move(childText);
    return node;
}

namespace {

struct ParseState
{
    XML_Parser parser = nullptr;
    InnerStream* stream = nullptr;
    std::vector<XmlNode> stack;
    std::optional<XmlNode> root;
    size_t elements = 0;
    std::string error;
};

struct ParserDeleter
{
    void operator()(XML_Parser parser) const { XML_ParserFree(parser); }
};

} // namespace

static void stop(ParseState* state, std::string error)
{
    if (state->error.empty())
        state->error = std::move(error);
    XML_StopParser(state->parser, XML_FALSE);
}

static void XMLCALL onStart(void* data, const XML_Char* name, const XML_Char** attributes)
{
    auto* state = static_cast<ParseState*>(data);
    if (!state->error.empty())
        return;
    if (state->root) {
        stop(state, "more than one root element");
        return;
    }
    if (state->stack.size() >= MaxXmlDepth) {
        stop(state, "XML nested too deeply");
        return;
    }
    if (++state->elements > MaxXmlElements) {
        stop(state, "too many XML elements");
        return;
    }
    XmlNode& node = state->stack.emplace_back();
    node.name = name;
    for (size_t i = 0; attributes[i]; i += 2)
        node.attributes.emplace_back(attributes[i], attributes[i + 1]);
}

static void XMLCALL onEnd(void* data, const XML_Char*)
{
    auto* state = static_cast<ParseState*>(data);
    if (!state->error.empty() || state->stack.empty())
        return;
    XmlNode node = std::move(state->stack.back());
    state->stack.pop_back();

    if (state->stream && node.isProtected()) {
        std::optional<std::string> value = decodeBase64(node.text);
        if (!value) {
            stop(state, "protected value that is not base64");
            return;
        }
        state->stream->apply(*value);
        node.text = std::move(*value);
    }
    if (!node.children.empty())
        node.text = std::string(trimmed(node.text));

    if (state->stack.empty())
        state->root = std::move(node);
    else
        state->stack.back().children.push_back(std::move(node));
}

static void XMLCALL onText(void* data, const XML_Char* text, int length)
{
    auto* state = static_cast<ParseState*>(data);
    if (!state->error.empty() || state->stack.empty())
        return;
    state->stack.back().text.append(text, size_t(length));
}

static void XMLCALL onDoctype(void* data, const XML_Char*, const XML_Char*, const XML_Char*, int)
{
    stop(static_cast<ParseState*>(data), "XML with a document type");
}

static void XMLCALL onEntity(void* data, const XML_Char*, int, const XML_Char*, int, const XML_Char*, const XML_Char*,
                             const XML_Char*, const XML_Char*)
{
    stop(static_cast<ParseState*>(data), "XML with an entity declaration");
}

XmlNode parseXml(std::string_view xml, InnerStream* stream)
{
    std::unique_ptr<XML_ParserStruct, ParserDeleter> parser(XML_ParserCreate("UTF-8"));
    if (!parser)
        fail(ErrorCode::Corrupted, "XML parser unavailable");

    ParseState state;
    state.parser = parser.get();
    state.stream = stream;
    XML_SetUserData(parser.get(), &state);
    XML_SetElementHandler(parser.get(), onStart, onEnd);
    XML_SetCharacterDataHandler(parser.get(), onText);
    XML_SetStartDoctypeDeclHandler(parser.get(), onDoctype);
    XML_SetEntityDeclHandler(parser.get(), onEntity);

    size_t offset = 0;
    do {
        const size_t length = std::min(ParseChunk, xml.size() - offset);
        const bool last = offset + length == xml.size();
        if (XML_Parse(parser.get(), xml.data() + offset, int(length), last) != XML_STATUS_OK) {
            if (!state.error.empty())
                fail(ErrorCode::Corrupted, state.error);
            fail(ErrorCode::Corrupted, std::string("XML: ") + XML_ErrorString(XML_GetErrorCode(parser.get())));
        }
        offset += length;
    } while (offset < xml.size());

    if (!state.error.empty())
        fail(ErrorCode::Corrupted, state.error);
    if (!state.root)
        fail(ErrorCode::Corrupted, "XML without a root element");
    return std::move(*state.root);
}

static bool isAllowed(uint32_t codePoint)
{
    return codePoint == 0x9 || codePoint == 0xA || codePoint == 0xD || (codePoint >= 0x20 && codePoint <= 0xD7FF)
        || (codePoint >= 0xE000 && codePoint <= 0xFFFD) || (codePoint >= 0x10000 && codePoint <= 0x10FFFF);
}

// Decodes one UTF-8 sequence at the position; zero length for an invalid one.
static size_t decodeUtf8(std::string_view text, size_t position, uint32_t& codePoint)
{
    const auto lead = uint8_t(text[position]);
    size_t length;
    uint32_t minimum;
    if (lead < 0x80) {
        codePoint = lead;
        return 1;
    } else if ((lead & 0xE0) == 0xC0) {
        length = 2;
        minimum = 0x80;
        codePoint = lead & 0x1F;
    } else if ((lead & 0xF0) == 0xE0) {
        length = 3;
        minimum = 0x800;
        codePoint = lead & 0x0F;
    } else if ((lead & 0xF8) == 0xF0) {
        length = 4;
        minimum = 0x10000;
        codePoint = lead & 0x07;
    } else {
        return 0;
    }
    if (position + length > text.size())
        return 0;
    for (size_t i = 1; i < length; ++i) {
        const auto next = uint8_t(text[position + i]);
        if ((next & 0xC0) != 0x80)
            return 0;
        codePoint = codePoint << 6 | (next & 0x3F);
    }
    if (codePoint < minimum || (codePoint >= 0xD800 && codePoint <= 0xDFFF))
        return 0;
    return length;
}

// Line ends and tabs are written as references where a parser would
// otherwise normalize them away.
static void appendEscaped(std::string& out, std::string_view text, bool attribute)
{
    size_t position = 0;
    while (position < text.size()) {
        uint32_t codePoint = 0;
        const size_t length = decodeUtf8(text, position, codePoint);
        if (length == 0) {
            ++position;
            continue;
        }
        if (!isAllowed(codePoint)) {
            position += length;
            continue;
        }
        switch (codePoint) {
        case '&':
            out += "&amp;";
            break;
        case '<':
            out += "&lt;";
            break;
        case '>':
            out += "&gt;";
            break;
        case '"':
            out += attribute ? "&quot;" : "\"";
            break;
        case '\r':
            out += "&#13;";
            break;
        case '\n':
            out += attribute ? "&#10;" : "\n";
            break;
        case '\t':
            out += attribute ? "&#9;" : "\t";
            break;
        default:
            out.append(text.substr(position, length));
        }
        position += length;
    }
}

static void writeNode(std::string& out, const XmlNode& node, InnerStream* stream, int depth)
{
    out += '<';
    appendEscaped(out, node.name, false);
    for (const auto& [key, value] : node.attributes) {
        out += ' ';
        appendEscaped(out, key, false);
        out += "=\"";
        appendEscaped(out, value, true);
        out += '"';
    }

    std::string encrypted;
    std::string_view text = node.text;
    if (stream && node.isProtected()) {
        encrypted = node.text;
        stream->apply(encrypted);
        encrypted = encodeBase64(encrypted);
        text = encrypted;
    }

    std::string escaped;
    appendEscaped(escaped, text, false);
    if (escaped.empty() && node.children.empty()) {
        out += "/>";
        return;
    }
    out += '>';
    out += escaped;
    for (const XmlNode& child : node.children) {
        if (depth >= 0) {
            out += '\n';
            out.append(size_t(depth + 1), '\t');
        }
        writeNode(out, child, stream, depth >= 0 ? depth + 1 : -1);
    }
    if (depth >= 0 && !node.children.empty()) {
        out += '\n';
        out.append(size_t(depth), '\t');
    }
    out += "</";
    appendEscaped(out, node.name, false);
    out += '>';
}

std::string serializeDocument(const XmlNode& root, InnerStream* stream)
{
    std::string out = "<?xml version=\"1.0\" encoding=\"utf-8\" standalone=\"yes\"?>\n";
    writeNode(out, root, stream, 0);
    out += '\n';
    return out;
}

std::string serializeElement(const XmlNode& node)
{
    std::string out;
    writeNode(out, node, nullptr, -1);
    return out;
}

} // namespace passwords::kdbx
