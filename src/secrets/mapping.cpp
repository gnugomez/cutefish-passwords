// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "secrets/mapping.h"

#include "secrets/compat.h"

#include <algorithm>
#include <cctype>
#include <memory>

namespace passwords::secrets {

namespace {

constexpr std::string_view kTextType = "text/plain";
constexpr std::string_view kBinaryType = "application/octet-stream";

std::string lower(std::string_view text)
{
    std::string result(text);
    std::transform(result.begin(), result.end(), result.begin(),
                   [](unsigned char c) { return char(std::tolower(c)); });
    return result;
}

std::string_view trimmed(std::string_view text)
{
    while (!text.empty() && std::isspace(static_cast<unsigned char>(text.front())))
        text.remove_prefix(1);
    while (!text.empty() && std::isspace(static_cast<unsigned char>(text.back())))
        text.remove_suffix(1);
    return text;
}

bool isUtf8(std::string_view text)
{
    size_t i = 0;
    while (i < text.size()) {
        const auto byte = static_cast<unsigned char>(text[i]);
        if (byte == 0)
            return false;
        size_t length = 0;
        uint32_t code = 0;
        if (byte < 0x80) {
            ++i;
            continue;
        } else if ((byte & 0xe0) == 0xc0) {
            length = 2;
            code = byte & 0x1f;
        } else if ((byte & 0xf0) == 0xe0) {
            length = 3;
            code = byte & 0x0f;
        } else if ((byte & 0xf8) == 0xf0) {
            length = 4;
            code = byte & 0x07;
        } else {
            return false;
        }
        if (i + length > text.size())
            return false;
        for (size_t k = 1; k < length; ++k) {
            const auto next = static_cast<unsigned char>(text[i + k]);
            if ((next & 0xc0) != 0x80)
                return false;
            code = code << 6 | (next & 0x3f);
        }
        const uint32_t minimum = length == 2 ? 0x80 : length == 3 ? 0x800 : 0x10000;
        if (code < minimum || code > 0x10ffff || (code >= 0xd800 && code <= 0xdfff))
            return false;
        i += length;
    }
    return true;
}

bool hasReference(std::string_view value)
{
    const std::string folded = lower(value);
    return folded.find(lower(compat::ReferencePrefix)) != std::string::npos;
}

void removeField(model::Entry& entry, std::string_view key)
{
    std::erase_if(entry.strings, [key](const model::StringField& field) { return field.key == key; });
}

void removeAttachment(model::Entry& entry, std::string_view name)
{
    std::erase_if(entry.attachments, [name](const model::Attachment& attachment) { return attachment.name == name; });
}

void setPassword(model::Entry& entry, std::string value)
{
    entry.setValue(model::fields::Password, std::move(value), true);
    for (model::StringField& field : entry.strings) {
        if (field.key == model::fields::Password)
            field.isProtected = true;
    }
}

} // namespace

bool isReportedOnly(std::string_view key)
{
    return key == compat::UuidAttribute || key == compat::PathAttribute || key == compat::TotpAttribute;
}

bool isHiddenField(std::string_view name)
{
    for (const std::string_view prefix : compat::PasskeyFieldPrefixes) {
        if (name.starts_with(prefix))
            return true;
    }
    return name == model::fields::Otp || name == "TOTP Seed" || name == "TOTP Settings"
        || name.starts_with("TimeOtp-") || name.starts_with("HmacOtp-") || name == compat::ContentTypeField;
}

bool isText(const SecretValue& secret)
{
    const std::string type = lower(secret.contentType);
    const size_t semicolon = type.find(';');
    if (trimmed(std::string_view(type).substr(0, semicolon)) != kTextType)
        return false;
    if (semicolon != std::string::npos) {
        std::string_view parameters = std::string_view(type).substr(semicolon + 1);
        while (!parameters.empty()) {
            const size_t next = parameters.find(';');
            const std::string_view parameter = trimmed(parameters.substr(0, next));
            if (parameter.starts_with("charset=")) {
                std::string_view charset = trimmed(parameter.substr(8));
                if (charset.size() >= 2 && charset.front() == '"' && charset.back() == '"')
                    charset = charset.substr(1, charset.size() - 2);
                if (charset != "utf-8" && charset != "utf8")
                    return false;
            }
            if (next == std::string_view::npos)
                break;
            parameters.remove_prefix(next + 1);
        }
    }
    return isUtf8(secret.value);
}

std::string itemPath(const model::Entry& entry, const std::string& groupPath)
{
    return groupPath + "/" + std::string(entry.value(model::fields::Title));
}

std::string labelOf(const model::Entry& entry)
{
    return std::string(entry.value(model::fields::Title));
}

protocol::Attributes attributesOf(const model::Entry& entry, const std::string& groupPath)
{
    protocol::Attributes attributes;
    for (const model::StringField& field : entry.strings) {
        if (field.isProtected || field.key == model::fields::Password || isHiddenField(field.key)
            || isReportedOnly(field.key))
            continue;
        attributes[field.key] = field.value;
    }
    attributes[std::string(compat::UuidAttribute)] = protocol::uuidToHex(entry.uuid);
    attributes[std::string(compat::PathAttribute)] = itemPath(entry, groupPath);
    return attributes;
}

SecretValue secretOf(const model::Entry& entry)
{
    for (const model::Attachment& attachment : entry.attachments) {
        if (attachment.name != compat::DataAttachment)
            continue;
        SecretValue secret;
        secret.value = attachment.data ? *attachment.data : std::string();
        const model::StringField* type = entry.field(compat::ContentTypeField);
        secret.contentType = type && !type->value.empty() ? type->value : std::string(kBinaryType);
        return secret;
    }
    return SecretValue{std::string(entry.value(model::fields::Password)), std::string(kTextType)};
}

bool matches(const protocol::Attributes& reported, const protocol::Attributes& query)
{
    for (const auto& [key, value] : query) {
        const auto found = reported.find(key);
        if (found == reported.end() || found->second != value)
            return false;
    }
    return true;
}

std::optional<std::string> applyChange(model::Entry& entry, const ItemChange& change)
{
    if (change.label && change.label->size() > kMaxLabelSize)
        return std::string("The label is too long");
    if (change.attributes && change.attributes->size() > kMaxAttributes)
        return std::string("Too many attributes");
    if (change.secret && (change.secret->value.size() > kMaxSecretSize || change.secret->contentType.size() > kMaxLabelSize))
        return std::string("The secret is too large");
    if (change.label && hasReference(*change.label))
        return std::string("A label may not hold a field reference");
    if (change.attributes) {
        for (const auto& [key, value] : *change.attributes) {
            if (key.size() > kMaxAttributeNameSize || value.size() > kMaxAttributeValueSize)
                return std::string("An attribute is too long");
            if (isReportedOnly(key))
                continue;
            if (key.empty())
                return std::string("An attribute needs a name");
            if (key == model::fields::Password || isHiddenField(key))
                return "The attribute \"" + key + "\" is reserved";
            const model::StringField* field = entry.field(key);
            if (field && field->isProtected)
                return "The attribute \"" + key + "\" names a protected field";
            if (hasReference(value))
                return "The attribute \"" + key + "\" holds a field reference";
        }
    }
    if (change.secret && hasReference(change.secret->value))
        return std::string("A secret may not hold a field reference");
    if (change.secret && !isText(*change.secret) && hasReference(change.secret->contentType))
        return std::string("A content type may not hold a field reference");

    if (change.label)
        entry.setValue(model::fields::Title, *change.label);
    if (change.attributes) {
        for (const auto& [key, value] : *change.attributes) {
            if (!isReportedOnly(key))
                entry.setValue(key, value);
        }
    }
    if (change.secret) {
        if (isText(*change.secret)) {
            setPassword(entry, change.secret->value);
            removeAttachment(entry, compat::DataAttachment);
            removeField(entry, compat::ContentTypeField);
        } else {
            setPassword(entry, std::string());
            removeAttachment(entry, compat::DataAttachment);
            entry.attachments.push_back(model::Attachment{
                std::string(compat::DataAttachment), std::make_shared<const std::string>(change.secret->value), true});
            entry.setValue(compat::ContentTypeField, change.secret->contentType);
        }
    }
    return std::nullopt;
}

} // namespace passwords::secrets
