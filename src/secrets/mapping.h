// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "model/model.h"
#include "secrets/protocol.h"

#include <optional>
#include <string>
#include <string_view>

// How a Secret Service item is an entry, the same way an independent KDBX
// program maps them (secrets/compat.h):
//
//   label        the Title field
//   secret       text/plain in UTF-8: the Password field, protected;
//                anything else: the attachment compat::DataAttachment with
//                the content type in compat::ContentTypeField, the
//                password emptied
//   attributes   the entry's unprotected string fields but Password: the
//                standard ones (Title, UserName, URL, Notes) under their
//                field names, every other as itself; and, reported only,
//                compat::UuidAttribute and compat::PathAttribute
//   created,     the entry's creation and last modification times
//   modified
//
// Never reported, so never searchable: protected fields, the content type
// field, and the fields that hold one-time password seeds. Writing
// attributes merges them into the fields: an attribute a client leaves out
// stays, as the other program does, so a field the user added survives.
namespace passwords::secrets {

// What a client may store, far above what programs keep in a keyring.
inline constexpr size_t kMaxSecretSize = 1024 * 1024;
inline constexpr size_t kMaxLabelSize = 64 * 1024;
inline constexpr size_t kMaxAttributes = 64;
inline constexpr size_t kMaxAttributeNameSize = 1024;
inline constexpr size_t kMaxAttributeValueSize = 64 * 1024;

struct SecretValue
{
    std::string value;
    std::string contentType;
};

// The entry's path below the served group, "/Sub/Title"; `groupPath` is
// "" for the group itself, "/Sub" below it.
std::string itemPath(const model::Entry& entry, const std::string& groupPath);

std::string labelOf(const model::Entry& entry);
protocol::Attributes attributesOf(const model::Entry& entry, const std::string& groupPath);
SecretValue secretOf(const model::Entry& entry);

// Every queried attribute is reported with exactly that value
// (case-sensitive, as the specification says). An empty query matches all.
bool matches(const protocol::Attributes& reported, const protocol::Attributes& query);

struct ItemChange
{
    std::optional<std::string> label;
    // Merged into the fields; reported-only names are ignored.
    std::optional<protocol::Attributes> attributes;
    std::optional<SecretValue> secret;
};

// Applies the change to the entry, or explains in English why it was
// refused and leaves the entry as it was: a field reference in any value,
// an attribute naming the password, a protected field, a one-time password
// seed, a passkey field or the content type field, an empty attribute
// name, or anything past the limits above.
std::optional<std::string> applyChange(model::Entry& entry, const ItemChange& change);

// The attribute names a client may not write (see applyChange).
bool isHiddenField(std::string_view name);
// Reported for every item and never stored: compat::UuidAttribute and the
// like.
bool isReportedOnly(std::string_view name);

// "text/plain" with no charset, or UTF-8, and a value that is UTF-8.
bool isText(const SecretValue& secret);

} // namespace passwords::secrets
