// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "model/model.h"

#include "base/dbus_types.h"

#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <tuple>
#include <vector>

// Names and types of the freedesktop Secret Service API (0.2).
namespace passwords::secrets::protocol {

inline constexpr const char* BusName = "org.freedesktop.secrets";
inline constexpr const char* ServicePath = "/org/freedesktop/secrets";
inline constexpr const char* CollectionPrefix = "/org/freedesktop/secrets/collection/";
inline constexpr const char* AliasPrefix = "/org/freedesktop/secrets/aliases/";
inline constexpr const char* SessionPrefix = "/org/freedesktop/secrets/session/";
inline constexpr const char* PromptPrefix = "/org/freedesktop/secrets/prompt/";
// "No object": no prompt needed, no collection for an alias.
inline constexpr const char* NoObject = "/";

inline constexpr const char* ServiceInterface = "org.freedesktop.Secret.Service";
inline constexpr const char* CollectionInterface = "org.freedesktop.Secret.Collection";
inline constexpr const char* ItemInterface = "org.freedesktop.Secret.Item";
inline constexpr const char* SessionInterface = "org.freedesktop.Secret.Session";
inline constexpr const char* PromptInterface = "org.freedesktop.Secret.Prompt";

inline constexpr const char* ItemLabelProperty = "org.freedesktop.Secret.Item.Label";
inline constexpr const char* ItemAttributesProperty = "org.freedesktop.Secret.Item.Attributes";
inline constexpr const char* CollectionLabelProperty = "org.freedesktop.Secret.Collection.Label";

// The desktop portal's secret backend (org.freedesktop.impl.portal.Secret):
// served on the same connection, which the portal finds by the name above.
inline constexpr const char* PortalPath = "/org/freedesktop/portal/desktop";
inline constexpr const char* PortalSecretInterface = "org.freedesktop.impl.portal.Secret";
inline constexpr const char* PortalRequestInterface = "org.freedesktop.impl.portal.Request";
inline constexpr const char* PortalRequestPrefix = "/org/freedesktop/portal/desktop/request/";
// The desktop portal itself: only its owner may ask for an app's secret.
inline constexpr const char* PortalFrontendName = "org.freedesktop.portal.Desktop";
// The attribute naming the app a portal secret belongs to, and the schema
// it is stored under, as the reference provider keeps them, so that an
// imported per-app secret keeps opening the app's data.
inline constexpr const char* PortalAppIdAttribute = "app_id";
inline constexpr const char* PortalSchema = "org.freedesktop.portal.Secret";
inline constexpr const char* SchemaAttribute = "xdg:schema";

inline constexpr const char* PlainAlgorithm = "plain";
inline constexpr const char* DhAlgorithm = "dh-ietf1024-sha256-aes128-cbc-pkcs7";

namespace errors {
inline constexpr const char* IsLocked = "org.freedesktop.Secret.Error.IsLocked";
inline constexpr const char* NoSession = "org.freedesktop.Secret.Error.NoSession";
inline constexpr const char* NoSuchObject = "org.freedesktop.Secret.Error.NoSuchObject";
inline constexpr const char* NotSupported = "org.freedesktop.DBus.Error.NotSupported";
inline constexpr const char* InvalidArgs = "org.freedesktop.DBus.Error.InvalidArgs";
inline constexpr const char* AccessDenied = "org.freedesktop.DBus.Error.AccessDenied";
inline constexpr const char* Failed = "org.freedesktop.DBus.Error.Failed";
inline constexpr const char* NoReply = "org.freedesktop.DBus.Error.NoReply";
}

// (oayays): session, parameters, value, content type.
using Secret = std::tuple<cutefish::base::dbus::ObjectPath, std::vector<uint8_t>, std::vector<uint8_t>, std::string>;
using Attributes = std::map<std::string, std::string>;
using Paths = std::vector<cutefish::base::dbus::ObjectPath>;

// 32 lowercase hex digits: an item's last path element.
std::string uuidToHex(const model::Uuid& uuid);
std::optional<model::Uuid> uuidFromHex(std::string_view hex);
// "{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}", lowercase.
std::string uuidToBraced(const model::Uuid& uuid);
// With or without braces and dashes, either case.
std::optional<model::Uuid> uuidFromText(std::string_view text);

// A path element from any text: letters and digits kept, every other byte
// as "_xx" in hex, as other providers name collections after their label.
std::string encodePathElement(std::string_view text);

} // namespace passwords::secrets::protocol
