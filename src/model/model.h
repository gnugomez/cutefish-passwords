// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include <array>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

// A KDBX 4 database in memory, complete enough that reading a file and
// writing it back loses nothing another program stored in it. Plain data:
// reading, writing and every rule about changing it live in other layers.
namespace passwords::model {

struct Uuid
{
    std::array<uint8_t, 16> bytes{};

    bool isNull() const { return bytes == std::array<uint8_t, 16>{}; }
    auto operator<=>(const Uuid&) const = default;
};

// Seconds since the Unix epoch, UTC.
using Time = int64_t;

struct Times
{
    bool operator==(const Times&) const = default;

    Time creation = 0;
    Time lastModification = 0;
    Time lastAccess = 0;
    Time expiry = 0;
    bool expires = false;
    uint64_t usageCount = 0;
    Time locationChanged = 0;
};

// An element this model has no field for, kept as the XML it was read as and
// written back where it stood, after the known children of its parent.
struct UnknownElement
{
    bool operator==(const UnknownElement&) const = default;

    std::string xml;
};

struct CustomDataItem
{
    bool operator==(const CustomDataItem&) const = default;

    std::string key;
    std::string value;
    std::optional<Time> lastModification;
};

// The names of the five fields every entry has.
namespace fields {
inline constexpr std::string_view Title = "Title";
inline constexpr std::string_view UserName = "UserName";
inline constexpr std::string_view Password = "Password";
inline constexpr std::string_view Url = "URL";
inline constexpr std::string_view Notes = "Notes";
// Where a one-time password's otpauth:// URI is kept.
inline constexpr std::string_view Otp = "otp";
}

struct StringField
{
    bool operator==(const StringField&) const = default;

    std::string key;
    std::string value;
    // Kept encrypted inside the file's XML, and shown masked.
    bool isProtected = false;
};

struct Attachment
{
    // By content: two attachments with equal bytes are equal.
    bool operator==(const Attachment& other) const
    {
        const bool sameData = data == other.data || (data && other.data && *data == *other.data);
        return name == other.name && sameData && isProtected == other.isProtected;
    }

    std::string name;
    // Shared between the entries, and the history items, that hold the same bytes.
    std::shared_ptr<const std::string> data;
    bool isProtected = false;
};

struct AutoTypeAssociation
{
    bool operator==(const AutoTypeAssociation&) const = default;

    std::string window;
    std::string keystrokeSequence;
};

struct AutoType
{
    bool operator==(const AutoType&) const = default;

    bool enabled = true;
    int dataTransferObfuscation = 0;
    std::string defaultSequence;
    std::vector<AutoTypeAssociation> associations;
};

struct Entry
{
    bool operator==(const Entry&) const = default;

    Uuid uuid;
    int iconId = 0;
    Uuid customIconUuid;
    std::string foregroundColor;
    std::string backgroundColor;
    std::string overrideUrl;
    bool qualityCheck = true;
    std::vector<std::string> tags;
    Uuid previousParentGroup;
    Times times;
    // In file order; keys are unique within an entry.
    std::vector<StringField> strings;
    std::vector<Attachment> attachments;
    AutoType autoType;
    std::vector<CustomDataItem> customData;
    // Older states of this entry, oldest first; a history item has no history.
    std::vector<Entry> history;
    std::vector<UnknownElement> unknown;

    // Null when the entry has no such field.
    const StringField* field(std::string_view key) const
    {
        for (const StringField& string : strings) {
            if (string.key == key)
                return &string;
        }
        return nullptr;
    }

    // Empty when the entry has no such field.
    std::string_view value(std::string_view key) const
    {
        const StringField* string = field(key);
        return string ? std::string_view(string->value) : std::string_view();
    }

    // Replaces the value of a field the entry has, and keeps its protection;
    // adds it otherwise.
    void setValue(std::string_view key, std::string value, bool isProtected = false)
    {
        for (StringField& string : strings) {
            if (string.key == key) {
                string.value = std::move(value);
                return;
            }
        }
        strings.push_back({std::string(key), std::move(value), isProtected});
    }
};

// Null, true or false in the file: null inherits from the parent group.
enum class TriState { Inherit, Enabled, Disabled };

struct Group
{
    bool operator==(const Group&) const = default;

    Uuid uuid;
    std::string name;
    std::string notes;
    int iconId = 48;
    Uuid customIconUuid;
    Times times;
    bool isExpanded = true;
    std::string defaultAutoTypeSequence;
    TriState enableAutoType = TriState::Inherit;
    TriState enableSearching = TriState::Inherit;
    Uuid lastTopVisibleEntry;
    Uuid previousParentGroup;
    std::vector<std::string> tags;
    std::vector<CustomDataItem> customData;
    std::vector<Entry> entries;
    std::vector<Group> groups;
    std::vector<UnknownElement> unknown;
};

struct CustomIcon
{
    bool operator==(const CustomIcon&) const = default;

    Uuid uuid;
    // The image file's bytes, usually a PNG.
    std::string data;
    std::string name;
    std::optional<Time> lastModification;
};

struct MemoryProtection
{
    bool operator==(const MemoryProtection&) const = default;

    bool title = false;
    bool userName = false;
    bool password = true;
    bool url = false;
    bool notes = false;
};

struct Meta
{
    bool operator==(const Meta&) const = default;

    std::string generator;
    std::optional<Time> settingsChanged;
    std::string databaseName;
    Time databaseNameChanged = 0;
    std::string databaseDescription;
    Time databaseDescriptionChanged = 0;
    std::string defaultUserName;
    Time defaultUserNameChanged = 0;
    int maintenanceHistoryDays = 365;
    std::string color;
    Time masterKeyChanged = 0;
    int64_t masterKeyChangeRec = -1;
    int64_t masterKeyChangeForce = -1;
    bool masterKeyChangeForceOnce = false;
    MemoryProtection memoryProtection;
    std::vector<CustomIcon> customIcons;
    bool recycleBinEnabled = true;
    Uuid recycleBinUuid;
    Time recycleBinChanged = 0;
    Uuid entryTemplatesGroup;
    Time entryTemplatesGroupChanged = 0;
    int historyMaxItems = 10;
    int64_t historyMaxSize = 6 * 1024 * 1024;
    Uuid lastSelectedGroup;
    Uuid lastTopVisibleGroup;
    std::vector<CustomDataItem> customData;
    std::vector<UnknownElement> unknown;
};

struct DeletedObject
{
    bool operator==(const DeletedObject&) const = default;

    Uuid uuid;
    Time deletionTime = 0;
};

enum class Cipher { Aes256, ChaCha20, Twofish };
enum class Compression { None, Gzip };

struct Database
{
    bool operator==(const Database&) const = default;

    Meta meta;
    Group root;
    std::vector<DeletedObject> deletedObjects;
    std::vector<UnknownElement> unknownRootChildren;

    // How the file is encrypted; a written file keeps what it was read with.
    Cipher cipher = Cipher::ChaCha20;
    Compression compression = Compression::Gzip;
    // The KDBX minor version read, so a 4.0 file is not raised to 4.1 unless
    // something in it needs 4.1.
    uint16_t formatMinorVersion = 1;
    // The outer header's public custom data as read, still serialized.
    std::string publicCustomData;
};

} // namespace passwords::model
