// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "vault/digest.h"

#include <botan/hash.h>

#include <algorithm>
#include <memory>
#include <string_view>
#include <tuple>
#include <vector>

namespace passwords::vault::detail {

namespace {

// Every value goes in with a type tag and, for text, its length, so that
// different sequences of values never hash the same input.
class Hasher
{
public:
    Hasher()
        : m_hash(Botan::HashFunction::create_or_throw("SHA-256"))
    {
    }

    void add(std::string_view text)
    {
        addTag('s');
        addNumber(text.size());
        m_hash->update(reinterpret_cast<const uint8_t*>(text.data()), text.size());
    }

    void add(int64_t value)
    {
        addTag('i');
        addNumber(uint64_t(value));
    }

    void add(bool value)
    {
        addTag(value ? 't' : 'f');
    }

    void add(const model::Uuid& uuid)
    {
        addTag('u');
        m_hash->update(uuid.bytes.data(), uuid.bytes.size());
    }

    void add(const std::vector<std::string>& texts)
    {
        addTag('v');
        addNumber(texts.size());
        for (const std::string& text : texts)
            add(text);
    }

    void add(const std::vector<model::CustomDataItem>& items)
    {
        addTag('c');
        addNumber(items.size());
        for (const model::CustomDataItem& item : items) {
            add(item.key);
            add(item.value);
            add(item.lastModification.has_value());
            add(int64_t(item.lastModification.value_or(0)));
        }
    }

    void add(const std::vector<model::UnknownElement>& elements)
    {
        addTag('x');
        addNumber(elements.size());
        for (const model::UnknownElement& element : elements)
            add(element.xml);
    }

    Digest finish()
    {
        Digest digest{};
        m_hash->final(digest.data());
        return digest;
    }

private:
    void addTag(char tag)
    {
        const auto byte = uint8_t(tag);
        m_hash->update(&byte, 1);
    }

    void addNumber(uint64_t value)
    {
        uint8_t bytes[8];
        for (int i = 0; i < 8; ++i)
            bytes[i] = uint8_t(value >> (8 * i));
        m_hash->update(bytes, sizeof bytes);
    }

    std::unique_ptr<Botan::HashFunction> m_hash;
};

} // namespace

static bool isStandardField(std::string_view key)
{
    return key == model::fields::Title || key == model::fields::UserName || key == model::fields::Password
        || key == model::fields::Url || key == model::fields::Notes;
}

static bool isTagSpace(char c)
{
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v';
}

std::vector<std::string> canonicalTags(const std::vector<std::string>& tags)
{
    std::vector<std::string> out;
    for (const std::string& tag : tags) {
        std::string_view rest = tag;
        while (true) {
            const size_t separator = rest.find_first_of(";,:");
            std::string_view piece = rest.substr(0, separator);
            while (!piece.empty() && isTagSpace(piece.front()))
                piece.remove_prefix(1);
            while (!piece.empty() && isTagSpace(piece.back()))
                piece.remove_suffix(1);
            if (!piece.empty())
                out.emplace_back(piece);
            if (separator == std::string_view::npos)
                break;
            rest.remove_prefix(separator + 1);
        }
    }
    std::sort(out.begin(), out.end());
    out.erase(std::unique(out.begin(), out.end()), out.end());
    return out;
}

static bool hasOwnTagForm(const std::vector<std::string>& tags)
{
    std::vector<std::string> sorted = tags;
    std::sort(sorted.begin(), sorted.end());
    return sorted != canonicalTags(tags);
}

// An item some programs keep beside the others with the time they last
// changed, and write anew whenever they save the file.
static constexpr std::string_view kLastModifiedItem = "_LAST_MODIFIED";

// In key order, without the item above and without the items' times, which
// a program writing the older format drops.
static void addCanonicalCustomData(Hasher& hasher, const std::vector<model::CustomDataItem>& items)
{
    std::vector<const model::CustomDataItem*> sorted;
    for (const model::CustomDataItem& item : items) {
        if (item.key != kLastModifiedItem)
            sorted.push_back(&item);
    }
    std::sort(sorted.begin(), sorted.end(), [](const model::CustomDataItem* a, const model::CustomDataItem* b) {
        return a->key < b->key;
    });
    hasher.add(int64_t(sorted.size()));
    for (const model::CustomDataItem* item : sorted) {
        hasher.add(item->key);
        hasher.add(item->value);
    }
}

static int64_t customDataTimes(const std::vector<model::CustomDataItem>& items)
{
    return std::count_if(items.begin(), items.end(), [](const model::CustomDataItem& item) {
        return item.lastModification.has_value();
    });
}

static int64_t iconOf(int iconId, const model::Uuid& customIcon)
{
    return customIcon.isNull() ? int64_t(iconId) : -1;
}

static model::Time expiryOf(const model::Times& times)
{
    return times.expires ? times.expiry : 0;
}

// Fields in key order, empty standard fields left out, and the protection
// of the standard fields, which some programs rewrite, ignored.
static void addCanonicalStrings(Hasher& hasher, const model::Entry& entry)
{
    std::vector<const model::StringField*> fields;
    for (const model::StringField& field : entry.strings) {
        if (field.value.empty() && isStandardField(field.key))
            continue;
        fields.push_back(&field);
    }
    std::sort(fields.begin(), fields.end(),
              [](const model::StringField* a, const model::StringField* b) { return a->key < b->key; });
    hasher.add(int64_t(fields.size()));
    for (const model::StringField* field : fields) {
        hasher.add(field->key);
        hasher.add(field->value);
        hasher.add(!isStandardField(field->key) && field->isProtected);
    }
}

static void addAttachments(Hasher& hasher, std::vector<const model::Attachment*> attachments)
{
    hasher.add(int64_t(attachments.size()));
    for (const model::Attachment* attachment : attachments) {
        hasher.add(attachment->name);
        hasher.add(attachment->data != nullptr);
        hasher.add(attachment->data ? std::string_view(*attachment->data) : std::string_view());
        hasher.add(attachment->isProtected);
    }
}

// In name order, and without their protection, which programs set as
// they please.
static void addCanonicalAttachments(Hasher& hasher, const model::Entry& entry)
{
    std::vector<const model::Attachment*> attachments;
    for (const model::Attachment& attachment : entry.attachments)
        attachments.push_back(&attachment);
    const auto bytes = [](const model::Attachment* attachment) {
        return attachment->data ? std::string_view(*attachment->data) : std::string_view();
    };
    std::sort(attachments.begin(), attachments.end(), [&](const model::Attachment* a, const model::Attachment* b) {
        return a->name < b->name || (a->name == b->name && bytes(a) < bytes(b));
    });
    hasher.add(int64_t(attachments.size()));
    for (const model::Attachment* attachment : attachments) {
        hasher.add(attachment->name);
        hasher.add(attachment->data != nullptr);
        hasher.add(bytes(attachment));
    }
}

static void addAutoType(Hasher& hasher, const model::AutoType& autoType)
{
    hasher.add(autoType.enabled);
    hasher.add(int64_t(autoType.dataTransferObfuscation));
    hasher.add(autoType.defaultSequence);
    hasher.add(int64_t(autoType.associations.size()));
    for (const model::AutoTypeAssociation& association : autoType.associations) {
        hasher.add(association.window);
        hasher.add(association.keystrokeSequence);
    }
}

enum class Part { State, Content };

static void addCanonicalEntry(Hasher& hasher, const model::Entry& entry, Part part)
{
    hasher.add(entry.uuid);
    hasher.add(iconOf(entry.iconId, entry.customIconUuid));
    hasher.add(entry.customIconUuid);
    hasher.add(entry.foregroundColor);
    hasher.add(entry.backgroundColor);
    hasher.add(entry.overrideUrl);
    hasher.add(entry.qualityCheck);
    hasher.add(canonicalTags(entry.tags));
    hasher.add(int64_t(entry.times.creation));
    if (part == Part::State)
        hasher.add(int64_t(entry.times.lastModification));
    hasher.add(int64_t(expiryOf(entry.times)));
    hasher.add(entry.times.expires);
    addCanonicalStrings(hasher, entry);
    addCanonicalAttachments(hasher, entry);
    addAutoType(hasher, entry.autoType);
    if (part == Part::State)
        addCanonicalCustomData(hasher, entry.customData);
}

Digest entryStateDigest(const model::Entry& entry)
{
    Hasher hasher;
    addCanonicalEntry(hasher, entry, Part::State);
    return hasher.finish();
}

Digest entryContentDigest(const model::Entry& entry)
{
    Hasher hasher;
    addCanonicalEntry(hasher, entry, Part::Content);
    return hasher.finish();
}

static void addUsage(Hasher& hasher, const model::Times& times, const model::Uuid& previousParent)
{
    hasher.add(int64_t(times.lastAccess));
    hasher.add(int64_t(times.usageCount));
    hasher.add(int64_t(times.locationChanged));
    hasher.add(previousParent);
}

Digest entryFullDigest(const model::Entry& entry)
{
    Hasher hasher;
    hasher.add(entry.uuid);
    hasher.add(int64_t(entry.iconId));
    hasher.add(entry.customIconUuid);
    hasher.add(entry.foregroundColor);
    hasher.add(entry.backgroundColor);
    hasher.add(entry.overrideUrl);
    hasher.add(entry.qualityCheck);
    hasher.add(entry.tags);
    hasher.add(int64_t(entry.times.creation));
    hasher.add(int64_t(entry.times.lastModification));
    hasher.add(int64_t(entry.times.expiry));
    hasher.add(entry.times.expires);
    hasher.add(int64_t(entry.strings.size()));
    for (const model::StringField& field : entry.strings) {
        hasher.add(field.key);
        hasher.add(field.value);
        hasher.add(field.isProtected);
    }
    std::vector<const model::Attachment*> attachments;
    for (const model::Attachment& attachment : entry.attachments)
        attachments.push_back(&attachment);
    addAttachments(hasher, std::move(attachments));
    addAutoType(hasher, entry.autoType);
    hasher.add(entry.customData);
    hasher.add(entry.unknown);
    addUsage(hasher, entry.times, entry.previousParentGroup);
    return hasher.finish();
}

Digest entryCanonicalDigest(const model::Entry& entry)
{
    Hasher hasher;
    addCanonicalEntry(hasher, entry, Part::State);
    addUsage(hasher, entry.times, entry.previousParentGroup);
    return hasher.finish();
}

static int64_t triState(model::TriState state)
{
    return int64_t(state);
}

static void addCanonicalGroup(Hasher& hasher, const model::Group& group)
{
    hasher.add(group.uuid);
    hasher.add(group.name);
    hasher.add(group.notes);
    hasher.add(iconOf(group.iconId, group.customIconUuid));
    hasher.add(group.customIconUuid);
    hasher.add(int64_t(group.times.creation));
    hasher.add(int64_t(group.times.lastModification));
    hasher.add(int64_t(expiryOf(group.times)));
    hasher.add(group.times.expires);
    hasher.add(group.isExpanded);
    hasher.add(group.defaultAutoTypeSequence);
    hasher.add(triState(group.enableAutoType));
    hasher.add(triState(group.enableSearching));
    hasher.add(group.lastTopVisibleEntry);
    hasher.add(canonicalTags(group.tags));
    addCanonicalCustomData(hasher, group.customData);
}

Digest groupStateDigest(const model::Group& group)
{
    Hasher hasher;
    addCanonicalGroup(hasher, group);
    return hasher.finish();
}

Digest groupCanonicalDigest(const model::Group& group)
{
    Hasher hasher;
    addCanonicalGroup(hasher, group);
    addUsage(hasher, group.times, group.previousParentGroup);
    return hasher.finish();
}

static int64_t unknownBytes(const std::vector<model::UnknownElement>& elements)
{
    int64_t bytes = 0;
    for (const model::UnknownElement& element : elements)
        bytes += int64_t(element.xml.size());
    return bytes;
}

Richness entryRichness(const model::Entry& entry)
{
    int64_t emptyFields = 0;
    int64_t ownProtection = 0;
    for (const model::StringField& field : entry.strings) {
        if (!isStandardField(field.key))
            continue;
        if (field.value.empty())
            ++emptyFields;
        if (field.isProtected != (field.key == model::fields::Password))
            ++ownProtection;
    }
    return {int64_t(entry.unknown.size()),
            unknownBytes(entry.unknown),
            emptyFields,
            ownProtection,
            customDataTimes(entry.customData),
            !entry.times.expires && entry.times.expiry != 0,
            !entry.customIconUuid.isNull() && entry.iconId != 0,
            hasOwnTagForm(entry.tags)};
}

Richness groupRichness(const model::Group& group)
{
    return {int64_t(group.unknown.size()),
            unknownBytes(group.unknown),
            0,
            0,
            customDataTimes(group.customData),
            !group.times.expires && group.times.expiry != 0,
            !group.customIconUuid.isNull() && group.iconId != 48,
            hasOwnTagForm(group.tags)};
}

} // namespace passwords::vault::detail
