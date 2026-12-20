// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "vault/digest.h"

#include <botan/hash.h>

#include <algorithm>
#include <memory>
#include <string_view>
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

// Programs differ in the order they write fields in and in whether they
// write empty standard fields, neither of which makes another state.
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
        hasher.add(field->isProtected);
    }
}

static void addExactStrings(Hasher& hasher, const model::Entry& entry)
{
    hasher.add(int64_t(entry.strings.size()));
    for (const model::StringField& field : entry.strings) {
        hasher.add(field.key);
        hasher.add(field.value);
        hasher.add(field.isProtected);
    }
}

static void addEntryState(Hasher& hasher, const model::Entry& entry, bool exactStrings)
{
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

    if (exactStrings)
        addExactStrings(hasher, entry);
    else
        addCanonicalStrings(hasher, entry);
    hasher.add(int64_t(entry.attachments.size()));
    for (const model::Attachment& attachment : entry.attachments) {
        hasher.add(attachment.name);
        hasher.add(attachment.data != nullptr);
        hasher.add(attachment.data ? std::string_view(*attachment.data) : std::string_view());
        hasher.add(attachment.isProtected);
    }

    hasher.add(entry.autoType.enabled);
    hasher.add(int64_t(entry.autoType.dataTransferObfuscation));
    hasher.add(entry.autoType.defaultSequence);
    hasher.add(int64_t(entry.autoType.associations.size()));
    for (const model::AutoTypeAssociation& association : entry.autoType.associations) {
        hasher.add(association.window);
        hasher.add(association.keystrokeSequence);
    }
    hasher.add(entry.customData);
    hasher.add(entry.unknown);
}

Digest entryStateDigest(const model::Entry& entry)
{
    Hasher hasher;
    addEntryState(hasher, entry, false);
    return hasher.finish();
}

Digest entryExactDigest(const model::Entry& entry)
{
    Hasher hasher;
    addEntryState(hasher, entry, true);
    return hasher.finish();
}

Digest entryFullDigest(const model::Entry& entry)
{
    Hasher hasher;
    addEntryState(hasher, entry, true);
    hasher.add(int64_t(entry.times.lastAccess));
    hasher.add(int64_t(entry.times.usageCount));
    hasher.add(int64_t(entry.times.locationChanged));
    hasher.add(entry.previousParentGroup);
    return hasher.finish();
}

static int64_t triState(model::TriState state)
{
    return int64_t(state);
}

Digest groupStateDigest(const model::Group& group)
{
    Hasher hasher;
    hasher.add(group.uuid);
    hasher.add(group.name);
    hasher.add(group.notes);
    hasher.add(int64_t(group.iconId));
    hasher.add(group.customIconUuid);
    hasher.add(int64_t(group.times.creation));
    hasher.add(int64_t(group.times.lastModification));
    hasher.add(int64_t(group.times.expiry));
    hasher.add(group.times.expires);
    hasher.add(group.isExpanded);
    hasher.add(group.defaultAutoTypeSequence);
    hasher.add(triState(group.enableAutoType));
    hasher.add(triState(group.enableSearching));
    hasher.add(group.lastTopVisibleEntry);
    hasher.add(group.tags);
    hasher.add(group.customData);
    hasher.add(group.unknown);
    return hasher.finish();
}

} // namespace passwords::vault::detail
