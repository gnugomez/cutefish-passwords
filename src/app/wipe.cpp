// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "app/wipe.h"

#include <botan/mem_ops.h>

namespace passwords::app {

static void wipe(std::vector<model::CustomDataItem>& items)
{
    for (model::CustomDataItem& item : items) {
        wipe(item.key);
        wipe(item.value);
    }
    items.clear();
}

static void wipe(std::vector<std::string>& texts)
{
    for (std::string& text : texts)
        wipe(text);
    texts.clear();
}

static void wipe(std::vector<model::UnknownElement>& elements)
{
    for (model::UnknownElement& element : elements)
        wipe(element.xml);
    elements.clear();
}

void wipe(std::string& text)
{
    // The whole buffer: what an earlier, longer value left there too.
    if (text.capacity() > 0)
        Botan::secure_scrub_memory(text.data(), text.capacity());
    text.clear();
}

void wipe(model::Entry& entry)
{
    for (model::StringField& field : entry.strings) {
        wipe(field.key);
        wipe(field.value);
    }
    entry.strings.clear();
    for (model::Attachment& attachment : entry.attachments)
        wipe(attachment.name);
    entry.attachments.clear();
    wipe(entry.tags);
    wipe(entry.overrideUrl);
    wipe(entry.autoType.defaultSequence);
    for (model::AutoTypeAssociation& association : entry.autoType.associations) {
        wipe(association.window);
        wipe(association.keystrokeSequence);
    }
    entry.autoType.associations.clear();
    wipe(entry.customData);
    wipe(entry.unknown);
    for (model::Entry& item : entry.history)
        wipe(item);
    entry.history.clear();
}

void wipe(model::Group& group)
{
    wipe(group.name);
    wipe(group.notes);
    wipe(group.tags);
    wipe(group.defaultAutoTypeSequence);
    wipe(group.customData);
    wipe(group.unknown);
    for (model::Entry& entry : group.entries)
        wipe(entry);
    group.entries.clear();
    for (model::Group& child : group.groups)
        wipe(child);
    group.groups.clear();
}

void wipe(model::Database& database)
{
    wipe(database.root);
    model::Meta& meta = database.meta;
    wipe(meta.databaseName);
    wipe(meta.databaseDescription);
    wipe(meta.defaultUserName);
    wipe(meta.customData);
    wipe(meta.unknown);
    for (model::CustomIcon& icon : meta.customIcons) {
        wipe(icon.name);
        wipe(icon.data);
    }
    meta.customIcons.clear();
    wipe(database.unknownRootChildren);
    wipe(database.publicCustomData);
    database = model::Database();
}

void wipe(kdbx::TransformedKey& key)
{
    key.clear();
}

} // namespace passwords::app
