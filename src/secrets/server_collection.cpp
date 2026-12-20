// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "secrets/server_impl.h"

#include "app/wipe.h"

namespace passwords::secrets {

namespace {

constexpr const char* kAliasPaths[] = {"default", "login"};

} // namespace

bool Server::Impl::publishCollection()
{
    std::vector<std::string> paths{protocol::CollectionPrefix + options.collectionId};
    for (const char* alias : kAliasPaths)
        paths.push_back(protocol::AliasPrefix + std::string(alias));

    for (const std::string& path : paths) {
        auto object = std::make_unique<dbus::Object>(bus, path, protocol::CollectionInterface);
        object->addMethod(
            "Delete", "", "o",
            [](dbus::MethodCall& call) {
                call.replyError(protocol::errors::AccessDenied,
                                "The collection is a group of the database and is not deleted from here");
            },
            dbus::ArgumentNames{{}, {"prompt"}});
        object->addMethod("SearchItems", "a{ss}", "ao", [this](dbus::MethodCall& call) { collectionSearch(call); },
                          dbus::ArgumentNames{{"attributes"}, {"results"}});
        object->addMethod("CreateItem", "a{sv}(oayays)b", "oo", [this](dbus::MethodCall& call) { createItem(call); },
                          dbus::ArgumentNames{{"properties", "secret", "replace"}, {"item", "prompt"}});
        object->addProperty("Items", [this] { return itemPaths(); });
        object->addProperty(
            "Label", [this] { return store.collection().label; },
            [this](const std::string& label) { return store.isUnlocked() && store.setCollectionLabel(label); });
        object->addProperty("Locked", [this] { return !store.isUnlocked(); });
        object->addProperty("Created", [this] { return uint64_t(std::max<model::Time>(0, store.collection().created)); });
        object->addProperty("Modified",
                            [this] { return uint64_t(std::max<model::Time>(0, store.collection().modified)); });
        object->addSignal("ItemCreated", "o", {"item"});
        object->addSignal("ItemDeleted", "o", {"item"});
        object->addSignal("ItemChanged", "o", {"item"});
        if (!object->publish())
            return false;
        collectionObjects.push_back(std::move(object));
    }
    lastCollection = store.collection();
    return true;
}

bool Server::Impl::isCollectionPath(const std::string& path) const
{
    for (const auto& object : collectionObjects) {
        if (object->path() == path)
            return true;
    }
    return false;
}

std::string Server::Impl::itemPathFor(const model::Uuid& uuid) const
{
    return protocol::CollectionPrefix + options.collectionId + "/" + protocol::uuidToHex(uuid);
}

std::optional<model::Uuid> Server::Impl::uuidOfItemPath(const std::string& path) const
{
    const std::string prefix = protocol::CollectionPrefix + options.collectionId + "/";
    if (path.size() != prefix.size() + 32 || path.compare(0, prefix.size(), prefix) != 0)
        return std::nullopt;
    return protocol::uuidFromHex(std::string_view(path).substr(prefix.size()));
}

protocol::Paths Server::Impl::itemPaths() const
{
    protocol::Paths paths;
    for (const auto& [uuid, item] : items)
        paths.push_back(dbus::ObjectPath{item.path});
    return paths;
}

protocol::Paths Server::Impl::search(const protocol::Attributes& query) const
{
    protocol::Paths paths;
    for (const auto& [uuid, item] : items) {
        if (matches(item.snapshot.attributes, query))
            paths.push_back(dbus::ObjectPath{item.path});
    }
    return paths;
}

void Server::Impl::collectionSearch(dbus::MethodCall& call)
{
    protocol::Attributes query;
    if (!call.read(query)) {
        call.replyError(protocol::errors::InvalidArgs, "Expected attributes");
        return;
    }
    if (store.isUnlocked()) {
        call.reply(search(query));
        return;
    }
    waitForUnlock(call, [this, query](dbus::MethodCall& held) { held.reply(search(query)); });
}

bool Server::Impl::storeItem(const std::optional<std::string>& label,
                             const std::optional<protocol::Attributes>& attributes, const SecretValue& secret,
                             bool replace, std::string& path, std::string& error)
{
    if (!store.isUnlocked()) {
        error = "The database is locked";
        return false;
    }
    ItemChange change;
    change.label = label;
    change.attributes = attributes;
    change.secret = secret;

    if (replace && attributes && !attributes->empty()) {
        for (const StoredEntry& stored : store.entries()) {
            if (!matches(attributesOf(*stored.entry, stored.groupPath), *attributes))
                continue;
            model::Entry edited = *stored.entry;
            const model::Uuid uuid = edited.uuid;
            if (std::optional<std::string> refused = applyChange(edited, change)) {
                app::wipe(edited);
                error = *refused;
                return false;
            }
            const bool same = edited == *stored.entry;
            const bool updated = same || store.updateEntry(uuid, edited);
            app::wipe(edited);
            if (!updated) {
                error = "The database did not take the change";
                return false;
            }
            path = itemPathFor(uuid);
            return true;
        }
    }

    model::Entry draft;
    if (!change.label)
        change.label = std::string();
    if (std::optional<std::string> refused = applyChange(draft, change)) {
        app::wipe(draft);
        error = *refused;
        return false;
    }
    const std::optional<model::Uuid> created = store.addEntry(std::move(draft));
    if (!created) {
        error = "The database did not take the item";
        return false;
    }
    path = itemPathFor(*created);
    return true;
}

void Server::Impl::createItem(dbus::MethodCall& call)
{
    dbus::VariantMap properties;
    protocol::Secret secret;
    bool replace = false;
    if (!call.read(properties, secret, replace)) {
        call.replyError(protocol::errors::InvalidArgs, "Expected properties, a secret and whether to replace");
        return;
    }
    std::optional<std::string> label;
    std::optional<protocol::Attributes> attributes;
    if (const auto found = properties.find(protocol::ItemLabelProperty); found != properties.end()) {
        label = found->second.get<std::string>();
        if (!label) {
            call.replyError(protocol::errors::InvalidArgs, "The label must be a string");
            return;
        }
    }
    if (const auto found = properties.find(protocol::ItemAttributesProperty); found != properties.end()) {
        attributes = found->second.get<protocol::Attributes>();
        if (!attributes) {
            call.replyError(protocol::errors::InvalidArgs, "The attributes must map strings to strings");
            return;
        }
    }
    const std::string sender = call.message().sender();
    auto value = std::make_shared<SecretValue>();
    std::string errorName;
    std::string errorText;
    if (!decodeSecret(sender, secret, *value, errorName, errorText)) {
        call.replyError(errorName, errorText);
        return;
    }

    if (store.isUnlocked()) {
        std::string path;
        std::string error;
        const bool stored = storeItem(label, attributes, *value, replace, path, error);
        app::wipe(value->value);
        if (!stored) {
            call.replyError(store.isUnlocked() ? protocol::errors::InvalidArgs : protocol::errors::IsLocked, error);
            return;
        }
        afterWrite(call, [path](dbus::MethodCall& held) {
            held.reply(dbus::ObjectPath{path}, dbus::ObjectPath{protocol::NoObject});
        });
        return;
    }

    const std::string prompt = newPrompt(
        sender,
        [this, sender, label, attributes, value, replace](std::function<void(bool, dbus::Variant)> complete) {
            std::string path;
            std::string error;
            const bool stored = storeItem(label, attributes, *value, replace, path, error);
            app::wipe(value->value);
            if (!stored) {
                complete(true, dbus::Variant(dbus::ObjectPath{protocol::NoObject}));
                return;
            }
            afterWrite(sender, [complete, path](const std::optional<std::string>& failure) {
                complete(failure.has_value(), dbus::Variant(dbus::ObjectPath{failure ? std::string(protocol::NoObject)
                                                                                     : path}));
            });
        },
        dbus::Variant(dbus::ObjectPath{protocol::NoObject}));
    if (prompt.empty()) {
        app::wipe(value->value);
        call.replyError(protocol::errors::Failed, "No prompt could be made (too many open)");
        return;
    }
    call.reply(dbus::ObjectPath{protocol::NoObject}, dbus::ObjectPath{prompt});
}

Server::Impl::ItemSnapshot Server::Impl::snapshotOf(const StoredEntry& stored) const
{
    ItemSnapshot snapshot;
    snapshot.label = labelOf(*stored.entry);
    snapshot.attributes = attributesOf(*stored.entry, stored.groupPath);
    snapshot.created = stored.entry->times.creation;
    snapshot.modified = stored.entry->times.lastModification;
    return snapshot;
}

std::unique_ptr<dbus::Object> Server::Impl::makeItemObject(const model::Uuid& uuid, const std::string& path)
{
    auto object = std::make_unique<dbus::Object>(bus, path, protocol::ItemInterface);
    object->addMethod(
        "Delete", "", "o",
        [this, uuid](dbus::MethodCall& call) {
            if (!store.removeEntry(uuid)) {
                call.replyError(store.isUnlocked() ? protocol::errors::NoSuchObject : protocol::errors::IsLocked,
                                "The item could not be removed");
                return;
            }
            afterWrite(call, [](dbus::MethodCall& held) { held.reply(dbus::ObjectPath{protocol::NoObject}); });
        },
        dbus::ArgumentNames{{}, {"Prompt"}});
    object->addMethod(
        "GetSecret", "o", "(oayays)",
        [this, uuid](dbus::MethodCall& call) {
            dbus::ObjectPath session;
            if (!call.read(session)) {
                call.replyError(protocol::errors::InvalidArgs, "Expected a session");
                return;
            }
            const std::optional<StoredEntry> stored = store.entry(uuid);
            if (!stored) {
                call.replyError(store.isUnlocked() ? protocol::errors::NoSuchObject : protocol::errors::IsLocked,
                                "No such item");
                return;
            }
            SecretValue value = secretOf(*stored->entry);
            std::optional<protocol::Secret> encoded = encodeSecret(call.message().sender(), session.path, value);
            app::wipe(value.value);
            if (!encoded) {
                call.replyError(protocol::errors::NoSession, "No such session");
                return;
            }
            call.reply(*encoded);
        },
        dbus::ArgumentNames{{"session"}, {"secret"}});
    object->addMethod(
        "SetSecret", "(oayays)", "",
        [this, uuid](dbus::MethodCall& call) {
            protocol::Secret secret;
            if (!call.read(secret)) {
                call.replyError(protocol::errors::InvalidArgs, "Expected a secret");
                return;
            }
            SecretValue value;
            std::string errorName;
            std::string errorText;
            if (!decodeSecret(call.message().sender(), secret, value, errorName, errorText)) {
                call.replyError(errorName, errorText);
                return;
            }
            const std::optional<StoredEntry> stored = store.entry(uuid);
            if (!stored) {
                app::wipe(value.value);
                call.replyError(protocol::errors::NoSuchObject, "No such item");
                return;
            }
            model::Entry edited = *stored->entry;
            ItemChange change;
            change.secret = std::move(value);
            const std::optional<std::string> refused = applyChange(edited, change);
            app::wipe(change.secret->value);
            if (refused) {
                app::wipe(edited);
                call.replyError(protocol::errors::InvalidArgs, *refused);
                return;
            }
            const bool same = edited == *stored->entry;
            const bool updated = same || store.updateEntry(uuid, edited);
            app::wipe(edited);
            if (!updated) {
                call.replyError(protocol::errors::Failed, "The database did not take the change");
                return;
            }
            afterWrite(call, [](dbus::MethodCall& held) { held.reply(); });
        },
        dbus::ArgumentNames{{"secret"}, {}});

    auto setter = [this, uuid](ItemChange change) {
        const std::optional<StoredEntry> stored = store.entry(uuid);
        if (!stored)
            return false;
        model::Entry edited = *stored->entry;
        if (applyChange(edited, change))
            return false;
        const bool done = edited == *stored->entry || store.updateEntry(uuid, edited);
        app::wipe(edited);
        return done;
    };
    object->addProperty("Locked", [] { return false; });
    object->addProperty(
        "Attributes",
        [this, uuid] {
            const auto found = items.find(uuid);
            return found != items.end() ? found->second.snapshot.attributes : protocol::Attributes{};
        },
        [setter](const protocol::Attributes& attributes) {
            ItemChange change;
            change.attributes = attributes;
            return setter(std::move(change));
        });
    object->addProperty(
        "Label",
        [this, uuid] {
            const auto found = items.find(uuid);
            return found != items.end() ? found->second.snapshot.label : std::string();
        },
        [setter](const std::string& label) {
            ItemChange change;
            change.label = label;
            return setter(std::move(change));
        });
    object->addProperty("Created", [this, uuid] {
        const auto found = items.find(uuid);
        return uint64_t(found != items.end() ? std::max<model::Time>(0, found->second.snapshot.created) : 0);
    });
    object->addProperty("Modified", [this, uuid] {
        const auto found = items.find(uuid);
        return uint64_t(found != items.end() ? std::max<model::Time>(0, found->second.snapshot.modified) : 0);
    });
    if (!object->publish())
        return nullptr;
    return object;
}

void Server::Impl::emitCollectionProperties(const std::vector<std::string>& names)
{
    if (!collectionObjects.empty())
        collectionObjects.front()->emitPropertiesChanged(names);
}

void Server::Impl::dropItems()
{
    items.clear();
}

void Server::Impl::rescan(bool announce)
{
    if (!store.isUnlocked()) {
        dropItems();
        return;
    }
    std::map<model::Uuid, StoredEntry> current;
    for (const StoredEntry& stored : store.entries())
        current.emplace(stored.entry->uuid, stored);

    dbus::Object* collection = collectionObjects.empty() ? nullptr : collectionObjects.front().get();
    bool membership = false;
    for (auto it = items.begin(); it != items.end();) {
        if (current.contains(it->first)) {
            ++it;
            continue;
        }
        const std::string path = it->second.path;
        // The object may be running the handler that removed the entry:
        // released on the next turn.
        auto object = std::make_shared<std::unique_ptr<dbus::Object>>(std::move(it->second.object));
        post([object] { object->reset(); });
        it = items.erase(it);
        membership = true;
        if (announce && collection)
            collection->emitSignal("ItemDeleted", dbus::ObjectPath{path});
    }
    for (const auto& [uuid, stored] : current) {
        ItemSnapshot snapshot = snapshotOf(stored);
        const auto found = items.find(uuid);
        if (found == items.end()) {
            const std::string path = itemPathFor(uuid);
            std::unique_ptr<dbus::Object> object = makeItemObject(uuid, path);
            if (!object)
                continue;
            items[uuid] = Item{path, std::move(snapshot), std::move(object)};
            membership = true;
            if (announce && collection)
                collection->emitSignal("ItemCreated", dbus::ObjectPath{path});
            continue;
        }
        if (found->second.snapshot == snapshot)
            continue;
        found->second.snapshot = std::move(snapshot);
        found->second.object->emitPropertiesChanged({"Label", "Attributes", "Created", "Modified"});
        if (announce && collection)
            collection->emitSignal("ItemChanged", dbus::ObjectPath{found->second.path});
    }
    if (membership && announce)
        emitCollectionProperties({"Items"});

    const CollectionInfo info = store.collection();
    if (info.label != lastCollection.label || info.modified != lastCollection.modified) {
        lastCollection = info;
        emitCollectionProperties({"Label", "Modified", "Created"});
    }
}

} // namespace passwords::secrets
