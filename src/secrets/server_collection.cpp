// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "secrets/server_impl.h"

#include "app/wipe.h"
#include "secrets/access.h"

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
        // The group's name is the user's: every client may read it, none
        // may change it (an item's setters refuse the same way).
        object->addProperty(
            "Label", [this] { return store.collection().label; }, [](const std::string&) { return false; });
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

std::optional<model::Uuid> Server::Impl::replaceTarget(const std::optional<protocol::Attributes>& attributes,
                                                       bool replace) const
{
    if (!replace || !attributes || attributes->empty())
        return std::nullopt;
    for (const StoredEntry& stored : store.entries()) {
        if (matches(attributesOf(*stored.entry, stored.groupPath), *attributes))
            return stored.entry->uuid;
    }
    return std::nullopt;
}

bool Server::Impl::storeItem(const std::optional<std::string>& label,
                             const std::optional<protocol::Attributes>& attributes, const SecretValue& secret,
                             bool replace, const std::string& owner, std::string& path, std::string& error,
                             const std::optional<model::Uuid>& approved)
{
    if (!store.isUnlocked()) {
        error = "The database is locked";
        return false;
    }
    ItemChange change;
    change.label = label;
    change.attributes = attributes;
    change.secret = secret;

    const std::optional<model::Uuid> target = replaceTarget(attributes, replace);
    if (approved && target != approved) {
        error = "The item to replace changed while the user was asked";
        return false;
    }
    if (target) {
        const std::optional<StoredEntry> stored = store.entry(*target);
        model::Entry edited = *stored->entry;
        if (std::optional<std::string> refused = applyChange(edited, change)) {
            app::wipe(edited);
            error = *refused;
            return false;
        }
        const bool same = edited == *stored->entry;
        const bool updated = same || store.updateEntry(*target, edited);
        app::wipe(edited);
        if (!updated) {
            error = "The database did not take the change";
            return false;
        }
        path = itemPathFor(*target);
        return true;
    }

    model::Entry draft;
    if (!change.label)
        change.label = std::string();
    if (std::optional<std::string> refused = applyChange(draft, change)) {
        app::wipe(draft);
        error = *refused;
        return false;
    }
    // The creator knows the secret already: it is on the list from the start.
    const Caller* creator = owner.empty() ? nullptr : knownCaller(owner);
    if (creator) {
        if (std::optional<std::string> list = encodeAccessList({creator->program}))
            draft.customData.push_back(model::CustomDataItem{AccessKey, *list, std::nullopt});
    }
    const std::optional<model::Uuid> created = store.addEntry(std::move(draft));
    if (!created) {
        error = "The database did not take the item";
        return false;
    }
    if (!owner.empty() && (!creator || programKey(creator->program).empty()))
        grants[{owner, *created}] = Grant{options.clock() + options.allowOnceGrace, Purpose::Change};
    path = itemPathFor(*created);
    return true;
}

void Server::Impl::createNow(const std::string& owner, const std::optional<std::string>& label,
                             const std::optional<protocol::Attributes>& attributes, std::shared_ptr<SecretValue> value,
                             bool replace, std::shared_ptr<dbus::MethodCall> held,
                             std::function<void(const std::string&, const std::string&, const std::string&)> finish)
{
    auto run = [this, owner, label, attributes, value, replace, finish](std::optional<model::Uuid> approved) {
        std::string path;
        std::string error;
        const bool stored = storeItem(label, attributes, *value, replace, owner, path, error, approved);
        app::wipe(value->value);
        if (!stored && approved && store.isUnlocked())
            finish({}, protocol::errors::AccessDenied, error);
        else if (!stored)
            finish({}, store.isUnlocked() ? protocol::errors::InvalidArgs : protocol::errors::IsLocked, error);
        else
            finish(path, {}, {});
    };
    auto refuse = [value, finish](const std::string& text) {
        app::wipe(value->value);
        finish({}, protocol::errors::AccessDenied, text);
    };
    withCaller(owner, [this, owner, attributes, replace, held, run, refuse](const Caller&) {
        if (!store.isUnlocked()) {
            refuse("The database is locked");
            return;
        }
        const std::optional<model::Uuid> target = replaceTarget(attributes, replace);
        if (!target || mayUse(owner, *target, Purpose::Change)) {
            run(std::nullopt);
            return;
        }
        const model::Uuid uuid = *target;
        // What the user allowed is replacing that item: if another would be
        // replaced now, nothing is.
        auto decided = [this, owner, uuid, run, refuse] {
            if (store.isUnlocked() && mayUse(owner, uuid, Purpose::Change))
                run(uuid);
            else
                refuse("The user did not allow this program to replace the item");
        };
        if (held) {
            holdForAccess(
                *held, Purpose::Change, {uuid}, [decided](dbus::MethodCall&) { decided(); },
                [refuse](dbus::MethodCall&) { refuse("The user has not answered yet whether this program may "
                                                     "replace the item"); });
        } else {
            requestAccess(owner, Purpose::Change, {uuid}, decided);
        }
    });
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
        auto held = std::make_shared<dbus::MethodCall>(call);
        createNow(sender, label, attributes, value, replace, held,
                  [this, held](const std::string& path, const std::string& name, const std::string& text) {
                      if (!name.empty()) {
                          held->replyError(name, text);
                          return;
                      }
                      afterWrite(*held, [path](dbus::MethodCall& reply) {
                          reply.reply(dbus::ObjectPath{path}, dbus::ObjectPath{protocol::NoObject});
                      });
                  });
        return;
    }

    const std::string prompt = newPrompt(
        sender,
        [this, sender, label, attributes, value, replace](std::function<void(bool, dbus::Variant)> complete) {
            createNow(sender, label, attributes, value, replace, nullptr,
                      [this, sender, complete](const std::string& path, const std::string& name, const std::string&) {
                          if (!name.empty()) {
                              complete(true, dbus::Variant(dbus::ObjectPath{protocol::NoObject}));
                              return;
                          }
                          afterWrite(sender, [complete, path](const std::optional<std::string>& failure) {
                              complete(failure.has_value(),
                                       dbus::Variant(dbus::ObjectPath{failure ? std::string(protocol::NoObject) : path}));
                          });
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
    // Runs `work` once the caller may change the item, asking first;
    // replies AccessDenied when the user refuses or has not answered.
    auto gated = [this, uuid](dbus::MethodCall& call, Purpose purpose, std::function<void(dbus::MethodCall&)> work) {
        const std::string sender = call.message().sender();
        if (!options.askBeforeAccess || !store.entry(uuid)) {
            work(call);
            return;
        }
        auto held = std::make_shared<dbus::MethodCall>(call);
        withCaller(sender, [this, uuid, sender, purpose, held, work](const Caller&) {
            if (mayUse(sender, uuid, purpose)) {
                work(*held);
                return;
            }
            holdForAccess(
                *held, purpose, {uuid},
                [this, uuid, sender, purpose, work](dbus::MethodCall& answered) {
                    if (mayUse(sender, uuid, purpose) || !store.entry(uuid))
                        work(answered);
                    else
                        answered.replyError(protocol::errors::AccessDenied,
                                            "The user did not allow this program to change the item");
                },
                [](dbus::MethodCall& unanswered) {
                    unanswered.replyError(protocol::errors::AccessDenied,
                                          "The user has not answered yet whether this program may change the item");
                });
        });
    };

    object->addMethod(
        "Delete", "", "o",
        [this, uuid, gated](dbus::MethodCall& call) {
            gated(call, Purpose::Delete, [this, uuid](dbus::MethodCall& allowed) {
                if (!store.removeEntry(uuid)) {
                    allowed.replyError(store.isUnlocked() ? protocol::errors::NoSuchObject : protocol::errors::IsLocked,
                                       "The item could not be removed");
                    return;
                }
                afterWrite(allowed, [](dbus::MethodCall& held) { held.reply(dbus::ObjectPath{protocol::NoObject}); });
            });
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
            const std::string sender = call.message().sender();
            auto answer = [this, uuid, sender, session](dbus::MethodCall& held) {
                const std::optional<StoredEntry> stored = store.entry(uuid);
                if (!stored) {
                    held.replyError(store.isUnlocked() ? protocol::errors::NoSuchObject : protocol::errors::IsLocked,
                                    "No such item");
                    return;
                }
                if (!mayUse(sender, uuid)) {
                    held.replyError(protocol::errors::IsLocked, "The user did not allow this program to use the item");
                    return;
                }
                SecretValue value = secretOf(*stored->entry);
                std::optional<protocol::Secret> encoded = encodeSecret(sender, session.path, value);
                app::wipe(value.value);
                if (!encoded) {
                    held.replyError(protocol::errors::NoSession, "No such session");
                    return;
                }
                held.reply(*encoded);
            };
            if (!options.askBeforeAccess || !store.entry(uuid)) {
                answer(call);
                return;
            }
            auto held = std::make_shared<dbus::MethodCall>(call);
            withCaller(sender, [this, uuid, sender, held, answer](const Caller&) {
                if (mayUse(sender, uuid)) {
                    answer(*held);
                    return;
                }
                holdForAccess(*held, Purpose::Read, {uuid}, answer, [](dbus::MethodCall& unanswered) {
                    unanswered.replyError(protocol::errors::IsLocked,
                                          "The user has not answered yet whether this program may use the item");
                });
            });
        },
        dbus::ArgumentNames{{"session"}, {"secret"}});
    object->addMethod(
        "SetSecret", "(oayays)", "",
        [this, uuid, gated](dbus::MethodCall& call) {
            protocol::Secret secret;
            if (!call.read(secret)) {
                call.replyError(protocol::errors::InvalidArgs, "Expected a secret");
                return;
            }
            auto value = std::make_shared<SecretValue>();
            std::string errorName;
            std::string errorText;
            if (!decodeSecret(call.message().sender(), secret, *value, errorName, errorText)) {
                call.replyError(errorName, errorText);
                return;
            }
            // Wiped when the last copy of the work goes, whichever way.
            std::shared_ptr<void> wiper(nullptr, [value](void*) { app::wipe(value->value); });
            gated(call, Purpose::Change, [this, uuid, value, wiper](dbus::MethodCall& allowed) {
                const std::optional<StoredEntry> stored = store.entry(uuid);
                if (!stored) {
                    allowed.replyError(protocol::errors::NoSuchObject, "No such item");
                    return;
                }
                model::Entry edited = *stored->entry;
                ItemChange change;
                change.secret = *value;
                const std::optional<std::string> refused = applyChange(edited, change);
                app::wipe(change.secret->value);
                if (refused) {
                    app::wipe(edited);
                    allowed.replyError(protocol::errors::InvalidArgs, *refused);
                    return;
                }
                const bool same = edited == *stored->entry;
                const bool updated = same || store.updateEntry(uuid, edited);
                app::wipe(edited);
                if (!updated) {
                    allowed.replyError(protocol::errors::Failed, "The database did not take the change");
                    return;
                }
                afterWrite(allowed, [](dbus::MethodCall& held) { held.reply(); });
            });
        },
        dbus::ArgumentNames{{"secret"}, {}});

    // A property has no reply to hold: a caller that may not change the
    // item is refused without asking.
    auto permitted = [this, uuid] {
        if (!options.askBeforeAccess)
            return true;
        const std::string sender = currentSender();
        if (sender.empty())
            return false;
        if (!knownCaller(sender))
            withCaller(sender, [](const Caller&) {});
        recheck(sender);
        return mayUse(sender, uuid, Purpose::Change);
    };
    auto setter = [this, uuid, permitted](ItemChange change) {
        const std::optional<StoredEntry> stored = store.entry(uuid);
        if (!stored || !permitted())
            return false;
        model::Entry edited = *stored->entry;
        if (applyChange(edited, change))
            return false;
        const bool done = edited == *stored->entry || store.updateEntry(uuid, edited);
        app::wipe(edited);
        return done;
    };
    // Per caller: an item another program owns is locked to this one until
    // the user allows it (Service.Unlock).
    object->addProperty("Locked", [this, uuid] {
        if (!options.askBeforeAccess)
            return false;
        const std::string sender = currentSender();
        return !sender.empty() && knownCaller(sender) && !mayUse(sender, uuid);
    });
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
