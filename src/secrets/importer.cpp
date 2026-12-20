// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "secrets/importer.h"

#include "app/wipe.h"
#include "secrets/crypto.h"
#include "secrets/mapping.h"
#include "secrets/protocol.h"
#include "secrets/store.h"

#include "base/event_loop.h"

#include <map>
#include <optional>

namespace dbus = cutefish::base::dbus;

namespace passwords::secrets {

namespace {

// What decides that an item and an entry are the same: the attributes
// stored, with the label as the title.
protocol::Attributes identityOf(const protocol::Attributes& attributes, const std::string& label)
{
    protocol::Attributes identity;
    for (const auto& [key, value] : attributes) {
        if (!isReportedOnly(key))
            identity[key] = value;
    }
    identity[std::string(model::fields::Title)] = label;
    return identity;
}

const std::string* customValue(const model::Entry& entry, std::string_view key)
{
    for (const model::CustomDataItem& item : entry.customData) {
        if (item.key == key)
            return &item.value;
    }
    return nullptr;
}

} // namespace

struct Importer::Impl
{
    struct Collection
    {
        std::string path;
        std::string label;
        protocol::Paths items;
        std::map<dbus::ObjectPath, protocol::Secret> secrets;
    };

    Impl(Importer& owner, Store& store, dbus::Connection* bus, ImportOptions options, cutefish::base::EventLoop* loop)
        : owner(owner)
        , store(store)
        , bus(bus)
        , options(std::move(options))
        , loop(loop ? loop : cutefish::base::EventLoop::current())
    {
    }

    ~Impl()
    {
        *alive = false;
        dismissOpenPrompt();
        closeSession();
    }

    void post(std::function<void()> task)
    {
        std::weak_ptr<bool> token = alive;
        loop->post([token, task = std::move(task)] {
            if (!token.expired())
                task();
        });
    }

    // Continues on the next loop turn, outside the reply's own callback.
    std::function<void(const dbus::Reply&)> next(std::function<void(const dbus::Reply&)> step)
    {
        std::weak_ptr<bool> token = alive;
        return [this, token, step = std::move(step)](const dbus::Reply& reply) {
            if (token.expired())
                return;
            post([this, step, reply] {
                if (cancelled) {
                    finish("Cancelled");
                    return;
                }
                step(reply);
            });
        };
    }

    dbus::Proxy proxy(const std::string& path, const char* interface) const
    {
        dbus::Proxy result(bus, source, path, interface);
        result.setTimeout(options.callTimeout);
        return result;
    }

    void start()
    {
        running = true;
        cancelled = false;
        report = ImportReport{};
        collections.clear();
        if (!bus) {
            finish("No session bus");
            return;
        }
        if (!store.isUnlocked()) {
            finish("The database is locked");
            return;
        }
        dbus::Proxy driver(bus, "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus");
        call = driver.callAsync("GetNameOwner", next([this](const dbus::Reply& reply) {
                                    const std::optional<std::string> name = reply.value<std::string>();
                                    if (!name || name->empty()) {
                                        finish("No program provides " + options.busName);
                                        return;
                                    }
                                    if (*name == bus->uniqueName()) {
                                        finish("This application already provides " + options.busName);
                                        return;
                                    }
                                    source = *name;
                                    openSession(true);
                                }),
                                options.busName);
    }

    void openSession(bool encrypted)
    {
        const dbus::Proxy service = proxy(protocol::ServicePath, protocol::ServiceInterface);
        std::optional<crypto::DhKeyPair> pair;
        dbus::Variant input = dbus::Variant(std::string());
        if (encrypted) {
            pair = crypto::DhKeyPair::generate();
            input = dbus::Variant(pair->publicValue());
        }
        auto shared = std::make_shared<std::optional<crypto::DhKeyPair>>(std::move(pair));
        call = service.callAsync(
            "OpenSession", next([this, encrypted, shared](const dbus::Reply& reply) {
                if (reply.isError()) {
                    if (encrypted && reply.error().name == protocol::errors::NotSupported) {
                        openSession(false);
                        return;
                    }
                    finish("The provider opened no session: " + reply.error().message);
                    return;
                }
                dbus::Variant output;
                dbus::ObjectPath path;
                if (!reply.read(output, path)) {
                    finish("The provider answered OpenSession unexpectedly");
                    return;
                }
                if (encrypted) {
                    const std::optional<std::vector<uint8_t>> peer = output.get<std::vector<uint8_t>>();
                    std::optional<crypto::Bytes> derived = peer ? (*shared)->deriveKey(*peer) : std::nullopt;
                    if (!derived) {
                        finish("The provider's session key is not valid");
                        return;
                    }
                    key = std::move(*derived);
                }
                sessionPath = path.path;
                listCollections();
            }),
            encrypted ? std::string(protocol::DhAlgorithm) : std::string(protocol::PlainAlgorithm), input);
    }

    void listCollections()
    {
        call = proxy(protocol::ServicePath, protocol::ServiceInterface)
                   .getPropertyAsync("Collections", next([this](const dbus::Reply& reply) {
                                         const std::optional<dbus::Variant> value = reply.value<dbus::Variant>();
                                         const std::optional<protocol::Paths> paths =
                                             value ? value->get<protocol::Paths>() : std::nullopt;
                                         if (!paths) {
                                             finish("The provider lists no collections");
                                             return;
                                         }
                                         for (const dbus::ObjectPath& path : *paths)
                                             collections.push_back(Collection{path.path, {}, {}, {}});
                                         collectionIndex = 0;
                                         readCollection();
                                     }));
    }

    void readCollection()
    {
        if (collectionIndex >= collections.size()) {
            finish({});
            return;
        }
        Collection& collection = collections[collectionIndex];
        call = proxy(collection.path, protocol::CollectionInterface)
                   .getAllAsync(next([this](const dbus::Reply& reply) {
                       Collection& current = collections[collectionIndex];
                       const std::optional<dbus::VariantMap> properties = reply.value<dbus::VariantMap>();
                       if (!properties) {
                           failCollection("The collection's properties could not be read: " + reply.error().message);
                           return;
                       }
                       current.label = value<std::string>(*properties, "Label").value_or(current.path);
                       current.items = value<protocol::Paths>(*properties, "Items").value_or(protocol::Paths{});
                       if (value<bool>(*properties, "Locked").value_or(false))
                           unlockCollection();
                       else
                           readSecrets();
                   }));
    }

    void unlockCollection()
    {
        const Collection& collection = collections[collectionIndex];
        call = proxy(protocol::ServicePath, protocol::ServiceInterface)
                   .callAsync("Unlock", next([this](const dbus::Reply& reply) {
                                  protocol::Paths unlocked;
                                  dbus::ObjectPath prompt;
                                  if (!reply.read(unlocked, prompt)) {
                                      failCollection("The collection could not be unlocked: " + reply.error().message);
                                      return;
                                  }
                                  if (prompt.path == protocol::NoObject) {
                                      afterUnlock(!unlocked.empty());
                                      return;
                                  }
                                  runPrompt(prompt.path);
                              }),
                              protocol::Paths{dbus::ObjectPath{collection.path}});
    }

    void runPrompt(const std::string& path)
    {
        promptPath = path;
        dbus::MatchRule rule;
        rule.sender = source;
        rule.path = path;
        rule.interface = protocol::PromptInterface;
        rule.member = "Completed";
        std::weak_ptr<bool> token = alive;
        completed = bus->subscribe(rule, [this, token](const dbus::Message& message) {
            if (token.expired())
                return;
            bool dismissed = true;
            dbus::Variant result;
            message.read(dismissed, result);
            post([this, dismissed] {
                completed.reset();
                promptPath.clear();
                if (cancelled) {
                    finish("Cancelled");
                    return;
                }
                afterUnlock(!dismissed);
            });
        });
        dbus::Proxy prompt = proxy(path, protocol::PromptInterface);
        call = prompt.callAsync("Prompt", next([this](const dbus::Reply& reply) {
                                    if (reply.isError()) {
                                        completed.reset();
                                        promptPath.clear();
                                        failCollection("The provider's prompt failed: " + reply.error().message);
                                    }
                                }),
                                options.windowId);
    }

    void afterUnlock(bool unlocked)
    {
        if (!unlocked) {
            failCollection("The collection stayed locked: the unlock was dismissed");
            return;
        }
        // Some providers list a locked collection's items only once it is
        // unlocked.
        const Collection& collection = collections[collectionIndex];
        call = proxy(collection.path, protocol::CollectionInterface)
                   .getPropertyAsync("Items", next([this](const dbus::Reply& reply) {
                                         const std::optional<dbus::Variant> value = reply.value<dbus::Variant>();
                                         if (const auto paths = value ? value->get<protocol::Paths>() : std::nullopt)
                                             collections[collectionIndex].items = *paths;
                                         readSecrets();
                                     }));
    }

    void readSecrets()
    {
        const Collection& collection = collections[collectionIndex];
        if (collection.items.empty()) {
            nextCollection();
            return;
        }
        call = proxy(protocol::ServicePath, protocol::ServiceInterface)
                   .callAsync("GetSecrets", next([this](const dbus::Reply& reply) {
                                  Collection& current = collections[collectionIndex];
                                  if (!reply.read(current.secrets)) {
                                      failCollection("The secrets could not be read: " + reply.error().message);
                                      return;
                                  }
                                  itemIndex = 0;
                                  readItem();
                              }),
                              collection.items, dbus::ObjectPath{sessionPath});
    }

    void readItem()
    {
        Collection& collection = collections[collectionIndex];
        if (itemIndex >= collection.items.size()) {
            for (auto& [path, secret] : collection.secrets)
                std::fill(std::get<2>(secret).begin(), std::get<2>(secret).end(), 0);
            collection.secrets.clear();
            nextCollection();
            return;
        }
        const dbus::ObjectPath path = collection.items[itemIndex];
        call = proxy(path.path, protocol::ItemInterface).getAllAsync(next([this, path](const dbus::Reply& reply) {
            Collection& current = collections[collectionIndex];
            const std::optional<dbus::VariantMap> properties = reply.value<dbus::VariantMap>();
            const std::string label = properties ? value<std::string>(*properties, "Label").value_or("") : path.path;
            if (!properties) {
                fail(current.label, label, "The item's properties could not be read: " + reply.error().message);
            } else {
                const protocol::Attributes attributes =
                    value<protocol::Attributes>(*properties, "Attributes").value_or(protocol::Attributes{});
                const model::Time created = model::Time(value<uint64_t>(*properties, "Created").value_or(0));
                const model::Time modified = model::Time(value<uint64_t>(*properties, "Modified").value_or(0));
                const auto secret = current.secrets.find(path);
                if (secret == current.secrets.end()) {
                    fail(current.label, label, "The provider did not give its secret");
                } else {
                    std::optional<SecretValue> decoded = decode(secret->second);
                    if (!decoded) {
                        fail(current.label, label, "Its secret did not decrypt");
                    } else {
                        write(current, label, attributes, *decoded, created, modified);
                        app::wipe(decoded->value);
                    }
                }
            }
            owner.progress.emit(ImportProgress{current.label, collectionIndex, collections.size(), itemIndex + 1,
                                               current.items.size()});
            ++itemIndex;
            readItem();
        }));
    }

    std::optional<SecretValue> decode(const protocol::Secret& secret) const
    {
        const auto& [session, parameters, encoded, contentType] = secret;
        SecretValue value;
        value.contentType = contentType;
        if (key.empty()) {
            value.value.assign(encoded.begin(), encoded.end());
            return value;
        }
        std::optional<std::string> plain = crypto::decrypt(key, parameters, encoded);
        if (!plain)
            return std::nullopt;
        value.value = std::move(*plain);
        return value;
    }

    void write(const Collection& collection, const std::string& label, const protocol::Attributes& attributes,
               const SecretValue& secret, model::Time created, model::Time modified)
    {
        if (!store.isUnlocked()) {
            fail(collection.label, label, "The database locked");
            return;
        }
        const protocol::Attributes identity = identityOf(attributes, label);
        ItemChange change;
        change.label = label;
        change.attributes = attributes;
        change.secret = secret;

        for (const StoredEntry& stored : store.entries()) {
            const std::string* source = customValue(*stored.entry, ImportSourceKey);
            if (source && *source != collection.path)
                continue;
            if (identityOf(attributesOf(*stored.entry, stored.groupPath), labelOf(*stored.entry)) != identity)
                continue;
            model::Entry edited = *stored.entry;
            if (const std::optional<std::string> refused = applyChange(edited, change)) {
                app::wipe(edited);
                fail(collection.label, label, *refused);
                return;
            }
            const bool same = edited == *stored.entry;
            const bool newer = modified > stored.entry->times.lastModification;
            if (same || !newer) {
                app::wipe(edited);
                ++report.unchanged;
                return;
            }
            const bool updated = store.updateImportedEntry(edited.uuid, edited, modified);
            app::wipe(edited);
            if (!updated) {
                fail(collection.label, label, "The database did not take the change");
                return;
            }
            ++report.updated;
            return;
        }

        model::Entry draft;
        if (const std::optional<std::string> refused = applyChange(draft, change)) {
            app::wipe(draft);
            fail(collection.label, label, *refused);
            return;
        }
        draft.customData.push_back(model::CustomDataItem{ImportSourceKey, collection.path, std::nullopt});
        if (!store.addImportedEntry(std::move(draft), created, modified)) {
            fail(collection.label, label, "The database did not take the item");
            return;
        }
        ++report.imported;
    }

    void fail(const std::string& collection, const std::string& label, const std::string& reason)
    {
        ++report.failed;
        report.failures.push_back(ImportFailure{collection, label, reason});
    }

    void failCollection(const std::string& reason)
    {
        Collection& collection = collections[collectionIndex];
        const std::string name = collection.label.empty() ? collection.path : collection.label;
        if (collection.items.empty()) {
            fail(name, {}, reason);
        } else {
            for (size_t i = itemIndex; i < collection.items.size(); ++i)
                fail(name, collection.items[i].path, reason);
        }
        nextCollection();
    }

    void nextCollection()
    {
        ++collectionIndex;
        itemIndex = 0;
        readCollection();
    }

    void dismissOpenPrompt()
    {
        if (promptPath.empty() || !bus)
            return;
        proxy(promptPath, protocol::PromptInterface).send("Dismiss");
        promptPath.clear();
        completed.reset();
    }

    void closeSession()
    {
        if (!sessionPath.empty() && bus && !source.empty())
            proxy(sessionPath, protocol::SessionInterface).send("Close");
        sessionPath.clear();
        std::fill(key.begin(), key.end(), 0);
        key.clear();
    }

    void finish(const std::string& error)
    {
        if (!running)
            return;
        running = false;
        dismissOpenPrompt();
        closeSession();
        report.error = error;
        const ImportReport result = report;
        owner.finished.emit(result);
    }

    template<typename T>
    static std::optional<T> value(const dbus::VariantMap& properties, const std::string& name)
    {
        const auto found = properties.find(name);
        return found == properties.end() ? std::nullopt : found->second.get<T>();
    }

    Importer& owner;
    Store& store;
    dbus::Connection* bus;
    ImportOptions options;
    cutefish::base::EventLoop* loop;
    std::shared_ptr<bool> alive = std::make_shared<bool>(true);

    bool running = false;
    bool cancelled = false;
    std::string source;
    std::string sessionPath;
    crypto::Bytes key;
    std::vector<Collection> collections;
    size_t collectionIndex = 0;
    size_t itemIndex = 0;
    std::string promptPath;
    dbus::PendingCall call;
    dbus::Match completed;
    ImportReport report;
};

Importer::Importer(Store& store, dbus::Connection* bus, ImportOptions options, cutefish::base::EventLoop* loop)
    : d(std::make_unique<Impl>(*this, store, bus, std::move(options), loop))
{
}

Importer::~Importer()
{
    d->running = false;
}

bool Importer::start()
{
    if (d->running)
        return false;
    d->start();
    return true;
}

void Importer::cancel()
{
    if (!d->running)
        return;
    d->cancelled = true;
    if (!d->promptPath.empty()) {
        d->dismissOpenPrompt();
        d->post([this] { d->finish("Cancelled"); });
    }
}

bool Importer::isRunning() const
{
    return d->running;
}

} // namespace passwords::secrets
