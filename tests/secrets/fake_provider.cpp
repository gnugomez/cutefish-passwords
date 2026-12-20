// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "fake_provider.h"

#include "secrets/crypto.h"

#include <algorithm>

namespace passwords::secrets::test {

namespace dbus = cutefish::base::dbus;

FakeProvider::FakeProvider(cutefish::base::EventLoop& loop, std::vector<Collection> collections, bool encrypted)
    : m_loop(loop)
    , m_bus(dbus::Connection::open(dbus::Connection::Bus::Session, &loop))
    , m_collections(std::move(collections))
    , m_encrypted(encrypted)
{
}

bool FakeProvider::start(const std::string& name)
{
    if (!m_bus)
        return false;
    build();
    return m_bus->requestName(name);
}

FakeProvider::Collection& FakeProvider::collection(const std::string& id)
{
    for (Collection& collection : m_collections) {
        if (collection.id == id)
            return collection;
    }
    return m_collections.front();
}

void FakeProvider::refresh()
{
    m_objects.clear();
    build();
}

std::string FakeProvider::collectionPath(const Collection& collection) const
{
    return protocol::CollectionPrefix + collection.id;
}

std::string FakeProvider::itemPath(const Collection& collection, const Item& item) const
{
    return collectionPath(collection) + "/" + item.id;
}

void FakeProvider::build()
{
    auto service = std::make_unique<dbus::Object>(m_bus.get(), protocol::ServicePath, protocol::ServiceInterface);
    service->addMethod("OpenSession", "sv", "vo", [this](dbus::MethodCall& call) {
        calls.push_back("OpenSession");
        std::string algorithm;
        dbus::Variant input;
        call.read(algorithm, input);
        const std::string path = protocol::SessionPrefix + std::to_string(m_next++);
        if (algorithm == protocol::PlainAlgorithm) {
            m_sessions[path] = {};
            call.reply(dbus::Variant(std::string()), dbus::ObjectPath{path});
            return;
        }
        const auto peer = input.get<std::vector<uint8_t>>();
        if (algorithm != protocol::DhAlgorithm || !m_encrypted || !peer) {
            call.replyError(protocol::errors::NotSupported, "no");
            return;
        }
        const crypto::DhKeyPair pair = crypto::DhKeyPair::generate();
        m_sessions[path] = pair.deriveKey(*peer).value();
        call.reply(dbus::Variant(pair.publicValue()), dbus::ObjectPath{path});
    });
    service->addProperty("Collections", [this] {
        protocol::Paths paths;
        for (const Collection& collection : m_collections)
            paths.push_back(dbus::ObjectPath{collectionPath(collection)});
        return paths;
    });
    service->addMethod("Unlock", "ao", "aoo", [this](dbus::MethodCall& call) {
        calls.push_back("Unlock");
        protocol::Paths objects;
        call.read(objects);
        const std::string promptPath = protocol::PromptPrefix + std::to_string(m_next++);
        auto prompt = std::make_unique<dbus::Object>(m_bus.get(), promptPath, protocol::PromptInterface);
        dbus::Object* raw = prompt.get();
        prompt->addSignal("Completed", "bv");
        prompt->addMethod("Dismiss", "", "", [this](dbus::MethodCall& dismiss) {
            calls.push_back("Dismiss");
            dismiss.reply();
        });
        prompt->addMethod("Prompt", "s", "", [this, objects, raw](dbus::MethodCall& run) {
            calls.push_back("Prompt");
            ++prompts;
            run.reply();
            for (const Collection& collection : m_collections) {
                if (collection.holdUnlock)
                    return;
            }
            m_loop.post([this, objects, raw] {
                protocol::Paths unlocked;
                bool dismissed = false;
                for (Collection& collection : m_collections) {
                    for (const dbus::ObjectPath& path : objects) {
                        if (path.path != collectionPath(collection))
                            continue;
                        if (collection.dismissUnlock) {
                            dismissed = true;
                        } else {
                            collection.locked = false;
                            unlocked.push_back(path);
                        }
                    }
                }
                raw->emitSignal("Completed", dismissed, dbus::Variant(dismissed ? protocol::Paths{} : unlocked));
            });
        });
        prompt->publish();
        m_prompts.push_back(std::move(prompt));
        call.reply(protocol::Paths{}, dbus::ObjectPath{promptPath});
    });
    service->addMethod("GetSecrets", "aoo", "a{o(oayays)}", [this](dbus::MethodCall& call) {
        calls.push_back("GetSecrets");
        protocol::Paths paths;
        dbus::ObjectPath session;
        call.read(paths, session);
        const auto key = m_sessions.find(session.path);
        if (key == m_sessions.end()) {
            call.replyError(protocol::errors::NoSession, "no");
            return;
        }
        std::map<dbus::ObjectPath, protocol::Secret> secrets;
        for (const Collection& collection : m_collections) {
            if (collection.locked)
                continue;
            for (const Item& item : collection.items) {
                const dbus::ObjectPath path{itemPath(collection, item)};
                if (item.withholdSecret || std::find(paths.begin(), paths.end(), path) == paths.end())
                    continue;
                if (key->second.empty()) {
                    secrets[path] = protocol::Secret{session, {}, std::vector<uint8_t>(item.secret.begin(), item.secret.end()),
                                                     item.contentType};
                } else {
                    const crypto::Bytes iv = crypto::randomBytes(16);
                    secrets[path] = protocol::Secret{session, iv, crypto::encrypt(key->second, iv, item.secret).value(),
                                                     item.contentType};
                }
            }
        }
        call.reply(secrets);
    });
    service->publish();
    m_objects.push_back(std::move(service));

    for (size_t c = 0; c < m_collections.size(); ++c) {
        auto object = std::make_unique<dbus::Object>(m_bus.get(), collectionPath(m_collections[c]),
                                                     protocol::CollectionInterface);
        object->addProperty("Label", [this, c] { return m_collections[c].label; });
        object->addProperty("Locked", [this, c] { return m_collections[c].locked; });
        object->addProperty("Items", [this, c] {
            protocol::Paths paths;
            const Collection& collection = m_collections[c];
            if (collection.locked && collection.hideItemsWhileLocked)
                return paths;
            for (const Item& item : collection.items)
                paths.push_back(dbus::ObjectPath{itemPath(collection, item)});
            return paths;
        });
        object->publish();
        m_objects.push_back(std::move(object));
        for (size_t i = 0; i < m_collections[c].items.size(); ++i) {
            auto item = std::make_unique<dbus::Object>(m_bus.get(), itemPath(m_collections[c], m_collections[c].items[i]),
                                                       protocol::ItemInterface);
            item->addProperty("Label", [this, c, i] { return m_collections[c].items[i].label; });
            item->addProperty("Attributes", [this, c, i] { return m_collections[c].items[i].attributes; });
            item->addProperty("Created", [this, c, i] { return m_collections[c].items[i].created; });
            item->addProperty("Modified", [this, c, i] { return m_collections[c].items[i].modified; });
            item->addProperty("Locked", [this, c] { return m_collections[c].locked; });
            item->publish();
            m_objects.push_back(std::move(item));
        }
    }
}

} // namespace passwords::secrets::test
