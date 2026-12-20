// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "secrets/protocol.h"

#include "base/dbus.h"
#include "base/event_loop.h"

#include <cstdint>
#include <map>
#include <memory>
#include <string>
#include <vector>

// Another Secret Service provider, as small as the import needs, written
// against the specification on its own: several collections, a locked one
// unlocked through its prompt, items of any content type, an item whose
// secret it withholds. It keeps a log of every method called on it.
namespace passwords::secrets::test {

class FakeProvider
{
public:
    struct Item
    {
        std::string id;
        std::string label;
        protocol::Attributes attributes;
        std::string secret;
        std::string contentType = "text/plain";
        uint64_t created = 1'700'000'000;
        uint64_t modified = 1'700'000'000;
        // GetSecrets leaves it out.
        bool withholdSecret = false;
    };

    struct Collection
    {
        std::string id;
        std::string label;
        bool locked = false;
        // What its unlock prompt answers.
        bool dismissUnlock = false;
        // Its unlock prompt never answers.
        bool holdUnlock = false;
        // Lists its items only once unlocked.
        bool hideItemsWhileLocked = false;
        std::vector<Item> items;
    };

    FakeProvider(cutefish::base::EventLoop& loop, std::vector<Collection> collections, bool encrypted = true);

    // Exports the objects and takes the name.
    bool start(const std::string& name);

    Collection& collection(const std::string& id);
    // Rebuilds the objects after the test changed the collections.
    void refresh();

    std::vector<std::string> calls;
    int prompts = 0;

private:
    std::string collectionPath(const Collection& collection) const;
    std::string itemPath(const Collection& collection, const Item& item) const;
    void build();

    cutefish::base::EventLoop& m_loop;
    std::unique_ptr<cutefish::base::dbus::Connection> m_bus;
    std::vector<Collection> m_collections;
    bool m_encrypted;
    std::map<std::string, std::vector<uint8_t>> m_sessions;
    std::vector<std::unique_ptr<cutefish::base::dbus::Object>> m_objects;
    std::vector<std::unique_ptr<cutefish::base::dbus::Object>> m_prompts;
    int m_next = 1;
};

} // namespace passwords::secrets::test
