// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "support.h"

#include "secrets/crypto.h"
#include "vault/editing.h"

#include <algorithm>
#include <cstdlib>
#include <filesystem>
#include <unistd.h>

namespace passwords::secrets::test {

bool runUntil(cutefish::base::EventLoop& loop, const std::function<bool()>& condition,
              std::chrono::milliseconds timeout)
{
    if (condition())
        return true;
    const int check = loop.startTimer(std::chrono::milliseconds(2), true, [&] {
        if (condition())
            loop.quit();
    });
    const int expire = loop.startTimer(timeout, false, [&] { loop.quit(); });
    loop.run();
    loop.stopTimer(check);
    loop.stopTimer(expire);
    return condition();
}

void runFor(cutefish::base::EventLoop& loop, std::chrono::milliseconds time)
{
    const int expire = loop.startTimer(time, false, [&] { loop.quit(); });
    loop.run();
    loop.stopTimer(expire);
}

std::string privateBusProblem()
{
    const char* address = std::getenv("DBUS_SESSION_BUS_ADDRESS");
    if (!address || !*address)
        return "no session bus address: the tests must run under their launcher";
    const std::string text = address;
    const std::string userBus = "/run/user/" + std::to_string(::getuid()) + "/bus";
    if (text.find(userBus) != std::string::npos)
        return "the address is the user's session bus: " + text;
    if (const char* runtime = std::getenv("XDG_RUNTIME_DIR"); runtime && *runtime) {
        if (text.find(std::string(runtime) + "/bus") != std::string::npos)
            return "the address is in the user's runtime directory: " + text;
    }

    std::unique_ptr<dbus::Connection> bus = dbus::Connection::open(dbus::Connection::Bus::Session);
    if (!bus)
        return "the bus cannot be reached";
    dbus::Proxy driver(bus.get(), "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus");
    const std::optional<std::vector<std::string>> names = driver.call("ListNames").value<std::vector<std::string>>();
    if (!names)
        return "the bus does not list its names";
    for (const std::string& name : *names) {
        if (name != "org.freedesktop.DBus" && !name.starts_with(":"))
            return "the bus already has a well-known name on it: " + name;
    }
    const std::optional<std::vector<std::string>> activatable =
        driver.call("ListActivatableNames").value<std::vector<std::string>>();
    if (!activatable)
        return "the bus does not list what it can start";
    for (const std::string& name : *activatable) {
        if (name != "org.freedesktop.DBus")
            return "the bus can start installed services: " + name;
    }
    return {};
}

ScratchDir::ScratchDir()
{
    std::string pattern = (std::filesystem::temp_directory_path() / "passwords-secrets-XXXXXX").string();
    if (::mkdtemp(pattern.data()))
        m_path = pattern;
}

ScratchDir::~ScratchDir()
{
    std::error_code error;
    if (!m_path.empty())
        std::filesystem::remove_all(m_path, error);
}

MemoryStore::MemoryStore()
{
    m_collection.label = "Keyring";
    m_collection.created = now;
    m_collection.modified = now;
}

std::vector<StoredEntry> MemoryStore::entries() const
{
    std::vector<StoredEntry> result;
    if (!m_unlocked)
        return result;
    for (const Stored& stored : m_entries)
        result.push_back(StoredEntry{&stored.entry, stored.groupPath});
    return result;
}

std::optional<StoredEntry> MemoryStore::entry(const model::Uuid& uuid) const
{
    if (!m_unlocked)
        return std::nullopt;
    for (const Stored& stored : m_entries) {
        if (stored.entry.uuid == uuid)
            return StoredEntry{&stored.entry, stored.groupPath};
    }
    return std::nullopt;
}

std::optional<model::Uuid> MemoryStore::addEntry(model::Entry draft)
{
    if (!m_unlocked)
        return std::nullopt;
    draft.uuid = vault::newUuid();
    draft.times.creation = now;
    draft.times.lastModification = now;
    m_entries.push_back(Stored{std::move(draft), {}});
    const model::Uuid uuid = m_entries.back().entry.uuid;
    written();
    return uuid;
}

bool MemoryStore::updateEntry(const model::Uuid& uuid, const model::Entry& edited)
{
    if (!m_unlocked)
        return false;
    for (Stored& stored : m_entries) {
        if (stored.entry.uuid != uuid)
            continue;
        model::Entry next = edited;
        next.uuid = uuid;
        next.times = stored.entry.times;
        next.times.lastModification = now;
        stored.entry = std::move(next);
        written();
        return true;
    }
    return false;
}

std::optional<model::Uuid> MemoryStore::addImportedEntry(model::Entry draft, model::Time created, model::Time modified)
{
    const std::optional<model::Uuid> uuid = addEntry(std::move(draft));
    for (Stored& stored : m_entries) {
        if (uuid && stored.entry.uuid == *uuid) {
            stored.entry.times.creation = created;
            stored.entry.times.lastModification = modified;
        }
    }
    return uuid;
}

bool MemoryStore::updateImportedEntry(const model::Uuid& uuid, const model::Entry& edited, model::Time modified)
{
    if (!updateEntry(uuid, edited))
        return false;
    for (Stored& stored : m_entries) {
        if (stored.entry.uuid == uuid)
            stored.entry.times.lastModification = modified;
    }
    return true;
}

bool MemoryStore::removeEntry(const model::Uuid& uuid)
{
    if (!m_unlocked)
        return false;
    const size_t before = m_entries.size();
    std::erase_if(m_entries, [&uuid](const Stored& stored) { return stored.entry.uuid == uuid; });
    if (m_entries.size() == before)
        return false;
    written();
    return true;
}

bool MemoryStore::setEntryCustomData(const model::Uuid& uuid, const std::string& key,
                                     std::optional<std::string> value)
{
    if (!m_unlocked)
        return false;
    for (Stored& stored : m_entries) {
        if (stored.entry.uuid != uuid)
            continue;
        std::vector<model::CustomDataItem>& items = stored.entry.customData;
        const auto found = std::find_if(items.begin(), items.end(),
                                        [&key](const model::CustomDataItem& item) { return item.key == key; });
        if (!value) {
            if (found == items.end())
                return false;
            items.erase(found);
        } else if (found == items.end()) {
            items.push_back({key, *value, now});
        } else if (found->value == *value) {
            return false;
        } else {
            found->value = *value;
            found->lastModification = now;
        }
        stored.entry.times.lastModification = now;
        written();
        return true;
    }
    return false;
}

bool MemoryStore::setCollectionLabel(const std::string& label)
{
    if (!m_unlocked || label.empty())
        return false;
    m_collection.label = label;
    m_collection.modified = now;
    written();
    return true;
}

void MemoryStore::setUnlocked(bool unlocked)
{
    if (unlocked == m_unlocked)
        return;
    m_unlocked = unlocked;
    lockStateChanged.emit(unlocked);
}

void MemoryStore::setWriteState(WriteState state)
{
    m_writeState = std::move(state);
    writeStateChanged.emit();
}

model::Uuid MemoryStore::putExternally(model::Entry entry, const std::string& groupPath)
{
    entry.uuid = vault::newUuid();
    entry.times.creation = now;
    entry.times.lastModification = now;
    m_entries.push_back(Stored{std::move(entry), groupPath});
    changed.emit();
    return m_entries.back().entry.uuid;
}

void MemoryStore::removeExternally(const model::Uuid& uuid)
{
    std::erase_if(m_entries, [&uuid](const Stored& stored) { return stored.entry.uuid == uuid; });
    changed.emit();
}

void MemoryStore::written()
{
    ++writes;
    changed.emit();
    if (stateAfterWrite)
        setWriteState(*stateAfterWrite);
}

PromptHandle FakePrompter::unlock(const UnlockRequest& request, std::function<void(bool)> done)
{
    ++asked;
    callers.push_back(request.caller);
    const int generation = ++*m_generation;
    std::weak_ptr<int> current = m_generation;
    switch (mode) {
    case Mode::Unlock:
        if (unlockStore)
            unlockStore();
        else if (m_store)
            m_store->setUnlocked(true);
        done(true);
        return {};
    case Mode::Dismiss:
        done(false);
        return {};
    case Mode::Hold:
        break;
    }
    m_done = std::move(done);
    return PromptHandle([this, current, generation] {
        const auto alive = current.lock();
        if (alive && *alive == generation && m_done) {
            m_done = nullptr;
            ++withdrawn;
        }
    });
}

PromptHandle FakePrompter::access(const AccessRequest& request, std::function<void(AccessDecision)> done)
{
    accessRequests.push_back(request);
    if (accessAnswer) {
        done(*accessAnswer);
        return {};
    }
    const int generation = ++*m_accessGeneration;
    std::weak_ptr<int> current = m_accessGeneration;
    m_accessDone = std::move(done);
    return PromptHandle([this, current, generation] {
        const auto alive = current.lock();
        if (alive && *alive == generation && m_accessDone) {
            m_accessDone = nullptr;
            ++accessWithdrawn;
        }
    });
}

bool FakePrompter::answerAccess(AccessDecision decision)
{
    if (!m_accessDone)
        return false;
    auto done = std::move(m_accessDone);
    m_accessDone = nullptr;
    done(decision);
    return true;
}

bool FakePrompter::answer(bool unlocked)
{
    if (!m_done)
        return false;
    auto done = std::move(m_done);
    m_done = nullptr;
    if (unlocked) {
        if (unlockStore)
            unlockStore();
        else if (m_store)
            m_store->setUnlocked(true);
    }
    done(unlocked);
    return true;
}

Client::Client(cutefish::base::EventLoop& loop)
    : m_loop(loop)
    , m_connection(dbus::Connection::open(dbus::Connection::Bus::Session, &loop))
{
}

std::optional<dbus::Variant> Client::property(const std::string& path, const std::string& interface,
                                              const std::string& name)
{
    const dbus::Reply reply = call(path, "org.freedesktop.DBus.Properties", "Get", interface, name);
    return reply.value<dbus::Variant>();
}

dbus::Reply Client::setProperty(const std::string& path, const std::string& interface, const std::string& name,
                                const dbus::Variant& value)
{
    return call(path, "org.freedesktop.DBus.Properties", "Set", interface, name, value);
}

std::string Client::openPlain()
{
    const dbus::Reply reply = call(protocol::ServicePath, protocol::ServiceInterface, "OpenSession",
                                   std::string(protocol::PlainAlgorithm), dbus::Variant(std::string()));
    dbus::Variant output;
    dbus::ObjectPath path;
    if (!reply.read(output, path))
        return {};
    return path.path;
}

std::string Client::openEncrypted()
{
    const crypto::DhKeyPair pair = crypto::DhKeyPair::generate();
    const dbus::Reply reply = call(protocol::ServicePath, protocol::ServiceInterface, "OpenSession",
                                   std::string(protocol::DhAlgorithm), dbus::Variant(pair.publicValue()));
    dbus::Variant output;
    dbus::ObjectPath path;
    if (!reply.read(output, path))
        return {};
    const std::optional<std::vector<uint8_t>> peer = output.get<std::vector<uint8_t>>();
    const std::optional<crypto::Bytes> key = peer ? pair.deriveKey(*peer) : std::nullopt;
    if (!key)
        return {};
    m_keys[path.path] = *key;
    return path.path;
}

protocol::Secret Client::secret(const std::string& session, const std::string& value, const std::string& contentType)
{
    const auto key = m_keys.find(session);
    if (key == m_keys.end())
        return protocol::Secret{dbus::ObjectPath{session}, {}, std::vector<uint8_t>(value.begin(), value.end()),
                                contentType};
    const crypto::Bytes iv = crypto::randomBytes(crypto::kIvSize);
    return protocol::Secret{dbus::ObjectPath{session}, iv, crypto::encrypt(key->second, iv, value).value(), contentType};
}

std::optional<std::string> Client::reveal(const protocol::Secret& secret) const
{
    const auto& [session, parameters, value, contentType] = secret;
    const auto key = m_keys.find(session.path);
    if (key == m_keys.end())
        return std::string(value.begin(), value.end());
    return crypto::decrypt(key->second, parameters, value);
}

void Client::listen()
{
    for (const char* member : {"ItemCreated", "ItemDeleted", "ItemChanged", "CollectionChanged"}) {
        dbus::MatchRule rule;
        rule.member = member;
        rule.pathNamespace = protocol::ServicePath;
        m_matches.push_back(m_connection->subscribe(rule, [this](const dbus::Message& message) {
            std::string text = message.member() + " " + message.path();
            if (const std::optional<dbus::ObjectPath> argument = message.argument<dbus::ObjectPath>())
                text += " " + argument->path;
            signals.push_back(text);
        }));
    }
    dbus::MatchRule changed;
    changed.member = "PropertiesChanged";
    changed.pathNamespace = protocol::ServicePath;
    m_matches.push_back(m_connection->subscribe(changed, [this](const dbus::Message& message) {
        std::string text = "PropertiesChanged " + message.path();
        if (const std::optional<dbus::VariantMap> values = message.argument<dbus::VariantMap>(1)) {
            for (const auto& [name, value] : *values)
                text += " " + name;
        }
        signals.push_back(text);
    }));
}

} // namespace passwords::secrets::test
