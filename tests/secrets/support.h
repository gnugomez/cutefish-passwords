// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "secrets/prompter.h"
#include "secrets/server.h"
#include "secrets/protocol.h"
#include "secrets/store.h"

#include "common/fake_timers.h"
#include "common/private_bus.h"
#include "common/scratch_dir.h"

#include "base/dbus.h"
#include "base/event_loop.h"

#include <gtest/gtest.h>

#include <chrono>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace passwords::secrets::test {

namespace dbus = cutefish::base::dbus;

// Runs the loop until `condition` holds or the time is up.
bool runUntil(cutefish::base::EventLoop& loop, const std::function<bool()>& condition,
              std::chrono::milliseconds timeout = std::chrono::seconds(20));
// Runs the loop for a while, for what must not happen.
void runFor(cutefish::base::EventLoop& loop, std::chrono::milliseconds time);

using passwords::test::privateBusProblem;
using passwords::test::ScratchDir;

// The server's timers and clock, moved on by the test instead of waiting.
struct FakeTime
{
    void use(ServerOptions& options)
    {
        options.timers = timers.factory();
        options.clock = [this] { return now; };
    }
    // Lets `time` pass; what that sets off is delivered by the loop as the
    // test goes on.
    void pass(std::chrono::milliseconds time)
    {
        now += time;
        timers.elapse(time);
    }

    passwords::test::FakeTimers timers;
    std::chrono::steady_clock::time_point now = std::chrono::steady_clock::now();
};

// A store in memory: entries of one group, a lock state and a write state
// the test controls.
class MemoryStore final : public Store
{
public:
    MemoryStore();

    bool isUnlocked() const override { return m_unlocked; }
    std::vector<StoredEntry> entries() const override;
    std::optional<StoredEntry> entry(const model::Uuid& uuid) const override;
    CollectionInfo collection() const override { return m_collection; }
    std::optional<model::Uuid> addEntry(model::Entry draft) override;
    bool updateEntry(const model::Uuid& uuid, const model::Entry& edited) override;
    // Keep the times given, as the session does for an import.
    std::optional<model::Uuid> addImportedEntry(model::Entry draft, model::Time created, model::Time modified) override;
    bool updateImportedEntry(const model::Uuid& uuid, const model::Entry& edited, model::Time modified) override;
    bool removeEntry(const model::Uuid& uuid) override;
    bool setEntryCustomData(const model::Uuid& uuid, const std::string& key, std::optional<std::string> value) override;
    // The group renamed by the user.
    void renameExternally(const std::string& label);
    void lock() override { setUnlocked(false); }
    WriteState writeState() const override { return m_writeState; }
    void retryWrite() override { ++retries; }

    void setUnlocked(bool unlocked);
    void setWriteState(WriteState state);
    // After each write: stays Saved unless the test sets what a write
    // leads to.
    std::optional<WriteState> stateAfterWrite;

    // An entry put there by something else (the user, another program).
    model::Uuid putExternally(model::Entry entry, const std::string& groupPath = "");
    void removeExternally(const model::Uuid& uuid);

    model::Time now = 1'800'000'000;
    int retries = 0;
    int writes = 0;

private:
    void written();

    struct Stored
    {
        model::Entry entry;
        std::string groupPath;
    };

    bool m_unlocked = true;
    std::vector<Stored> m_entries;
    CollectionInfo m_collection;
    WriteState m_writeState;
};

// Answers unlock and access requests as the test says.
class FakePrompter final : public Prompter
{
public:
    enum class Mode {
        // Keeps the question open until the test answers it.
        Hold,
        // Unlocks the store and answers yes at once.
        Unlock,
        // Answers no at once.
        Dismiss,
    };

    explicit FakePrompter(MemoryStore* store = nullptr) : m_store(store) {}

    PromptHandle unlock(const UnlockRequest& request, std::function<void(bool)> done) override;
    PromptHandle access(const AccessRequest& request, std::function<void(AccessDecision)> done) override;

    // For Hold: answers the open question.
    bool answer(bool unlocked);
    bool isOpen() const { return static_cast<bool>(m_done); }
    // Answers the open access question.
    bool answerAccess(AccessDecision decision);
    bool isAccessOpen() const { return static_cast<bool>(m_accessDone); }
    // Answered at once with this; nullopt holds the question.
    std::optional<AccessDecision> accessAnswer;
    std::vector<AccessRequest> accessRequests;
    int accessWithdrawn = 0;

    Mode mode = Mode::Hold;
    // Unlocks this way for Unlock and answer(true); null: the store's own.
    std::function<void()> unlockStore;
    int asked = 0;
    int withdrawn = 0;
    std::vector<Caller> callers;

private:
    MemoryStore* m_store;
    std::function<void(bool)> m_done;
    std::shared_ptr<int> m_generation = std::make_shared<int>(0);
    std::function<void(AccessDecision)> m_accessDone;
    std::shared_ptr<int> m_accessGeneration = std::make_shared<int>(0);
};

// A client of the provider on a connection of its own, calling it without
// blocking the loop that both run on.
class Client
{
public:
    explicit Client(cutefish::base::EventLoop& loop);

    dbus::Connection* connection() const { return m_connection.get(); }
    std::string name() const { return m_connection ? m_connection->uniqueName() : std::string(); }
    // Drops the connection, as a program that exits.
    void disconnect() { m_connection.reset(); }
    // Takes a well-known name, as the desktop portal holds its own.
    bool own(const std::string& name) { return m_connection && m_connection->requestName(name); }
    void release(const std::string& name) { m_connection->releaseName(name); }

    template<typename... Args>
    dbus::Reply call(const std::string& path, const std::string& interface, const std::string& method,
                     const Args&... args)
    {
        dbus::Proxy proxy(m_connection.get(), protocol::BusName, path, interface);
        proxy.setTimeout(std::chrono::seconds(30));
        std::optional<dbus::Reply> result;
        dbus::PendingCall pending = proxy.callAsync(method, [&result](const dbus::Reply& reply) { result = reply; }, args...);
        runUntil(m_loop, [&result] { return result.has_value(); }, std::chrono::seconds(30));
        return result.value_or(dbus::Reply(dbus::Message(), dbus::Error{"test.Timeout", "no reply"}));
    }
    // Starts a call; the reply lands in `into`.
    template<typename... Args>
    dbus::PendingCall start(std::optional<dbus::Reply>& into, const std::string& path, const std::string& interface,
                            const std::string& method, const Args&... args)
    {
        dbus::Proxy proxy(m_connection.get(), protocol::BusName, path, interface);
        proxy.setTimeout(std::chrono::seconds(30));
        return proxy.callAsync(method, [&into](const dbus::Reply& reply) { into = reply; }, args...);
    }
    std::optional<dbus::Variant> property(const std::string& path, const std::string& interface,
                                          const std::string& name);
    dbus::Reply setProperty(const std::string& path, const std::string& interface, const std::string& name,
                            const dbus::Variant& value);

    // Opens a session; for the encrypted one, keeps its key.
    std::string openPlain();
    std::string openEncrypted();
    protocol::Secret secret(const std::string& session, const std::string& value,
                            const std::string& contentType = "text/plain");
    // The value of a secret the provider sent for this client's session.
    std::optional<std::string> reveal(const protocol::Secret& secret) const;

    // Signals from the provider, as "member path [argument path]".
    void listen();
    std::vector<std::string> signals;

private:
    cutefish::base::EventLoop& m_loop;
    std::unique_ptr<dbus::Connection> m_connection;
    std::map<std::string, std::vector<uint8_t>> m_keys;
    std::vector<dbus::Match> m_matches;
};

} // namespace passwords::secrets::test
