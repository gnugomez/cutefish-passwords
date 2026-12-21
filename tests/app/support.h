// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "app/clipboard_guard.h"
#include "app/environment.h"
#include "app/session.h"
#include "app/system_events.h"
#include "hardware/software_keys.h"
#include "kdbx/kdbx.h"
#include "vault/editing.h"
#include "vault/storage.h"

#include "common/fake_timers.h"
#include "common/scratch_dir.h"

#include "base/event_loop.h"
#include "base/thread_pool.h"

#include <gtest/gtest.h>

#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <functional>
#include <memory>
#include <string>
#include <vector>

namespace passwords::app::test {

using passwords::test::FakeTimer;
using passwords::test::FakeTimers;
using passwords::test::ScratchDir;

class FakeWatches
{
public:
    WatchFactory factory()
    {
        return [this](const std::string& path, std::function<void()> changed) -> std::unique_ptr<Watch> {
            auto watch = std::make_unique<Handle>(this);
            paths.push_back(path);
            m_changed = std::move(changed);
            m_live = watch.get();
            return watch;
        };
    }

    bool isWatching() const { return m_live != nullptr; }
    // A notification from the file system; false when nothing watches.
    bool notify()
    {
        if (!m_live)
            return false;
        m_changed();
        return true;
    }

    std::vector<std::string> paths;

private:
    struct Handle final : Watch
    {
        explicit Handle(FakeWatches* owner) : owner(owner) {}
        ~Handle() override
        {
            if (owner->m_live == this)
                owner->m_live = nullptr;
        }
        FakeWatches* owner;
    };

    std::function<void()> m_changed;
    Handle* m_live = nullptr;
};

// Device directories that change when a test says so.
class FakeDirectoryWatches
{
public:
    DirectoryWatchFactory factory()
    {
        return [this](const std::vector<std::string>& directories, std::function<void()> changed) -> std::unique_ptr<Watch> {
            watched = directories;
            m_changed = std::move(changed);
            return std::make_unique<Handle>(this);
        };
    }

    // A device came or went; false when nothing watches.
    bool notify()
    {
        if (!m_live)
            return false;
        m_changed();
        return true;
    }

    std::vector<std::string> watched;

private:
    struct Handle final : Watch
    {
        explicit Handle(FakeDirectoryWatches* owner) : owner(owner) { owner->m_live = true; }
        ~Handle() override { owner->m_live = false; }
        FakeDirectoryWatches* owner;
    };

    std::function<void()> m_changed;
    bool m_live = false;
};

class FakeClipboard final : public ClipboardAccess
{
public:
    void setText(const std::string& value, bool isSecret) override
    {
        text = value;
        secret = isSecret;
        owned = true;
        ++sets;
    }
    bool ownsData() const override { return owned; }
    void clear() override
    {
        text.clear();
        secret = false;
        ++clears;
    }

    // Another application copies something.
    void takenByAnother(const std::string& value)
    {
        text = value;
        secret = false;
        owned = false;
    }

    std::string text;
    bool secret = false;
    bool owned = false;
    int sets = 0;
    int clears = 0;
};

// Runs the loop until `condition` holds or the time is up.
inline bool runUntil(cutefish::base::EventLoop& loop, const std::function<bool()>& condition,
                     std::chrono::milliseconds timeout = std::chrono::seconds(20))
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

// Cheap parameters: tests derive keys in milliseconds.
inline kdbx::KdfParameters fastKdf()
{
    kdbx::KdfParameters parameters = kdbx::KdfParameters::createDefault();
    parameters.iterations = 1;
    parameters.memoryBytes = 64 * 1024;
    parameters.parallelism = 1;
    return parameters;
}

inline kdbx::CompositeKey passwordKey(const std::string& password)
{
    kdbx::CompositeKey key;
    key.setPassword(password);
    return key;
}

inline std::string contents(const std::string& path)
{
    std::ifstream stream(path, std::ios::binary);
    return std::string(std::istreambuf_iterator<char>(stream), std::istreambuf_iterator<char>());
}

inline void writeRaw(const std::string& path, const std::string& bytes)
{
    std::ofstream stream(path, std::ios::binary | std::ios::trunc);
    stream << bytes;
}

inline model::Entry entryTitled(const std::string& title)
{
    model::Entry entry;
    entry.setValue(model::fields::Title, title);
    entry.setValue(model::fields::UserName, "user");
    entry.setValue(model::fields::Password, "secret of " + title, true);
    return entry;
}

// Titles of every entry outside the recycle bin, sorted.
std::vector<std::string> titles(const model::Database& database);

// What another program does to the file: open it with the password,
// change it, and write it back with the same key.
class OtherProgram
{
public:
    OtherProgram(std::string path, std::string password) : m_path(std::move(path)), m_password(std::move(password)) {}

    // False when the file does not open. With `newSeed` the file is
    // written with a new KDF seed, as some programs do on every save.
    bool change(const std::function<void(model::Database&)>& edit, bool newSeed = false);
    // Re-encrypts the file with another password.
    bool rekey(const std::string& password);
    std::optional<model::Database> open() const;
    std::optional<model::Database> openWith(const std::string& password) const;

private:
    std::string m_path;
    std::string m_password;
};

// A session over fake timers, watches, clock and system events, a real
// pool of one thread (so a marker job runs after every job before it) and
// real files in a scratch directory.
class SessionTest : public testing::Test
{
protected:
    SessionTest();
    ~SessionTest() override;

    std::unique_ptr<Session> makeSession();

    FakeTimer& saveTimer() { return timers.at(0); }
    FakeTimer& reloadTimer() { return timers.at(1); }
    FakeTimer& idleTimer() { return timers.at(2); }
    FakeTimer& deviceTimer() { return timers.at(3); }

    // Waits for everything the pool was given so far, and its results.
    void drainPool();
    bool waitForState(State state);
    bool waitUntilIdle();
    // Creates a database at `path` with one entry "first", and leaves the
    // session unlocked.
    void createUnlocked(const std::string& name = "db.kdbx");
    // Fires the save timer and waits for the save to end.
    void saveNow();

    cutefish::base::EventLoop loop;
    cutefish::base::ThreadPool pool{1};
    ScratchDir scratch;
    FakeTimers timers;
    FakeWatches watches;
    SystemEvents systemEvents;
    model::Time now = 1'800'000'000;
    std::string path;
    // What makeSession() gives the session; empty: none.
    std::string backupDirectory;
    // What makeSession() gives the session; null: none.
    std::shared_ptr<hardware::HardwareKeys> hardwareKeys;
    // The same for unlocking with the system's authentication.
    std::shared_ptr<KeptKeyStore> keptKeys;
    std::shared_ptr<SystemAuthorizer> authorizer;
    // What makeSession() gives the session for new parameters; null:
    // fastKdf().
    std::function<kdbx::KdfParameters()> newKdfParameters;
    // What makeSession() gives the session to write in place; null: the
    // real write.
    std::function<bool(const std::string& target, std::string_view bytes)> writeOver;
    ElapsedClock elapsed;
    FakeDirectoryWatches deviceWatches;
    FakeDirectoryWatches folderWatches;
    std::unique_ptr<Session> session;
    std::vector<State> states;
    std::vector<UnlockError> unlockErrors;
    std::vector<DatabaseChange> changes;
    std::vector<SaveState> saveStates;
    int keyChanges = 0;
    std::vector<std::string> conflictCopies;
    std::vector<bool> credentialResults;
    std::vector<CreateFailure> createFailures;

private:
    std::vector<cutefish::base::Subscription> m_subscriptions;
};

} // namespace passwords::app::test
