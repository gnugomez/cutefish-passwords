// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "support.h"

#include "vault/search.h"

#include <algorithm>

namespace passwords::app::test {

std::vector<std::string> titles(const model::Database& database)
{
    std::vector<std::string> out;
    for (const model::Entry* entry : vault::search(database, ""))
        out.emplace_back(entry->value(model::fields::Title));
    std::sort(out.begin(), out.end());
    return out;
}

std::optional<model::Database> OtherProgram::openWith(const std::string& password) const
{
    const vault::FileRead file = vault::readFile(m_path);
    if (!file)
        return std::nullopt;
    kdbx::Result<kdbx::Opened> opened = kdbx::read(file.bytes, passwordKey(password));
    if (!opened)
        return std::nullopt;
    return std::move(opened.value->database);
}

std::optional<model::Database> OtherProgram::open() const
{
    return openWith(m_password);
}

bool OtherProgram::change(const std::function<void(model::Database&)>& edit, bool newSeed)
{
    const vault::FileRead file = vault::readFile(m_path);
    if (!file)
        return false;
    kdbx::Result<kdbx::Opened> opened = kdbx::read(file.bytes, passwordKey(m_password));
    if (!opened)
        return false;
    edit(opened.value->database);
    kdbx::TransformedKey key = opened.value->key;
    if (newSeed) {
        kdbx::KdfParameters parameters = key.kdf;
        parameters.seed = kdbx::KdfParameters::createDefault().seed;
        const kdbx::Result<kdbx::TransformedKey> derived = kdbx::deriveKey(passwordKey(m_password), parameters);
        if (!derived)
            return false;
        key = *derived.value;
    }
    return bool(vault::saveDatabase(m_path, opened.value->database, key));
}

bool OtherProgram::rekey(const std::string& password)
{
    const std::optional<model::Database> database = open();
    if (!database)
        return false;
    const kdbx::Result<kdbx::TransformedKey> key = kdbx::deriveKey(passwordKey(password), fastKdf());
    if (!key || !vault::saveDatabase(m_path, *database, *key.value))
        return false;
    m_password = password;
    return true;
}

SessionTest::SessionTest()
{
    path = scratch.file("db.kdbx");
    session = makeSession();
}

SessionTest::~SessionTest()
{
    session.reset();
    drainPool();
}

std::unique_ptr<Session> SessionTest::makeSession()
{
    SessionEnvironment environment;
    environment.pool = &pool;
    environment.clock = [this] { return now; };
    environment.timers = timers.factory();
    environment.watches = watches.factory();
    environment.systemEvents = &systemEvents;
    environment.newKdfParameters = newKdfParameters ? newKdfParameters : &fastKdf;
    environment.backupDirectory = backupDirectory;
    environment.hardwareKeys = hardwareKeys;
    environment.deviceWatches = deviceWatches.factory();
    environment.folderWatches = folderWatches.factory();
    environment.keptKeys = keptKeys;
    environment.authorizer = authorizer;
    environment.writeOver = writeOver;
    if (elapsed)
        environment.elapsed = elapsed;
    auto created = std::make_unique<Session>(std::move(environment));
    m_subscriptions.clear();
    m_subscriptions.push_back(created->stateChanged.connect([this](State state) { states.push_back(state); }));
    m_subscriptions.push_back(created->unlockFailed.connect([this](UnlockError error) { unlockErrors.push_back(error); }));
    m_subscriptions.push_back(
        created->databaseChanged.connect([this](const DatabaseChange& change) { changes.push_back(change); }));
    m_subscriptions.push_back(created->saveStateChanged.connect([this](SaveState state) { saveStates.push_back(state); }));
    m_subscriptions.push_back(created->keyChangedElsewhere.connect([this] { ++keyChanges; }));
    m_subscriptions.push_back(
        created->conflictCopySaved.connect([this](const std::string& copy) { conflictCopies.push_back(copy); }));
    m_subscriptions.push_back(created->credentialsChanged.connect([this](bool ok) { credentialResults.push_back(ok); }));
    m_subscriptions.push_back(
        created->createFailed.connect([this](const CreateFailure& failure) { createFailures.push_back(failure); }));
    return created;
}

void SessionTest::drainPool()
{
    bool done = false;
    cutefish::base::Job marker = pool.run([] {}, [&done] { done = true; });
    ASSERT_TRUE(runUntil(loop, [&done] { return done; }));
}

bool SessionTest::waitForState(State state)
{
    return runUntil(loop, [this, state] { return session->state() == state; });
}

bool SessionTest::waitUntilIdle()
{
    return runUntil(loop, [this] { return !session->isBusy(); });
}

void SessionTest::createUnlocked(const std::string& name)
{
    path = scratch.file(name);
    ASSERT_TRUE(session->createDatabase(path, "Test", Credentials(std::string("password"), {})));
    ASSERT_TRUE(waitForState(State::Unlocked));
    ASSERT_TRUE(session->addEntry(session->database().root.uuid, entryTitled("first")));
    saveNow();
}

void SessionTest::saveNow()
{
    ASSERT_TRUE(saveTimer().fire());
    ASSERT_TRUE(waitUntilIdle());
}

} // namespace passwords::app::test
