// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "secrets/compat.h"
#include "secrets/importer.h"
#include "secrets/mapping.h"
#include "secrets/server.h"

#include "fake_provider.h"
#include "support.h"

#include <gtest/gtest.h>

#include <algorithm>

using namespace passwords;
using namespace passwords::secrets;
using namespace passwords::secrets::test;
using namespace std::chrono_literals;

namespace {

const char* kSource = "org.example.OldProvider";

std::vector<FakeProvider::Collection> sample()
{
    FakeProvider::Collection login;
    login.id = "login";
    login.label = "Login";
    login.items = {
        {"1", "Mail", {{"xdg:schema", "org.example.Mail"}, {"user", "alice"}}, "hunter2"},
        {"2", "Storage key", {{"application", "browser"}}, "k\xc3\xa9y", "text/plain; charset=utf8"},
        {"3", "Certificate", {{"id", "cert"}}, std::string("\x30\x82\x00\xff", 4), "application/octet-stream"},
    };
    FakeProvider::Collection vault;
    vault.id = "vault";
    vault.label = "Vault";
    vault.locked = true;
    vault.items = {{"1", "Locked one", {{"k", "v"}}, "behind a prompt"}};
    return {login, vault};
}

class ImporterTest : public testing::Test
{
protected:
    void SetUp() override
    {
        const std::string problem = privateBusProblem();
        ASSERT_TRUE(problem.empty()) << problem;
        bus = dbus::Connection::open(dbus::Connection::Bus::Session, &loop);
        ASSERT_TRUE(bus);
    }

    void startProvider(std::vector<FakeProvider::Collection> collections, bool encrypted = true)
    {
        provider = std::make_unique<FakeProvider>(loop, std::move(collections), encrypted);
        ASSERT_TRUE(provider->start(kSource));
    }

    ImportReport import(ImportOptions options = {})
    {
        if (options.busName == ImportOptions().busName)
            options.busName = kSource;
        Importer importer(store, bus.get(), options, &loop);
        std::optional<ImportReport> report;
        auto subscription = importer.finished.connect([&report](const ImportReport& result) { report = result; });
        auto progressed = importer.progress.connect([this](const ImportProgress& progress) {
            progressSeen.push_back(progress.collection + " " + std::to_string(progress.itemIndex) + "/"
                                   + std::to_string(progress.itemCount));
        });
        EXPECT_TRUE(importer.start());
        EXPECT_TRUE(runUntil(loop, [&report] { return report.has_value(); }));
        EXPECT_FALSE(importer.isRunning());
        return report.value_or(ImportReport{});
    }

    const model::Entry* entryTitled(const std::string& title) const
    {
        for (const StoredEntry& stored : store.entries()) {
            if (stored.entry->value(model::fields::Title) == title)
                return stored.entry;
        }
        return nullptr;
    }

    cutefish::base::EventLoop loop;
    std::unique_ptr<dbus::Connection> bus;
    std::unique_ptr<FakeProvider> provider;
    MemoryStore store;
    std::vector<std::string> progressSeen;
};

TEST_F(ImporterTest, ImportsEveryContentTypeAndALockedCollection)
{
    std::vector<FakeProvider::Collection> collections = sample();
    collections[0].items[0].created = 1'600'000'000;
    collections[0].items[0].modified = 1'650'000'000;
    startProvider(collections);
    const ImportReport report = import();
    EXPECT_TRUE(report.error.empty()) << report.error;
    EXPECT_EQ(report.imported, 4u);
    EXPECT_EQ(report.failed, 0u);
    EXPECT_EQ(provider->prompts, 1);

    const model::Entry* mail = entryTitled("Mail");
    ASSERT_TRUE(mail);
    EXPECT_EQ(mail->value(model::fields::Password), "hunter2");
    EXPECT_EQ(mail->value("user"), "alice");
    EXPECT_EQ(mail->value("xdg:schema"), "org.example.Mail");
    EXPECT_EQ(mail->times.creation, 1'600'000'000);
    EXPECT_EQ(mail->times.lastModification, 1'650'000'000);
    ASSERT_EQ(mail->customData.size(), 1u);
    EXPECT_EQ(mail->customData[0].key, ImportSourceKey);
    EXPECT_EQ(mail->customData[0].value, "/org/freedesktop/secrets/collection/login");

    EXPECT_EQ(entryTitled("Storage key")->value(model::fields::Password), "k\xc3\xa9y");
    const model::Entry* certificate = entryTitled("Certificate");
    ASSERT_TRUE(certificate);
    ASSERT_EQ(certificate->attachments.size(), 1u);
    EXPECT_EQ(certificate->attachments[0].name, compat::DataAttachment);
    EXPECT_EQ(*certificate->attachments[0].data, std::string("\x30\x82\x00\xff", 4));
    EXPECT_EQ(certificate->value(compat::ContentTypeField), "application/octet-stream");
    EXPECT_EQ(entryTitled("Locked one")->value(model::fields::Password), "behind a prompt");

    EXPECT_EQ(progressSeen.back(), "Vault 1/1");
    // Read only: nothing that writes was called on the source.
    for (const std::string& call : provider->calls)
        EXPECT_TRUE(call == "OpenSession" || call == "GetSecrets" || call == "Unlock" || call == "Prompt") << call;
}

TEST_F(ImporterTest, RunningAgainChangesNothing)
{
    startProvider(sample());
    ASSERT_EQ(import().imported, 4u);
    const int writes = store.writes;
    const ImportReport again = import();
    EXPECT_EQ(again.imported, 0u);
    EXPECT_EQ(again.updated, 0u);
    EXPECT_EQ(again.unchanged, 4u);
    EXPECT_EQ(store.writes, writes);
    EXPECT_EQ(store.entries().size(), 4u);
}

TEST_F(ImporterTest, NewerSourceWinsAndNewerHereIsKept)
{
    startProvider(sample());
    ASSERT_EQ(import().imported, 4u);

    // The source changed after the import.
    provider->collection("login").items[0].secret = "changed there";
    provider->collection("login").items[0].modified = uint64_t(store.now + 100);
    // The source changed, but the entry here changed after it.
    model::Entry edited = *entryTitled("Storage key");
    edited.setValue(model::fields::Password, "changed here", true);
    ASSERT_TRUE(store.updateEntry(edited.uuid, edited));
    provider->collection("login").items[1].secret = "older change";
    provider->collection("login").items[1].modified = uint64_t(store.now - 100);
    provider->refresh();
    store.now += 10;

    const ImportReport report = import();
    EXPECT_EQ(report.updated, 1u);
    EXPECT_EQ(report.unchanged, 3u);
    EXPECT_EQ(entryTitled("Mail")->value(model::fields::Password), "changed there");
    EXPECT_EQ(entryTitled("Mail")->times.lastModification, store.now + 90);
    EXPECT_EQ(entryTitled("Storage key")->value(model::fields::Password), "changed here");
}

TEST_F(ImporterTest, MatchesWhatAProgramStoredHereBeforeTheImport)
{
    startProvider(sample());
    model::Entry native;
    native.setValue(model::fields::Title, "Storage key");
    native.setValue("application", "browser");
    native.setValue(model::fields::Password, "new key made here", true);
    store.putExternally(native);

    const ImportReport report = import();
    EXPECT_EQ(report.imported, 3u);
    EXPECT_EQ(report.unchanged, 1u) << "the entry here is newer than the source's item";
    EXPECT_EQ(store.entries().size(), 4u);
}

TEST_F(ImporterTest, PartialFailuresAreReportedWithReasons)
{
    std::vector<FakeProvider::Collection> collections = sample();
    collections[0].items[1].withholdSecret = true;
    collections[0].items.push_back({"4", "Reserved", {{"Password", "x"}}, "y"});
    collections[1].dismissUnlock = true;
    startProvider(collections);

    const ImportReport report = import();
    EXPECT_TRUE(report.error.empty());
    EXPECT_EQ(report.imported, 2u);
    EXPECT_EQ(report.failed, 3u);
    ASSERT_EQ(report.failures.size(), 3u);
    EXPECT_EQ(report.failures[0].label, "Storage key");
    EXPECT_NE(report.failures[0].reason.find("secret"), std::string::npos);
    EXPECT_EQ(report.failures[1].label, "Reserved");
    EXPECT_EQ(report.failures[2].collection, "Vault");
    EXPECT_NE(report.failures[2].reason.find("dismissed"), std::string::npos);
}

TEST_F(ImporterTest, ItemsListedOnlyOnceUnlockedAndAPlainSession)
{
    std::vector<FakeProvider::Collection> collections = sample();
    collections[1].hideItemsWhileLocked = true;
    startProvider(collections, false);
    const ImportReport report = import();
    EXPECT_EQ(report.imported, 4u);
    EXPECT_EQ(entryTitled("Locked one")->value(model::fields::Password), "behind a prompt");
    EXPECT_EQ(std::count(provider->calls.begin(), provider->calls.end(), "OpenSession"), 2);
}

TEST_F(ImporterTest, RefusesWithoutAProviderOrADatabase)
{
    EXPECT_NE(import().error.find("No program provides"), std::string::npos);
    startProvider(sample());
    store.setUnlocked(false);
    EXPECT_EQ(import().error, "The database is locked");
}

TEST_F(ImporterTest, RefusesToImportFromItself)
{
    FakePrompter prompter(&store);
    Server server(store, prompter, bus.get(), {}, &loop);
    ASSERT_TRUE(server.publish());
    ASSERT_EQ(server.claim(kSource), Server::Claim::Owned);
    EXPECT_NE(import().error.find("already provides"), std::string::npos);
}

TEST_F(ImporterTest, FromThisProviderOnAnotherConnection)
{
    // The provider of this layer as the source: what one machine moves to
    // another holds the same.
    MemoryStore sourceStore;
    FakePrompter sourcePrompter(&sourceStore);
    model::Entry entry;
    ItemChange change;
    change.label = "Shared";
    change.attributes = protocol::Attributes{{"k", "v"}};
    change.secret = SecretValue{"over the bus", "text/plain"};
    ASSERT_FALSE(applyChange(entry, change));
    sourceStore.putExternally(entry);
    auto sourceBus = dbus::Connection::open(dbus::Connection::Bus::Session, &loop);
    Server source(sourceStore, sourcePrompter, sourceBus.get(), {}, &loop);
    ASSERT_TRUE(source.publish());
    ASSERT_EQ(source.claim(kSource), Server::Claim::Owned);

    const ImportReport report = import();
    EXPECT_TRUE(report.error.empty()) << report.error;
    EXPECT_EQ(report.imported, 1u);
    const model::Entry* imported = entryTitled("Shared");
    ASSERT_TRUE(imported);
    EXPECT_EQ(imported->value(model::fields::Password), "over the bus");
    EXPECT_EQ(imported->value("k"), "v");
    EXPECT_FALSE(imported->field("Uuid"));
    EXPECT_EQ(import().unchanged, 1u);
}

TEST_F(ImporterTest, CancelDismissesTheSourcesPrompt)
{
    std::vector<FakeProvider::Collection> collections = sample();
    collections.erase(collections.begin());
    startProvider(collections);
    // The prompt never answers: Prompt() is called, Completed never comes.
    ImportOptions options;
    options.busName = kSource;
    Importer importer(store, bus.get(), options, &loop);
    std::optional<ImportReport> report;
    auto subscription = importer.finished.connect([&report](const ImportReport& result) { report = result; });
    provider->collection("vault").holdUnlock = true;
    ASSERT_TRUE(importer.start());
    ASSERT_TRUE(runUntil(loop, [this] { return provider->prompts == 1; }));
    importer.cancel();
    ASSERT_TRUE(runUntil(loop, [&report] { return report.has_value(); }));
    EXPECT_FALSE(importer.isRunning());
    EXPECT_EQ(report->error, "Cancelled");
    ASSERT_TRUE(runUntil(loop, [this] {
        return std::count(provider->calls.begin(), provider->calls.end(), "Dismiss") == 1;
    }));
    EXPECT_TRUE(store.entries().empty());
}

} // namespace
