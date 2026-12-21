// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "support.h"

#include "vault/csv.h"
#include "vault/editing.h"
#include "vault/import.h"
#include "vault/totp.h"

#include <gtest/gtest.h>

using namespace passwords;
using namespace passwords::vault;
using namespace passwords::vault::test;

namespace {

constexpr model::Time kNow = 1'700'000'000;
constexpr std::string_view kOtpField = "Imported One-Time Password";
// A valid key, "12345678901234567890" in base 32.
constexpr const char* kOtpUri = "otpauth://totp/Mail:sam?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Mail";

// The export of a platform's own password app, as it writes it: a byte
// order mark, CRLF, quoted notes over several lines, an otpauth column.
const std::string kExport = "\xEF\xBB\xBF"
                            "Title,URL,Username,Password,Notes,OTPAuth\r\n"
                            "Mail,https://www.mail.example/login,sam,first-pass,,"
                            + std::string(kOtpUri) + "\r\n"
                            "\"Bank, savings\",https://bank.example:8443/,sam@bank,\"p,a\"\"ss\",\"line one\r\nline two\",\r\n"
                            "Forum,forum.example,,,Just a note,\r\n"
                            ",,,,,\r\n"
                            "Shop,https://shop.example,sam,pw,,not-a-key!\r\n";

const model::Group* findGroupNamed(const model::Group& group, const std::string& name)
{
    for (const model::Group& child : group.groups) {
        if (child.name == name)
            return &child;
        if (const model::Group* found = findGroupNamed(child, name))
            return found;
    }
    return nullptr;
}

const model::Entry* findTitled(const model::Group& group, std::string_view title)
{
    for (const model::Entry& entry : group.entries) {
        if (entry.value(model::fields::Title) == title)
            return &entry;
    }
    for (const model::Group& child : group.groups) {
        if (const model::Entry* found = findTitled(child, title))
            return found;
    }
    return nullptr;
}

size_t countEntries(const model::Group& group)
{
    size_t count = group.entries.size();
    for (const model::Group& child : group.groups)
        count += countEntries(child);
    return count;
}

ImportPlan planFromCsv(const std::string& text, const model::Database& target)
{
    const CsvResult csv = parseCsv(text);
    EXPECT_FALSE(csv.error);
    const std::vector<ImportColumn> columns = detectImportColumns(csv.table.rows.at(0));
    return planImport(itemsFromCsv(csv.table, columns, true), target);
}

} // namespace

TEST(Import, DetectsTheColumnsOfExports)
{
    using C = ImportColumn;
    EXPECT_EQ(detectImportColumns({"Title", "URL", "Username", "Password", "Notes", "OTPAuth"}),
              (std::vector<C>{C::Title, C::Url, C::UserName, C::Password, C::Notes, C::Otp}));
    // Older exports, another tool's name for the code, any case and spaces.
    EXPECT_EQ(detectImportColumns({" title ", "Url", "USERNAME", "password", "OTPAuth URL", "Extra"}),
              (std::vector<C>{C::Title, C::Url, C::UserName, C::Password, C::Otp, C::Ignore}));
    // A name twice counts once.
    EXPECT_EQ(detectImportColumns({"Password", "password"}), (std::vector<C>{C::Password, C::Ignore}));
    EXPECT_TRUE(isKnownImportHeader(detectImportColumns({"URL", "Password"})));
    EXPECT_FALSE(isKnownImportHeader(detectImportColumns({"Title", "Username"})));
    EXPECT_FALSE(isKnownImportHeader(detectImportColumns({"a", "b", "c"})));
}

TEST(Import, ReadsRowsAndReportsTheBadOnes)
{
    const CsvResult csv = parseCsv(kExport);
    ASSERT_FALSE(csv.error);
    const ImportSource source = itemsFromCsv(csv.table, detectImportColumns(csv.table.rows[0]), true);
    ASSERT_EQ(source.items.size(), 4u);
    EXPECT_EQ(source.items[0].title, "Mail");
    EXPECT_EQ(source.items[0].otp, kOtpUri);
    EXPECT_EQ(source.items[1].title, "Bank, savings");
    EXPECT_EQ(source.items[1].password, "p,a\"ss");
    EXPECT_EQ(source.items[1].notes, "line one\nline two");
    EXPECT_EQ(source.items[2].line, 5u);
    EXPECT_TRUE(source.items[2].password.empty());
    ASSERT_EQ(source.problems.size(), 1u);
    EXPECT_EQ(source.problems[0], (ImportProblem{ImportProblem::Kind::Empty, 6, {}}));
}

TEST(Import, ColumnsMayBeMissingAndRowsShort)
{
    const CsvResult csv = parseCsv("Password,Title\nonly-pass\n,Untitled\nx,y,surplus\nx,y,\n");
    ASSERT_FALSE(csv.error);
    const ImportSource source = itemsFromCsv(csv.table, detectImportColumns(csv.table.rows[0]), true);
    ASSERT_EQ(source.items.size(), 3u);
    EXPECT_EQ(source.items[0].password, "only-pass");
    EXPECT_EQ(source.items[0].title, "");
    EXPECT_EQ(source.items[1].title, "Untitled");
    // An empty field past the columns is harmless; a value there is not.
    ASSERT_EQ(source.problems.size(), 1u);
    EXPECT_EQ(source.problems[0], (ImportProblem{ImportProblem::Kind::ExtraFields, 4, {}}));
}

TEST(Import, PasswordsAndNotesKeepTheirSpaces)
{
    const CsvResult csv = parseCsv("Title,Password,Notes\n  Spaced  ,\" pass \", note \n");
    const ImportSource source = itemsFromCsv(csv.table, detectImportColumns(csv.table.rows[0]), true);
    ASSERT_EQ(source.items.size(), 1u);
    EXPECT_EQ(source.items[0].title, "Spaced");
    EXPECT_EQ(source.items[0].password, " pass ");
    EXPECT_EQ(source.items[0].notes, " note ");
}

TEST(Import, MatchKeysIgnoreSchemeWwwPortPathAndCase)
{
    const std::string key = importMatchKey("https://www.Mail.example/login?x=1", "", "Sam");
    EXPECT_EQ(importMatchKey("mail.example", "Other title", "sam"), key);
    EXPECT_EQ(importMatchKey("http://user@mail.example:8080/", "", " SAM "), key);
    EXPECT_NE(importMatchKey("https://mail.example", "", "someone"), key);
    EXPECT_NE(importMatchKey("https://webmail.example", "", "sam"), key);
    // Without an address the title decides.
    EXPECT_EQ(importMatchKey("", "Wi-Fi", "x"), importMatchKey(" ", "wi-fi", "X"));
    EXPECT_NE(importMatchKey("", "Wi-Fi", "x"), importMatchKey("wi-fi", "", "x"));
}

TEST(Import, PlansAdditionsDuplicatesAndInvalidCodes)
{
    model::Database database = createDatabase("Target", kNow);
    model::Entry mail = makeEntry("Mail", "sam", "https://mail.example");
    mail.setValue(model::fields::Password, "first-pass", true);
    const model::Uuid mailUuid = *addEntry(database, database.root.uuid, mail, kNow);
    const model::Uuid bankUuid =
        *addEntry(database, database.root.uuid, makeEntry("Bank", "SAM@bank", "bank.example"), kNow);
    // An entry in the recycle bin matches nothing.
    const model::Uuid shop = *addEntry(database, database.root.uuid, makeEntry("Shop", "sam", "shop.example"), kNow);
    recycleEntry(database, shop, kNow);

    const ImportPlan plan = planFromCsv(kExport, database);
    ASSERT_EQ(plan.items.size(), 4u);
    EXPECT_EQ(plan.additions, (std::vector<size_t>{2, 3}));
    ASSERT_EQ(plan.duplicates.size(), 2u);
    EXPECT_EQ(plan.duplicates[0], (ImportDuplicate{0, mailUuid, true}));
    EXPECT_EQ(plan.duplicates[1], (ImportDuplicate{1, bankUuid, false}));
    ASSERT_EQ(plan.problems.size(), 2u);
    EXPECT_EQ(plan.problems[0].kind, ImportProblem::Kind::Empty);
    EXPECT_EQ(plan.problems[1], (ImportProblem{ImportProblem::Kind::InvalidOtp, 7, "Shop"}));
}

TEST(Import, AppliesIntoANewGroupAndKeepsCodes)
{
    model::Database database = createDatabase("Target", kNow);
    const ImportPlan plan = planFromCsv(kExport, database);
    const ImportOutcome outcome =
        applyImport(database, plan, {std::nullopt, "Passwords export"}, DuplicatePolicy::Skip, kNow, kOtpField);
    EXPECT_EQ(outcome.added, 4u);
    const model::Group* group = findGroupNamed(database.root, "Passwords export");
    ASSERT_NE(group, nullptr);
    EXPECT_EQ(outcome.group, group->uuid);
    EXPECT_EQ(group->entries.size(), 4u);

    const model::Entry* mail = findTitled(*group, "Mail");
    ASSERT_NE(mail, nullptr);
    const std::optional<TotpConfig> config = totpConfig(*mail);
    ASSERT_TRUE(config);
    EXPECT_EQ(config->secret, "12345678901234567890");
    ASSERT_NE(mail->field(model::fields::Password), nullptr);
    EXPECT_TRUE(mail->field(model::fields::Password)->isProtected);

    // A code that isn't a key is kept, protected, beside the entry.
    const model::Entry* shop = findTitled(*group, "Shop");
    ASSERT_NE(shop, nullptr);
    EXPECT_FALSE(totpConfig(*shop));
    ASSERT_NE(shop->field(kOtpField), nullptr);
    EXPECT_EQ(shop->value(kOtpField), "not-a-key!");
    EXPECT_TRUE(shop->field(kOtpField)->isProtected);

    // Without a title, the site's host names it.
    const model::Entry* forum = findTitled(*group, "Forum");
    ASSERT_NE(forum, nullptr);
    EXPECT_EQ(forum->value(model::fields::Notes), "Just a note");
}

TEST(Import, ABareBase32KeyIsACode)
{
    model::Database database = createDatabase("Target", kNow);
    const ImportPlan plan =
        planFromCsv("Title,Password,OTPAuth\nVPN,x,gezd gnbv gy3t qojq gezd gnbv gy3t qojq\n", database);
    EXPECT_TRUE(plan.problems.empty());
    applyImport(database, plan, {database.root.uuid, {}}, DuplicatePolicy::Skip, kNow, kOtpField);
    const model::Entry* vpn = findTitled(database.root, "VPN");
    ASSERT_NE(vpn, nullptr);
    ASSERT_TRUE(totpConfig(*vpn));
    EXPECT_EQ(totpConfig(*vpn)->secret, "12345678901234567890");
}

TEST(Import, TitlesComeFromTheHostOrTheUserName)
{
    model::Database database = createDatabase("Target", kNow);
    const ImportPlan plan = planFromCsv("URL,Username,Password\nhttps://www.site.example/a,,p\n,only-user,q\n", database);
    applyImport(database, plan, {database.root.uuid, {}}, DuplicatePolicy::Skip, kNow, kOtpField);
    EXPECT_NE(findTitled(database.root, "site.example"), nullptr);
    EXPECT_NE(findTitled(database.root, "only-user"), nullptr);
}

TEST(Import, EachDuplicatePolicy)
{
    const auto run = [](DuplicatePolicy policy, ImportOutcome& outcome) {
        model::Database database = createDatabase("Target", kNow);
        model::Entry bank = makeEntry("Bank", "sam@bank", "https://bank.example");
        bank.setValue(model::fields::Password, "old", true);
        addEntry(database, database.root.uuid, bank, kNow);
        model::Entry mail = makeEntry("Mail", "sam", "mail.example");
        mail.setValue(model::fields::Password, "first-pass", true);
        addEntry(database, database.root.uuid, mail, kNow);
        const ImportPlan plan = planFromCsv(kExport, database);
        outcome = applyImport(database, plan, {database.root.uuid, {}}, policy, kNow + 10, kOtpField);
        return database;
    };

    ImportOutcome outcome;
    const model::Database skipped = run(DuplicatePolicy::Skip, outcome);
    EXPECT_EQ(outcome.added, 2u);
    EXPECT_EQ(outcome.skipped, 2u);
    EXPECT_EQ(countEntries(skipped.root), 4u);
    EXPECT_EQ(findTitled(skipped.root, "Bank")->value(model::fields::Password), "old");

    const model::Database replaced = run(DuplicatePolicy::ReplacePassword, outcome);
    EXPECT_EQ(outcome.added, 2u);
    EXPECT_EQ(outcome.replaced, 1u);
    // The same password is left alone.
    EXPECT_EQ(outcome.skipped, 1u);
    const model::Entry* bank = findTitled(replaced.root, "Bank");
    EXPECT_EQ(bank->value(model::fields::Password), "p,a\"ss");
    ASSERT_EQ(bank->history.size(), 1u);
    EXPECT_EQ(bank->history[0].value(model::fields::Password), "old");
    EXPECT_EQ(countEntries(replaced.root), 4u);

    const model::Database both = run(DuplicatePolicy::KeepBoth, outcome);
    EXPECT_EQ(outcome.added, 4u);
    EXPECT_EQ(countEntries(both.root), 6u);
}

TEST(Import, AnotherDatabaseKeepsEverythingAndItsGroups)
{
    model::Database source = createDatabase("Source", kNow - 1000);
    model::Group work;
    work.name = "Work";
    const model::Uuid workUuid = *addGroup(source, source.root.uuid, work, kNow - 1000);
    model::Group inner;
    inner.name = "Servers";
    const model::Uuid innerUuid = *addGroup(source, workUuid, inner, kNow - 1000);
    model::Entry server = makeEntry("Server", "root", "ssh://server.example");
    server.setValue("Custom", "value", true);
    server.attachments.push_back({"key.txt", std::make_shared<const std::string>("attached bytes"), false});
    model::CustomIcon icon;
    icon.uuid = uuidOf(77);
    icon.data = "png";
    source.meta.customIcons.push_back(icon);
    server.customIconUuid = icon.uuid;
    const model::Uuid serverUuid = *addEntry(source, innerUuid, server, kNow - 1000);
    model::Entry changed = server;
    changed.setValue(model::fields::Password, "newer", true);
    ASSERT_TRUE(updateEntry(source, serverUuid, changed, kNow - 500));
    addEntry(source, source.root.uuid, makeEntry("Top"), kNow - 1000);
    const model::Uuid gone = *addEntry(source, source.root.uuid, makeEntry("Gone"), kNow - 1000);
    recycleEntry(source, gone, kNow - 900);

    model::Database target = createDatabase("Target", kNow);
    const ImportSource items = itemsFromDatabase(source);
    ASSERT_EQ(items.items.size(), 2u);
    EXPECT_EQ(items.icons.size(), 1u);
    const ImportPlan plan = planImport(items, target);
    const ImportOutcome outcome =
        applyImport(target, plan, {std::nullopt, "Source"}, DuplicatePolicy::Skip, kNow, kOtpField);
    EXPECT_EQ(outcome.added, 2u);
    const model::Group* imported = findGroupNamed(target.root, "Source");
    ASSERT_NE(imported, nullptr);
    EXPECT_NE(findTitled(*imported, "Top"), nullptr);
    EXPECT_EQ(findTitled(target.root, "Gone"), nullptr);
    const model::Group* servers = findGroupNamed(*imported, "Servers");
    ASSERT_NE(servers, nullptr);
    ASSERT_EQ(servers->entries.size(), 1u);
    const model::Entry& copy = servers->entries[0];
    EXPECT_EQ(copy.uuid, serverUuid);
    EXPECT_EQ(copy.value(model::fields::Password), "newer");
    EXPECT_EQ(copy.value("Custom"), "value");
    ASSERT_EQ(copy.attachments.size(), 1u);
    ASSERT_NE(copy.attachments[0].data, nullptr);
    EXPECT_EQ(*copy.attachments[0].data, "attached bytes");
    ASSERT_EQ(copy.history.size(), 1u);
    EXPECT_EQ(copy.times.lastModification, kNow - 500);
    EXPECT_EQ(copy.customIconUuid, icon.uuid);
    ASSERT_EQ(target.meta.customIcons.size(), 1u);

    // Imported again, the UUIDs taken are given new ones, history included.
    const ImportPlan again = planImport(itemsFromDatabase(source), target);
    applyImport(target, again, {std::nullopt, "Source again"}, DuplicatePolicy::KeepBoth, kNow, kOtpField);
    const model::Group* second = findGroupNamed(target.root, "Source again");
    ASSERT_NE(second, nullptr);
    const model::Entry* secondServer = findTitled(*second, "Server");
    ASSERT_NE(secondServer, nullptr);
    EXPECT_NE(secondServer->uuid, serverUuid);
    EXPECT_EQ(secondServer->history[0].uuid, secondServer->uuid);
    EXPECT_EQ(target.meta.customIcons.size(), 1u);
}

TEST(Import, AnExistingGroupTakesTheItemsAndAMissingOneNothing)
{
    model::Database database = createDatabase("Target", kNow);
    model::Group group;
    group.name = "Existing";
    const model::Uuid existing = *addGroup(database, database.root.uuid, group, kNow);
    const ImportPlan plan = planFromCsv("Title,Password\nA,1\nB,2\n", database);
    EXPECT_EQ(applyImport(database, plan, {existing, {}}, DuplicatePolicy::Skip, kNow, kOtpField).added, 2u);
    EXPECT_EQ(findGroupNamed(database.root, "Existing")->entries.size(), 2u);

    const model::Database before = database;
    const ImportOutcome missing = applyImport(database, plan, {uuidOf(999), {}}, DuplicatePolicy::Skip, kNow, kOtpField);
    EXPECT_FALSE(missing.group);
    EXPECT_EQ(missing.added, 0u);
    EXPECT_EQ(database, before);
}
