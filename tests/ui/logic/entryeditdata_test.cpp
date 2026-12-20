// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "support/sampledatabase.h"

#include "browser/entry_fields.h"
#include "ui/entrydetaildata.h"
#include "ui/entryeditdata.h"
#include "vault/totp.h"

#include <gtest/gtest.h>

#include <memory>

using namespace passwords;
using namespace passwords::ui;
using namespace passwords::ui::testing;

namespace {

// An entry with something in every part the editor does not show.
model::Entry richEntry()
{
    model::Entry entry = makeEntry(7, "Everything", "sam", "https://example.org");
    entry.setValue("Recovery", "blue", true);
    entry.setValue(model::fields::Notes, "first line\nsecond");
    entry.setValue("Empty", "");
    entry.setValue(model::fields::Otp, "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP", true);
    entry.setValue("Account", "0042");
    entry.iconId = 12;
    entry.customIconUuid = uuidOf(77);
    entry.foregroundColor = "#FF0000";
    entry.backgroundColor = "#00FF00";
    entry.overrideUrl = "cmd://open";
    entry.qualityCheck = false;
    entry.tags = {"home", "important"};
    entry.previousParentGroup = uuidOf(55);
    entry.times.expires = true;
    entry.times.expiry = 1900000000;
    entry.times.usageCount = 4;
    entry.attachments.push_back({"a.txt", std::make_shared<const std::string>("bytes"), false});
    entry.autoType.enabled = false;
    entry.autoType.defaultSequence = "{USERNAME}{TAB}{PASSWORD}";
    entry.autoType.associations.push_back({"Login*", "{PASSWORD}"});
    entry.customData.push_back({"plugin", "data", 123});
    entry.unknown.push_back({"<Mystery>1</Mystery>"});
    entry.history.push_back(makeEntry(7, "Older"));
    return entry;
}

} // namespace

TEST(EntryEditData, ReadsTheEntry)
{
    const model::Entry entry = richEntry();
    const std::vector<EditGroup> groups = {{uuidOf(1), "Root", 0}, {uuidOf(2), "Child", 1}};
    const EntryEditData data = entryEditData(entry, uuidOf(2), groups);
    EXPECT_EQ(data.uuid, entry.uuid);
    EXPECT_EQ(data.title, "Everything");
    EXPECT_EQ(data.userName, "sam");
    EXPECT_EQ(data.password, "correct-horse-7");
    EXPECT_EQ(data.url, "https://example.org");
    EXPECT_EQ(data.notes, "first line\nsecond");
    EXPECT_EQ(data.otp, "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP");
    EXPECT_EQ(data.tags, (std::vector<std::string>{"home", "important"}));
    EXPECT_EQ(data.group, uuidOf(2));
    EXPECT_EQ(data.groups, groups);
    // Every other field, empty ones too, in the entry's order.
    ASSERT_EQ(data.customFields.size(), 3u);
    EXPECT_EQ(data.customFields[0], (EntryEditData::CustomField{"Recovery", "blue", true}));
    EXPECT_EQ(data.customFields[1], (EntryEditData::CustomField{"Empty", "", false}));
    EXPECT_EQ(data.customFields[2], (EntryEditData::CustomField{"Account", "0042", false}));
}

TEST(EntryEditData, UneditedRoundTripIsEqual)
{
    const model::Entry entry = richEntry();
    EXPECT_EQ(applyEntryEdit(entryEditData(entry), entry), entry);

    // Fields in an unusual order stay in it.
    model::Entry odd;
    odd.uuid = uuidOf(3);
    odd.strings = {{"Custom", "1", false}, {"Title", "t", false}, {"Other", "2", true}, {"Password", "", true}};
    EXPECT_EQ(applyEntryEdit(entryEditData(odd), odd), odd);

    // And one with the older seed form of a one-time password.
    model::Entry legacy = makeEntry(4, "Legacy");
    legacy.setValue("TOTP Seed", "JBSWY3DPEHPK3PXP", true);
    legacy.setValue("TOTP Settings", "30;6");
    // Shown as the link the other forms make, which a save writes alone.
    EXPECT_EQ(entryEditData(legacy).otp, vault::toOtpAuthUri(*vault::totpConfig(legacy)));
    EXPECT_TRUE(entryEditData(legacy).customFields.empty());
    EXPECT_EQ(applyEntryEdit(entryEditData(legacy), legacy), legacy);
}

TEST(EntryEditData, AppliesEditsAndKeepsTheRest)
{
    const model::Entry entry = richEntry();
    EntryEditData data = entryEditData(entry);
    data.title = "Renamed";
    data.password = "new secret";
    data.url = "";
    data.notes = "notes";
    data.tags = {"work"};
    data.customFields[0].key = "Recovery Phrase";
    data.customFields[2].isProtected = true;
    data.customFields.push_back({"PIN", "1234", true});
    const model::Entry edited = applyEntryEdit(data, entry);

    EXPECT_EQ(edited.value(model::fields::Title), "Renamed");
    EXPECT_EQ(edited.value(model::fields::Password), "new secret");
    EXPECT_TRUE(edited.field(model::fields::Password)->isProtected);
    // An emptied standard field stays, empty.
    ASSERT_NE(edited.field(model::fields::Url), nullptr);
    EXPECT_EQ(edited.value(model::fields::Url), "");
    EXPECT_EQ(edited.value(model::fields::Notes), "notes");
    EXPECT_EQ(edited.tags, std::vector<std::string>{"work"});
    EXPECT_EQ(edited.field("Recovery"), nullptr);
    ASSERT_NE(edited.field("Recovery Phrase"), nullptr);
    EXPECT_EQ(edited.value("Recovery Phrase"), "blue");
    EXPECT_TRUE(edited.field("Recovery Phrase")->isProtected);
    EXPECT_TRUE(edited.field("Account")->isProtected);
    EXPECT_EQ(edited.value("PIN"), "1234");
    EXPECT_EQ(edited.strings.back().key, "PIN");

    // What the editor does not show is untouched.
    model::Entry expected = edited;
    expected.strings = entry.strings;
    expected.tags = entry.tags;
    EXPECT_EQ(expected, entry);
}

TEST(EntryEditData, RemovesCustomFields)
{
    const model::Entry entry = richEntry();
    EntryEditData data = entryEditData(entry);
    data.customFields.erase(data.customFields.begin());
    const model::Entry edited = applyEntryEdit(data, entry);
    EXPECT_EQ(edited.field("Recovery"), nullptr);
    EXPECT_NE(edited.field("Empty"), nullptr);
    EXPECT_EQ(edited.value("Account"), "0042");
    EXPECT_EQ(edited.value(model::fields::Otp), "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP");

    data.customFields.clear();
    const model::Entry bare = applyEntryEdit(data, entry);
    for (const model::StringField& field : bare.strings)
        EXPECT_TRUE(isReservedFieldName(field.key)) << field.key;
}

TEST(EntryEditData, OneTimePassword)
{
    model::Entry legacy = makeEntry(4, "Legacy");
    legacy.setValue("TOTP Seed", "JBSWY3DPEHPK3PXP", true);
    legacy.setValue("TOTP Settings", "30;6");
    EntryEditData data = entryEditData(legacy);
    data.otp = "otpauth://totp/new?secret=GEZDGNBVGY3TQOJQ";
    const model::Entry edited = applyEntryEdit(data, legacy);
    EXPECT_EQ(edited.value(model::fields::Otp), vault::toOtpAuthUri(*vault::parseOtpAuthUri(data.otp)));
    EXPECT_TRUE(edited.field(model::fields::Otp)->isProtected);
    EXPECT_EQ(edited.field("TOTP Seed"), nullptr);
    EXPECT_EQ(edited.field("TOTP Settings"), nullptr);

    data.otp.clear();
    const model::Entry cleared = applyEntryEdit(data, edited);
    EXPECT_EQ(cleared.field(model::fields::Otp), nullptr);
}

TEST(EntryEditData, RemovingTheCodeRemovesEveryFormOfIt)
{
    model::Entry entry = makeEntry(5, "Both");
    entry.setValue(model::fields::Otp, "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP", true);
    entry.setValue(std::string(vault::kTimeOtpSecretBase32Field), "JBSWY3DPEHPK3PXP", true);
    entry.setValue(std::string(vault::kTimeOtpPeriodField), "30", true);
    EntryEditData data = entryEditData(entry);
    EXPECT_TRUE(data.customFields.empty());
    data.otp.clear();
    const model::Entry cleared = applyEntryEdit(data, entry);
    for (const model::StringField& field : cleared.strings)
        EXPECT_FALSE(vault::isTotpField(field.key)) << field.key;
    EXPECT_FALSE(vault::totpConfig(cleared));

    // A new code replaces both forms with the link alone.
    data.otp = "otpauth://totp/y?secret=GEZDGNBVGY3TQOJQ";
    const model::Entry replaced = applyEntryEdit(data, entry);
    EXPECT_EQ(replaced.field(std::string(vault::kTimeOtpSecretBase32Field)), nullptr);
    EXPECT_EQ(vault::totpConfig(replaced)->secret, vault::parseOtpAuthUri(data.otp)->secret);
}

TEST(EntryEditData, EmailIsAFieldOfItsOwn)
{
    model::Entry entry = makeEntry(6, "Mail");
    entry.setValue(std::string(kEmailField), "sam@example.org");
    EntryEditData data = entryEditData(entry);
    EXPECT_EQ(data.email, "sam@example.org");
    EXPECT_TRUE(data.customFields.empty());
    EXPECT_TRUE(isReservedFieldName("email"));
    EXPECT_EQ(applyEntryEdit(data, entry), entry);

    data.email.clear();
    EXPECT_EQ(applyEntryEdit(data, entry).field(std::string(kEmailField)), nullptr);
    model::Entry bare = makeEntry(7, "Bare");
    EntryEditData added = entryEditData(bare);
    added.email = "new@example.org";
    EXPECT_EQ(applyEntryEdit(added, bare).value(std::string(kEmailField)), "new@example.org");
}

TEST(EntryEditData, FurtherWebsitesKeepTheirFields)
{
    model::Entry entry = makeEntry(8, "Sites");
    entry.setValue("URL-2", "https://two.example.org");
    entry.setValue("URL-3", "https://three.example.org");
    entry.setValue("URLs", "not a website field");
    EntryEditData data = entryEditData(entry);
    ASSERT_EQ(data.websites.size(), 2u);
    EXPECT_EQ(data.websites[0], (EntryEditData::Website{"URL-2", "https://two.example.org"}));
    ASSERT_EQ(data.customFields.size(), 1u);
    EXPECT_EQ(applyEntryEdit(data, entry), entry);

    // Removing one renumbers nothing; adding one continues the numbering.
    data.websites.erase(data.websites.begin());
    data.websites.push_back({{}, "https://four.example.org"});
    data.websites.push_back({{}, ""});
    const model::Entry edited = applyEntryEdit(data, entry);
    EXPECT_EQ(edited.field("URL-2"), nullptr);
    EXPECT_EQ(edited.value("URL-3"), "https://three.example.org");
    EXPECT_EQ(edited.value("URL-4"), "https://four.example.org");
    EXPECT_EQ(edited.field("URL-5"), nullptr);
    EXPECT_EQ(edited.value("URLs"), "not a website field");

    // An emptied website goes.
    EntryEditData again = entryEditData(edited);
    again.websites[0].value.clear();
    EXPECT_EQ(applyEntryEdit(again, edited).field("URL-3"), nullptr);
}

TEST(EntryEditData, TagsAsOtherProgramsSplitThem)
{
    model::Entry entry = makeEntry(9, "Tagged");
    entry.tags = {"a:b", std::string(kFavouriteTag), "c"};
    EntryEditData data = entryEditData(entry);
    EXPECT_EQ(data.tags, (std::vector<std::string>{"a", "b", "c"}));
    // Left alone, the tags stay as they were written.
    EXPECT_EQ(applyEntryEdit(data, entry).tags, entry.tags);

    data.tags = {"x"};
    EXPECT_EQ(applyEntryEdit(data, entry).tags, (std::vector<std::string>{"x", std::string(kFavouriteTag)}));

    // A passkey's tag is not shown either, and survives the edit.
    model::Entry passkey = makeEntry(10, "Forum");
    passkey.setValue(std::string(browser::passkey_fields::RelyingParty), "forum.example");
    passkey.tags = {"work", std::string(browser::kPasskeyTag)};
    EntryEditData withPasskey = entryEditData(passkey);
    EXPECT_EQ(withPasskey.tags, std::vector<std::string>{"work"});
    withPasskey.tags = {"home"};
    EXPECT_EQ(applyEntryEdit(withPasskey, passkey).tags,
              (std::vector<std::string>{"home", std::string(browser::kPasskeyTag)}));

    data.tags = {"ok", "no:colon"};
    const std::vector<EditProblem> problems = editProblems(data);
    ASSERT_EQ(problems.size(), 1u);
    EXPECT_EQ(problems[0], (EditProblem{EditProblem::Kind::TagInvalid, 1}));
}

TEST(EntryEditData, PasskeyFieldsSurviveAnEditUntouched)
{
    model::Entry entry = makeEntry(10, "Passkey");
    for (const std::string_view key : {browser::passkey_fields::UserName, browser::passkey_fields::CredentialId,
                                       browser::passkey_fields::PrivateKeyPem, browser::passkey_fields::RelyingParty,
                                       browser::passkey_fields::UserHandle})
        entry.setValue(std::string(key), "value of " + std::string(key), key != browser::passkey_fields::UserName);
    entry.setValue(std::string(browser::passkey_fields::AlternativeUserName), "sam");
    EntryEditData data = entryEditData(entry);
    EXPECT_TRUE(data.customFields.empty());
    data.title = "Renamed";
    data.password = "new";
    data.customFields.push_back({"Note", "1", false});
    const model::Entry edited = applyEntryEdit(data, entry);
    for (const model::StringField& field : entry.strings) {
        if (!browser::isPasskeyField(field.key))
            continue;
        const model::StringField* kept = edited.field(field.key);
        ASSERT_NE(kept, nullptr) << field.key;
        EXPECT_EQ(*kept, field);
    }
    for (const std::string_view key : {browser::passkey_fields::PrivateKeyPem, browser::passkey_fields::UserHandle})
        EXPECT_TRUE(isReservedFieldName(key));
}

TEST(EntryEditData, NewEntry)
{
    EntryEditData data;
    data.title = "Fresh";
    data.password = "pw";
    model::Entry entry;
    entry.uuid = uuidOf(9);
    const model::Entry made = applyEntryEdit(data, entry);
    EXPECT_EQ(made.value(model::fields::Title), "Fresh");
    EXPECT_TRUE(made.field(model::fields::Password)->isProtected);
    // Empty fields are not added.
    EXPECT_EQ(made.field(model::fields::UserName), nullptr);
    EXPECT_EQ(made.field(model::fields::Otp), nullptr);
}

TEST(EntryEditData, Groups)
{
    const model::Database database = sampleDatabase();
    const std::vector<EditGroup> groups = editGroups(database);
    ASSERT_FALSE(groups.empty());
    EXPECT_EQ(groups[0], (EditGroup{database.root.uuid, "Household", 0}));
    EXPECT_EQ(groups[1], (EditGroup{uuidOf(0x10001), "Personal", 1}));
    EXPECT_EQ(groups[2], (EditGroup{uuidOf(0x10002), "Social", 2}));
    for (const EditGroup& group : groups)
        EXPECT_NE(group.id, recycleBinUuid());
}

TEST(EntryEditData, Problems)
{
    EntryEditData data;
    EXPECT_EQ(editProblems(data), (std::vector<EditProblem>{{EditProblem::Kind::TitleMissing, -1}}));
    data.title = "  ";
    EXPECT_EQ(editProblems(data).size(), 1u);
    data.title = "Mail";
    EXPECT_TRUE(editProblems(data).empty());

    data.customFields = {{"PIN", "1", false}, {"", "x", false}, {"password", "y", false},
                         {"PIN", "2", false}, {"pin", "3", false}, {"otp", "", false}};
    EXPECT_EQ(editProblems(data), (std::vector<EditProblem>{{EditProblem::Kind::KeyEmpty, 1},
                                                           {EditProblem::Kind::KeyReserved, 2},
                                                           {EditProblem::Kind::KeyDuplicate, 3},
                                                           {EditProblem::Kind::KeyReserved, 5}}));
}

TEST(EntryEditData, Tags)
{
    EXPECT_EQ(joinTags({}), "");
    EXPECT_EQ(joinTags({"a", "b c"}), "a, b c");
    EXPECT_EQ(splitTags(""), std::vector<std::string>{});
    EXPECT_EQ(splitTags(" a ,b c;; a,  "), (std::vector<std::string>{"a", "b c"}));
    EXPECT_EQ(splitTags(joinTags({"home", "work"})), (std::vector<std::string>{"home", "work"}));
}
