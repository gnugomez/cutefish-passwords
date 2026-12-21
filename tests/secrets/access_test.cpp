// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "secrets/access.h"
#include "secrets/protocol.h"
#include "vault/editing.h"
#include "vault/merge.h"
#include "vault/search.h"

#include <gtest/gtest.h>

using namespace passwords;
using namespace passwords::secrets;

namespace {

const Program kMail{Program::Kind::Executable, "/usr/bin/mail-reader", "/usr/bin/helper"};
const Program kEditor{Program::Kind::Executable, "/usr/bin/editor", ""};
const Program kNotes{Program::Kind::App, "org.example.Notes", ""};

std::string listOf(const model::Entry& entry)
{
    for (const model::CustomDataItem& item : entry.customData) {
        if (item.key == AccessKey)
            return item.value;
    }
    return {};
}

void setList(model::Entry& entry, const std::optional<std::string>& value)
{
    std::erase_if(entry.customData, [](const model::CustomDataItem& item) { return item.key == AccessKey; });
    if (value)
        entry.customData.push_back({AccessKey, *value, std::nullopt});
}

} // namespace

TEST(AccessListTest, KeysRoundTripWithEscapedPaths)
{
    const Program odd{Program::Kind::Script, "/home/u/odd\tname%\nx.py", "/usr/bin/python3"};
    EXPECT_EQ(programFromKey(programKey(odd)), odd);
    EXPECT_EQ(programKey(odd).find('\n'), std::string::npos);
    EXPECT_EQ(programFromKey(programKey(kMail)), kMail);
    EXPECT_EQ(programFromKey(programKey(kNotes)), kNotes);
    const Program terminal{Program::Kind::Terminal, "/usr/bin/terminal", "/usr/bin/helper"};
    EXPECT_EQ(programFromKey(programKey(terminal)), terminal);
    // A unit is the user's own processes' choice: never remembered, and
    // a line written for one before reads as nothing.
    const Program service{Program::Kind::Service, "sync.service", "/usr/bin/helper"};
    EXPECT_EQ(programKey(service), "");
    EXPECT_EQ(programFromKey("service\tsync.service\t/usr/bin/helper").kind, Program::Kind::Unknown);
    const Program sandboxed{Program::Kind::Sandboxed, "org.example.Notes", ""};
    EXPECT_EQ(programKey(sandboxed), "sandbox\torg.example.Notes");
    EXPECT_EQ(programFromKey(programKey(sandboxed)), sandboxed);

    EXPECT_EQ(programKey(Program{}), "");
    EXPECT_EQ(programKey(Program{Program::Kind::Unknown, "", "/usr/bin/helper"}), "");
    EXPECT_EQ(programFromKey("nonsense").kind, Program::Kind::Unknown);
    EXPECT_EQ(programFromKey("exe\t").kind, Program::Kind::Unknown);
    EXPECT_EQ(programFromKey("exe\t/a%zz").kind, Program::Kind::Unknown);
    // A terminal or a unit says nothing without the helper it ran.
    EXPECT_EQ(programFromKey("terminal\t/usr/bin/terminal").kind, Program::Kind::Unknown);
}

TEST(AccessListTest, EncodedSortedUniqueAndVersioned)
{
    const std::optional<std::string> value = encodeAccessList({kMail, kEditor, kMail, Program{}});
    ASSERT_TRUE(value);
    EXPECT_EQ(*value, "1\nexe\t/usr/bin/editor\nexe\t/usr/bin/mail-reader\t/usr/bin/helper");
    EXPECT_FALSE(encodeAccessList({}));
    EXPECT_FALSE(encodeAccessList({Program{}}));

    model::Entry entry;
    setList(entry, value);
    const AccessList list = accessListOf(entry);
    EXPECT_TRUE(list.readable);
    EXPECT_EQ(list.programs, (std::vector<Program>{kEditor, kMail}));
}

TEST(AccessListTest, AnotherVersionIsKeptAndReadAsEmpty)
{
    model::Entry entry;
    setList(entry, std::string("2\nsomething\tnew"));
    const AccessList list = accessListOf(entry);
    EXPECT_FALSE(list.readable);
    EXPECT_TRUE(list.programs.empty());
    EXPECT_FALSE(isAllowed(entry, kEditor));
    EXPECT_FALSE(accessWith(entry, kEditor));
    EXPECT_FALSE(accessWithout(entry, programKey(kEditor)));
}

TEST(AccessListTest, AddAndRemove)
{
    model::Entry entry;
    EXPECT_FALSE(isAllowed(entry, kMail));
    const auto added = accessWith(entry, kMail);
    ASSERT_TRUE(added && *added);
    setList(entry, *added);
    EXPECT_TRUE(isAllowed(entry, kMail));
    // The same executable called without the helper is another program.
    EXPECT_FALSE(isAllowed(entry, Program{Program::Kind::Executable, kMail.path, ""}));
    EXPECT_FALSE(accessWith(entry, kMail));
    EXPECT_FALSE(accessWith(entry, Program{}));

    const auto second = accessWith(entry, kEditor);
    ASSERT_TRUE(second && *second);
    setList(entry, *second);
    const auto removed = accessWithout(entry, programKey(kMail));
    ASSERT_TRUE(removed && *removed);
    setList(entry, *removed);
    EXPECT_FALSE(isAllowed(entry, kMail));
    EXPECT_TRUE(isAllowed(entry, kEditor));
    const auto empty = accessWithout(entry, programKey(kEditor));
    ASSERT_TRUE(empty);
    EXPECT_FALSE(*empty);
}

TEST(AccessListTest, AProgramAllowedToReadIsNotAllowedToChange)
{
    model::Entry entry;
    const auto reading = accessWith(entry, kEditor, AccessKind::Read);
    ASSERT_TRUE(reading && *reading);
    EXPECT_EQ(**reading, "1\nexe\t/usr/bin/editor\t\tread");
    setList(entry, *reading);
    EXPECT_TRUE(isAllowed(entry, kEditor, AccessKind::Read));
    EXPECT_FALSE(isAllowed(entry, kEditor, AccessKind::Change));
    EXPECT_EQ(accessListOf(entry).programs, std::vector<Program>{kEditor});
    EXPECT_EQ(accessListOf(entry).readOnly, std::vector<Program>{kEditor});
    EXPECT_FALSE(accessWith(entry, kEditor, AccessKind::Read));

    // With a helper the three fields are full.
    const auto helped = accessWith(entry, kMail, AccessKind::Read);
    ASSERT_TRUE(helped && *helped);
    setList(entry, *helped);
    EXPECT_EQ(listOf(entry), "1\nexe\t/usr/bin/editor\t\tread\nexe\t/usr/bin/mail-reader\t/usr/bin/helper\tread");
    EXPECT_FALSE(isAllowed(entry, kMail, AccessKind::Change));

    // Allowed to change later: the line widens.
    const auto changing = accessWith(entry, kEditor, AccessKind::Change);
    ASSERT_TRUE(changing && *changing);
    setList(entry, *changing);
    EXPECT_TRUE(isAllowed(entry, kEditor, AccessKind::Change));
    EXPECT_EQ(listOf(entry), "1\nexe\t/usr/bin/editor\nexe\t/usr/bin/mail-reader\t/usr/bin/helper\tread");
    // Removing takes either kind of line.
    const auto removed = accessWithout(entry, programKey(kMail));
    ASSERT_TRUE(removed && *removed);
    setList(entry, *removed);
    EXPECT_FALSE(isAllowed(entry, kMail));
}

TEST(AccessListTest, AnOlderLineAllowsChangingAsBefore)
{
    model::Entry entry;
    setList(entry, std::string("1\nexe\t/usr/bin/editor"));
    EXPECT_TRUE(isAllowed(entry, kEditor, AccessKind::Change));
    // Listed both ways: the wider; a line of a kind not known: left out.
    setList(entry, std::string("1\nexe\t/usr/bin/editor\t\tread\nexe\t/usr/bin/editor\nexe\t/usr/bin/x\t\twrite"));
    EXPECT_TRUE(isAllowed(entry, kEditor, AccessKind::Change));
    EXPECT_EQ(accessListOf(entry).programs, std::vector<Program>{kEditor});
}

TEST(AccessListTest, NothingIsRememberedForAServiceOrAnUnknownProgram)
{
    model::Entry entry;
    const Program service{Program::Kind::Service, "backup.service", "/usr/bin/helper"};
    EXPECT_FALSE(accessWith(entry, service));
    setList(entry, std::string("1\nservice\tbackup.service\t/usr/bin/helper"));
    EXPECT_FALSE(isAllowed(entry, service));
    EXPECT_TRUE(accessListOf(entry).programs.empty());
}

TEST(AccessListTest, APortalSecretIsItsAppsFromTheStart)
{
    model::Entry entry;
    entry.setValue(protocol::PortalAppIdAttribute, "org.example.Notes");
    EXPECT_TRUE(isAllowed(entry, kNotes));
    EXPECT_FALSE(isAllowed(entry, Program{Program::Kind::App, "org.example.Other", ""}));
    // Not a sandboxed bus caller that says it is that app, nor an
    // executable that happens to have that name.
    EXPECT_FALSE(isAllowed(entry, Program{Program::Kind::Sandboxed, "org.example.Notes", ""}));
    EXPECT_FALSE(isAllowed(entry, Program{Program::Kind::Executable, "org.example.Notes", ""}));
}

// Two devices that each allowed another program: a merge takes the newer
// list whole, both ways, and merging again changes nothing.
TEST(AccessListTest, MergeTakesTheNewerListWithoutFlapping)
{
    model::Database base = vault::createDatabase("Merge", 1'700'000'000);
    model::Entry entry;
    entry.setValue(model::fields::Title, "Mail");
    const std::optional<model::Uuid> uuid = vault::addEntry(base, base.root.uuid, entry, 1'700'000'000);
    ASSERT_TRUE(uuid);

    model::Database first = base;
    model::Database second = base;
    ASSERT_TRUE(vault::setEntryCustomData(first, *uuid, AccessKey, encodeAccessList({kMail}), 1'700'000'100));
    ASSERT_TRUE(vault::setEntryCustomData(second, *uuid, AccessKey, encodeAccessList({kEditor}), 1'700'000'200));

    model::Database a = first;
    vault::merge(a, second);
    model::Database b = second;
    vault::merge(b, first);
    const model::Entry* inA = vault::findEntry(a, *uuid).item;
    const model::Entry* inB = vault::findEntry(b, *uuid).item;
    ASSERT_TRUE(inA && inB);
    EXPECT_EQ(listOf(*inA), *encodeAccessList({kEditor}));
    EXPECT_EQ(listOf(*inB), *encodeAccessList({kEditor}));
    // A change of the list alone keeps no history item.
    EXPECT_TRUE(inA->history.empty());

    model::Database again = a;
    EXPECT_FALSE(vault::merge(again, b).changed);
    EXPECT_FALSE(vault::merge(again, second).changed);
    EXPECT_EQ(listOf(*vault::findEntry(again, *uuid).item), *encodeAccessList({kEditor}));
}
