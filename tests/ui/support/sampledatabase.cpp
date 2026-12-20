// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "support/sampledatabase.h"

#include <functional>
#include <memory>

namespace passwords::ui::testing {

using model::Entry;
using model::Group;

// 2026-03-14 09:30 UTC, and a day.
static constexpr model::Time kCreated = 1773480600;
static constexpr model::Time kDay = 86400;

model::Uuid uuidOf(uint32_t number)
{
    model::Uuid uuid;
    uuid.bytes[12] = uint8_t(number >> 24);
    uuid.bytes[13] = uint8_t(number >> 16);
    uuid.bytes[14] = uint8_t(number >> 8);
    uuid.bytes[15] = uint8_t(number);
    return uuid;
}

Entry makeEntry(uint32_t number, std::string title, std::string userName, std::string url)
{
    Entry entry;
    entry.uuid = uuidOf(number);
    entry.setValue(model::fields::Title, std::move(title));
    if (!userName.empty())
        entry.setValue(model::fields::UserName, std::move(userName));
    entry.setValue(model::fields::Password, "correct-horse-" + std::to_string(number), true);
    if (!url.empty())
        entry.setValue(model::fields::Url, std::move(url));
    entry.times.creation = kCreated + number * kDay;
    entry.times.lastModification = entry.times.creation + 3 * kDay;
    return entry;
}

static Group makeGroup(uint32_t number, std::string name)
{
    Group group;
    group.uuid = uuidOf(0x10000 + number);
    group.name = std::move(name);
    return group;
}

model::Uuid fullEntryUuid()
{
    return uuidOf(900);
}

model::Uuid longEntryUuid()
{
    return uuidOf(901);
}

model::Uuid recycleBinUuid()
{
    return uuidOf(0x10000 + 99);
}

model::Database sampleDatabase()
{
    model::Database database;
    database.meta.databaseName = "Household";
    database.meta.recycleBinEnabled = true;
    database.meta.recycleBinUuid = recycleBinUuid();

    Group& root = database.root;
    root.uuid = uuidOf(0x10000);
    root.name = "Household";

    Group personal = makeGroup(1, "Personal");
    personal.entries.push_back(makeEntry(1, "Mail", "sam@example.org", "https://mail.example.org/inbox"));
    personal.entries.push_back(makeEntry(2, "Photo Library", "sam", "https://photos.example.net"));
    personal.entries.push_back(makeEntry(3, "Book Club Forum", "samreads", "https://forum.bookclub.example"));
    personal.entries.push_back(makeEntry(4, "Music Streaming", "sam@example.org", "https://www.music.example.com/login"));
    personal.entries.push_back(makeEntry(5, "Recipe Box", {}, "https://recipes.example.com"));
    personal.entries.push_back(makeEntry(6, "Library Card", "2290 1134 5567"));
    personal.entries.push_back(makeEntry(7, "Gym Membership", "s.rivera", "https://members.gym.example"));
    personal.entries.push_back(makeEntry(8, "Language Course", "sam.rivera", "https://learn.example.edu"));
    personal.entries.back().tags = {"learning"};
    {
        Group social = makeGroup(2, "Social");
        social.entries.push_back(makeEntry(20, "Microblog", "@samrivera", "https://social.example"));
        social.entries.push_back(makeEntry(21, "Video Chat", "sam@example.org", "https://call.example.com"));
        social.entries.push_back(makeEntry(22, "Photo Sharing", "sam.r", "https://share.example.net"));
        social.entries.push_back(makeEntry(23, "Neighbourhood Board", "sam-on-elm", "https://board.example.org"));
        personal.groups.push_back(std::move(social));
    }
    root.groups.push_back(std::move(personal));

    Group finance = makeGroup(3, "Finance");
    finance.entries.push_back(makeEntry(30, "Northwind Bank", "srivera", "https://online.northwind-bank.example"));
    finance.entries.back().setValue(model::fields::Otp, "otpauth://totp/Northwind:srivera?secret=JBSWY3DPEHPK3PXP", true);
    finance.entries.back().tags = {"important"};
    finance.entries.push_back(makeEntry(31, "Credit Union", "sam.rivera", "https://cu.example.org"));
    finance.entries.back().tags = {"important"};
    finance.entries.push_back(makeEntry(32, "Tax Office", "AB-123-456", "https://tax.example.gov"));
    finance.entries.back().tags = {"important", "paperwork"};
    finance.entries.push_back(makeEntry(33, "Brokerage", "rivera.s", "https://invest.example.com"));
    finance.entries.back().setValue(model::fields::Otp, "otpauth://totp/Brokerage?secret=GEZDGNBVGY3TQOJQ", true);
    finance.entries.push_back(makeEntry(34, "Insurance", "POL-77812", "https://my.insurance.example"));
    finance.entries.back().tags = {"paperwork"};
    {
        Group cards = makeGroup(4, "Cards");
        Entry card = makeEntry(40, "Debit Card", {}, {});
        card.setValue("Card Number", "4000 1234 5678 9010");
        card.setValue("PIN", "4821", true);
        card.setValue("Expires", "09/29");
        cards.entries.push_back(std::move(card));
        cards.entries.push_back(makeEntry(41, "Travel Card", "sam rivera"));
        finance.groups.push_back(std::move(cards));
    }
    root.groups.push_back(std::move(finance));

    Group work = makeGroup(5, "Work");
    work.entries.push_back(makeEntry(50, "Office Directory", "srivera", "https://sso.corp.example"));
    work.entries.back().setValue(model::fields::Otp, "otpauth://totp/Corp:srivera?secret=MFRGGZDFMZTWQ2LK", true);
    work.entries.push_back(makeEntry(51, "Source Hosting", "sam-rivera", "https://code.example.dev"));
    work.entries.back().setValue(model::fields::Otp, "otpauth://totp/Code?secret=ONSWG4TFOQ", true);
    work.entries.back().tags = {"dev"};
    work.entries.push_back(makeEntry(52, "Chat", "sam@corp.example", "https://chat.corp.example"));
    work.entries.push_back(makeEntry(53, "Build Server", "deploy", "https://ci.corp.example:8443/"));
    work.entries.back().tags = {"dev"};
    work.entries.push_back(makeEntry(54, "VPN", "srivera", "vpn.corp.example"));
    work.entries.push_back(makeEntry(55, "Expense Reports", "srivera", "https://expenses.corp.example"));
    work.entries.back().tags = {"paperwork"};
    {
        Group servers = makeGroup(6, "Servers");
        servers.entries.push_back(makeEntry(60, "Database Primary", "postgres", "db1.internal"));
        servers.entries.back().tags = {"dev"};
        servers.entries.push_back(makeEntry(61, "Staging Shell", "ops", "ssh://staging.internal:2222"));
        servers.entries.push_back(makeEntry(62, "Router", "admin", "http://192.168.1.1"));
        {
            Group legacy = makeGroup(7, "Legacy");
            legacy.entries.push_back(makeEntry(70, "Old Mail Relay", "root", "relay.old.internal"));
            servers.groups.push_back(std::move(legacy));
        }
        work.groups.push_back(std::move(servers));
    }
    root.groups.push_back(std::move(work));

    Group home = makeGroup(8, "Home");
    home.entries.push_back(makeEntry(80, "Wi-Fi", {}, {}));
    home.entries.back().setValue("Network", "Rivera-5G");
    home.entries.push_back(makeEntry(81, "Thermostat", "home@example.org", "https://thermo.example.io"));
    home.entries.push_back(makeEntry(82, "Electricity", "ACC-55120", "https://power.example.com"));
    home.entries.back().tags = {"paperwork"};
    home.entries.push_back(makeEntry(83, "Water", "ACC-99001", "https://water.example.gov"));
    home.entries.push_back(makeEntry(84, "Alarm Panel", {}, {}));
    home.entries.back().setValue("Code", "0715", true);
    home.entries.push_back(makeEntry(85, "Streaming Box", "family@example.org", "https://tv.example"));
    home.entries.push_back(makeEntry(86, "Ünïcode Café Account", "zoë", "https://café.example"));
    root.groups.push_back(std::move(home));

    // Straight under the root.
    root.entries.push_back(makeEntry(10, "Password Manager Sync", "sam", "https://sync.example.net"));
    root.entries.push_back(makeEntry(11, "", {}, {}));

    Entry full = makeEntry(900, "Everything Account", "sam.rivera@example.org",
                           "https://accounts.example.com/signin?next=%2Fhome");
    full.setValue(model::fields::Otp, "otpauth://totp/Everything:sam?secret=JBSWY3DPEHPK3PXP&digits=6", true);
    full.setValue("Recovery Email", "backup@example.net");
    full.setValue("Security Answer", "the blue bicycle", true);
    full.setValue("Account Number", "0042-1138-7");
    full.setValue(model::fields::Notes, "Opened when we moved.\nThe recovery codes are in the safe, envelope B.");
    full.attachments.push_back({"recovery-codes.txt", std::make_shared<const std::string>(std::string(412, 'x'))});
    full.attachments.push_back({"contract.pdf", std::make_shared<const std::string>(std::string(284311, 'x'))});
    full.tags = {"important"};
    root.entries.push_back(std::move(full));

    Entry tall = makeEntry(901, "A Remarkably Long Account Title That Goes On Well Past Where Any Column Could Show "
                                "It Whole",
                           "a.very.long.user.name.that.keeps.going@subdomain.example.org",
                           "https://a-very-long-host-name.with.many.parts.example.org/and/a/path");
    std::string notes;
    for (int i = 1; i <= 12; ++i)
        notes += "Line " + std::to_string(i)
                 + " of notes that run long enough to wrap across the width of the card more than once, so the "
                   "card has to grow.\n";
    tall.setValue(model::fields::Notes, notes);
    root.entries.push_back(std::move(tall));

    Group bin = makeGroup(99, "Recycle Bin");
    bin.uuid = recycleBinUuid();
    bin.entries.push_back(makeEntry(990, "Old Forum", "sam_old", "https://oldforum.example"));
    bin.entries.back().tags = {"binned-tag"};
    root.groups.push_back(std::move(bin));
    return database;
}

std::vector<const model::Entry*> allEntries(const model::Database& database)
{
    std::vector<const model::Entry*> entries;
    const std::function<void(const Group&)> visit = [&](const Group& group) {
        if (group.uuid == database.meta.recycleBinUuid)
            return;
        for (const Entry& entry : group.entries)
            entries.push_back(&entry);
        for (const Group& child : group.groups)
            visit(child);
    };
    visit(database.root);
    return entries;
}

const model::Entry* findEntry(const model::Database& database, const model::Uuid& uuid)
{
    for (const model::Entry* entry : allEntries(database)) {
        if (entry->uuid == uuid)
            return entry;
    }
    return nullptr;
}

} // namespace passwords::ui::testing
