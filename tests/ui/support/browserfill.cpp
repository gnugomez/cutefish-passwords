// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "support/browserfill.h"

#include "support/sampledatabase.h"
#include "ui/browserview.h"
#include "ui/entrydetail.h"
#include "ui/entrydetaildata.h"
#include "ui/entryeditdata.h"
#include "ui/entrylist.h"
#include "ui/entryrows.h"
#include "ui/passwordswindow.h"
#include "ui/sidebar.h"
#include "ui/sidebaritems.h"

#include <algorithm>
#include <cctype>

namespace passwords::ui::testing {

static std::string lower(std::string_view text)
{
    std::string result(text);
    for (char& c : result)
        c = char(std::tolower(static_cast<unsigned char>(c)));
    return result;
}

static std::vector<EntryRow> rowsOf(const model::Database& database, const std::string& query)
{
    std::vector<EntryRow> rows;
    const std::string needle = lower(query);
    for (const model::Entry* entry : allEntries(database)) {
        if (!needle.empty() && lower(entry->value(model::fields::Title)).find(needle) == std::string::npos
            && lower(entry->value(model::fields::UserName)).find(needle) == std::string::npos)
            continue;
        rows.push_back(entryRowFor(*entry));
    }
    std::stable_sort(rows.begin(), rows.end(),
                     [](const EntryRow& a, const EntryRow& b) { return lower(a.title) < lower(b.title); });
    return rows;
}

static void showSelected(PasswordsWindow& window, const model::Database& database, const model::Uuid& uuid)
{
    for (const model::Entry* entry : allEntries(database)) {
        if (entry->uuid == uuid) {
            window.entryDetail().setEntry(entryDetailData(*entry));
            return;
        }
    }
    window.entryDetail().setEntry(std::nullopt);
}

void showDatabase(PasswordsWindow& window, const model::Database& database, const model::Uuid& selected)
{
    window.sidebar().setItems(buildSidebarItems(database));
    window.sidebar().setCurrent(std::string(sidebar_ids::AllItems));
    window.entryList().setRows(rowsOf(database, {}));
    window.entryList().setEmpty(EntryList::Empty::NoEntries);
    window.entryList().setSelected(selected);
    showSelected(window, database, selected);
    window.showContent(PasswordsWindow::Content::Browser);
}

static const model::Group* groupHolding(const model::Group& group, const model::Uuid& uuid)
{
    for (const model::Entry& entry : group.entries) {
        if (entry.uuid == uuid)
            return &group;
    }
    for (const model::Group& child : group.groups) {
        if (const model::Group* found = groupHolding(child, uuid))
            return found;
    }
    return nullptr;
}

void editEntry(PasswordsWindow& window, const model::Database& database, const model::Uuid& uuid)
{
    const model::Entry* entry = findEntry(database, uuid);
    const model::Group* group = groupHolding(database.root, uuid);
    if (entry && group)
        window.browserView().beginEditing(entryEditData(*entry, group->uuid, editGroups(database)));
}

void filterRows(PasswordsWindow& window, const model::Database& database, const std::string& query)
{
    window.entryList().setRows(rowsOf(database, query));
    window.entryList().setEmpty(query.empty() ? EntryList::Empty::NoEntries : EntryList::Empty::NoResults, query);
    showSelected(window, database, window.entryList().selected());
}

} // namespace passwords::ui::testing
