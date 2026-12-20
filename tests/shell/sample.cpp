// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "sample.h"

#include "support.h"

#include "vault/editing.h"
#include "vault/storage.h"

namespace passwords::shell::test {

bool writeDatabase(const std::string& path, const std::string& password, model::Time now,
                   const std::vector<std::pair<std::string, std::vector<EntrySpec>>>& groups,
                   const std::map<std::string, EntryExtras>& extras)
{
    model::Database database = vault::createDatabase("Sample", now - 1000);
    for (const auto& [name, entries] : groups) {
        model::Uuid group = database.root.uuid;
        if (!name.empty()) {
            model::Group draft;
            draft.name = name;
            group = vault::addGroup(database, database.root.uuid, draft, now - 1000).value();
        }
        for (const EntrySpec& spec : entries) {
            model::Entry entry;
            entry.setValue(model::fields::Title, spec.title);
            entry.setValue(model::fields::UserName, spec.userName);
            entry.setValue(model::fields::Password, spec.password, true);
            entry.setValue(model::fields::Url, spec.url);
            entry.setValue(model::fields::Notes, {});
            if (!spec.otp.empty())
                entry.setValue(model::fields::Otp, spec.otp, true);
            entry.tags = spec.tags;
            if (const auto extra = extras.find(spec.title); extra != extras.end()) {
                for (const auto& [key, value] : extra->second.fields)
                    entry.setValue(key, value);
                entry.qualityCheck = extra->second.qualityCheck;
            }
            if (!vault::addEntry(database, group, entry, now - 1000))
                return false;
        }
    }
    const kdbx::Result<kdbx::TransformedKey> key =
        kdbx::deriveKey(app::test::passwordKey(password), app::test::fastKdf());
    return key && vault::saveDatabase(path, database, *key.value);
}

bool writeSampleDatabase(const std::string& path, const std::string& password, model::Time now)
{
    return writeDatabase(path, password, now, {
        {"", {{"Chat", "sam", "chat secret", "chat.example.org", {}, {}}}},
        {"Work", {{"Mail", "sam@example.org", "mail secret", "https://mail.example.org/login", {}, {"work"}}}},
        {"Home",
         {{"Bank", "", "bank secret", "", "otpauth://totp/Bank:sam?secret=JBSWY3DPEHPK3PXP&issuer=Bank", {"money"}}}},
    });
}

} // namespace passwords::shell::test
