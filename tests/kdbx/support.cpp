// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "support.h"

#include "kdbx/variant_dictionary.h"

#include <gtest/gtest.h>

#include <fstream>
#include <iterator>
#include <memory>

namespace passwords::kdbx::test {

std::string fixture(std::string_view name)
{
    const std::string path = std::string(PASSWORDS_KDBX_FIXTURES) + "/" + std::string(name);
    std::ifstream stream(path, std::ios::binary);
    EXPECT_TRUE(stream) << path;
    return std::string(std::istreambuf_iterator<char>(stream), std::istreambuf_iterator<char>());
}

CompositeKey passwordKey(std::string_view password)
{
    CompositeKey key;
    key.setPassword(password);
    return key;
}

KdfParameters fastKdf(KdfType type)
{
    KdfParameters parameters = KdfParameters::createDefault();
    parameters.type = type;
    if (type == KdfType::AesKdf) {
        parameters.iterations = 1000;
        parameters.memoryBytes = 0;
        parameters.parallelism = 0;
        parameters.argon2Version = 0;
    } else {
        parameters.iterations = 2;
        parameters.memoryBytes = 1024 * 1024;
        parameters.parallelism = 2;
    }
    return parameters;
}

TransformedKey fastKey(KdfType type, std::string_view password)
{
    const Result<TransformedKey> key = deriveKey(passwordKey(password), fastKdf(type));
    EXPECT_TRUE(key) << key.error.detail;
    return key.value.value_or(TransformedKey());
}

model::Uuid uuid(uint8_t seed)
{
    model::Uuid value;
    for (size_t i = 0; i < value.bytes.size(); ++i)
        value.bytes[i] = uint8_t(seed + i * 7);
    return value;
}

const model::Entry* findEntry(const model::Group& group, std::string_view title)
{
    for (const model::Entry& entry : group.entries) {
        if (entry.value(model::fields::Title) == title)
            return &entry;
    }
    for (const model::Group& child : group.groups) {
        if (const model::Entry* entry = findEntry(child, title))
            return entry;
    }
    return nullptr;
}

const model::Group* findGroup(const model::Group& group, std::string_view name)
{
    if (group.name == name)
        return &group;
    for (const model::Group& child : group.groups) {
        if (const model::Group* found = findGroup(child, name))
            return found;
    }
    return nullptr;
}

static model::Times times(model::Time base)
{
    model::Times value;
    value.creation = base;
    value.lastModification = base + 10;
    value.lastAccess = base + 20;
    value.expiry = base + 30;
    value.expires = true;
    value.usageCount = 3;
    value.locationChanged = base + 40;
    return value;
}

model::Database sampleDatabase()
{
    model::Database database;
    database.cipher = model::Cipher::Aes256;
    database.compression = model::Compression::Gzip;
    database.formatMinorVersion = 1;
    VariantDictionary publicData;
    publicData.setUInt32("plugin.flag", 7);
    publicData.setBytes("plugin.blob", "abc");
    database.publicCustomData = publicData.serialize();

    model::Meta& meta = database.meta;
    meta.generator = "sample";
    meta.settingsChanged = 1700000000;
    meta.databaseName = "Sample <db> & \"friends\"";
    meta.databaseNameChanged = 1700000001;
    meta.databaseDescription = "Line one\r\nLine two\n\ttabbed";
    meta.databaseDescriptionChanged = 1700000002;
    meta.defaultUserName = "carol";
    meta.defaultUserNameChanged = 1700000003;
    meta.maintenanceHistoryDays = 30;
    meta.color = "#FF0000";
    meta.masterKeyChanged = 1700000004;
    meta.masterKeyChangeRec = 90;
    meta.masterKeyChangeForce = 180;
    meta.masterKeyChangeForceOnce = true;
    meta.memoryProtection = {true, true, true, false, true};
    meta.customIcons.push_back({uuid(200), std::string("\x89PNG\r\n\x1a\n\0icon", 13), "Icon name", 1700000005});
    meta.customIcons.push_back({uuid(201), "second", "", std::nullopt});
    meta.recycleBinEnabled = true;
    meta.recycleBinUuid = uuid(50);
    meta.recycleBinChanged = 1700000006;
    meta.entryTemplatesGroup = uuid(51);
    meta.entryTemplatesGroupChanged = 1700000007;
    meta.historyMaxItems = 5;
    meta.historyMaxSize = 1234567;
    meta.lastSelectedGroup = uuid(52);
    meta.lastTopVisibleGroup = uuid(53);
    meta.customData.push_back({"meta.key", "meta value", 1700000008});
    meta.customData.push_back({"meta.plain", "", std::nullopt});
    meta.unknown.push_back({"<FutureMeta level=\"2\"><Note>kept</Note></FutureMeta>"});

    const auto shared = std::make_shared<const std::string>("shared attachment bytes");
    const auto binary = std::make_shared<const std::string>(std::string("\0\1\2\3\xff binary", 12));

    model::Entry entry;
    entry.uuid = uuid(10);
    entry.iconId = 5;
    entry.customIconUuid = uuid(200);
    entry.foregroundColor = "#000000";
    entry.backgroundColor = "#FFFFFF";
    entry.overrideUrl = "cmd://open {URL}";
    entry.qualityCheck = false;
    entry.tags = {"one", "two words"};
    entry.previousParentGroup = uuid(60);
    entry.times = times(1600000000);
    entry.setValue(model::fields::Title, "Login");
    entry.setValue(model::fields::UserName, "carol");
    entry.setValue(model::fields::Password, "p@ss <&> \"w\" \xC3\xBC \xF0\x9F\x98\x80", true);
    entry.setValue(model::fields::Url, "https://example.org/?a=1&b=2");
    entry.setValue(model::fields::Notes, "  leading and trailing  \r\nwindows line\n");
    entry.setValue("Custom protected", "hidden", true);
    entry.setValue("Custom plain", "visible");
    entry.setValue("Empty protected", "", true);
    entry.setValue(model::fields::Otp, "otpauth://totp/Sample:carol?secret=JBSWY3DPEHPK3PXP&issuer=Sample", true);
    entry.attachments.push_back({"shared.txt", shared, false});
    entry.attachments.push_back({"binary.bin", binary, true});
    entry.autoType.enabled = false;
    entry.autoType.dataTransferObfuscation = 1;
    entry.autoType.defaultSequence = "{USERNAME}{TAB}{PASSWORD}{ENTER}";
    entry.autoType.associations.push_back({"Login - *", "{PASSWORD}{ENTER}"});
    entry.autoType.associations.push_back({"Other window", ""});
    entry.customData.push_back({"entry.key", "entry value", 1600000005});
    entry.unknown.push_back({"<FutureEntry><Secret Protected=\"True\">hidden in unknown</Secret></FutureEntry>"});

    for (int i = 0; i < 3; ++i) {
        model::Entry old = entry;
        old.history.clear();
        old.unknown = {{"<FutureHistory Protected=\"True\">older " + std::to_string(i) + "</FutureHistory>"}};
        old.times.lastModification = 1500000000 + i;
        old.setValue(model::fields::Password, "old password " + std::to_string(i));
        old.attachments = {{"shared.txt", shared, false}};
        if (i == 1)
            old.attachments.push_back({"history-only.txt", std::make_shared<const std::string>("history only"), false});
        entry.history.push_back(std::move(old));
    }

    model::Entry plain;
    plain.uuid = uuid(11);
    plain.times = times(1610000000);
    plain.setValue(model::fields::Title, "Plain");
    plain.setValue(model::fields::Password, "", true);
    plain.attachments.push_back({"same-content.txt", std::make_shared<const std::string>(*shared), false});

    model::Group child;
    child.uuid = uuid(20);
    child.name = "Child";
    child.notes = "Group notes";
    child.iconId = 12;
    child.customIconUuid = uuid(201);
    child.times = times(1620000000);
    child.isExpanded = false;
    child.defaultAutoTypeSequence = "{PASSWORD}";
    child.enableAutoType = model::TriState::Disabled;
    child.enableSearching = model::TriState::Enabled;
    child.lastTopVisibleEntry = uuid(10);
    child.previousParentGroup = uuid(61);
    child.tags = {"group tag"};
    child.customData.push_back({"group.key", "group value", std::nullopt});
    child.entries.push_back(entry);
    child.unknown.push_back({"<FutureGroup/>"});

    model::Group grandchild;
    grandchild.uuid = uuid(21);
    grandchild.name = "Grandchild";
    grandchild.times = times(1630000000);
    grandchild.entries.push_back(plain);
    child.groups.push_back(grandchild);

    model::Group recycle;
    recycle.uuid = uuid(50);
    recycle.name = "Recycle Bin";
    recycle.iconId = 43;
    recycle.enableAutoType = model::TriState::Disabled;
    recycle.enableSearching = model::TriState::Disabled;

    database.root.uuid = uuid(1);
    database.root.name = "Root";
    database.root.times = times(1590000000);
    database.root.groups.push_back(child);
    database.root.groups.push_back(recycle);

    database.deletedObjects.push_back({uuid(90), 1650000000});
    database.deletedObjects.push_back({uuid(91), 1650000001});
    database.unknownRootChildren.push_back({"<FutureRoot>text &amp; more</FutureRoot>"});
    return database;
}

} // namespace passwords::kdbx::test
