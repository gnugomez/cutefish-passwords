// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "fixture.h"

#include "shell/importcontroller.h"
#include "shell/settingscontroller.h"
#include "ui/importdialog.h"
#include "ui/settingswindow.h"
#include "vault/totp.h"

#include "ui/dialog_window.h"
#include "ui/window.h"

#include <filesystem>
#include <fstream>

using namespace passwords;
using namespace passwords::shell;
using namespace passwords::shell::test;
using cutefish::ui::TestDriver;

namespace {

void reportFailure(const std::string& message)
{
    ADD_FAILURE() << message;
}

// As a platform's own password app exports: a byte order mark, CRLF, a
// login already in the sample database with another password, and an
// otpauth column.
const std::string kExport = "\xEF\xBB\xBF"
                            "Title,URL,Username,Password,Notes,OTPAuth\r\n"
                            "Mail,https://mail.example.org/,sam@example.org,changed secret,,\r\n"
                            "Forum,https://forum.example,sam,forum secret,\"two\r\nlines\","
                            "otpauth://totp/Forum:sam?secret=JBSWY3DPEHPK3PXP\r\n"
                            ",,,,,\r\n";

const model::Group* groupNamed(const model::Group& group, const std::string& name)
{
    for (const model::Group& child : group.groups) {
        if (child.name == name)
            return &child;
        if (const model::Group* found = groupNamed(child, name))
            return found;
    }
    return nullptr;
}

const model::Entry* titled(const model::Group& group, std::string_view title)
{
    for (const model::Entry& entry : group.entries) {
        if (entry.value(model::fields::Title) == title)
            return &entry;
    }
    for (const model::Group& child : group.groups) {
        if (const model::Entry* found = titled(child, title))
            return found;
    }
    return nullptr;
}

class ImportTest : public ShellTest
{
protected:
    std::string writeFile(const std::string& name, const std::string& text)
    {
        const std::string path = scratch.file(name);
        std::ofstream(path, std::ios::binary) << text;
        return path;
    }

    // The import started on the file, its dialog driven.
    std::unique_ptr<TestDriver> importFile(const std::string& path)
    {
        files.answers.push_back(path);
        shell->importer()->start();
        EXPECT_EQ(files.requests.back().purpose, FileDialogs::Purpose::ImportFile);
        ui::ImportDialog* dialog = shell->importer()->dialog();
        if (!dialog || !dialog->window())
            return nullptr;
        auto driver = std::make_unique<TestDriver>(*dialog->window(), reportFailure);
        driver->setKeyboardFocus(true);
        driver->setActive(true);
        driver->layout();
        return driver;
    }

    std::unique_ptr<TestDriver> confirmationDriver()
    {
        cutefish::ui::ConfirmDialog* confirm = shell->importer()->confirmation();
        if (!confirm || !confirm->window())
            return nullptr;
        auto driver = std::make_unique<TestDriver>(*confirm->window(), reportFailure);
        driver->layout();
        return driver;
    }
};

} // namespace

TEST_F(ImportTest, AnExportIsImportedAfterTheSummaryThenOfferedToTheTrash)
{
    startUnlocked();
    const std::string path = writeFile("Passwords.csv", kExport);
    std::unique_ptr<TestDriver> dialog = importFile(path);
    ASSERT_NE(dialog, nullptr);
    // The header is known: straight to the summary.
    EXPECT_EQ(dialog->text("import:additions"), "1");
    EXPECT_EQ(dialog->text("import:duplicates"), "1");
    EXPECT_EQ(dialog->text("import:invalid"), "1");
    // The notes over two lines put the empty row on the fifth.
    EXPECT_NE(dialog->text("import:problems").find("Line 5: every field is empty."), std::string::npos);
    EXPECT_TRUE(dialog->shows("import:passkeys"));
    EXPECT_TRUE(dialog->shows("import:policy"));
    EXPECT_EQ(dialog->text("import:group"), "New Group “Passwords”");
    // Nothing changed yet.
    EXPECT_EQ(session->saveState(), app::SaveState::Idle);
    EXPECT_EQ(groupNamed(session->database().root, "Passwords"), nullptr);

    ASSERT_TRUE(dialog->click("import:policy"));
    ASSERT_TRUE(dialog->choosePopupItem("Update the Password"));
    ASSERT_TRUE(dialog->click("import:import"));
    const model::Group* group = groupNamed(session->database().root, "Passwords");
    ASSERT_NE(group, nullptr);
    const model::Entry* forum = titled(*group, "Forum");
    ASSERT_NE(forum, nullptr);
    EXPECT_EQ(forum->value(model::fields::Notes), "two\nlines");
    EXPECT_TRUE(vault::totpConfig(*forum));
    const model::Entry* mail = titled(session->database().root, "Mail");
    ASSERT_NE(mail, nullptr);
    EXPECT_EQ(mail->value(model::fields::Password), "changed secret");
    ASSERT_FALSE(mail->history.empty());
    EXPECT_EQ(mail->history.back().value(model::fields::Password), "mail secret");

    // One save writes it all.
    saveNow();
    const std::optional<model::Database> saved = readBack();
    ASSERT_TRUE(saved);
    EXPECT_NE(groupNamed(saved->root, "Passwords"), nullptr);

    // The file holds the passwords in the clear: removing it is offered.
    std::unique_ptr<TestDriver> confirm = confirmationDriver();
    ASSERT_NE(confirm, nullptr);
    EXPECT_TRUE(confirm->showsText("Remove the Exported File?"));
    EXPECT_TRUE(confirm->clickText("Move to Trash"));
    EXPECT_FALSE(std::filesystem::exists(path));
    EXPECT_TRUE(std::filesystem::exists(scratch.file("Trash/files/Passwords.csv")));
    EXPECT_TRUE(std::filesystem::exists(scratch.file("Trash/info/Passwords.csv.trashinfo")));
}

TEST_F(ImportTest, CancelChangesNothingAndKeepingTheFileKeepsIt)
{
    startUnlocked();
    const model::Database before = session->database();
    const std::string path = writeFile("Passwords.csv", kExport);
    std::unique_ptr<TestDriver> dialog = importFile(path);
    ASSERT_NE(dialog, nullptr);
    ASSERT_TRUE(dialog->click("import:cancel"));
    EXPECT_FALSE(shell->importer()->dialog()->isOpen());
    EXPECT_EQ(session->database(), before);
    EXPECT_EQ(session->saveState(), app::SaveState::Idle);
    EXPECT_EQ(shell->importer()->confirmation(), nullptr);

    dialog = importFile(path);
    ASSERT_NE(dialog, nullptr);
    ASSERT_TRUE(dialog->click("import:import"));
    std::unique_ptr<TestDriver> confirm = confirmationDriver();
    ASSERT_NE(confirm, nullptr);
    EXPECT_TRUE(confirm->clickText("Keep"));
    EXPECT_TRUE(std::filesystem::exists(path));
    // Skipped: the login there keeps its password.
    EXPECT_EQ(titled(session->database().root, "Mail")->value(model::fields::Password), "mail secret");
}

TEST_F(ImportTest, AnUnknownHeaderAsksForTheColumnsAndMasksThePreview)
{
    startUnlocked();
    const std::string path = writeFile("export.csv", "Site;Login;Secret;Comment\n"
                                                     "https://shop.example;sam;shop secret;hello\n"
                                                     "https://news.example;kim;news secret;\n");
    std::unique_ptr<TestDriver> dialog = importFile(path);
    ASSERT_NE(dialog, nullptr);
    EXPECT_TRUE(dialog->shows("import:column:0"));
    // Nothing chosen yet: nothing to continue with.
    EXPECT_EQ(dialog->text("import:column:2"), "Not Imported");

    // Names in the first row: taken for a header.
    EXPECT_TRUE(dialog->shows("import:hasHeader"));
    ASSERT_TRUE(dialog->click("import:column:0"));
    ASSERT_TRUE(dialog->choosePopupItem("Website"));
    ASSERT_TRUE(dialog->click("import:column:1"));
    ASSERT_TRUE(dialog->choosePopupItem("User Name"));
    ASSERT_TRUE(dialog->click("import:column:2"));
    ASSERT_TRUE(dialog->choosePopupItem("Password"));
    dialog->layout();
    EXPECT_EQ(dialog->text("import:previewRow:0Title"), "https://shop.example");
    const std::string detail = dialog->text("import:previewRow:0Detail");
    EXPECT_NE(detail.find("sam"), std::string::npos);
    EXPECT_EQ(detail.find("shop secret"), std::string::npos);
    EXPECT_FALSE(dialog->showsText("shop secret"));

    ASSERT_TRUE(dialog->click("import:continue"));
    dialog->layout();
    EXPECT_EQ(dialog->text("import:additions"), "2");
    ASSERT_TRUE(dialog->click("import:group"));
    ASSERT_TRUE(dialog->choosePopupItem("Work"));
    ASSERT_TRUE(dialog->click("import:import"));
    const model::Group* work = groupNamed(session->database().root, "Work");
    ASSERT_NE(work, nullptr);
    const model::Entry* shop = titled(*work, "shop.example");
    ASSERT_NE(shop, nullptr);
    EXPECT_EQ(shop->value(model::fields::Password), "shop secret");
}

TEST_F(ImportTest, AnotherDatabaseAsksForItsPassword)
{
    startUnlocked();
    const std::string other = scratch.file("Other.kdbx");
    writeDatabase(other, {{"Servers", {{"Router", "admin", "router secret", "https://router.example", {}, {}}}},
                          {"", {{"Top", "", "top secret", "", {}, {}}}}});
    std::unique_ptr<TestDriver> dialog = importFile(other);
    ASSERT_NE(dialog, nullptr);
    ASSERT_TRUE(dialog->shows("import:password"));
    dialog->focus("import:password");
    dialog->typeText("not it");
    ASSERT_TRUE(dialog->click("import:open"));
    ASSERT_TRUE(TestDriver::waitFor([this] { return !session->isReadingDatabase(); }));
    dialog->layout();
    ASSERT_TRUE(dialog->shows("import:problem"));

    dialog->focus("import:password");
    dialog->typeText(kPassword);
    ASSERT_TRUE(dialog->click("import:open"));
    ASSERT_TRUE(TestDriver::waitFor([this] { return !session->isReadingDatabase(); }));
    dialog->layout();
    EXPECT_EQ(dialog->text("import:additions"), "2");
    EXPECT_FALSE(dialog->shows("import:passkeys"));
    ASSERT_TRUE(dialog->click("import:import"));
    const model::Group* imported = groupNamed(session->database().root, "Other");
    ASSERT_NE(imported, nullptr);
    EXPECT_NE(titled(*imported, "Top"), nullptr);
    const model::Group* servers = groupNamed(*imported, "Servers");
    ASSERT_NE(servers, nullptr);
    EXPECT_NE(titled(*servers, "Router"), nullptr);
    // Nothing to remove after a database.
    EXPECT_EQ(shell->importer()->confirmation(), nullptr);
    EXPECT_TRUE(std::filesystem::exists(other));
}

TEST_F(ImportTest, AFileThatIsNotCsvIsRefused)
{
    startUnlocked();
    const model::Database before = session->database();
    importFile(writeFile("broken.csv", "Title,Password\n\"open,quote\n"));
    EXPECT_TRUE(shell->importer()->dialog() == nullptr || !shell->importer()->dialog()->isOpen());
    importFile(writeFile("binary.csv", std::string("Title,Password\n\xff\xfe,x\n")));
    EXPECT_TRUE(shell->importer()->dialog() == nullptr || !shell->importer()->dialog()->isOpen());
    EXPECT_EQ(session->database(), before);
}

TEST_F(ImportTest, SettingsAndTheMenuStartIt)
{
    startUnlocked();
    std::unique_ptr<TestDriver> settings = openDatabaseSettings(ui::SettingsSection::ImportExport);
    ASSERT_NE(settings, nullptr);
    files.answers.push_back(std::nullopt);
    ASSERT_TRUE(settings->click("preferences:import"));
    EXPECT_EQ(files.requests.back().purpose, FileDialogs::Purpose::ImportFile);

    // Save a Copy writes a database that opens with the same password.
    const std::string copy = scratch.file("Copy");
    files.answers.push_back(copy);
    ASSERT_TRUE(settings->click("preferences:saveCopy"));
    EXPECT_EQ(files.requests.back().purpose, FileDialogs::Purpose::SaveCopy);
    ASSERT_TRUE(TestDriver::waitFor([&copy] { return std::filesystem::exists(copy + ".kdbx"); }));
    std::optional<bool> opens;
    ASSERT_TRUE(session->readDatabase(copy + ".kdbx", app::Credentials(std::string(kPassword), {}),
                                      [&opens](std::optional<app::UnlockError> error, std::optional<model::Database>) {
                                          opens = !error;
                                      }));
    ASSERT_TRUE(TestDriver::waitFor([&opens] { return opens.has_value(); }, std::chrono::seconds(20)));
    EXPECT_EQ(opens, std::optional<bool>(true));
    EXPECT_EQ(session->databasePath(), databasePath);

    files.answers.push_back(std::nullopt);
    window().importRequested.emit();
    EXPECT_EQ(files.requests.back().purpose, FileDialogs::Purpose::ImportFile);
}
