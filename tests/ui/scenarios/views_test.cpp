// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "scenarios/scenario.h"
#include "support/browserfill.h"
#include "support/sampledatabase.h"
#include "ui/changepassworddialog.h"
#include "ui/dialogs.h"
#include "ui/generatorview.h"
#include "ui/settingswindow.h"
#include "ui/sidebar.h"
#include "ui/sidebaritems.h"

#include "ui/dialog_window.h"
#include "ui/keys.h"
#include "ui/label.h"
#include "ui/menu.h"
#include "ui/text_field.h"

#include <algorithm>
#include <memory>

using namespace cutefish::ui;
using namespace passwords;
using namespace passwords::ui;
using namespace passwords::ui::testing;

namespace {

void reportFailure(const std::string& message)
{
    ADD_FAILURE() << message;
}

// The generator alone in a window, as the popup holds it.
struct GeneratorScenario
{
    explicit GeneratorScenario(GeneratorViewOptions::Kind kind = GeneratorViewOptions::Kind::Characters)
    {
        auto content = std::make_unique<GeneratorView>();
        view = content.get();
        GeneratorViewOptions options;
        options.kind = kind;
        view->setOptions(options);
        window.setContentView(std::move(content));
        window.resize(view->sizeHint());
        window.show();
        driver.setKeyboardFocus(true);
        driver.setActive(true);
        driver.layout();
        changes = view->optionsChanged.connect([this](GeneratorViewOptions options) { seen.push_back(options); });
    }

    Window window;
    GeneratorView* view;
    TestDriver driver{window, reportFailure};
    std::vector<GeneratorViewOptions> seen;
    cutefish::base::Subscription changes;
};

} // namespace

TEST(GeneratorScenario, TogglesClassesButKeepsTheLast)
{
    GeneratorScenario scenario;
    scenario.driver.click("generator:upper");
    ASSERT_EQ(scenario.seen.size(), 1u);
    EXPECT_FALSE(scenario.seen.back().upperCase);
    scenario.driver.click("generator:digits");
    scenario.driver.click("generator:symbols");
    EXPECT_EQ(scenario.seen.size(), 3u);
    EXPECT_EQ(classCount(scenario.view->options()), 1);
    // The last one stays on, and nothing is told.
    scenario.driver.click("generator:lower");
    scenario.driver.layout();
    EXPECT_EQ(scenario.seen.size(), 3u);
    EXPECT_TRUE(scenario.view->options().lowerCase);
    scenario.driver.click("generator:lookAlike");
    ASSERT_EQ(scenario.seen.size(), 4u);
    EXPECT_FALSE(scenario.seen.back().avoidLookAlike);
}

TEST(GeneratorScenario, WordsHaveTheirOwnOptions)
{
    GeneratorScenario scenario(GeneratorViewOptions::Kind::Words);
    EXPECT_FALSE(scenario.driver.shows("generator:length"));
    scenario.driver.dragSlider("generator:words", 0.5, 1);
    ASSERT_FALSE(scenario.seen.empty());
    EXPECT_EQ(scenario.seen.back().words, GeneratorViewOptions::maximumWords);
    EXPECT_EQ(scenario.driver.text("generator:wordsValue"), std::to_string(GeneratorViewOptions::maximumWords));
    scenario.driver.click("generator:separator");
    scenario.driver.typeText("+ ");
    EXPECT_EQ(scenario.seen.back().separator, "-+ ");
    const auto choose = [&](const char* name, const char* item) {
        scenario.driver.click(name);
        EXPECT_TRUE(scenario.driver.choosePopupItem(item)) << name;
        scenario.driver.layout();
    };
    choose("generator:wordList", "Short Words");
    EXPECT_EQ(scenario.seen.back().wordList, GeneratorViewOptions::WordList::Short);
    choose("generator:casing", "Random");
    EXPECT_EQ(scenario.seen.back().casing, GeneratorViewOptions::Casing::Random);
    choose("generator:hackerify", "One Word");
    EXPECT_EQ(scenario.seen.back().hackerify, GeneratorViewOptions::Hackerify::OneWord);
    choose("generator:salt", "At the End");
    EXPECT_EQ(scenario.seen.back().salt, GeneratorViewOptions::Salt::End);
    scenario.driver.click("generator:add:digits");
    scenario.driver.click("generator:add:symbols");
    EXPECT_EQ(scenario.seen.back().added, (std::set{CharacterClass::Digits, CharacterClass::Symbols}));
    scenario.driver.typeKey(key::Space);
    EXPECT_EQ(scenario.seen.back().added, std::set{CharacterClass::Digits});
}

TEST(GeneratorScenario, ChangingTheKindChangesTheOptionsShown)
{
    GeneratorScenario scenario(GeneratorViewOptions::Kind::Words);
    int resized = 0;
    scenario.view->onHeightChanged = [&] { ++resized; };
    const double words = scenario.view->heightForWidth(GeneratorView::width);
    scenario.driver.chooseSegment("generator:kind", 1);
    ASSERT_EQ(scenario.seen.size(), 1u);
    EXPECT_EQ(scenario.seen.back().kind, GeneratorViewOptions::Kind::Characters);
    EXPECT_EQ(resized, 1);
    EXPECT_LT(scenario.view->heightForWidth(GeneratorView::width), words);
    scenario.window.resize(scenario.view->sizeHint());
    scenario.driver.layout();
    EXPECT_FALSE(scenario.driver.shows("generator:words"));
    EXPECT_TRUE(scenario.driver.shows("generator:excluded"));
}

TEST(GeneratorScenario, ExcludesTheCharactersTyped)
{
    GeneratorScenario scenario;
    scenario.driver.click("generator:excluded");
    scenario.driver.typeText("{a");
    ASSERT_FALSE(scenario.seen.empty());
    EXPECT_EQ(scenario.seen.back().excluded, "{a");
    // Neither again nor one no password holds.
    const size_t told = scenario.seen.size();
    scenario.driver.typeText("a ");
    EXPECT_EQ(scenario.seen.size(), told);
    EXPECT_EQ(scenario.view->options().excluded, "{a");
}

TEST(GeneratorScenario, ControlCAsksForTheGuardedCopy)
{
    GeneratorScenario scenario;
    scenario.view->setPassword("Kq7#pX2!mW9$", 3, 131.1);
    std::vector<std::string> copied;
    auto a = scenario.view->copyRequested.connect([&](std::string password) { copied.push_back(password); });
    scenario.driver.click("generator:password");
    scenario.driver.typeKey(key::letter('c'), ControlModifier);
    EXPECT_EQ(copied, std::vector<std::string>{"Kq7#pX2!mW9$"});
}

TEST(GeneratorScenario, LengthFollowsTheSlider)
{
    GeneratorScenario scenario;
    scenario.driver.dragSlider("generator:length", 0.25, 1);
    ASSERT_FALSE(scenario.seen.empty());
    EXPECT_EQ(scenario.seen.back().length, GeneratorViewOptions::maximumLength);
    EXPECT_EQ(scenario.driver.text("generator:lengthValue"), std::to_string(GeneratorViewOptions::maximumLength));
    scenario.driver.dragSlider("generator:length", 1, 0);
    EXPECT_EQ(scenario.seen.back().length, GeneratorViewOptions::minimumLength);
}

TEST(GeneratorScenario, ShowsThePasswordAndItsStrength)
{
    GeneratorScenario scenario;
    scenario.view->setPassword("abcd", 0, 18.8);
    scenario.driver.layout();
    EXPECT_EQ(scenario.driver.text("passwordText"), "abcd");
    EXPECT_EQ(scenario.driver.text("generator:strengthLabel"), "Weak");
    EXPECT_EQ(scenario.driver.text("generator:entropy"), "4 characters, 19 bits");
    scenario.view->setPassword("Kq7#pX2!mW9$", 3, 131.1);
    scenario.driver.layout();
    EXPECT_EQ(scenario.driver.text("generator:strengthLabel"), "Strong");
    EXPECT_EQ(scenario.view->strengthLevel(), 3);
}

TEST(GeneratorScenario, ShowsEveryLineOfALongPassword)
{
    GeneratorScenario scenario(GeneratorViewOptions::Kind::Words);
    GeneratorViewOptions options = scenario.view->options();
    for (int words = GeneratorViewOptions::minimumWords; words <= GeneratorViewOptions::maximumWords; ++words) {
        options.words = words;
        scenario.view->setOptions(options);
        std::string password = "abcdefghi7\xC3\xA9";
        for (int i = 1; i < words; ++i)
            password += "-abcdefghi";
        // More than the options foresee.
        password += "-abcdefghijklmnopqrstuvwxyz-abcdefghi";
        scenario.view->setPassword(password, 3, 120);
        scenario.window.resize(scenario.view->sizeHint());
        scenario.driver.layout();
        const auto* label = dynamic_cast<const Label*>(scenario.driver.find("passwordText"));
        ASSERT_NE(label, nullptr);
        std::string shown = label->text();
        const size_t lines = size_t(std::count(shown.begin(), shown.end(), '\n')) + 1;
        std::erase(shown, '\n');
        EXPECT_EQ(shown, password);
        EXPECT_EQ(label->lineCount(), lines);
        EXPECT_FALSE(label->isElided());
        EXPECT_LE(label->geometry().bottom(), label->parent()->geometry().height + 1e-6) << words;
    }
}

TEST(GeneratorScenario, ButtonsAsk)
{
    GeneratorScenario scenario;
    scenario.view->setPassword("Kq7#pX2!mW9$", 3, 131.1);
    int regenerate = 0;
    std::vector<std::string> copied;
    std::vector<std::string> used;
    auto a = scenario.view->regenerateRequested.connect([&] { ++regenerate; });
    auto b = scenario.view->copyRequested.connect([&](std::string password) { copied.push_back(password); });
    auto c = scenario.view->usePasswordRequested.connect([&](std::string password) { used.push_back(password); });
    scenario.driver.click("generator:regenerate");
    scenario.driver.click("generator:copy");
    scenario.driver.click("generator:use");
    EXPECT_EQ(regenerate, 1);
    EXPECT_EQ(copied, std::vector<std::string>{"Kq7#pX2!mW9$"});
    EXPECT_EQ(used, std::vector<std::string>{"Kq7#pX2!mW9$"});
    scenario.view->setUseVisible(false);
    scenario.driver.layout();
    EXPECT_FALSE(scenario.driver.shows("generator:use"));
}

TEST(GeneratorScenario, OpensFromTheHeaderWithoutUse)
{
    Scenario scenario;
    showDatabase(scenario.window, sampleDatabase());
    scenario.driver.layout();
    scenario.window.openGenerator();
    ASSERT_TRUE(scenario.window.generator().isOpen());
    TestDriver popup(*scenario.window.generator().window(), reportFailure);
    popup.layout();
    EXPECT_TRUE(popup.shows("generator:copy"));
    EXPECT_FALSE(popup.shows("generator:use"));
    popup.typeKey(key::Escape);
    EXPECT_FALSE(scenario.window.generator().isOpen());
}

TEST(SettingsScenario, TellsEachChange)
{
    Scenario scenario;
    SettingsWindow settings(&scenario.window.window());
    PreferencesData data;
    data.databasePath = "/data/household.kdbx";
    settings.setData(data);
    std::vector<PreferencesData> seen;
    int change = 0;
    int created = 0;
    std::vector<SettingsSection> sections;
    SettingsContext& context = settings.context();
    auto a = context.changed.connect([&](PreferencesData changed) { seen.push_back(changed); });
    auto b = context.changeDatabaseRequested.connect([&] { ++change; });
    auto c = context.newDatabaseRequested.connect([&] { ++created; });
    auto d = settings.sectionChanged.connect([&](SettingsSection section) { sections.push_back(section); });
    settings.show();
    ASSERT_TRUE(settings.isOpen());
    ASSERT_EQ(scenario.driver.dialog(), settings.window());
    TestDriver dialog(*settings.window(), reportFailure);
    dialog.setKeyboardFocus(true);
    dialog.setActive(true);
    dialog.layout();
    // Without the browsers or the keyring, their sections aren't offered.
    EXPECT_TRUE(dialog.shows("settings:section:general"));
    EXPECT_FALSE(dialog.shows("settings:section:browsers"));
    EXPECT_FALSE(dialog.shows("settings:section:keyring"));
    EXPECT_EQ(dialog.text("settings:title"), "General");
    EXPECT_EQ(dialog.text("preferences:path"), "/data/household.kdbx");
    EXPECT_EQ(settings.title(), "Settings");
    // Locked: what it holds isn't known, nor can it be changed.
    EXPECT_FALSE(dialog.shows("preferences:cipher"));
    ASSERT_TRUE(dialog.shows("preferences:databaseSettings"));
    EXPECT_FALSE(dialog.find("preferences:databaseSettings")->isEnabled());
    EXPECT_EQ(dialog.text("preferences:databaseSettingsDetail"),
              "Unlock the database to change its name, password and key file.");
    EXPECT_EQ(dialog.text("preferences:lockAfter"), "5 minutes");
    EXPECT_EQ(dialog.text("preferences:clearClipboard"), "30 seconds");

    dialog.click("preferences:lockWithScreen");
    ASSERT_EQ(seen.size(), 1u);
    EXPECT_FALSE(seen.back().lockWithScreen);
    EXPECT_EQ(seen.back().databasePath, "/data/household.kdbx");

    dialog.click("preferences:lockWithScreen");
    ASSERT_EQ(seen.size(), 2u);
    EXPECT_TRUE(seen.back().lockWithScreen);

    dialog.click("preferences:lockAfter");
    EXPECT_TRUE(dialog.choosePopupItem("15 minutes"));
    ASSERT_EQ(seen.size(), 3u);
    EXPECT_EQ(seen.back().lockAfterSeconds, 900);

    // Below the Locking card's long explanations.
    dialog.scroll("page:general", {.deltaY = 200});
    dialog.layout();
    dialog.click("preferences:clearClipboard");
    EXPECT_TRUE(dialog.choosePopupItem("Never"));
    ASSERT_EQ(seen.size(), 4u);
    EXPECT_EQ(seen.back().clearClipboardSeconds, 0);
    EXPECT_EQ(settings.data(), seen.back());

    // Unlocked, the database's own settings open from here.
    int databaseSettings = 0;
    auto e = context.databaseSettingsRequested.connect([&] { ++databaseSettings; });
    PreferencesData unlocked = settings.data();
    unlocked.databaseUnlocked = true;
    settings.setData(unlocked);
    dialog.scroll("page:general", {.deltaY = -200});
    dialog.layout();
    EXPECT_TRUE(dialog.click("preferences:databaseSettings"));
    EXPECT_EQ(databaseSettings, 1);
    data = settings.data();
    data.databaseUnlocked = false;
    settings.setData(data);

    ASSERT_TRUE(dialog.click("settings:section:files"));
    dialog.layout();
    EXPECT_EQ(sections, std::vector<SettingsSection>{SettingsSection::Files});
    EXPECT_EQ(dialog.text("settings:title"), "Files");
    EXPECT_FALSE(dialog.shows("preferences:path"));
    // The database's own sections are in the other window.
    EXPECT_FALSE(dialog.shows("settings:section:database-security"));
    EXPECT_FALSE(dialog.shows("settings:section:import"));

    // The keyboard moves through the sections.
    dialog.focus("settings:sidebar");
    dialog.typeKey(key::Up);
    dialog.layout();
    EXPECT_EQ(settings.section(), SettingsSection::General);
    // Opening another database comes last.
    dialog.scroll("page:general", {.deltaY = 2000});
    dialog.layout();
    dialog.click("preferences:change");
    EXPECT_EQ(change, 1);
    dialog.click("preferences:newDatabase");
    EXPECT_EQ(created, 1);

    // A new path while shown.
    data = settings.data();
    data.databasePath = "/data/other.kdbx";
    settings.setData(data);
    dialog.layout();
    EXPECT_EQ(dialog.text("preferences:path"), "/data/other.kdbx");
    EXPECT_EQ(seen.size(), 4u);

    dialog.typeKey(key::Escape);
    EXPECT_FALSE(settings.isOpen());
}

// A section's own pages go back with Escape before the window closes.
TEST(SettingsScenario, EscapeGoesBackBeforeClosing)
{
    Scenario scenario;
    SettingsWindow settings(&scenario.window.window());
    PreferencesData data;
    data.keyringAvailable = true;
    data.keyring.group = "Keyring";
    data.keyring.status = KeyringData::Status::Taken;
    data.keyring.hasReport = true;
    settings.setData(data);
    settings.show();
    TestDriver dialog(*settings.window(), reportFailure);
    dialog.setKeyboardFocus(true);
    dialog.setActive(true);
    ASSERT_TRUE(dialog.click("settings:section:keyring"));
    dialog.layout();
    EXPECT_FALSE(dialog.shows("settings:back"));
    ASSERT_TRUE(dialog.click("keyring:handOver"));
    dialog.layout();
    EXPECT_EQ(dialog.text("settings:title"), "Hand Over");
    EXPECT_TRUE(dialog.shows("settings:back"));
    dialog.typeKey(key::Escape);
    dialog.layout();
    EXPECT_TRUE(settings.isOpen());
    EXPECT_EQ(dialog.text("settings:title"), "Keyring");
    ASSERT_TRUE(dialog.click("keyring:report"));
    dialog.layout();
    ASSERT_TRUE(dialog.click("settings:back"));
    dialog.layout();
    EXPECT_FALSE(dialog.shows("settings:back"));

    // The keyring going away leaves its section.
    data.keyringAvailable = false;
    settings.setData(data);
    dialog.layout();
    EXPECT_EQ(settings.section(), SettingsSection::General);
    EXPECT_FALSE(dialog.shows("settings:section:keyring"));
    dialog.typeKey(key::Escape);
    EXPECT_FALSE(settings.isOpen());
}

namespace {

PreferencesData unlockedDatabase()
{
    PreferencesData data;
    data.databasePath = "/data/household.kdbx";
    data.databaseUnlocked = true;
    data.browsersAvailable = true;
    data.hasPassword = true;
    data.database.name = "Household";
    data.database.databaseName = "Household";
    data.database.unlocked = true;
    data.database.format = "KDBX 4.1";
    data.database.cipher = "AES-256";
    data.database.keyDerivation = "Argon2id";
    data.database.kdfIterations = 2;
    data.database.kdfMemoryBytes = 64u << 20;
    data.database.entries = 3;
    data.database.groups = 1;
    data.pairings = {"Laptop"};
    return data;
}

} // namespace

TEST(SettingsScenario, TheDatabaseWindowHasItsOwnSections)
{
    Scenario scenario;
    SettingsWindow settings(&scenario.window.window(), SettingsKind::Database);
    settings.setData(unlockedDatabase());
    std::vector<std::string> names;
    int password = 0;
    std::vector<KeyFileAction> keyFiles;
    std::vector<std::string> forgotten;
    SettingsContext& context = settings.context();
    auto a = context.renameDatabaseRequested.connect([&](std::string name) { names.push_back(name); });
    auto b = context.changePasswordRequested.connect([&] { ++password; });
    auto c = context.keyFileRequested.connect([&](KeyFileAction action) { keyFiles.push_back(action); });
    auto d = context.forgetPairingRequested.connect([&](std::string name) { forgotten.push_back(name); });
    settings.show();
    TestDriver dialog(*settings.window(), reportFailure);
    dialog.setKeyboardFocus(true);
    dialog.setActive(true);
    dialog.layout();
    EXPECT_EQ(settings.title(), "Household — Database Settings");
    EXPECT_EQ(dialog.text("settings:caption"), "Household");
    EXPECT_EQ(settings.sections(),
              (std::vector<SettingsSection>{SettingsSection::DatabaseGeneral, SettingsSection::DatabaseSecurity,
                                            SettingsSection::DatabasePairings, SettingsSection::ImportExport}));
    EXPECT_FALSE(dialog.shows("settings:section:files"));
    EXPECT_FALSE(dialog.shows("settings:section:keyring"));

    // General: the name is the file's, edited in place; a blank one is not taken.
    EXPECT_EQ(dialog.text("preferences:databaseNameField"), "Household");
    EXPECT_EQ(dialog.text("preferences:file"), "/data/household.kdbx");
    EXPECT_EQ(dialog.text("preferences:cipher"), "AES-256");
    EXPECT_EQ(dialog.text("preferences:kdf"), "Argon2id, 64 MiB, 2 passes");
    EXPECT_EQ(dialog.text("preferences:contents"), "3 items in 1 group");
    ASSERT_TRUE(dialog.focus("preferences:databaseNameField"));
    dialog.typeKey(key::letter('a'), ControlModifier);
    dialog.typeText("  Family  ");
    dialog.typeKey(key::Return);
    EXPECT_EQ(names, std::vector<std::string>{"Family"});
    dialog.typeKey(key::letter('a'), ControlModifier);
    dialog.typeKey(key::BackSpace);
    dialog.typeKey(key::Return);
    EXPECT_EQ(names.size(), 1u);
    EXPECT_EQ(dialog.text("preferences:databaseNameField"), "Household");

    // Security: the password, the key file and what losing it means.
    ASSERT_TRUE(dialog.click("settings:section:database-security"));
    dialog.layout();
    EXPECT_EQ(dialog.text("settings:title"), "Security");
    EXPECT_EQ(dialog.text("preferences:password"), "In use");
    EXPECT_EQ(dialog.text("preferences:keyFile"), "None");
    EXPECT_TRUE(dialog.click("preferences:changePassword"));
    EXPECT_EQ(password, 1);
    ASSERT_TRUE(dialog.click("preferences:changeKeyFile"));
    EXPECT_TRUE(dialog.choosePopupItem("Create a New Key File…"));
    EXPECT_EQ(keyFiles, std::vector<KeyFileAction>{KeyFileAction::Create});

    PreferencesData data = unlockedDatabase();
    data.hasKeyFile = true;
    data.keyFilePath = "/data/household.keyx";
    settings.setData(data);
    dialog.layout();
    EXPECT_EQ(dialog.text("preferences:keyFile"), "/data/household.keyx");
    EXPECT_NE(dialog.text("preferences:keyFileNote").find("can’t be opened ever again"), std::string::npos);
    ASSERT_TRUE(dialog.click("preferences:changeKeyFile"));
    EXPECT_TRUE(dialog.choosePopupItem("Remove the Key File…"));
    EXPECT_EQ(keyFiles.back(), KeyFileAction::Remove);
    // Without a password, the file can't go.
    data.hasPassword = false;
    settings.setData(data);
    dialog.layout();
    ASSERT_TRUE(dialog.click("preferences:changeKeyFile"));
    EXPECT_TRUE(dialog.choosePopupItem("Remove the Key File…"));
    EXPECT_EQ(keyFiles.size(), 2u);
    dialog.typeKey(key::Escape);
    // While a change is made, nothing else starts.
    data.changingKey = true;
    settings.setData(data);
    dialog.layout();
    EXPECT_FALSE(dialog.find("preferences:changePassword")->isEnabled());
    EXPECT_FALSE(dialog.find("preferences:changeKeyFile")->isEnabled());

    // Browsers: the pairings, each removed alone.
    settings.setData(unlockedDatabase());
    ASSERT_TRUE(dialog.click("settings:section:database-browsers"));
    dialog.layout();
    EXPECT_FALSE(dialog.shows("preferences:noPairings"));
    EXPECT_TRUE(dialog.click("preferences:pairing:Laptop"));
    EXPECT_EQ(forgotten, std::vector<std::string>{"Laptop"});
    data = unlockedDatabase();
    data.pairings.clear();
    settings.setData(data);
    dialog.layout();
    EXPECT_TRUE(dialog.shows("preferences:noPairings"));
    EXPECT_FALSE(dialog.shows("preferences:pairing:Laptop"));

    dialog.typeKey(key::Escape);
    EXPECT_FALSE(settings.isOpen());
}

TEST(DialogScenario, ChangePasswordAsksForTheSamePasswordTwice)
{
    Scenario scenario;
    ChangePasswordDialog dialog(&scenario.window.window(), {});
    dialog.strengthOf = [](const std::string& password) { return password.size() > 10 ? 3 : 0; };
    std::vector<std::pair<std::string, std::string>> accepted;
    int rejected = 0;
    auto a = dialog.accepted.connect(
        [&](std::string current, std::string password) { accepted.emplace_back(current, password); });
    auto b = dialog.rejected.connect([&] { ++rejected; });
    dialog.show();
    ASSERT_TRUE(dialog.isOpen());
    TestDriver driver(*dialog.window(), reportFailure);
    driver.setKeyboardFocus(true);
    driver.setActive(true);
    driver.layout();
    EXPECT_TRUE(driver.hasFocus("changePassword:current"));
    // Nothing typed: an empty password is not taken.
    EXPECT_FALSE(driver.find("changePassword:change")->isEnabled());

    driver.typeText("old one");
    driver.typeKey(key::Return);
    EXPECT_TRUE(driver.hasFocus("changePassword:password"));
    driver.typeText("correct horse");
    driver.layout();
    EXPECT_EQ(driver.text("changePassword:strengthLabel"), "Strong");
    driver.typeKey(key::Return);
    driver.typeText("correct hors");
    driver.layout();
    EXPECT_EQ(driver.text("changePassword:problem"), "The passwords are not the same.");
    EXPECT_FALSE(driver.find("changePassword:change")->isEnabled());
    driver.typeKey(key::Return);
    EXPECT_TRUE(accepted.empty());
    driver.typeText("e");
    driver.layout();
    EXPECT_FALSE(driver.shows("changePassword:problem"));
    driver.typeKey(key::Return);
    ASSERT_EQ(accepted.size(), 1u);
    EXPECT_EQ(accepted.back(), std::make_pair(std::string("old one"), std::string("correct horse")));

    // The caller's problem shows until the next change.
    dialog.showProblem("This is not the password the database opens with now.", true);
    driver.layout();
    EXPECT_EQ(driver.text("changePassword:problem"), "This is not the password the database opens with now.");
    EXPECT_TRUE(driver.hasFocus("changePassword:current"));
    driver.typeText("x");
    driver.layout();
    EXPECT_FALSE(driver.shows("changePassword:problem"));

    // Shown as typed, then hidden again.
    ASSERT_TRUE(driver.click("changePassword:reveal"));
    EXPECT_EQ(driver.find<TextField>("changePassword:password")->echoMode(), TextField::EchoMode::Normal);
    ASSERT_TRUE(driver.click("changePassword:reveal"));
    EXPECT_EQ(driver.find<TextField>("changePassword:password")->echoMode(), TextField::EchoMode::Password);

    // Busy, it can't be left.
    dialog.setBusy(true);
    driver.typeKey(key::Escape);
    EXPECT_TRUE(dialog.isOpen());
    dialog.setBusy(false);
    driver.typeKey(key::Escape);
    EXPECT_FALSE(dialog.isOpen());
    EXPECT_EQ(rejected, 1);
}

TEST(DialogScenario, ChangePasswordMayLeaveItEmptyBesideAKeyFile)
{
    Scenario scenario;
    ChangePasswordDialog dialog(&scenario.window.window(), {.asksCurrent = false, .allowsEmpty = true});
    std::vector<std::string> passwords;
    auto a = dialog.accepted.connect([&](std::string, std::string password) { passwords.push_back(password); });
    dialog.show();
    TestDriver driver(*dialog.window(), reportFailure);
    driver.setKeyboardFocus(true);
    driver.setActive(true);
    driver.layout();
    EXPECT_FALSE(driver.shows("changePassword:current"));
    EXPECT_TRUE(driver.hasFocus("changePassword:password"));
    EXPECT_TRUE(driver.find("changePassword:change")->isEnabled());
    ASSERT_TRUE(driver.click("changePassword:change"));
    EXPECT_EQ(passwords, std::vector<std::string>{""});
}

TEST(DialogScenario, NewGroupTakesATrimmedName)
{
    Scenario scenario;
    GroupNameDialog group(&scenario.window.window(), GroupNameDialog::Mode::New, {}, "Finance");
    std::vector<std::string> names;
    int rejected = 0;
    auto a = group.accepted.connect([&](std::string name) { names.push_back(name); });
    auto b = group.rejected.connect([&] { ++rejected; });
    group.show();
    ASSERT_TRUE(group.isOpen());
    TestDriver dialog(*group.window(), reportFailure);
    dialog.setKeyboardFocus(true);
    dialog.setActive(true);
    dialog.layout();
    EXPECT_TRUE(dialog.hasFocus("group:name"));
    EXPECT_EQ(dialog.text("group:accept"), "Create");
    EXPECT_TRUE(dialog.showsText("Inside “Finance”"));
    // Blank: not taken.
    dialog.typeText("   ");
    dialog.typeKey(key::Return);
    EXPECT_TRUE(group.isOpen());
    EXPECT_TRUE(names.empty());
    dialog.typeText("Taxes ");
    dialog.typeKey(key::Return);
    EXPECT_FALSE(group.isOpen());
    EXPECT_EQ(names, std::vector<std::string>{"Taxes"});
    EXPECT_EQ(rejected, 0);
}

TEST(DialogScenario, RenameStartsFromTheNameAndCancels)
{
    Scenario scenario;
    GroupNameDialog group(&scenario.window.window(), GroupNameDialog::Mode::Rename, "Servers");
    int accepted = 0;
    int rejected = 0;
    auto a = group.accepted.connect([&](std::string) { ++accepted; });
    auto b = group.rejected.connect([&] { ++rejected; });
    group.show();
    TestDriver dialog(*group.window(), reportFailure);
    dialog.setKeyboardFocus(true);
    dialog.setActive(true);
    dialog.layout();
    EXPECT_EQ(dialog.text("group:name"), "Servers");
    EXPECT_EQ(dialog.text("group:accept"), "Rename");
    EXPECT_FALSE(dialog.shows("group:place"));
    dialog.typeKey(key::Escape);
    EXPECT_FALSE(group.isOpen());
    EXPECT_EQ(rejected, 1);

    group.show();
    TestDriver again(*group.window(), reportFailure);
    again.layout();
    again.click("group:cancel");
    EXPECT_EQ(rejected, 2);
    EXPECT_EQ(accepted, 0);
}

TEST(DialogScenario, ConfirmationsAreDestructive)
{
    Scenario scenario;
    int deleted = 0;
    auto confirm = deleteEntryConfirmation(&scenario.window.window(), "Old Forum");
    confirm->onAccepted = [&] { ++deleted; };
    confirm->show();
    ASSERT_NE(scenario.driver.dialog(), nullptr);
    TestDriver alert(*scenario.driver.dialog(), reportFailure);
    alert.layout();
    EXPECT_TRUE(alert.showsText("Delete “Old Forum” Permanently?"));
    alert.typeKey(key::Escape);
    EXPECT_EQ(deleted, 0);
    EXPECT_TRUE(TestDriver::waitFor([&] { return scenario.driver.dialog() == nullptr; }));

    auto empty = emptyRecentlyDeletedConfirmation(&scenario.window.window(), 3);
    empty->onAccepted = [&] { ++deleted; };
    empty->show();
    ASSERT_NE(scenario.driver.dialog(), nullptr);
    TestDriver second(*scenario.driver.dialog(), reportFailure);
    second.layout();
    EXPECT_TRUE(second.showsText("Delete All Items Permanently?"));
    EXPECT_TRUE(second.clickText("Delete All"));
    EXPECT_EQ(deleted, 1);
    EXPECT_TRUE(TestDriver::waitFor([&] { return scenario.driver.dialog() == nullptr; }));

    // Deleting from the editor says where the password goes.
    auto password = deletePasswordConfirmation(&scenario.window.window(), "Old Forum", true);
    password->onAccepted = [&] { ++deleted; };
    password->show();
    ASSERT_NE(scenario.driver.dialog(), nullptr);
    TestDriver third(*scenario.driver.dialog(), reportFailure);
    third.layout();
    EXPECT_TRUE(third.showsText("Delete “Old Forum”?"));
    EXPECT_TRUE(third.showsText("You can recover it from Deleted."));
    EXPECT_TRUE(third.clickText("Delete Password"));
    EXPECT_EQ(deleted, 2);
}

TEST(MenuScenario, EntryMenuOffersWhatTheEntryHas)
{
    Scenario scenario;
    std::vector<std::string> done;
    EntryMenuOptions options;
    options.hasPassword = true;
    options.copyPassword = [&] { done.push_back("password"); };
    options.copyUserName = [&] { done.push_back("user"); };
    options.edit = [&] { done.push_back("edit"); };
    options.moveToRecentlyDeleted = [&] { done.push_back("delete"); };
    auto menu = entryContextMenu(options);
    menu->popupAt(&scenario.window.window(), {300, 100});
    // No user name: the item does nothing.
    EXPECT_TRUE(scenario.driver.choosePopupItem("Copy User Name"));
    EXPECT_TRUE(done.empty());
    menu->popupAt(&scenario.window.window(), {300, 100});
    EXPECT_TRUE(scenario.driver.choosePopupItem("Copy Password"));
    menu->popupAt(&scenario.window.window(), {300, 100});
    EXPECT_TRUE(scenario.driver.choosePopupItem("Delete Password"));
    EXPECT_EQ(done, (std::vector<std::string>{"password", "delete"}));
    menu->close();

    EntryMenuOptions bin;
    bin.inRecentlyDeleted = true;
    bin.putBack = [&] { done.push_back("back"); };
    bin.deletePermanently = [&] { done.push_back("gone"); };
    auto binMenu = entryContextMenu(bin);
    binMenu->popupAt(&scenario.window.window(), {300, 100});
    EXPECT_TRUE(scenario.driver.choosePopupItem("Recover"));
    binMenu->popupAt(&scenario.window.window(), {300, 100});
    EXPECT_TRUE(scenario.driver.choosePopupItem("Delete Permanently…"));
    EXPECT_EQ(done, (std::vector<std::string>{"password", "delete", "back", "gone"}));
}

TEST(MenuScenario, SidebarAsksForAGroupMenu)
{
    Scenario scenario;
    showDatabase(scenario.window, sampleDatabase());
    scenario.driver.layout();
    std::vector<std::string> ids;
    auto subscription = scenario.window.sidebar().contextMenuRequested.connect(
        [&](std::string id, PointF) { ids.push_back(id); });
    const std::string work = groupItemId(uuidOf(0x10005));
    scenario.driver.click("sidebar:" + work, MouseButton::Right);
    EXPECT_EQ(ids, std::vector<std::string>{work});
    // It does not select.
    EXPECT_EQ(scenario.window.sidebar().current(), "all");

    std::vector<std::string> done;
    GroupMenuOptions options;
    options.canDelete = false;
    options.newGroup = [&] { done.push_back("new"); };
    options.rename = [&] { done.push_back("rename"); };
    options.remove = [&] { done.push_back("remove"); };
    auto menu = groupContextMenu(options);
    menu->popupAt(&scenario.window.window(), {40, 200});
    EXPECT_TRUE(scenario.driver.choosePopupItem("Delete…"));
    menu->popupAt(&scenario.window.window(), {40, 200});
    EXPECT_TRUE(scenario.driver.choosePopupItem("Rename…"));
    EXPECT_EQ(done, std::vector<std::string>{"rename"});
}
