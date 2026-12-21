// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "support.h"

#include "app/preferences.h"
#include "app/service.h"
#include "shell/keyringprompter.h"
#include "shell/keyringsetup.h"
#include "shell/privatefile.h"
#include "shell/services.h"
#include "shell/settingscontroller.h"
#include "shell/texts.h"
#include "ui/browserprompt.h"

#include <gtest/gtest.h>

#include <filesystem>
#include <fstream>

using namespace passwords;
using namespace passwords::shell;

TEST(ShellLogic, OnlyWebAddressesOpen)
{
    EXPECT_EQ(websiteAddress("https://example.org/a?b"), "https://example.org/a?b");
    EXPECT_EQ(websiteAddress("  HTTP://example.org "), "HTTP://example.org");
    EXPECT_EQ(websiteAddress("example.org"), "https://example.org");
    EXPECT_EQ(websiteAddress("example.org:8443/login"), "https://example.org:8443/login");
    EXPECT_EQ(websiteAddress(""), std::nullopt);
    EXPECT_EQ(websiteAddress("   "), std::nullopt);
    EXPECT_EQ(websiteAddress("file:///etc/passwd"), std::nullopt);
    EXPECT_EQ(websiteAddress("javascript:alert(1)"), std::nullopt);
    EXPECT_EQ(websiteAddress("mailto:sam@example.org"), std::nullopt);
    EXPECT_EQ(websiteAddress("ftp://example.org"), std::nullopt);
    EXPECT_EQ(websiteAddress("https://"), std::nullopt);
    EXPECT_EQ(websiteAddress("two words"), std::nullopt);
}

TEST(ShellLogic, AnotherSettingsFileIsAnotherInstance)
{
    EXPECT_EQ(instanceServiceName(""), app::Service::kName);
    const std::string a = instanceServiceName("/tmp/a/passwords.conf");
    const std::string b = instanceServiceName("/tmp/b/passwords.conf");
    EXPECT_NE(a, app::Service::kName);
    EXPECT_NE(a, b);
    EXPECT_EQ(a, instanceServiceName("/tmp/a/passwords.conf"));
    EXPECT_EQ(a.rfind(std::string(app::Service::kName) + ".Config_", 0), 0u);
}

TEST(ShellLogic, PreferencesRoundTripThroughTheDialogsData)
{
    app::test::ScratchDir scratch;
    app::Preferences preferences(scratch.file("passwords.conf"));
    ui::PreferencesData data = preferencesData(preferences);
    EXPECT_EQ(data.lockAfterSeconds, 300);
    EXPECT_EQ(data.clearClipboardSeconds, 30);
    data.lockAfterSeconds = 90;
    data.clearClipboardSeconds = 0;
    data.lockWithScreen = false;
    int changes = 0;
    auto counted = preferences.changed.connect([&changes] { ++changes; });
    applyPreferencesData(data, preferences);
    EXPECT_EQ(preferences.autoLockMinutes(), 2);
    EXPECT_EQ(preferences.clipboardClearSeconds(), 0);
    EXPECT_FALSE(preferences.lockOnScreenLock());
    EXPECT_EQ(changes, 3);
    applyPreferencesData(data, preferences);
    EXPECT_EQ(changes, 3);
}

TEST(ShellLogic, UnlockingWithTheSystemPasswordThroughTheDialogsData)
{
    app::test::ScratchDir scratch;
    app::Preferences preferences(scratch.file("passwords.conf"));
    ui::PreferencesData data = preferencesData(preferences);
    EXPECT_FALSE(data.quickUnlock);
    EXPECT_EQ(data.quickUnlockMinutes, 24 * 60);
    data.quickUnlock = true;
    data.quickUnlockMinutes = 0;
    applyPreferencesData(data, preferences);
    EXPECT_TRUE(preferences.quickUnlock());
    EXPECT_EQ(preferences.quickUnlockMinutes(), 0);

    // Unavailable, the switch shows off, and that is not a choice made.
    data = preferencesData(preferences);
    data.quickUnlockProblem = ui::QuickUnlockProblem::NoAuthorization;
    data.quickUnlock = false;
    applyPreferencesData(data, preferences);
    EXPECT_TRUE(preferences.quickUnlock());
}

TEST(ShellLogic, TheCompactListThroughTheDialogsData)
{
    app::test::ScratchDir scratch;
    app::Preferences preferences(scratch.file("passwords.conf"));
    ui::PreferencesData data = preferencesData(preferences);
    EXPECT_FALSE(data.compactList);
    data.compactList = true;
    applyPreferencesData(data, preferences);
    EXPECT_TRUE(preferences.compactList());
    EXPECT_TRUE(preferencesData(preferences).compactList);
}

TEST(ShellLogic, PrivateFilesAreTheUsersAlone)
{
    app::test::ScratchDir scratch;
    const std::string path = scratch.file("out.bin");
    app::test::writeRaw(path, "old and longer content");
    std::filesystem::permissions(path, std::filesystem::perms::all);
    ASSERT_TRUE(writePrivateFile(path, std::string("new\0bytes", 9)));
    EXPECT_EQ(app::test::contents(path), std::string("new\0bytes", 9));
    EXPECT_EQ(std::filesystem::status(path).permissions() & std::filesystem::perms::all,
              std::filesystem::perms::owner_read | std::filesystem::perms::owner_write);
    EXPECT_FALSE(writePrivateFile(scratch.file("missing/out.bin"), "x"));
}

TEST(ShellLogic, Sentences)
{
    EXPECT_EQ(copiedText("Password", true, 30), "Password copied. It will be cleared from the clipboard in 30 seconds.");
    EXPECT_EQ(copiedText("Password", true, 0), "Password copied.");
    EXPECT_EQ(copiedText("PIN", true, 1), "“PIN” copied. It will be cleared from the clipboard in 1 second.");
    EXPECT_EQ(copiedText("UserName", false, 30), "User name copied.");
    for (app::UnlockError error : {app::UnlockError::WrongKey, app::UnlockError::UnreadableFile,
                                   app::UnlockError::UnreadableKeyFile, app::UnlockError::UnsupportedFormat,
                                   app::UnlockError::Corrupted, app::UnlockError::OlderVersion})
        EXPECT_FALSE(unlockErrorText(error).empty());
    EXPECT_NE(unlockErrorText(app::UnlockError::OlderVersion).find("version 4"), std::string::npos);
}

TEST(ShellLogic, AFarHeavierCopySaysToLockAndUnlock)
{
    const std::string lockAndUnlock = "Lock the database and unlock it";
    EXPECT_NE(unlockErrorText(app::UnlockError::HeavierCopy).find(lockAndUnlock), std::string::npos);
    app::SaveFailure failure{vault::StorageError::Io, "detail", std::nullopt, {}, true};
    EXPECT_EQ(saveFailureText(failure), "Changes can’t be saved: the database file was saved elsewhere with much "
                                        "stronger key settings. Lock the database and unlock it to read them.");
    app::SyncError error;
    error.kind = app::SyncError::Kind::Unreadable;
    error.unlockError = app::UnlockError::HeavierCopy;
    EXPECT_EQ(syncErrorText(error), "The downloaded copy was saved with much stronger key settings than this database. "
                                    "Lock the database and unlock it, then sync again. Nothing was uploaded.");
    error.kind = app::SyncError::Kind::NotSaved;
    error.saveFailure = failure;
    EXPECT_NE(syncErrorText(error).find(lockAndUnlock), std::string::npos);
}

TEST(ShellLogic, TheActivationFileIsOursAloneToChange)
{
    app::test::ScratchDir scratch;
    const std::string path = activationFilePath(scratch.path(), "org.freedesktop.secrets");
    EXPECT_EQ(path, scratch.path() + "/dbus-1/services/org.freedesktop.secrets.service");
    EXPECT_EQ(activationFilePath("", "org.freedesktop.secrets"), "");
    const std::string program = "/usr/bin/cutefish-passwords";

    EXPECT_EQ(activationFileText("org.freedesktop.secrets", program, {"--background", "--config", "/my files/a.conf"}),
              "# Written by Cutefish Passwords while it keeps other apps' secrets.\n"
              "[D-BUS Service]\nName=org.freedesktop.secrets\n"
              "Exec=/usr/bin/cutefish-passwords --background --config '/my files/a.conf'\n");
    EXPECT_EQ(activationFileText("org.freedesktop.secrets", program, {"it's"}), "");

    EXPECT_EQ(activationFileState(path, program), ActivationFile::Missing);
    EXPECT_EQ(removeActivationFile(path, program), FileResult::Unchanged);
    EXPECT_EQ(installActivationFile(path, "org.freedesktop.secrets", program, {"--background"}), FileResult::Done);
    EXPECT_EQ(activationFileState(path, program), ActivationFile::Ours);
    // Another build of the same program at another path is ours too.
    EXPECT_EQ(activationFileState(path, "/opt/build/cutefish-passwords"), ActivationFile::Ours);
    EXPECT_EQ(installActivationFile(path, "org.freedesktop.secrets", program, {"--background"}), FileResult::Unchanged);
    EXPECT_EQ(std::filesystem::status(path).permissions() & std::filesystem::perms::all,
              std::filesystem::perms(0644));
    EXPECT_EQ(removeActivationFile(path, program), FileResult::Done);
    EXPECT_FALSE(std::filesystem::exists(path));
    // No temporary file is left behind.
    EXPECT_TRUE(std::filesystem::is_empty(std::filesystem::path(path).parent_path()));

    { std::ofstream(path) << "[D-BUS Service]\nName=org.freedesktop.secrets\nExec='/usr/bin/other' --start\n"; }
    EXPECT_EQ(activationFileState(path, program), ActivationFile::Another);
    EXPECT_EQ(installActivationFile(path, "org.freedesktop.secrets", program, {}), FileResult::OwnedByAnother);
    EXPECT_EQ(removeActivationFile(path, program), FileResult::OwnedByAnother);
    EXPECT_TRUE(std::filesystem::exists(path));

    // A file that only shares the program's file name is another's.
    { std::ofstream(path) << "[D-BUS Service]\nName=org.freedesktop.secrets\nExec=/opt/other/cutefish-passwords\n"; }
    EXPECT_EQ(activationFileState(path, program), ActivationFile::Another);
    // One without the first line, naming this very program, is ours.
    { std::ofstream(path) << "[D-BUS Service]\nName=org.freedesktop.secrets\nExec=/usr/bin/cutefish-passwords\n"; }
    EXPECT_EQ(activationFileState(path, program), ActivationFile::Ours);
}

TEST(ShellLogic, TheActivationFileIsNeverWrittenThroughALink)
{
    app::test::ScratchDir scratch;
    const std::string program = "/usr/bin/cutefish-passwords";
    const std::string path = activationFilePath(scratch.path(), "org.freedesktop.secrets");
    std::filesystem::create_directories(std::filesystem::path(path).parent_path());
    const std::string target = scratch.file("elsewhere.service");
    { std::ofstream(target) << activationFileText("org.freedesktop.secrets", program, {"--background"}); }
    std::filesystem::create_symlink(target, path);
    EXPECT_EQ(activationFileState(path, program), ActivationFile::Another);
    EXPECT_EQ(installActivationFile(path, "org.freedesktop.secrets", program, {}), FileResult::OwnedByAnother);
    EXPECT_EQ(removeActivationFile(path, program), FileResult::OwnedByAnother);
    EXPECT_TRUE(std::filesystem::is_symlink(path));
    EXPECT_EQ(app::test::contents(target), activationFileText("org.freedesktop.secrets", program, {"--background"}));

    // Nor into a directory that is a link.
    app::test::ScratchDir other;
    const std::string linked = activationFilePath(other.path(), "org.freedesktop.secrets");
    std::filesystem::create_directories(other.file("dbus-1"));
    std::filesystem::create_directory(other.file("real"));
    std::filesystem::create_directory_symlink(other.file("real"), other.file("dbus-1/services"));
    EXPECT_EQ(installActivationFile(linked, "org.freedesktop.secrets", program, {}), FileResult::Failed);
    EXPECT_TRUE(std::filesystem::is_empty(other.file("real")));

    // A leftover temporary file of an earlier attempt is no obstacle.
    app::test::ScratchDir third;
    const std::string fresh = activationFilePath(third.path(), "org.freedesktop.secrets");
    std::filesystem::create_directories(std::filesystem::path(fresh).parent_path());
    { std::ofstream(std::filesystem::path(fresh).parent_path() / ".~org.freedesktop.secrets.service.1.tmp") << "x"; }
    EXPECT_EQ(installActivationFile(fresh, "org.freedesktop.secrets", program, {}), FileResult::Done);
    EXPECT_EQ(activationFileState(fresh, program), ActivationFile::Ours);
}

TEST(ShellLogic, HandOverStepsNameTheUnitsOnly)
{
    EXPECT_TRUE(handOverSteps(ProviderInfo{"/usr/bin/other", {}}).commands.empty());
    EXPECT_TRUE(handOverSteps(ProviderInfo{"/usr/bin/other", {}}).backCommands.empty());
    const HandOverSteps steps = handOverSteps(ProviderInfo{"/usr/bin/other", {"other.socket", "other.service"}});
    EXPECT_EQ(steps.commands, std::vector<std::string>{"systemctl --user mask --now other.socket other.service"});
    EXPECT_EQ(steps.backCommands, (std::vector<std::string>{"systemctl --user unmask other.socket other.service",
                                                            "systemctl --user start other.socket"}));
    EXPECT_EQ(handOverSteps(ProviderInfo{"", {"other.service"}}).backCommands.back(),
              "systemctl --user start other.service");
}

TEST(ShellLogic, LoginLinesThatStartAProgram)
{
    app::test::ScratchDir scratch;
    EXPECT_TRUE(loginStartLines(scratch.file("missing")).empty());
    { std::ofstream(scratch.file("b")) << "session optional pam_x.so auto_start\n"; }
    { std::ofstream(scratch.file("a")) << "auth include login\n"
                                          "  # session optional pam_y.so auto_start\n"
                                          "session optional pam_y.so not_auto_start\n"
                                          "-session\toptional pam_y.so auto_start\n"; }
    EXPECT_EQ(loginStartLines(scratch.path()),
              (std::vector<std::string>{scratch.file("a") + ":4: -session\toptional pam_y.so auto_start",
                                        scratch.file("b") + ":1: session optional pam_x.so auto_start"}));
}

TEST(ShellLogic, ProgramsAreNamedByWhatTheUserKnows)
{
    using Kind = secrets::Program::Kind;
    EXPECT_EQ(programName({}).name, "An app");
    EXPECT_TRUE(programName({}).notes.empty());
    const ProgramName direct = programName({Kind::Executable, "/usr/bin/mail-reader", ""});
    EXPECT_EQ(direct.name, "mail-reader");
    EXPECT_EQ(direct.notes, (std::vector<std::string>{"/usr/bin/mail-reader"}));
    const ProgramName through = programName({Kind::Executable, "/usr/bin/mail-reader", "/usr/bin/lookup-tool"});
    EXPECT_EQ(through.name, "mail-reader");
    EXPECT_EQ(through.notes, (std::vector<std::string>{"/usr/bin/mail-reader", "Through /usr/bin/lookup-tool"}));
    const ProgramName script = programName({Kind::Script, "/home/sam/bin/sync.py", "/usr/bin/python3"});
    EXPECT_EQ(script.name, "sync.py");
    const ProgramName typed = programName({Kind::Terminal, "/usr/bin/term", "/usr/bin/lookup-tool"});
    EXPECT_EQ(typed.name, "lookup-tool (run from term)");
    const ProgramName service = programName({Kind::Service, "backup.service", "/usr/bin/lookup-tool"});
    EXPECT_EQ(service.name, "lookup-tool (run by backup.service)");
    EXPECT_EQ(programName({Kind::App, "org.example.Notes", ""}).name, "org.example.Notes");
    const ProgramName unknown = programName({Kind::Unknown, "", "/usr/bin/lookup-tool"});
    EXPECT_EQ(unknown.notes, (std::vector<std::string>{"Through /usr/bin/lookup-tool"}));
    // A sandbox's word for its app is shown as such.
    const ProgramName sandboxed = programName({Kind::Sandboxed, "org.example.Notes", ""});
    EXPECT_EQ(sandboxed.name, "org.example.Notes (unverified)");
    EXPECT_EQ(sandboxed.notes.size(), 1u);
    // What a program chose for its own name cannot reshape the card.
    const ProgramName odd = programName({Kind::Executable, "/tmp/mail\nreader\u202e", ""});
    EXPECT_EQ(odd.name, "mail reader");
    EXPECT_EQ(odd.notes, (std::vector<std::string>{"/tmp/mail reader"}));
}

TEST(ShellLogic, TheAccessCardSaysWhoWantsWhat)
{
    secrets::AccessRequest request;
    request.caller.program = {secrets::Program::Kind::Executable, "/usr/bin/mail-reader", ""};
    request.items = {{{}, "Mail"}};
    ui::PromptContent content = accessPromptContent(request);
    EXPECT_EQ(content.kind, ui::PromptContent::Kind::AppAccess);
    EXPECT_EQ(content.title, "mail-reader wants to use “Mail”");
    EXPECT_TRUE(content.items.empty());
    EXPECT_EQ(content.cancelText, "Deny");
    EXPECT_EQ(content.confirmText, "Allow Once");
    EXPECT_EQ(content.alternativeText, "Always Allow");

    request.purpose = secrets::AccessRequest::Purpose::Delete;
    EXPECT_EQ(accessPromptContent(request).title, "mail-reader wants to delete “Mail”");
    request.purpose = secrets::AccessRequest::Purpose::Change;
    request.items.push_back({{}, "Chat"});
    content = accessPromptContent(request);
    EXPECT_EQ(content.title, "mail-reader wants to change 2 items");
    EXPECT_EQ(content.items, (std::vector<std::string>{"Mail", "Chat"}));

    // An unknown caller can never be remembered.
    request.caller.program = {};
    content = accessPromptContent(request);
    EXPECT_EQ(content.title, "An app wants to change 2 items");
    EXPECT_TRUE(content.alternativeText.empty());
    // Nor can a unit, which any program can name itself after.
    request.caller.program = {secrets::Program::Kind::Service, "backup.service", "/usr/bin/lookup-tool"};
    EXPECT_TRUE(accessPromptContent(request).alternativeText.empty());
    // A sandboxed app can, by its app id, unverified.
    request.caller.program = {secrets::Program::Kind::Sandboxed, "org.example.Notes", ""};
    content = accessPromptContent(request);
    EXPECT_EQ(content.title, "org.example.Notes (unverified) wants to change 2 items");
    EXPECT_EQ(content.alternativeText, "Always Allow");
}

TEST(ShellLogic, TheAccessCardSaysWhatAlwaysAllowAllows)
{
    secrets::AccessRequest request;
    request.caller.program = {secrets::Program::Kind::Executable, "/usr/bin/mail-reader", ""};
    request.items = {{{}, "Mail\n\u202eevil"}};
    ui::PromptContent content = accessPromptContent(request);
    EXPECT_EQ(content.title, "mail-reader wants to use “Mail evil”");
    EXPECT_NE(content.message.find("read it from now on, not change or delete it"), std::string::npos);
    EXPECT_NE(content.message.find("can’t stop harmful software"), std::string::npos);
    request.purpose = secrets::AccessRequest::Purpose::Change;
    EXPECT_NE(accessPromptContent(request).message.find("read, change and delete it"), std::string::npos);
    request.purpose = secrets::AccessRequest::Purpose::Delete;
    request.items.push_back({{}, "Chat"});
    content = accessPromptContent(request);
    EXPECT_NE(content.message.find("read, change and delete them"), std::string::npos);
    EXPECT_EQ(content.items, (std::vector<std::string>{"Mail evil", "Chat"}));
}
