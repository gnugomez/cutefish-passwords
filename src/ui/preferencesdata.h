// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace passwords::ui {

// The keyring's page in Settings: serving other programs' secrets, and
// moving them over from the program that serves them now.
struct KeyringData
{
    bool operator==(const KeyringData&) const = default;

    enum class Status {
        Off,
        Serving,
        // Another program has the keyring's name.
        Taken,
        Failed,
    };

    struct Failure
    {
        bool operator==(const Failure&) const = default;

        std::string collection;
        std::string label;
        std::string reason;
    };

    struct Report
    {
        bool operator==(const Report&) const = default;

        size_t imported = 0;
        size_t updated = 0;
        size_t unchanged = 0;
        size_t failed = 0;
        std::vector<Failure> failures;
        // Nothing could be read; in English.
        std::string error;
    };

    bool enabled = false;
    // Apps ask before they use what another app stored.
    bool askBeforeAccess = true;
    Status status = Status::Off;
    // The group served.
    std::string group;
    // While Taken: the other program's file name, "" when unknown.
    std::string owner;
    // While Failed, in English.
    std::string error;
    // Another program's activation file is in the way.
    bool activationFileTaken = false;
    bool databaseUnlocked = false;

    bool importing = false;
    // While importing: the collection read and how far.
    std::string importCollection;
    size_t importItem = 0;
    size_t importItems = 0;
    bool hasReport = false;
    Report report;

    // To hand over from the other program, and to go back to it; empty
    // commands when it runs in no unit of the user's.
    std::vector<std::string> handOverCommands;
    std::vector<std::string> backCommands;
    // Lines of the login configuration that start a program at login.
    std::vector<std::string> loginLines;
};

// The two Settings windows: the application's, which works locked or
// not, and the open database's, which needs it unlocked.
enum class SettingsKind {
    Application,
    Database,
};

// The pages of both windows, each window's in its sidebar's order.
enum class SettingsSection {
    General,
    Files,
    Browsers,
    Keyring,
    DatabaseGeneral,
    DatabaseSecurity,
    DatabaseSync,
    DatabasePairings,
    ImportExport,
};

SettingsKind settingsKindOf(SettingsSection section);
// The first page of the kind's window.
SettingsSection firstSettingsSection(SettingsKind kind);
// The page's identifier in the preferences file; "" for none.
std::string settingsSectionId(SettingsSection section);
// The first page of the kind's window for an identifier that names none of
// its pages.
SettingsSection settingsSectionFromId(const std::string& id, SettingsKind kind = SettingsKind::Application);

// The database file as the General page describes it. What only the
// open database tells is there while it is unlocked.
struct DatabaseInfo
{
    bool operator==(const DatabaseInfo&) const = default;

    // The name saved in the database, else the file's name, and the folder
    // it is in; empty without a database.
    std::string name;
    std::string folder;
    // Unset when the file cannot be read.
    std::optional<uint64_t> sizeBytes;
    // Seconds since the epoch of the file's last change.
    std::optional<int64_t> modified;

    bool unlocked = false;
    // The name saved in the database; empty for none.
    std::string databaseName;
    // Format and encryption, by their technical names ("KDBX 4.1",
    // "ChaCha20", "Argon2id").
    std::string format;
    std::string cipher;
    std::string keyDerivation;
    uint64_t kdfMemoryBytes = 0;
    uint64_t kdfIterations = 0;
    uint32_t kdfParallelism = 0;
    size_t entries = 0;
    size_t groups = 0;
};

// The Sync page of Database Settings: the commands that carry the database
// to its other copy and back, and how the last sync went.
struct SyncData
{
    bool operator==(const SyncData&) const = default;

    enum class Status {
        Never,
        Synced,
        Syncing,
        // Running the upload alone, for a first sync.
        Uploading,
        Failed,
    };

    // Without it, no Sync section.
    bool available = false;
    // As typed; a command that was refused stays in its field, with the
    // reason in its problem.
    std::string downloadCommand;
    std::string uploadCommand;
    std::string downloadProblem;
    std::string uploadProblem;
    bool automatic = false;
    int timeoutSeconds = 30;
    Status status = Status::Never;
    // Seconds since the epoch of the last sync that got through.
    std::optional<int64_t> lastSynced;
    // While Failed: what went wrong, and the last lines the command wrote.
    std::string error;
    std::string output;
    // Both commands are set and valid; the upload command is.
    bool canSync = false;
    bool canUpload = false;
};

// Why a locked database cannot be unlocked with the system's
// authentication.
enum class QuickUnlockProblem {
    None,
    // The kernel has no keyring for this process to keep the key in.
    NoKeyring,
    // The system's authorization service is not there.
    NoAuthorization,
    // The system's rules would unlock without asking anyone.
    AsksNobody,
};

// What the Settings window shows and changes.
struct PreferencesData
{
    bool operator==(const PreferencesData&) const = default;

    std::string databasePath;
    DatabaseInfo database;
    // The desktop can show a file in its file manager.
    bool canRevealDatabase = false;
    // Of inactivity before the database locks; 0 for never.
    int lockAfterSeconds = 300;
    // When the session locks or the computer goes to sleep.
    bool lockWithScreen = true;
    // After a secret was copied; 0 for never.
    int clearClipboardSeconds = 30;
    // A locked database opens with the system's authentication until this
    // many minutes after the last unlock with its password; 0: until the
    // application quits.
    bool quickUnlock = false;
    int quickUnlockMinutes = 24 * 60;
    QuickUnlockProblem quickUnlockProblem = QuickUnlockProblem::None;
    // Other programs of the user may read the application's memory.
    bool memoryReadableByOthers = false;
    // The entry list in single-line rows.
    bool compactList = false;

    // The open database's hardware key: offered only when keys can be used
    // and the database is unlocked. Its name as shown; empty for none.
    bool hardwareKeysAvailable = false;
    bool databaseUnlocked = false;
    std::string hardwareKey;
    // What else opens it, while it is unlocked: a password, and a key file,
    // with the path remembered for it, empty when none is.
    bool hasPassword = false;
    bool hasKeyFile = false;
    std::string keyFilePath;
    // A change of its password or key file is being made.
    bool changingKey = false;
    // How its key derivation compares with the recommended figures, while
    // it is unlocked: a weak one may be strengthened.
    enum class KdfAdvice { Fine, Weak, Heavy };
    KdfAdvice kdfAdvice = KdfAdvice::Fine;

    // How saves put the file on disk: a new file replacing the old one,
    // or writing over it.
    bool writeInPlace = false;
    // Keep previous versions, and how many.
    bool backupsEnabled = true;
    int backupsToKeep = 3;
    // Where previous versions go; empty: none can be kept.
    std::string backupDirectory;
    // The folder lies inside the database's folder, which a sync client
    // may carry to every device.
    bool backupsBesideDatabase = false;
    // The desktop can show a folder in its file manager.
    bool canRevealBackups = false;

    struct Browser
    {
        bool operator==(const Browser&) const = default;

        std::string id;
        std::string name;
        // Our manifest is there, so the browser can reach the application.
        bool connected = false;
        // Another program's manifest is there, under the same name.
        bool ownedByAnother = false;
    };

    // Without it, no Browsers section.
    bool browsersAvailable = false;
    bool browserIntegration = false;
    // The browsers found on this computer.
    std::vector<Browser> browsers;
    // The extension the user installs, by its name in the stores.
    std::string extensionName;
    // Why the integration cannot listen, while switched on.
    std::string browserError;
    // Sites are matched exactly without the system's list of public suffixes.
    bool missingSuffixList = false;
    // The names the browsers were paired under, kept in the database;
    // known only while it is unlocked.
    std::vector<std::string> pairings;

    // Without it, no Keyring section.
    bool keyringAvailable = false;
    KeyringData keyring;

    // The open database's; empty while it is locked.
    SyncData sync;
};

// The choices the dialog offers, in seconds, 0 for never.
const std::vector<int>& lockAfterChoices();
const std::vector<int>& clearClipboardChoices();
// How many backups the dialog offers to keep.
const std::vector<int>& backupCountChoices();
// How long a sync command may run, in seconds.
const std::vector<int>& syncTimeoutChoices();
// How long the system's authentication unlocks, in minutes, 0 for until
// the application quits.
const std::vector<int>& quickUnlockChoices();
// The choice nearest the value; never only for 0, or a value below zero.
size_t choiceIndex(const std::vector<int>& choices, int seconds);

} // namespace passwords::ui
