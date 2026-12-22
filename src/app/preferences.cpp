// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "app/preferences.h"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <charconv>
#include <filesystem>
#include <system_error>

namespace passwords::app {

bool makePreferencesPrivate(const std::string& path)
{
    const std::filesystem::path file(path);
    std::error_code error;
    if (file.has_parent_path())
        std::filesystem::create_directories(file.parent_path(), error);
    // Through a link, as the saves are: the file it ends at is the one read.
    const int fd = ::open(path.c_str(), O_RDONLY | O_CREAT | O_CLOEXEC, 0600);
    if (fd < 0)
        return false;
    struct stat status{};
    bool ok = ::fstat(fd, &status) == 0;
    if (ok && (status.st_mode & 077))
        ok = ::fchmod(fd, status.st_mode & 07700) == 0;
    ::close(fd);
    return ok;
}

static constexpr const char* kDatabasePath = "Database/path";
static constexpr const char* kAutoLockMinutes = "Security/autoLockMinutes";
static constexpr const char* kLockOnScreenLock = "Security/lockOnScreenLock";
static constexpr const char* kClipboardClearSeconds = "Security/clipboardClearSeconds";
static constexpr const char* kQuickUnlock = "Security/quickUnlock";
static constexpr const char* kQuickUnlockMinutes = "Security/quickUnlockMinutes";
static constexpr const char* kLastSidebarItem = "Interface/lastSidebarItem";
static constexpr const char* kColumnWidths = "Interface/columnWidths";
static constexpr const char* kSortOrder = "Interface/sortOrder";
static constexpr const char* kGeneratorOptions = "Interface/generatorOptions";
static constexpr const char* kCompactList = "Appearance/compactList";
static constexpr const char* kListWidth = "Appearance/listWidth";
static constexpr const char* kCompactListWidth = "Appearance/compactListWidth";
// Wider than any screen; a larger number in the file is taken as this.
static constexpr int kMaxListWidth = 10000;
static constexpr const char* kSettingsSection = "Interface/settingsSection";
static constexpr const char* kDatabaseSettingsSection = "Interface/databaseSettingsSection";
static constexpr const char* kBrowserIntegration = "Browser/enabled";
static constexpr const char* kKeyring = "Keyring/enabled";
static constexpr const char* kKeyringAsks = "Keyring/askBeforeAccess";
static constexpr const char* kBrowserManifests = "Browser/manifests";
static constexpr const char* kWriteInPlace = "Files/writeInPlace";
static constexpr const char* kBackupsEnabled = "Files/backups";
static constexpr const char* kBackupsToKeep = "Files/backupsToKeep";
static constexpr const char* kBackupDirectory = "Files/backupDirectory";
static constexpr int kDefaultBackupsToKeep = 3;
static constexpr int kMaxBackupsToKeep = 100;
static constexpr const char* kKeyFilesGroup = "KeyFiles/";
static constexpr const char* kHardwareKeysGroup = "HardwareKeys/";
static constexpr const char* kSyncDownloadGroup = "SyncDownload/";
static constexpr const char* kSyncUploadGroup = "SyncUpload/";
static constexpr const char* kSyncAutomaticGroup = "SyncAutomatic/";
static constexpr const char* kSyncTimeoutGroup = "SyncTimeout/";
static constexpr const char* kSyncTimeGroup = "SyncLastTime/";
static constexpr const char* kSyncDigestGroup = "SyncLastDigest/";
static constexpr int kMaxSyncTimeoutSeconds = 60 * 60;

// Database paths hold slashes, which the settings file reads as groups:
// the key is the path's bytes in hexadecimal.
static std::string databaseKey(const char* group, const std::string& databasePath)
{
    static constexpr char digits[] = "0123456789abcdef";
    std::string key = group;
    for (const char byte : databasePath) {
        key.push_back(digits[uint8_t(byte) >> 4]);
        key.push_back(digits[uint8_t(byte) & 0x0F]);
    }
    return key;
}

static std::string keyFileKey(const std::string& databasePath)
{
    return databaseKey(kKeyFilesGroup, databasePath);
}

Preferences::Preferences(std::string path)
    : m_settings(std::move(path))
{
}

Preferences::~Preferences() = default;

void Preferences::store(const std::string& key, const std::string& value)
{
    if (m_settings.contains(key) && m_settings.stringValue(key) == value)
        return;
    m_settings.setValue(key, value);
    m_settings.sync();
    changed.emit();
}

void Preferences::storeInt(const std::string& key, int value)
{
    if (m_settings.contains(key) && m_settings.intValue(key) == value)
        return;
    m_settings.setValue(key, value);
    m_settings.sync();
    changed.emit();
}

void Preferences::storeBool(const std::string& key, bool value)
{
    if (m_settings.contains(key) && m_settings.boolValue(key) == value)
        return;
    m_settings.setValue(key, value);
    m_settings.sync();
    changed.emit();
}

void Preferences::storeAll(const std::vector<std::pair<std::string, std::optional<std::string>>>& values)
{
    bool any = false;
    for (const auto& [key, value] : values) {
        if (!value) {
            if (m_settings.contains(key)) {
                m_settings.remove(key);
                any = true;
            }
            continue;
        }
        if (m_settings.contains(key) && m_settings.stringValue(key) == *value)
            continue;
        m_settings.setValue(key, *value);
        any = true;
    }
    if (!any)
        return;
    m_settings.sync();
    changed.emit();
}

std::string Preferences::databasePath() const
{
    return m_settings.stringValue(kDatabasePath);
}

void Preferences::setDatabasePath(const std::string& path)
{
    store(kDatabasePath, path);
}

int Preferences::autoLockMinutes() const
{
    return int(std::max<int64_t>(0, m_settings.intValue(kAutoLockMinutes, kDefaultAutoLockMinutes)));
}

void Preferences::setAutoLockMinutes(int minutes)
{
    storeInt(kAutoLockMinutes, std::max(0, minutes));
}

bool Preferences::lockOnScreenLock() const
{
    return m_settings.boolValue(kLockOnScreenLock, true);
}

void Preferences::setLockOnScreenLock(bool enabled)
{
    storeBool(kLockOnScreenLock, enabled);
}

int Preferences::clipboardClearSeconds() const
{
    return int(std::max<int64_t>(0, m_settings.intValue(kClipboardClearSeconds, kDefaultClipboardClearSeconds)));
}

void Preferences::setClipboardClearSeconds(int seconds)
{
    storeInt(kClipboardClearSeconds, std::max(0, seconds));
}

bool Preferences::quickUnlock() const
{
    return m_settings.boolValue(kQuickUnlock, false);
}

void Preferences::setQuickUnlock(bool enabled)
{
    storeBool(kQuickUnlock, enabled);
}

const std::vector<int>& Preferences::quickUnlockChoices()
{
    static const std::vector<int> choices = {60, 4 * 60, 24 * 60, 7 * 24 * 60, 0};
    return choices;
}

int Preferences::quickUnlockMinutes() const
{
    const int64_t minutes = m_settings.intValue(kQuickUnlockMinutes, kDefaultQuickUnlockMinutes);
    const std::vector<int>& choices = quickUnlockChoices();
    return std::ranges::find(choices, minutes) != choices.end() ? int(minutes) : kDefaultQuickUnlockMinutes;
}

void Preferences::setQuickUnlockMinutes(int minutes)
{
    const std::vector<int>& choices = quickUnlockChoices();
    storeInt(kQuickUnlockMinutes, std::ranges::find(choices, minutes) != choices.end() ? minutes
                                                                                      : kDefaultQuickUnlockMinutes);
}

std::string Preferences::settingsSection() const
{
    return m_settings.stringValue(kSettingsSection);
}

void Preferences::setSettingsSection(const std::string& section)
{
    store(kSettingsSection, section);
}

std::string Preferences::databaseSettingsSection() const
{
    return m_settings.stringValue(kDatabaseSettingsSection);
}

void Preferences::setDatabaseSettingsSection(const std::string& section)
{
    store(kDatabaseSettingsSection, section);
}

std::string Preferences::lastSidebarItem() const
{
    return m_settings.stringValue(kLastSidebarItem);
}

void Preferences::setLastSidebarItem(const std::string& item)
{
    store(kLastSidebarItem, item);
}

std::vector<int> Preferences::columnWidths() const
{
    std::vector<int> widths;
    for (const std::string& text : m_settings.stringListValue(kColumnWidths)) {
        int width = 0;
        const auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), width);
        if (error != std::errc() || end != text.data() + text.size() || width <= 0)
            return {};
        widths.push_back(width);
    }
    return widths;
}

void Preferences::setColumnWidths(const std::vector<int>& widths)
{
    if (columnWidths() == widths && m_settings.contains(kColumnWidths))
        return;
    std::vector<std::string> texts;
    for (const int width : widths)
        texts.push_back(std::to_string(width));
    m_settings.setValue(kColumnWidths, texts);
    m_settings.sync();
    changed.emit();
}

std::string Preferences::sortOrder() const
{
    return m_settings.stringValue(kSortOrder);
}

void Preferences::setSortOrder(const std::string& order)
{
    store(kSortOrder, order);
}

std::string Preferences::generatorOptions() const
{
    return m_settings.stringValue(kGeneratorOptions);
}

void Preferences::setGeneratorOptions(const std::string& options)
{
    store(kGeneratorOptions, options);
}

bool Preferences::compactList() const
{
    return m_settings.boolValue(kCompactList, false);
}

void Preferences::setCompactList(bool compact)
{
    storeBool(kCompactList, compact);
}

int Preferences::listWidth() const
{
    if (!m_settings.contains(kListWidth)) {
        // Before it had a key of its own, the list's width followed the
        // sidebar's in the column widths.
        const std::vector<int> widths = columnWidths();
        return widths.size() == 2 ? widths[1] : 0;
    }
    return int(std::clamp<int64_t>(m_settings.intValue(kListWidth, 0), 0, kMaxListWidth));
}

void Preferences::setListWidth(int width)
{
    storeInt(kListWidth, std::clamp(width, 0, kMaxListWidth));
}

int Preferences::compactListWidth() const
{
    return int(std::clamp<int64_t>(m_settings.intValue(kCompactListWidth, 0), 0, kMaxListWidth));
}

void Preferences::setCompactListWidth(int width)
{
    storeInt(kCompactListWidth, std::clamp(width, 0, kMaxListWidth));
}

bool Preferences::browserIntegration() const
{
    return m_settings.boolValue(kBrowserIntegration, false);
}

void Preferences::setBrowserIntegration(bool enabled)
{
    storeBool(kBrowserIntegration, enabled);
}

bool Preferences::keyring() const
{
    return m_settings.boolValue(kKeyring, false);
}

void Preferences::setKeyring(bool enabled)
{
    storeBool(kKeyring, enabled);
}

bool Preferences::keyringAsksBeforeAccess() const
{
    return m_settings.boolValue(kKeyringAsks, true);
}

void Preferences::setKeyringAsksBeforeAccess(bool ask)
{
    storeBool(kKeyringAsks, ask);
}

std::vector<std::string> Preferences::browserManifests() const
{
    return m_settings.stringListValue(kBrowserManifests);
}

void Preferences::setBrowserManifests(std::vector<std::string> browsers)
{
    std::sort(browsers.begin(), browsers.end());
    browsers.erase(std::unique(browsers.begin(), browsers.end()), browsers.end());
    if (m_settings.contains(kBrowserManifests) && browserManifests() == browsers)
        return;
    m_settings.setValue(kBrowserManifests, browsers);
    m_settings.sync();
    changed.emit();
}

bool Preferences::writeInPlace() const
{
    return m_settings.boolValue(kWriteInPlace, false);
}

void Preferences::setWriteInPlace(bool enabled)
{
    storeBool(kWriteInPlace, enabled);
}

bool Preferences::backupsEnabled() const
{
    return m_settings.boolValue(kBackupsEnabled, true);
}

void Preferences::setBackupsEnabled(bool enabled)
{
    storeBool(kBackupsEnabled, enabled);
}

int Preferences::backupsToKeep() const
{
    return int(std::clamp<int64_t>(m_settings.intValue(kBackupsToKeep, kDefaultBackupsToKeep), 1, kMaxBackupsToKeep));
}

void Preferences::setBackupsToKeep(int count)
{
    storeInt(kBackupsToKeep, std::clamp(count, 1, kMaxBackupsToKeep));
}

std::string Preferences::backupDirectory() const
{
    return m_settings.stringValue(kBackupDirectory);
}

void Preferences::setBackupDirectory(const std::string& directory)
{
    store(kBackupDirectory, directory);
}

std::string Preferences::keyFilePath(const std::string& databasePath) const
{
    return m_settings.stringValue(keyFileKey(databasePath));
}

void Preferences::setKeyFilePath(const std::string& databasePath, const std::string& keyFilePath)
{
    const std::string key = keyFileKey(databasePath);
    if (!keyFilePath.empty()) {
        store(key, keyFilePath);
        return;
    }
    if (!m_settings.contains(key))
        return;
    m_settings.remove(key);
    m_settings.sync();
    changed.emit();
}

std::optional<hardware::KeySlot> Preferences::hardwareKey(const std::string& databasePath) const
{
    return hardware::keySlotFromText(m_settings.stringValue(databaseKey(kHardwareKeysGroup, databasePath)));
}

void Preferences::setHardwareKey(const std::string& databasePath, std::optional<hardware::KeySlot> slot)
{
    const std::string key = databaseKey(kHardwareKeysGroup, databasePath);
    if (slot) {
        store(key, hardware::toText(*slot));
        return;
    }
    if (!m_settings.contains(key))
        return;
    m_settings.remove(key);
    m_settings.sync();
    changed.emit();
}

SyncSettings Preferences::syncSettings(const std::string& databasePath) const
{
    SyncSettings settings;
    settings.downloadCommand = m_settings.stringValue(databaseKey(kSyncDownloadGroup, databasePath));
    settings.uploadCommand = m_settings.stringValue(databaseKey(kSyncUploadGroup, databasePath));
    settings.automatic = m_settings.boolValue(databaseKey(kSyncAutomaticGroup, databasePath), false);
    settings.timeoutSeconds = int(std::clamp<int64_t>(
        m_settings.intValue(databaseKey(kSyncTimeoutGroup, databasePath), SyncSettings::kDefaultTimeoutSeconds), 1,
        kMaxSyncTimeoutSeconds));
    return settings;
}

void Preferences::setSyncSettings(const std::string& databasePath, const SyncSettings& settings)
{
    const auto unlessEmpty = [](const std::string& text) {
        return text.empty() ? std::nullopt : std::optional<std::string>(text);
    };
    const int timeout = std::clamp(settings.timeoutSeconds, 1, kMaxSyncTimeoutSeconds);
    storeAll({
        {databaseKey(kSyncDownloadGroup, databasePath), unlessEmpty(settings.downloadCommand)},
        {databaseKey(kSyncUploadGroup, databasePath), unlessEmpty(settings.uploadCommand)},
        {databaseKey(kSyncAutomaticGroup, databasePath),
         settings.automatic ? std::optional<std::string>("true") : std::nullopt},
        {databaseKey(kSyncTimeoutGroup, databasePath),
         timeout == SyncSettings::kDefaultTimeoutSeconds ? std::nullopt
                                                         : std::optional<std::string>(std::to_string(timeout))},
    });
}

std::optional<SyncRecord> Preferences::lastSync(const std::string& databasePath) const
{
    const std::string timeKey = databaseKey(kSyncTimeGroup, databasePath);
    if (!m_settings.contains(timeKey))
        return std::nullopt;
    SyncRecord record;
    record.time = m_settings.intValue(timeKey);
    record.digest = m_settings.stringValue(databaseKey(kSyncDigestGroup, databasePath));
    return record;
}

void Preferences::setLastSync(const std::string& databasePath, const std::optional<SyncRecord>& record)
{
    storeAll({
        {databaseKey(kSyncTimeGroup, databasePath),
         record ? std::optional<std::string>(std::to_string(record->time)) : std::nullopt},
        {databaseKey(kSyncDigestGroup, databasePath), record ? std::optional<std::string>(record->digest) : std::nullopt},
    });
}

} // namespace passwords::app
