// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "browser/manifest.h"

#include "../app/support.h"
#include "browser_support.h"

#include <gtest/gtest.h>

#include <sys/stat.h>

using namespace passwords::browser;
using passwords::app::test::ScratchDir;
using passwords::app::test::contents;
using passwords::app::test::writeRaw;

TEST(Manifest, NamesTheHostAndTheExtension)
{
    const test::Value gecko = test::parse(manifestJson(BrowserFamily::Gecko, "/usr/bin/host"));
    EXPECT_EQ(gecko["name"].toString(), "org.keepassxc.keepassxc_browser");
    EXPECT_EQ(gecko["path"].toString(), "/usr/bin/host");
    EXPECT_EQ(gecko["type"].toString(), "stdio");
    ASSERT_EQ(gecko["allowed_extensions"].size(), 1u);
    EXPECT_EQ(gecko["allowed_extensions"][0].toString(), "keepassxc-browser@keepassxc.org");
    EXPECT_FALSE(gecko.contains("allowed_origins"));

    const test::Value chromium = test::parse(manifestJson(BrowserFamily::Chromium, "/opt/a \"b\"/host"));
    EXPECT_EQ(chromium["path"].toString(), "/opt/a \"b\"/host");
    ASSERT_EQ(chromium["allowed_origins"].size(), 2u);
    EXPECT_EQ(chromium["allowed_origins"][0].toString(), "chrome-extension://pdffhmdngciaglkoonimfcmckehcpafo/");
    EXPECT_EQ(chromium["allowed_origins"][1].toString(), "chrome-extension://oboonakemofpalcgghocfoadofidjkkk/");
    EXPECT_FALSE(chromium.contains("allowed_extensions"));
    EXPECT_EQ(manifestFileName(), "org.keepassxc.keepassxc_browser.json");
    EXPECT_TRUE(installedHostPath().starts_with("/"));
    EXPECT_TRUE(installedHostPath().ends_with("/cutefish-passwords-browser-host"));
}

TEST(Manifest, LocationsAreUnderTheGivenHome)
{
    const std::vector<BrowserLocation> locations = defaultBrowserLocations("/home/someone");
    ASSERT_GE(locations.size(), 7u);
    for (const BrowserLocation& location : locations) {
        EXPECT_TRUE(location.directory.starts_with("/home/someone/")) << location.directory;
        EXPECT_FALSE(location.id.empty());
    }
    EXPECT_EQ(locations[0].directory, "/home/someone/.mozilla/native-messaging-hosts");
    EXPECT_EQ(locations[0].family, BrowserFamily::Gecko);
}

TEST(Manifest, InstallsLeavesOthersAloneAndRemovesOnlyItsOwn)
{
    ScratchDir scratch;
    const std::string directory = scratch.file("deep/NativeMessagingHosts");
    const std::string file = directory + "/" + manifestFileName();

    EXPECT_EQ(installManifest(directory, BrowserFamily::Chromium, "relative/host"), InstallResult::Failed);
    EXPECT_EQ(installManifest(directory, BrowserFamily::Chromium, "/usr/bin/ours"), InstallResult::Installed);
    EXPECT_EQ(contents(file), manifestJson(BrowserFamily::Chromium, "/usr/bin/ours"));
    struct stat status{};
    ASSERT_EQ(::stat(file.c_str(), &status), 0);
    EXPECT_EQ(status.st_mode & 0777, 0644u);
    EXPECT_EQ(manifestHostPath(directory), "/usr/bin/ours");
    EXPECT_EQ(installManifest(directory, BrowserFamily::Chromium, "/usr/bin/ours"), InstallResult::Unchanged);
    EXPECT_EQ(installManifest(directory, BrowserFamily::Gecko, "/usr/bin/ours"), InstallResult::Installed);

    const std::string theirs = manifestJson(BrowserFamily::Chromium, "/usr/bin/theirs");
    writeRaw(file, theirs);
    EXPECT_EQ(installManifest(directory, BrowserFamily::Chromium, "/usr/bin/ours"), InstallResult::OwnedByAnother);
    EXPECT_EQ(contents(file), theirs);
    EXPECT_TRUE(removeManifest(directory, "/usr/bin/ours"));
    EXPECT_EQ(contents(file), theirs);
    writeRaw(file, "not json");
    EXPECT_EQ(installManifest(directory, BrowserFamily::Chromium, "/usr/bin/ours"), InstallResult::OwnedByAnother);
    EXPECT_EQ(installManifest(directory, BrowserFamily::Chromium, "/usr/bin/ours", true), InstallResult::Installed);
    EXPECT_TRUE(removeManifest(directory, "/usr/bin/ours"));
    EXPECT_FALSE(manifestHostPath(directory));
    EXPECT_TRUE(removeManifest(directory, "/usr/bin/ours"));
}
