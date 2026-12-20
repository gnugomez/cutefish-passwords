// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "browser/entry_access.h"
#include "browser/passkey_entry.h"
#include "browser/public_suffix.h"
#include "vault/search.h"

#include "browser_support.h"
#include "psl_fixture.h"

#include <gtest/gtest.h>

using namespace passwords;
using namespace passwords::browser;
using namespace passwords::browser::test;

TEST(EntryAccess, SitePermissionsUseTheReferenceFormat)
{
    model::Entry entry = login("Site", "https://example.com");
    EXPECT_FALSE(sitePermissions(entry));
    EXPECT_EQ(siteAccess(entry, "example.com", ""), Access::Unknown);

    SitePermissions permissions;
    allowSite(permissions, "example.com");
    allowSite(permissions, "example.com");
    denySite(permissions, "evil.net");
    const std::string text = serializeSitePermissions(permissions);
    EXPECT_EQ(text, R"({"Allow":["example.com"],"Deny":["evil.net"],"Realm":""})");
    entry.customData.push_back({std::string(kSitePermissionsKey), text, {}});
    EXPECT_EQ(siteAccess(entry, "example.com", ""), Access::Allowed);
    EXPECT_EQ(siteAccess(entry, "example.com", "example.com"), Access::Allowed);
    EXPECT_EQ(siteAccess(entry, "example.com", "evil.net"), Access::Denied);
    EXPECT_EQ(siteAccess(entry, "example.com", "other.org"), Access::Unknown);
    EXPECT_EQ(siteAccess(entry, "evil.net", ""), Access::Denied);
    EXPECT_EQ(siteAccess(entry, "www.example.com", ""), Access::Unknown);

    denySite(permissions, "example.com");
    EXPECT_TRUE(permissions.allowed.empty());
    EXPECT_EQ(permissions.denied, (std::vector<std::string>{"evil.net", "example.com"}));

    for (const char* broken : {"", "[]", "{", R"({"Allow":"example.com"})", R"({"Allow":[1,2]})"}) {
        entry.customData.back().value = broken;
        EXPECT_NE(siteAccess(entry, "example.com", ""), Access::Allowed) << broken;
    }
}

TEST(EntryAccess, HidingInheritsDownTheTree)
{
    model::Group root;
    model::Group parent;
    model::Group child;
    const model::Group* path[] = {&root, &parent, &child};
    EXPECT_EQ(groupOption(path, options::HideEntry), std::nullopt);
    parent.customData.push_back({std::string(options::HideEntry), "true", {}});
    EXPECT_EQ(groupOption(path, options::HideEntry), true);
    child.customData.push_back({std::string(options::HideEntry), "false", {}});
    EXPECT_EQ(groupOption(path, options::HideEntry), false);
}

TEST(EntryAccess, CandidatesComeBestFirst)
{
    FakeStore store;
    const PublicSuffixList list = PublicSuffixList::parse(kSuffixFixture);
    store.add(login("B host", "https://example.com/other"));
    store.add(login("A host", "https://example.com/other"));
    store.add(login("Exact", "https://www.example.com/login"));
    store.add(login("Subdomain", "https://example.com/"));
    store.add(login("Path", "https://www.example.com/log"));
    store.add(login("Nothing", "https://example.org/"));

    Visibility visibility;
    visibility.now = store.clock;
    const std::vector<Candidate> found =
            loginCandidates(store.data, "https://www.example.com/login", false, &list, visibility);
    std::vector<std::string> titles;
    for (const Candidate& candidate : found)
        titles.emplace_back(candidate.entry->value(model::fields::Title));
    // "Path" is on another path here, so only a host match.
    EXPECT_EQ(titles, (std::vector<std::string>{"Exact", "Path", "A host", "B host", "Subdomain"}));

    const std::vector<Candidate> onPath =
            loginCandidates(store.data, "https://www.example.com/log/in", false, &list, visibility);
    ASSERT_FALSE(onPath.empty());
    EXPECT_EQ(onPath.front().entry->value(model::fields::Title), "Path");

    const std::vector<Candidate> hosts =
            loginCandidates(store.data, "https://example.com/x", false, &list, visibility);
    titles.clear();
    for (const Candidate& candidate : hosts)
        titles.emplace_back(candidate.entry->value(model::fields::Title));
    EXPECT_EQ(titles, (std::vector<std::string>{"A host", "B host", "Subdomain"}));
}

TEST(EntryAccess, EntriesMarkedNotToSuggestAreNeverOffered)
{
    FakeStore store;
    const model::Uuid shown = store.add(login("Shown", "https://example.com/"));
    const model::Uuid hidden = store.add(login("Hidden", "https://example.com/"));
    const model::Uuid lower = store.add(login("Lower", "https://example.com/"));
    const model::Uuid other = store.add(login("Other value", "https://example.com/"));
    vault::findEntry(store.data, hidden).item->customData.push_back({std::string(options::DoNotSuggest), "True", {}});
    vault::findEntry(store.data, lower).item->customData.push_back({std::string(options::DoNotSuggest), "true", {}});
    vault::findEntry(store.data, other).item->customData.push_back({std::string(options::DoNotSuggest), "False", {}});

    Visibility visibility;
    visibility.now = store.clock;
    std::vector<model::Uuid> offered;
    for (const Candidate& candidate : loginCandidates(store.data, "https://example.com/", false, nullptr, visibility))
        offered.push_back(candidate.entry->uuid);
    std::sort(offered.begin(), offered.end());
    std::vector<model::Uuid> expected{shown, other};
    std::sort(expected.begin(), expected.end());
    EXPECT_EQ(offered, expected);
}

TEST(EntryAccess, PasskeyCandidatesNeedACompleteCredential)
{
    FakeStore store;
    model::Entry complete;
    complete.setValue(std::string(passkey_fields::CredentialId), "Y3JlZA", true);
    complete.setValue(std::string(passkey_fields::PrivateKeyPem), "pem", true);
    complete.setValue(std::string(passkey_fields::RelyingParty), "example.com");
    store.add(complete);
    model::Entry partial;
    partial.setValue(std::string(passkey_fields::RelyingParty), "example.com");
    store.add(partial);
    model::Entry elsewhere = complete;
    elsewhere.setValue(std::string(passkey_fields::RelyingParty), "other.com");
    store.add(elsewhere);

    Visibility visibility;
    EXPECT_EQ(passkeyCandidates(store.data, "example.com", visibility).size(), 1u);
    EXPECT_EQ(passkeyCandidates(store.data, "www.example.com", visibility).size(), 0u);
}
