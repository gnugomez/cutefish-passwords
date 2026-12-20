// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "browser/passkey_entry.h"
#include "browser/public_suffix.h"
#include "browser/url_match.h"

#include "psl_fixture.h"

#include <gtest/gtest.h>

#include <filesystem>
#include <fstream>
#include <unistd.h>

using namespace passwords::browser;
using passwords::browser::test::kSuffixFixture;

namespace {

const PublicSuffixList& suffixes()
{
    static const PublicSuffixList list = PublicSuffixList::parse(kSuffixFixture);
    return list;
}

struct Row
{
    std::string_view entry;
    std::string_view page;
    Match withList;
    Match withoutList;
};

constexpr Match N = Match::None;
constexpr Match S = Match::Subdomain;
constexpr Match H = Match::Host;
constexpr Match P = Match::Path;
constexpr Match E = Match::Exact;

constexpr Row kRows[] = {
    // Same host.
    {"https://example.com", "https://example.com/", E, E},
    {"https://example.com/", "https://example.com/", E, E},
    {"https://example.com", "https://example.com/login", H, H},
    {"https://EXAMPLE.com", "https://example.COM/", E, E},
    {"example.com", "https://example.com/", E, E},
    {"example.com/login", "https://example.com/login", E, E},
    {"https://example.com/login", "https://example.com/login?next=1", P, P},
    {"https://example.com/login?next=1", "https://example.com/login?next=1", E, E},
    {"https://example.com/login", "https://example.com/login/step", P, P},
    {"https://example.com/login", "https://example.com/loginx", H, H},
    {"https://example.com/login/", "https://example.com/login/x", P, P},
    {"https://example.com/a", "https://example.com/b", H, H},
    {"https://example.com#frag", "https://example.com/", E, E},

    // Schemes: never https to http.
    {"https://example.com", "http://example.com/", N, N},
    {"example.com", "http://example.com/", N, N},
    {"http://example.com", "https://example.com/", H, H},
    {"http://example.com", "http://example.com/", E, E},
    {"ftp://example.com", "https://example.com/", N, N},
    {"https://example.com", "ftp://example.com/", N, N},
    {"file:///etc/passwd", "https://example.com/", N, N},
    {"javascript:alert(1)", "https://example.com/", N, N},
    {"https://example.com", "chrome-extension://abc/", N, N},

    // Ports.
    {"https://example.com:8443", "https://example.com:8443/", E, E},
    {"https://example.com:8443", "https://example.com/", N, N},
    {"https://example.com", "https://example.com:8443/", N, N},
    {"https://example.com:443", "https://example.com/", E, E},
    {"https://example.com", "https://example.com:443/", E, E},
    {"http://example.com:80", "http://example.com/", E, E},
    {"http://example.com:8080", "https://example.com:8080/", H, H},
    {"https://example.com:99999", "https://example.com/", N, N},
    {"https://example.com:", "https://example.com/", N, N},
    {"https://example.com:-1", "https://example.com/", N, N},

    // Subdomains need the list and the same site.
    {"https://example.com", "https://www.example.com/", S, N},
    {"https://example.com", "https://a.b.example.com/", S, N},
    {"example.com", "https://login.example.com/x", S, N},
    {"https://www.example.com", "https://example.com/", N, N},
    {"https://a.example.com", "https://b.example.com/", N, N},
    {"https://example.com", "https://notexample.com/", N, N},
    {"https://example.com", "https://example.com.evil.net/", N, N},
    {"https://example.co.uk", "https://www.example.co.uk/", S, N},
    {"https://co.uk", "https://example.co.uk/", N, N},
    {"https://uk", "https://example.uk/", N, N},
    {"https://com", "https://example.com/", N, N},
    {"https://pages.example.io", "https://alice.pages.example.io/", N, N},
    {"https://alice.pages.example.io", "https://alice.pages.example.io/", E, E},
    {"https://alice.pages.example.io", "https://www.alice.pages.example.io/", S, N},
    {"https://alice.pages.example.io", "https://bob.pages.example.io/", N, N},
    {"https://example.io", "https://alice.pages.example.io/", N, N},
    {"https://foo.kawasaki.jp", "https://a.foo.kawasaki.jp/", N, N},
    {"https://a.foo.kawasaki.jp", "https://b.a.foo.kawasaki.jp/", S, N},
    {"https://city.kawasaki.jp", "https://www.city.kawasaki.jp/", S, N},
    {"https://unlisted", "https://www.unlisted/", N, N},
    {"https://example.unlisted", "https://www.example.unlisted/", S, N},

    // Addresses are matched exactly.
    {"https://192.168.1.1", "https://192.168.1.1/", E, E},
    {"https://192.168.1.1", "https://10.192.168.1.1/", N, N},
    {"https://168.1.1", "https://192.168.1.1/", N, N},
    {"https://[::1]", "https://[::1]/", E, E},
    {"https://[::1]:8443", "https://[::1]:8443/", E, E},
    {"https://[::1]", "https://[::2]/", N, N},
    {"https://01.2.3.4", "https://1.2.3.4/", N, N},
    {"https://1.2.3.4", "https://0x1.2.3.4/", N, N},
    {"http://localhost:3000", "http://localhost:3000/", E, E},
    {"http://localhost", "http://app.localhost/", N, N},

    // Quoted and wildcard values are not URL patterns in the URL field.
    {"\"https://example.com/\"", "https://example.com/", N, N},
    {"https://*.example.com", "https://www.example.com/", N, N},
    {"*", "https://example.com/", N, N},

    // Credentials, odd bytes and junk.
    {"https://user:pw@example.com", "https://example.com/", N, N},
    {"https://example.com", "https://user@example.com/", N, N},
    {"https://example.com", "https://evil.net\\@example.com/", N, N},
    {"https://example.com", "https://example.com /", N, N},
    {"https://exa mple.com", "https://example.com/", N, N},
    {"https://example.com", "", N, N},
    {"", "https://example.com/", N, N},
    {"https://", "https://example.com/", N, N},
    {"https://example..com", "https://example..com/", N, N},
    {"https://-example.com", "https://-example.com/", E, E},
    {"https://xn--bcher-kva.example", "https://xn--bcher-kva.example/", E, E},
    {"https://xn--bcher-kva.example", "https://www.xn--bcher-kva.example/", N, N},
    {"https://example.com.", "https://example.com/", N, N},
    {"https://bücher.example", "https://xn--bcher-kva.example/", N, N},
};

} // namespace

TEST(UrlMatch, Table)
{
    for (const Row& row : kRows) {
        EXPECT_EQ(matchUrl(row.entry, row.page, &suffixes()), row.withList) << row.entry << " on " << row.page;
        EXPECT_EQ(matchUrl(row.entry, row.page, nullptr), row.withoutList) << row.entry << " on " << row.page;
    }
}

TEST(UrlMatch, QuotedAdditionalUrlsMatchOnlyTheExactText)
{
    EXPECT_EQ(matchUrl("\"https://example.com/a\"", "https://example.com/a", nullptr, true), Match::Exact);
    EXPECT_EQ(matchUrl("\"https://example.com/a\"", "https://example.com/a?x", nullptr, true), Match::None);
    EXPECT_EQ(matchUrl("\"https://example.com/a\"", "https://www.example.com/a", &suffixes(), true), Match::None);
    EXPECT_EQ(matchUrl("\"https://example.com/a\"", "http://example.com/a", nullptr, true), Match::None);
    EXPECT_EQ(matchUrl("\"\"", "https://example.com/", nullptr, true), Match::None);
}

TEST(UrlMatch, EntryTakesItsBestUrl)
{
    passwords::model::Entry entry;
    entry.setValue(passwords::model::fields::Url, "https://other.net");
    EXPECT_EQ(matchEntry(entry, "https://example.com/", &suffixes()), Match::None);
    entry.setValue("KP2A_URL_1", "https://example.com");
    EXPECT_EQ(matchEntry(entry, "https://www.example.com/", &suffixes()), Match::Subdomain);
    entry.setValue("KP2A_URL_2", "https://www.example.com/");
    EXPECT_EQ(matchEntry(entry, "https://www.example.com/", &suffixes()), Match::Exact);
    entry.setValue("KP2A_URL_2", "\"https://www.example.com/x\"");
    EXPECT_EQ(matchEntry(entry, "https://www.example.com/x", &suffixes()), Match::Exact);
    entry.setValue("NOT_A_URL", "https://www.example.com/");
    EXPECT_EQ(matchEntry(entry, "https://www.example.com/", nullptr), Match::None);

    passwords::model::Entry passkey;
    passkey.setValue(std::string(passkey_fields::RelyingParty), "example.com");
    EXPECT_EQ(matchEntry(passkey, "https://example.com/", nullptr), Match::Exact);
    EXPECT_EQ(matchEntry(passkey, "http://example.com/", nullptr), Match::None);
}

TEST(UrlMatch, NumberedUrlFieldsAreAdditionalUrls)
{
    EXPECT_TRUE(isAdditionalUrlField("KP2A_URL"));
    EXPECT_TRUE(isAdditionalUrlField("KP2A_URL_7"));
    EXPECT_TRUE(isAdditionalUrlField("URL-2"));
    EXPECT_TRUE(isAdditionalUrlField("URL-10"));
    EXPECT_FALSE(isAdditionalUrlField("URL"));
    EXPECT_FALSE(isAdditionalUrlField("URL-"));
    EXPECT_FALSE(isAdditionalUrlField("URLs"));
    EXPECT_FALSE(isAdditionalUrlField("URL-old"));
    EXPECT_FALSE(isAdditionalUrlField("URL-2b"));
    EXPECT_FALSE(isAdditionalUrlField("URL 2"));
    EXPECT_FALSE(isAdditionalUrlField("url-2"));
    EXPECT_FALSE(isAdditionalUrlField("Backup URL-2"));

    passwords::model::Entry entry;
    entry.setValue(passwords::model::fields::Url, "https://other.net");
    entry.setValue("URL-2", "https://example.com/");
    EXPECT_EQ(matchEntry(entry, "https://example.com/", nullptr), Match::Exact);

    // Look-alike keys widen nothing.
    passwords::model::Entry lookAlike;
    lookAlike.setValue(passwords::model::fields::Url, "https://other.net");
    for (const char* key : {"URLs", "URL-old", "URL 2", "url-2", "URL_2", "Old URL"})
        lookAlike.setValue(key, "https://example.com/");
    EXPECT_EQ(matchEntry(lookAlike, "https://example.com/", nullptr), Match::None);
}

TEST(UrlMatch, ParsesStrictly)
{
    const std::optional<Url> url = parseUrl("HTTPS://Example.COM:8443/a/b?q=1#f");
    ASSERT_TRUE(url);
    EXPECT_EQ(url->scheme, "https");
    EXPECT_EQ(url->host, "example.com");
    EXPECT_EQ(url->port, 8443);
    EXPECT_EQ(url->path, "/a/b");
    EXPECT_EQ(url->query, "q=1");
    EXPECT_EQ(url->fragment, "f");
    EXPECT_EQ(url->origin(), "https://example.com:8443");
    EXPECT_EQ(parseUrl("https://example.com:443")->origin(), "https://example.com");
    EXPECT_EQ(parseUrl("https://example.com")->path, "/");
    EXPECT_FALSE(parseUrl("example.com"));
    EXPECT_FALSE(parseUrl("://example.com"));
    EXPECT_FALSE(parseUrl("1http://example.com"));
    EXPECT_FALSE(parseUrl("https://[::1"));
    EXPECT_FALSE(parseUrl("https://[::1]x"));
    EXPECT_FALSE(parseUrl("https://example.com\x01/"));
    EXPECT_FALSE(parseUrl("https://example.com/\xc3\xa9"));
    EXPECT_FALSE(parseUrl("https://" + std::string(9000, 'a') + ".com/"));
    EXPECT_FALSE(parseUrl("https://" + std::string(64, 'a') + ".com/"));
    EXPECT_TRUE(parseUrl("https://" + std::string(63, 'a') + ".com/"));
}

TEST(UrlMatch, HostKinds)
{
    EXPECT_EQ(hostKind("example.com"), HostKind::Domain);
    EXPECT_EQ(hostKind("localhost"), HostKind::Domain);
    EXPECT_EQ(hostKind("my_host.lan"), HostKind::Domain);
    EXPECT_EQ(hostKind("1.2.3.4"), HostKind::Ipv4);
    EXPECT_EQ(hostKind("255.255.255.255"), HostKind::Ipv4);
    EXPECT_EQ(hostKind("256.1.1.1"), HostKind::Invalid);
    EXPECT_EQ(hostKind("1.2.3"), HostKind::Invalid);
    EXPECT_EQ(hostKind("1.2.3.04"), HostKind::Invalid);
    EXPECT_EQ(hostKind("[::1]"), HostKind::Ipv6);
    EXPECT_EQ(hostKind("[2001:db8::1]"), HostKind::Ipv6);
    EXPECT_EQ(hostKind("[::ffff:1.2.3.4]"), HostKind::Ipv6);
    EXPECT_EQ(hostKind("[1:2:3:4:5:6:7:8:9]"), HostKind::Invalid);
    EXPECT_EQ(hostKind("[1::2::3]"), HostKind::Invalid);
    EXPECT_EQ(hostKind("[:1]"), HostKind::Invalid);
    EXPECT_EQ(hostKind("::1"), HostKind::Invalid);
    EXPECT_EQ(hostKind(""), HostKind::Invalid);
    EXPECT_EQ(hostKind("a..b"), HostKind::Invalid);
    EXPECT_EQ(hostKind(".a"), HostKind::Invalid);
    EXPECT_EQ(hostKind("a b"), HostKind::Invalid);
}

TEST(PublicSuffix, Rules)
{
    const PublicSuffixList& list = suffixes();
    EXPECT_GT(list.ruleCount(), 10u);
    EXPECT_EQ(list.publicSuffix("www.example.com"), "com");
    EXPECT_EQ(list.registrableDomain("www.example.com"), "example.com");
    EXPECT_EQ(list.registrableDomain("example.com"), "example.com");
    EXPECT_FALSE(list.registrableDomain("com"));
    EXPECT_EQ(list.registrableDomain("a.b.example.co.uk"), "example.co.uk");
    EXPECT_FALSE(list.registrableDomain("co.uk"));
    EXPECT_EQ(list.publicSuffix("x.foo.kawasaki.jp"), "foo.kawasaki.jp");
    EXPECT_EQ(list.registrableDomain("x.foo.kawasaki.jp"), "x.foo.kawasaki.jp");
    EXPECT_FALSE(list.registrableDomain("foo.kawasaki.jp"));
    EXPECT_EQ(list.publicSuffix("www.city.kawasaki.jp"), "kawasaki.jp");
    EXPECT_EQ(list.registrableDomain("www.city.kawasaki.jp"), "city.kawasaki.jp");
    EXPECT_EQ(list.registrableDomain("www.ck"), "www.ck");
    EXPECT_FALSE(list.registrableDomain("other.ck"));
    EXPECT_EQ(list.registrableDomain("a.alice.pages.example.io"), "alice.pages.example.io");
    EXPECT_EQ(list.registrableDomain("x.y.unlisted"), "y.unlisted");
    EXPECT_FALSE(list.registrableDomain("unlisted"));
    EXPECT_EQ(list.registrableDomain("WWW.Example.Com"), std::nullopt);
    EXPECT_FALSE(list.registrableDomain("example.com."));
    EXPECT_FALSE(list.registrableDomain("1.2.3.4"));
    EXPECT_FALSE(list.registrableDomain("xn--bcher-kva.example"));
    EXPECT_FALSE(list.registrableDomain(""));
}

TEST(PublicSuffix, LoadsFromAPathAndRefusesNothingUseful)
{
    const std::filesystem::path directory = std::filesystem::temp_directory_path()
            / ("passwords-browser-psl-" + std::to_string(::getpid()));
    std::filesystem::create_directories(directory);
    const std::string good = (directory / "list.dat").string();
    const std::string empty = (directory / "empty.dat").string();
    std::ofstream(good) << kSuffixFixture;
    std::ofstream(empty) << "// nothing\n\n";
    EXPECT_TRUE(PublicSuffixList::load(good));
    EXPECT_FALSE(PublicSuffixList::load(empty));
    EXPECT_FALSE(PublicSuffixList::load((directory / "missing.dat").string()));
    std::filesystem::remove_all(directory);
}
