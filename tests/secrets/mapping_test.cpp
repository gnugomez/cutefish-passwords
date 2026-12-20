// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "secrets/compat.h"
#include "secrets/mapping.h"
#include "secrets/protocol.h"

#include <gtest/gtest.h>

using namespace passwords;
using namespace passwords::secrets;

namespace {

model::Entry stored(const std::string& label, const protocol::Attributes& attributes, const SecretValue& secret)
{
    model::Entry entry;
    ItemChange change;
    change.label = label;
    change.attributes = attributes;
    change.secret = secret;
    EXPECT_FALSE(applyChange(entry, change));
    return entry;
}

TEST(Mapping, TextSecretIsTheProtectedPassword)
{
    const model::Entry entry =
        stored("Mail", {{"xdg:schema", "org.example.Mail"}, {"user", "alice"}}, {"hunter2", "text/plain"});
    EXPECT_EQ(entry.value(model::fields::Title), "Mail");
    ASSERT_TRUE(entry.field(model::fields::Password));
    EXPECT_EQ(entry.field(model::fields::Password)->value, "hunter2");
    EXPECT_TRUE(entry.field(model::fields::Password)->isProtected);
    EXPECT_EQ(entry.value("user"), "alice");
    EXPECT_FALSE(entry.field("user")->isProtected);
    EXPECT_TRUE(entry.attachments.empty());
    EXPECT_FALSE(entry.field(compat::ContentTypeField));

    const SecretValue secret = secretOf(entry);
    EXPECT_EQ(secret.value, "hunter2");
    EXPECT_EQ(secret.contentType, "text/plain");
}

TEST(Mapping, CharsetUtf8IsText)
{
    EXPECT_TRUE(isText({"x", "text/plain; charset=utf8"}));
    EXPECT_TRUE(isText({"x", "Text/Plain; Charset=\"UTF-8\""}));
    EXPECT_TRUE(isText({"caf\xc3\xa9", "text/plain"}));
    EXPECT_FALSE(isText({"x", "text/plain; charset=iso-8859-1"}));
    EXPECT_FALSE(isText({"caf\xe9", "text/plain"}));
    EXPECT_FALSE(isText({std::string("a\0b", 3), "text/plain"}));
    EXPECT_FALSE(isText({"x", "application/octet-stream"}));
    EXPECT_FALSE(isText({"x", ""}));
}

TEST(Mapping, OtherContentIsTheDataAttachment)
{
    const std::string bytes("\x00\x01\xff\xfe", 4);
    model::Entry entry = stored("Key", {{"id", "1"}}, {bytes, "application/octet-stream"});
    EXPECT_EQ(entry.value(model::fields::Password), "");
    ASSERT_EQ(entry.attachments.size(), 1u);
    EXPECT_EQ(entry.attachments[0].name, compat::DataAttachment);
    EXPECT_EQ(*entry.attachments[0].data, bytes);
    EXPECT_EQ(entry.value(compat::ContentTypeField), "application/octet-stream");
    SecretValue secret = secretOf(entry);
    EXPECT_EQ(secret.value, bytes);
    EXPECT_EQ(secret.contentType, "application/octet-stream");

    // Back to text: the attachment and its type go.
    ItemChange change;
    change.secret = SecretValue{"plain", "text/plain"};
    ASSERT_FALSE(applyChange(entry, change));
    EXPECT_TRUE(entry.attachments.empty());
    EXPECT_FALSE(entry.field(compat::ContentTypeField));
    EXPECT_EQ(secretOf(entry).value, "plain");
}

TEST(Mapping, AttachmentWithoutTypeReadsAsBytes)
{
    model::Entry entry;
    entry.attachments.push_back({std::string(compat::DataAttachment), std::make_shared<const std::string>("raw"), true});
    EXPECT_EQ(secretOf(entry).contentType, "application/octet-stream");
    EXPECT_EQ(secretOf(entry).value, "raw");
}

TEST(Mapping, AttributesAreTheUnprotectedFieldsAndReportedNames)
{
    model::Entry entry = stored("Title here", {{"server", "example.com"}}, {"pw", "text/plain"});
    entry.uuid.bytes[15] = 0xab;
    entry.setValue(model::fields::UserName, "bob");
    entry.setValue("hidden", "x", true);
    entry.setValue(model::fields::Otp, "otpauth://totp/x?secret=AAAA");
    entry.setValue("TimeOtp-Secret-Base32", "AAAA");
    const protocol::Attributes attributes = attributesOf(entry, "/Sub");
    EXPECT_EQ(attributes.at("Title"), "Title here");
    EXPECT_EQ(attributes.at("UserName"), "bob");
    EXPECT_EQ(attributes.at("server"), "example.com");
    EXPECT_EQ(attributes.at("Uuid"), "000000000000000000000000000000ab");
    EXPECT_EQ(attributes.at("Path"), "/Sub/Title here");
    EXPECT_FALSE(attributes.contains("Password"));
    EXPECT_FALSE(attributes.contains("hidden"));
    EXPECT_FALSE(attributes.contains("otp"));
    EXPECT_FALSE(attributes.contains("TimeOtp-Secret-Base32"));
    EXPECT_FALSE(attributes.contains(std::string(compat::ContentTypeField)));
}

TEST(Mapping, MatchingIsExactAndCaseSensitive)
{
    const protocol::Attributes reported{{"user", "Alice"}, {"server", "example.com"}};
    EXPECT_TRUE(matches(reported, {}));
    EXPECT_TRUE(matches(reported, {{"user", "Alice"}}));
    EXPECT_TRUE(matches(reported, {{"user", "Alice"}, {"server", "example.com"}}));
    EXPECT_FALSE(matches(reported, {{"user", "alice"}}));
    EXPECT_FALSE(matches(reported, {{"user", "Ali"}}));
    EXPECT_FALSE(matches(reported, {{"port", ""}}));
}

TEST(Mapping, WritingAttributesMergesAndIgnoresReportedNames)
{
    model::Entry entry = stored("A", {{"one", "1"}}, {"pw", "text/plain"});
    entry.setValue("Added by the user", "kept");
    ItemChange change;
    change.attributes = protocol::Attributes{{"two", "2"}, {"Uuid", "ffff"}, {"Path", "/x"}, {"UserName", "carol"}};
    ASSERT_FALSE(applyChange(entry, change));
    EXPECT_EQ(entry.value("one"), "1");
    EXPECT_EQ(entry.value("two"), "2");
    EXPECT_EQ(entry.value("Added by the user"), "kept");
    EXPECT_EQ(entry.value(model::fields::UserName), "carol");
    EXPECT_FALSE(entry.field("Uuid"));
    EXPECT_FALSE(entry.field("Path"));
}

TEST(Mapping, RefusesWithoutChangingAnything)
{
    model::Entry entry = stored("A", {{"one", "1"}}, {"pw", "text/plain"});
    entry.setValue("guarded", "x", true);
    const model::Entry before = entry;
    const auto refused = [&entry](ItemChange change) { return applyChange(entry, std::move(change)).has_value(); };

    ItemChange password;
    password.attributes = protocol::Attributes{{"Password", "stolen"}};
    EXPECT_TRUE(refused(password));
    ItemChange guarded;
    guarded.attributes = protocol::Attributes{{"guarded", "y"}, {"one", "2"}};
    EXPECT_TRUE(refused(guarded));
    ItemChange seed;
    seed.attributes = protocol::Attributes{{"otp", "otpauth://totp/x?secret=AAAA"}};
    EXPECT_TRUE(refused(seed));
    ItemChange type;
    type.attributes = protocol::Attributes{{std::string(compat::ContentTypeField), "x"}};
    EXPECT_TRUE(refused(type));
    ItemChange empty;
    empty.attributes = protocol::Attributes{{"", "x"}};
    EXPECT_TRUE(refused(empty));
    ItemChange reference;
    reference.secret = SecretValue{"{REF:P@I:0123456789ABCDEF0123456789ABCDEF}", "text/plain"};
    EXPECT_TRUE(refused(reference));
    ItemChange referenceLabel;
    referenceLabel.label = "{ref:T@T:x}";
    EXPECT_TRUE(refused(referenceLabel));
    ItemChange referenceAttribute;
    referenceAttribute.attributes = protocol::Attributes{{"a", "{REF:U@I:0}"}};
    EXPECT_TRUE(refused(referenceAttribute));
    EXPECT_EQ(entry, before);
}

TEST(Mapping, UuidText)
{
    model::Uuid uuid;
    for (size_t i = 0; i < 16; ++i)
        uuid.bytes[i] = uint8_t(i * 17);
    EXPECT_EQ(protocol::uuidToHex(uuid), "00112233445566778899aabbccddeeff");
    EXPECT_EQ(protocol::uuidToBraced(uuid), "{00112233-4455-6677-8899-aabbccddeeff}");
    EXPECT_EQ(protocol::uuidFromText("{00112233-4455-6677-8899-AABBCCDDEEFF}"), uuid);
    EXPECT_EQ(protocol::uuidFromText("00112233-4455-6677-8899-aabbccddeeff"), uuid);
    EXPECT_EQ(protocol::uuidFromText("00112233445566778899aabbccddeeff"), uuid);
    EXPECT_FALSE(protocol::uuidFromText("0011223344556677-8899aabbccddeeff"));
    EXPECT_FALSE(protocol::uuidFromText("{0011}"));
    EXPECT_EQ(protocol::encodePathElement("My keyring!"), "My_20keyring_21");
}

} // namespace
