// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "kdbx/bytes.h"
#include "kdbx/encoding.h"
#include "kdbx/gzip.h"
#include "kdbx/inner_header.h"
#include "kdbx/inner_stream.h"
#include "kdbx/variant_dictionary.h"
#include "kdbx/xml_node.h"

#include <gtest/gtest.h>

using namespace passwords;
using namespace passwords::kdbx;

static ErrorCode errorOf(const std::function<void()>& action)
{
    try {
        action();
    } catch (const FormatError& error) {
        return error.code();
    }
    return ErrorCode::None;
}

TEST(VariantDictionaryTest, RoundTripsInOrder)
{
    VariantDictionary dictionary;
    dictionary.setUInt64("I", 0x0102030405060708ull);
    dictionary.setUInt32("P", 4);
    dictionary.setBytes("S", std::string("\0salt", 5));
    const VariantDictionary parsed = VariantDictionary::parse(dictionary.serialize());
    ASSERT_EQ(parsed.items().size(), 3u);
    EXPECT_EQ(parsed.items()[0].key, "I");
    EXPECT_EQ(parsed.uint64("I"), 0x0102030405060708ull);
    EXPECT_EQ(parsed.uint32("P"), 4u);
    EXPECT_EQ(parsed.bytes("S"), std::string("\0salt", 5));
    EXPECT_FALSE(parsed.uint32("missing"));
    EXPECT_EQ(errorOf([&] { parsed.uint32("I"); }), ErrorCode::Corrupted);
    EXPECT_EQ(parsed.serialize(), dictionary.serialize());
}

TEST(VariantDictionaryTest, RefusesMalformedInput)
{
    VariantDictionary dictionary;
    dictionary.setUInt32("P", 4);
    const std::string good = dictionary.serialize();

    std::string newerMajor = good;
    newerMajor[1] = 0x02;
    std::string wrongSize = good;
    wrongSize[2 + 1 + 4 + 1] = 3;
    std::string unknownType = good;
    unknownType[2] = 0x77;
    std::string repeated = good.substr(0, good.size() - 1) + good.substr(2);
    std::string trailing = good + "x";
    for (const std::string& bytes : {newerMajor, wrongSize, unknownType, repeated, trailing, good.substr(0, good.size() - 1),
                                     std::string(), std::string("\x00\x01\x04\xff\xff\xff\xff", 7)})
        EXPECT_EQ(errorOf([&] { VariantDictionary::parse(bytes); }), ErrorCode::Corrupted);
}

TEST(InnerHeaderTest, RoundTripsBinariesWithFlags)
{
    InnerHeader header;
    header.streamId = 3;
    header.streamKey = std::string(64, 'k');
    header.binaries.push_back({std::make_shared<const std::string>("plain"), false});
    header.binaries.push_back({std::make_shared<const std::string>(std::string("\0p", 2)), true});
    const std::string bytes = serializeInnerHeader(header) + "<xml/>";

    InnerHeader parsed;
    const size_t length = parseInnerHeader(bytes, parsed);
    EXPECT_EQ(bytes.substr(length), "<xml/>");
    EXPECT_EQ(parsed.streamId, 3u);
    EXPECT_EQ(parsed.streamKey, header.streamKey);
    ASSERT_EQ(parsed.binaries.size(), 2u);
    EXPECT_EQ(*parsed.binaries[0].data, "plain");
    EXPECT_FALSE(parsed.binaries[0].isProtected);
    EXPECT_EQ(*parsed.binaries[1].data, std::string("\0p", 2));
    EXPECT_TRUE(parsed.binaries[1].isProtected);
}

TEST(InnerHeaderTest, RefusesMalformedInput)
{
    InnerHeader header;
    header.streamId = 3;
    header.streamKey = "key";
    const std::string good = serializeInnerHeader(header);
    for (size_t length = 0; length < good.size(); ++length) {
        InnerHeader parsed;
        EXPECT_EQ(errorOf([&] { parseInnerHeader(good.substr(0, length), parsed); }), ErrorCode::Corrupted);
    }
    std::string emptyBinary;
    appendU8(emptyBinary, 3);
    appendU32(emptyBinary, 0);
    std::string unknownField;
    appendU8(unknownField, 9);
    appendU32(unknownField, 0);
    std::string negative;
    appendU8(negative, 2);
    appendU32(negative, 0x80000000u);
    for (const std::string& bytes : {emptyBinary + good, unknownField + good, negative + good, std::string("\0\0\0\0\0", 5)}) {
        InnerHeader parsed;
        EXPECT_EQ(errorOf([&] { parseInnerHeader(bytes, parsed); }), ErrorCode::Corrupted);
    }
}

TEST(GzipTest, RoundTripsAndRefusesDamage)
{
    std::string data;
    for (int i = 0; i < 100000; ++i)
        data += std::to_string(i);
    const std::string compressed = gzip(data);
    EXPECT_LT(compressed.size(), data.size());
    EXPECT_EQ(gunzip(compressed), data);
    EXPECT_EQ(gunzip(gzip("")), "");

    EXPECT_EQ(errorOf([&] { gunzip(compressed.substr(0, compressed.size() / 2)); }), ErrorCode::Corrupted);
    EXPECT_EQ(errorOf([&] { gunzip("not gzip at all"); }), ErrorCode::Corrupted);
    std::string flipped = compressed;
    flipped[flipped.size() - 6] ^= 0x01;
    EXPECT_EQ(errorOf([&] { gunzip(flipped); }), ErrorCode::Corrupted);
}

TEST(GzipTest, RefusesToInflatePastTheLimit)
{
    const std::string bomb = gzip(std::string(MaxDecompressedSize + 1, '\0'));
    EXPECT_LT(bomb.size(), 1024u * 1024u);
    EXPECT_EQ(errorOf([&] { gunzip(bomb); }), ErrorCode::Corrupted);
}

TEST(XmlNodeTest, ParsesAndSerializesCanonically)
{
    const XmlNode node = parseXml("<A x=\"1&amp;2\">\n  <B>text &lt;here&gt; &amp; \"q\"</B>\n  <C/>\n</A>", nullptr);
    EXPECT_EQ(node.name, "A");
    ASSERT_EQ(node.children.size(), 2u);
    EXPECT_EQ(*node.attribute("x"), "1&2");
    EXPECT_EQ(node.child("B")->text, "text <here> & \"q\"");
    EXPECT_EQ(serializeElement(node), "<A x=\"1&amp;2\"><B>text &lt;here&gt; &amp; \"q\"</B><C/></A>");
    EXPECT_EQ(serializeElement(parseXml(serializeElement(node), nullptr)), serializeElement(node));
}

TEST(XmlNodeTest, KeepsLineEndsTabsAndSpaces)
{
    XmlNode node;
    node.name = "V";
    node.text = "  a\r\nb\tc\r ";
    node.setAttribute("at", "x\r\ny\tz");
    const XmlNode parsed = parseXml(serializeElement(node), nullptr);
    EXPECT_EQ(parsed.text, node.text);
    EXPECT_EQ(*parsed.attribute("at"), "x\r\ny\tz");
}

TEST(XmlNodeTest, DropsWhatXmlCannotCarry)
{
    XmlNode node;
    node.name = "V";
    node.text = std::string("a\x01" "b\xff" "c\xed\xa0\x80" "d\xef\xbf\xbe" "e", 14);
    const XmlNode parsed = parseXml(serializeElement(node), nullptr);
    EXPECT_EQ(parsed.text, "abcde");

    node.text = "\x01\x02";
    EXPECT_EQ(serializeElement(node), "<V/>");
}

TEST(XmlNodeTest, RefusesDocumentTypesAndEntities)
{
    const char* laughs = "<?xml version=\"1.0\"?><!DOCTYPE lolz [<!ENTITY lol \"lol\"><!ENTITY lol2 "
                         "\"&lol;&lol;&lol;&lol;\">]><lolz>&lol2;</lolz>";
    EXPECT_EQ(errorOf([&] { parseXml(laughs, nullptr); }), ErrorCode::Corrupted);
    EXPECT_EQ(errorOf([&] { parseXml("<a>&undefined;</a>", nullptr); }), ErrorCode::Corrupted);
}

TEST(XmlNodeTest, RefusesMalformedAndDeepXml)
{
    for (const char* xml : {"", "<a>", "<a></b>", "<a/><b/>", "text", "<a>\xff</a>"})
        EXPECT_EQ(errorOf([&] { parseXml(xml, nullptr); }), ErrorCode::Corrupted) << xml;

    std::string deep;
    for (size_t i = 0; i <= MaxXmlDepth; ++i)
        deep += "<a>";
    EXPECT_EQ(errorOf([&] { parseXml(deep, nullptr); }), ErrorCode::Corrupted);

    std::string fits;
    for (size_t i = 0; i < MaxXmlDepth; ++i)
        fits += "<a>";
    for (size_t i = 0; i < MaxXmlDepth; ++i)
        fits += "</a>";
    EXPECT_EQ(errorOf([&] { parseXml(fits, nullptr); }), ErrorCode::None);
}

TEST(InnerStreamTest, ProtectedValuesShareOneStreamInDocumentOrder)
{
    const std::string key(64, 'q');
    XmlNode root;
    root.name = "R";
    root.add("P", "first").setAttribute("Protected", "True");
    root.add("U", "plain");
    XmlNode& nested = root.add("N");
    nested.add("P", "second").setAttribute("Protected", "True");
    root.add("P", "").setAttribute("Protected", "True");
    root.add("P", "third").setAttribute("Protected", "True");

    InnerStream writeStream(3, key);
    const std::string document = serializeDocument(root, &writeStream);
    EXPECT_EQ(document.find("first"), std::string::npos);

    InnerStream expected(3, key);
    std::string stream(16, '\0');
    expected.apply(stream);
    std::string first = "first";
    for (size_t i = 0; i < first.size(); ++i)
        first[i] ^= stream[i];
    EXPECT_NE(document.find(encodeBase64(first)), std::string::npos);

    InnerStream readStream(3, key);
    const XmlNode parsed = parseXml(document, &readStream);
    EXPECT_EQ(parsed.children[0].text, "first");
    EXPECT_EQ(parsed.children[1].text, "plain");
    EXPECT_EQ(parsed.children[2].children[0].text, "second");
    EXPECT_EQ(parsed.children[3].text, "");
    EXPECT_EQ(parsed.children[4].text, "third");
}

TEST(InnerStreamTest, SalsaAndChaChaDifferAndUnknownIsRefused)
{
    std::string a(8, '\0');
    std::string b(8, '\0');
    InnerStream salsa(2, "key");
    InnerStream chacha(3, "key");
    salsa.apply(a);
    chacha.apply(b);
    EXPECT_NE(a, b);
    EXPECT_NE(a, std::string(8, '\0'));
    EXPECT_EQ(errorOf([] { InnerStream(1, "key"); }), ErrorCode::Corrupted);
    EXPECT_EQ(errorOf([] { InnerStream(3, ""); }), ErrorCode::Corrupted);
}
