// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "kdbx/kdbx.h"

#include "kdbx/block_stream.h"
#include "kdbx/bytes.h"
#include "kdbx/gzip.h"
#include "kdbx/inner_header.h"
#include "kdbx/inner_stream.h"
#include "kdbx/kdf.h"
#include "kdbx/outer_header.h"
#include "kdbx/payload_cipher.h"
#include "kdbx/variant_dictionary.h"
#include "kdbx/xml_document.h"

#include <botan/hash.h>
#include <botan/mem_ops.h>
#include <botan/system_rng.h>

#include <new>

namespace passwords::kdbx {

static constexpr size_t MasterSeedLength = 32;
static constexpr size_t InnerStreamKeyLength = 64;

namespace {

// Overwrites decrypted content before its memory is given back.
class ScrubbedString
{
public:
    ScrubbedString() = default;
    explicit ScrubbedString(std::string value)
        : m_value(std::move(value))
    {
    }
    ~ScrubbedString() { scrub(); }

    ScrubbedString(const ScrubbedString&) = delete;
    ScrubbedString& operator=(const ScrubbedString&) = delete;

    ScrubbedString& operator=(std::string value)
    {
        scrub();
        m_value = std::move(value);
        return *this;
    }

    const std::string& value() const { return m_value; }

private:
    void scrub()
    {
        Botan::secure_scrub_memory(m_value.data(), m_value.capacity());
        m_value.clear();
    }

    std::string m_value;
};

// The decrypted XML tree, whose texts hold every field in the clear.
struct ScrubbedTree
{
    explicit ScrubbedTree(XmlNode tree) : node(std::move(tree)) {}
    ~ScrubbedTree() { scrubTree(node); }

    ScrubbedTree(const ScrubbedTree&) = delete;
    ScrubbedTree& operator=(const ScrubbedTree&) = delete;

    static void scrubTree(XmlNode& node)
    {
        scrub(node.name);
        scrub(node.text);
        for (auto& [name, value] : node.attributes) {
            scrub(name);
            scrub(value);
        }
        for (XmlNode& child : node.children)
            scrubTree(child);
    }

    XmlNode node;
};

} // namespace

static std::string randomBytes(size_t count)
{
    std::string bytes(count, '\0');
    Botan::system_rng().randomize(reinterpret_cast<uint8_t*>(bytes.data()), bytes.size());
    return bytes;
}

static std::array<uint8_t, 32> sha256(std::string_view bytes)
{
    auto hash = Botan::HashFunction::create_or_throw("SHA-256");
    hash->update(reinterpret_cast<const uint8_t*>(bytes.data()), bytes.size());
    std::array<uint8_t, 32> digest{};
    hash->final(digest.data());
    return digest;
}

static Error errorFrom(const std::exception& exception)
{
    if (const auto* format = dynamic_cast<const FormatError*>(&exception))
        return {format->code(), format->detail()};
    if (dynamic_cast<const std::bad_alloc*>(&exception))
        return {ErrorCode::Corrupted, "out of memory"};
    return {ErrorCode::Corrupted, exception.what()};
}

Result<KdfParameters> readKdfParameters(std::string_view file)
{
    Result<KdfParameters> result;
    try {
        result.value = parseOuterHeader(file).kdf;
    } catch (const std::exception& exception) {
        result.error = errorFrom(exception);
    }
    return result;
}

static model::Database decrypt(std::string_view file, const TransformedKey& key)
{
    const OuterHeader header = parseOuterHeader(file);
    ByteReader reader(file);
    reader.take(header.bytes.size());
    const std::string_view storedHash = reader.take(32);
    const std::string_view storedHmac = reader.take(32);

    const std::array<uint8_t, 32> hash = sha256(header.bytes);
    if (!Botan::constant_time_compare(hash.data(), reinterpret_cast<const uint8_t*>(storedHash.data()), 32))
        fail(ErrorCode::Corrupted, "header does not match its hash");

    const FileKeys keys = deriveFileKeys(header.masterSeed, key.key);
    const std::array<uint8_t, 32> hmac = headerHmac(keys, header.bytes);
    if (!Botan::constant_time_compare(hmac.data(), reinterpret_cast<const uint8_t*>(storedHmac.data()), 32))
        fail(ErrorCode::WrongKey, "header authentication failed");

    const std::string ciphertext = readBlocks(file.substr(reader.position()), keys);
    ScrubbedString payload(decryptPayload(header.cipher, keys.cipherKey, header.encryptionIv, ciphertext));
    if (header.compression == model::Compression::Gzip)
        payload = gunzip(payload.value());

    InnerHeader inner;
    const size_t innerLength = parseInnerHeader(payload.value(), inner);
    InnerStream stream(inner.streamId, inner.streamKey);
    Botan::secure_scrub_memory(inner.streamKey.data(), inner.streamKey.size());
    ScrubbedTree root(parseXml(std::string_view(payload.value()).substr(innerLength), &stream));

    model::Database database = databaseFromXml(root.node, inner.binaries);
    database.cipher = header.cipher;
    database.compression = header.compression;
    database.formatMinorVersion = header.minorVersion;
    database.publicCustomData = header.publicCustomData;
    return database;
}

Result<model::Database> read(std::string_view file, const TransformedKey& key)
{
    Result<model::Database> result;
    try {
        result.value = decrypt(file, key);
    } catch (const std::exception& exception) {
        result.error = errorFrom(exception);
    }
    return result;
}

Result<Opened> read(std::string_view file, const CompositeKey& key)
{
    Result<Opened> result;
    const Result<KdfParameters> parameters = readKdfParameters(file);
    if (!parameters) {
        result.error = parameters.error;
        return result;
    }
    Result<TransformedKey> transformed = deriveKey(key, *parameters.value);
    if (!transformed) {
        result.error = transformed.error;
        return result;
    }
    Result<model::Database> database = read(file, *transformed.value);
    if (!database) {
        transformed.value->clear();
        result.error = database.error;
        return result;
    }
    result.value = Opened{std::move(*database.value), *transformed.value};
    transformed.value->clear();
    return result;
}

// Fails as the reader would on the tree: deeper than MaxXmlDepth, or with
// more than MaxXmlElements, counting `node` at `depth`.
static void checkReadable(const XmlNode& node, size_t depth, size_t& elements)
{
    if (depth > MaxXmlDepth)
        fail(ErrorCode::Corrupted, "groups nested deeper than a reader takes");
    if (++elements > MaxXmlElements)
        fail(ErrorCode::Corrupted, "more elements than a reader takes");
    for (const XmlNode& child : node.children)
        checkReadable(child, depth + 1, elements);
}

// What the reader would refuse is not written.
static std::string encrypt(const model::Database& database, const TransformedKey& key)
{
    validateKdf(key.kdf);
    if (!database.publicCustomData.empty())
        VariantDictionary::parse(database.publicCustomData);

    OuterHeader header;
    header.minorVersion = database.formatMinorVersion >= 1 || needsMinorVersion1(database) ? 1 : 0;
    header.cipher = database.cipher;
    header.compression = database.compression;
    header.masterSeed = randomBytes(MasterSeedLength);
    header.encryptionIv = randomBytes(ivLength(database.cipher));
    header.kdf = key.kdf;
    header.publicCustomData = database.publicCustomData;
    const std::string headerBytes = serializeOuterHeader(header);
    if (headerBytes.size() > MaxHeaderSize || database.publicCustomData.size() > MaxHeaderFieldSize)
        fail(ErrorCode::Corrupted, "header larger than a reader takes");

    InnerHeader inner;
    inner.streamId = uint32_t(InnerStreamId::ChaCha20);
    inner.streamKey = randomBytes(InnerStreamKeyLength);
    const ScrubbedTree root(xmlFromDatabase(database, inner.binaries));
    size_t elements = 0;
    checkReadable(root.node, 1, elements);
    InnerStream stream(inner.streamId, inner.streamKey);
    ScrubbedString payload(serializeInnerHeader(inner));
    Botan::secure_scrub_memory(inner.streamKey.data(), inner.streamKey.size());
    const ScrubbedString document(serializeDocument(root.node, &stream));
    payload = payload.value() + document.value();
    if (database.compression == model::Compression::Gzip) {
        if (payload.value().size() > MaxDecompressedSize)
            fail(ErrorCode::Corrupted, "content larger than a reader inflates");
        payload = gzip(payload.value());
    }

    const FileKeys keys = deriveFileKeys(header.masterSeed, key.key);
    const std::string ciphertext = encryptPayload(header.cipher, keys.cipherKey, header.encryptionIv, payload.value());

    std::string file = headerBytes;
    const std::array<uint8_t, 32> hash = sha256(headerBytes);
    file.append(reinterpret_cast<const char*>(hash.data()), hash.size());
    const std::array<uint8_t, 32> hmac = headerHmac(keys, headerBytes);
    file.append(reinterpret_cast<const char*>(hmac.data()), hmac.size());
    file += writeBlocks(ciphertext, keys);
    return file;
}

Result<std::string> write(const model::Database& database, const TransformedKey& key)
{
    Result<std::string> result;
    try {
        result.value = encrypt(database, key);
    } catch (const std::exception& exception) {
        result.error = errorFrom(exception);
    }
    return result;
}

} // namespace passwords::kdbx
