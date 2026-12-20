// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "crafted.h"

#include "kdbx/block_stream.h"
#include "kdbx/gzip.h"
#include "kdbx/inner_stream.h"
#include "kdbx/outer_header.h"
#include "kdbx/payload_cipher.h"
#include "kdbx/xml_node.h"

#include <botan/hash.h>

namespace passwords::kdbx::test {

static std::string sha256(std::string_view bytes)
{
    auto hash = Botan::HashFunction::create_or_throw("SHA-256");
    hash->update(reinterpret_cast<const uint8_t*>(bytes.data()), bytes.size());
    const Botan::secure_vector<uint8_t> digest = hash->final();
    return std::string(reinterpret_cast<const char*>(digest.data()), digest.size());
}

std::string craftFile(std::string_view xml, const TransformedKey& key, const CraftOptions& options)
{
    OuterHeader header;
    header.minorVersion = options.minorVersion;
    header.cipher = options.cipher;
    header.compression = options.compression;
    header.masterSeed = std::string(32, 'm');
    header.encryptionIv = std::string(ivLength(options.cipher), 'i');
    header.kdf = key.kdf;
    const std::string headerBytes = serializeOuterHeader(header);

    InnerHeader inner;
    inner.streamId = options.innerStreamId;
    inner.streamKey = std::string(64, 'k');
    inner.binaries = options.binaries;
    std::string payload = serializeInnerHeader(inner);
    if (options.rawXml) {
        payload += *options.rawXml;
    } else {
        InnerStream stream(inner.streamId, inner.streamKey);
        payload += serializeDocument(parseXml(xml, nullptr), &stream);
    }
    if (options.compression == model::Compression::Gzip)
        payload = gzip(payload);

    const FileKeys keys = deriveFileKeys(header.masterSeed, key.key);
    const std::string ciphertext = encryptPayload(header.cipher, keys.cipherKey, header.encryptionIv, payload);
    const std::array<uint8_t, 32> hmac = headerHmac(keys, headerBytes);
    return headerBytes + sha256(headerBytes) + std::string(reinterpret_cast<const char*>(hmac.data()), hmac.size())
        + writeBlocks(ciphertext, keys);
}

std::string craftHeader(const KdfParameters& kdf)
{
    OuterHeader header;
    header.masterSeed = std::string(32, 'm');
    header.encryptionIv = std::string(12, 'i');
    header.kdf = kdf;
    return serializeOuterHeader(header);
}

} // namespace passwords::kdbx::test
