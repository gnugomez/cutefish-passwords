// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "kdbx/block_stream.h"

#include "kdbx/bytes.h"

#include <botan/hash.h>
#include <botan/mac.h>
#include <botan/mem_ops.h>

namespace passwords::kdbx {

static constexpr uint64_t HeaderBlockIndex = UINT64_MAX;
static constexpr size_t WriteBlockSize = 1024 * 1024;

static const uint8_t* bytesOf(std::string_view text)
{
    return reinterpret_cast<const uint8_t*>(text.data());
}

FileKeys deriveFileKeys(std::string_view masterSeed, const std::array<uint8_t, 32>& transformedKey)
{
    FileKeys keys;
    auto sha256 = Botan::HashFunction::create_or_throw("SHA-256");
    sha256->update(bytesOf(masterSeed), masterSeed.size());
    sha256->update(transformedKey.data(), transformedKey.size());
    keys.cipherKey = sha256->final();

    auto sha512 = Botan::HashFunction::create_or_throw("SHA-512");
    sha512->update(bytesOf(masterSeed), masterSeed.size());
    sha512->update(transformedKey.data(), transformedKey.size());
    sha512->update(uint8_t(1));
    keys.hmacKey = sha512->final();
    return keys;
}

static std::unique_ptr<Botan::MessageAuthenticationCode> blockMac(const FileKeys& keys, uint64_t index)
{
    std::string indexBytes;
    appendU64(indexBytes, index);
    auto sha512 = Botan::HashFunction::create_or_throw("SHA-512");
    sha512->update(bytesOf(indexBytes), indexBytes.size());
    sha512->update(keys.hmacKey);
    const Botan::secure_vector<uint8_t> blockKey = sha512->final();

    auto mac = Botan::MessageAuthenticationCode::create_or_throw("HMAC(SHA-256)");
    mac->set_key(blockKey);
    return mac;
}

std::array<uint8_t, 32> headerHmac(const FileKeys& keys, std::string_view header)
{
    auto mac = blockMac(keys, HeaderBlockIndex);
    mac->update(bytesOf(header), header.size());
    std::array<uint8_t, 32> tag{};
    mac->final(tag.data());
    return tag;
}

static std::array<uint8_t, 32> blockHmac(const FileKeys& keys, uint64_t index, std::string_view block)
{
    std::string prefix;
    appendU64(prefix, index);
    appendU32(prefix, uint32_t(block.size()));
    auto mac = blockMac(keys, index);
    mac->update(bytesOf(prefix), prefix.size());
    mac->update(bytesOf(block), block.size());
    std::array<uint8_t, 32> tag{};
    mac->final(tag.data());
    return tag;
}

std::string readBlocks(std::string_view data, const FileKeys& keys)
{
    ByteReader reader(data);
    std::string payload;
    for (uint64_t index = 0;; ++index) {
        const std::string_view tag = reader.take(32);
        const int32_t size = reader.i32();
        if (size < 0)
            fail(ErrorCode::Corrupted, "block of a negative size");
        const std::string_view block = reader.take(size_t(size));
        const std::array<uint8_t, 32> expected = blockHmac(keys, index, block);
        if (!Botan::constant_time_compare(expected.data(), bytesOf(tag), 32))
            fail(ErrorCode::Corrupted, "block " + std::to_string(index) + " failed its authentication");
        if (size == 0)
            break;
        payload.append(block);
    }
    // Nothing after the last block can change what was read, but bytes
    // there mean the file is not what was written: as when a shorter file
    // was written over a longer one and the rest stayed.
    if (!reader.atEnd())
        fail(ErrorCode::Corrupted, "bytes after the last block");
    return payload;
}

std::string writeBlocks(std::string_view payload, const FileKeys& keys)
{
    std::string out;
    out.reserve(payload.size() + (payload.size() / WriteBlockSize + 2) * 36);
    uint64_t index = 0;
    size_t offset = 0;
    while (true) {
        const std::string_view block = payload.substr(offset, WriteBlockSize);
        const std::array<uint8_t, 32> tag = blockHmac(keys, index, block);
        out.append(reinterpret_cast<const char*>(tag.data()), tag.size());
        appendU32(out, uint32_t(block.size()));
        out += block;
        if (block.empty())
            break;
        offset += block.size();
        ++index;
    }
    return out;
}

} // namespace passwords::kdbx
