// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "kdbx/outer_header.h"

#include "kdbx/bytes.h"
#include "kdbx/kdf.h"
#include "kdbx/variant_dictionary.h"

namespace passwords::kdbx {

using namespace std::string_view_literals;

static constexpr uint32_t Signature1 = 0x9AA2D903;
static constexpr uint32_t Signature2 = 0xB54BFB67;
// The pre-release KDBX 2 and the older KDB format share the first signature.
static constexpr uint32_t Signature2PreRelease = 0xB54BFB66;
static constexpr uint32_t Signature2Kdb = 0xB54BFB65;
static constexpr uint16_t MajorVersion = 4;
static constexpr uint16_t WrittenMinorVersionMax = 1;

static constexpr std::string_view Aes256Uuid = "\x31\xC1\xF2\xE6\xBF\x71\x43\x50\xBE\x58\x05\x21\x6A\xFC\x5A\xFF"sv;
static constexpr std::string_view ChaCha20Uuid = "\xD6\x03\x8A\x2B\x8B\x6F\x4C\xB5\xA5\x24\x33\x9A\x31\xDB\xB5\x9A"sv;
static constexpr std::string_view TwofishUuid = "\xAD\x68\xF2\x9F\x57\x6F\x4B\xB9\xA3\x6A\xD4\x7A\xF9\x65\x34\x6C"sv;

static constexpr std::string_view EndOfHeaderData = "\r\n\r\n";

enum FieldId : uint8_t {
    EndOfHeader = 0,
    Comment = 1,
    CipherId = 2,
    CompressionFlags = 3,
    MasterSeed = 4,
    EncryptionIv = 7,
    KdfParametersField = 11,
    PublicCustomData = 12,
};

size_t ivLength(model::Cipher cipher)
{
    return cipher == model::Cipher::ChaCha20 ? 12 : 16;
}

static std::string_view cipherUuid(model::Cipher cipher)
{
    switch (cipher) {
    case model::Cipher::Aes256:
        return Aes256Uuid;
    case model::Cipher::ChaCha20:
        return ChaCha20Uuid;
    case model::Cipher::Twofish:
        return TwofishUuid;
    }
    return ChaCha20Uuid;
}

OuterHeader parseOuterHeader(std::string_view file)
{
    ByteReader signatures(file, ErrorCode::NotKdbx);
    const uint32_t signature1 = signatures.u32();
    const uint32_t signature2 = signatures.u32();
    if (signature1 != Signature1)
        fail(ErrorCode::NotKdbx, "not a KDBX file");
    if (signature2 == Signature2PreRelease || signature2 == Signature2Kdb)
        fail(ErrorCode::UnsupportedVersion, "a format older than KDBX 2");
    if (signature2 != Signature2)
        fail(ErrorCode::NotKdbx, "not a KDBX file");

    ByteReader reader(file);
    reader.take(8);
    OuterHeader header;
    header.minorVersion = reader.u16();
    const uint16_t major = reader.u16();
    if (major > MajorVersion)
        fail(ErrorCode::NewerVersion, "KDBX " + std::to_string(major) + " is not supported");
    if (major != MajorVersion)
        fail(ErrorCode::UnsupportedVersion, "KDBX " + std::to_string(major) + " is not supported");

    bool hasCipher = false;
    bool hasCompression = false;
    bool hasKdf = false;
    while (true) {
        const uint8_t id = reader.u8();
        const uint32_t size = reader.u32();
        if (size > MaxHeaderFieldSize)
            fail(ErrorCode::Corrupted, "header field too large");
        const std::string_view data = reader.take(size);
        if (reader.position() > MaxHeaderSize)
            fail(ErrorCode::Corrupted, "header too large");

        switch (id) {
        case EndOfHeader:
            break;
        case CipherId:
            if (data == Aes256Uuid)
                header.cipher = model::Cipher::Aes256;
            else if (data == ChaCha20Uuid)
                header.cipher = model::Cipher::ChaCha20;
            else if (data == TwofishUuid)
                header.cipher = model::Cipher::Twofish;
            else
                fail(ErrorCode::UnsupportedCipher, "unknown cipher");
            hasCipher = true;
            break;
        case CompressionFlags: {
            if (size != 4)
                fail(ErrorCode::Corrupted, "compression field of the wrong size");
            ByteReader value(data);
            const uint32_t flags = value.u32();
            if (flags > 1)
                fail(ErrorCode::Corrupted, "unknown compression");
            header.compression = flags ? model::Compression::Gzip : model::Compression::None;
            hasCompression = true;
            break;
        }
        case MasterSeed:
            if (size != 32)
                fail(ErrorCode::Corrupted, "master seed of the wrong size");
            header.masterSeed = data;
            break;
        case EncryptionIv:
            header.encryptionIv = data;
            break;
        case KdfParametersField:
            header.kdf = kdfFromDictionary(VariantDictionary::parse(data));
            hasKdf = true;
            break;
        case PublicCustomData:
            VariantDictionary::parse(data);
            header.publicCustomData = data;
            break;
        default:
            // A comment, or a field of a later minor version: nothing to act on.
            break;
        }
        if (id == EndOfHeader)
            break;
    }

    if (!hasCipher || !hasCompression || !hasKdf || header.masterSeed.empty())
        fail(ErrorCode::Corrupted, "header missing a required field");
    if (header.encryptionIv.size() != ivLength(header.cipher))
        fail(ErrorCode::Corrupted, "encryption IV of the wrong size");
    header.bytes = file.substr(0, reader.position());
    return header;
}

static void appendField(std::string& out, uint8_t id, std::string_view data)
{
    appendU8(out, id);
    appendU32(out, uint32_t(data.size()));
    out += data;
}

std::string serializeOuterHeader(const OuterHeader& header)
{
    std::string out;
    appendU32(out, Signature1);
    appendU32(out, Signature2);
    appendU16(out, std::min(header.minorVersion, WrittenMinorVersionMax));
    appendU16(out, MajorVersion);
    appendField(out, CipherId, cipherUuid(header.cipher));
    std::string flags;
    appendU32(flags, header.compression == model::Compression::Gzip ? 1 : 0);
    appendField(out, CompressionFlags, flags);
    appendField(out, MasterSeed, header.masterSeed);
    appendField(out, EncryptionIv, header.encryptionIv);
    appendField(out, KdfParametersField, kdfToDictionary(header.kdf).serialize());
    if (!header.publicCustomData.empty())
        appendField(out, PublicCustomData, header.publicCustomData);
    appendField(out, EndOfHeader, EndOfHeaderData);
    return out;
}

} // namespace passwords::kdbx
