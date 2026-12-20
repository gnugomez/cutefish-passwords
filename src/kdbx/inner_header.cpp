// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "kdbx/inner_header.h"

#include "kdbx/bytes.h"

namespace passwords::kdbx {

static constexpr size_t MaxStreamKeySize = 1024;
static constexpr uint8_t ProtectedFlag = 0x01;

enum FieldId : uint8_t {
    EndOfHeader = 0,
    StreamId = 1,
    StreamKey = 2,
    Binary = 3,
};

size_t parseInnerHeader(std::string_view payload, InnerHeader& header)
{
    ByteReader reader(payload);
    bool hasStreamId = false;
    while (true) {
        const uint8_t id = reader.u8();
        const int32_t size = reader.i32();
        if (size < 0)
            fail(ErrorCode::Corrupted, "inner header field of a negative size");
        const std::string_view data = reader.take(size_t(size));

        switch (id) {
        case EndOfHeader:
            break;
        case StreamId: {
            if (size != 4)
                fail(ErrorCode::Corrupted, "inner stream id of the wrong size");
            ByteReader value(data);
            header.streamId = value.u32();
            hasStreamId = true;
            break;
        }
        case StreamKey:
            if (data.size() > MaxStreamKeySize)
                fail(ErrorCode::Corrupted, "inner stream key too large");
            header.streamKey = data;
            break;
        case Binary:
            if (data.empty())
                fail(ErrorCode::Corrupted, "attachment without its flags");
            header.binaries.push_back({std::make_shared<const std::string>(data.substr(1)),
                                       (uint8_t(data[0]) & ProtectedFlag) != 0});
            break;
        default:
            fail(ErrorCode::Corrupted, "unknown inner header field");
        }
        if (id == EndOfHeader)
            break;
    }
    if (!hasStreamId)
        fail(ErrorCode::Corrupted, "inner header without a stream id");
    return reader.position();
}

static void appendField(std::string& out, uint8_t id, std::string_view first, std::string_view rest = {})
{
    appendU8(out, id);
    appendU32(out, uint32_t(first.size() + rest.size()));
    out += first;
    out += rest;
}

std::string serializeInnerHeader(const InnerHeader& header)
{
    std::string out;
    std::string id;
    appendU32(id, header.streamId);
    appendField(out, StreamId, id);
    appendField(out, StreamKey, header.streamKey);
    for (const PoolItem& item : header.binaries) {
        const char flags = item.isProtected ? char(ProtectedFlag) : char(0);
        appendField(out, Binary, std::string_view(&flags, 1), *item.data);
    }
    appendField(out, EndOfHeader, {});
    return out;
}

} // namespace passwords::kdbx
