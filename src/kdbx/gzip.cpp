// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "kdbx/gzip.h"

#include "kdbx/bytes.h"

#include <zlib.h>

#include <algorithm>
#include <climits>

namespace passwords::kdbx {

static constexpr int GzipWindowBits = 15 + 16;
static constexpr size_t Chunk = 256 * 1024;

std::string gunzip(std::string_view compressed)
{
    z_stream stream{};
    if (inflateInit2(&stream, GzipWindowBits) != Z_OK)
        fail(ErrorCode::Corrupted, "inflate unavailable");

    std::string output;
    size_t offset = 0;
    int status = Z_OK;
    while (status != Z_STREAM_END) {
        if (stream.avail_in == 0) {
            if (offset == compressed.size()) {
                inflateEnd(&stream);
                fail(ErrorCode::Corrupted, "compressed payload ends early");
            }
            const size_t length = std::min(compressed.size() - offset, size_t(UINT_MAX));
            stream.next_in = reinterpret_cast<Bytef*>(const_cast<char*>(compressed.data() + offset));
            stream.avail_in = uInt(length);
            offset += length;
        }
        if (output.size() >= MaxDecompressedSize) {
            inflateEnd(&stream);
            fail(ErrorCode::Corrupted, "compressed payload inflates past the limit");
        }
        const size_t before = output.size();
        const size_t room = std::min(Chunk, MaxDecompressedSize - before);
        output.resize(before + room);
        stream.next_out = reinterpret_cast<Bytef*>(output.data() + before);
        stream.avail_out = uInt(room);
        status = inflate(&stream, Z_NO_FLUSH);
        output.resize(before + room - stream.avail_out);
        if (status == Z_BUF_ERROR && stream.avail_in == 0 && offset < compressed.size())
            continue;
        if (status != Z_OK && status != Z_STREAM_END) {
            inflateEnd(&stream);
            fail(ErrorCode::Corrupted, "damaged compressed payload");
        }
    }
    inflateEnd(&stream);
    return output;
}

std::string gzip(std::string_view data)
{
    z_stream stream{};
    if (deflateInit2(&stream, Z_DEFAULT_COMPRESSION, Z_DEFLATED, GzipWindowBits, 8, Z_DEFAULT_STRATEGY) != Z_OK)
        fail(ErrorCode::Corrupted, "deflate unavailable");

    std::string output;
    size_t offset = 0;
    int status = Z_OK;
    while (status != Z_STREAM_END) {
        if (stream.avail_in == 0 && offset < data.size()) {
            const size_t length = std::min(data.size() - offset, size_t(UINT_MAX));
            stream.next_in = reinterpret_cast<Bytef*>(const_cast<char*>(data.data() + offset));
            stream.avail_in = uInt(length);
            offset += length;
        }
        const int flush = offset == data.size() ? Z_FINISH : Z_NO_FLUSH;
        const size_t before = output.size();
        output.resize(before + Chunk);
        stream.next_out = reinterpret_cast<Bytef*>(output.data() + before);
        stream.avail_out = uInt(Chunk);
        status = deflate(&stream, flush);
        output.resize(before + Chunk - stream.avail_out);
        if (status == Z_STREAM_ERROR) {
            deflateEnd(&stream);
            fail(ErrorCode::Corrupted, "deflate failed");
        }
    }
    deflateEnd(&stream);
    return output;
}

} // namespace passwords::kdbx
