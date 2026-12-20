// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

// The start of the decrypted payload: the inner random stream's id and key,
// and the pool of attachment contents that entries refer to by index.
namespace passwords::kdbx {

struct PoolItem
{
    std::shared_ptr<const std::string> data;
    bool isProtected = false;
};

struct InnerHeader
{
    uint32_t streamId = 0;
    std::string streamKey;
    std::vector<PoolItem> binaries;
};

// Reads the inner header from the front of the payload and returns how many
// bytes it took. Throws a FormatError (Corrupted).
size_t parseInnerHeader(std::string_view payload, InnerHeader& header);
std::string serializeInnerHeader(const InnerHeader& header);

} // namespace passwords::kdbx
