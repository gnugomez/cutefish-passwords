// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "kdbx/inner_header.h"
#include "kdbx/kdbx.h"

#include <string>
#include <string_view>
#include <vector>

// Files assembled by hand from the format's parts, for content the writer
// would never produce.
namespace passwords::kdbx::test {

struct CraftOptions
{
    model::Cipher cipher = model::Cipher::ChaCha20;
    model::Compression compression = model::Compression::Gzip;
    uint16_t minorVersion = 0;
    uint32_t innerStreamId = 3;
    std::vector<PoolItem> binaries;
    // When set, the payload after the inner header is these bytes as they
    // are, not the XML.
    std::optional<std::string> rawXml;
};

// Encrypts the XML as a whole file. Elements marked Protected="True" hold
// their values in the clear and are encrypted on the way.
std::string craftFile(std::string_view xml, const TransformedKey& key, const CraftOptions& options = {});

// Just a header, with parameters as given, followed by nothing.
std::string craftHeader(const KdfParameters& kdf);

} // namespace passwords::kdbx::test
