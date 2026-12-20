// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "model/model.h"

#include <array>
#include <cstdint>

// Hashes of the parts of an object that merging compares, so that equal
// states are found and ties are broken the same way on every device.
namespace passwords::vault::detail {

using Digest = std::array<uint8_t, 32>;

// Everything that makes a version of an entry: all but its history, last
// access, usage count, location change time and previous parent. The order
// of its fields is not part of it, and an empty standard field counts as a
// missing one.
Digest entryStateDigest(const model::Entry& entry);
// The state with the fields as written, in their order and the empty ones
// included: tells apart, the same way on every device, versions with an
// equal state.
Digest entryExactDigest(const model::Entry& entry);
// The exact state plus the usage and location fields.
Digest entryFullDigest(const model::Entry& entry);
// A group's own properties: all but its entries, groups, last access,
// usage count, location change time and previous parent.
Digest groupStateDigest(const model::Group& group);

} // namespace passwords::vault::detail
