// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "model/model.h"

#include <array>
#include <cstdint>
#include <string>
#include <vector>

// Hashes of the parts of an object that merging compares, so that equal
// states are found and ties are broken the same way on every device.
//
// Programs that rewrite a file from their own model change its form without
// changing what it says, and without touching modification times, so the
// state digests below are of a canonical form: what such a rewrite keeps.
namespace passwords::vault::detail {

using Digest = std::array<uint8_t, 32>;

// Split also on ':' and ',' as well as ';', trimmed, without empty or
// repeated tags, sorted.
std::vector<std::string> canonicalTags(const std::vector<std::string>& tags);

// Everything that makes a version of an entry, in canonical form: all but
// its history, last access, usage count, location change time, previous
// parent and unknown XML. Neither the order of its fields, tags, custom
// data and attachments, nor an empty standard field, the protection of a
// standard field or an attachment, the times of custom data items, an
// item holding only when the others last changed ("_LAST_MODIFIED"), the
// expiry time of an entry that does not expire, or the icon number of one
// with a custom icon, makes another state.
Digest entryStateDigest(const model::Entry& entry);
// The canonical state without its custom data and last modification: two
// versions with an equal content differ only in what programs keep for
// themselves.
Digest entryContentDigest(const model::Entry& entry);
// The state exactly as held, plus the usage and location fields: tells
// apart, the same way on every device, versions with an equal state.
Digest entryFullDigest(const model::Entry& entry);
// The canonical state plus the usage and location fields: equal when two
// copies hold the same information, whatever form each is in.
Digest entryCanonicalDigest(const model::Entry& entry);

// A group's own properties in canonical form: all but its entries, groups,
// last access, usage count, location change time, previous parent and
// unknown XML, with tags, custom data, expiry and icon as for entries.
Digest groupStateDigest(const model::Group& group);
// The canonical state plus the usage and location fields.
Digest groupCanonicalDigest(const model::Group& group);

// How much of what a canonical rewrite drops a version still holds, to
// compare versions with an equal state: unknown XML (elements, then bytes),
// empty standard fields, standard fields protected otherwise than the
// default, custom data items with a time, the expiry time of an object
// that does not expire, the icon number beside a custom icon, and tags in
// a form of their own. Larger is richer; ordered as an array.
using Richness = std::array<int64_t, 8>;
Richness entryRichness(const model::Entry& entry);
Richness groupRichness(const model::Group& group);

} // namespace passwords::vault::detail
